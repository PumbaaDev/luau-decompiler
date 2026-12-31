// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 PumbaaDev - https://github.com/PumbaaDev/luau-decompiler

//! Control-flow graph of one proto as JSON, Graphviz DOT or Mermaid.
//!
//! The JSON shape is `CfgOk` in `web/src/wasm/abi.ts`. An edge kind of `true`
//! or `false` is the outcome of the condition the branch tests, with the
//! compiler's negated forms (`JUMPIFNOT`, the `NOT` flag of `JUMPXEQK*`)
//! already folded in; for a numeric `for` prep, `true` enters the loop.

use std::collections::{BTreeSet, HashMap, HashSet, VecDeque};
use std::fmt::Write as _;

use anyhow::Result;
use serde_json::{json, Value};

use crate::analysis::cfg::{BasicBlock, ControlFlowGraph};
use crate::disasm::preview;
use crate::parser::opcodes::LuauOpcode;
use crate::parser::opmap::OpcodeMap;
use crate::parser::opmap_db::DbEntry;
use crate::parser::types::*;
use crate::limits::{self, BoundedWriter};
use crate::parser;

/// Most instructions one block lists; the rest are summed up in one entry.
const MAX_BLOCK_INSTRUCTIONS: usize = 1000;

struct Instruction {
    pc: usize,
    text: String,
}

struct Block {
    id: usize,
    instructions: Vec<Instruction>,
    is_entry: bool,
    is_loop_header: bool,
    loop_depth: usize,
    source_line: i64,
    source_lines: (i64, i64),
    depth: usize,
}

struct Edge {
    from: usize,
    to: usize,
    kind: &'static str,
}

struct Graph {
    name: String,
    blocks: Vec<Block>,
    edges: Vec<Edge>,
}

/// Replace control characters, so no instruction or name can break out of the
/// line it is printed on.
fn sanitize(text: &str) -> String {
    text.chars()
        .map(|c| {
            if c.is_control() || matches!(c, '\u{2028}' | '\u{2029}') {
                ' '
            } else {
                c
            }
        })
        .collect()
}

/// Parse the chunk and translate its opcodes the same way a default
/// decompile does: measured database entry first, then detection.
fn remapped_chunk(bytecode: &[u8], entry: Option<&DbEntry>) -> Result<Chunk> {
    let mut chunk = parser::parse(bytecode)?;
    if parser::lua51::is_lua_signature(bytecode) {
        let _ = OpcodeMap::canonical_luau().remap_chunk(&mut chunk);
    } else if let Some(entry) = entry {
        let _ = OpcodeMap::from_exact_map(entry.map).remap_chunk(&mut chunk);
    } else if OpcodeMap::needs_remapping(&chunk) {
        let _ = OpcodeMap::detect(&chunk).remap_chunk(&mut chunk);
    } else if OpcodeMap::is_canonical_luau(&chunk) {
        let _ = OpcodeMap::canonical_luau().remap_chunk(&mut chunk);
    } else if crate::is_upstream_v10plus(&chunk) {
        let _ = OpcodeMap::upstream_luau(chunk.version).remap_chunk(&mut chunk);
    }
    Ok(chunk)
}

fn decode(bytecode: &[u8]) -> Result<Chunk> {
    limits::check_input_limits(bytecode)?;
    let dbs = crate::OpmapDbChoice::Bundled.chain();
    if crate::v10plus_gated(bytecode) {
        let entry = crate::v10plus_measured_entry(bytecode, dbs)?;
        crate::with_roblox_policy(|| remapped_chunk(bytecode, Some(entry)))
    } else {
        let entry = crate::db_entry_for(bytecode, dbs).map(|(entry, _)| entry);
        remapped_chunk(bytecode, entry)
    }
}

/// The listing of one block. Every text is charged to `sink`, so a graph too
/// big for `max_output_bytes` fails while it is built.
fn instructions(
    chunk: &Chunk,
    proto: &Proto,
    block: &BasicBlock,
    sink: &mut BoundedWriter,
) -> Result<Vec<Instruction>> {
    let code = &proto.code;
    let mut out = Vec::new();
    let mut pc = block.start;
    while pc < block.end.min(code.len()) {
        limits::budget_tick()?;
        if out.len() == MAX_BLOCK_INSTRUCTIONS {
            out.push(Instruction {
                pc,
                text: format!("... instructions from pc {pc} to {} omitted", block.end),
            });
            break;
        }
        let insn = code[pc];
        let op = LuauOpcode::from_u8(insn_op(insn));
        let aux = if op.has_aux() {
            code.get(pc + 1).copied()
        } else {
            None
        };
        let operands = crate::disasm::format_instruction(
            proto,
            &chunk.strings,
            op,
            insn_a(insn),
            insn_b(insn),
            insn_c(insn),
            insn_d(insn),
            insn_e(insn),
            aux,
        );
        let text = sanitize(format!("{} {operands}", op.name()).trim_end());
        sink.push_str(&text)?;
        out.push(Instruction { pc, text });
        pc += if op.has_aux() { 2 } else { 1 };
    }
    Ok(out)
}

fn edge_kind(proto: &Proto, cfg: &ControlFlowGraph, block: &BasicBlock, to: usize) -> &'static str {
    let Some(pc) = block.branch_pc.filter(|&pc| pc < proto.code.len()) else {
        return "unconditional";
    };
    let insn = proto.code[pc];
    let op = LuauOpcode::from_u8(insn_op(insn));
    let negated = match op {
        LuauOpcode::JumpIf
        | LuauOpcode::JumpIfEq
        | LuauOpcode::JumpIfLE
        | LuauOpcode::JumpIfLT
        | LuauOpcode::ForNLoop
        | LuauOpcode::ForGLoop => false,
        LuauOpcode::JumpIfNot
        | LuauOpcode::JumpIfNotEq
        | LuauOpcode::JumpIfNotLE
        | LuauOpcode::JumpIfNotLT
        | LuauOpcode::ForNPrep => true,
        LuauOpcode::JumpXEqKNil
        | LuauOpcode::JumpXEqKB
        | LuauOpcode::JumpXEqKN
        | LuauOpcode::JumpXEqKS => proto.code.get(pc + 1).is_some_and(|aux| aux >> 31 == 1),
        _ => return "unconditional",
    };
    if block.successors.len() < 2 {
        return "unconditional";
    }
    let target = usize::try_from(pc as i64 + 1 + i64::from(insn_d(insn))).ok();
    let taken = target.and_then(|t| cfg.pc_to_block.get(&t)) == Some(&to);
    if taken != negated {
        "true"
    } else {
        "false"
    }
}

/// Shortest distance from the entry block to every reachable block.
fn depths(cfg: &ControlFlowGraph) -> HashMap<usize, usize> {
    let mut depth = HashMap::from([(cfg.entry, 0usize)]);
    let mut queue = VecDeque::from([cfg.entry]);
    while let Some(id) = queue.pop_front() {
        let next = depth[&id] + 1;
        for &succ in cfg.blocks.get(&id).map_or(&[][..], |b| &b.successors) {
            depth.entry(succ).or_insert_with(|| {
                queue.push_back(succ);
                next
            });
        }
    }
    depth
}

fn build(bytecode: &[u8], proto_index: usize, max_blocks: usize) -> Result<Graph> {
    let chunk = decode(bytecode)?;
    let proto = chunk.protos.get(proto_index).ok_or_else(|| {
        anyhow::anyhow!(
            "proto {proto_index} is out of range: the chunk has {} protos",
            chunk.protos.len()
        )
    })?;
    let cfg = ControlFlowGraph::build(proto);
    let loops = if cfg.blocks.is_empty() {
        Vec::new()
    } else {
        cfg.find_loops()
    };
    // A tripped budget leaves the dominator and loop facts incomplete.
    if limits::budget_tripped() {
        limits::budget_tick()?;
    }
    let depth = depths(&cfg);
    let headers: HashSet<usize> = loops.iter().map(|l| l.header).collect();
    let back_edges: HashSet<(usize, usize)> = loops
        .iter()
        .map(|l| (l.back_edge_source, l.header))
        .collect();
    // For each block, the headers of the loops it sits in.
    let mut enclosing: HashMap<usize, BTreeSet<usize>> = HashMap::new();
    for l in &loops {
        for &id in &l.body {
            limits::budget_tick()?;
            enclosing.entry(id).or_default().insert(l.header);
        }
    }
    let mut sink = BoundedWriter::new(limits::current_limits().max_output_bytes);
    let cap = if max_blocks == 0 {
        usize::MAX
    } else {
        max_blocks
    };

    let mut blocks = Vec::new();
    for block in cfg.blocks.values().take(cap) {
        let instructions = instructions(&chunk, proto, block, &mut sink)?;
        let lines: Vec<i64> = instructions
            .iter()
            .filter_map(|i| proto.line_info.as_ref()?.lines.get(i.pc))
            .map(|&line| i64::from(line).max(0))
            .collect();
        blocks.push(Block {
            id: block.id,
            is_entry: block.id == cfg.entry,
            is_loop_header: headers.contains(&block.id),
            loop_depth: enclosing.get(&block.id).map_or(0, BTreeSet::len),
            source_line: lines.first().copied().unwrap_or(0),
            source_lines: (
                lines.iter().copied().min().unwrap_or(0),
                lines.iter().copied().max().unwrap_or(0),
            ),
            depth: depth.get(&block.id).copied().unwrap_or(0),
            instructions,
        });
    }

    let emitted: std::collections::HashSet<usize> = blocks.iter().map(|b| b.id).collect();
    let mut edges = Vec::new();
    for block in cfg.blocks.values().filter(|b| emitted.contains(&b.id)) {
        let mut seen = Vec::new();
        for &to in &block.successors {
            limits::budget_tick()?;
            if !emitted.contains(&to) || seen.contains(&to) {
                continue;
            }
            seen.push(to);
            let kind = if back_edges.contains(&(block.id, to)) {
                "back"
            } else {
                edge_kind(proto, &cfg, block, to)
            };
            edges.push(Edge {
                from: block.id,
                to,
                kind,
            });
        }
    }

    let name = sanitize(&preview(
        proto.debug_name.as_deref().unwrap_or("anonymous"),
    ));
    Ok(Graph {
        name,
        blocks,
        edges,
    })
}

/// Run one export under the current limits and a work budget, and refuse an
/// output past `max_output_bytes`.
fn bounded(job: impl FnOnce() -> Result<String>) -> Result<String> {
    let out = limits::with_ambient_budget(job)?;
    limits::check_output_limits(&out)?;
    Ok(out)
}

/// The graph of proto `proto` as JSON. `max_blocks == 0` means no cap.
pub fn cfg_json(bytecode: &[u8], proto: usize, max_blocks: usize) -> Result<String> {
    bounded(|| json_text(bytecode, proto, max_blocks))
}

fn json_text(bytecode: &[u8], proto: usize, max_blocks: usize) -> Result<String> {
    let graph = build(bytecode, proto, max_blocks)?;
    let blocks: Vec<Value> = graph
        .blocks
        .iter()
        .map(|b| {
            json!({
                "id": b.id,
                "instructions": b.instructions.iter()
                    .map(|i| json!({ "pc": i.pc, "text": i.text }))
                    .collect::<Vec<_>>(),
                "is_entry": b.is_entry,
                "is_loop_header": b.is_loop_header,
                "loop_depth": b.loop_depth,
                "source_line": b.source_line,
                "source_lines": [b.source_lines.0, b.source_lines.1],
                "depth": b.depth,
            })
        })
        .collect();
    let edges: Vec<Value> = graph
        .edges
        .iter()
        .map(|e| json!({ "from": e.from, "to": e.to, "kind": e.kind }))
        .collect();
    Ok(json!({ "ok": true, "proto": proto, "blocks": blocks, "edges": edges }).to_string())
}

/// Escape untrusted text for a quoted DOT string. A backslash becomes a
/// character entity: DOT reads only `\"` as an escape, so a doubled backslash
/// before the closing quote can still swallow it.
fn dot_escape(text: &str) -> String {
    text.replace('&', "&amp;")
        .replace('\\', "&#92;")
        .replace('"', "\\\"")
}

/// The graph of proto `proto` in Graphviz DOT. `max_blocks == 0` means no cap.
pub fn cfg_dot(bytecode: &[u8], proto: usize, max_blocks: usize) -> Result<String> {
    bounded(|| dot_text(bytecode, proto, max_blocks))
}

fn dot_text(bytecode: &[u8], proto: usize, max_blocks: usize) -> Result<String> {
    let graph = build(bytecode, proto, max_blocks)?;
    let mut out = String::from("digraph cfg {\n");
    let _ = writeln!(
        out,
        "  label=\"proto {proto}: {}\";",
        dot_escape(&graph.name)
    );
    out.push_str("  node [shape=box, fontname=\"monospace\"];\n");
    for block in &graph.blocks {
        let mut label = format!("B{}\\l", block.id);
        for i in &block.instructions {
            let _ = write!(label, "{}: {}\\l", i.pc, dot_escape(&i.text));
        }
        let _ = writeln!(out, "  n{} [label=\"{label}\"];", block.id);
        // Escaping grows the text: stop as soon as the result is too big.
        limits::check_output_limits(&out)?;
    }
    for e in &graph.edges {
        let _ = writeln!(out, "  n{} -> n{} [label=\"{}\"];", e.from, e.to, e.kind);
    }
    out.push_str("}\n");
    Ok(out)
}

/// Mermaid has no backslash escapes inside a quoted label, only entity codes.
fn mermaid_escape(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for c in text.chars() {
        match c {
            '#' => out.push_str("#35;"),
            '"' => out.push_str("#quot;"),
            '&' => out.push_str("#38;"),
            '<' => out.push_str("#lt;"),
            '>' => out.push_str("#gt;"),
            '\\' => out.push_str("#92;"),
            '`' => out.push_str("#96;"),
            '|' => out.push_str("#124;"),
            // `%%{init: ...}%%` is a directive Mermaid obeys anywhere.
            '%' => out.push_str("#37;"),
            c => out.push(c),
        }
    }
    out
}

/// The graph of proto `proto` as a Mermaid flowchart. `max_blocks == 0` means
/// no cap.
pub fn cfg_mermaid(bytecode: &[u8], proto: usize, max_blocks: usize) -> Result<String> {
    bounded(|| mermaid_text(bytecode, proto, max_blocks))
}

fn mermaid_text(bytecode: &[u8], proto: usize, max_blocks: usize) -> Result<String> {
    let graph = build(bytecode, proto, max_blocks)?;
    let mut out = String::from("flowchart TD\n");
    let _ = writeln!(out, "  %% proto {proto}: {}", mermaid_escape(&graph.name));
    for block in &graph.blocks {
        let mut label = format!("B{}", block.id);
        for i in &block.instructions {
            let _ = write!(label, "<br/>{}: {}", i.pc, mermaid_escape(&i.text));
        }
        let _ = writeln!(out, "  n{}[\"{label}\"]", block.id);
        limits::check_output_limits(&out)?;
    }
    for e in &graph.edges {
        let _ = writeln!(out, "  n{} -->|{}| n{}", e.from, e.kind, e.to);
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn escaping_leaves_no_raw_delimiter() {
        let hostile = "a\"b\\c|d<e>#f\ng\u{1}";
        let clean = sanitize(hostile);
        assert!(!clean.chars().any(char::is_control));
        let dot = dot_escape(&clean);
        assert!(!dot.replace("\\\\", "").replace("\\\"", "").contains('"'));
        let mermaid = mermaid_escape(&clean);
        for raw in ['"', '|', '<', '>', '\\'] {
            assert!(!mermaid.contains(raw), "{mermaid}");
        }
    }

    /// DOT's lexer reads only `\"` as an escape, so untrusted text must leave
    /// no backslash that could pair with a following quote.
    #[test]
    fn dot_text_never_ends_in_a_backslash() {
        assert_eq!(dot_escape("name\\"), "name&#92;");
        assert_eq!(dot_escape("a\\\"&"), "a&#92;\\\"&amp;");
    }

    #[test]
    fn mermaid_directives_are_inert() {
        let mermaid = mermaid_escape("%%{init: {'securityLevel':'loose'}}%%");
        assert!(!mermaid.contains('%'), "{mermaid}");
    }
}
