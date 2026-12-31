// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 PumbaaDev - https://github.com/PumbaaDev/luau-decompiler

//! p9_w22: a multi-result CALL whose destination registers were already
//! declared (by an earlier arm) must not assign to FRESH, never-declared names.
//!
//! Before the fix the second arm of
//!
//! ```text
//!  0: JUMPIFNOT R0 -> 7
//!  1: GETUPVAL R3 U0 ; GETTABLEKS R3 R3 "Track" ; MOVE R4 R1 ; CALL R3 args=1 results=2
//!  6: RETURN R3..R4
//!  7: GETUPVAL R3 U1 ; GETTABLEKS R3 R3 "Fetch" ; MOVE R4 R1 ; CALL R3 args=1 results=2
//! 12: RETURN R3..R4
//! ```
//!
//! emitted `Fetch, result2 = ...` with no `local`: the register was in
//! `declared` (by number) while the NAME had never been bound. The free-var
//! pass then hoisted `Fetch, result2` to the top of the FILE, so the emitted
//! closure wrote an upvalue (SETUPVAL) where the bytecode has none
//! (svc_119_01764 `_resolveSource`: `Track2, result220 = MasterySource.Track()`).

use crate::decompiler::{decompile_proto, DecompileContext};
use crate::parser::types::{Chunk, Constant, Proto};

const OP_MOVE: u8 = 6;
const OP_GETUPVAL: u8 = 9;
const OP_SETUPVAL: u8 = 10;
const OP_GETTABLEKS: u8 = 15;
const OP_NEWCLOSURE: u8 = 19;
const OP_CALL: u8 = 21;
const OP_RETURN: u8 = 22;
const OP_JUMP: u8 = 23;
const OP_JUMPIFNOT: u8 = 26;
const OP_CAPTURE: u8 = 70;

fn insn_ad(op: u8, a: u8, d: i16) -> u32 {
    (op as u32) | ((a as u32) << 8) | ((d as u16 as u32) << 16)
}
fn insn_abc(op: u8, a: u8, b: u8, c: u8) -> u32 {
    (op as u32) | ((a as u32) << 8) | ((b as u32) << 16) | ((c as u32) << 24)
}

fn proto(code: Vec<u32>, constants: Vec<Constant>, params: u8, upvals: u8, children: Vec<u32>, name: &str) -> Proto {
    Proto {
        max_stack_size: 16,
        num_params: params,
        num_upvalues: upvals,
        is_vararg: false,
        flags: 0,
        typeinfo: None,
        code,
        constants,
        child_protos: children,
        line_defined: 1,
        debug_name: Some(name.to_string()),
        line_info: None,
        debug_info: None,
    }
}

/// main(a, b): `return function(self, flag) <child> end` (upvalues U0 = a, U1 = b).
fn chunk_with_child(child_code: Vec<u32>, consts: &[&str], upvals: u8) -> Chunk {
    let main = proto(
        vec![
            insn_ad(OP_NEWCLOSURE, 2, 0),
            insn_abc(OP_CAPTURE, 1, 0, 0),
            insn_abc(OP_CAPTURE, 1, 1, 0),
            insn_abc(OP_RETURN, 2, 2, 0),
        ],
        Vec::new(),
        2,
        0,
        vec![1],
        "main",
    );
    let child = proto(
        child_code,
        consts.iter().map(|s| Constant::String((*s).to_string())).collect(),
        2,
        upvals,
        Vec::new(),
        "resolve",
    );
    Chunk {
        version: 6,
        types_version: 0,
        strings: consts.iter().map(|s| (*s).to_string()).collect(),
        protos: vec![main, child],
        main_proto: 0,
    }
}

fn lift(chunk: &Chunk) -> String {
    let mut ctx = DecompileContext::new(chunk);
    decompile_proto(&mut ctx, &chunk.protos[0], 0, 0)
}

/// Two arms, each `R3, R4 = <upvalue>.<field>(arg)` then `return R3, R4`.
fn two_arm_child(second_field: &str) -> Chunk {
    let code = vec![
        insn_ad(OP_JUMPIFNOT, 0, 6),
        insn_abc(OP_GETUPVAL, 3, 0, 0),
        insn_abc(OP_GETTABLEKS, 3, 3, 0),
        0u32,
        insn_abc(OP_MOVE, 4, 1, 0),
        insn_abc(OP_CALL, 3, 2, 3),
        insn_abc(OP_RETURN, 3, 3, 0),
        insn_abc(OP_GETUPVAL, 3, 1, 0),
        insn_abc(OP_GETTABLEKS, 3, 3, 0),
        1u32,
        insn_abc(OP_MOVE, 4, 1, 0),
        insn_abc(OP_CALL, 3, 2, 3),
        insn_abc(OP_RETURN, 3, 3, 0),
    ];
    chunk_with_child(code, &["Track", second_field], 2)
}

/// Text of the lifted output that sits BEFORE the first `function` keyword:
/// the chunk-top region, where the free-var pass hoists undeclared names.
fn chunk_top(out: &str) -> String {
    let cut = out.find("function").unwrap_or(out.len());
    out[..cut].to_string()
}

/// Bare multi-target assignments (`a, b = f()`) in the output.
fn bare_multi_assigns(out: &str) -> Vec<String> {
    let mut bad = Vec::new();
    for line in out.lines() {
        let t = line.trim();
        if t.starts_with("local ") || t.starts_with("return ") {
            continue;
        }
        if let Some((lhs, _)) = t.split_once(" = ") {
            if lhs.contains(", ") && lhs.split(", ").all(|n| n.chars().all(|c| c.is_alphanumeric() || c == '_')) {
                bad.push(lhs.to_string());
            }
        }
    }
    bad
}

#[test]
fn second_arm_multi_result_call_binds_its_names_inside_the_closure() {
    let out = lift(&two_arm_child("Fetch"));
    let top = chunk_top(&out);
    assert!(
        !top.contains("Fetch") && !top.contains("result"),
        "result names hoisted to chunk top (the closure then writes an upvalue):\n{out}"
    );
    assert!(bare_multi_assigns(&out).is_empty(), "bare multi-assign of unbound names:\n{out}");
}

#[test]
fn same_callee_name_in_both_arms_is_still_bound_inside_the_closure() {
    let out = lift(&two_arm_child("Track"));
    let top = chunk_top(&out);
    assert!(
        !top.contains("Track") && !top.contains("result"),
        "result names hoisted to chunk top:\n{out}"
    );
    assert!(bare_multi_assigns(&out).is_empty(), "bare multi-assign of unbound names:\n{out}");
}

/// NEGATIVE CONTROL 1: a proto whose bytecode really does SETUPVAL the call
/// results keeps writing the upvalues.
#[test]
fn real_setupval_of_multi_result_call_is_kept() {
    let code = vec![
        insn_abc(OP_GETUPVAL, 3, 0, 0),
        insn_abc(OP_GETTABLEKS, 3, 3, 0),
        0u32,
        insn_abc(OP_MOVE, 4, 1, 0),
        insn_abc(OP_CALL, 3, 2, 3),
        insn_abc(OP_SETUPVAL, 3, 0, 0),
        insn_abc(OP_SETUPVAL, 4, 1, 0),
        insn_abc(OP_RETURN, 0, 1, 0),
    ];
    let out = lift(&chunk_with_child(code, &["Track"], 2));
    let n_assign = out.lines().filter(|l| l.trim().starts_with("arg1, arg2 = ")).count();
    assert!(n_assign == 1, "real SETUPVAL writes were dropped:\n{out}");
}

/// NEGATIVE CONTROL 2: both arms write R3/R4 and the join reads them. The
/// names must stay visible at the join (declared before the `if`), never be
/// made arm-local.
#[test]
fn registers_written_in_both_arms_and_read_at_the_join_stay_visible() {
    let code = vec![
        insn_ad(OP_JUMPIFNOT, 0, 6),
        insn_abc(OP_GETUPVAL, 3, 0, 0),
        insn_abc(OP_GETTABLEKS, 3, 3, 0),
        0u32,
        insn_abc(OP_MOVE, 4, 1, 0),
        insn_abc(OP_CALL, 3, 2, 3),
        insn_ad(OP_JUMP, 0, 5),
        insn_abc(OP_GETUPVAL, 3, 1, 0),
        insn_abc(OP_GETTABLEKS, 3, 3, 0),
        1u32,
        insn_abc(OP_MOVE, 4, 1, 0),
        insn_abc(OP_CALL, 3, 2, 3),
        insn_abc(OP_RETURN, 3, 3, 0),
    ];
    let out = lift(&chunk_with_child(code, &["Track", "Fetch"], 2));
    let ret = out
        .lines()
        .map(str::trim)
        .filter(|l| l.starts_with("return ") && l.contains(','))
        .last()
        .unwrap_or_else(|| panic!("no `return a, b`:\n{out}"));
    for n in ret["return ".len()..].split(',').map(str::trim) {
        let decl_before_if = out
            .lines()
            .take_while(|l| !l.trim().starts_with("if "))
            .any(|l| l.trim().starts_with("local ") && l.contains(n));
        assert!(decl_before_if, "join read `{n}` is not declared before the branch:\n{out}");
    }
}

// ---------------------------------------------------------------------------
// Shape B: `local z = up or <arm with its own branches>` (svc_119_01516 setOpen
// `v54`). The bytecode has NO SETUPVAL; emitting the arm's write as an
// assignment to the upvalue's name fabricates one.
// ---------------------------------------------------------------------------

const OP_LOADN: u8 = 4;
const OP_JUMPIF: u8 = 25;
const OP_ADDK: u8 = 39;
const OP_NAMECALL: u8 = 20;

fn or_arm_child(store_back: bool) -> Chunk {
    let mut code = vec![
        insn_abc(OP_GETUPVAL, 2, 1, 0),
        insn_abc(OP_GETUPVAL, 3, 0, 0),
        insn_ad(OP_JUMPIF, 3, 5),
        insn_ad(OP_JUMPIFNOT, 1, 2),
        insn_ad(OP_LOADN, 4, 1),
        insn_ad(OP_JUMP, 0, 1),
        insn_ad(OP_LOADN, 4, 2),
        insn_abc(OP_ADDK, 3, 4, 0),
    ];
    if store_back {
        code.push(insn_abc(OP_SETUPVAL, 3, 0, 0));
    }
    // join: `up2:Set(z)` -- z is read through a CALL argument window.
    code.extend([
        insn_abc(OP_NAMECALL, 1, 2, 1),
        1u32,
        insn_abc(OP_CALL, 1, 3, 1),
        insn_abc(OP_RETURN, 0, 1, 0),
    ]);
    let mut chunk = chunk_with_child(code, &[], 2);
    chunk.protos[1].constants = vec![Constant::Number(1.5), Constant::String("Set".to_string())];
    chunk
}

/// Lines (trimmed) of the output that assign straight to the upvalue name.
fn upvalue_name_assigns(out: &str) -> Vec<String> {
    out.lines()
        .map(str::trim)
        .filter(|l| l.starts_with("arg1 = "))
        .map(str::to_string)
        .collect()
}

#[test]
fn arm_rewrite_of_an_upvalue_copy_with_nested_branch_never_assigns_the_upvalue() {
    let out = lift(&or_arm_child(false));
    let bad = upvalue_name_assigns(&out);
    assert!(
        bad.is_empty(),
        "closure assigns the upvalue `arg1` but the bytecode has no SETUPVAL: {bad:?}\n{out}"
    );
}

/// NEGATIVE CONTROL: the same shape with a real SETUPVAL keeps the write.
#[test]
fn arm_rewrite_with_a_real_setupval_still_writes_the_upvalue() {
    let out = lift(&or_arm_child(true));
    assert!(
        !upvalue_name_assigns(&out).is_empty(),
        "a real SETUPVAL write was lost:\n{out}"
    );
}

const SVC_119_01516: &[u8] = include_bytes!("fixtures/p9w22_svc119_01516.luac");

/// REAL script (PS99-family v14 capture svc_119_01516, proto `setOpen`): the
/// bytecode has 0 SETUPVAL, yet the emitted closure wrote the file-scope
/// upvalues `v54` (zoom cache) and `v55`. Both are `GETUPVAL R U; JUMPIF R;
/// <arm with its own branches>; x:Set(R)` copies.
#[test]
fn real_set_open_never_writes_its_upvalue_copies() {
    let out = crate::decompile(SVC_119_01516).expect("fixture decompiles");
    // Only setOpen's OWN proto has no SETUPVAL. The nested closures it
    // defines (refreshPlace, updateDrag, zoomAt, bringIntoGap, recentre)
    // do SETUPVAL into the file-scope v54/v55 upvalues, and so does the
    // sibling `turned` — those writes are real and must stay. Scan only
    // setOpen's direct body: track nested `local function`/`function`
    // spans by indent and count writes only outside them.
    let mut in_set_open = false;
    let mut set_open_indent: usize = usize::MAX;
    let mut nested: Vec<usize> = Vec::new(); // indents of open nested fns
    let mut writes: Vec<String> = Vec::new();
    for line in out.lines() {
        let indent = line.len() - line.trim_start().len();
        let text = line.trim();
        if !in_set_open {
            if text.starts_with("local function setOpen") || text.starts_with("function setOpen") {
                in_set_open = true;
                set_open_indent = indent;
                nested.clear();
            }
            continue;
        }
        if text.starts_with("local function ") || text.starts_with("function ") {
            nested.push(indent);
            continue;
        }
        if text == "end" {
            if let Some(&top) = nested.last() {
                if indent == top {
                    nested.pop();
                    continue;
                }
            } else if indent == set_open_indent {
                break; // setOpen itself closed
            }
        }
        if nested.is_empty() && (text.starts_with("v54 = ") || text.starts_with("v55 = ")) {
            writes.push(text.to_string());
        }
    }
    assert!(
        writes.is_empty(),
        "setOpen writes the upvalue copies {writes:?} (bytecode has no SETUPVAL)"
    );
    // The or-default join survives: the Set() argument is the copy, not nil.
    assert!(
        out.lines().any(|l| l.contains("ZoomAlpha:Set(v54") && !l.contains("ZoomAlpha:Set(v54)")),
        "ZoomAlpha:Set should read the local copy of v54"
    );
}

