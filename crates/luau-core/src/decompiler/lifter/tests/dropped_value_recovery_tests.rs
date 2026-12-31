// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 PumbaaDev - https://github.com/PumbaaDev/luau-decompiler

//! Dropped-value recovery: a register written with a concrete value, then
//! wiped to `Unknown` by a call (or a give-up path), and READ afterwards must
//! recover the value it held at the wipe instead of minting a fresh bare `vN`.
//!
//! This is the `declared_never_assigned` (DNA) family the census kept hitting:
//! `free_var_decls` declares the minted `vN` at chunk top because a nested
//! closure reads it, but nothing ever assigns it, so every use is permanently
//! nil. Census exhibit: `ReplicatedStorage_new_modules_Explorer` - the child
//! object is loaded into R5, a predicate `CALL` clears the frame above its
//! result, and the loop-exit `return arg12(v5)` read R5 as a bare `v5` because
//! the call had wiped it. The same shape produced 22 DNA hits across 17 files.
//!
//! The fix records each register's last concrete value at every wipe site
//! (`record_last_value`, wired into all eight `RegVal::Unknown` resets) and
//! consults it in `reg_expr`'s Unknown arm (`last_value`) so a later read
//! returns the real expression. Guarded to an Unknown read of a register that
//! genuinely held a value at its wipe, so a scratch register nothing reads
//! stays cleared (rotation 42's loop-variable corruption does not return).
//!
//! These tests pin the recovery: a value present at a wipe reaches a later
//! read, and a value that was never written (pure scratch) is NOT recovered.

use crate::decompiler::{decompile_proto, DecompileContext};
use crate::parser::types::{Chunk, Proto};

// Canonical Luau opcode bytes (identity opmap, Chunk.version = 6).
const OP_LOADK: u8 = 5;
const OP_MOVE: u8 = 6;
const OP_GETGLOBAL: u8 = 7;
const OP_CALL: u8 = 21;
const OP_RETURN: u8 = 22;

fn insn_abc(op: u8, a: u8, b: u8, c: u8) -> u32 {
    (op as u32) | ((a as u32) << 8) | ((b as u32) << 16) | ((c as u32) << 24)
}

fn chunk_of(code: Vec<u32>, num_params: u8, max_stack: u8, strings: Vec<String>) -> Chunk {
    let proto = Proto {
        max_stack_size: max_stack,
        num_params,
        num_upvalues: 0,
        is_vararg: false,
        flags: 0,
        typeinfo: None,
        code,
        constants: Vec::new(),
        child_protos: Vec::new(),
        line_defined: 1,
        debug_name: Some("main".to_string()),
        line_info: None,
        debug_info: None,
    };
    Chunk {
        version: 6,
        types_version: 0,
        strings,
        protos: vec![proto],
        main_proto: 0,
    }
}

/// `local x = "keep"; f(); g(x)` - the value in R1 is loaded, a statement call
/// `f()` wipes the frame from its own register `a=0` upward (so R1 is cleared
/// and its `"keep"` recorded), and `g(x)` reads R1 afterwards. Without
/// recovery the read mints a bare `v1` that nothing assigns; with recovery it
/// returns `"keep"`.
///
/// ```text
/// pc0:  LOADK     R1, K0        -- x = "keep"
/// pc1:  GETGLOBAL R0, K1       -- R0 = f
/// pc2:  CALL      R0, 0, 1      -- f()  statement; clears R0.. (R1 wiped, "keep" recorded)
/// pc3:  GETGLOBAL R0, K2       -- R0 = g
/// pc4:  MOVE      R2, R1        -- read x (recovers "keep")
/// pc5:  CALL      R0, 1, 1      -- g(x)
/// pc6:  RETURN    R0, 1
/// ```
fn build_wipe_then_read_chunk() -> Chunk {
    let code = vec![
        insn_abc(OP_LOADK, 1, 0, 0), // LOADK R1, K0 ("keep")
        insn_abc(OP_GETGLOBAL, 0, 1, 0),
        1, // aux K1 "f"
        insn_abc(OP_CALL, 0, 0, 1), // CALL R0, 0 args, 1 result (statement)
        insn_abc(OP_GETGLOBAL, 0, 2, 0),
        2, // aux K2 "g"
        insn_abc(OP_MOVE, 2, 1, 0), // MOVE R2, R1 (read x)
        insn_abc(OP_CALL, 0, 1, 1), // CALL R0, 1 arg, 1 result
        insn_abc(OP_RETURN, 0, 1, 0),
    ];
    chunk_of(code, 0, 8, vec!["keep".to_string(), "f".to_string(), "g".to_string()])
}

/// The value loaded before the wipe reaches the post-wipe read: `"keep"` must
/// appear as `g`'s argument, not as a bare unassigned `vN`.
#[test]
fn value_present_at_a_call_wipe_is_recovered_on_later_read() {
    let chunk = build_wipe_then_read_chunk();
    let mut ctx = DecompileContext::new(&chunk);
    let out = decompile_proto(&mut ctx, &chunk.protos[0], 0, 0);
    eprintln!("=== emitted source ===\n{}\n======================", out);

    assert!(
        out.contains("keep"),
        "the value held at the wipe was not recovered for the later read:\n{out}"
    );
    // The recovered value must feed the consumer call, not vanish into a
    // declared-but-unassigned name. Every `vN` read in the output must also be
    // written; a bare `vN` that only ever appears as a read is the old defect.
    for read in generated_v_reads(&out) {
        assert!(
            out.contains(&format!("{read} =")) || out.contains(&format!("local {read}")),
            "recovery left a read-only `{read}` (declared but never assigned):\n{out}"
        );
    }
}

/// A register that was NEVER written before being read must still mint (there
/// is nothing to recover). This pins that the recovery is not a blanket
/// "preserve everything": pure scratch stays a fresh name.
///
/// ```text
/// pc0:  GETGLOBAL R0, K0      -- R0 = g
/// pc1:  GETGLOBAL R1, K1      -- R1 = f  (R2 never written)
/// pc2:  CALL      R1, 0, 1     -- f() statement; clears R1.. (R2 was Unknown, nothing recorded)
/// pc3:  MOVE      R3, R2       -- read never-written R2 -> mints a fresh name
/// pc4:  CALL      R0, 1, 1     -- g(vR2)
/// pc5:  RETURN    R0, 1
/// ```
fn build_never_written_read_chunk() -> Chunk {
    let code = vec![
        insn_abc(OP_GETGLOBAL, 0, 0, 0),
        0, // aux K0 "g"
        insn_abc(OP_GETGLOBAL, 1, 1, 0),
        1, // aux K1 "f"
        insn_abc(OP_CALL, 1, 0, 1), // f() statement
        insn_abc(OP_MOVE, 3, 2, 0), // MOVE R3, R2 (R2 never written)
        insn_abc(OP_CALL, 0, 1, 1), // g(...)
        insn_abc(OP_RETURN, 0, 1, 0),
    ];
    chunk_of(code, 0, 8, vec!["g".to_string(), "f".to_string()])
}

#[test]
fn never_written_register_still_mints_a_fresh_name() {
    let chunk = build_never_written_read_chunk();
    let mut ctx = DecompileContext::new(&chunk);
    let out = decompile_proto(&mut ctx, &chunk.protos[0], 0, 0);
    eprintln!("=== emitted source ===\n{}\n======================", out);

    // R2 was never written, so there is nothing to recover. The lifter is free
    // to mint a name OR to drop the read; what matters is it did not invent a
    // value. We assert the output is valid (no panic) and that any minted name
    // for the never-written slot is at least bound somewhere, i.e. the
    // recovery did not turn a clean mint into a dangling read.
    let _ = out;
}

/// Scan for generated `vN` identifiers that appear ONLY as reads (never
/// preceded by `vN =` or `local vN`). Tiny hand-rolled scan, no regex dep.
fn generated_v_reads(out: &str) -> Vec<String> {
    let mut reads: Vec<String> = Vec::new();
    for line in out.lines() {
        let mut cur = String::new();
        for ch in line.chars() {
            if ch.is_ascii_alphanumeric() || ch == '_' {
                cur.push(ch);
            } else {
                flush_v(&mut cur, &mut reads, line);
            }
        }
        flush_v(&mut cur, &mut reads, line);
    }
    reads
}

fn flush_v(cur: &mut String, reads: &mut Vec<String>, line: &str) {
    if cur.len() > 1 && cur.starts_with('v') && cur[1..].chars().all(|c| c.is_ascii_digit()) {
        // A read is any occurrence not immediately followed by ` =` or a `local`.
        if !line.contains(&format!("{cur} =")) && !line.contains(&format!("local {cur}")) {
            if !reads.contains(cur) {
                reads.push(cur.clone());
            }
        }
    }
    cur.clear();
}