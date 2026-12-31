// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 PumbaaDev - https://github.com/PumbaaDev/luau-decompiler

//! `while true do <nested if/else tree> end` over a BARE `JUMPBACK` latch: the
//! obfuscator state-machine dispatcher (p5_w8, 17 Dec 2026).
//!
//! The per-block lift read the outer test (`JUMPIFNOTLE s 5 -> else`) as
//! `if s > 5 then continue end`, because its target is a mid-body block that
//! neither mid-body recogniser accepts, and the else arm it skipped was never
//! lifted. Measured on `96342491571673/svc_120_00174` (4 protos, 65 calls lost,
//! proto 22 emitting 0 of 28) and `ldv2_livefix_work/ReplicatedFirst__LocalScript3`
//! (2 protos, 32 calls lost). `lifter::while_true_tree_span` lifts the whole body
//! as one structured run. Kill switch `LUAU_NO_WT_TREE` restores the old lift
//! (and makes both tests below fail: that is their red run).
//!
//! The protos are hand-assembled from `luau-compile -O1` output of the Luau in
//! each test's comment (stock opcodes, chunk v6), calls via upvalues.

use crate::decompiler::{decompile_proto, DecompileContext};
use crate::parser::types::{Chunk, Proto};

const OP_LOADN: u8 = 4;
const OP_MOVE: u8 = 6;
const OP_GETUPVAL: u8 = 9;
const OP_CALL: u8 = 21;
const OP_RETURN: u8 = 22;
const OP_JUMP: u8 = 23;
const OP_JUMPBACK: u8 = 24;
const OP_JUMPIFNOTLE: u8 = 31;

fn ad(op: u8, a: u8, d: i16) -> u32 {
    (op as u32) | ((a as u32) << 8) | ((d as u16 as u32) << 16)
}

fn abc(op: u8, a: u8, b: u8, c: u8) -> u32 {
    (op as u32) | ((a as u32) << 8) | ((b as u32) << 16) | ((c as u32) << 24)
}

fn lift(code: Vec<u32>, name: &str) -> String {
    let p = Proto {
        max_stack_size: 8,
        num_params: 1,
        num_upvalues: 3,
        is_vararg: false,
        flags: 0,
        typeinfo: None,
        code,
        constants: Vec::new(),
        child_protos: Vec::new(),
        line_defined: 1,
        debug_name: Some(name.to_string()),
        line_info: None,
        debug_info: None,
    };
    let chunk = Chunk {
        version: 6,
        types_version: 0,
        strings: vec![],
        protos: vec![p],
        main_proto: 0,
    };
    let mut ctx = DecompileContext::new(&chunk);
    decompile_proto(&mut ctx, &chunk.protos[0], 0, 0)
}

/// Lines that make a call (`f(...)`), excluding loop/if headers.
fn call_lines(out: &str) -> usize {
    out.lines()
        .map(str::trim_start)
        .filter(|l| {
            l.contains('(')
                && !l.starts_with("while")
                && !l.starts_with("if")
                && !l.starts_with("elseif")
                && !l.starts_with("function")
                && !l.starts_with("local function")
        })
        .count()
}

/// ```lua
/// return function(s)
///   while true do
///     if s <= 5 then
///       if s <= 2 then a(s); s = 3 else b(s); s = 6 end
///     else
///       h(s); s = 1
///     end
///   end
/// end
/// ```
#[test]
fn wt_tree_outer_else_arm_keeps_its_call() {
    let code = vec![
        ad(OP_LOADN, 1, 5),            // 0
        ad(OP_JUMPIFNOTLE, 0, 14),     // 1: s > 5 -> 16 (outer else)
        1,                             // 2: aux R1
        ad(OP_LOADN, 1, 2),            // 3
        ad(OP_JUMPIFNOTLE, 0, 6),      // 4: s > 2 -> 11 (inner else)
        1,                             // 5: aux R1
        abc(OP_GETUPVAL, 1, 0, 0),     // 6: a
        abc(OP_MOVE, 2, 0, 0),         // 7
        abc(OP_CALL, 1, 2, 1),         // 8: a(s)
        ad(OP_LOADN, 0, 3),            // 9: s = 3
        ad(OP_JUMP, 0, 9),             // 10: -> 20 latch
        abc(OP_GETUPVAL, 1, 1, 0),     // 11: b
        abc(OP_MOVE, 2, 0, 0),         // 12
        abc(OP_CALL, 1, 2, 1),         // 13: b(s)
        ad(OP_LOADN, 0, 6),            // 14: s = 6
        ad(OP_JUMP, 0, 4),             // 15: -> 20 latch
        abc(OP_GETUPVAL, 1, 2, 0),     // 16: h (outer else)
        abc(OP_MOVE, 2, 0, 0),         // 17
        abc(OP_CALL, 1, 2, 1),         // 18: h(s)
        ad(OP_LOADN, 0, 1),            // 19: s = 1
        ad(OP_JUMPBACK, 0, -21),       // 20: -> 0
        abc(OP_RETURN, 0, 1, 0),       // 21
    ];
    let out = lift(code, "wt_tree_r5");
    assert_eq!(call_lines(&out), 3, "a, b and h must all be emitted:\n{out}");
    for v in ["= 3", "= 6", "= 1"] {
        assert!(out.contains(v), "state write `{v}` lost:\n{out}");
    }
    // Was `if arg1 > 5 then continue end`: the outer else arm read as a skip.
    assert!(!out.contains("continue"), "arm JUMPs to the latch printed as continue:\n{out}");
}

/// ```lua
/// return function(s)
///   while true do
///     if s <= 5 then a(s); s = 3
///     else
///       if s <= 8 then b(s); s = 6 else return s end
///     end
///   end
/// end
/// ```
#[test]
fn wt_tree_else_part_with_return_keeps_call_and_return_in_loop() {
    let code = vec![
        ad(OP_LOADN, 1, 5),            // 0
        ad(OP_JUMPIFNOTLE, 0, 6),      // 1: s > 5 -> 8 (else part)
        1,                             // 2: aux R1
        abc(OP_GETUPVAL, 1, 0, 0),     // 3: a
        abc(OP_MOVE, 2, 0, 0),         // 4
        abc(OP_CALL, 1, 2, 1),         // 5: a(s)
        ad(OP_LOADN, 0, 3),            // 6: s = 3
        ad(OP_JUMP, 0, 9),             // 7: -> 17 latch
        ad(OP_LOADN, 1, 8),            // 8
        ad(OP_JUMPIFNOTLE, 0, 6),      // 9: s > 8 -> 16 (return)
        1,                             // 10: aux R1
        abc(OP_GETUPVAL, 1, 1, 0),     // 11: b
        abc(OP_MOVE, 2, 0, 0),         // 12
        abc(OP_CALL, 1, 2, 1),         // 13: b(s)
        ad(OP_LOADN, 0, 6),            // 14: s = 6
        ad(OP_JUMP, 0, 1),             // 15: -> 17 latch
        abc(OP_RETURN, 0, 2, 0),       // 16: return s
        ad(OP_JUMPBACK, 0, -18),       // 17: -> 0
        abc(OP_RETURN, 0, 1, 0),       // 18
    ];
    let out = lift(code, "wt_tree_r7");
    assert_eq!(call_lines(&out), 2, "a and b must both be emitted:\n{out}");
    assert!(out.contains("= 6"), "b-arm state write lost:\n{out}");
    // The `return s` belongs INSIDE the loop (the s > 8 arm), not after it.
    let loop_at = out.find("while true do").expect("loop present");
    let ret_at = out.find("return ").expect("return present");
    let loop_end = out.rfind("\n    end").unwrap_or(out.len());
    assert!(
        ret_at > loop_at && ret_at < loop_end,
        "`return s` hoisted out of the loop:\n{out}"
    );
}
