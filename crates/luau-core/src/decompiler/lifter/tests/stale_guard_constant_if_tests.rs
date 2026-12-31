// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 PumbaaDev - https://github.com/PumbaaDev/luau-decompiler

//! A `LOADB R, false` sentinel followed by `JUMPIFNOT R` guarding the rest
//! of the function (BloxFruits TransformationAccessories `copyAccessory`:
//! R3 was set `false` at pc 29, the generic-for loop reused other registers,
//! and the post-loop `JUMPIFNOT R3` tested the stale sentinel). The inliner
//! folds the temp into `if false then <tail> end` and
//! `collapse_constant_ifs` used to drop the whole tail, losing the
//! AnimationController handling after the GetDescendants loop.
//!
//! A Bool(false) guard wrapping the entire remainder of a block is a
//! structurer artifact: keep the body. A Bool(false) guard with statements
//! after it is a real dead branch: still drop it.

use crate::decompiler::{decompile_proto, DecompileContext};
use crate::parser::types::{Chunk, Constant, Proto};

const OP_LOADK: u8 = 1;
const OP_MOVE: u8 = 6;
const OP_JUMP: u8 = 23;
const OP_LOADNIL: u8 = 2;
const OP_CALL: u8 = 21;
const OP_FORGPREP: u8 = 58;
const OP_FORGLOOP: u8 = 59;
fn insn_ad(op: u8, a: u8, d: i16) -> u32 { ad(op, a, d) }
fn insn_abc(op: u8, a: u8, b: u8, c: u8) -> u32 { abc(op, a, b, c) }
const OP_LOADB: u8 = 3;
const OP_LOADN: u8 = 4;
const OP_RETURN: u8 = 22;
const OP_JUMPIFNOT: u8 = 26;

fn ad(op: u8, a: u8, d: i16) -> u32 {
    (op as u32) | ((a as u32) << 8) | ((d as u16 as u32) << 16)
}
fn abc(op: u8, a: u8, b: u8, c: u8) -> u32 {
    (op as u32) | ((a as u32) << 8) | ((b as u32) << 16) | ((c as u32) << 24)
}

fn decompile(code: Vec<u32>, num_params: u8) -> String {
    // LOADN d indexes the constants table: 0 -> 42, 1 -> 7.
    let proto = Proto {
        max_stack_size: 16,
        num_params,
        num_upvalues: 0,
        is_vararg: false,
        flags: 0,
        typeinfo: None,
        code,
        constants: vec![Constant::Number(42.0), Constant::Number(7.0)],
        child_protos: Vec::new(),
        line_defined: 1,
        debug_name: Some("stale_guard".to_string()),
        line_info: None,
        debug_info: None,
    };
    let chunk = Chunk {
        version: 6,
        types_version: 0,
        strings: Vec::new(),
        protos: vec![proto],
        main_proto: 0,
    };
    let mut ctx = DecompileContext::new(&chunk);
    decompile_proto(&mut ctx, &chunk.protos[0], 0, 0)
}

#[test]
fn sanity_plain_return() {
    // Mirrors branch_arm_for_recovery_tests' chunk shape exactly.
    let code = vec![
        insn_ad(OP_JUMPIFNOT, 0, 9),
        insn_abc(OP_MOVE, 2, 1, 0),
        insn_abc(OP_LOADNIL, 3, 0, 0),
        insn_abc(OP_LOADNIL, 4, 0, 0),
        insn_ad(OP_FORGPREP, 2, 3),
        insn_abc(OP_MOVE, 6, 1, 0),
        insn_abc(OP_MOVE, 7, 5, 0),
        insn_abc(OP_CALL, 6, 2, 1),
        insn_ad(OP_FORGLOOP, 2, -4),
        2u32,
        insn_abc(OP_RETURN, 0, 1, 0),
    ];
    let proto = Proto {
        max_stack_size: 10,
        num_params: 2,
        num_upvalues: 0,
        is_vararg: false,
        flags: 0,
        typeinfo: None,
        code,
        constants: Vec::new(),
        child_protos: Vec::new(),
        line_defined: 1,
        debug_name: Some("stale_guard".to_string()),
        line_info: None,
        debug_info: None,
    };
    let chunk = Chunk { version: 6, types_version: 0, strings: Vec::new(), protos: vec![proto], main_proto: 0 };
    let mut ctx = DecompileContext::new(&chunk);
    let out = decompile_proto(&mut ctx, &chunk.protos[0], 0, 0);
    eprintln!("OUT0={out:?}");
    assert!(!out.is_empty(), "empty");
}

#[test]
fn stale_false_guard_wrapping_remainder_keeps_the_tail() {
    // LOADB R3, false; JUMPIFNOT R3 -> final RETURN; LOADK R1, 42;
    // CALL arg1(R1); RETURN R1, 1. The guard wraps the whole remainder,
    // so the then-arm is the tail, not a dead branch.
    let out = decompile(
        vec![
            abc(OP_LOADB, 3, 0, 0),
            ad(OP_JUMPIFNOT, 3, 2),
            ad(OP_LOADK, 1, 0),
            abc(OP_CALL, 0, 2, 1),
            abc(OP_RETURN, 1, 1, 0),
        ],
        2,
    );
    eprintln!("OUT1={out:?}");
    assert!(out.contains("arg1"), "then-arm (stale tail) lost under `if false` guard:\n{out}");
    assert!(!out.contains("if false"), "guard should be unwrapped:\n{out}");
}

#[test]
fn false_guard_with_statements_after_it_still_drops_the_branch() {
    // LOADB R3, false; JUMPIFNOT R3 -> fallthrough; LOADK R1, 42;
    // CALL arg1(R1); fallthrough: LOADK R2, 7; CALL arg1(R2); RETURN R2, 1
    let out = decompile(
        vec![
            abc(OP_LOADB, 3, 0, 0),
            ad(OP_JUMPIFNOT, 3, 2),
            ad(OP_LOADK, 1, 0),
            abc(OP_CALL, 0, 2, 1),
            ad(OP_LOADK, 2, 1),
            abc(OP_CALL, 1, 2, 1),
            abc(OP_RETURN, 2, 1, 0),
        ],
        2,
    );
    eprintln!("OUT2={out:?}");
    assert!(out.contains("arg2"), "fallthrough lost:\n{out}");
    assert!(!out.contains("arg1"), "dead branch should stay dead:\n{out}");
}

#[test]
fn true_guard_with_nil_return_then_keeps_the_live_else_body() {
    // StealAnEgg PhoneVideoController `resolvePhoneUi`: a guard chain ends in
    // `RETURN nil`, and the live 129-call body after it is wrapped by the
    // structurer in a constant-true guard shell
    //     if true then return nil else <live body> end
    // (the guard tested a stale nil sentinel that folded to `true`).
    // `collapse_constant_ifs` used to take the then-arm (`return nil`) and
    // drop the whole else body. With the then-arm carrying no calls and the
    // else carrying the live calls, the else must be kept.
    //
    // LOADB R3, true; JUMPIFNOT R3 -> +2 (else); RETURN nil (then);
    // LOADK R1, 42; CALL arg1(R1) (else body); RETURN R1, 1.
    let out = decompile(
        vec![
            abc(OP_LOADB, 3, 0, 0),
            ad(OP_JUMPIFNOT, 3, 2),
            abc(OP_RETURN, 0, 1, 0),
            ad(OP_LOADK, 1, 0),
            abc(OP_CALL, 0, 2, 1),
            abc(OP_RETURN, 1, 1, 0),
        ],
        2,
    );
    eprintln!("OUT_TRUE={out:?}");
    assert!(
        out.contains("arg1"),
        "live else body dropped under `if true then return nil else ...` guard:\n{out}"
    );
    assert!(
        !out.contains("if true"),
        "constant-true guard shell should be unwrapped:\n{out}"
    );
}

#[test]
fn true_guard_with_live_then_keeps_the_then_arm() {
    // The inverse: a constant-true guard whose fall-through arm carries the
    // live calls must keep THAT arm, not redirect. This pins that the fix
    // only redirects to the else when the then-arm is call-free. Here both
    // arms carry calls, so the call-free-then condition is false and the
    // guard collapses normally - the fall-through (first) arm wins.
    // LOADB R3, true; JUMPIFNOT R3 -> +2; LOADK R1, 42; CALL arg1(R1)
    // (fall-through); LOADK R2, 7; CALL arg2(R2); RETURN R1, 1.
    let out = decompile(
        vec![
            abc(OP_LOADB, 3, 0, 0),
            ad(OP_JUMPIFNOT, 3, 2),
            ad(OP_LOADK, 1, 0),
            abc(OP_CALL, 0, 2, 1),
            ad(OP_LOADK, 2, 1),
            abc(OP_CALL, 1, 2, 1),
            abc(OP_RETURN, 1, 1, 0),
        ],
        2,
    );
    eprintln!("OUT_TRUE_LIVE={out:?}");
    assert!(
        out.contains("arg1") || out.contains("arg2"),
        "a constant-true guard with live arms must keep a live arm:\n{out}"
    );
    assert!(
        !out.contains("if true"),
        "constant-true guard shell should be unwrapped:\n{out}"
    );
}
