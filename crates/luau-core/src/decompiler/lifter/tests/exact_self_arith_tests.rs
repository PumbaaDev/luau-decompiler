// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 PumbaaDev - https://github.com/PumbaaDev/luau-decompiler

//! p6_w13: `A==B==C` arithmetic (`x = x - x`, `x = x + x`) is real code on an
//! exact decode.
//!
//! B0.71 / B0.73 treat every self-arithmetic instruction as a misidentified
//! Roblox passthrough opcode and drop it (Phase C4 adds a comment when the
//! register holds nil or a function). That premise only holds when the opcode
//! map is a detector guess. On an exact decode (measured DB, canonical Luau,
//! unshuffled chunk, transcoded Lua 5.1) the instruction is what it says: the
//! Luau compiler emits `ADD R0 R0 R0` for `x = x + x` and `SUB R0 R0 R0` for
//! `x = x - x` (it does not fold `x - x`, x may be NaN or carry a metamethod).
//! Dropping it loses a write (`return x` instead of `return x - x`) or a
//! runtime error. Nil and function literals keep the Phase C4 comment (the
//! nil-arithmetic post-pass would fold `nil - nil` to `0`).
//!
//! Kill switch: `LUAU_NO_EXACT_SELF_ARITH` restores the old drop everywhere.

use crate::decompiler::lifter::opcode_handlers::self_arith_is_real;
use crate::decompiler::lifter::InferredDecodeGuard;
use crate::decompiler::{decompile_proto, DecompileContext};
use crate::parser::types::{Chunk, Constant, Proto};

const OP_LOADNIL: u8 = 2;
const OP_LOADN: u8 = 4;
const OP_GETGLOBAL: u8 = 7;
const OP_SETGLOBAL: u8 = 8;
const OP_RETURN: u8 = 22;
const OP_ADD: u8 = 33;
const OP_SUB: u8 = 34;
const OP_MUL: u8 = 35;

fn insn_ad(op: u8, a: u8, d: i16) -> u32 {
    (op as u32) | ((a as u32) << 8) | ((d as u16 as u32) << 16)
}

fn insn_abc(op: u8, a: u8, b: u8, c: u8) -> u32 {
    (op as u32) | ((a as u32) << 8) | ((b as u32) << 16) | ((c as u32) << 24)
}

fn make_chunk(code: Vec<u32>, constants: Vec<Constant>, num_params: u8) -> Chunk {
    let proto = Proto {
        max_stack_size: 8,
        num_params,
        num_upvalues: 0,
        is_vararg: false,
        flags: 0,
        typeinfo: None,
        code,
        constants,
        child_protos: Vec::new(),
        line_defined: 1,
        debug_name: Some("exact_self_arith".to_string()),
        line_info: None,
        debug_info: None,
    };
    Chunk {
        version: 6,
        types_version: 0,
        strings: vec![],
        protos: vec![proto],
        main_proto: 0,
    }
}

fn decompile_exact(chunk: &Chunk) -> String {
    let _g = InferredDecodeGuard::install(false);
    let mut ctx = DecompileContext::new(chunk);
    decompile_proto(&mut ctx, &chunk.protos[0], 0, 0)
}

fn decompile_inferred(chunk: &Chunk) -> String {
    let _g = InferredDecodeGuard::install(true);
    let mut ctx = DecompileContext::new(chunk);
    decompile_proto(&mut ctx, &chunk.protos[0], 0, 0)
}

/// `function(x) x = x - x; return x end`: SUB R0 R0 R0 then RETURN R0.
fn param_self_sub_chunk() -> Chunk {
    make_chunk(
        vec![insn_abc(OP_SUB, 0, 0, 0), insn_abc(OP_RETURN, 0, 2, 0)],
        vec![],
        1,
    )
}

/// `local x = 5; x = x + x; return x`.
fn const_self_add_chunk() -> Chunk {
    make_chunk(
        vec![
            insn_ad(OP_LOADN, 0, 5),
            insn_abc(OP_ADD, 0, 0, 0),
            insn_abc(OP_RETURN, 0, 2, 0),
        ],
        vec![],
        0,
    )
}

/// The Lua 5.1 deobf-tools shape: R0 is nil, `R0 = R0 - R0` (raises at
/// runtime), then `g = R0`.
fn nil_self_sub_chunk() -> Chunk {
    make_chunk(
        vec![
            insn_abc(OP_LOADNIL, 0, 0, 0),
            insn_abc(OP_SUB, 0, 0, 0),
            insn_abc(OP_SETGLOBAL, 0, 0, 0),
            0, // K0 = "g"
            insn_abc(OP_RETURN, 0, 1, 0),
        ],
        vec![Constant::String("g".to_string())],
        0,
    )
}

#[test]
fn exact_decode_keeps_self_sub_on_a_parameter() {
    let src = decompile_exact(&param_self_sub_chunk());
    assert!(
        src.contains("arg1 - arg1") || src.contains("arg1 -= arg1"),
        "x = x - x was dropped:\n{src}"
    );
    assert!(!src.contains("lifter error"), "{src}");
}

#[test]
fn exact_decode_keeps_self_add_on_a_number() {
    let src = decompile_exact(&const_self_add_chunk());
    // Folding 5 + 5 is fine; returning the stale 5 is the bug.
    assert!(!src.contains("return 5\n") && !src.trim_end().ends_with("return 5"), "{src}");
    assert!(
        src.contains("return 10") || src.contains("5 + 5"),
        "x = x + x was dropped (returns 5, should return 10):\n{src}"
    );
}

/// Nil (and function) literals keep the Phase C4 marker on an exact decode:
/// the nil-arithmetic post-pass would fold `nil - nil` to `0`, a silent wrong
/// value. The marker must stay; the fold must never appear.
#[test]
fn exact_decode_nil_self_sub_stays_visible_and_is_never_folded_to_zero() {
    let src = decompile_exact(&nil_self_sub_chunk());
    assert!(src.contains("lifter error: self-arith SUB on non-numeric Nil"), "{src}");
    assert!(!src.contains("g = 0"), "nil - nil folded to 0:\n{src}");
}

/// `x = "5"; x = x + x` is 10 in Luau (numeric strings coerce). B0.58 would
/// have reduced it to `"5"`; the exact path keeps the operation.
#[test]
fn exact_decode_keeps_self_add_on_a_numeric_string() {
    let chunk = make_chunk(
        vec![insn_ad(5, 0, 0), insn_abc(OP_ADD, 0, 0, 0), insn_abc(OP_RETURN, 0, 2, 0)],
        vec![Constant::String("5".to_string())],
        0,
    );
    let src = decompile_exact(&chunk);
    assert!(src.contains("\"5\" + \"5\""), "{src}");
}

/// deobf-tools 8c4497b261462f31 (1,231 sites): obfuscator junk
/// `LOADK R0 "getfenv"; SUB R0 R0 R0; SETGLOBAL R0 "g"`. Arithmetic on a
/// non-numeric string literal is junk / a guaranteed error, and downstream
/// salvage reduces `"getfenv" - "getfenv"` to `"getfenv"`, so lifting it only
/// adds a redundant `v = "getfenv"` store per site (919 lines in one file).
/// Literal non-numeric operands keep the legacy drop.
#[test]
fn exact_decode_does_not_lift_self_arith_on_a_non_numeric_string_literal() {
    let chunk = make_chunk(
        vec![
            insn_ad(5, 0, 0), // LOADK R0 "getfenv"
            insn_abc(OP_SUB, 0, 0, 0),
            insn_abc(OP_SETGLOBAL, 0, 0, 0),
            1, // K1 = "g"
            insn_abc(OP_RETURN, 0, 1, 0),
        ],
        vec![Constant::String("getfenv".to_string()), Constant::String("g".to_string())],
        0,
    );
    let src = decompile_exact(&chunk);
    assert_eq!(src.matches("\"getfenv\"").count(), 1, "redundant store added:\n{src}");
}

#[test]
fn exact_decode_keeps_self_mul_on_a_global() {
    // `local v = h; v = v * v; return v`
    let chunk = make_chunk(
        vec![
            insn_abc(OP_GETGLOBAL, 0, 0, 0),
            0, // K0 = "h"
            insn_abc(OP_MUL, 0, 0, 0),
            insn_abc(OP_RETURN, 0, 2, 0),
        ],
        vec![Constant::String("h".to_string())],
        0,
    );
    let src = decompile_exact(&chunk);
    assert!(src.contains("h * h") || src.contains(" * "), "x = x * x was dropped:\n{src}");
}

#[test]
fn inferred_decode_keeps_the_legacy_passthrough() {
    // Detector-guessed opmaps: B0.71/B0.73 salvage unchanged.
    let src = decompile_inferred(&const_self_add_chunk());
    assert!(!src.contains(" + "), "inferred decode must keep the passthrough:\n{src}");
    let src = decompile_inferred(&nil_self_sub_chunk());
    assert!(src.contains("lifter error: self-arith SUB on non-numeric Nil"), "{src}");
}

#[test]
fn kill_switch_and_inferred_decode_both_disable_the_rule() {
    assert!(self_arith_is_real(false, false));
    assert!(!self_arith_is_real(true, false));
    assert!(!self_arith_is_real(false, true));
    assert!(!self_arith_is_real(true, true));
}

