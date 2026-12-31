// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 PumbaaDev - https://github.com/PumbaaDev/luau-decompiler

//! p3f_w1: vararg truncation and multret-range shapes.
//!
//! Every case below was a RUNTIME difference: the source and the decompiled
//! output printed different values under `luau.exe` (probes p1/p2 in
//! corpus_build/p3f_w1_work).
//!
//! 1. `GETVARARGS A 2` holds exactly ONE value. It used to be stored as the
//!    bare `...` (the same node as the multret `GETVARARGS A 0`), so any
//!    fixed-count consumer that put it last re-expanded it:
//!      `return (...)`          -> `return ...`
//!      `f(x, (...))`           -> `f(x, ...)`
//!      `{(...)}`               -> `{...}`
//!      `local v = ...; f(v)`   -> `f(...)`
//!    It is now `(...)`, and a cosmetic pass drops the paren where the
//!    position already truncates (`local x = ...`, `x + (...)`).
//! 2. `GETVARARGS A 0` is always the LAST value of the multret range its
//!    consumer (SETLIST/CALL/RETURN with a 0 count) reads. The consumers
//!    scanned upward past it and swallowed stale registers:
//!      `{ n = 1, ... }`        -> `{ n = 1, [1] = ..., [2] = 1 }`
//! 3. `{...}` printed as a three-line table; it is a one-token list.

use crate::decompiler::{decompile_proto, DecompileContext};
use crate::parser::types::{Chunk, Constant, Proto};

const OP_LOADN: u8 = 4;
const OP_MOVE: u8 = 6;
const OP_SETTABLEKS: u8 = 16;
const OP_CALL: u8 = 21;
const OP_RETURN: u8 = 22;
const OP_NEWTABLE: u8 = 53;
const OP_SETLIST: u8 = 55;
const OP_GETVARARGS: u8 = 64;
const OP_PREPVARARGS: u8 = 65;

fn abc(op: u8, a: u8, b: u8, c: u8) -> u32 {
    (op as u32) | ((a as u32) << 8) | ((b as u32) << 16) | ((c as u32) << 24)
}

fn ad(op: u8, a: u8, d: i16) -> u32 {
    (op as u32) | ((a as u32) << 8) | ((d as u16 as u32) << 16)
}

fn lift(code: Vec<u32>, num_params: u8, constants: Vec<Constant>) -> String {
    let proto = Proto {
        max_stack_size: 8,
        num_params,
        num_upvalues: 0,
        is_vararg: true,
        flags: 0,
        typeinfo: None,
        code,
        constants,
        child_protos: Vec::new(),
        line_defined: 1,
        debug_name: Some("vararg_truncation".to_string()),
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

/// Code lines only (the emitter may prepend banner comments).
fn code_lines(out: &str) -> Vec<String> {
    out.lines()
        .map(|l| l.trim().to_string())
        .filter(|l| !l.is_empty() && !l.starts_with("--"))
        .collect()
}

/// `local function c(...) return (...) end`
/// ```text
/// PREPVARARGS 0 ; GETVARARGS R0 2 ; RETURN R0 2
/// ```
#[test]
fn return_of_one_vararg_keeps_its_truncation() {
    let out = lift(
        vec![
            abc(OP_PREPVARARGS, 0, 0, 0),
            abc(OP_GETVARARGS, 0, 2, 0),
            abc(OP_RETURN, 0, 2, 0),
        ],
        0,
        Vec::new(),
    );
    let lines = code_lines(&out);
    assert!(
        lines.iter().any(|l| l == "return (...)"),
        "one-value RETURN must stay truncated as `return (...)`:\n{}",
        out
    );
    assert!(
        !lines.iter().any(|l| l == "return ..."),
        "re-expanded:\n{}",
        out
    );
}

/// `local function l(fn, ...) fn((...)) end`
/// ```text
/// PREPVARARGS 1 ; MOVE R1 R0 ; GETVARARGS R2 2 ; CALL R1 2 1 ; RETURN R0 1
/// ```
#[test]
fn fixed_count_call_arg_keeps_its_truncation() {
    let out = lift(
        vec![
            abc(OP_PREPVARARGS, 1, 0, 0),
            abc(OP_MOVE, 1, 0, 0),
            abc(OP_GETVARARGS, 2, 2, 0),
            abc(OP_CALL, 1, 2, 1),
            abc(OP_RETURN, 0, 1, 0),
        ],
        1,
        Vec::new(),
    );
    let call = code_lines(&out)
        .into_iter()
        .find(|l| l.contains("..."))
        .unwrap_or_else(|| panic!("no call reading the vararg:\n{}", out));
    assert!(
        call.ends_with("((...))"),
        "a 1-arg CALL must pass `(...)`, not every vararg: `{}`\n{}",
        call,
        out
    );
}

/// `local function e(...) return {(...)} end`
/// ```text
/// NEWTABLE R0 0 [1] ; GETVARARGS R1 2 ; SETLIST R0 R1 2 [1] ; RETURN R0 2
/// ```
#[test]
fn fixed_count_setlist_keeps_its_truncation() {
    let out = lift(
        vec![
            abc(OP_PREPVARARGS, 0, 0, 0),
            abc(OP_NEWTABLE, 0, 0, 0),
            1,
            abc(OP_GETVARARGS, 1, 2, 0),
            abc(OP_SETLIST, 0, 1, 2),
            1,
            abc(OP_RETURN, 0, 2, 0),
        ],
        0,
        Vec::new(),
    );
    let lines = code_lines(&out);
    assert!(
        lines.iter().any(|l| l == "return {(...)}"),
        "a 1-value SETLIST must build `{{(...)}}`:\n{}",
        out
    );
}

/// `local function j(...) return { n = 1, ... } end`
/// ```text
/// NEWTABLE R0 1 [0] ; LOADN R2 1 ; SETTABLEKS R2 R0 'n'
/// GETVARARGS R1 0 ; SETLIST R0 R1 0 [1] ; RETURN R0 2
/// ```
/// R2 still holds the `1` of `n = 1` when the multret SETLIST runs.
#[test]
fn multret_setlist_stops_at_the_varargs() {
    let out = lift(
        vec![
            abc(OP_PREPVARARGS, 0, 0, 0),
            abc(OP_NEWTABLE, 0, 1, 0),
            0,
            ad(OP_LOADN, 2, 1),
            abc(OP_SETTABLEKS, 2, 0, 0),
            0,
            abc(OP_GETVARARGS, 1, 0, 0),
            abc(OP_SETLIST, 0, 1, 0),
            1,
            abc(OP_RETURN, 0, 2, 0),
        ],
        0,
        vec![Constant::String("n".to_string())],
    );
    let flat = code_lines(&out).join(" ");
    assert!(flat.contains("n = 1"), "lost the named field:\n{}", out);
    assert!(flat.contains("..."), "lost the varargs:\n{}", out);
    assert!(
        !flat.contains("[1] =") && !flat.contains("[2] ="),
        "the stale register above the multret GETVARARGS leaked in, or the \
         varargs became a keyed (truncated) field:\n{}",
        out
    );
}

/// `local function k(fn, ...) fn(...) end` with a stale value parked above
/// the multret range (R3 = 7 from an earlier, unrelated store).
/// ```text
/// LOADN R3 7 ; MOVE R1 R0 ; GETVARARGS R2 0 ; CALL R1 0 1 ; RETURN R0 1
/// ```
#[test]
fn multret_call_stops_at_the_varargs() {
    let out = lift(
        vec![
            abc(OP_PREPVARARGS, 1, 0, 0),
            ad(OP_LOADN, 3, 7),
            abc(OP_MOVE, 1, 0, 0),
            abc(OP_GETVARARGS, 2, 0, 0),
            abc(OP_CALL, 1, 0, 1),
            abc(OP_RETURN, 0, 1, 0),
        ],
        1,
        Vec::new(),
    );
    let call = code_lines(&out)
        .into_iter()
        .find(|l| l.contains("..."))
        .unwrap_or_else(|| panic!("no call reading the varargs:\n{}", out));
    assert!(
        call.ends_with("(...)") && !call.contains("7"),
        "a multret CALL's args end at its GETVARARGS: `{}`\n{}",
        call,
        out
    );
}

/// `local function p(...) return {...} end` prints on one line.
#[test]
fn vararg_only_table_is_inline() {
    let out = lift(
        vec![
            abc(OP_PREPVARARGS, 0, 0, 0),
            abc(OP_NEWTABLE, 0, 0, 0),
            0,
            abc(OP_GETVARARGS, 1, 0, 0),
            abc(OP_SETLIST, 0, 1, 0),
            1,
            abc(OP_RETURN, 0, 2, 0),
        ],
        0,
        Vec::new(),
    );
    let lines = code_lines(&out);
    assert!(
        lines.iter().any(|l| l == "return {...}"),
        "`{{...}}` should be one line:\n{}",
        out
    );
}

/// The cosmetic strip must not touch a single-value position's meaning, and
/// must keep the paren where `...` cannot stand (a call's callee).
#[test]
fn single_value_positions_drop_the_redundant_paren() {
    // local x = ... ; return x + 1    (GETVARARGS R0 2 ; ADDK ; RETURN)
    // Using LOADN + MOVE keeps the test free of ADDK constant plumbing:
    // `fn((...), 5)` -> the vararg is NOT the last argument, so it is already
    // truncated and should print as a bare `...`.
    let out = lift(
        vec![
            abc(OP_PREPVARARGS, 1, 0, 0),
            abc(OP_MOVE, 1, 0, 0),
            abc(OP_GETVARARGS, 2, 2, 0),
            ad(OP_LOADN, 3, 5),
            abc(OP_CALL, 1, 3, 1),
            abc(OP_RETURN, 0, 1, 0),
        ],
        1,
        Vec::new(),
    );
    let call = code_lines(&out)
        .into_iter()
        .find(|l| l.contains("..."))
        .unwrap_or_else(|| panic!("no call reading the vararg:\n{}", out));
    assert!(
        call.ends_with("(..., 5)"),
        "a non-last vararg argument is already one value: `{}`\n{}",
        call,
        out
    );
}
