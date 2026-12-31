// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 PumbaaDev - https://github.com/PumbaaDev/luau-decompiler

//! p7_w17: a function stored with `SETGLOBAL` must stay a GLOBAL when another
//! proto reads it with `GETGLOBAL`.
//!
//! Bytecode shape (PS99 1166_BreakableFrontend, main proto 120 insn 878-880):
//!
//! ```text
//! DUPCLOSURE R82 K186 ; proto(26)
//! CAPTURE val 42
//! SETGLOBAL  R82 ; "getBreakable"
//! ```
//!
//! and the callers (`updateBreakable`, `createBreakable`, ...) read it with
//! `GETGLOBAL "getBreakable"`. The lifter emitted `local function getBreakable`
//! at the definition site, so every caller emitted earlier in the file read a
//! global that was never set (52 functions, 14 nil-call sites in that file).
//! Emitting a global assignment keeps the forward references resolvable.

use crate::decompiler::{decompile_proto, DecompileContext};
use crate::parser::types::{Chunk, Constant, Proto};

const OP_LOADN: u8 = 4;
const OP_GETGLOBAL: u8 = 7;
const OP_SETGLOBAL: u8 = 8;
const OP_GETUPVAL: u8 = 9;
const OP_NEWCLOSURE: u8 = 19;
const OP_CALL: u8 = 21;
const OP_RETURN: u8 = 22;
const OP_DUPCLOSURE: u8 = 82;
const OP_CAPTURE: u8 = 70;

fn insn_abc(op: u8, a: u8, b: u8, c: u8) -> u32 {
    (op as u32) | ((a as u32) << 8) | ((b as u32) << 16) | ((c as u32) << 24)
}

fn insn_ad(op: u8, a: u8, d: i16) -> u32 {
    (op as u32) | ((a as u32) << 8) | ((d as u16 as u32) << 16)
}

fn proto(code: Vec<u32>, constants: Vec<Constant>) -> Proto {
    Proto {
        max_stack_size: 8,
        num_params: 0,
        num_upvalues: 0,
        is_vararg: false,
        flags: 0,
        typeinfo: None,
        code,
        constants,
        child_protos: Vec::new(),
        line_defined: 1,
        debug_name: None,
        line_info: None,
        debug_info: None,
    }
}

fn s(x: &str) -> Constant {
    Constant::String(x.to_string())
}

/// proto 1 = `caller`: `helper()` through GETGLOBAL. proto 2 = `helper`.
fn callee_protos(caller_reads: &str) -> Vec<Proto> {
    let caller = proto(
        vec![
            insn_abc(OP_GETGLOBAL, 0, 0, 0),
            0, // AUX -> K[0]
            insn_abc(OP_CALL, 0, 1, 1),
            insn_abc(OP_RETURN, 0, 1, 0),
        ],
        vec![s(caller_reads)],
    );
    // The real file's protos carry their debug name, which is what names the
    // closure's register (and so the `local function`) at the definition site.
    let mut helper = proto(vec![insn_abc(OP_RETURN, 0, 1, 0)], vec![]);
    helper.debug_name = Some("helper".to_string());
    vec![caller, helper]
}

fn decompile(main: Proto, mut rest: Vec<Proto>) -> String {
    let mut protos = vec![main];
    protos.append(&mut rest);
    let c = Chunk {
        version: 6,
        types_version: 0,
        strings: vec![],
        protos,
        main_proto: 0,
    };
    let mut ctx = DecompileContext::new(&c);
    decompile_proto(&mut ctx, &c.protos[0], 0, 0)
}

/// NEWCLOSURE form. `caller` (proto 1) is defined first and calls `helper`,
/// which main only defines afterwards (proto 2, SETGLOBAL "helper"). Whatever
/// shape the output takes, `helper` must not be a `local function` declared
/// after its caller, and the SETGLOBAL must not collapse into a self-assign.
#[test]
fn newclosure_setglobal_read_elsewhere_is_not_a_local_function() {
    let main = proto(
        vec![
            insn_abc(OP_NEWCLOSURE, 0, 0, 0), // D=0 -> proto 1 (caller)
            insn_ad(OP_NEWCLOSURE, 1, 1),     // D=1 -> proto 2 (helper)
            insn_abc(OP_SETGLOBAL, 1, 0, 0),
            0, // AUX -> K[0] = "helper"
            insn_abc(OP_RETURN, 0, 1, 0),
        ],
        vec![s("helper")],
    );
    let out = decompile(main, callee_protos("helper"));
    assert!(
        !out.contains("local function helper"),
        "helper must not be a local function:\n{out}"
    );
    assert!(
        out.contains("helper = function"),
        "helper must be assigned:\n{out}"
    );
    assert!(!out.contains("helper = helper"), "self-assignment:\n{out}");
}

/// DUPCLOSURE form (the shape in the PS99 file): K[0] = closure(proto 2).
#[test]
fn dupclosure_setglobal_read_elsewhere_stays_global() {
    let main = proto(
        vec![
            insn_abc(OP_NEWCLOSURE, 0, 0, 0), // caller
            insn_ad(OP_DUPCLOSURE, 1, 1),     // K[1] = Closure(2)
            insn_abc(OP_SETGLOBAL, 1, 0, 0),
            0, // AUX -> K[0] = "helper"
            insn_abc(OP_RETURN, 0, 1, 0),
        ],
        vec![s("helper"), Constant::Closure(2)],
    );
    let out = decompile(main, callee_protos("helper"));
    assert!(
        !out.contains("local function helper"),
        "helper is read as a global by `caller`, so it must not become a local:\n{out}"
    );
    assert!(
        out.contains("helper = function"),
        "helper must be a global assignment:\n{out}"
    );
}

/// The real shape: the closure captures a main-proto local by value
/// (`CAPTURE val R0`, as `getBreakable` captures `tbl2`) and the helper reads
/// its upvalue.
#[test]
fn dupclosure_with_capture_setglobal_read_elsewhere_stays_global() {
    let main = proto(
        vec![
            insn_ad(OP_LOADN, 0, 7),
            insn_abc(OP_NEWCLOSURE, 1, 0, 0), // caller (proto 1)
            insn_ad(OP_DUPCLOSURE, 2, 1),     // K[1] = Closure(2)
            insn_abc(OP_CAPTURE, 0, 0, 0),    // capture val R0
            insn_abc(OP_SETGLOBAL, 2, 0, 0),
            0, // AUX -> K[0] = "helper"
            insn_abc(OP_RETURN, 0, 1, 0),
        ],
        vec![s("helper"), Constant::Closure(2)],
    );
    let mut protos = callee_protos("helper");
    protos[1] = {
        let mut h = proto(
            vec![insn_abc(OP_GETUPVAL, 0, 0, 0), insn_abc(OP_RETURN, 0, 2, 0)],
            vec![],
        );
        h.num_upvalues = 1;
        h.debug_name = Some("helper".to_string());
        h
    };
    let out = decompile(main, protos);
    assert!(
        !out.contains("local function helper"),
        "helper is read as a global by `caller`, so it must not become a local:\n{out}"
    );
    assert!(
        out.contains("helper = function"),
        "helper must be a global assignment:\n{out}"
    );
}

/// Nothing else reads the global: the old local-function output is unchanged.
#[test]
fn setglobal_function_with_no_outside_reader_is_unchanged() {
    let main = proto(
        vec![
            insn_abc(OP_NEWCLOSURE, 0, 0, 0), // caller, reads "other"
            insn_ad(OP_DUPCLOSURE, 1, 1),
            insn_abc(OP_SETGLOBAL, 1, 0, 0),
            0, // "helper"
            insn_abc(OP_RETURN, 0, 1, 0),
        ],
        vec![s("helper"), Constant::Closure(2)],
    );
    let out = decompile(main, callee_protos("other"));
    assert!(
        !out.contains("helper = function"),
        "no proto reads `helper`, so no global assignment is needed:\n{out}"
    );
}
