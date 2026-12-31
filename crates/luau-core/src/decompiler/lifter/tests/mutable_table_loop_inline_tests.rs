// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 PumbaaDev - https://github.com/PumbaaDev/luau-decompiler

//! p4_w5: a mutable `{}` built OUTSIDE a loop must never be inlined INTO the
//! loop body.
//!
//! Live repro: PS99 `9324_Exclusive_Shop` proto 2 (v14, exact DB opmap):
//!
//! ```text
//!   0: NEWTABLE        R0 array=0 hash=0
//!   2: GETIMPORT       R1 ipairs
//!   4: GETUPVAL        R2 U0
//!   5: GETTABLEKS      R2 R2."animations"
//!   7: GETTABLEKS      R2 R2."fadeFrames"
//!   9: CALL            R1 args=1 results=3
//!  11: FORGPREP_INEXT  R1 -> 20
//!  12: GETTABLEKS      R8 R5."iconThumbnail"
//!  14: FASTCALL2       table.insert R0 R8
//!  16: MOVE            R7 R0
//!  17: GETIMPORT       R6 table.insert
//!  19: CALL            R6 args=2 results=0
//!  20: FORGLOOP        R1 -> 12
//!  22: RETURN          (B=1: zero values)
//! ```
//!
//! ONE table, created once, filled on every iteration. The decompiler printed
//! `table.insert({}, v.iconThumbnail)` inside the loop: a fresh table per
//! iteration, every insert thrown away. The `local t = {}` was bound at
//! NEWTABLE and then folded into its single textual use by a single-use
//! inliner that did not see that the use sits inside a loop the definition
//! is outside of. (The proto returns nothing and has no other read of R0,
//! so there is no post-loop consumer in the bytecode to restore.)

use crate::decompiler::{decompile_proto, DecompileContext};
use crate::parser::types::{Chunk, Constant, Proto};

const OP_LOADNIL: u8 = 2;
const OP_MOVE: u8 = 6;
const OP_GETUPVAL: u8 = 9;
const OP_SETUPVAL: u8 = 10;
const OP_GETIMPORT: u8 = 12;
const OP_GETTABLEKS: u8 = 15;
const OP_JUMPIFNOT: u8 = 26;
const OP_NAMECALL: u8 = 20;
const OP_CALL: u8 = 21;
const OP_RETURN: u8 = 22;
const OP_NEWTABLE: u8 = 53;
const OP_FORGLOOP: u8 = 59;
const OP_FORGPREP_INEXT: u8 = 60;

fn insn_ad(op: u8, a: u8, d: i16) -> u32 {
    let du = d as u16 as u32;
    (op as u32) | ((a as u32) << 8) | (du << 16)
}

fn insn_abc(op: u8, a: u8, b: u8, c: u8) -> u32 {
    (op as u32) | ((a as u32) << 8) | ((b as u32) << 16) | ((c as u32) << 24)
}

// K0 "ipairs", K1 import(ipairs), K2 "iconThumbnail", K3 "table",
// K4 "insert", K5 import(table.insert), K6 "PreloadAsync".
const IMPORT_IPAIRS: u32 = 1 << 30;
const IMPORT_TABLE_INSERT: u32 = (2 << 30) | (3 << 20) | (4 << 10);

fn constants() -> Vec<Constant> {
    vec![
        Constant::String("ipairs".to_string()),
        Constant::Import(IMPORT_IPAIRS),
        Constant::String("iconThumbnail".to_string()),
        Constant::String("table".to_string()),
        Constant::String("insert".to_string()),
        Constant::Import(IMPORT_TABLE_INSERT),
        Constant::String("PreloadAsync".to_string()),
    ]
}

/// `function(list) local t = {} for _, v in ipairs(list) do
/// table.insert(t, v.iconThumbnail) end <tail> end`
///
/// `prefix` instructions are placed before the NEWTABLE (to move it off the
/// proto-start fast path); `tail` replaces the plain `RETURN`.
fn chunk(prefix: Vec<u32>, tail: Vec<u32>) -> Chunk {
    let mut code = prefix;
    code.extend([
        insn_abc(OP_NEWTABLE, 1, 0, 0),
        0,
        insn_ad(OP_GETIMPORT, 2, 1),
        IMPORT_IPAIRS,
        insn_abc(OP_MOVE, 3, 0, 0),
        insn_abc(OP_CALL, 2, 2, 4),
        insn_ad(OP_FORGPREP_INEXT, 2, 6),
        insn_abc(OP_GETTABLEKS, 9, 6, 0),
        2,
        insn_abc(OP_MOVE, 8, 1, 0),
        insn_ad(OP_GETIMPORT, 7, 5),
        IMPORT_TABLE_INSERT,
        insn_abc(OP_CALL, 7, 3, 1),
        insn_ad(OP_FORGLOOP, 2, -7),
        2 | 0x8000_0000,
    ]);
    code.extend(tail);
    let proto = Proto {
        max_stack_size: 12,
        num_params: 1,
        num_upvalues: 0,
        is_vararg: false,
        flags: 0,
        typeinfo: None,
        code,
        constants: constants(),
        child_protos: Vec::new(),
        line_defined: 1,
        debug_name: Some("collect".to_string()),
        line_info: None,
        debug_info: None,
    };
    Chunk {
        version: 6,
        types_version: 0,
        strings: vec![
            "ipairs".to_string(),
            "iconThumbnail".to_string(),
            "table".to_string(),
            "insert".to_string(),
            "PreloadAsync".to_string(),
        ],
        protos: vec![proto],
        main_proto: 0,
    }
}

fn plain_return() -> Vec<u32> {
    vec![insn_abc(OP_RETURN, 0, 1, 0)]
}

fn decompile(chunk: &Chunk) -> String {
    let mut ctx = DecompileContext::new(chunk);
    decompile_proto(&mut ctx, &chunk.protos[0], 0, 0)
}

fn assert_table_bound_outside_loop(out: &str) {
    assert!(
        !out.contains("table.insert({}"),
        "the loop-filled table was inlined per iteration:\n{out}"
    );
    assert_eq!(
        out.matches('{').count(),
        1,
        "exactly one NEWTABLE exists, so exactly one constructor may print:\n{out}"
    );
    let ctor = out
        .find("= {}")
        .expect("the table must be bound to a local");
    let for_at = out.find("for ").expect("the loop must survive");
    assert!(
        ctor < for_at,
        "the `local t = {{}}` must precede the loop that fills it:\n{out}"
    );
    assert!(
        out.contains("table.insert("),
        "the insert call must survive:\n{out}"
    );
}

/// The cited live shape: NEWTABLE is the proto's first instruction.
#[test]
fn proto_start_table_filled_in_loop_is_not_inlined_into_the_body() {
    let out = decompile(&chunk(Vec::new(), plain_return()));
    assert_table_bound_outside_loop(&out);
}

/// Same loop, NEWTABLE off the proto-start fast path (the pending-table path).
#[test]
fn mid_proto_table_filled_in_loop_is_not_inlined_into_the_body() {
    let prefix = vec![
        insn_abc(OP_LOADNIL, 10, 0, 0),
        insn_abc(OP_LOADNIL, 11, 0, 0),
    ];
    let out = decompile(&chunk(prefix, plain_return()));
    assert_table_bound_outside_loop(&out);
}

/// Guard: with a post-loop consumer (`list:PreloadAsync(t)`), the table is
/// read twice and must stay one bound local read by both the loop and the
/// consumer.
#[test]
fn table_filled_in_loop_then_consumed_after_it_keeps_both_reads() {
    let tail = vec![
        insn_abc(OP_NAMECALL, 2, 0, 0),
        6,
        insn_abc(OP_MOVE, 4, 1, 0),
        insn_abc(OP_CALL, 2, 3, 1),
        insn_abc(OP_RETURN, 0, 1, 0),
    ];
    let out = decompile(&chunk(Vec::new(), tail));
    assert_table_bound_outside_loop(&out);
    assert!(
        out.contains(":PreloadAsync("),
        "the post-loop consumer must survive:\n{out}"
    );
}

/// The loop sits inside an `if`: `local t = {} ; if list then for .. do
/// table.insert(t, ..) end end`. `read_is_inside_loop` answers "not in a
/// loop" for an `if` reader, so the identity guard must search through it.
#[test]
fn table_filled_in_loop_nested_in_an_if_is_not_inlined_into_the_body() {
    let code = vec![
        insn_abc(OP_NEWTABLE, 1, 0, 0),
        0,
        insn_ad(OP_JUMPIFNOT, 0, 13), // -> RETURN at pc 16
        insn_ad(OP_GETIMPORT, 2, 1),
        IMPORT_IPAIRS,
        insn_abc(OP_MOVE, 3, 0, 0),
        insn_abc(OP_CALL, 2, 2, 4),
        insn_ad(OP_FORGPREP_INEXT, 2, 6),
        insn_abc(OP_GETTABLEKS, 9, 6, 0),
        2,
        insn_abc(OP_MOVE, 8, 1, 0),
        insn_ad(OP_GETIMPORT, 7, 5),
        IMPORT_TABLE_INSERT,
        insn_abc(OP_CALL, 7, 3, 1),
        insn_ad(OP_FORGLOOP, 2, -7),
        2 | 0x8000_0000,
        insn_abc(OP_RETURN, 0, 1, 0),
    ];
    let mut c = chunk(Vec::new(), plain_return());
    c.protos[0].code = code;
    let out = decompile(&c);
    assert_table_bound_outside_loop(&out);
    assert!(out.contains("if "), "the guard must survive:\n{out}");
}

/// The other half of the rule: a mid-proto table read twice in straight-line
/// code (`list:PreloadAsync(t) ; list:PreloadAsync(t)`) is ONE object and
/// must print one constructor bound to a local.
#[test]
fn table_read_twice_in_straight_line_is_bound_once() {
    let code = vec![
        insn_abc(OP_LOADNIL, 10, 0, 0),
        insn_abc(OP_LOADNIL, 11, 0, 0),
        insn_abc(OP_NEWTABLE, 1, 0, 0),
        0,
        insn_abc(OP_NAMECALL, 2, 0, 0),
        6,
        insn_abc(OP_MOVE, 4, 1, 0),
        insn_abc(OP_CALL, 2, 3, 1),
        insn_abc(OP_NAMECALL, 2, 0, 0),
        6,
        insn_abc(OP_MOVE, 4, 1, 0),
        insn_abc(OP_CALL, 2, 3, 1),
        insn_abc(OP_RETURN, 0, 1, 0),
    ];
    let mut c = chunk(Vec::new(), plain_return());
    c.protos[0].code = code;
    let out = decompile(&c);
    assert_eq!(
        out.matches('{').count(),
        1,
        "one NEWTABLE, one constructor:\n{out}"
    );
    assert_eq!(
        out.matches(":PreloadAsync(").count(),
        2,
        "both calls survive:\n{out}"
    );
    assert!(
        out.contains("= {}"),
        "the table must be bound to a local:\n{out}"
    );
}

/// Negative control: a table read ONCE, outside any loop, still inlines
/// (`list:PreloadAsync({})`) - the guard must not bind every literal.
#[test]
fn single_use_table_outside_a_loop_still_inlines() {
    let code = vec![
        insn_abc(OP_LOADNIL, 10, 0, 0),
        insn_abc(OP_LOADNIL, 11, 0, 0),
        insn_abc(OP_NEWTABLE, 1, 0, 0),
        0,
        insn_abc(OP_NAMECALL, 2, 0, 0),
        6,
        insn_abc(OP_MOVE, 4, 1, 0),
        insn_abc(OP_CALL, 2, 3, 1),
        insn_abc(OP_RETURN, 0, 1, 0),
    ];
    let mut c = chunk(Vec::new(), plain_return());
    c.protos[0].code = code;
    let out = decompile(&c);
    assert!(
        out.contains(":PreloadAsync({})"),
        "a one-shot literal stays inline:\n{out}"
    );
}

/// The "across multiple uses" half, live in jsdotlua SchedulerProfiling
/// (2753915549 `00889`, PS99 misc copy): the event-log resize
///
/// ```text
///  31: NEWTABLE  R1
///  33: GETUPVAL  R4 U0
///  36: MOVE      R3 R1          -- table.insert(newLog, oldLog)
///  37: GETIMPORT R2 table.insert
///  39: CALL      R2 args=2 results=0
///  40: SETUPVAL  R1 U5          -- eventLogBuffer = newLog
///  41: SETUPVAL  R1 U0          -- eventLog = newLog
/// ```
///
/// ONE table, handed out three times. `table_needs_binding` did not count
/// SETUPVAL as a hand-out, so the pending literal was cloned at every store:
/// `table.insert({}, v8) ; v7 = {} ; v8 = {}` - both upvalues ended up with
/// fresh EMPTY tables instead of the filled one.
#[test]
fn table_stored_into_upvalues_after_a_fill_is_one_bound_table() {
    let code = vec![
        insn_abc(OP_LOADNIL, 10, 0, 0),
        insn_abc(OP_LOADNIL, 11, 0, 0),
        insn_abc(OP_NEWTABLE, 1, 0, 0),
        0,
        insn_abc(OP_GETUPVAL, 4, 0, 0),
        insn_abc(OP_MOVE, 3, 1, 0),
        insn_ad(OP_GETIMPORT, 2, 5),
        IMPORT_TABLE_INSERT,
        insn_abc(OP_CALL, 2, 3, 1),
        insn_abc(OP_SETUPVAL, 1, 1, 0),
        insn_abc(OP_SETUPVAL, 1, 0, 0),
        insn_abc(OP_RETURN, 0, 1, 0),
    ];
    let mut c = chunk(Vec::new(), plain_return());
    c.protos[0].code = code;
    c.protos[0].num_upvalues = 2;
    c.protos[0].debug_info = Some(crate::parser::types::DebugInfo {
        locals: vec![],
        upvalue_names: vec!["eventLog".to_string(), "eventLogBuffer".to_string()],
    });
    let out = decompile(&c);
    assert!(
        !out.contains("table.insert({}"),
        "the filled table was replaced by a throwaway:\n{out}"
    );
    assert!(
        out.contains("eventLogBuffer = ") && out.contains("eventLog = "),
        "both upvalue stores must survive:\n{out}"
    );
    assert_eq!(
        out.matches('{').count(),
        1,
        "one NEWTABLE, one constructor (every store must see the filled table):\n{out}"
    );
}

/// Same store shape with STRIPPED upvalue names (normal for Roblox bytecode).
/// The SETUPVAL name backscan must not adopt the lifter-minted `tbl` name for
/// the upvalue: that rewrote both stores to `tbl = tbl` and dropped them.
#[test]
fn table_stored_into_unnamed_upvalues_keeps_both_stores() {
    let code = vec![
        insn_abc(OP_LOADNIL, 10, 0, 0),
        insn_abc(OP_LOADNIL, 11, 0, 0),
        insn_abc(OP_NEWTABLE, 1, 0, 0),
        0,
        insn_abc(OP_GETUPVAL, 4, 0, 0),
        insn_abc(OP_MOVE, 3, 1, 0),
        insn_ad(OP_GETIMPORT, 2, 5),
        IMPORT_TABLE_INSERT,
        insn_abc(OP_CALL, 2, 3, 1),
        insn_abc(OP_SETUPVAL, 1, 1, 0),
        insn_abc(OP_SETUPVAL, 1, 0, 0),
        insn_abc(OP_RETURN, 0, 1, 0),
    ];
    let mut c = chunk(Vec::new(), plain_return());
    c.protos[0].code = code;
    c.protos[0].num_upvalues = 2;
    let out = decompile(&c);
    assert_eq!(out.matches('{').count(), 1, "one NEWTABLE, one constructor:\n{out}");
    assert!(!out.contains("table.insert({}"), "fill went into a throwaway:\n{out}");
    assert!(
        out.contains("upval_1 = ") && out.contains("upval_0 = "),
        "both upvalue stores must survive:\n{out}"
    );
}
