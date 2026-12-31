// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 PumbaaDev - https://github.com/PumbaaDev/luau-decompiler

//! p9_w21: lost by-value / by-reference CAPTURE (p6 verifier family A).
//!
//! Both tests are red with `LUAU_NO_CAPTURE_FIX=1` and green without it:
//!
//! ```sh
//! LUAU_NO_CAPTURE_FIX=1 cargo test -p luau-core --lib capture_fidelity_w21   # 2 failed
//! cargo test -p luau-core --lib capture_fidelity_w21                          # 2 passed
//! ```
//!
//! The kill-switch is read from the process environment, so it is never
//! toggled inside a test (tests run in parallel).

use crate::decompiler::{decompile_proto, DecompileContext};
use crate::parser::types::{Chunk, Constant, Proto};

// Canonical Luau opcode bytes (identity opmap, Chunk.version = 6).
const OP_LOADNIL: u8 = 2;
const OP_LOADN: u8 = 4;
const OP_MOVE: u8 = 6;
const OP_GETUPVAL: u8 = 9;
const OP_SETUPVAL: u8 = 10;
const OP_CLOSEUPVALS: u8 = 11;
const OP_GETIMPORT: u8 = 12;
const OP_NEWCLOSURE: u8 = 19;
const OP_NAMECALL: u8 = 20;
const OP_CALL: u8 = 21;
const OP_RETURN: u8 = 22;
const OP_ADDK: u8 = 39;
const OP_CAPTURE: u8 = 70;

fn insn_ad(op: u8, a: u8, d: i16) -> u32 {
    (op as u32) | ((a as u32) << 8) | ((d as u16 as u32) << 16)
}

fn insn_abc(op: u8, a: u8, b: u8, c: u8) -> u32 {
    (op as u32) | ((a as u32) << 8) | ((b as u32) << 16) | ((c as u32) << 24)
}

fn pack_import(ids: &[u32]) -> u32 {
    let mut v = ((ids.len() as u32) & 0x3) << 30;
    if let Some(&id) = ids.first() {
        v |= (id & 0x3FF) << 20;
    }
    v
}

fn proto(
    code: Vec<u32>,
    constants: Vec<Constant>,
    num_params: u8,
    num_upvalues: u8,
    children: Vec<u32>,
    name: &str,
) -> Proto {
    Proto {
        max_stack_size: 16,
        num_params,
        num_upvalues,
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

fn lift(chunk: &Chunk) -> String {
    let mut ctx = DecompileContext::new(chunk);
    decompile_proto(&mut ctx, &chunk.protos[chunk.main_proto as usize], chunk.main_proto as usize, 0)
}

/// The stale-token guard (ldv2_livefix live_after_capacity proto 8,
/// svc_119_01764 bindSlotFolders):
///
/// ```lua
/// local counter = 0
/// return function()
///     counter += 1
///     local token = counter          -- GETUPVAL R0 U0
///     return function()              -- CAPTURE val R0 ; CAPTURE upval U0
///         return token, counter
///     end
/// end
/// ```
///
/// Without the snapshot local the child returned `counter, counter`.
#[test]
fn capture_fidelity_w21_val_capture_of_upvalue_keeps_its_snapshot() {
    let main = proto(
        vec![
            insn_ad(OP_LOADN, 0, 0),
            insn_ad(OP_NEWCLOSURE, 1, 0),
            insn_abc(OP_CAPTURE, 1, 0, 0),
            insn_abc(OP_RETURN, 1, 2, 0),
        ],
        Vec::new(),
        0,
        0,
        vec![1],
        "main",
    );
    let bump = proto(
        vec![
            insn_abc(OP_GETUPVAL, 0, 0, 0),
            insn_abc(OP_ADDK, 0, 0, 0),
            insn_abc(OP_SETUPVAL, 0, 0, 0),
            insn_abc(OP_GETUPVAL, 0, 0, 0),
            insn_ad(OP_NEWCLOSURE, 1, 0),
            insn_abc(OP_CAPTURE, 0, 0, 0),
            insn_abc(OP_CAPTURE, 2, 0, 0),
            insn_abc(OP_RETURN, 1, 2, 0),
        ],
        vec![Constant::Number(1.0)],
        0,
        1,
        vec![2],
        "bump",
    );
    let child = proto(
        vec![
            insn_abc(OP_GETUPVAL, 0, 0, 0),
            insn_abc(OP_GETUPVAL, 1, 1, 0),
            insn_abc(OP_RETURN, 0, 3, 0),
        ],
        Vec::new(),
        0,
        2,
        Vec::new(),
        "child",
    );
    let chunk = Chunk {
        version: 6,
        types_version: 0,
        strings: Vec::new(),
        protos: vec![main, bump, child],
        main_proto: 0,
    };
    let out = lift(&chunk);

    // The child's `return a, b`: the two returned names must differ.
    let ret = out
        .lines()
        .map(str::trim)
        .filter(|l| l.starts_with("return ") && l.contains(','))
        .last()
        .unwrap_or_else(|| panic!("no `return a, b` in the child:\n{out}"));
    let names: Vec<&str> = ret["return ".len()..].split(',').map(str::trim).collect();
    assert_eq!(names.len(), 2, "child return shape:\n{out}");
    assert_ne!(
        names[0], names[1],
        "a by-value capture of an upvalue must keep its snapshot, not alias the \
         live upvalue (self-compare `x == x`):\n{out}"
    );
    // And the snapshot is declared in `bump` from the live upvalue.
    let decl = format!("local {} = {}", names[0], names[1]);
    assert!(
        out.lines().any(|l| l.trim() == decl),
        "expected the snapshot declaration `{decl}`:\n{out}"
    );
}

/// The connection idiom with the closure BEFORE the store (svc_119_01764
/// watchSlotValue, insn 30-53):
///
/// ```text
///  0: LOADNIL     R1                  ; local conn
///  1: MOVE        R4 R0               ; signal
///  2: NEWCLOSURE  R5 P0
///  3: CAPTURE     ref 1               ; child: conn:Disconnect()
///  4: NAMECALL    R3 R4 "Connect"     ; AUX
///  6: CALL        R3 args=2 results=1
///  7: MOVE        R1 R3               ; conn = <Connect result>  <- must survive
///  8: GETIMPORT   R2 print            ; AUX
/// 10: MOVE        R3 R1
/// 11: CALL        R2 args=1 results=0 ; print(conn)
/// 12: CLOSEUPVALS R1
/// 13: RETURN
/// ```
///
/// The single-use inliner saw one plain read (`print(conn)`), did not look at
/// the closure before the store, and deleted `conn = ...`.
#[test]
fn capture_fidelity_w21_ref_capture_store_before_closure_read_survives() {
    let import_val = pack_import(&[2]);
    let parent = proto(
        vec![
            insn_abc(OP_LOADNIL, 1, 0, 0),
            insn_abc(OP_MOVE, 4, 0, 0),
            insn_ad(OP_NEWCLOSURE, 5, 0),
            insn_abc(OP_CAPTURE, 1, 1, 0),
            insn_abc(OP_NAMECALL, 3, 4, 0),
            1u32, // AUX: K1 "Connect"
            insn_abc(OP_CALL, 3, 3, 2),
            insn_abc(OP_MOVE, 1, 3, 0),
            insn_ad(OP_GETIMPORT, 2, 0),
            import_val, // AUX
            insn_abc(OP_MOVE, 3, 1, 0),
            insn_abc(OP_CALL, 2, 2, 1),
            insn_abc(OP_CLOSEUPVALS, 1, 0, 0),
            insn_abc(OP_RETURN, 0, 1, 0),
        ],
        vec![
            Constant::Import(import_val),
            Constant::String("Connect".to_string()),
            Constant::String("print".to_string()),
        ],
        1,
        0,
        vec![1],
        "watch",
    );
    let child = proto(
        vec![
            insn_abc(OP_GETUPVAL, 0, 0, 0),
            insn_abc(OP_NAMECALL, 0, 0, 0),
            0u32, // AUX: K0 "Disconnect"
            insn_abc(OP_CALL, 0, 1, 1),
            insn_abc(OP_RETURN, 0, 1, 0),
        ],
        vec![Constant::String("Disconnect".to_string())],
        0,
        1,
        Vec::new(),
        "onParent",
    );
    let chunk = Chunk {
        version: 6,
        types_version: 0,
        strings: vec!["Connect".to_string(), "print".to_string(), "Disconnect".to_string()],
        protos: vec![parent, child],
        main_proto: 0,
    };
    let out = lift(&chunk);

    let conn = out
        .lines()
        .map(str::trim)
        .find_map(|l| l.strip_suffix(":Disconnect()").map(str::to_string))
        .unwrap_or_else(|| panic!("no `<conn>:Disconnect()` in the closure:\n{out}"));
    let prefix = format!("{conn} = ");
    assert!(
        out.lines().map(str::trim).any(|l| l.starts_with(&prefix) && l != format!("{conn} = nil")),
        "the Connect result must be stored into the by-ref captured `{conn}`; \
         without it the closure's `{conn}:Disconnect()` runs on nil:\n{out}"
    );
}
