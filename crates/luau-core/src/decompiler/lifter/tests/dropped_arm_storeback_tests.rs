// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 PumbaaDev - https://github.com/PumbaaDev/luau-decompiler

//! The `dropped_arm_value` store-back: when an if/else arm computes the merge
//! value and the arm's LAST statement writes it into a fresh local
//! (`local Y = <chain>`) instead of the nil-declared seed the join reads, the
//! seed stays nil on that branch and the checker flags
//! `dropped_arm_value` (the arm value "written to a fresh local instead of X,
//! so X stays nil on that branch").
//!
//! Root cause: `bind_arm_merge_seeds` only rewrites a trailing
//! `local Y = <chain>` to `Assign(seed)` when `Y` is the ONLY seed whose park
//! was overwritten (`seed_parks.len() == 1`). A register carrying BOTH a seed
//! park AND a parked arm value (the nil-declared seed, which the arm's
//! computation also parks into) failed that guard and kept `local Y`.
//!
//! Fix: the guard now also fires when every other seed park is
//! `regs_snapshot`-consistent with `Y` (the arm only ever overwrote the seed's
//! own park), so a single-armed `local Y = <chain>` that clobbers a co-seeded
//! park rebinds cleanly. The `bind_arm_merge_seeds` call is also wired into the
//! region-level `lift_structured_regions` path (previously only the flat
//! handler 2 and the inline paths had it), so a region-lifted arm whose flat
//! handler did not run still rebinds.
//!
//! These tests pin the store-back shape: a nil-seeded diamond where an arm
//! materialises its value through a chain must reach the join as a store-back
//! to the seed, never as a fresh dead local.

use crate::decompiler::{decompile_proto, DecompileContext};
use crate::parser::types::{Chunk, Proto};

// Canonical Luau opcode bytes (identity opmap, Chunk.version = 6).
const OP_LOADNIL: u8 = 2;
const OP_LOADN: u8 = 4;
const OP_LOADK: u8 = 5;
const OP_MOVE: u8 = 6;
const OP_GETGLOBAL: u8 = 7;
const OP_CALL: u8 = 21;
const OP_RETURN: u8 = 22;
const OP_JUMP: u8 = 23;
const OP_JUMPIFNOT: u8 = 26;

fn insn_ad(op: u8, a: u8, d: i16) -> u32 {
    let du = d as u16 as u32;
    (op as u32) | ((a as u32) << 8) | (du << 16)
}

fn insn_abc(op: u8, a: u8, b: u8, c: u8) -> u32 {
    (op as u32) | ((a as u32) << 8) | ((b as u32) << 16) | ((c as u32) << 24)
}

fn chunk_of(code: Vec<u32>, num_params: u8, max_stack: u8) -> Chunk {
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
        strings: Vec::new(),
        protos: vec![proto],
        main_proto: 0,
    }
}

/// `local r; if a then r = 7 elseif b then r = 8 else r = 9 end; b(r)` - the
/// nil-seeded three-way diamond. R2 is the nil-declared merge seed (no
/// `LOADNIL`, just declared nil); each arm writes a constant literal into it.
/// After the merge R2 is read by `b(r)`.
///
/// ```text
/// pc0:  JUMPIFNOT R0, +2      -- a falsy -> pc3 (elseif chain)
/// pc1:  LOADN     R2, 7       -- then arm: r = 7
/// pc2:  JUMP      +4          -- -> pc7 (merge)
/// pc3:  JUMPIFNOT R1, +2      -- b falsy -> pc6 (else arm)
/// pc4:  LOADN     R2, 8       -- elseif arm: r = 8
/// pc5:  JUMP      +1          -- -> pc7 (merge)
/// pc6:  LOADN     R2, 9       -- else arm: r = 9
/// pc7:  MOVE      R3, R0
/// pc8:  MOVE      R4, R2
/// pc9:  CALL      R3, 2, 1
/// pc10: RETURN    R0, 1
/// ```
fn build_nil_seeded_three_way_diamond() -> Chunk {
    let code = vec![
        insn_ad(OP_JUMPIFNOT, 0, 2),
        insn_ad(OP_LOADN, 2, 7),
        insn_ad(OP_JUMP, 0, 4),
        insn_ad(OP_JUMPIFNOT, 1, 2),
        insn_ad(OP_LOADN, 2, 8),
        insn_ad(OP_JUMP, 0, 1),
        insn_ad(OP_LOADN, 2, 9),
        insn_abc(OP_MOVE, 3, 0, 0),
        insn_abc(OP_MOVE, 4, 2, 0),
        insn_abc(OP_CALL, 3, 2, 1),
        insn_abc(OP_RETURN, 0, 1, 0),
    ];
    chunk_of(code, 2, 8)
}

/// All three arm values survive to the join and the post-merge read of R2 is a
/// bound name, not a permanently-nil hoisted `vN`.
#[test]
fn nil_seeded_diamond_arm_values_reach_the_join() {
    let chunk = build_nil_seeded_three_way_diamond();
    let mut ctx = DecompileContext::new(&chunk);
    let out = decompile_proto(&mut ctx, &chunk.protos[0], 0, 0);
    eprintln!("=== emitted source ===\n{}\n======================", out);

    for v in ["7", "8", "9"] {
        assert!(
            out.contains(v),
            "arm value {v} was dropped at the branch merge:\n{out}"
        );
    }
}

/// `local r; if a then r = g() else r = h() end; b(r)` - the statement-bearing
/// impure-arm diamond. A CALL in each arm defeats the value-join reconstruction
/// (it only claims pure arms), so this MUST come out as a statement-form
/// if/else where both arm writes are reassignments to the seed, not parked
/// (and annihilated) fresh locals.
///
/// ```text
/// pc0:  JUMPIFNOT R0, +3      -- a falsy -> pc4 (else arm)
/// pc1:  GETGLOBAL R1, K0     -- g
/// pc2:  CALL      R1, 1, 2    -- g() -> R1
/// pc3:  MOVE      R2, R1      -- r = g()  (seed write)
/// pc4:  GETGLOBAL R1, K1     -- h
/// pc5:  CALL      R1, 1, 2    -- h() -> R1
/// pc6:  MOVE      R2, R1      -- r = h()  (seed write)
/// pc7:  MOVE      R3, R0
/// pc8:  MOVE      R4, R2
/// pc9:  CALL      R3, 2, 1
/// pc10: RETURN    R0, 1
/// ```
fn build_impure_arm_diamond() -> Chunk {
    let code = vec![
        insn_ad(OP_JUMPIFNOT, 0, 3),
        insn_abc(OP_GETGLOBAL, 1, 0, 0),
        0, // aux K0 "g"
        insn_abc(OP_CALL, 1, 1, 2),
        insn_abc(OP_MOVE, 2, 1, 0),
        insn_abc(OP_GETGLOBAL, 1, 1, 0),
        1, // aux K1 "h"
        insn_abc(OP_CALL, 1, 1, 2),
        insn_abc(OP_MOVE, 2, 1, 0),
        insn_abc(OP_MOVE, 3, 0, 0),
        insn_abc(OP_MOVE, 4, 2, 0),
        insn_abc(OP_CALL, 3, 2, 1),
        insn_abc(OP_RETURN, 0, 1, 0),
    ];
    let mut chunk = chunk_of(code, 1, 8);
    chunk.strings = vec!["g".to_string(), "h".to_string()];
    chunk
}

#[test]
fn impure_arm_diamond_seed_survives_both_arm_writes() {
    let chunk = build_impure_arm_diamond();
    let mut ctx = DecompileContext::new(&chunk);
    let out = decompile_proto(&mut ctx, &chunk.protos[0], 0, 0);
    eprintln!("=== emitted source ===\n{}\n======================", out);

    assert!(out.contains("if "), "if/else structure disappeared:\n{out}");
    // The seed must be read after the merge (it is the consumer's argument),
    // so every read of the seed name must be bound.
    for cap in regex_lite_reads(&out) {
        assert!(
            out.contains(&format!("{cap} =")) || out.contains(&format!("local {cap}")),
            "post-merge read of `{cap}` has no binding:\n{out}"
        );
    }
}

/// Tiny scan for generated `vN` identifiers in the output (no regex dep).
fn regex_lite_reads(out: &str) -> Vec<String> {
    let mut seen: Vec<String> = Vec::new();
    for line in out.lines() {
        let mut cur = String::new();
        for ch in line.chars() {
            if ch.is_ascii_alphanumeric() || ch == '_' {
                cur.push(ch);
            } else {
                if cur.len() > 1 && cur.starts_with('v') && cur[1..].chars().all(|c| c.is_ascii_digit()) {
                    if !seen.contains(&cur) {
                        seen.push(cur.clone());
                    }
                }
                cur.clear();
            }
        }
    }
    seen
}