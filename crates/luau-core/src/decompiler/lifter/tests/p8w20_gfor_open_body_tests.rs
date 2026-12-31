// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 PumbaaDev - https://github.com/PumbaaDev/luau-decompiler

//! p8_w20: a generic-for inside the arm of an open conditional was left to the
//! flat lift (p7_w18 `gfor_open_outer`). When the loop body holds a branch, the
//! structurer cuts the flat span at it, so the loop's header and `end` are never
//! emitted and its loop variables are read but never bound (`requirements[v14]`
//! after a bare `local v14`: 8 `declared_never_assigned` rows on the p8 gate).
//!
//! The fixtures are the real RIVALS scripts the gate flagged.

use crate::analysis::structuring::generic_for_end_within;
use crate::decompiler::semantic_check::{check, header_proto_count, Severity};

const RIVALS_00338: &[u8] = include_bytes!("fixtures/p8w20_rivals_00338.luac");
const RIVALS_02354: &[u8] = include_bytes!("fixtures/p8w20_rivals_02354.luac");
const RIVALS_00397: &[u8] = include_bytes!("fixtures/p8w20_rivals_00397.luac");

fn never_assigned(out: &str) -> Vec<String> {
    check(out, header_proto_count(out))
        .into_iter()
        .filter(|f| f.severity == Severity::Wrong && f.check == "declared_never_assigned")
        .map(|f| f.detail)
        .collect()
}

/// RIVALS 00338 `codes` refresh: `if typeof(v.requirements) == "table" then
/// for k2, v2 in v.requirements do ... end end`. The loop body opens with an
/// `tbl11[k] ~= nil and ...` and/or join (JUMPXEQKNIL at pc 88).
#[test]
fn rivals_00338_requirements_loop_keeps_its_header_and_bindings() {
    let out = crate::decompile(RIVALS_00338).expect("fixture decompiles");
    assert!(
        !out.contains("requirements[v14]"),
        "the requirements loop lost its header; its key is an unbound `v14`"
    );
    assert!(
        out.contains("in v.requirements do"),
        "the `for .. in v.requirements do` header was dropped"
    );
    let bad = never_assigned(&out);
    assert!(bad.is_empty(), "declared_never_assigned: {bad:?}");
}

/// RIVALS 02354: the same loss on a smaller script (`Rod[v18]`).
#[test]
fn rivals_02354_loop_variable_is_bound() {
    let out = crate::decompile(RIVALS_02354).expect("fixture decompiles");
    let bad = never_assigned(&out);
    assert!(bad.is_empty(), "declared_never_assigned: {bad:?}\n{out}");
}

/// RIVALS 00397 `Cancel`: `if a ~= nil or b:FindFirstChild(..) then for k, v in
/// pairs(..) do .. end end`. The p7_w18 open-outer path got this right; the
/// loop must stay INSIDE the or-chain's arm (the first p8_w20 attempt pulled it
/// out, so the loop ran unconditionally).
#[test]
fn rivals_00397_loop_stays_inside_its_or_chain_arm() {
    let out = crate::decompile(RIVALS_00397).expect("fixture decompiles");
    let head = "if skill_stand_still ~= nil or HumanoidRootPart:FindFirstChild(\"skill_look_at\") then\n";
    let at = out.find(head).expect("the or-chain guard is present");
    let after = out[at + head.len()..].trim_start();
    assert!(
        after.starts_with("for k, v in pairs(HumanoidRootPart:GetChildren()) do"),
        "the loop left its arm:\n{}",
        &out[at..(at + 400).min(out.len())]
    );
}

fn insn_ad(op: u8, a: u8, d: i16) -> u32 {
    (op as u32) | ((a as u32) << 8) | ((d as u16 as u32) << 16)
}

const OP_LOADNIL: u8 = 2;
const OP_JUMPIFNOT: u8 = 26;
const OP_FORGPREP: u8 = 58;
const OP_FORGLOOP: u8 = 59;

/// `FORGPREP` at pc 1, body pc 2, `FORGLOOP` (+aux) at pc 3: the loop ends at 5.
#[test]
fn loop_end_skips_the_back_edge_and_its_aux_word() {
    let code = vec![
        insn_ad(OP_LOADNIL, 0, 0),
        insn_ad(OP_FORGPREP, 0, 1),
        insn_ad(OP_LOADNIL, 5, 0),
        insn_ad(OP_FORGLOOP, 0, -2),
        2,
    ];
    assert_eq!(generic_for_end_within(&code, 1, 5), Some(5));
}

/// A body branch must not matter (that is the whole point: the old scan
/// walked into the body and cut the span at the branch), but a loop that
/// does not fit inside the body bound is not stepped over.
#[test]
fn loop_end_ignores_body_branches_but_respects_the_bound() {
    let code = vec![
        insn_ad(OP_LOADNIL, 0, 0),
        insn_ad(OP_FORGPREP, 0, 2),
        insn_ad(OP_JUMPIFNOT, 5, 1),
        insn_ad(OP_LOADNIL, 6, 0),
        insn_ad(OP_FORGLOOP, 0, -3),
        2,
    ];
    assert_eq!(generic_for_end_within(&code, 1, 6), Some(6));
    assert_eq!(generic_for_end_within(&code, 1, 5), None);
}
