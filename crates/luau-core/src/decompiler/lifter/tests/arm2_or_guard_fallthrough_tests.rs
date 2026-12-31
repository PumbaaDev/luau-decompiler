// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 PumbaaDev - https://github.com/PumbaaDev/luau-decompiler

//! `dropped_arm_value`: `if not a or not a:IsA(T) then <body> end` where the
//! body does NOT return and falls into the continuation.
//!
//! BloxFruits SafeHumanoidAddAccessory: `JUMPIFNOT R -> body`, `R:IsA(..)`,
//! `JUMPIF -> past body`, `error(..)`. The or-guard structurer only took bodies
//! whose every exit returns; this one falls into the code after it, so the
//! plain if/else fallback made `if self.Parent then <IsA parked dead> end`
//! followed by an UNCONDITIONAL `error(..)`.

const SAFE_HUMANOID: &[u8] = include_bytes!("fixtures/arm2_safehumanoid.luac");

#[test]
fn error_guard_keeps_both_terms_and_stays_conditional() {
    let out = crate::decompile(SAFE_HUMANOID).expect("fixture decompiles");
    let start = out
        .find("local function SafeHumanoidAddAccessory")
        .expect("function present");
    let body = &out[start..];
    let body = &body[..body.find("local import2").expect("tail present")];
    assert!(
        body.contains("if not self.Parent or not self.Parent:IsA(\"Model\") then"),
        "both guard terms must survive:\n{body}"
    );
    assert!(
        body.contains("then\n        error("),
        "error must be inside the guard:\n{body}"
    );
    assert!(
        !body.contains("local isType"),
        "IsA parked as a dead local:\n{body}"
    );
}

const SCORES_DUELERS: &[u8] = include_bytes!("fixtures/arm2_scores_duelers.luac");

/// `a and a.B and a.B.C[1] and (v or "")` compiles to JUMPIFNOTs that all land
/// on the same join as a lone `LOADK ""`. That body only selects a value, so it
/// is not an or-guard body: the guards must stay around the field reads.
///
/// Since 1 Nov 2026 the whole select lifts as one short-circuit value. Checked
/// by hand against the bytecode: JUMPIFNOT at pc 25/29/36 all land on pc 52
/// `LOADK R1 ""`, pc 51 is `JUMPIF R1 -> 53`, so R1 is exactly
/// `arg2 and arg2.ClientFighter and arg2.ClientFighter.Items[1] and V or ""`,
/// and `and` still guards every field read. The old nested-if form (and the
/// control build) also printed a junk `ClientFighter = ClientFighter3`.
#[test]
fn value_select_body_is_not_an_or_guard() {
    let out = crate::decompile(SCORES_DUELERS).expect("fixture decompiles");
    let start = out
        .find("local function update_score")
        .expect("function present");
    let body = &out[start..];
    let body = &body[..body.find("local v13").expect("tail present")];
    assert!(
        body.contains(
            "arg2 and arg2.ClientFighter and arg2.ClientFighter.Items[1] and ItemLibrary.ViewModels[arg2.ClientFighter.Items[1].Name].EliminationFeedImage or \"\""
        ),
        "every field read must stay guarded by the and-chain:\n{body}"
    );
    assert!(
        !body.contains("ClientFighter = ClientFighter"),
        "junk re-store:\n{body}"
    );
}
