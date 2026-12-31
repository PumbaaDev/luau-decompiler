// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 PumbaaDev - https://github.com/PumbaaDev/luau-decompiler

//! A stranded `if a or b or c:IsA("T") then <body> return end` guard must be
//! lifted with its body.
//!
//! The if/else structurer visits blocks in reverse postorder and used to emit
//! such a body AFTER the continuation's trailing return, where dead-code
//! elimination silently deleted it (calls vanished, `calls_not_emitted`). The
//! OR-guard detector declined three shapes: an entry block with several
//! predecessors (a `for` loop body head), a link holding one call (`IsA`), and
//! a body with an inner short-circuit. A call link must fold into the `or`
//! operand rather than split the chain, which would lift the body twice and
//! duplicate its calls.
//!
//! Real Roblox bytecode (the ni_bc_2026-10-25 corpus). No game bytecode is
//! committed; each test skips when its file is absent. Override the directory
//! with `LUAU_NI_BC_DIR`.

use luau_core::{decompile_with_options, DecompileOptions, V10PlusMode};
use std::path::PathBuf;

const RECOVERY_MARKER: &str = "call recovery:";

fn decompile_corpus_file(name: &str) -> Option<String> {
    let dir = std::env::var_os("LUAU_NI_BC_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|| {
            PathBuf::from("LOCAL_CORPUS_UNSET")
        });
    let bytes = std::fs::read(dir.join(name)).ok()?;
    let opts = DecompileOptions {
        v10plus: V10PlusMode::DetectorFallback,
        ..Default::default()
    };
    Some(decompile_with_options(&bytes, &opts).expect("decompile"))
}

fn assert_no_dropped_calls(src: &str, what: &str) {
    assert!(
        !src.contains(RECOVERY_MARKER),
        "{what}: calls were dropped from the output"
    );
}

#[test]
fn tiers_for_loop_guard_keeps_its_body() {
    let Some(src) = decompile_corpus_file("ReplicatedStorage.Shared.Modules.Tiers__49b6cbdf.luac")
    else {
        eprintln!("SKIP: bytecode absent");
        return;
    };
    assert_no_dropped_calls(&src, "Tiers");
}

#[test]
fn duration_inner_short_circuit_guard_keeps_its_body() {
    let Some(src) =
        decompile_corpus_file("ReplicatedStorage.CmdrClient.Types.Duration__fb6bbecc.luac")
    else {
        eprintln!("SKIP: bytecode absent");
        return;
    };
    assert_no_dropped_calls(&src, "Duration");
    assert!(
        src.contains("MakeFuzzyFinder(\"\")"),
        "guard body call missing"
    );
}

#[test]
fn coral_spot_call_link_guard_folds_into_condition() {
    let Some(src) = decompile_corpus_file(
        "Players.PLAYER.PlayerScripts.Client.Components._mediumModel.Com_CoralSpot__72dec5c8.luac",
    ) else {
        eprintln!("SKIP: bytecode absent");
        return;
    };
    assert_no_dropped_calls(&src, "CoralSpot");
    // Name-agnostic since 1 Nov 2026: the stage lookup now gets its own local
    // (`ModelName2`, the `folder and folder:FindFirstChild(stage)` value); the
    // fold this test guards is unchanged.
    assert!(
        ["ModelName", "ModelName2"]
            .iter()
            .any(|n| src.contains(&format!("not {n} or not {n}:IsA(\"PVInstance\")"))),
        "IsA link was not folded into the or-chain"
    );
}

#[test]
fn call_link_guard_does_not_duplicate_the_body() {
    let Some(src) =
        decompile_corpus_file("ReplicatedStorage.Shared.Librairies.CollectFlight__5e89aa4a.luac")
    else {
        eprintln!("SKIP: bytecode absent");
        return;
    };
    // Splitting the chain at the IsA link lifted the guard body twice
    // (onCancel/onFinish callbacks and Disconnect repeated).
    assert_eq!(
        src.matches("tbl3.onCancel(").count(),
        1,
        "onCancel call duplicated"
    );
    assert_eq!(
        src.matches("tbl3.onFinish(").count(),
        3,
        "onFinish call duplicated"
    );
}

/// `local ok = a and a:IsA("X") and a.Value` feeds an OR guard whose entry is a
/// value JOIN (several predecessors, not a loop head). The lifter has no value
/// for the joined register there, so the guard condition read `not nil`, was
/// constant true, and the guard body (`return arg2`) swallowed the whole loop
/// that follows (SAE EnchantedPond overWater). Only a `for` loop body head may
/// be an OR-guard entry with several predecessors.
#[test]
fn value_join_entry_guard_does_not_swallow_the_continuation() {
    let dir = std::env::var_os("LUAU_SAE_BC_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|| {
            PathBuf::from("LOCAL_CORPUS_UNSET")
        });
    let Ok(bytes) = std::fs::read(
        dir.join("ReplicatedStorage.Client.ShrineFusionSequences.EnchantedPond__1a41592a.luac"),
    ) else {
        eprintln!("SKIP: bytecode absent");
        return;
    };
    let opts = DecompileOptions {
        v10plus: V10PlusMode::DetectorFallback,
        ..Default::default()
    };
    let src = decompile_with_options(&bytes, &opts).expect("decompile");
    let start = src
        .find("local function overWater")
        .expect("overWater present");
    let body = &src[start..];
    let end = body.find("\nend\n").expect("overWater end");
    let body = &body[..end];
    for needle in ["math.max", "Magnitude", "table.insert(", "return tbl"] {
        assert!(body.contains(needle), "overWater lost `{needle}`:\n{body}");
    }
}

/// SAE AssetBillboardController. This test used to require the dead store
/// `local v2 = self.TargetVisible and 1 or 0` in `stepEntryFade`, kept only so
/// the Heartbeat closure's unbound `v2` read had a declaration. The bytecode
/// (proto 24 pc 31-41, v14 map) shows that read is the HumanoidRootPart value
/// `R2 = R3 ~= nil and R3:IsA("BasePart") and R3 or nil`, which is now lifted,
/// so no `v2` is needed anywhere (1 Nov 2026). What must hold: the hrp value
/// is kept and read by the range test and the else arm, `stepEntryFade` keeps
/// its ternary (bytecode pc 0-5, read at pc 8/13/20/32), and no `v2` leaks.
#[test]
fn dead_parked_ternary_keeps_its_store_across_an_if() {
    let dir = std::env::var_os("LUAU_SAE_BC_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|| {
            PathBuf::from("LOCAL_CORPUS_UNSET")
        });
    let Ok(bytes) = std::fs::read(dir.join(
        "ReplicatedStorage.Controllers.Game.Plots.ActiveAssetsController.AssetBillboardController__dfcf50e2.luac",
    )) else {
        eprintln!("SKIP: bytecode absent");
        return;
    };
    let opts = DecompileOptions {
        v10plus: V10PlusMode::DetectorFallback,
        ..Default::default()
    };
    let src = decompile_with_options(&bytes, &opts).expect("decompile");
    assert!(
        src.contains("self.TargetVisible and 1 or 0"),
        "stepEntryFade ternary dropped:\n{src}"
    );
    let hrp_line = src
        .lines()
        .find(|l| l.contains(":IsA(\"BasePart\") and ") && l.trim_end().ends_with(" or nil"))
        .unwrap_or_else(|| panic!("hrp value lost:\n{src}"));
    // The value is written back into the `Character` register (bytecode pc 39
    // `MOVE R2 R3`, pc 41 `LOADNIL R2`, R2 = LocalPlayer.Character from pc 22),
    // so the source reassigned that local: `Character = ... or nil` is exact
    // (checked by hand, 1 Nov 2026). Accept a plain assignment or a `local`.
    let hrp_trim = hrp_line.trim();
    let hrp = hrp_trim
        .strip_prefix("local ")
        .unwrap_or(hrp_trim)
        .split(" = ")
        .next()
        .filter(|n| n.chars().all(|c| c.is_alphanumeric() || c == '_'))
        .unwrap_or_else(|| panic!("hrp value not a named variable: {hrp_line}"));
    assert!(
        src.contains(&format!("or {hrp} == nil then")),
        "range test lost hrp:\n{src}"
    );
    assert!(
        src.contains(&format!(" - {hrp}.Position")),
        "else arm lost hrp:\n{src}"
    );
    assert!(
        !src.split(|c: char| !(c.is_alphanumeric() || c == '_'))
            .any(|w| w == "v2"),
        "unbound v2 leaked:\n{src}"
    );
}
