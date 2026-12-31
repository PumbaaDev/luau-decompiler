// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 PumbaaDev - https://github.com/PumbaaDev/luau-decompiler

//! p11_w26: a register whose declaring scope was structured away must get its
//! `local` back instead of being written as a global.
//!
//! Fixtures are the real captured scripts named in the p6 re-audit (v9
//! dialect, decoded by the bundled opmap DB exactly like the CLI):
//! * `p11w26_bolt_k2.luac` (svc_119_01182 / 02467): after
//!   `for k2, GetAttribute657 in ipairs(..)` closes, the register is reused for
//!   the bolt colour phase. Before: `k2 = 0` (a GLOBAL shared by every bolt,
//!   read by 8 closures). After: `local k2 = 0`.
//! * `p11w26_v3_temps.luac` (nil_0_00158): the temp register `v3` is reused
//!   in many arms (`v3 = math.rad(random4)`, `v3 = CFrame_32.Completed`):
//!   26 global writes before, one local per arm after.
//! * `p11w26_shop_v2v3.luac` (svc_17_00198): accidental globals `v2`/`v3` in
//!   the pet filter loops; the 64 REAL SETGLOBAL names (UpdatePriceFrame,
//!   updateAll, ...) must stay untouched by this pass.
//!
//! Red before the fix (and with `LUAU_NO_LOST_LOCAL_DECL=1`), green after.

const BOLT: &[u8] = include_bytes!("fixtures/p11w26_bolt_k2.luac");
const TEMPS: &[u8] = include_bytes!("fixtures/p11w26_v3_temps.luac");
const SHOP: &[u8] = include_bytes!("fixtures/p11w26_shop_v2v3.luac");

fn out(b: &[u8]) -> String {
    crate::decompile(b).expect("fixture decompiles")
}

/// Lines `<indent>name = ...` (a bare write, no `local`).
fn bare_writes(src: &str, name: &str) -> Vec<String> {
    let pre = format!("{} = ", name);
    src.lines()
        .filter(|l| l.trim_start().starts_with(&pre))
        .map(|l| l.trim().to_string())
        .collect()
}

/// Every bare write of `name` must lie inside the scope of a `local name`
/// (or `for name`) that is still open: indentation-based scope check that is
/// exact for the emitter's 4-space blocks.
/// Does this emitted line open a binding of `name` (`local a, name = ..`,
/// `local function name`, `for name = ..`, `for a, name in ..`)?
fn declares(t: &str, name: &str) -> bool {
    let ident = |s: &str| s.trim().trim_end_matches(',').to_string();
    if let Some(rest) = t.strip_prefix("local function ") {
        return rest.split('(').next().map(str::trim) == Some(name);
    }
    if let Some(rest) = t.strip_prefix("local ") {
        let names = rest.split('=').next().unwrap_or("");
        return names.split(',').any(|x| ident(x) == name);
    }
    if let Some(rest) = t.strip_prefix("for ") {
        let head = rest.split(" in ").next().unwrap_or("");
        let head = head.split('=').next().unwrap_or("");
        return head.split(',').any(|x| ident(x) == name);
    }
    false
}

fn unbound_writes(src: &str, name: &str) -> usize {
    let mut open: Vec<usize> = Vec::new(); // indents of open declarations
    let mut bad = 0;
    for l in src.lines() {
        let t = l.trim_start();
        if t.is_empty() {
            continue;
        }
        let ind = l.len() - t.len();
        // a line at indent <= a declaration's indent that is a block closer
        // (`end`, `else`, `elseif`, `until`) ends the declaring block when its
        // indent is LESS than the declaration's.
        open.retain(|&d| ind >= d);
        let is_decl = declares(t, name);
        if t.starts_with(&format!("{} = ", name)) && open.is_empty() {
            bad += 1;
        }
        if is_decl {
            if t.starts_with("for ") {
                open.push(ind + 4);
            } else {
                open.push(ind);
            }
        }
    }
    bad
}

#[test]
fn bolt_phase_k2_is_declared_at_its_write() {
    let o = out(BOLT);
    assert!(o.contains("local k2 = 0"), "no `local k2 = 0`");
    assert!(
        !bare_writes(&o, "k2").iter().any(|l| l == "k2 = 0"),
        "bare global `k2 = 0` still emitted"
    );
    assert_eq!(unbound_writes(&o, "k2"), 0, "a k2 write outside any k2 scope");
}

#[test]
fn reused_temp_v3_gets_one_local_per_arm() {
    let o = out(TEMPS);
    assert!(o.contains("local v3 = math.rad("), "no `local v3 = math.rad(`");
    assert_eq!(unbound_writes(&o, "v3"), 0, "a v3 write outside any v3 scope");
}

#[test]
fn shop_loop_temps_are_local_and_real_globals_untouched() {
    let o = out(SHOP);
    assert_eq!(unbound_writes(&o, "v2"), 0, "a v2 write outside any v2 scope");
    assert_eq!(unbound_writes(&o, "v3"), 0, "a v3 write outside any v3 scope");
    // Real SETGLOBAL names are never turned into `local X = ...`.
    for g in ["UpdatePriceFrame", "updateAll", "scrolling"] {
        assert!(!o.contains(&format!("local {} =", g)), "real global {} localised\n{o}", g);
    }
}
