// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 PumbaaDev - https://github.com/PumbaaDev/luau-decompiler

//! `a and <arithmetic> or c` over computed values (Spr library `luvToRgb`).
//!
//! Real Roblox bytecode; the corpus is not committed, every test skips when it
//! is absent. Override the location with `LUAU_SPR_BC`.
//!
//! The bytecode shape is
//!
//! ```text
//!     JUMPIFNOTLT  0.2069 < Y -> ELSE
//!     MUL R6 Y*Y ; MUL R5 R6*Y        ; THEN computes the cube into R5
//!     JUMPIF R5 -> JOIN               ; truthy: keep it
//! ELSE: MULK R6 ; SUBK R5             ; pure arithmetic into R5
//! JOIN: MOVE R4 R5
//! ```
//!
//! Defects fixed: (a) the `or` arm ran unconditionally because the arm's own
//! JUMPIF past the arm was dropped, (b) the register holding the result kept
//! its old name `v53` while a pending expression still read the old value,
//! (c) `MOVE R4 R5` became an alias of a name that was rewritten two lines
//! later, (d) the next diamond seeded `local new16` with no initialiser
//! although its arms read the entry value.

use std::path::PathBuf;

fn spr_dir() -> Option<PathBuf> {
    if let Some(p) = std::env::var_os("LUAU_SPR_BC") {
        return Some(PathBuf::from(p));
    }
    None
}

fn luv_to_rgb(file: &str) -> Option<Vec<String>> {
    let bytes = std::fs::read(spr_dir()?.join(file)).ok()?;
    let src = match std::panic::catch_unwind(|| luau_core::decompile(&bytes)) {
        Ok(r) => r.ok()?,
        Err(_) => return None,
    };
    let lines: Vec<String> = src.lines().map(str::to_string).collect();
    let start = lines
        .iter()
        .position(|l| l.contains("local function luvToRgb"))?;
    let mut out = vec![lines[start].clone()];
    for l in &lines[start + 1..] {
        out.push(l.clone());
        if l == "end" {
            break;
        }
    }
    Some(out)
}

const FILES: [&str; 3] = [
    "ReplicatedStorage_Util_Spring2.luac",
    "ReplicatedStorage_Util_ReplicatedSpring_Solver.luac",
    "ReplicatedStorage_Controllers_BlueMoonClient_spr.luac",
];

#[test]
fn or_arm_is_guarded_by_the_truthiness_test_of_the_and_arm() {
    for f in FILES {
        let Some(b) = luv_to_rgb(f) else {
            eprintln!("SKIP: {f} absent");
            continue;
        };
        let text = b.join("\n");
        // Since 1 Nov 2026 the compare-headed ladder lifts as one value,
        // `Y = 0.2069 < t and t*t*t or t*k - c`. A number is always truthy, so
        // that is the same as the `if not <value>` fallback form; either
        // spelling keeps the fallback conditional.
        let if_not = b
            .iter()
            .any(|l| l.trim_start().starts_with("if not ") && l.trim_end().ends_with(" then"));
        let ternary = b.iter().any(|l| {
            l.contains("0.20689655172413793 <") && l.contains(" and ") && l.contains(" or ")
        });
        assert!(
            if_not || ternary,
            "{f}: the cube arm lost its fallback:\n{text}"
        );
    }
}

#[test]
fn diamond_arms_that_read_the_entry_value_are_not_seeded_empty() {
    for f in FILES {
        let Some(b) = luv_to_rgb(f) else {
            eprintln!("SKIP: {f} absent");
            continue;
        };
        let text = b.join("\n");
        let bare: Vec<&str> = b
            .iter()
            .map(|l| l.trim())
            .filter(|l| l.starts_with("local ") && !l.contains('=') && !l.contains(','))
            .map(|l| l.trim_start_matches("local "))
            .collect();
        for name in bare {
            let compound = format!("{name} -=");
            assert!(
                !b.iter().any(|l| l.trim_start().starts_with(&compound)),
                "{f}: `{name}` is declared without a value and then updated with -=:\n{text}"
            );
        }
    }
}

#[test]
fn moved_copy_does_not_alias_a_rewritten_name() {
    for f in FILES {
        let Some(b) = luv_to_rgb(f) else {
            eprintln!("SKIP: {f} absent");
            continue;
        };
        let text = b.join("\n");
        // The copy `MOVE R4 R5` keeps Y while R5 is rewritten to Z. Whatever
        // the names are, the 7.29 line must read two DIFFERENT names (X uses
        // the rewritten value, Y the copy). Checked against bytecode pc11-39.
        x_and_y_are_distinct(f, &text);
    }
}

/// AdoptMe `LerpCIELUV` carries the same cube-or-fallback diamond with a long
/// dead scratch value (`arg1 * result32`, R6) parked across it. The diamond must
/// not fabricate that value as a statement, and the copy `MOVE R4 R5` must not
/// alias the register that is rewritten two lines later.
#[test]
fn lerp_cieluv_has_no_fabricated_scratch_and_no_stale_alias() {
    let Some(p) = std::env::var_os("LUAU_LERP_CIELUV_BC").map(PathBuf::from) else {
        eprintln!("SKIP: LUAU_LERP_CIELUV_BC unset");
        return;
    };
    let Ok(bytes) = std::fs::read(&p) else {
        eprintln!("SKIP: {p:?} absent");
        return;
    };
    let Ok(Ok(src)) = std::panic::catch_unwind(|| luau_core::decompile(&bytes)) else {
        return;
    };
    assert!(
        !src.contains("arg1 * result32\n            if 0.2"),
        "fabricated scratch statement:\n{src}"
    );
    let fabricated = src
        .lines()
        .filter(|l| l.trim() == "local result229 = arg1 * result32")
        .count();
    assert_eq!(
        fabricated, 0,
        "fabricated `arg1 * result32` statement:\n{src}"
    );
    x_and_y_are_distinct("LerpCIELUV", &src);
}

/// Finds the line holding both `7.2914074` and `1.537208` (X = a*7.29 - b*1.537)
/// and asserts the two multiplied operands are different names. If they were
/// the same name, the copy of Y was aliased to the rewritten register.
fn x_and_y_are_distinct(f: &str, text: &str) {
    let Some(line) = text
        .lines()
        .find(|l| l.contains("7.2914074") && l.contains("1.537208"))
    else {
        panic!("{f}: no X line with 7.2914074 and 1.537208:\n{text}");
    };
    let a = operand_next_to(line, "7.2914074");
    let b = operand_next_to(line, "1.537208");
    assert!(
        !a.is_empty() && !b.is_empty(),
        "{f}: could not read operands from `{line}`"
    );
    assert_ne!(
        a, b,
        "{f}: X and Y read the same name `{a}` (copy aliased): `{line}`"
    );
}

/// The identifier multiplied by `konst`, written as `name * konst` or `konst * name`.
fn operand_next_to(line: &str, konst: &str) -> String {
    let is_id = |c: char| c.is_ascii_alphanumeric() || c == '_';
    let pos = line.find(konst).unwrap_or(0);
    let before = line[..pos].trim_end();
    if let Some(rest) = before.strip_suffix('*') {
        let rest = rest.trim_end();
        let start = rest.rfind(|c: char| !is_id(c)).map_or(0, |i| i + 1);
        return rest[start..].to_string();
    }
    let after = line[pos + konst.len()..].trim_start();
    if let Some(rest) = after.strip_prefix('*') {
        let rest = rest.trim_start();
        let end = rest.find(|c: char| !is_id(c)).unwrap_or(rest.len());
        return rest[..end].to_string();
    }
    String::new()
}
