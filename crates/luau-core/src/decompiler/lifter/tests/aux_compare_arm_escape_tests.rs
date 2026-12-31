// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 PumbaaDev - https://github.com/PumbaaDev/luau-decompiler

//! RIVALS `placeReady` (corpus_bench 01927.luac, proto 20) shape:
//!
//! ```luau
//! local left, right, top, bottom = 0, 0, 0, 0
//! if s ~= nil then
//!     left = 0.5 + ...; right = 0.5 + ...; top = 0.5 + ...; bottom = 0.5 + ...
//! end
//! for _, e in ready do
//!     local on = e.Page == page and left < x and x < right and top < y and y < bottom
//! end
//! ```
//!
//! `x < right` compiles to `JUMPIFNOTLT Rx >= Rright`, so `right`'s only read
//! after the join sits in the AUX word. `reg_used_in_range` scanned A/B/C only,
//! the branch-escape gate rejected `right` as "not used after merge", its
//! `LOADN 0` stayed an inlinable literal, the arm write became a fresh in-arm
//! local (later dropped by `drop_unused_init_locals`) and the loop read an
//! unbound `v<reg>` - `declared_never_assigned` in the RIVALS gate.
//!
//! Fixture: `fixtures/aux_compare_arm_escape_place_ready.lua`, compiled with the
//! v6 `luau-compile --binary -O1 -g1`.

const PLACE_READY: &[u8] = include_bytes!("fixtures/aux_compare_arm_escape_place_ready.luac");

fn decompiled() -> String {
    crate::decompile(PLACE_READY).expect("fixture decompiles")
}

#[test]
fn all_four_bounds_keep_their_zero_init() {
    let out = decompiled();
    let zero_inits = out
        .lines()
        .filter(|l| {
            let t = l.trim();
            t.starts_with("local ") && t.ends_with(" = 0") && !t.contains(',')
        })
        .count();
    assert_eq!(zero_inits, 4, "expected 4 `local <bound> = 0` inits:\n{out}");
}

#[test]
fn all_four_arm_writes_survive_and_target_the_outer_locals() {
    let out = decompiled();
    let arm_writes: Vec<&str> = out
        .lines()
        .map(str::trim)
        .filter(|t| t.contains("= 0.5 + "))
        .collect();
    assert_eq!(arm_writes.len(), 4, "expected 4 `= 0.5 + ...` arm writes:\n{out}");
    assert!(
        arm_writes.iter().all(|t| !t.starts_with("local ")),
        "an arm write was bound to a fresh in-arm local instead of the outer bound:\n{out}"
    );
}

#[test]
fn loop_compare_reads_only_declared_bounds() {
    let out = decompiled();
    // The four bound names are the four `local <name> = 0` inits; every
    // `< name` operand in the loop's and-chain must be one of them.
    let bounds: Vec<String> = out
        .lines()
        .map(str::trim)
        .filter(|t| t.starts_with("local ") && t.ends_with(" = 0") && !t.contains(','))
        .map(|t| t["local ".len()..t.len() - " = 0".len()].to_string())
        .collect();
    let chain = out
        .lines()
        .find(|l| l.contains(".Page ==") && l.contains(" and "))
        .unwrap_or_else(|| panic!("loop and-chain not found:\n{out}"));
    for part in chain.split(" < ").skip(1) {
        let rhs: String = part
            .chars()
            .take_while(|c| c.is_alphanumeric() || *c == '_')
            .collect();
        let is_field_read = part[rhs.len()..].starts_with('.');
        if is_field_read {
            continue;
        }
        assert!(
            bounds.contains(&rhs),
            "loop compares against `{rhs}`, which is not one of the bounds {bounds:?}:\n{out}"
        );
    }
}
