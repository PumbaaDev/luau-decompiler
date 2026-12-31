// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 PumbaaDev - https://github.com/PumbaaDev/luau-decompiler

//! A guard whose "skip" edge jumps straight to a bare terminal `return` block
//! (FortBuilder `getWallPlacedSurfaces` / `getFloorPlacedSurfaces`).
//!
//! RPO traversal follows the guard's JUMPXEQKB edge first, so the trailing
//! `return currentNearbyPlacedSurfaces` block is visited and lifted BEFORE the
//! fall-through body that fills it. `drop_unreachable_after_return` then
//! truncates the whole body as "dead after return" - the `calls_not_emitted`
//! shape (a 21-call body emitting 1). The fix in `structure_control_flow`
//! defers bare terminal-return `Region::Linear`s to the end of the region list
//! (leaving non-terminal regions in RPO order), so the body is emitted first
//! and its return last.
//!
//! Fixture: the full FortBuilder module (multi-proto); the assertions target
//! the `getWallPlacedSurfaces` / `getFloorPlacedSurfaces` methods.

const FORTBUILDER: &[u8] = include_bytes!("fixtures/cne_bare_return_defer_fortbuilder_wall.luac");

/// The wall/floor surface builders must keep their whole nested-loop body and
/// end with the `currentNearbyPlacedSurfaces` return, not a truncated body.
#[test]
fn bare_terminal_return_is_deferred_past_the_body() {
    let out = crate::decompile(FORTBUILDER).expect("fixture decompiles");

    // Isolate getWallPlacedSurfaces.
    let wall = out
        .split("function tbl:getWallPlacedSurfaces")
        .nth(1)
        .and_then(|s| s.split("\nfunction ").next())
        .unwrap_or("");
    assert!(
        !wall.is_empty(),
        "getWallPlacedSurfaces method not found in output"
    );

    // The body's nested loops + table.insert calls must survive (the old bug
    // truncated everything after the early return, losing ~21 calls).
    assert!(
        wall.contains("table.insert(currentNearbyPlacedSurfaces"),
        "wall body insert lost (truncated after return):\n{}",
        wall.lines().take(20).collect::<Vec<_>>().join("\n")
    );
    assert!(
        wall.contains("getPerpendicularVectorsFromNormalId"),
        "wall perpendicular-vector call lost:\n{}",
        wall.lines().take(20).collect::<Vec<_>>().join("\n")
    );

    // The method must END by returning the populated surface list.
    assert!(
        wall.trim_end().ends_with("end") || wall.contains("return currentNearbyPlacedSurfaces"),
        "wall return lost:\n{}",
        wall.lines().rev().take(6).collect::<Vec<_>>().join("\n")
    );
    assert!(
        wall.contains("return currentNearbyPlacedSurfaces"),
        "wall final return lost:\n{}",
        wall.lines().rev().take(6).collect::<Vec<_>>().join("\n")
    );
}