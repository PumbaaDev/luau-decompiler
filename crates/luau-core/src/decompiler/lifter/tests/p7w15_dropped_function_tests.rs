// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 PumbaaDev - https://github.com/PumbaaDev/luau-decompiler

//! p7_w15 (17 Dec 2026): WHOLE FUNCTIONS DROPPED WITH NO MARKER (p6 family L).
//!
//! Fixture: the live v14 capture `96342491571673/svc_120_00750` (FuseMachine
//! controller). Proto 55 is a `Touched` handler laid out as
//!
//! ```text
//!   22: JUMPIFNOT R2 -> 118          if idx then        (118 = the bare final RETURN)
//!   ...
//!   62: JUMPIF    R5 -> 69               if not ok then
//!   63..68: if s then s:Destroy() end; RETURN     return end
//!   69: GETIMPORT task.spawn; 71: DUPCLOSURE K16 = proto 54 (PlaySound Deposit)
//!   ...  VFX.emit(Vfx.emitfuse); play("Insert"); if s then .. end; v64()
//!  118: RETURN
//! ```
//!
//! The guard at pc 62 was refused by the open-outer rule because pc 22 jumps
//! past it, and the flat lift stopped at the arm's RETURN: pcs 69..117 were
//! never lifted, so proto 54 (the task.spawn closure) was never emitted at all
//! and the handler ended `snapshot:Destroy() return` unconditionally. pc 22's
//! target is the function's own bare exit, not an else arm, so it does not
//! keep the span open. Kill switch: `LUAU_NO_GUARD_OPEN_EXIT`.

const FUSE: &[u8] = include_bytes!("fixtures/p7w15_fuse_machine_svc_120_00750.luac");

fn dec() -> String {
    crate::decompile(FUSE).expect("fixture decompiles")
}

/// The success path after the `InvokeServer` guard is emitted.
#[test]
fn guard_inside_if_to_final_return_keeps_its_tail() {
    let out = dec();
    assert!(
        out.contains(".emitfuse)"),
        "VFX.emit(Vfx.emitfuse) after the guard was dropped"
    );
    assert!(
        out.contains("(\"Insert\")"),
        "play(\"Insert\") after the guard was dropped"
    );
    assert!(
        out.contains("task.delay(0.1, "),
        "task.delay after the guard was dropped"
    );
}

/// Proto 54 (`task.spawn(function() Sound:PlaySound(...Deposit) end)`) lives
/// only in that tail; it must be emitted as a function body.
#[test]
fn closure_created_after_the_guard_is_emitted() {
    let out = dec();
    let deposit = out
        .lines()
        .filter(|l| l.contains(":PlaySound(") && l.contains(".Deposit)"))
        .count();
    assert_eq!(deposit, 1, "proto 54 body (PlaySound .. Deposit) not emitted once");
    assert!(
        !out.contains("-- dropped functions:"),
        "header still reports a dropped function"
    );
}

/// The guard is a real guard: `if not <ok> then .. return end`, and the
/// `InvokeServer` result is kept in a local, not discarded.
#[test]
fn invoke_result_feeds_the_guard() {
    let out = dec();
    let invoke = out
        .lines()
        .find(|l| l.contains("Remotes.Delivery:InvokeServer("))
        .expect("InvokeServer call emitted");
    assert!(
        invoke.trim_start().starts_with("local "),
        "InvokeServer result discarded: {invoke}"
    );
}
