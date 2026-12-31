// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 PumbaaDev - https://github.com/PumbaaDev/luau-decompiler

//! `calls_not_emitted` fixes of 2026-10-29.

/// AdoptMe `MoneyTreeUseHelper.render`: a `repeat` whose if/elseif/else arms
/// each JUMP to a mid-body tail (`task.wait(3)` and the exit tests). Per-block
/// lifting read every arm JUMP as `continue`, so the arms (six calls) and the
/// tail vanished.
const MONEY: &[u8] = include_bytes!("fixtures/calls1029_while_true_join_tail_moneytree.luac");

#[test]
fn while_true_arms_joining_a_mid_body_tail_keep_their_calls() {
    let out = crate::decompile(MONEY).expect("fixture decompiles");
    assert!(!out.contains("call recovery:"), "calls still lost:\n{out}");
    let start = out
        .find("local function fn()")
        .expect("loop function present");
    let body = &out[start..];
    assert_eq!(
        body.matches("set_model_transparency(").count(),
        6,
        "arm calls lost:\n{out}"
    );
    assert!(body.contains("task.wait(3)"), "tail wait lost:\n{out}");
    assert!(
        !body.contains("continue"),
        "arm JUMPs still read as continue:\n{out}"
    );
}

/// BloxFruits `AnimateEntrance`: an inlined boolean helper
/// (`a and f(b) and not c`) feeding `if not ok then return end` compiles to
/// `LOADB true; JUMP; LOADB false; JUMPIF R +1; RETURN`. The calls inside the
/// chain made it an impure value join, so the test read as the proto's final
/// return and the rest of each touch handler (about 20 calls each) was dropped.
const ENTRANCE: &[u8] =
    include_bytes!("fixtures/calls1029_inlined_bool_guard_animateentrance.luac");

/// Runs the decompile on a 64 MB thread. The recursion over this fixture needs
/// more than the 2 MB default test-thread stack (it passes at 4 MB and above, in
/// about 0.4 s). Test-harness workaround only: the CLI runs on the main thread and
/// has the same exposure. See the R435 ledger entry.
fn decompile_on_big_stack(bytes: &'static [u8]) -> String {
    std::thread::Builder::new()
        .stack_size(64 * 1024 * 1024)
        .spawn(move || crate::decompile(bytes).expect("fixture decompiles"))
        .expect("spawn big-stack thread")
        .join()
        .expect("decompile thread finished")
}

#[test]
fn inlined_boolean_guard_becomes_return_guards_and_keeps_the_body() {
    let out = decompile_on_big_stack(ENTRANCE);
    // Was "9 protos stay short; never more". Since 16 Dec 2026 NO proto is
    // short: every call the bytecode holds is emitted. The bytecode has exactly
    // 10 `NAMECALL AddTag` (`disassemble --opmap --opmap-db`), so the handler
    // count is pinned exactly: fewer is a lost body, more is a duplicate.
    assert!(
        !out.contains("-- call recovery:"),
        "a proto emits fewer calls than its bytecode:\n{out}"
    );
    assert_eq!(
        out.matches("AddTag(LocalPlayer, \"Teleporting\")").count(),
        10,
        "handler body lost or duplicated:\n{out}"
    );
    // The Busy7/Value4 guard proto also has a non-return boolean use, so it is
    // gated back to its old shape; the thread is checked by the short count above.
}
