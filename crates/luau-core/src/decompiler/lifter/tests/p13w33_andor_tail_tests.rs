// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 PumbaaDev - https://github.com/PumbaaDev/luau-decompiler

//! p13_w33: ldv2_andor branch-termination + alias-snapshot family, plus the
//! `decl_sink` spin that kept both fixtures from decompiling at all.
//!
//! * decl_sink leapfrog: two hoisted names whose first mention is the same
//!   statement (`local a, b` .. `setup()` .. `use(a, b)`). Form 2 put
//!   `local a` and `local b` in front of `use`; the walk then reached
//!   `local a`, saw `local b` between it and its first mention, moved it below
//!   `local b`, did the same to `local b`, and so on forever with the block
//!   length unchanged. PS99 Egg_Opening_Frontend (combine7r_egg_opening) hit
//!   it: the CLI spun for minutes after the `pure_families` pass.
//! * egg_opening (shape 1, p6 L1604-1606): the wait-until-hidden loop that
//!   ends the `#arg3 > 0` arm must keep its by-ref flag (`while not flag`),
//!   otherwise `while true` makes the cleanup tail (`OpeningEgg -= 1`,
//!   `ToggleCoreUI(true)`) unreachable. Fixed in the lifter by p12_w30
//!   (`LUAU_NO_P12_REFCAP_STALE_NAME`, alias `LUAU_NO_ANDOR_TAIL_FOLD`).
//! * upval_snapshot (shape 2, p6 L1087): `dt = t - last` must be bound before
//!   `last = t`. Fixed by p12_w30 (`LUAU_NO_P12_SETUPVAL_SNAPSHOT`).

use crate::ast::{Expr, Stat};
use std::sync::mpsc;
use std::time::Duration;

const EGG_OPENING: &[u8] = include_bytes!("fixtures/combine7r_egg_opening.luac");
const MUTATION_FEEDBACK: &[u8] = include_bytes!("fixtures/upval_snapshot_mutation_feedback.luac");

/// Run `f` on its own thread; a spin fails the test instead of hanging it.
fn within<T: Send + 'static>(secs: u64, what: &str, f: impl FnOnce() -> T + Send + 'static) -> T {
    let (tx, rx) = mpsc::channel();
    std::thread::spawn(move || {
        let _ = tx.send(f());
    });
    rx.recv_timeout(Duration::from_secs(secs))
        .unwrap_or_else(|_| panic!("{what} did not finish within {secs} s"))
}

fn decompiled(bytes: &'static [u8], what: &str) -> String {
    within(600, what, move || crate::decompile(bytes).expect("fixture decompiles"))
}

fn ident_after<'a>(s: &'a str, prefix: &str) -> Option<&'a str> {
    let rest = s.strip_prefix(prefix)?;
    let end = rest
        .find(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
        .unwrap_or(rest.len());
    (end > 0).then(|| &rest[..end])
}

fn indent(l: &str) -> usize {
    l.len() - l.trim_start().len()
}

#[test]
fn p13_decl_sink_two_names_first_used_by_one_statement_terminate() {
    let name = |n: &str| Expr::Name(n.to_string());
    let call = |f: &str, args: Vec<Expr>| {
        Stat::ExprStat(Expr::Call {
            func: Box::new(Expr::Name(f.to_string())),
            args,
        })
    };
    let mut stmts = vec![
        Stat::Local {
            names: vec!["a".into(), "b".into()],
            values: Vec::new(),
        },
        call("setup", vec![]),
        call("use", vec![name("a"), name("b")]),
    ];
    let (moved, stmts) = within(20, "decl_sink on `local a, b; setup(); use(a, b)`", move || {
        let moved = crate::decompiler::decl_sink::sink_hoisted_decls_impl(&mut stmts);
        (moved, stmts)
    });
    let mut out = String::new();
    crate::decompiler::emit::emit_block(&mut out, &stmts, 0);
    assert_eq!(moved, 2, "{out}");
    assert!(out.starts_with("setup()\n"), "{out}");
    assert_eq!(out.matches("local a").count(), 1, "{out}");
    assert_eq!(out.matches("local b").count(), 1, "{out}");
    assert!(out.trim_end().ends_with("use(a, b)"), "{out}");
}

#[test]
fn p13_egg_opening_hatch_tail_follows_the_wait_loop() {
    let out = decompiled(EGG_OPENING, "combine7r_egg_opening decompile");
    let lines: Vec<&str> = out.lines().collect();
    // The `#arg3 > 0` arm ends `Audio.Play(<sound>, script, 1, 0.3)` + the
    // wait loop; the hatch cleanup comes after it in PlayEggAnimation.
    let tail = lines
        .iter()
        .position(|l| l.trim() == "Variables.OpeningEgg -= 1")
        .unwrap_or_else(|| panic!("`Variables.OpeningEgg -= 1` lost:\n{out}"));
    let play = lines[..tail]
        .iter()
        .rposition(|l| {
            let t = l.trim();
            t.starts_with("Audio.Play(") && t.ends_with(", script, 1, 0.3)")
        })
        .expect("the last Audio.Play wait site precedes the hatch tail");
    let header = lines[play + 1].trim();
    assert_ne!(header, "while true do", "wait loop lost its flag: the tail is unreachable");
    let flag = ident_after(header, "while not ")
        .unwrap_or_else(|| panic!("expected `while not <flag> do`, got `{header}`"));
    assert!(
        lines.iter().any(|l| l.trim() == format!("local {flag} = false")),
        "`{flag}` has no `local {flag} = false`"
    );
    assert!(
        lines[..play].iter().any(|l| l.trim() == format!("{flag} = true")),
        "no closure sets `{flag} = true` before the wait"
    );
    // Between the loop and the tail there is no other bare `while true do`
    // at or above the loop's depth that could swallow the tail.
    let depth = indent(lines[play + 1]);
    assert!(
        !lines[play + 2..tail]
            .iter()
            .any(|l| l.trim() == "while true do" && indent(l) <= depth),
        "an unconditional loop sits between the wait and the tail:\n{}",
        lines[play..=tail].join("\n")
    );
    // The rest of the cleanup survives too.
    let rest = lines[tail..].join("\n");
    assert!(rest.contains("ToggleCoreUI(true)"), "ToggleCoreUI(true) lost after the tail");
}

#[test]
fn p13_upval_snapshot_dt_reads_the_value_before_the_store() {
    let out = decompiled(MUTATION_FEEDBACK, "upval_snapshot_mutation_feedback decompile");
    let lines: Vec<&str> = out.lines().map(str::trim).collect();
    // `local dt = arg1 - last` then `last = arg1` (GETUPVAL; SUB; SETUPVAL).
    let (i, dt, last) = lines
        .iter()
        .enumerate()
        .find_map(|(i, l)| {
            let dt = ident_after(l, "local ")?;
            let last = ident_after(l.strip_prefix(&format!("local {dt} = arg1 - "))?, "")?;
            (lines.get(i + 1) == Some(&format!("{last} = arg1").as_str())).then_some((i, dt, last))
        })
        .expect("`local dt = arg1 - last` directly before `last = arg1`");
    // Nothing recomputes the delta from the overwritten upvalue (always 0).
    for bad in [format!("arg1 - {last})"), format!("arg1 - {last} ")] {
        assert!(
            !lines[i + 1..].iter().any(|l| l.contains(&bad)),
            "`{bad}` read after `{last} = arg1`"
        );
    }
    // The snapshot drives the spin accumulation (`x = <rate> * dt`).
    assert!(
        lines[i + 2..].iter().any(|l| l.ends_with(&format!(" * {dt}"))),
        "snapshot `{dt}` never scales the accumulator"
    );
}
