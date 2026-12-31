// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 PumbaaDev - https://github.com/PumbaaDev/luau-decompiler

//! p9_w24: operand and ordering corruption in conditions (verifier family I).
//!
//! * 5489-2 (PS99 CustomPet `initSerialFX`): `R23 = R13 ~= nil or R14 ~= nil`
//!   is built as `LOADB R23 true; JUMPXEQKNIL R13 ~= nil -> end; <R14 ~= nil>`.
//!   The lifter holds it as a ternary `R13 == nil ? R14 ~= nil : true`, and the
//!   nested-expression printer wrote `c and a or true`, which is constantly
//!   true (`a` false falls through to the `or true`). The guard around the
//!   serial-FX block therefore always ran.
//! * 1166-3 (PS99 BreakableFrontend `updateBreakable`): `R19 = lastHealth -
//!   health` is computed BEFORE `SETTABLEKS lastHealth = health`, but the
//!   parked read was printed after the store (always 0), so the DPS Push never
//!   ran. The flush before the store skipped R19 because it is the iterator
//!   state register of an unrelated `for` ~600 instructions later.
//!
//! Kill switches: `LUAU_NO_P9_W24_TERNARY_BOOL`, `LUAU_NO_P9_W24_LOOPCTL_POS`.

use crate::ast::{BinOp, Expr, UnOp};
use crate::decompiler::emit::emit_expr;

const PS99_5489: &[u8] = include_bytes!("fixtures/p9w24_ps99_5489_custompet.luac");
const PS99_1166: &[u8] = include_bytes!("fixtures/p9w24_ps99_1166_breakablefrontend.luac");

fn name(n: &str) -> Expr {
    Expr::Name(n.to_string())
}

fn cmp(n: &str, op: BinOp) -> Expr {
    Expr::BinOp {
        left: Box::new(name(n)),
        op,
        right: Box::new(Expr::Nil),
    }
}

fn tern(c: Expr, a: Expr, b: Expr) -> Expr {
    Expr::Ternary {
        cond: Box::new(c),
        then_expr: Box::new(a),
        else_expr: Box::new(b),
    }
}

fn or(l: Expr, r: Expr) -> Expr {
    Expr::BinOp {
        left: Box::new(l),
        op: BinOp::Or,
        right: Box::new(r),
    }
}

/// `r == nil ? d ~= nil : true` is `r ~= nil or d ~= nil`.
#[test]
fn ternary_with_true_else_and_unknown_then_is_not_c_or_a() {
    let t = tern(cmp("r", BinOp::Eq), cmp("d", BinOp::NotEq), Expr::Bool(true));
    let s = emit_expr(&or(t, name("x")), 0);
    assert!(
        s.contains("r ~= nil or d ~= nil"),
        "the first link must read `r ~= nil or d ~= nil`: {s}"
    );
    assert!(!s.contains("or true"), "constant-true link: {s}");
}

/// `c ? false : b` is `not c and b`; `c and false or b` is just `b`.
#[test]
fn ternary_with_false_then_is_not_c_and_b() {
    let t = tern(name("c"), Expr::Bool(false), name("b"));
    let s = emit_expr(&t, 0);
    assert_eq!(s, "not c and b", "{s}");
}

/// `c ? false : true` is `not c`.
#[test]
fn ternary_false_true_is_not_c() {
    let t = tern(name("c"), Expr::Bool(false), Expr::Bool(true));
    assert_eq!(emit_expr(&t, 0), "not c");
}

/// A then-arm that is provably truthy keeps the compact `c and a or true`.
#[test]
fn ternary_with_truthy_then_keeps_the_compact_form() {
    let t = tern(name("c"), Expr::Number(1.0), Expr::Bool(true));
    assert_eq!(emit_expr(&t, 0), "c and 1 or true");
}

/// The `not` form must parenthesise a compound condition.
#[test]
fn ternary_negated_compound_condition_is_parenthesised() {
    let c = Expr::BinOp {
        left: Box::new(name("p")),
        op: BinOp::And,
        right: Box::new(name("q")),
    };
    let t = tern(c, name("a"), Expr::Bool(true));
    let s = emit_expr(&t, 0);
    assert_eq!(s, "not (p and q) or a", "{s}");
    let _ = UnOp::Not;
}

/// 5489 `initSerialFX`: the first link of the serial-FX guard must be
/// `rainbowParticles ~= nil or rainbowDecals ~= nil`, not a constant `true`.
#[test]
fn ps99_5489_serial_fx_guard_has_no_constant_true_link() {
    let out = crate::decompile(PS99_5489).expect("fixture decompiles");
    let line = out
        .lines()
        .find(|l| {
            l.contains(".flipbookAnimationSpeed ~= nil or ") && l.contains(".fadeFrames ~= nil or ")
        })
        .expect("the serial-FX guard line is present");
    assert!(!line.contains(" or true or "), "constant-true link:\n{line}");
    assert!(
        !line.contains("== nil and "),
        "the `a ~= nil or b ~= nil` link was turned into `a == nil and ..`:\n{line}"
    );
    let first = line.trim_start().strip_prefix("if ").expect("an if guard");
    assert!(
        first.starts_with("rainbowParticles") && first.contains(" ~= nil or rainbowDecals"),
        "first two links must be the two nil tests:\n{line}"
    );
}

/// 1166 `updateBreakable`: the damage diff is read BEFORE `lastHealth` is
/// overwritten with `health`, and the Push/guard use that snapshot.
#[test]
fn ps99_1166_health_diff_is_bound_before_the_store() {
    let out = crate::decompile(PS99_1166).expect("fixture decompiles");
    let lines: Vec<&str> = out.lines().collect();
    let store = lines
        .iter()
        .position(|l| {
            let t = l.trim();
            t.contains(".lastHealth = ") && t.ends_with(".health")
        })
        .expect("the lastHealth store is present");
    let push = (store..lines.len())
        .find(|&i| lines[i].contains(":Push("))
        .expect("the DPS Push follows the store");
    for (i, l) in lines.iter().enumerate().take(push + 1).skip(store + 1) {
        assert!(
            !l.contains(".lastHealth - "),
            "line {i} re-reads lastHealth after it was overwritten: {l}"
        );
    }
    let before = lines[..store]
        .iter()
        .rev()
        .take(6)
        .any(|l| l.contains(".lastHealth - "));
    assert!(
        before,
        "the diff must be computed before the store:\n{}",
        lines[store.saturating_sub(4)..=push].join("\n")
    );
}
