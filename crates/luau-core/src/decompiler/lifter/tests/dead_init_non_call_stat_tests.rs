// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 PumbaaDev - https://github.com/PumbaaDev/luau-decompiler

//! `drop_unused_init_locals` (rotation 98) must never print a bare non-call
//! expression as a statement (17 Dec 2026).
//!
//! A Luau expression statement has to be a function call. R98 dropped a dead
//! `local x = <init>` and re-emitted `<init>` bare whenever the init merely
//! CONTAINED a call, so `{a, f()}`, `f() + 1` and `a + f()` came out as
//! statements. bench_v2 Tier 2: 21 of 66,028 outputs failed `luau-compile`
//! in three error spellings, all this one mechanism (proven by `R98_OFF=1`
//! taking the 21 to 0):
//!
//!   * `got '{'`              table init (InfoOverlay, AilmentsClient, 02257)
//!   * `got '+'` / `got '*'`  arithmetic init that starts with a call (SHA-1)
//!   * `Incomplete statement` arithmetic / field init that starts with a name
//!
//! The fix keeps such a local as written. Extracting only the calls would
//! drop the arithmetic / index around them (metamethods, nil errors).
//!
//! Fixtures are compiled with luau-compile v6 (`--binary -O1`) from the source
//! quoted on each test. The two SHA-1 sources also show an older loop-carried
//! variable loss (`lrotate3`, `v14` are unbound); these tests assert only the
//! statement spelling, not that loss.

use super::super::post_passes::drop_unused_init_locals;
use crate::ast::{BinOp, Expr, Stat};
use std::collections::HashSet;

const TABLE_WITH_CALL: &[u8] = include_bytes!("fixtures/dead_init_table_with_call.luac");
const SHA1_CALL_FIRST: &[u8] = include_bytes!("fixtures/sha1_round_call_first.luac");
const SHA1_NAME_FIRST: &[u8] = include_bytes!("fixtures/sha1_round_name_first.luac");

fn dec(b: &[u8]) -> String {
    crate::decompile(b).expect("fixture decompiles")
}

/// The trimmed source lines, header comments skipped.
fn code_lines(out: &str) -> Vec<&str> {
    out.lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with("--"))
        .collect()
}

/// Every line that opens with `start` must be the init of a `local`, never a
/// statement of its own.
fn assert_kept_as_local(out: &str, init: &str) {
    let lines = code_lines(out);
    assert!(
        !lines.iter().any(|l| l.starts_with(init)),
        "`{init}` was printed as a bare statement (not valid Luau):\n{out}"
    );
    assert!(
        lines
            .iter()
            .any(|l| l.starts_with("local ") && l.contains(&format!(" = {init}"))),
        "`{init}` must survive as `local NAME = {init}...`:\n{out}"
    );
}

/// Source: `local tbl = {Vector, X, Y, Vector2.new(A, B)}  done()`
/// Control printed `{ Vector, X, Y, Vector2.new(A, B) }` as a statement:
/// `SyntaxError: Expected identifier when parsing expression, got '{'`.
#[test]
fn dead_table_init_with_call_stays_a_local() {
    let out = dec(TABLE_WITH_CALL);
    let lines = code_lines(&out);
    assert!(
        !lines.iter().any(|l| *l == "{"),
        "a table constructor was printed as a statement:\n{out}"
    );
    assert!(
        lines.iter().any(|l| l.starts_with("local ") && l.ends_with("= {")),
        "the table must stay the init of its local:\n{out}"
    );
    assert!(out.contains("Vector2.new(A, B)"), "the call must survive:\n{out}");
    assert!(out.contains("done()"), "{out}");
}

/// Source (SHA-1 rounds, the svc_120_00797/00799/00122 shape):
/// ```lua
/// local function block(w, h0, h1, h2, h3, h4)
///   local a, b, c, d, e = h0, h1, h2, h3, h4
///   for j = 1, 20 do
///     local temp = bit32.lrotate(a, 5) + bit32.band(b, c)
///       + bit32.band(bit32.bnot(b), d) + e + 0x5A827999 + w[j]
///     e = d; d = c; c = bit32.lrotate(b, 30); b = a; a = temp
///   end
///   for j = 21, 40 do
///     local temp = bit32.lrotate(a, 5) + bit32.bxor(b, c, d) + e + 0x6ED9EBA1 + w[j]
///     e = d; d = c; c = bit32.lrotate(b, 30); b = a; a = temp
///   end
///   return a, b, c, d, e
/// end
/// ```
/// Control printed `bit32.lrotate(arg2, 5) + bit32.band(...) + ...` bare:
/// `SyntaxError: Expected identifier when parsing expression, got '+'`.
#[test]
fn dead_arith_init_starting_with_a_call_stays_a_local() {
    let out = dec(SHA1_CALL_FIRST);
    assert_kept_as_local(&out, "bit32.lrotate(arg2, 5) + bit32.band(arg3, arg4)");
    let lines = code_lines(&out);
    assert!(
        !lines
            .iter()
            .any(|l| l.starts_with("bit32.lrotate(") && l.contains(") + ")),
        "no call-led arithmetic may be a statement:\n{out}"
    );
    // The `c = bit32.lrotate(b, 30)` slot stays a local: its value feeds
    // the loop-carried chain (and the post-loop `return` reads the chain
    // head), so the suffix-aware scan keeps it instead of dropping it to
    // a bare call. Spelling of 30 follows the p11_w28 decimal-small
    // policy (<= 0x7FF is decimal); the old hex heuristic printed 0x1E.
    assert!(
        lines.contains(&"local lrotate = bit32.lrotate(arg3, 30)")
            || lines.contains(&"local lrotate = bit32.lrotate(arg3, 0x1E)"),
        "the lrotate init must stay a local (loop-carried, read by return):\n{out}"
    );
}

/// Source: the SHA-1 round with the sum led by a name,
/// `local temp = e + bit32.lrotate(a, 5) + bit32.band(b, c) + w[j]`
/// (svc_119_01100 / hashlib `bxor44 + (...)` shape). Control printed
/// `arg6 + bit32.lrotate(arg2, 5) + ...` bare:
/// `SyntaxError: Incomplete statement: expected assignment or a function call`.
#[test]
fn dead_arith_init_starting_with_a_name_stays_a_local() {
    let out = dec(SHA1_NAME_FIRST);
    assert_kept_as_local(&out, "arg6 + bit32.lrotate(arg2, 5) + bit32.band(arg3, arg4)");
}

fn call(name: &str) -> Expr {
    Expr::Call {
        func: Box::new(Expr::Name(name.to_string())),
        args: vec![],
    }
}

fn local(name: &str, value: Expr) -> Stat {
    Stat::Local {
        names: vec![name.to_string()],
        values: vec![value],
    }
}

fn run(stmts: &mut Vec<Stat>) {
    drop_unused_init_locals(stmts, &HashSet::new());
}

/// `local now = DateTime.now().UnixTimestampMillis` (988fcedb shape) and
/// `local p = a * (g() / s)` (9a0873a4 shape), both unread: each is kept,
/// because `DateTime.now().UnixTimestampMillis` and `a * (...)` are not
/// statements. A pure dead init is still dropped and a call init still
/// becomes a call statement.
#[test]
fn field_and_paren_arith_inits_are_kept_pure_dropped_call_kept() {
    let field_of_call = Expr::Field {
        object: Box::new(call("now")),
        field: "UnixTimestampMillis".to_string(),
    };
    let arith = Expr::BinOp {
        left: Box::new(Expr::Name("a".to_string())),
        op: BinOp::Mul,
        right: Box::new(Expr::Paren(Box::new(Expr::BinOp {
            left: Box::new(call("g")),
            op: BinOp::Div,
            right: Box::new(Expr::Name("s".to_string())),
        }))),
    };
    let pure = Expr::BinOp {
        left: Box::new(Expr::Name("a".to_string())),
        op: BinOp::Add,
        right: Box::new(Expr::Number(1.0)),
    };
    let mut stmts = vec![
        local("t", field_of_call),
        local("p", arith),
        local("q", pure),
        local("r", call("h")),
        Stat::ExprStat(call("tail")),
    ];
    run(&mut stmts);
    assert_eq!(stmts.len(), 4, "{stmts:?}");
    assert!(matches!(&stmts[0], Stat::Local { names, .. } if names[0] == "t"), "{stmts:?}");
    assert!(matches!(&stmts[1], Stat::Local { names, .. } if names[0] == "p"), "{stmts:?}");
    assert!(
        matches!(&stmts[2], Stat::ExprStat(Expr::Call { func, .. })
            if matches!(func.as_ref(), Expr::Name(n) if n == "h")),
        "{stmts:?}"
    );
}

/// Loop-carried local (Summer2026Util `GetTickets` shape): the body writes
/// `local v2 = arg1 + call * v` (the `arg2(k)` call already extracted into
/// `local call`), and only the `return v2` AFTER the loop reads it. The
/// same-block forward scan saw no read and dropped `v2`, leaving `return v2`
/// unbound. The read after the loop must keep it.
#[test]
fn loop_carried_local_read_after_loop_is_kept() {
    let carried = Expr::BinOp {
        left: Box::new(Expr::Name("arg1".to_string())),
        op: BinOp::Add,
        right: Box::new(Expr::BinOp {
            left: Box::new(Expr::Name("call".to_string())),
            op: BinOp::Mul,
            right: Box::new(Expr::Name("v".to_string())),
        }),
    };
    let mut stmts = vec![
        Stat::GenericFor {
            vars: vec!["k".to_string(), "v".to_string()],
            iterators: vec![call("GetDevProductValues")],
            body: vec![local("v2", carried)],
        },
        Stat::Return {
            values: vec![Expr::Name("v2".to_string())],
        },
    ];
    run(&mut stmts);
    assert_eq!(stmts.len(), 2, "{stmts:?}");
    assert!(
        matches!(&stmts[0], Stat::GenericFor { body, .. }
            if matches!(&body[..], [Stat::Local { names, .. }] if names[0] == "v2")),
        "the loop-carried local must survive:\n{stmts:?}"
    );
}

/// `local x = (f())` unread: `(f())` is not a statement either; the call is
/// unwrapped (a bare statement discards every result, so the truncation the
/// parens did is moot).
#[test]
fn paren_call_init_becomes_a_plain_call_statement() {
    let mut stmts = vec![
        local("x", Expr::Paren(Box::new(call("f")))),
        Stat::ExprStat(call("tail")),
    ];
    run(&mut stmts);
    assert_eq!(stmts.len(), 2, "{stmts:?}");
    assert!(
        matches!(&stmts[0], Stat::ExprStat(Expr::Call { func, .. })
            if matches!(func.as_ref(), Expr::Name(n) if n == "f")),
        "{stmts:?}"
    );
}
