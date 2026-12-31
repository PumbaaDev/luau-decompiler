// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 PumbaaDev - https://github.com/PumbaaDev/luau-decompiler

//! p3f_w2: a `local t = {}` that a closure writes through must keep its
//! declaration when `inline_single_use_temps` sees the table read once at the
//! block level.
//!
//! Real shape (RIVALS-era svc_121_03940, proto line 451): the table is both
//! iterated (`for k, v in pairs(t)`) and written inside a closure that sits in
//! the SAME compound statement as the iteration. The old closure-capture guard
//! compared statement against statement ("deep read but no shallow read"), so
//! the compound statement that held both looked like an ordinary single read:
//! the declaration was deleted and `{}` was substituted into the loop, leaving
//! the closure writing to `({})[k] = v`, which the emitter had to comment out
//! as `-- invalid lvalue:` (a dropped statement), and iterating a DIFFERENT
//! fresh table.

use super::super::inline_single_use_temps;
use crate::ast::{Expr, Stat, TableField};

fn name(s: &str) -> Expr {
    Expr::Name(s.to_string())
}

fn empty_table() -> Expr {
    Expr::Table { fields: Vec::<TableField>::new() }
}

fn closure_writing_through(table: &str) -> Expr {
    Expr::Function {
        params: vec![],
        is_vararg: false,
        body: vec![Stat::Assign {
            targets: vec![Expr::Index {
                object: Box::new(name(table)),
                key: Box::new(name("k")),
            }],
            values: vec![Expr::Bool(true)],
        }],
    }
}

fn spawn(arg: Expr) -> Stat {
    Stat::ExprStat(Expr::Call {
        func: Box::new(name("spawn")),
        args: vec![arg],
    })
}

fn iterate(table: &str) -> Stat {
    Stat::GenericFor {
        vars: vec!["a".into(), "b".into()],
        iterators: vec![Expr::Call {
            func: Box::new(name("pairs")),
            args: vec![name(table)],
        }],
        body: vec![],
    }
}

fn mentions_empty_table_root(stmts: &[Stat]) -> bool {
    format!("{:?}", stmts).contains("Table { fields: [] }")
}

#[test]
fn table_read_once_and_written_by_closure_in_same_statement_keeps_its_local() {
    // local tbl = {}
    // do
    //     local function fn15() tbl[k] = true end
    //     spawn(fn15)
    //     for a, b in pairs(tbl) do end
    // end
    let mut stmts = vec![
        Stat::Local {
            names: vec!["tbl".into()],
            values: vec![empty_table()],
        },
        Stat::DoBlock {
            body: vec![
                Stat::LocalFunction {
                    name: "fn15".into(),
                    func: closure_writing_through("tbl"),
                },
                spawn(name("fn15")),
                iterate("tbl"),
            ],
        },
    ];
    inline_single_use_temps(&mut stmts);
    assert!(
        matches!(&stmts[0], Stat::Local { names, .. } if names[0] == "tbl"),
        "declaration was deleted: {:?}",
        stmts
    );
    // The only `{}` left is the declaration itself, never a substituted use.
    let rest = &stmts[1..];
    assert!(!mentions_empty_table_root(rest), "table inlined into use: {:?}", rest);
}

#[test]
fn table_read_once_with_no_closure_is_still_inlined() {
    // local tbl = {}
    // for a, b in pairs(tbl) do end      -- no closure touches it: inline stays
    let mut stmts = vec![
        Stat::Local {
            names: vec!["tbl".into()],
            values: vec![empty_table()],
        },
        iterate("tbl"),
    ];
    inline_single_use_temps(&mut stmts);
    assert_eq!(stmts.len(), 1, "expected the pre-existing inline to survive: {:?}", stmts);
}
