// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 PumbaaDev - https://github.com/PumbaaDev/luau-decompiler

//! `drop_unreachable_after_return`: the structurer lifts one exit region
//! twice, once correctly and once stale (BloxFruits `Routine`, AdoptMe
//! `CharUtil`).
//!
//!   do return v5 end
//!   return unpack(v6)      -- stale: v6's write only existed in the first lift
//!
//! The stale copy is unreachable, so it is dropped before `free_var_decls`
//! mints a bare `local v6` that is never assigned.

use super::super::post_passes::drop_unreachable_after_return;
use crate::ast::{Expr, Stat};

fn name(n: &str) -> Expr {
    Expr::Name(n.to_string())
}

fn ret(values: Vec<Expr>) -> Stat {
    Stat::Return { values }
}

fn expr_stat(e: Expr) -> Stat {
    Stat::ExprStat(e)
}

#[test]
fn drops_bare_return_after_do_block_return() {
    let mut stmts = vec![
        Stat::DoBlock {
            body: vec![ret(vec![name("v5")])],
        },
        ret(vec![Expr::Call {
            func: Box::new(name("unpack")),
            args: vec![name("v6")],
        }]),
    ];
    drop_unreachable_after_return(&mut stmts);
    assert_eq!(stmts.len(), 1, "stale second return must be dropped");
    assert!(matches!(&stmts[0], Stat::DoBlock { .. }));
}

#[test]
fn keeps_statements_before_first_return() {
    let mut stmts = vec![
        expr_stat(Expr::Call {
            func: Box::new(name("f")),
            args: vec![],
        }),
        ret(vec![name("v5")]),
        ret(vec![name("v6")]),
    ];
    drop_unreachable_after_return(&mut stmts);
    assert_eq!(stmts.len(), 2);
    assert!(matches!(&stmts[1], Stat::Return { .. }));
}

#[test]
fn does_not_truncate_loop_body_after_return_inside_loop() {
    // A Return inside a While body does not make what follows the loop
    // unreachable.
    let mut stmts = vec![
        Stat::While {
            condition: name("cond"),
            body: vec![ret(vec![name("v5")])],
        },
        ret(vec![name("v6")]),
    ];
    drop_unreachable_after_return(&mut stmts);
    assert_eq!(stmts.len(), 2, "loop-exit return must survive");
}

#[test]
fn truncates_after_if_returning_on_all_paths() {
    let mut stmts = vec![
        Stat::If {
            condition: name("cond"),
            then_body: vec![ret(vec![name("a")])],
            elseif_clauses: vec![],
            else_body: Some(vec![ret(vec![name("b")])]),
        },
        ret(vec![name("v6")]),
    ];
    drop_unreachable_after_return(&mut stmts);
    assert_eq!(stmts.len(), 1);
}

#[test]
fn keeps_following_statement_when_if_has_no_else() {
    let mut stmts = vec![
        Stat::If {
            condition: name("cond"),
            then_body: vec![ret(vec![name("a")])],
            elseif_clauses: vec![],
            else_body: None,
        },
        ret(vec![name("v6")]),
    ];
    drop_unreachable_after_return(&mut stmts);
    assert_eq!(stmts.len(), 2);
}

use super::super::post_passes::drop_stale_register_copies;

fn assign(target: &str, value: Expr) -> Stat {
    Stat::Assign {
        targets: vec![name(target)],
        values: vec![value],
    }
}

#[test]
fn drops_copy_from_never_written_generated_name() {
    let mut stmts = vec![
        assign("v20", name("Barista")),
        assign("v20", name("v7")),
    ];
    drop_stale_register_copies(&mut stmts);
    assert_eq!(stmts.len(), 1, "stale alias copy must be dropped");
}

#[test]
fn keeps_copy_when_name_is_written_somewhere() {
    let mut stmts = vec![assign("v20", name("v7")), assign("v7", name("Barista"))];
    drop_stale_register_copies(&mut stmts);
    assert_eq!(stmts.len(), 2);
}

#[test]
fn keeps_copy_when_name_is_read_twice() {
    let mut stmts = vec![assign("v20", name("v7")), assign("v21", name("v7"))];
    drop_stale_register_copies(&mut stmts);
    assert_eq!(stmts.len(), 2);
}

#[test]
fn keeps_copy_from_non_generated_name() {
    let mut stmts = vec![assign("v20", name("found"))];
    drop_stale_register_copies(&mut stmts);
    assert_eq!(stmts.len(), 1);
}

#[test]
fn keeps_copy_when_it_is_dst_only_write() {
    // v552's only write was the copy from a stale alias; dropping it would
    // leave v552 itself never-assigned (ProspectorVision).
    let mut stmts = vec![assign("v552", name("v7"))];
    drop_stale_register_copies(&mut stmts);
    assert_eq!(stmts.len(), 1);
}

#[test]
fn drops_copy_when_dst_written_elsewhere() {
    let mut stmts = vec![
        assign("v552", name("Barista")),
        assign("v552", name("v7")),
    ];
    drop_stale_register_copies(&mut stmts);
    assert_eq!(stmts.len(), 1);
}
