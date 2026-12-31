// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 PumbaaDev - https://github.com/PumbaaDev/luau-decompiler

//! p3f_w1: drop the paren of a one-value `(...)` where it changes nothing.
//!
//! `GETVARARGS A 2` lifts to `(...)` (see `lifter::is_one_vararg`), which is
//! required where a bare `...` would EXPAND: the last argument of a call, the
//! last value of a `return`, the last positional field of a table, the last
//! generic-for iterator, and the last value of a `local`/assignment that has
//! more targets than values. Everywhere else the position already takes one
//! value (`local x = ...`, `x + ...`, `f(..., y)`), so the paren is noise and
//! this pass prints the bare `...` the source most likely had.
//!
//! The paren also stays where `...` cannot stand syntactically: as a call's
//! callee, a method call's receiver, or the object of a field/index access
//! (`(...).x` is valid, `....x` is not).
//!
//! Purely cosmetic and semantics-preserving by construction: it only removes a
//! truncation in a position that truncates anyway.

use super::lifter::is_one_vararg;
use super::local_pressure::stat_blocks_mut;
use crate::ast::{Expr, Stat, TableField};

/// Rewrite every block in `stmts`, including nested blocks and closure bodies.
pub fn strip_redundant(stmts: &mut [Stat]) {
    for s in stmts.iter_mut() {
        stat(s);
        stat_blocks_mut(s, &mut |b| strip_redundant(b));
    }
}

fn stat(s: &mut Stat) {
    match s {
        Stat::Local { names, values } => {
            let expands = names.len() > values.len();
            list(values, expands);
        }
        Stat::Assign { targets, values } => {
            for t in targets.iter_mut() {
                expr(t, false);
            }
            let expands = targets.len() > values.len();
            list(values, expands);
        }
        Stat::Return { values } => list(values, true),
        Stat::GenericFor { iterators, .. } => list(iterators, true),
        Stat::If {
            condition,
            elseif_clauses,
            ..
        } => {
            expr(condition, false);
            for (c, _) in elseif_clauses.iter_mut() {
                expr(c, false);
            }
        }
        Stat::While { condition, .. } | Stat::Repeat { condition, .. } => expr(condition, false),
        Stat::NumericFor {
            start, stop, step, ..
        } => {
            expr(start, false);
            expr(stop, false);
            if let Some(st) = step {
                expr(st, false);
            }
        }
        // A statement expression is a call; a bare `...` statement would not
        // parse, so keep whatever is there.
        Stat::ExprStat(e) => expr(e, true),
        Stat::LocalFunction { func, .. } => expr(func, false),
        Stat::MethodFunction { receiver, func, .. } => {
            expr(receiver, true);
            expr(func, false);
        }
        Stat::Break | Stat::Continue | Stat::Comment(_) | Stat::DoBlock { .. } => {}
    }
}

/// A value list whose LAST element expands when it is multi-valued, if
/// `last_expands`; every earlier element always takes one value.
fn list(values: &mut [Expr], last_expands: bool) {
    let n = values.len();
    for (i, v) in values.iter_mut().enumerate() {
        expr(v, last_expands && i + 1 == n);
    }
}

/// `keep`: this slot needs the paren (multi-value tail or a prefix position).
fn expr(e: &mut Expr, keep: bool) {
    if is_one_vararg(e) {
        if !keep {
            *e = Expr::Varargs;
        }
        return;
    }
    match e {
        Expr::Interp(parts) => crate::ast::InterpPart::values_mut(parts).for_each(|v| expr(v, false)),
        Expr::Call { func, args } => {
            expr(func, true);
            list(args, true);
        }
        Expr::MethodCall { object, args, .. } => {
            expr(object, true);
            list(args, true);
        }
        Expr::Field { object, .. } => expr(object, true),
        Expr::Index { object, key } => {
            expr(object, true);
            expr(key, false);
        }
        Expr::Table { fields } => {
            let n = fields.len();
            for (i, f) in fields.iter_mut().enumerate() {
                match f {
                    TableField::Sequential(v) => expr(v, i + 1 == n),
                    TableField::Named(_, v) => expr(v, false),
                    TableField::Indexed(k, v) => {
                        expr(k, false);
                        expr(v, false);
                    }
                }
            }
        }
        // `mk_concat` already prints a `..` operand as `(...)` (readability
        // next to the `..` token); keep that unchanged.
        Expr::BinOp { left, op, right } => {
            let keep_operand = *op == crate::ast::BinOp::Concat;
            expr(left, keep_operand);
            expr(right, keep_operand);
        }
        Expr::UnOp { operand, .. } => expr(operand, false),
        Expr::Ternary {
            cond,
            then_expr,
            else_expr,
        } => {
            expr(cond, false);
            expr(then_expr, false);
            expr(else_expr, false);
        }
        Expr::Paren(inner) => expr(inner, false),
        Expr::Function { body, .. } => strip_redundant(body),
        Expr::Nil
        | Expr::Bool(_)
        | Expr::Number(_)
        | Expr::String(_)
        | Expr::Varargs
        | Expr::Name(_)
        | Expr::Vector(..) => {}
    }
}
