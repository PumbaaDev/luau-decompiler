// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 PumbaaDev - https://github.com/PumbaaDev/luau-decompiler

//! One lexical-scope walk over the AST, shared by naming, the naming verifier
//! and type inference, so all of them agree on what every name refers to.
//!
//! The traversal order is deterministic: the n-th declaration and the n-th
//! reference are the same node on every walk of the same tree.
//!
//! The walk is recursive, so it is bounded by `max_nesting_depth`. A walk that
//! hits the bound reports it, and every caller then drops its whole pass: a
//! rename or annotation built from part of a tree would be wrong.

use std::cell::Cell;

use crate::ast::{Expr, InterpPart, Stat, TableField};
use crate::decompiler::emit::{is_provably_truthy, is_valid_identifier};
use crate::limits::DepthGuard;

/// Nesting counter of one traversal, remembering whether it ever tripped.
#[derive(Default)]
pub(super) struct Depth {
    level: Cell<u32>,
    tripped: Cell<bool>,
}

impl Depth {
    /// One level down, or `None` when the nesting cap is reached.
    pub(super) fn enter(&self) -> Option<DepthGuard<'_>> {
        let guard = DepthGuard::new(&self.level).ok();
        if guard.is_none() {
            self.tripped.set(true);
        }
        guard
    }

    /// True when no subtree was skipped.
    pub(super) fn complete(&self) -> bool {
        !self.tripped.get()
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum BindKind {
    Local,
    Param,
    /// The implicit `self` of a `function a:b()` declaration.
    SelfParam,
    NumericFor,
    GenericFor,
    LocalFunction,
}

#[derive(Clone, Copy, Debug)]
pub(super) struct Decl {
    pub kind: BindKind,
    /// A direct `local` of a `repeat` body: the emitter may hoist it.
    pub in_repeat: bool,
    /// A local the emitter splits into `local x` plus an `if` assignment.
    pub split_ternary: bool,
}

impl Decl {
    fn of(kind: BindKind) -> Self {
        Self {
            kind,
            in_repeat: false,
            split_ternary: false,
        }
    }
}

pub(super) trait Visit {
    fn open(&mut self) {}
    fn close(&mut self) {}
    fn declare(&mut self, _name: &mut String, _decl: Decl) {}
    fn reference(&mut self, _name: &mut String) {}
    /// Called before the values of a `local` statement are walked.
    fn local_stmt(&mut self, _names: usize, _values: &[Expr]) {}
    /// Called before the operands of an assignment are walked.
    fn assign_stmt(&mut self, _targets: &[Expr], _values: &[Expr]) {}
    /// Called inside a function's scope, before its parameters are declared.
    fn function(&mut self, _params: &[String], _is_vararg: bool, _name: Option<&str>) {}
    /// Called after a generic `for` walks its iterators, just before it
    /// declares its variables.
    fn generic_for(&mut self, _iterators: &[Expr], _vars: usize) {}
}

/// True when the emitter declares a single-value `local` before evaluating it.
fn is_split_ternary(names: &[String], values: &[Expr]) -> bool {
    matches!(
        (names, values),
        ([_], [Expr::Ternary { then_expr, .. }]) if !is_provably_truthy(then_expr)
    )
}

/// Walk the whole program. `false` means the nesting cap cut the walk short.
#[must_use]
pub(super) fn walk_program<V: Visit>(stmts: &mut [Stat], v: &mut V) -> bool {
    let d = Depth::default();
    v.open();
    block(stmts, v, false, &d);
    v.close();
    d.complete()
}

fn scoped<V: Visit>(stmts: &mut [Stat], v: &mut V, d: &Depth) {
    v.open();
    block(stmts, v, false, d);
    v.close();
}

fn block<V: Visit>(stmts: &mut [Stat], v: &mut V, repeat_body: bool, d: &Depth) {
    for stmt in stmts {
        stat(stmt, v, repeat_body, d);
    }
}

fn exprs<V: Visit>(list: &mut [Expr], v: &mut V, d: &Depth) {
    for e in list {
        expr(e, v, None, d);
    }
}

fn stat<V: Visit>(stmt: &mut Stat, v: &mut V, repeat_body: bool, d: &Depth) {
    let Some(_level) = d.enter() else { return };
    match stmt {
        Stat::Local { names, values } => {
            let split_ternary = is_split_ternary(names, values);
            v.local_stmt(names.len(), values);
            let decl = Decl {
                kind: BindKind::Local,
                in_repeat: repeat_body,
                split_ternary,
            };
            // `local function`-like values may only see the name when the
            // emitter splits the declaration; otherwise values come first.
            if split_ternary {
                for name in names.iter_mut() {
                    v.declare(name, decl);
                }
                exprs(values, v, d);
            } else {
                exprs(values, v, d);
                for name in names.iter_mut() {
                    v.declare(name, decl);
                }
            }
        }
        Stat::Assign { targets, values } => {
            v.assign_stmt(targets, values);
            exprs(values, v, d);
            exprs(targets, v, d);
        }
        Stat::If {
            condition,
            then_body,
            elseif_clauses,
            else_body,
        } => {
            expr(condition, v, None, d);
            scoped(then_body, v, d);
            for (cond, body) in elseif_clauses {
                expr(cond, v, None, d);
                scoped(body, v, d);
            }
            if let Some(body) = else_body {
                scoped(body, v, d);
            }
        }
        Stat::While { condition, body } => {
            expr(condition, v, None, d);
            scoped(body, v, d);
        }
        Stat::Repeat { body, condition } => {
            v.open();
            block(body, v, true, d);
            expr(condition, v, None, d);
            v.close();
        }
        Stat::NumericFor {
            var,
            start,
            stop,
            step,
            body,
        } => {
            expr(start, v, None, d);
            expr(stop, v, None, d);
            if let Some(step) = step {
                expr(step, v, None, d);
            }
            v.open();
            v.declare(var, Decl::of(BindKind::NumericFor));
            scoped(body, v, d);
            v.close();
        }
        Stat::GenericFor {
            vars,
            iterators,
            body,
        } => {
            exprs(iterators, v, d);
            v.generic_for(iterators, vars.len());
            v.open();
            for var in vars.iter_mut() {
                v.declare(var, Decl::of(BindKind::GenericFor));
            }
            scoped(body, v, d);
            v.close();
        }
        Stat::Return { values } => exprs(values, v, d),
        Stat::DoBlock { body } => scoped(body, v, d),
        Stat::ExprStat(e) => expr(e, v, None, d),
        Stat::LocalFunction { name, func } => {
            let hint = name.clone();
            v.declare(name, Decl::of(BindKind::LocalFunction));
            expr(func, v, Some(&hint), d);
        }
        Stat::MethodFunction {
            receiver,
            method,
            is_method,
            func,
        } => {
            expr(receiver, v, None, d);
            match func {
                Expr::Function {
                    params,
                    is_vararg,
                    body,
                } => function(params, *is_vararg, body, v, Some(method), *is_method, d),
                other => expr(other, v, None, d),
            }
        }
        Stat::Break | Stat::Continue | Stat::Comment(_) => {}
    }
}

fn function<V: Visit>(
    params: &mut [String],
    is_vararg: bool,
    body: &mut [Stat],
    v: &mut V,
    name: Option<&str>,
    implicit_self: bool,
    d: &Depth,
) {
    v.open();
    v.function(params, is_vararg, name);
    for (i, param) in params.iter_mut().enumerate() {
        let kind = if implicit_self && i == 0 {
            BindKind::SelfParam
        } else {
            BindKind::Param
        };
        v.declare(param, Decl::of(kind));
    }
    scoped(body, v, d);
    v.close();
}

fn expr<V: Visit>(e: &mut Expr, v: &mut V, function_name: Option<&str>, d: &Depth) {
    let Some(_level) = d.enter() else { return };
    match e {
        Expr::Name(name) => {
            // Anything else is printed as a quoted string, not a reference.
            if is_valid_identifier(name) {
                v.reference(name);
            }
        }
        Expr::Function {
            params,
            is_vararg,
            body,
        } => function(params, *is_vararg, body, v, function_name, false, d),
        Expr::Field { object, .. } => expr(object, v, None, d),
        Expr::Index { object, key } => {
            expr(object, v, None, d);
            expr(key, v, None, d);
        }
        Expr::BinOp { left, right, .. } => {
            expr(left, v, None, d);
            expr(right, v, None, d);
        }
        Expr::UnOp { operand, .. } => expr(operand, v, None, d),
        Expr::Call { func, args } => {
            expr(func, v, None, d);
            exprs(args, v, d);
        }
        Expr::MethodCall { object, args, .. } => {
            expr(object, v, None, d);
            exprs(args, v, d);
        }
        Expr::Table { fields } => {
            for field in fields {
                match field {
                    TableField::Sequential(value) => expr(value, v, None, d),
                    TableField::Named(key, value) => {
                        let key = key.clone();
                        expr(value, v, Some(&key), d);
                    }
                    TableField::Indexed(key, value) => {
                        expr(key, v, None, d);
                        expr(value, v, None, d);
                    }
                }
            }
        }
        Expr::Ternary {
            cond,
            then_expr,
            else_expr,
        } => {
            expr(cond, v, None, d);
            expr(then_expr, v, None, d);
            expr(else_expr, v, None, d);
        }
        Expr::Paren(inner) => expr(inner, v, function_name, d),
        Expr::Interp(parts) => {
            for part in parts {
                if let InterpPart::Value(value) = part {
                    expr(value, v, None, d);
                }
            }
        }
        Expr::Nil
        | Expr::Bool(_)
        | Expr::Number(_)
        | Expr::String(_)
        | Expr::Varargs
        | Expr::Vector(..) => {}
    }
}

/// The stack of names visible at the current point of a walk.
#[derive(Default)]
pub(super) struct Scope {
    names: Vec<(String, usize)>,
    marks: Vec<usize>,
}

impl Scope {
    pub(super) fn open(&mut self) {
        self.marks.push(self.names.len());
    }

    /// Close the innermost scope and return the bindings it held.
    pub(super) fn close(&mut self) -> Vec<usize> {
        let mark = self.marks.pop().unwrap_or(0);
        self.names.drain(mark..).map(|(_, id)| id).collect()
    }

    pub(super) fn push(&mut self, name: &str, id: usize) {
        self.names.push((name.to_string(), id));
    }

    pub(super) fn lookup(&self, name: &str) -> Option<usize> {
        self.names
            .iter()
            .rev()
            .find(|(n, _)| n == name)
            .map(|(_, id)| *id)
    }
}
