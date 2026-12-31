// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 PumbaaDev - https://github.com/PumbaaDev/luau-decompiler

//! Phase 4 W6: name `local x = require(<path>)` locals after the module.
//!
//! The namer hands out `Shared`, `Functions`, ... through register hints, but
//! every step of a `game.A.B.Shared` GETTABLEKS chain also burns its field
//! name in the chunk-wide used-name set even though the chain collapses into
//! the `require(...)` argument. The require local then comes out as
//! `Shared2` / `Functions2` (or `value` / `value2` when no hint survived).
//!
//! This pass runs after temp folding, when the chain is already gone, and
//! renames the binding to the last path segment when that is unambiguous:
//! the segment is not mentioned anywhere in the proto (declared, assigned,
//! read, parameter, nested closure), the old name is declared exactly once,
//! and the old name is one the decompiler generated.

use crate::ast::{Expr, Stat, TableField};
use crate::decompiler::{is_valid_luau_identifier, is_well_known_global};

/// How an identifier slot is used.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Slot {
    Decl,
    Use,
    /// A bare name on the left of an assignment (`x = ...`).
    Write,
}

pub(super) fn walk_expr(e: &mut Expr, f: &mut dyn FnMut(&mut String, Slot)) {
    match e {
        Expr::Interp(parts) => crate::ast::InterpPart::values_mut(parts).for_each(|v| walk_expr(v, f)),
        Expr::Name(n) => f(n, Slot::Use),
        Expr::Field { object, .. } => walk_expr(object, f),
        Expr::Index { object, key } => {
            walk_expr(object, f);
            walk_expr(key, f);
        }
        Expr::BinOp { left, right, .. } => {
            walk_expr(left, f);
            walk_expr(right, f);
        }
        Expr::UnOp { operand, .. } => walk_expr(operand, f),
        Expr::Call { func, args } => {
            walk_expr(func, f);
            args.iter_mut().for_each(|a| walk_expr(a, f));
        }
        Expr::MethodCall { object, args, .. } => {
            walk_expr(object, f);
            args.iter_mut().for_each(|a| walk_expr(a, f));
        }
        Expr::Function { params, body, .. } => {
            params.iter_mut().for_each(|p| f(p, Slot::Decl));
            body.iter_mut().for_each(|s| walk_stat(s, f));
        }
        Expr::Table { fields } => {
            for fld in fields {
                match fld {
                    TableField::Sequential(v) | TableField::Named(_, v) => walk_expr(v, f),
                    TableField::Indexed(k, v) => {
                        walk_expr(k, f);
                        walk_expr(v, f);
                    }
                }
            }
        }
        Expr::Ternary {
            cond,
            then_expr,
            else_expr,
        } => {
            walk_expr(cond, f);
            walk_expr(then_expr, f);
            walk_expr(else_expr, f);
        }
        Expr::Paren(inner) => walk_expr(inner, f),
        Expr::Nil
        | Expr::Bool(_)
        | Expr::Number(_)
        | Expr::String(_)
        | Expr::Varargs
        | Expr::Vector(..) => {}
    }
}

pub(super) fn walk_stat(s: &mut Stat, f: &mut dyn FnMut(&mut String, Slot)) {
    match s {
        Stat::Local { names, values } => {
            names.iter_mut().for_each(|n| f(n, Slot::Decl));
            values.iter_mut().for_each(|v| walk_expr(v, f));
        }
        Stat::Assign { targets, values } => {
            for t in targets.iter_mut() {
                match t {
                    Expr::Name(n) => f(n, Slot::Write),
                    other => walk_expr(other, f),
                }
            }
            values.iter_mut().for_each(|v| walk_expr(v, f));
        }
        Stat::If {
            condition,
            then_body,
            elseif_clauses,
            else_body,
        } => {
            walk_expr(condition, f);
            then_body.iter_mut().for_each(|x| walk_stat(x, f));
            for (c, body) in elseif_clauses {
                walk_expr(c, f);
                body.iter_mut().for_each(|x| walk_stat(x, f));
            }
            if let Some(eb) = else_body {
                eb.iter_mut().for_each(|x| walk_stat(x, f));
            }
        }
        Stat::While { condition, body } | Stat::Repeat { body, condition } => {
            walk_expr(condition, f);
            body.iter_mut().for_each(|x| walk_stat(x, f));
        }
        Stat::NumericFor {
            var,
            start,
            stop,
            step,
            body,
        } => {
            f(var, Slot::Decl);
            walk_expr(start, f);
            walk_expr(stop, f);
            if let Some(st) = step {
                walk_expr(st, f);
            }
            body.iter_mut().for_each(|x| walk_stat(x, f));
        }
        Stat::GenericFor {
            vars,
            iterators,
            body,
        } => {
            vars.iter_mut().for_each(|v| f(v, Slot::Decl));
            iterators.iter_mut().for_each(|i| walk_expr(i, f));
            body.iter_mut().for_each(|x| walk_stat(x, f));
        }
        Stat::Return { values } => values.iter_mut().for_each(|v| walk_expr(v, f)),
        Stat::DoBlock { body } => body.iter_mut().for_each(|x| walk_stat(x, f)),
        Stat::ExprStat(e) => walk_expr(e, f),
        Stat::LocalFunction { name, func } => {
            f(name, Slot::Decl);
            walk_expr(func, f);
        }
        Stat::MethodFunction { receiver, func, .. } => {
            walk_expr(receiver, f);
            walk_expr(func, f);
        }
        Stat::Break | Stat::Continue | Stat::Comment(_) => {}
    }
}

/// `(declarations of `old`, mentions of `new` in any slot)`.
fn count_slots(stmts: &mut [Stat], old: &str, new: &str) -> (usize, usize) {
    let (mut decls, mut mentions) = (0usize, 0usize);
    let mut f = |n: &mut String, slot: Slot| {
        if n == old && slot == Slot::Decl {
            decls += 1;
        }
        if n == new {
            mentions += 1;
        }
    };
    stmts.iter_mut().for_each(|s| walk_stat(s, &mut f));
    (decls, mentions)
}

fn rename_everywhere(stmts: &mut [Stat], old: &str, new: &str) {
    let mut f = |n: &mut String, _slot: Slot| {
        if n == old {
            *n = new.to_string();
        }
    };
    stmts.iter_mut().for_each(|s| walk_stat(s, &mut f));
}

/// The module name a `require(arg)` argument spells out: the last field of a
/// path, a string key, or the child named by `:WaitForChild("X")`.
fn require_tail(arg: &Expr) -> Option<String> {
    let tail = match arg {
        Expr::Field { field, .. } => field.clone(),
        Expr::Index { key, .. } => match key.as_ref() {
            Expr::String(s) => s.clone(),
            _ => return None,
        },
        Expr::MethodCall { method, args, .. }
            if matches!(
                method.as_str(),
                "WaitForChild" | "FindFirstChild" | "FindFirstChildWhichIsA"
            ) =>
        {
            match args.first() {
                Some(Expr::String(s)) => s.clone(),
                _ => return None,
            }
        }
        _ => return None,
    };
    (is_valid_luau_identifier(&tail) && !is_well_known_global(&tail)).then_some(tail)
}

pub(super) fn strip_trailing_digits(s: &str) -> &str {
    s.trim_end_matches(|c: char| c.is_ascii_digit())
}

/// Names the decompiler minted for a require result, as opposed to a name
/// recovered from debug info or written by a person.
fn is_generated_require_name(old: &str, tail: &str) -> bool {
    if old == tail {
        return false;
    }
    let base = strip_trailing_digits(old);
    // `Shared2` for `...Shared`, or a bare `value`, `value7`, `v12`, `call3`.
    base == tail || matches!(base, "value" | "v" | "call" | "result")
}

/// Walk the block structure of this proto (not into function bodies, which
/// were handled when their own proto was lifted) and collect candidates.
fn collect_candidates(stmts: &[Stat], out: &mut Vec<(String, String)>) {
    for s in stmts {
        match s {
            Stat::Local { names, values } if names.len() == 1 && values.len() == 1 => {
                // `local Prize2 = a and a:FindFirstChild("Prize")`: the child's
                // name was burned by the CALL's own hint, so the local got `2`.
                if let Some(child) = super::chain_literal_name(&values[0]) {
                    if names[0] != child && strip_trailing_digits(&names[0]) == child {
                        out.push((names[0].clone(), child));
                    }
                }
                if let Expr::Call { func, args } = &values[0] {
                    if matches!(func.as_ref(), Expr::Name(n) if n == "require") && args.len() == 1 {
                        if let Some(tail) = require_tail(&args[0]) {
                            if is_generated_require_name(&names[0], &tail) {
                                out.push((names[0].clone(), tail));
                            }
                        }
                    }
                }
            }
            Stat::If {
                then_body,
                elseif_clauses,
                else_body,
                ..
            } => {
                collect_candidates(then_body, out);
                for (_, b) in elseif_clauses {
                    collect_candidates(b, out);
                }
                if let Some(eb) = else_body {
                    collect_candidates(eb, out);
                }
            }
            Stat::While { body, .. }
            | Stat::Repeat { body, .. }
            | Stat::NumericFor { body, .. }
            | Stat::GenericFor { body, .. }
            | Stat::DoBlock { body } => collect_candidates(body, out),
            _ => {}
        }
    }
}

/// The bodies of the functions written directly in `stmts` (not the ones
/// nested inside those).
/// `(params, body)` of each function written directly in a statement list.
pub(super) type FnList<'a> = Vec<(&'a mut Vec<String>, &'a mut Vec<Stat>)>;

/// `deep == false` stops at the statement's own expressions: functions inside
/// its child blocks are left to the caller's block recursion.
pub(super) fn direct_functions<'a>(stmts: &'a mut [Stat], out: &mut FnList<'a>, deep: bool) {
    fn expr<'a>(e: &'a mut Expr, out: &mut FnList<'a>) {
        match e {
            Expr::Function { params, body, .. } => out.push((params, body)),
            Expr::Field { object, .. } => expr(object, out),
            Expr::Index { object, key } => {
                expr(object, out);
                expr(key, out);
            }
            Expr::BinOp { left, right, .. } => {
                expr(left, out);
                expr(right, out);
            }
            Expr::UnOp { operand, .. } => expr(operand, out),
            Expr::Call { func, args } => {
                expr(func, out);
                args.iter_mut().for_each(|a| expr(a, out));
            }
            Expr::MethodCall { object, args, .. } => {
                expr(object, out);
                args.iter_mut().for_each(|a| expr(a, out));
            }
            Expr::Table { fields } => {
                for f in fields {
                    match f {
                        TableField::Sequential(v) | TableField::Named(_, v) => expr(v, out),
                        TableField::Indexed(k, v) => {
                            expr(k, out);
                            expr(v, out);
                        }
                    }
                }
            }
            Expr::Ternary {
                cond,
                then_expr,
                else_expr,
            } => {
                expr(cond, out);
                expr(then_expr, out);
                expr(else_expr, out);
            }
            Expr::Paren(inner) => expr(inner, out),
            _ => {}
        }
    }
    for s in stmts {
        match s {
            Stat::Local { values, .. } => values.iter_mut().for_each(|v| expr(v, out)),
            Stat::Assign { targets, values } => {
                targets.iter_mut().for_each(|t| expr(t, out));
                values.iter_mut().for_each(|v| expr(v, out));
            }
            Stat::If {
                condition,
                then_body,
                elseif_clauses,
                else_body,
            } => {
                expr(condition, out);
                if deep {
                    direct_functions(then_body, out, deep);
                }
                for (c, body) in elseif_clauses {
                    expr(c, out);
                    if deep {
                        direct_functions(body, out, deep);
                    }
                }
                if let Some(eb) = else_body {
                    if deep {
                        direct_functions(eb, out, deep);
                    }
                }
            }
            Stat::While { condition, body } | Stat::Repeat { body, condition } => {
                expr(condition, out);
                if deep {
                    direct_functions(body, out, deep);
                }
            }
            Stat::NumericFor {
                start,
                stop,
                step,
                body,
                ..
            } => {
                expr(start, out);
                expr(stop, out);
                if let Some(st) = step {
                    expr(st, out);
                }
                if deep {
                    direct_functions(body, out, deep);
                }
            }
            Stat::GenericFor {
                iterators, body, ..
            } => {
                iterators.iter_mut().for_each(|i| expr(i, out));
                if deep {
                    direct_functions(body, out, deep);
                }
            }
            Stat::Return { values } => values.iter_mut().for_each(|v| expr(v, out)),
            Stat::DoBlock { body } => {
                if deep {
                    direct_functions(body, out, deep);
                }
            }
            Stat::ExprStat(e) => expr(e, out),
            Stat::LocalFunction { func, .. } => expr(func, out),
            Stat::MethodFunction { receiver, func, .. } => {
                expr(receiver, out);
                expr(func, out);
            }
            Stat::Break | Stat::Continue | Stat::Comment(_) => {}
        }
    }
}

pub(super) fn direct_function_bodies<'a>(stmts: &'a mut [Stat], out: &mut Vec<&'a mut Vec<Stat>>) {
    let mut fns: FnList<'a> = Vec::new();
    direct_functions(stmts, &mut fns, true);
    out.extend(fns.into_iter().map(|(_, b)| b));
}

/// Rename generated require / child locals, in this scope and in every
/// function written inside it.
pub(super) fn name_require_locals(stmts: &mut Vec<Stat>) {
    rename_scope(stmts);
    let mut bodies = Vec::new();
    direct_function_bodies(stmts, &mut bodies);
    for body in bodies {
        name_require_locals(body);
    }
}

fn rename_scope(stmts: &mut Vec<Stat>) {
    let mut candidates = Vec::new();
    collect_candidates(stmts, &mut candidates);
    for (old, tail) in candidates {
        let (decls, mentions) = count_slots(stmts, &old, &tail);
        if decls != 1 || mentions != 0 {
            continue;
        }
        rename_everywhere(stmts, &old, &tail);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn field(obj: Expr, name: &str) -> Expr {
        Expr::Field {
            object: Box::new(obj),
            field: name.to_string(),
        }
    }

    fn require_of(tail: &str) -> Expr {
        let path = field(
            field(field(Expr::Name("game".into()), "ReplicatedStorage"), "Library"),
            tail,
        );
        Expr::Call {
            func: Box::new(Expr::Name("require".into())),
            args: vec![path],
        }
    }

    fn local(name: &str, value: Expr) -> Stat {
        Stat::Local {
            names: vec![name.to_string()],
            values: vec![value],
        }
    }

    fn reader(name: &str) -> Stat {
        // a closure that reads the require result as an upvalue
        Stat::ExprStat(Expr::Function {
            params: vec![],
            is_vararg: false,
            body: vec![Stat::ExprStat(Expr::Call {
                func: Box::new(field(Expr::Name(name.into()), "Go")),
                args: vec![],
            })],
        })
    }

    fn declared(stmts: &[Stat]) -> Vec<String> {
        stmts
            .iter()
            .filter_map(|s| match s {
                Stat::Local { names, .. } => Some(names[0].clone()),
                _ => None,
            })
            .collect()
    }

    #[test]
    fn renames_value_and_suffixed_require_locals_including_closure_reads() {
        let mut stmts = vec![
            local("value", require_of("Shared")),
            local("Functions2", require_of("Functions")),
            reader("value"),
            reader("Functions2"),
        ];
        name_require_locals(&mut stmts);
        assert_eq!(declared(&stmts), vec!["Shared", "Functions"]);
        let Stat::ExprStat(Expr::Function { body, .. }) = &stmts[2] else {
            panic!("closure expected")
        };
        let Stat::ExprStat(Expr::Call { func, .. }) = &body[0] else {
            panic!("call expected")
        };
        assert!(matches!(func.as_ref(), Expr::Field { object, .. }
            if matches!(object.as_ref(), Expr::Name(n) if n == "Shared")));
    }

    #[test]
    fn keeps_name_when_tail_is_already_mentioned_or_old_name_redeclared() {
        // `Shared` is already a real binding: renaming would collide.
        let mut stmts = vec![
            local("Shared", Expr::Nil),
            local("value", require_of("Shared")),
        ];
        name_require_locals(&mut stmts);
        assert_eq!(declared(&stmts), vec!["Shared", "value"]);

        // `value` declared twice: cannot tell the bindings apart.
        let mut stmts = vec![
            local("value", require_of("Shared")),
            local("value", Expr::Nil),
        ];
        name_require_locals(&mut stmts);
        assert_eq!(declared(&stmts), vec!["value", "value"]);
    }

    #[test]
    fn never_renames_to_a_global_or_renames_a_real_name() {
        let mut stmts = vec![
            local("value", require_of("game")),
            local("MyCustomName", require_of("Shared")),
        ];
        name_require_locals(&mut stmts);
        assert_eq!(declared(&stmts), vec!["value", "MyCustomName"]);
    }
}
