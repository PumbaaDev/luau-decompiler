// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 PumbaaDev - https://github.com/PumbaaDev/luau-decompiler

//! Turn `%*` format calls back into backtick strings.
//!
//! The Luau compiler lowers `` `a {x}` `` to `("a %*"):format(x)`, so the
//! reverse is exact whenever every specifier is `%*` or `%%`, the argument
//! count matches, and the last argument cannot expand to several values.

use std::collections::BTreeSet;

use crate::ast::{BinOp, Expr, InterpPart, Stat, TableField};
use crate::decompiler::emit::is_valid_identifier;

use super::walk::{walk_program, Decl, Depth, Visit};
use super::StringInterpMode;

/// Names the program declares or writes; a library global in this set cannot be
/// trusted to be the real library.
struct Written(BTreeSet<String>);

impl Visit for Written {
    fn declare(&mut self, name: &mut String, _decl: Decl) {
        self.0.insert(name.clone());
    }

    fn assign_stmt(&mut self, targets: &[Expr], _values: &[Expr]) {
        for target in targets {
            if let Expr::Name(name) = target {
                self.0.insert(name.clone());
            }
        }
    }
}

struct Pass {
    string_ok: bool,
    tostring_ok: bool,
    /// Bounds this pass's own recursion. Stopping early is safe here: every
    /// rewrite is local and exact, deeper nodes just keep their old form.
    depth: Depth,
}

pub(super) fn recover(stmts: &mut [Stat], mode: StringInterpMode) {
    let mut written = Written(BTreeSet::new());
    // A partial list of written names could call `string` the real library.
    if !walk_program(stmts, &mut written) {
        return;
    }
    let pass = Pass {
        depth: Depth::default(),
        string_ok: !written.0.contains("string"),
        tostring_ok: mode == StringInterpMode::Concat && !written.0.contains("tostring"),
    };
    pass.block(stmts);
}

fn spreads(e: &Expr) -> bool {
    matches!(
        e,
        Expr::Call { .. } | Expr::MethodCall { .. } | Expr::Varargs
    )
}

/// The text of a string literal. The lifter also carries some as a `Name`
/// that is not an identifier, which the emitter prints as a quoted string.
fn literal(e: &Expr) -> Option<&str> {
    match e {
        Expr::String(s) => Some(s),
        Expr::Name(n) if !is_valid_identifier(n) => Some(n),
        _ => None,
    }
}

/// True when `e` can sit inside `{ }` on one line. An expression nested past
/// the cap does not.
fn fits_in_braces(e: &Expr) -> bool {
    fits_within(e, &Depth::default())
}

fn fits_within(e: &Expr, d: &Depth) -> bool {
    let Some(_level) = d.enter() else {
        return false;
    };
    let fits = |e: &Expr| fits_within(e, d);
    match e {
        Expr::Function { .. } => false,
        Expr::Field { object, .. } => fits(object),
        Expr::Index { object, key } => fits(object) && fits(key),
        Expr::BinOp { left, right, .. } => fits(left) && fits(right),
        Expr::UnOp { operand, .. } => fits(operand),
        Expr::Call { func, args } => fits(func) && args.iter().all(fits),
        Expr::MethodCall { object, args, .. } => fits(object) && args.iter().all(fits),
        Expr::Table { fields } => fields.is_empty(),
        Expr::Ternary {
            cond,
            then_expr,
            else_expr,
        } => fits(cond) && fits(then_expr) && fits(else_expr),
        Expr::Paren(inner) => fits(inner),
        _ => true,
    }
}

/// Split a format string on `%*`. `None` when it holds any other specifier.
fn split_format(format: &str) -> Option<Vec<String>> {
    let mut segments = vec![String::new()];
    let mut chars = format.chars();
    while let Some(c) = chars.next() {
        if c != '%' {
            segments.last_mut()?.push(c);
            continue;
        }
        match chars.next()? {
            '%' => segments.last_mut()?.push('%'),
            '*' => segments.push(String::new()),
            _ => return None,
        }
    }
    Some(segments)
}

fn interpolate(format: &str, args: &[Expr]) -> Option<Expr> {
    let segments = split_format(format)?;
    if args.is_empty() || segments.len() != args.len() + 1 {
        return None;
    }
    if args.last().is_some_and(spreads) || !args.iter().all(fits_in_braces) {
        return None;
    }
    let mut parts = Vec::with_capacity(segments.len() + args.len());
    let mut values = args.iter();
    for segment in segments {
        if !segment.is_empty() {
            parts.push(InterpPart::Lit(segment));
        }
        if let Some(value) = values.next() {
            parts.push(InterpPart::Value(Box::new(value.clone())));
        }
    }
    Some(Expr::Interp(parts))
}

/// The operands of a `..` chain, left to right. Iterative: a chain is as deep
/// as it is long.
fn flatten_concat<'a>(e: &'a Expr, out: &mut Vec<&'a Expr>) {
    let mut pending = vec![e];
    while let Some(next) = pending.pop() {
        match next {
            Expr::BinOp {
                left,
                op: BinOp::Concat,
                right,
            } => {
                pending.push(right);
                pending.push(left);
            }
            other => out.push(other),
        }
    }
}

/// `"a" .. tostring(x)` as an interpolated string. Only literals and one-value
/// `tostring` calls qualify, since a bare `..` operand errors where `{}` would
/// not.
fn from_concat(e: &Expr) -> Option<Expr> {
    let mut operands = Vec::new();
    flatten_concat(e, &mut operands);
    let mut parts = Vec::with_capacity(operands.len());
    let (mut literals, mut values) = (0usize, 0usize);
    for operand in operands {
        if let Some(text) = literal(operand) {
            literals += 1;
            parts.push(InterpPart::Lit(text.to_string()));
            continue;
        }
        match operand {
            Expr::Interp(inner) => {
                literals += 1;
                parts.extend(inner.iter().cloned());
            }
            Expr::Call { func, args } => {
                let is_tostring = matches!(func.as_ref(), Expr::Name(n) if n == "tostring");
                let [arg] = args.as_slice() else {
                    return None;
                };
                if !is_tostring || spreads(arg) || !fits_in_braces(arg) {
                    return None;
                }
                values += 1;
                parts.push(InterpPart::Value(Box::new(arg.clone())));
            }
            _ => return None,
        }
    }
    (literals > 0 && values > 0).then_some(Expr::Interp(parts))
}

impl Pass {
    fn block(&self, stmts: &mut [Stat]) {
        for stmt in stmts {
            self.stat(stmt);
        }
    }

    fn exprs(&self, list: &mut [Expr]) {
        for e in list {
            self.expr(e);
        }
    }

    fn stat(&self, stmt: &mut Stat) {
        let Some(_level) = self.depth.enter() else {
            return;
        };
        match stmt {
            Stat::Local { values, .. } | Stat::Return { values } => self.exprs(values),
            Stat::Assign { targets, values } => {
                self.exprs(targets);
                self.exprs(values);
            }
            Stat::If {
                condition,
                then_body,
                elseif_clauses,
                else_body,
            } => {
                self.expr(condition);
                self.block(then_body);
                for (cond, body) in elseif_clauses {
                    self.expr(cond);
                    self.block(body);
                }
                if let Some(body) = else_body {
                    self.block(body);
                }
            }
            Stat::While { condition, body } | Stat::Repeat { body, condition } => {
                self.expr(condition);
                self.block(body);
            }
            Stat::NumericFor {
                start,
                stop,
                step,
                body,
                ..
            } => {
                self.expr(start);
                self.expr(stop);
                if let Some(step) = step {
                    self.expr(step);
                }
                self.block(body);
            }
            Stat::GenericFor {
                iterators, body, ..
            } => {
                self.exprs(iterators);
                self.block(body);
            }
            Stat::DoBlock { body } => self.block(body),
            // A statement must stay a call: a bare string is not a statement.
            Stat::ExprStat(e) => self.children(e),
            Stat::LocalFunction { func, .. } => self.expr(func),
            Stat::MethodFunction { receiver, func, .. } => {
                self.expr(receiver);
                self.expr(func);
            }
            Stat::Break | Stat::Continue | Stat::Comment(_) => {}
        }
    }

    fn expr(&self, e: &mut Expr) {
        let Some(_level) = self.depth.enter() else {
            return;
        };
        self.children(e);
        if let Some(replacement) = self.rewrite(e) {
            *e = replacement;
        }
    }

    fn rewrite(&self, e: &Expr) -> Option<Expr> {
        match e {
            Expr::MethodCall {
                object,
                method,
                args,
            } if method == "format" => interpolate(literal(object)?, args),
            Expr::Call { func, args } if self.string_ok => {
                let Expr::Field { object, field } = func.as_ref() else {
                    return None;
                };
                let is_format =
                    field == "format" && matches!(object.as_ref(), Expr::Name(n) if n == "string");
                let (format, rest) = args.split_first()?;
                if !is_format {
                    return None;
                }
                interpolate(literal(format)?, rest)
            }
            Expr::BinOp {
                op: BinOp::Concat, ..
            } if self.tostring_ok => from_concat(e),
            _ => None,
        }
    }

    fn children(&self, e: &mut Expr) {
        match e {
            Expr::Field { object, .. } => self.expr(object),
            Expr::Index { object, key } => {
                self.expr(object);
                self.expr(key);
            }
            Expr::BinOp { left, right, .. } => {
                self.expr(left);
                self.expr(right);
            }
            Expr::UnOp { operand, .. } => self.expr(operand),
            Expr::Call { func, args } => {
                self.expr(func);
                self.exprs(args);
            }
            Expr::MethodCall { object, args, .. } => {
                self.expr(object);
                self.exprs(args);
            }
            Expr::Function { body, .. } => self.block(body),
            Expr::Table { fields } => {
                for field in fields {
                    match field {
                        TableField::Sequential(value) | TableField::Named(_, value) => {
                            self.expr(value)
                        }
                        TableField::Indexed(key, value) => {
                            self.expr(key);
                            self.expr(value);
                        }
                    }
                }
            }
            Expr::Ternary {
                cond,
                then_expr,
                else_expr,
            } => {
                self.expr(cond);
                self.expr(then_expr);
                self.expr(else_expr);
            }
            Expr::Paren(inner) => self.expr(inner),
            Expr::Interp(parts) => {
                for part in parts {
                    if let InterpPart::Value(value) = part {
                        self.expr(value);
                    }
                }
            }
            Expr::Nil
            | Expr::Bool(_)
            | Expr::Number(_)
            | Expr::String(_)
            | Expr::Varargs
            | Expr::Name(_)
            | Expr::Vector(..) => {}
        }
    }
}
