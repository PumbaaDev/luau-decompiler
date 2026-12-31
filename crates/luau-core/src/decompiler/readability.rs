// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 PumbaaDev - https://github.com/PumbaaDev/luau-decompiler

//! p4_w7: two readability passes that only remove noise.
//!
//! 1. [`fold_alias_copies`]: `local B = A` where `A` is a local that is never
//!    reassigned and `B` is read exactly once is replaced by `A` at that read.
//!    The lifter emits these for the `COPY` an `and`/`or` chain makes of its
//!    left operand (`local B = A; local C = B and A:Find("x")`). Because `A`
//!    can never change after its declaration, `A` and `B` hold the same value
//!    for as long as both exist, so the read can move to `A` at any distance.
//!    Refused when `A` is assigned anywhere (closures included), declared more
//!    than once in the function (any shadow could rebind it at the read), not
//!    a local that is in scope at the copy (a parameter, upvalue or global may
//!    be changed by a call), or when `B` is assigned or read more than once.
//!
//! 2. [`flatten_free_do_blocks`]: a `do ... end` is flattened into its parent
//!    only when that cannot change the number of live locals at any point nor
//!    what any name resolves to:
//!      * the body declares no local of its own (nothing to scope), or
//!      * the `do` is the LAST statement of its block, so its locals are live
//!        until the block ends either way. Not for a `repeat` body: its `until`
//!        condition would start to see the body's locals.
//!    A body that ends in `return`/`break`/`continue` is only flattened when
//!    the `do` is last (those must end a block).
//!    The `do` blocks made by `local_pressure` to free slots (they scope locals
//!    that are not last) are left alone: removing them can exceed Luau's limit
//!    of 200 live locals.

use super::local_pressure::{
    census_block, expr_children_mut, stat_blocks_mut, stat_exprs_mut, Census,
};
use crate::ast::{Expr, Stat, TableField};
use std::collections::HashSet;

// ---------------------------------------------------------------------------
// Alias copies
// ---------------------------------------------------------------------------

/// Fold single-use alias copies in a whole function body (closures included).
pub fn fold_alias_copies(stmts: &mut Vec<Stat>) {
    let mut census = Census::default();
    census_block(stmts, &mut census, false);
    // Cheap exit: a copy needs a name that is read once and declared once.
    let mut assigned = HashSet::new();
    assigned_in_block(stmts, &mut assigned);
    let mut cx = Cx {
        census,
        assigned,
        scopes: Vec::new(),
    };
    fold_block(stmts, &mut cx);
}

struct Cx {
    census: Census,
    /// Names that are the target of a plain assignment anywhere (closures too).
    assigned: HashSet<String>,
    /// Binders in scope at the statement being visited, innermost last.
    scopes: Vec<HashSet<String>>,
}

impl Cx {
    fn in_scope(&self, n: &str) -> bool {
        self.scopes.iter().any(|s| s.contains(n))
    }
    fn count(
        &self,
        map: fn(&Census) -> &std::collections::HashMap<String, usize>,
        n: &str,
    ) -> usize {
        map(&self.census).get(n).copied().unwrap_or(0)
    }
    fn bind(&mut self, n: &str) {
        if let Some(top) = self.scopes.last_mut() {
            top.insert(n.to_string());
        }
    }
}

fn assigned_in_block(stmts: &mut [Stat], out: &mut HashSet<String>) {
    for s in stmts.iter_mut() {
        if let Stat::Assign { targets, .. } = s {
            for t in targets.iter() {
                if let Expr::Name(n) = t {
                    out.insert(n.clone());
                }
            }
        }
        stat_exprs_mut(s, &mut |e| assigned_in_expr(e, out));
        stat_blocks_mut(s, &mut |b| assigned_in_block(b, out));
    }
}

fn assigned_in_expr(e: &mut Expr, out: &mut HashSet<String>) {
    if let Expr::Function { body, .. } = e {
        assigned_in_block(body, out);
        return;
    }
    expr_children_mut(e, &mut |c| assigned_in_expr(c, out));
}

/// `local B = A` with a plain name on the right.
fn alias_pair(s: &Stat) -> Option<(&str, &str)> {
    match s {
        Stat::Local { names, values } if names.len() == 1 && values.len() == 1 => {
            match &values[0] {
                Expr::Name(a) if *a != names[0] => Some((names[0].as_str(), a.as_str())),
                _ => None,
            }
        }
        _ => None,
    }
}

fn foldable(cx: &Cx, rest: &mut [Stat], b: &str, a: &str) -> bool {
    cx.count(|c| &c.uses, b) == 1
        && cx.count(|c| &c.decls, b) == 1
        && !cx.assigned.contains(b)
        && cx.count(|c| &c.decls, a) == 1
        && !cx.assigned.contains(a)
        && cx.in_scope(a)
        && count_reads_in_block(rest, b) == 1
}

fn count_reads_in_block(stmts: &mut [Stat], n: &str) -> usize {
    let mut k = 0;
    for s in stmts.iter_mut() {
        stat_exprs_mut(s, &mut |e| k += count_reads_in_expr(e, n));
        stat_blocks_mut(s, &mut |b| k += count_reads_in_block(b, n));
    }
    k
}

fn count_reads_in_expr(e: &mut Expr, n: &str) -> usize {
    match e {
        Expr::Name(x) => usize::from(x == n),
        Expr::Function { body, .. } => count_reads_in_block(body, n),
        _ => {
            let mut k = 0;
            expr_children_mut(e, &mut |c| k += count_reads_in_expr(c, n));
            k
        }
    }
}

fn rename_in_block(stmts: &mut [Stat], from: &str, to: &str) {
    for s in stmts.iter_mut() {
        stat_exprs_mut(s, &mut |e| rename_in_expr(e, from, to));
        stat_blocks_mut(s, &mut |b| rename_in_block(b, from, to));
    }
}

fn rename_in_expr(e: &mut Expr, from: &str, to: &str) {
    match e {
        Expr::Name(x) if x == from => *x = to.to_string(),
        Expr::Function { body, .. } => rename_in_block(body, from, to),
        _ => expr_children_mut(e, &mut |c| rename_in_expr(c, from, to)),
    }
}

// ---------------------------------------------------------------------------
// Path copies (p5_w10)
// ---------------------------------------------------------------------------
//
// `local B = a.b.c` read exactly once, by the very next statement, with nothing
// that can run before the read inside that statement: the read can take the
// path itself. Unlike the alias fold above there is no distance, so no proof
// about `a` is needed: no code runs between the copy and the read, so `a.b.c`
// evaluates to the same value in the same order relative to every effect.
//
// A statement only counts when B is on its *eager spine*: evaluated once,
// unconditionally, and before anything that can run user code (a call, an
// index/field read that may hit `__index`, an operator that may hit a
// metamethod). Refused for loop conditions (re-read), closure bodies (read
// later), the right side of `and`/`or` and ternary arms (may not run), nested
// blocks, and assignment targets.
//
// Self-comparisons are never touched: `v ~= v` is the NaN test and a value
// read from bytecode cannot be proved non-NaN. A copy compared with itself is
// read twice, so it is not single-use and stays.

/// Longest path a copy may carry into its read (keeps folded lines readable).
const MAX_PATH_DEPTH: usize = 6;

/// Number of links in a field/index path rooted at a name, else `None`.
/// Index keys must be a name or a constant (reading them runs nothing).
fn path_depth(e: &Expr) -> Option<usize> {
    match e {
        Expr::Name(_) => Some(1),
        Expr::Field { object, .. } => path_depth(object).map(|d| d + 1),
        Expr::Index { object, key }
            if matches!(
                **key,
                Expr::Name(_) | Expr::String(_) | Expr::Number(_) | Expr::Bool(_)
            ) =>
        {
            path_depth(object).map(|d| d + 1)
        }
        _ => None,
    }
}

/// `local B = <path of depth >= 2>`. Depth 1 is the alias fold's job.
fn path_copy(s: &Stat) -> Option<(&str, &Expr)> {
    match s {
        Stat::Local { names, values } if names.len() == 1 && values.len() == 1 => {
            let d = path_depth(&values[0])?;
            (2..=MAX_PATH_DEPTH)
                .contains(&d)
                .then(|| (names[0].as_str(), &values[0]))
        }
        _ => None,
    }
}

/// An expression whose evaluation cannot run user code.
fn runs_nothing(e: &Expr) -> bool {
    match e {
        Expr::Nil
        | Expr::Bool(_)
        | Expr::Number(_)
        | Expr::String(_)
        | Expr::Varargs
        | Expr::Name(_)
        | Expr::Vector(..)
        | Expr::Function { .. } => true,
        Expr::Paren(i) => runs_nothing(i),
        Expr::UnOp {
            op: crate::ast::UnOp::Not,
            operand,
        } => runs_nothing(operand),
        Expr::BinOp {
            left,
            op: crate::ast::BinOp::And | crate::ast::BinOp::Or,
            right,
        } => runs_nothing(left) && runs_nothing(right),
        Expr::Table { fields } => fields.iter().all(|f| match f {
            TableField::Sequential(v) | TableField::Named(_, v) => runs_nothing(v),
            TableField::Indexed(k, v) => runs_nothing(k) && runs_nothing(v),
        }),
        _ => false,
    }
}

/// Walks one statement's expressions in evaluation order and swaps the single
/// read of `b` for `path` if nothing that can run user code came first.
struct Spine<'a> {
    b: &'a str,
    path: &'a Expr,
    /// User code may already have run at this point.
    eff: bool,
    done: bool,
    blocked: bool,
}

impl Spine<'_> {
    fn visit(&mut self, e: &mut Expr) {
        if self.blocked || self.done {
            return;
        }
        match e {
            Expr::Interp(parts) => {
                crate::ast::InterpPart::values_mut(parts).for_each(|v| self.visit(v));
                self.eff = true;
            }
            Expr::Name(n) if n == self.b => {
                if self.eff {
                    self.blocked = true;
                } else {
                    *e = self.path.clone();
                    self.done = true;
                }
            }
            Expr::Function { body, .. } => {
                if count_reads_in_block(body, self.b) > 0 {
                    self.blocked = true;
                }
            }
            Expr::Field { object, .. } => {
                self.visit(object);
                self.eff = true;
            }
            Expr::Index { object, key } => {
                self.visit(object);
                self.visit(key);
                self.eff = true;
            }
            Expr::BinOp {
                left,
                op: crate::ast::BinOp::And | crate::ast::BinOp::Or,
                right,
            } => {
                self.visit(left);
                // the right side may never run: it cannot host the read
                if count_reads_in_expr(right, self.b) > 0 {
                    self.blocked = true;
                } else if !runs_nothing(right) {
                    self.eff = true;
                }
            }
            Expr::BinOp { left, right, .. } => {
                self.visit(left);
                self.visit(right);
                self.eff = true;
            }
            Expr::UnOp { op, operand } => {
                self.visit(operand);
                if !matches!(op, crate::ast::UnOp::Not) {
                    self.eff = true;
                }
            }
            Expr::Call { func, args } => {
                self.visit(func);
                args.iter_mut().for_each(|a| self.visit(a));
                self.eff = true;
            }
            Expr::MethodCall { object, args, .. } => {
                self.visit(object);
                args.iter_mut().for_each(|a| self.visit(a));
                self.eff = true;
            }
            Expr::Table { fields } => {
                for f in fields.iter_mut() {
                    match f {
                        TableField::Sequential(v) | TableField::Named(_, v) => self.visit(v),
                        TableField::Indexed(k, v) => {
                            self.visit(k);
                            self.visit(v);
                        }
                    }
                }
            }
            Expr::Ternary {
                cond,
                then_expr,
                else_expr,
            } => {
                self.visit(cond);
                if count_reads_in_expr(then_expr, self.b) + count_reads_in_expr(else_expr, self.b)
                    > 0
                {
                    self.blocked = true;
                } else if !(runs_nothing(then_expr) && runs_nothing(else_expr)) {
                    self.eff = true;
                }
            }
            Expr::Paren(inner) => self.visit(inner),
            Expr::Name(_)
            | Expr::Nil
            | Expr::Bool(_)
            | Expr::Number(_)
            | Expr::String(_)
            | Expr::Varargs
            | Expr::Vector(..) => {}
        }
    }
}

/// Put `path` at the one read of `b` in `s`, if that read is on `s`'s spine.
fn fold_path_into(s: &mut Stat, b: &str, path: &Expr) -> bool {
    let mut sp = Spine {
        b,
        path,
        eff: false,
        done: false,
        blocked: false,
    };
    match s {
        Stat::Local { values, .. } | Stat::Return { values } => {
            values.iter_mut().for_each(|e| sp.visit(e))
        }
        Stat::Assign { targets, values } => {
            if targets.iter_mut().any(|t| count_reads_in_expr(t, b) > 0) {
                return false;
            }
            // `a.b.c = v` reads `a.b` (user code) around the right side
            let walks_user_code = targets.iter().any(|t| match t {
                Expr::Field { object, .. } => !runs_nothing(object),
                Expr::Index { object, key } => !(runs_nothing(object) && runs_nothing(key)),
                _ => false,
            });
            sp.eff = walks_user_code;
            values.iter_mut().for_each(|e| sp.visit(e));
        }
        Stat::ExprStat(e) => sp.visit(e),
        Stat::If { condition, .. } => sp.visit(condition),
        Stat::NumericFor {
            start, stop, step, ..
        } => {
            sp.visit(start);
            sp.visit(stop);
            if let Some(st) = step {
                sp.visit(st);
            }
        }
        Stat::GenericFor { iterators, .. } => iterators.iter_mut().for_each(|e| sp.visit(e)),
        _ => return false,
    }
    // `b` is read once in the whole function, so a swap happens only at that
    // read; a refusal before it leaves the statement untouched.
    sp.done && !sp.blocked
}

fn fold_block(stmts: &mut Vec<Stat>, cx: &mut Cx) {
    cx.scopes.push(HashSet::new());
    let mut i = 0;
    while i < stmts.len() {
        let pair = alias_pair(&stmts[i]).map(|(b, a)| (b.to_string(), a.to_string()));
        if let Some((b, a)) = pair {
            if foldable(cx, &mut stmts[i + 1..], &b, &a) {
                rename_in_block(&mut stmts[i + 1..], &b, &a);
                stmts.remove(i);
                // uses[A] is unchanged: the copy's read of A left, B's read became A's.
                continue;
            }
        }
        let copy = path_copy(&stmts[i]).map(|(b, p)| (b.to_string(), p.clone()));
        if let Some((b, path)) = copy {
            if i + 1 < stmts.len()
                && cx.count(|c| &c.uses, &b) == 1
                && cx.count(|c| &c.decls, &b) == 1
                && !cx.assigned.contains(&b)
                && fold_path_into(&mut stmts[i + 1], &b, &path)
            {
                stmts.remove(i);
                // the path's names are read once, as before: only the place moved
                continue;
            }
        }
        fold_stat(&mut stmts[i], cx);
        match &stmts[i] {
            Stat::Local { names, .. } => names.clone().iter().for_each(|n| cx.bind(n)),
            Stat::LocalFunction { name, .. } => cx.bind(&name.clone()),
            _ => {}
        }
        i += 1;
    }
    cx.scopes.pop();
}

fn fold_stat(s: &mut Stat, cx: &mut Cx) {
    match s {
        Stat::LocalFunction { name, func } => {
            // the name is in scope inside its own body
            cx.bind(name);
            fold_expr(func, cx);
        }
        Stat::NumericFor {
            var,
            start,
            stop,
            step,
            body,
        } => {
            fold_expr(start, cx);
            fold_expr(stop, cx);
            if let Some(st) = step {
                fold_expr(st, cx);
            }
            cx.scopes.push([var.clone()].into_iter().collect());
            fold_block(body, cx);
            cx.scopes.pop();
        }
        Stat::GenericFor {
            vars,
            iterators,
            body,
        } => {
            iterators.iter_mut().for_each(|e| fold_expr(e, cx));
            cx.scopes.push(vars.iter().cloned().collect());
            fold_block(body, cx);
            cx.scopes.pop();
        }
        _ => {
            stat_exprs_mut(s, &mut |e| fold_expr(e, cx));
            stat_blocks_mut(s, &mut |b| fold_block(b, cx));
        }
    }
}

fn fold_expr(e: &mut Expr, cx: &mut Cx) {
    if let Expr::Function { params, body, .. } = e {
        cx.scopes.push(params.iter().cloned().collect());
        fold_block(body, cx);
        cx.scopes.pop();
        return;
    }
    expr_children_mut(e, &mut |c| fold_expr(c, cx));
}

// ---------------------------------------------------------------------------
// `do` blocks
// ---------------------------------------------------------------------------

/// Flatten `do ... end` blocks that scope nothing (see the module docs).
pub fn flatten_free_do_blocks(stmts: &mut Vec<Stat>) {
    flatten_block(stmts, false);
}

fn flatten_block(stmts: &mut Vec<Stat>, parent_is_repeat: bool) {
    // Inner blocks first, so a `do` that becomes the last statement of its
    // parent after its own children were flattened is seen.
    for s in stmts.iter_mut() {
        match s {
            Stat::Repeat { body, .. } => flatten_block(body, true),
            _ => stat_blocks_mut(s, &mut |b| flatten_block(b, false)),
        }
        stat_exprs_mut(s, &mut |e| flatten_in_expr(e));
    }
    while let Some(k) = (0..stmts.len()).find(|&k| flattenable(stmts, k, parent_is_repeat)) {
        let Stat::DoBlock { body } = stmts.remove(k) else {
            unreachable!("flattenable() only accepts a DoBlock");
        };
        stmts.splice(k..k, body);
    }
}

fn flatten_in_expr(e: &mut Expr) {
    if let Expr::Function { body, .. } = e {
        flatten_block(body, false);
        return;
    }
    expr_children_mut(e, &mut |c| flatten_in_expr(c));
}

fn flattenable(stmts: &[Stat], k: usize, parent_is_repeat: bool) -> bool {
    let Stat::DoBlock { body } = &stmts[k] else {
        return false;
    };
    let last = k + 1 == stmts.len();
    // `return`, `break` and `continue` must end their block.
    let ends_block = matches!(
        body.last(),
        Some(Stat::Return { .. } | Stat::Break | Stat::Continue)
    );
    if ends_block && !last {
        return false;
    }
    let declares = body
        .iter()
        .any(|s| matches!(s, Stat::Local { .. } | Stat::LocalFunction { .. }));
    !declares || (last && !parent_is_repeat)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::decompiler::emit::emit_block;

    fn name(n: &str) -> Expr {
        Expr::Name(n.to_string())
    }
    fn local(n: &str, v: Expr) -> Stat {
        Stat::Local {
            names: vec![n.to_string()],
            values: vec![v],
        }
    }
    fn method(obj: Expr, m: &str, arg: &str) -> Expr {
        Expr::MethodCall {
            object: Box::new(obj),
            method: m.to_string(),
            args: vec![Expr::String(arg.to_string())],
        }
    }
    fn and(l: Expr, r: Expr) -> Expr {
        Expr::BinOp {
            left: Box::new(l),
            op: crate::ast::BinOp::And,
            right: Box::new(r),
        }
    }
    fn call(f: &str) -> Expr {
        Expr::Call {
            func: Box::new(name(f)),
            args: vec![],
        }
    }
    fn stat_call(f: &str) -> Stat {
        Stat::ExprStat(call(f))
    }
    fn assign(t: &str, v: Expr) -> Stat {
        Stat::Assign {
            targets: vec![name(t)],
            values: vec![v],
        }
    }
    fn do_block(body: Vec<Stat>) -> Stat {
        Stat::DoBlock { body }
    }
    fn text(stmts: &[Stat]) -> String {
        let mut s = String::new();
        emit_block(&mut s, stmts, 0);
        s
    }
    fn do_count(t: &str) -> usize {
        t.lines().filter(|l| l.trim() == "do").count()
    }

    // ---- alias copies -----------------------------------------------------

    /// `local Prize = self:Find("Prize"); local Prize2 = Prize;
    ///  local Raffle = Prize2 and Prize:Find("Raffle")` is the shape the
    /// lifter emits for an and-chain. The copy is dead weight.
    #[test]
    fn alias_copy_of_a_stable_local_folds_into_its_one_read() {
        let mut stmts = vec![
            local("Prize", method(name("self"), "Find", "Prize")),
            local("Prize2", name("Prize")),
            local(
                "Raffle",
                and(name("Prize2"), method(name("Prize"), "Find", "Raffle")),
            ),
            stat_call("use"),
        ];
        fold_alias_copies(&mut stmts);
        let t = text(&stmts);
        assert!(!t.contains("Prize2"), "alias should be gone:\n{t}");
        assert!(
            t.contains("local Raffle = Prize and Prize:Find(\"Raffle\")"),
            "read moved to the source:\n{t}"
        );
    }

    /// A chain of copies (`B = A`, `C = B`) folds one link at a time.
    #[test]
    fn alias_chain_folds_to_the_root_local() {
        let mut stmts = vec![
            local("A", call("make")),
            local("B", name("A")),
            local("C", name("B")),
            Stat::ExprStat(Expr::Call {
                func: Box::new(name("use")),
                args: vec![name("C")],
            }),
        ];
        fold_alias_copies(&mut stmts);
        let t = text(&stmts);
        assert_eq!(t, "local A = make()\nuse(A)\n", "got:\n{t}");
    }

    /// If the source is reassigned, the copy keeps the OLD value: not an alias.
    #[test]
    fn alias_copy_is_kept_when_the_source_is_reassigned() {
        let mut stmts = vec![
            local("A", call("make")),
            local("B", name("A")),
            assign("A", call("other")),
            Stat::ExprStat(Expr::Call {
                func: Box::new(name("use")),
                args: vec![name("B")],
            }),
        ];
        fold_alias_copies(&mut stmts);
        let t = text(&stmts);
        assert!(t.contains("local B = A"), "must keep the copy:\n{t}");
    }

    /// Two reads: the copy names a value, folding would only duplicate `A`.
    #[test]
    fn alias_copy_is_kept_when_read_twice() {
        let mut stmts = vec![
            local("A", call("make")),
            local("B", name("A")),
            Stat::ExprStat(Expr::Call {
                func: Box::new(name("use")),
                args: vec![name("B"), name("B")],
            }),
        ];
        fold_alias_copies(&mut stmts);
        assert!(text(&stmts).contains("local B = A"));
    }

    /// A parameter, upvalue or global can change under a call: no proof.
    #[test]
    fn alias_copy_of_a_non_local_source_is_kept() {
        let mut stmts = vec![
            local("B", name("someGlobal")),
            Stat::ExprStat(Expr::Call {
                func: Box::new(name("use")),
                args: vec![name("B")],
            }),
        ];
        fold_alias_copies(&mut stmts);
        assert!(text(&stmts).contains("local B = someGlobal"));
    }

    /// The copy is assigned later: folding would write through to the source.
    #[test]
    fn alias_copy_is_kept_when_the_copy_is_written() {
        let mut stmts = vec![
            local("A", call("make")),
            local("B", name("A")),
            assign("B", call("other")),
        ];
        fold_alias_copies(&mut stmts);
        assert!(text(&stmts).contains("local B = A"));
    }

    /// A second `local A` in a nested scope could rebind `A` at the read.
    #[test]
    fn alias_copy_is_kept_when_the_source_name_is_declared_twice() {
        let inner = Stat::If {
            condition: name("c"),
            then_body: vec![
                local("A", call("shadow")),
                Stat::ExprStat(Expr::Call {
                    func: Box::new(name("use")),
                    args: vec![name("B")],
                }),
            ],
            elseif_clauses: vec![],
            else_body: None,
        };
        let mut stmts = vec![local("A", call("make")), local("B", name("A")), inner];
        fold_alias_copies(&mut stmts);
        assert!(text(&stmts).contains("local B = A"));
    }

    /// A global named like the copy, read BEFORE the copy, is not its read.
    #[test]
    fn alias_copy_with_no_read_after_it_is_kept() {
        let mut stmts = vec![
            local("A", call("make")),
            Stat::ExprStat(Expr::Call {
                func: Box::new(name("use")),
                args: vec![name("B")],
            }),
            local("B", name("A")),
        ];
        fold_alias_copies(&mut stmts);
        let t = text(&stmts);
        assert!(
            t.contains("local B = A") && t.contains("use(B)"),
            "got:\n{t}"
        );
    }

    // ---- path copies (p5_w10) ---------------------------------------------

    fn field(obj: Expr, f: &str) -> Expr {
        Expr::Field {
            object: Box::new(obj),
            field: f.to_string(),
        }
    }
    fn call_with(f: &str, args: Vec<Expr>) -> Expr {
        Expr::Call {
            func: Box::new(name(f)),
            args,
        }
    }
    fn ne(l: Expr, r: Expr) -> Expr {
        Expr::BinOp {
            left: Box::new(l),
            op: crate::ast::BinOp::NotEq,
            right: Box::new(r),
        }
    }
    fn if_then(cond: Expr, body: Vec<Stat>) -> Stat {
        Stat::If {
            condition: cond,
            then_body: body,
            elseif_clauses: vec![],
            else_body: None,
        }
    }

    /// RED->GREEN 1: `local Parent2 = Parent.Parent; local Config =
    /// Parent2.Config` is the shape w7 left behind (4,260 of 4,505 hits in
    /// StealAnEgg). Nothing runs between the copy and its read, so the read
    /// can take the path itself, and the chain folds link by link.
    #[test]
    fn field_path_copy_folds_into_the_next_statement_and_chains() {
        let mut stmts = vec![
            local("Parent2", field(name("Parent"), "Parent")),
            local("Config", field(name("Parent2"), "Config")),
            Stat::ExprStat(call_with("use", vec![name("Config")])),
        ];
        fold_alias_copies(&mut stmts);
        let t = text(&stmts);
        assert_eq!(t, "use(Parent.Parent.Config)\n", "got:\n{t}");
    }

    /// RED->GREEN 2: a method call on the copy keeps its receiver: the path
    /// is read once, in the same place, with nothing evaluated before it.
    #[test]
    fn field_path_copy_folds_into_a_method_receiver() {
        let mut stmts = vec![
            local("DescendantAdded", field(name("game"), "DescendantAdded")),
            local(
                "conn",
                method(name("DescendantAdded"), "Connect", "track"),
            ),
            stat_call("use"),
        ];
        fold_alias_copies(&mut stmts);
        let t = text(&stmts);
        assert!(
            t.contains("local conn = game.DescendantAdded:Connect(\"track\")"),
            "got:\n{t}"
        );
        assert!(!t.contains("local DescendantAdded"), "got:\n{t}");
    }

    /// An `if` condition is read exactly once, first: it folds.
    #[test]
    fn field_path_copy_folds_into_an_if_condition() {
        let mut stmts = vec![
            local("Visible", field(name("Frame"), "Visible")),
            if_then(name("Visible"), vec![stat_call("show")]),
        ];
        fold_alias_copies(&mut stmts);
        let t = text(&stmts);
        assert!(t.starts_with("if Frame.Visible then"), "got:\n{t}");
    }

    /// NEGATIVE CONTROL (NaN guard): `v ~= v` is the NaN test. `v` is read
    /// twice, so the copy is not single-use and the comparison must survive
    /// byte for byte; nothing may fold it to `false`/`true` or drop a side.
    #[test]
    fn nan_guard_self_compare_is_untouched() {
        let mut stmts = vec![
            local("v", call_with("coerce", vec![name("x")])),
            if_then(ne(name("v"), name("v")), vec![stat_call("bail")]),
        ];
        fold_alias_copies(&mut stmts);
        let t = text(&stmts);
        assert!(t.contains("if v ~= v then"), "NaN guard changed:\n{t}");
        assert!(t.contains("local v = coerce(x)"), "got:\n{t}");
    }

    /// NEGATIVE CONTROL (NaN guard through a path copy): the copy is read
    /// twice (`B ~= B`), so it must stay a named local.
    #[test]
    fn nan_guard_on_a_path_copy_keeps_the_copy() {
        let mut stmts = vec![
            local("B", field(name("a"), "b")),
            if_then(ne(name("B"), name("B")), vec![stat_call("bail")]),
        ];
        fold_alias_copies(&mut stmts);
        let t = text(&stmts);
        assert!(
            t.contains("local B = a.b") && t.contains("if B ~= B then"),
            "got:\n{t}"
        );
    }

    /// A call evaluated BEFORE the read could change the field: keep the copy.
    #[test]
    fn field_path_copy_is_kept_when_a_call_runs_before_the_read() {
        let mut stmts = vec![
            local("B", field(name("cfg"), "x")),
            local("r", call_with("f", vec![call("g"), name("B")])),
        ];
        fold_alias_copies(&mut stmts);
        assert!(text(&stmts).contains("local B = cfg.x"));
    }

    /// A call BETWEEN the copy and its read can change the field: keep it.
    #[test]
    fn field_path_copy_is_kept_across_an_intervening_call() {
        let mut stmts = vec![
            local("B", field(name("cfg"), "x")),
            stat_call("mutate"),
            Stat::ExprStat(call_with("use", vec![name("B")])),
        ];
        fold_alias_copies(&mut stmts);
        assert!(text(&stmts).contains("local B = cfg.x"));
    }

    /// A loop condition (or a closure body) is read many times / later.
    #[test]
    fn field_path_copy_is_kept_for_loop_conditions_and_closures() {
        let mut w = vec![
            local("B", field(name("cfg"), "x")),
            Stat::While {
                condition: name("B"),
                body: vec![stat_call("tick")],
            },
        ];
        fold_alias_copies(&mut w);
        assert!(text(&w).contains("local B = cfg.x"), "while:\n{}", text(&w));

        let closure = Expr::Function {
            params: vec![],
            is_vararg: false,
            body: vec![Stat::Return {
                values: vec![name("B")],
            }],
        };
        let mut c = vec![
            local("B", field(name("cfg"), "x")),
            local("f", closure),
            stat_call("use"),
        ];
        fold_alias_copies(&mut c);
        assert!(text(&c).contains("local B = cfg.x"), "closure:\n{}", text(&c));
    }

    /// The right side of `and`/`or` may never run: moving the read there
    /// would skip it. Keep the copy.
    #[test]
    fn field_path_copy_is_kept_on_a_short_circuit_right_side() {
        let mut stmts = vec![
            local("B", field(name("cfg"), "x")),
            local("r", and(name("c"), name("B"))),
            stat_call("use"),
        ];
        fold_alias_copies(&mut stmts);
        assert!(text(&stmts).contains("local B = cfg.x"));
    }

    // ---- do blocks --------------------------------------------------------

    /// A `do` that declares nothing scopes nothing.
    #[test]
    fn do_block_without_locals_is_flattened() {
        let mut stmts = vec![
            stat_call("before"),
            do_block(vec![stat_call("a"), assign("x", call("b"))]),
            stat_call("after"),
        ];
        flatten_free_do_blocks(&mut stmts);
        let t = text(&stmts);
        assert_eq!(do_count(&t), 0, "got:\n{t}");
        assert_eq!(t, "before()\na()\nx = b()\nafter()\n");
    }

    /// The trailing `do` of a block: its locals live to the block end anyway.
    /// This is the `do local function X ... end end` the pressure pass leaves
    /// as the last statement of an outer `do`.
    #[test]
    fn trailing_do_block_with_locals_is_flattened() {
        let outer = do_block(vec![
            local("keep", call("make")),
            do_block(vec![local("inner", call("f")), stat_call("g")]),
        ]);
        let mut stmts = vec![local("first", call("a")), outer, stat_call("after")];
        flatten_free_do_blocks(&mut stmts);
        let t = text(&stmts);
        // the outer `do` is NOT last in the file, so it stays; the inner one,
        // last in the outer body, goes.
        assert_eq!(do_count(&t), 1, "got:\n{t}");
        assert!(t.contains("local inner = f()"));
    }

    /// A `do` that scopes a local whose name is read after it must stay.
    #[test]
    fn do_block_that_scopes_a_local_before_more_code_stays() {
        let mut stmts = vec![
            do_block(vec![local("x", call("make")), stat_call("g")]),
            Stat::ExprStat(Expr::Call {
                func: Box::new(name("use")),
                args: vec![name("x")], // a GLOBAL x: the do keeps it out of reach
            }),
        ];
        flatten_free_do_blocks(&mut stmts);
        assert_eq!(do_count(&text(&stmts)), 1);
    }

    /// Freeing slots is the pressure pass's job: this `do` stays.
    #[test]
    fn slot_freeing_do_block_stays() {
        let mut stmts = vec![
            do_block(vec![
                local("a", call("f")),
                local("b", call("g")),
                stat_call("h"),
            ]),
            stat_call("after"),
        ];
        flatten_free_do_blocks(&mut stmts);
        assert_eq!(do_count(&text(&stmts)), 1);
    }

    /// `repeat do local x end until x`: flattening would let `until` see `x`.
    #[test]
    fn trailing_do_in_a_repeat_body_stays() {
        let mut stmts = vec![Stat::Repeat {
            body: vec![
                stat_call("step"),
                do_block(vec![local("done", call("check"))]),
            ],
            condition: name("done"),
        }];
        flatten_free_do_blocks(&mut stmts);
        assert_eq!(do_count(&text(&stmts)), 1, "got:\n{}", text(&stmts));
    }

    /// `do ... return end` followed by code cannot be spliced (return must end
    /// a block), but as the last statement it can.
    #[test]
    fn do_ending_in_return_is_only_flattened_when_last() {
        let ret = Stat::Return { values: vec![] };
        let mut mid = vec![
            do_block(vec![stat_call("a"), ret.clone()]),
            stat_call("after"),
        ];
        flatten_free_do_blocks(&mut mid);
        assert_eq!(do_count(&text(&mid)), 1);
        let mut last = vec![stat_call("before"), do_block(vec![stat_call("a"), ret])];
        flatten_free_do_blocks(&mut last);
        assert_eq!(do_count(&text(&last)), 0, "got:\n{}", text(&last));
    }

    /// Closure bodies are blocks too.
    #[test]
    fn do_blocks_inside_closures_are_flattened() {
        let func = Expr::Function {
            params: vec![],
            is_vararg: false,
            body: vec![do_block(vec![stat_call("a")]), stat_call("b")],
        };
        let mut stmts = vec![local("f", func)];
        flatten_free_do_blocks(&mut stmts);
        assert_eq!(do_count(&text(&stmts)), 0, "got:\n{}", text(&stmts));
    }
}
