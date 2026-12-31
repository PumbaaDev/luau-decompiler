// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 PumbaaDev - https://github.com/PumbaaDev/luau-decompiler

//! p11_w26: recover the `local` declaration of a register whose header was
//! structured away.
//!
//! ── THE BUG ─────────────────────────────────────────────────────────────
//! The lifter tracks "already declared" per REGISTER. When a register is
//! reused after the scope that declared it has closed (a `for k2, v in ...`
//! loop variable, a branch-arm temp), the later write is emitted as a bare
//! `k2 = 0`. Nothing declares it in scope, so the output writes a GLOBAL:
//!
//! ```luau
//! for k2, GetAttribute657 in ipairs(GetAttribute3435) do ... end   -- L642
//! ...
//! k2 = 0                                   -- L806: global, shared by every bolt
//! local function updateSegments(...) ... math.clamp(k2, 0, 1) ... end
//! ```
//!
//! (`svc_119_01182` / `02467` L806; `nil_0_00158` `v3 = math.rad(..)` x26;
//! `svc_17_00198` `v2`/`v3`; the obfuscated-VM `J2128`, `self147`, ...)
//! `free_var_decls` cannot help: it only hoists names that are bound NOWHERE
//! in the chunk, and `k2` is bound by the unrelated `for` at L642.
//!
//! ── THE FIX ─────────────────────────────────────────────────────────────
//! Run once per proto, right after the proto's lift is final (children are
//! already done, so a free name inside a child body is a capture). A name `n`
//! is a LOST LOCAL of this proto when every one of these holds:
//!
//!   1. some occurrence of `n` in the proto's tree resolves to no lexical
//!      binding (a free occurrence), and there is at least one free write
//!      AND one free read (written-never-read orphans are left alone: they
//!      are more likely a misnamed merge write, and declaring them would hide
//!      a lost value);
//!   2. `n` is not a parameter and not one of the proto's upvalue names
//!      (those belong to an enclosing proto);
//!   3. the bytecode never touches a GLOBAL named `n` anywhere in the chunk
//!      (no GETGLOBAL / SETGLOBAL / GETIMPORT root of that name), and `n` is
//!      not a known Luau/Roblox global.
//!
//! Given (3), every free reference to `n` currently reads or writes a global
//! nothing else in the program uses, so declaring it only re-wires those
//! references among themselves.
//!
//! Placement, most precise first:
//!   A. GROUPS: every free occurrence lies after a plain `n = <expr without n>`
//!      that sits directly in an enclosing block of this proto's own code.
//!      Each such write becomes `local n = <expr>` (a temp reused in several
//!      arms becomes one local per arm, exactly the original register webs).
//!   B. LCA: otherwise, the innermost block of the proto's own code holding
//!      every free occurrence gets `local n` before its first occurrence (or
//!      that occurrence, when it is a plain write, becomes the declaration) -
//!      but ONLY when, walking forward from there, every read of `n` in the
//!      proto's own code is preceded on every path by a write.
//!   C. TOP: otherwise, when the proto's OWN code writes `n` (so `n` can only
//!      be this proto's register), `local n` goes before the first top-level
//!      statement that uses it: a loop-carried register (VM dispatch loops)
//!      keeps its value across iterations and is no longer shared across
//!      calls. A name only written inside nested closures is left alone.
//!
//! Kill switch: `LUAU_NO_LOST_LOCAL_DECL=1`. Trace: `LUAU_LOST_LOCAL_TRACE=1`.

use crate::ast::{Expr, Stat, TableField};
use std::collections::{BTreeMap, HashMap, HashSet};

pub(crate) fn disabled() -> bool {
    std::env::var_os("LUAU_NO_LOST_LOCAL_DECL").is_some()
}

fn trace() -> bool {
    std::env::var_os("LUAU_LOST_LOCAL_TRACE").is_some()
}

/// Declare the lost locals of one proto body. Returns the names declared.
pub(crate) fn recover(
    stmts: &mut Vec<Stat>,
    params: &HashSet<String>,
    upvals: &HashSet<String>,
    globals: &HashSet<String>,
) -> Vec<String> {
    let mut counts: BTreeMap<String, (u32, u32)> = BTreeMap::new();
    {
        let mut scope = Scope::default();
        for p in params {
            scope.bind(p);
        }
        collect_block(stmts, &mut scope, &mut counts);
    }
    let mut done = Vec::new();
    for (n, (w, r)) in counts {
        if w == 0 || r == 0 {
            continue;
        }
        if n.is_empty()
            || n == "self"
            || params.contains(&n)
            || upvals.contains(&n)
            || globals.contains(&n)
            || crate::decompiler::free_var_decls::is_known_global(&n)
        {
            continue;
        }
        let how = if matches!(group_block(stmts, &n, false), Some(_)) {
            let _ = group_block(stmts, &n, true);
            "group"
        } else if lca_apply(stmts, &n) {
            "lca"
        } else if own_free_writes(stmts, &n) > 0 && declare_top(stmts, &n, true) {
            // C. A free write in this proto's OWN code that is neither a
            // param, an upvalue nor a global can only be this proto's
            // register. Reads that may run before a write in path-insensitive
            // terms are loop-carried (a VM dispatch loop): declare once at
            // the proto's top level so the value survives iterations, as the
            // register does, without being shared across calls or protos.
            "top"
        } else {
            if trace() {
                eprintln!("LOSTLOCAL\tskip\t{}\tw={} r={}", n, w, r);
            }
            continue;
        };
        if trace() {
            eprintln!("LOSTLOCAL\t{}\t{}\tw={} r={}", how, n, w, r);
        }
        done.push(n);
    }
    done
}

// ── free-name collection (all names, scope-aware) ───────────────────────

#[derive(Default)]
struct Scope {
    bound: HashMap<String, u32>,
}

impl Scope {
    fn bind(&mut self, n: &str) {
        *self.bound.entry(n.to_string()).or_insert(0) += 1;
    }
    fn unbind(&mut self, n: &str) {
        if let Some(c) = self.bound.get_mut(n) {
            *c -= 1;
            if *c == 0 {
                self.bound.remove(n);
            }
        }
    }
    fn is_bound(&self, n: &str) -> bool {
        self.bound.contains_key(n)
    }
}

fn collect_block(block: &[Stat], scope: &mut Scope, out: &mut BTreeMap<String, (u32, u32)>) {
    let mut local_binds: Vec<String> = Vec::new();
    for st in block {
        collect_stat(st, scope, out, &mut local_binds);
    }
    for n in &local_binds {
        scope.unbind(n);
    }
}

fn collect_scoped(
    block: &[Stat],
    extra: &[String],
    tail: Option<&Expr>,
    scope: &mut Scope,
    out: &mut BTreeMap<String, (u32, u32)>,
) {
    for n in extra {
        scope.bind(n);
    }
    let mut local_binds: Vec<String> = Vec::new();
    for st in block {
        collect_stat(st, scope, out, &mut local_binds);
    }
    if let Some(c) = tail {
        collect_expr(c, scope, out);
    }
    for n in &local_binds {
        scope.unbind(n);
    }
    for n in extra {
        scope.unbind(n);
    }
}

fn collect_stat(
    st: &Stat,
    scope: &mut Scope,
    out: &mut BTreeMap<String, (u32, u32)>,
    binds: &mut Vec<String>,
) {
    match st {
        Stat::Local { names, values } => {
            for v in values {
                collect_expr(v, scope, out);
            }
            for n in names {
                scope.bind(n);
                binds.push(n.clone());
            }
        }
        Stat::Assign { targets, values } => {
            for v in values {
                collect_expr(v, scope, out);
            }
            for t in targets {
                match t {
                    Expr::Name(n) => {
                        if !scope.is_bound(n) {
                            out.entry(n.clone()).or_insert((0, 0)).0 += 1;
                        }
                    }
                    other => collect_expr(other, scope, out),
                }
            }
        }
        Stat::If {
            condition,
            then_body,
            elseif_clauses,
            else_body,
        } => {
            collect_expr(condition, scope, out);
            collect_block(then_body, scope, out);
            for (c, b) in elseif_clauses {
                collect_expr(c, scope, out);
                collect_block(b, scope, out);
            }
            if let Some(b) = else_body {
                collect_block(b, scope, out);
            }
        }
        Stat::While { condition, body } => {
            collect_expr(condition, scope, out);
            collect_block(body, scope, out);
        }
        Stat::Repeat { body, condition } => {
            collect_scoped(body, &[], Some(condition), scope, out);
        }
        Stat::NumericFor {
            var,
            start,
            stop,
            step,
            body,
        } => {
            collect_expr(start, scope, out);
            collect_expr(stop, scope, out);
            if let Some(s) = step {
                collect_expr(s, scope, out);
            }
            collect_scoped(body, std::slice::from_ref(var), None, scope, out);
        }
        Stat::GenericFor {
            vars,
            iterators,
            body,
        } => {
            for e in iterators {
                collect_expr(e, scope, out);
            }
            collect_scoped(body, vars, None, scope, out);
        }
        Stat::Return { values } => {
            for v in values {
                collect_expr(v, scope, out);
            }
        }
        Stat::DoBlock { body } => collect_block(body, scope, out),
        Stat::ExprStat(e) => collect_expr(e, scope, out),
        Stat::LocalFunction { name, func } => {
            scope.bind(name);
            binds.push(name.clone());
            collect_expr(func, scope, out);
        }
        Stat::MethodFunction { receiver, func, .. } => {
            collect_expr(receiver, scope, out);
            collect_expr(func, scope, out);
        }
        Stat::Break | Stat::Continue | Stat::Comment(_) => {}
    }
}

fn collect_expr(e: &Expr, scope: &mut Scope, out: &mut BTreeMap<String, (u32, u32)>) {
    match e {
        Expr::Name(n) => {
            if !scope.is_bound(n) {
                out.entry(n.clone()).or_insert((0, 0)).1 += 1;
            }
        }
        Expr::Function { params, body, .. } => {
            collect_scoped(body, params, None, scope, out);
        }
        other => for_each_child_expr(other, &mut |c| collect_expr(c, scope, out)),
    }
}

/// Visit the direct sub-expressions of a non-Name, non-Function expression.
fn for_each_child_expr(e: &Expr, f: &mut dyn FnMut(&Expr)) {
    match e {
        Expr::Interp(parts) => crate::ast::InterpPart::values(parts).for_each(f),
        Expr::Field { object, .. } => f(object),
        Expr::Index { object, key } => {
            f(object);
            f(key);
        }
        Expr::BinOp { left, right, .. } => {
            f(left);
            f(right);
        }
        Expr::UnOp { operand, .. } => f(operand),
        Expr::Call { func, args } => {
            f(func);
            for a in args {
                f(a);
            }
        }
        Expr::MethodCall { object, args, .. } => {
            f(object);
            for a in args {
                f(a);
            }
        }
        Expr::Table { fields } => {
            for fl in fields {
                match fl {
                    TableField::Sequential(v) | TableField::Named(_, v) => f(v),
                    TableField::Indexed(k, v) => {
                        f(k);
                        f(v);
                    }
                }
            }
        }
        Expr::Ternary {
            cond,
            then_expr,
            else_expr,
        } => {
            f(cond);
            f(then_expr);
            f(else_expr);
        }
        Expr::Paren(inner) => f(inner),
        Expr::Function { .. }
        | Expr::Name(_)
        | Expr::Nil
        | Expr::Bool(_)
        | Expr::Number(_)
        | Expr::String(_)
        | Expr::Varargs
        | Expr::Vector(..) => {}
    }
}

// ── single-name occurrence counting (scope-aware for `n` only) ──────────

/// Free occurrences of `n` in an expression, nested function bodies included
/// (a function whose params bind `n` hides its body).
fn occ_expr(e: &Expr, n: &str) -> usize {
    match e {
        Expr::Name(x) => (x == n) as usize,
        Expr::Function { params, body, .. } => {
            if params.iter().any(|p| p == n) {
                0
            } else {
                occ_block(body, n)
            }
        }
        other => {
            let mut c = 0;
            for_each_child_expr(other, &mut |s| c += occ_expr(s, n));
            c
        }
    }
}

/// Occurrences of `n` in the proto's OWN code of an expression: nested
/// function bodies are skipped (those are captures, they run later).
fn reads_own(e: &Expr, n: &str) -> usize {
    match e {
        Expr::Name(x) => (x == n) as usize,
        Expr::Function { .. } => 0,
        other => {
            let mut c = 0;
            for_each_child_expr(other, &mut |s| c += reads_own(s, n));
            c
        }
    }
}

/// Does this statement bind `n` for the rest of its block?
fn binds(st: &Stat, n: &str) -> bool {
    match st {
        Stat::Local { names, .. } => names.iter().any(|x| x == n),
        Stat::LocalFunction { name, .. } => name == n,
        _ => false,
    }
}

/// Free occurrences of `n` in the statement's own expressions (conditions,
/// values, assignment targets, loop headers) - not in its child blocks.
fn occ_stat_own(st: &Stat, n: &str) -> usize {
    match st {
        Stat::Local { values, .. } => values.iter().map(|v| occ_expr(v, n)).sum(),
        Stat::Assign { targets, values } => {
            let mut c: usize = values.iter().map(|v| occ_expr(v, n)).sum();
            for t in targets {
                c += occ_expr(t, n);
            }
            c
        }
        Stat::If {
            condition,
            elseif_clauses,
            ..
        } => occ_expr(condition, n) + elseif_clauses.iter().map(|(c, _)| occ_expr(c, n)).sum::<usize>(),
        Stat::While { condition, .. } => occ_expr(condition, n),
        Stat::Repeat { .. } => 0,
        Stat::NumericFor {
            start, stop, step, ..
        } => occ_expr(start, n) + occ_expr(stop, n) + step.as_ref().map_or(0, |s| occ_expr(s, n)),
        Stat::GenericFor { iterators, .. } => iterators.iter().map(|e| occ_expr(e, n)).sum(),
        Stat::Return { values } => values.iter().map(|v| occ_expr(v, n)).sum(),
        Stat::ExprStat(e) => occ_expr(e, n),
        Stat::LocalFunction { name, func } => {
            if name == n {
                0
            } else {
                occ_expr(func, n)
            }
        }
        Stat::MethodFunction { receiver, func, .. } => occ_expr(receiver, n) + occ_expr(func, n),
        Stat::DoBlock { .. } | Stat::Break | Stat::Continue | Stat::Comment(_) => 0,
    }
}

/// Free occurrences of `n` in a repeat body together with its condition
/// (the condition sees the body's locals).
fn occ_repeat(body: &[Stat], cond: &Expr, n: &str) -> usize {
    let mut c = 0;
    for st in body {
        if binds(st, n) {
            return c + occ_stat_own(st, n);
        }
        c += occ_stat_total(st, n);
    }
    c + occ_expr(cond, n)
}

fn occ_stat_total(st: &Stat, n: &str) -> usize {
    let own = occ_stat_own(st, n);
    own + match st {
        Stat::If {
            then_body,
            elseif_clauses,
            else_body,
            ..
        } => {
            occ_block(then_body, n)
                + elseif_clauses.iter().map(|(_, b)| occ_block(b, n)).sum::<usize>()
                + else_body.as_ref().map_or(0, |b| occ_block(b, n))
        }
        Stat::While { body, .. } | Stat::DoBlock { body } => occ_block(body, n),
        Stat::Repeat { body, condition } => occ_repeat(body, condition, n),
        Stat::NumericFor { var, body, .. } => {
            if var == n {
                0
            } else {
                occ_block(body, n)
            }
        }
        Stat::GenericFor { vars, body, .. } => {
            if vars.iter().any(|v| v == n) {
                0
            } else {
                occ_block(body, n)
            }
        }
        _ => 0,
    }
}

fn occ_block(block: &[Stat], n: &str) -> usize {
    let mut c = 0;
    for st in block {
        if binds(st, n) {
            return c + occ_stat_own(st, n);
        }
        c += occ_stat_total(st, n);
    }
    c
}

// ── placement A: groups ─────────────────────────────────────────────────

/// `n = <expr>` with no other occurrence of `n` in the statement.
/// `Some(true)` = single target (convertible to `local n = ...`),
/// `Some(false)` = multi-target (needs a `local n` inserted before it).
fn pure_write(st: &Stat, n: &str) -> Option<bool> {
    if let Stat::Assign { targets, values } = st {
        let hits = targets
            .iter()
            .filter(|t| matches!(t, Expr::Name(x) if x == n))
            .count();
        if hits != 1 {
            return None;
        }
        if values.iter().any(|v| occ_expr(v, n) > 0) {
            return None;
        }
        if targets
            .iter()
            .any(|t| !matches!(t, Expr::Name(_)) && occ_expr(t, n) > 0)
        {
            return None;
        }
        return Some(targets.len() == 1);
    }
    None
}

fn declare_at(block: &mut Vec<Stat>, i: usize, n: &str) {
    if pure_write(&block[i], n) == Some(true) {
        if let Stat::Assign { values, .. } = std::mem::replace(&mut block[i], Stat::Break) {
            block[i] = Stat::Local {
                names: vec![n.to_string()],
                values,
            };
        }
        return;
    }
    block.insert(
        i,
        Stat::Local {
            names: vec![n.to_string()],
            values: Vec::new(),
        },
    );
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum End {
    /// `n` is still free when the block ends.
    Open,
    /// The rest of the block is bound (a group started, or a real binding).
    Closed,
}

/// `None` when some free occurrence of `n` is not covered by a group.
/// With `apply`, every group-starting write becomes a declaration.
fn group_block(block: &mut Vec<Stat>, n: &str, apply: bool) -> Option<End> {
    let mut i = 0;
    while i < block.len() {
        if pure_write(&block[i], n).is_some() {
            if apply {
                declare_at(block, i, n);
            }
            return Some(End::Closed);
        }
        if binds(&block[i], n) {
            if occ_stat_own(&block[i], n) > 0 {
                return None;
            }
            return Some(End::Closed);
        }
        if occ_stat_own(&block[i], n) > 0 {
            return None;
        }
        match &mut block[i] {
            Stat::If {
                then_body,
                elseif_clauses,
                else_body,
                ..
            } => {
                group_block(then_body, n, apply)?;
                for (_, b) in elseif_clauses.iter_mut() {
                    group_block(b, n, apply)?;
                }
                if let Some(b) = else_body {
                    group_block(b, n, apply)?;
                }
            }
            Stat::While { body, .. } | Stat::DoBlock { body } => {
                group_block(body, n, apply)?;
            }
            Stat::Repeat { body, condition } => {
                let end = group_block(body, n, apply)?;
                if end == End::Open && occ_expr(condition, n) > 0 {
                    return None;
                }
            }
            Stat::NumericFor { var, body, .. } => {
                if var != n {
                    group_block(body, n, apply)?;
                }
            }
            Stat::GenericFor { vars, body, .. } => {
                if !vars.iter().any(|v| v == n) {
                    group_block(body, n, apply)?;
                }
            }
            _ => {}
        }
        i += 1;
    }
    Some(End::Open)
}

// ── placement C: proto top level ────────────────────────────────────────

/// Free writes of `n` in the proto's own code (nested function bodies are
/// skipped: a write there is an upvalue store).
fn own_free_writes(block: &[Stat], n: &str) -> usize {
    let mut c = 0;
    for st in block {
        if binds(st, n) {
            return c;
        }
        match st {
            Stat::Assign { targets, .. } => {
                c += targets
                    .iter()
                    .filter(|t| matches!(t, Expr::Name(x) if x == n))
                    .count();
            }
            Stat::If {
                then_body,
                elseif_clauses,
                else_body,
                ..
            } => {
                c += own_free_writes(then_body, n);
                for (_, b) in elseif_clauses {
                    c += own_free_writes(b, n);
                }
                if let Some(b) = else_body {
                    c += own_free_writes(b, n);
                }
            }
            Stat::While { body, .. } | Stat::DoBlock { body } | Stat::Repeat { body, .. } => {
                c += own_free_writes(body, n);
            }
            Stat::NumericFor { var, body, .. } => {
                if var != n {
                    c += own_free_writes(body, n);
                }
            }
            Stat::GenericFor { vars, body, .. } => {
                if !vars.iter().any(|v| v == n) {
                    c += own_free_writes(body, n);
                }
            }
            _ => {}
        }
    }
    c
}

/// `local n` before the first top-level statement holding an occurrence,
/// when no read OUTSIDE a loop can run before a write (that read would be a
/// hole - a lost value - not a loop-carried register).
fn declare_top(block: &mut Vec<Stat>, n: &str, apply: bool) -> bool {
    for i in 0..block.len() {
        let st = &block[i];
        if binds(st, n) {
            if occ_stat_own(st, n) == 0 {
                return false;
            }
        } else if occ_stat_total(st, n) == 0 {
            continue;
        }
        if da_block_in(&block[i..], n, false, true, false).is_err() {
            return false;
        }
        if !apply {
            return true;
        }
        block.insert(
            i,
            Stat::Local {
                names: vec![n.to_string()],
                values: Vec::new(),
            },
        );
        return true;
    }
    false
}

// ── placement B: innermost common block + definite assignment ───────────

fn lca_apply(block: &mut Vec<Stat>, n: &str) -> bool {
    // Occurrences per statement, stopping at a statement that rebinds `n`.
    let mut idxs: Vec<usize> = Vec::new();
    for (i, st) in block.iter().enumerate() {
        if binds(st, n) {
            if occ_stat_own(st, n) > 0 {
                idxs.push(i);
            }
            break;
        }
        if occ_stat_total(st, n) > 0 {
            idxs.push(i);
        }
    }
    let Some(&first) = idxs.first() else {
        return false;
    };
    if idxs.len() == 1 && occ_stat_own(&block[first], n) == 0 && !binds(&block[first], n) {
        // Every occurrence is inside this one statement's child blocks: if they
        // all sit in ONE child block, the common block is deeper.
        let mut only: Option<usize> = None;
        let mut nblocks = 0usize;
        {
            let kids = child_block_occ(&block[first], n);
            for (k, c) in kids.iter().enumerate() {
                if *c > 0 {
                    nblocks += 1;
                    only = Some(k);
                }
            }
        }
        if nblocks == 1 {
            if let Some(k) = only {
                if let Some(child) = nth_child_block(&mut block[first], k) {
                    return lca_apply(child, n);
                }
            }
        }
    }
    if da_block(&block[first..], n, false).is_err() {
        return false;
    }
    declare_at(block, first, n);
    true
}

/// Occurrence count of `n` per child block of a statement, in a fixed order
/// shared with [`nth_child_block`]. A repeat body counts its condition; a
/// repeat whose condition holds an occurrence is reported as two blocks so
/// it is never descended into (the declaration must dominate the condition).
fn child_block_occ(st: &Stat, n: &str) -> Vec<usize> {
    match st {
        Stat::If {
            then_body,
            elseif_clauses,
            else_body,
            ..
        } => {
            let mut v = vec![occ_block(then_body, n)];
            for (_, b) in elseif_clauses {
                v.push(occ_block(b, n));
            }
            if let Some(b) = else_body {
                v.push(occ_block(b, n));
            }
            v
        }
        Stat::While { body, .. } | Stat::DoBlock { body } => vec![occ_block(body, n)],
        Stat::Repeat { body, condition } => {
            if occ_expr(condition, n) > 0 {
                vec![1, 1]
            } else {
                vec![occ_block(body, n)]
            }
        }
        Stat::NumericFor { var, body, .. } => {
            vec![if var == n { 0 } else { occ_block(body, n) }]
        }
        Stat::GenericFor { vars, body, .. } => {
            vec![if vars.iter().any(|v| v == n) { 0 } else { occ_block(body, n) }]
        }
        _ => Vec::new(),
    }
}

fn nth_child_block(st: &mut Stat, k: usize) -> Option<&mut Vec<Stat>> {
    match st {
        Stat::If {
            then_body,
            elseif_clauses,
            else_body,
            ..
        } => {
            if k == 0 {
                return Some(then_body);
            }
            let ne = elseif_clauses.len();
            if k <= ne {
                return Some(&mut elseif_clauses[k - 1].1);
            }
            if k == ne + 1 {
                return else_body.as_mut();
            }
            None
        }
        Stat::While { body, .. }
        | Stat::DoBlock { body }
        | Stat::Repeat { body, .. }
        | Stat::NumericFor { body, .. }
        | Stat::GenericFor { body, .. } => (k == 0).then_some(body),
        _ => None,
    }
}

/// Definite assignment of `n` over the proto's own code, first-iteration
/// semantics. `Ok(Some(a))` = falls through with assigned-state `a`,
/// `Ok(None)` = every path leaves the block, `Err` = a read of `n` can run
/// before any write.
fn da_block(block: &[Stat], n: &str, a: bool) -> Result<Option<bool>, ()> {
    da_block_in(block, n, a, false, false)
}

/// `relaxed`: reads inside a loop body are not checked (placement C: a
/// loop-carried register is written by an earlier iteration).
fn da_block_in(
    block: &[Stat],
    n: &str,
    mut a: bool,
    relaxed: bool,
    in_loop: bool,
) -> Result<Option<bool>, ()> {
    let chk = |e: &Expr, a: bool| -> Result<(), ()> {
        if !a && !(relaxed && in_loop) && reads_own(e, n) > 0 {
            Err(())
        } else {
            Ok(())
        }
    };
    for st in block {
        if binds(st, n) {
            if let Stat::Local { values, .. } = st {
                for v in values {
                    chk(v, a)?;
                }
            }
            return Ok(Some(a));
        }
        match st {
            Stat::Local { values, .. } => {
                for v in values {
                    chk(v, a)?;
                }
            }
            Stat::Assign { targets, values } => {
                for v in values {
                    chk(v, a)?;
                }
                let mut writes = false;
                for t in targets {
                    match t {
                        Expr::Name(x) if x == n => writes = true,
                        Expr::Name(_) => {}
                        other => chk(other, a)?,
                    }
                }
                if writes {
                    a = true;
                }
            }
            Stat::ExprStat(e) => chk(e, a)?,
            Stat::Return { values } => {
                for v in values {
                    chk(v, a)?;
                }
                return Ok(None);
            }
            Stat::Break | Stat::Continue => return Ok(None),
            Stat::If {
                condition,
                then_body,
                elseif_clauses,
                else_body,
            } => {
                chk(condition, a)?;
                let mut outs: Vec<Option<bool>> = vec![da_block_in(then_body, n, a, relaxed, in_loop)?];
                for (c, b) in elseif_clauses {
                    chk(c, a)?;
                    outs.push(da_block_in(b, n, a, relaxed, in_loop)?);
                }
                match else_body {
                    Some(b) => outs.push(da_block_in(b, n, a, relaxed, in_loop)?),
                    None => outs.push(Some(a)),
                }
                let live: Vec<bool> = outs.into_iter().flatten().collect();
                if live.is_empty() {
                    return Ok(None);
                }
                a = live.iter().all(|x| *x);
            }
            Stat::While { condition, body } => {
                chk(condition, a)?;
                da_block_in(body, n, a, relaxed, true)?;
            }
            Stat::Repeat { body, condition } => {
                if let Some(x) = da_block_in(body, n, a, relaxed, true)? {
                    let body_binds = body.iter().any(|s| binds(s, n));
                    if !body_binds && !relaxed {
                        chk(condition, x)?;
                    }
                }
            }
            Stat::NumericFor {
                var,
                start,
                stop,
                step,
                body,
            } => {
                chk(start, a)?;
                chk(stop, a)?;
                if let Some(s) = step {
                    chk(s, a)?;
                }
                if var != n {
                    da_block_in(body, n, a, relaxed, true)?;
                }
            }
            Stat::GenericFor {
                vars,
                iterators,
                body,
            } => {
                for e in iterators {
                    chk(e, a)?;
                }
                if !vars.iter().any(|v| v == n) {
                    da_block_in(body, n, a, relaxed, true)?;
                }
            }
            Stat::DoBlock { body } => match da_block_in(body, n, a, relaxed, in_loop)? {
                None => return Ok(None),
                Some(x) => a = x,
            },
            Stat::LocalFunction { .. } => {}
            Stat::MethodFunction { receiver, .. } => chk(receiver, a)?,
            Stat::Comment(_) => {}
        }
    }
    Ok(Some(a))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn name(s: &str) -> Expr {
        Expr::Name(s.to_string())
    }
    fn assign(n: &str, v: Expr) -> Stat {
        Stat::Assign {
            targets: vec![name(n)],
            values: vec![v],
        }
    }
    fn call(f: &str, args: Vec<Expr>) -> Stat {
        Stat::ExprStat(Expr::Call {
            func: Box::new(name(f)),
            args,
        })
    }
    fn run(stmts: &mut Vec<Stat>) -> Vec<String> {
        recover(stmts, &HashSet::new(), &HashSet::new(), &HashSet::new())
    }
    fn emit(stmts: &[Stat]) -> String {
        let mut s = String::new();
        crate::decompiler::emit::emit_block(&mut s, stmts, 0);
        s
    }

    #[test]
    fn reused_loop_var_name_gets_local_at_its_write() {
        // for k2 in ipairs(t) do print(k2) end ; k2 = 0 ; f = function() print(k2) end
        let mut s = vec![
            Stat::GenericFor {
                vars: vec!["k2".into()],
                iterators: vec![Expr::Call {
                    func: Box::new(name("ipairs")),
                    args: vec![name("t")],
                }],
                body: vec![call("print", vec![name("k2")])],
            },
            assign("k2", Expr::Number(0.0)),
            Stat::LocalFunction {
                name: "upd".into(),
                func: Expr::Function {
                    params: vec![],
                    is_vararg: false,
                    body: vec![call("print", vec![name("k2")])],
                },
            },
        ];
        assert_eq!(run(&mut s), vec!["k2".to_string()]);
        assert!(emit(&s).contains("local k2 = 0"), "{}", emit(&s));
    }

    #[test]
    fn branch_join_is_declared_before_the_if_not_inside_an_arm() {
        let mut s = vec![
            Stat::If {
                condition: name("c"),
                then_body: vec![assign("v3", Expr::Number(1.0))],
                elseif_clauses: vec![],
                else_body: Some(vec![assign("v3", Expr::Number(2.0))]),
            },
            call("print", vec![name("v3")]),
        ];
        assert_eq!(run(&mut s), vec!["v3".to_string()]);
        let out = emit(&s);
        assert!(out.starts_with("local v3\nif c then"), "{}", out);
        assert!(!out.contains("local v3 = 1"), "{}", out);
    }

    #[test]
    fn read_before_any_write_is_left_alone() {
        let mut s = vec![
            call("print", vec![name("v3")]),
            assign("v3", Expr::Number(1.0)),
            call("print", vec![name("v3")]),
        ];
        assert!(run(&mut s).is_empty());
        assert!(!emit(&s).contains("local v3"));
    }

    #[test]
    fn loop_carried_register_is_declared_outside_the_loop() {
        // while c do if s then print(v) end ; v = 1 end
        let mut s = vec![Stat::While {
            condition: name("c"),
            body: vec![
                Stat::If {
                    condition: name("s"),
                    then_body: vec![call("print", vec![name("v")])],
                    elseif_clauses: vec![],
                    else_body: None,
                },
                assign("v", Expr::Number(1.0)),
            ],
        }];
        assert_eq!(run(&mut s), vec!["v".to_string()]);
        let out = emit(&s);
        assert!(out.starts_with("local v\nwhile c do"), "{}", out);
    }

    #[test]
    fn upvalue_and_global_names_are_never_declared() {
        let mut s = vec![assign("x", Expr::Number(1.0)), call("print", vec![name("x")])];
        let up: HashSet<String> = ["x".to_string()].into_iter().collect();
        assert!(recover(&mut s, &HashSet::new(), &up, &HashSet::new()).is_empty());
        assert!(recover(&mut s, &HashSet::new(), &HashSet::new(), &up).is_empty());
        assert!(recover(&mut s, &up, &HashSet::new(), &HashSet::new()).is_empty());
        assert!(!emit(&s).contains("local x"));
    }
}
