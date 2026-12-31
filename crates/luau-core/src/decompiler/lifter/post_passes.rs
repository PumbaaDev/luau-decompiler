// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 PumbaaDev - https://github.com/PumbaaDev/luau-decompiler

//! Post-processing AST passes that polish the emitted statements.
//!
//! Extracted from `lifter.rs` as part of Phase B0.52P6 (part 3/3).  These
//! functions run AFTER instruction lifting and region structuring to clean
//! up the raw output:
//!
//! * `collapse_elseif_chains`             - nested `else if` -> `elseif`.
//! * `collapse_short_circuit_assignments` - `if X then a = X else a = B end`
//!                                          -> `a = X or B` and friends.
//! * `try_collapse_if_to_short_circuit`   - one-shot collapse helper.
//! * `single_name_assign`                 - detects `Name = expr` singletons.
//! * `inline_single_use_temps`            - folds `local t = expr; f(t)` into
//!                                           `f(expr)` when `t` has exactly
//!                                           one reader.
//! * `is_inlinable_literal`               - trivial-constant gate for inlining.
//! * `stmt_writes_name_recursive`         - detects writes that disqualify a
//!                                           multi-use inline candidate.
//! * `inline_pure_literals`               - Phase B0.51B: fold pure literal
//!                                           assignments into ALL their later
//!                                           reads until the name is
//!                                           reassigned.
//!
//! Helpers that stay in `lifter/mod.rs` (and are imported via `super::`):
//! `collect_names_in_expr`, `count_name_reads_in_stmt`, `expr_contains_call`,
//! `is_pure_expr`, `is_side_effect_call`, `read_is_inside_loop`,
//! `replace_name_in_stmt`, `stmt_reads_name`, `stmts_reassign_name`.

use crate::ast::{BinOp, Expr, Stat, TableField, UnOp};

use super::{
    collect_names_in_expr, count_name_reads_in_expr, count_name_reads_in_stmt, expr_contains_call, expr_references_name,
    is_pure_expr, is_side_effect_call, read_is_inside_loop,
    replace_name_in_stmt, replace_one_name_in_stmt,
    stmt_has_observable_side_effect, stmt_reads_name, stmt_reads_name_deep, stmt_writes_name,
    stmts_reassign_name,
};

// `Instant::now` panics on wasm32-unknown-unknown. These timers only feed the
// `LUAU_PASS_TIME` profile, so wasm gets a frozen clock.
#[cfg(not(target_arch = "wasm32"))]
use std::time::Instant as PassClock;

#[cfg(target_arch = "wasm32")]
struct PassClock;

#[cfg(target_arch = "wasm32")]
impl PassClock {
    fn now() -> Self {
        Self
    }

    fn elapsed(&self) -> std::time::Duration {
        std::time::Duration::ZERO
    }
}

/// p4_w5: does `e` evaluate a table constructor (outside any nested function
/// body)? Each evaluation of such an expression yields a NEW table, so moving
/// it to a position evaluated a different number of times changes identity.
fn expr_builds_table(e: &Expr) -> bool {
    match e {
        Expr::Interp(parts) => crate::ast::InterpPart::values(parts).any(expr_builds_table),
        Expr::Table { .. } => true,
        Expr::Function { .. } => false,
        Expr::Field { object, .. } => expr_builds_table(object),
        Expr::Index { object, key } => expr_builds_table(object) || expr_builds_table(key),
        Expr::BinOp { left, right, .. } => expr_builds_table(left) || expr_builds_table(right),
        Expr::UnOp { operand, .. } => expr_builds_table(operand),
        Expr::Call { func, args } => expr_builds_table(func) || args.iter().any(expr_builds_table),
        Expr::MethodCall { object, args, .. } => {
            expr_builds_table(object) || args.iter().any(expr_builds_table)
        }
        Expr::Ternary {
            cond,
            then_expr,
            else_expr,
        } => {
            expr_builds_table(cond) || expr_builds_table(then_expr) || expr_builds_table(else_expr)
        }
        Expr::Paren(inner) => expr_builds_table(inner),
        Expr::Nil
        | Expr::Bool(_)
        | Expr::Number(_)
        | Expr::String(_)
        | Expr::Varargs
        | Expr::Name(_)
        | Expr::Vector(..) => false,
    }
}

/// p4_w5: is some read of `name` inside `stmt` evaluated once per iteration
/// of a loop that `stmt` contains (a loop body, or a `while`/`repeat`
/// condition)? Unlike `read_is_inside_loop` this searches through `if` arms
/// and `do` blocks, so `if c then for .. do f(t) end end` answers true.
/// Loop headers (`for` start/stop/step/iterators) run once and do not count;
/// nested function bodies are left to the closure-capture guard.
fn stmt_reads_name_in_loop_deep(stmt: &Stat, name: &str) -> bool {
    let body_reads = |body: &[Stat]| body.iter().any(|s| stmt_reads_name(s, name));
    match stmt {
        Stat::While { condition, body } | Stat::Repeat { body, condition } => {
            super::expr_uses_name(condition, name) || body_reads(body)
        }
        Stat::NumericFor { body, .. } | Stat::GenericFor { body, .. } => body_reads(body),
        Stat::If {
            then_body,
            elseif_clauses,
            else_body,
            ..
        } => {
            then_body
                .iter()
                .any(|s| stmt_reads_name_in_loop_deep(s, name))
                || elseif_clauses
                    .iter()
                    .any(|(_, b)| b.iter().any(|s| stmt_reads_name_in_loop_deep(s, name)))
                || else_body
                    .as_ref()
                    .is_some_and(|b| b.iter().any(|s| stmt_reads_name_in_loop_deep(s, name)))
        }
        Stat::DoBlock { body } => body.iter().any(|s| stmt_reads_name_in_loop_deep(s, name)),
        _ => false,
    }
}

/// Recursively collapse nested if-else chains into elseif clauses.
///
/// Transforms:
///   if A then ... else if B then ... else ... end end
/// Into:
///   if A then ... elseif B then ... else ... end
pub(super) fn collapse_elseif_chains(stmts: &mut Vec<Stat>) {
    for stmt in stmts.iter_mut() {
        match stmt {
            Stat::If {
                then_body,
                elseif_clauses,
                else_body,
                ..
            } => {
                // Recurse into then/elseif/else bodies
                collapse_elseif_chains(then_body);
                for (_, body) in elseif_clauses.iter_mut() {
                    collapse_elseif_chains(body);
                }
                if let Some(ref mut eb) = else_body {
                    collapse_elseif_chains(eb);
                }

                // Now flatten: if else_body is a single If statement, pull it up as elseif
                loop {
                    let should_flatten = else_body.as_ref().map_or(false, |eb| {
                        eb.len() == 1 && matches!(&eb[0], Stat::If { .. })
                    });
                    if !should_flatten {
                        break;
                    }
                    let mut eb = else_body.take().unwrap();
                    if let Stat::If {
                        condition: inner_cond,
                        then_body: inner_then,
                        elseif_clauses: mut inner_elseifs,
                        else_body: inner_else,
                    } = eb.remove(0)
                    {
                        elseif_clauses.push((inner_cond, inner_then));
                        elseif_clauses.append(&mut inner_elseifs);
                        *else_body = inner_else;
                    }
                }
            }
            Stat::While { body, .. } | Stat::Repeat { body, .. } | Stat::DoBlock { body } => {
                collapse_elseif_chains(body);
            }
            Stat::NumericFor { body, .. } | Stat::GenericFor { body, .. } => {
                collapse_elseif_chains(body);
            }
            _ => {}
        }
    }
}

/// Phase B0.42: Collapse short-circuit `and`/`or` assignment patterns.
///
/// Detects three AST shapes that the lifter emits as verbose `if/else`
/// statements when the original Luau source was actually a short-circuit
/// expression, and rewrites them to the original expression form.
///
/// Patterns recognised (single-statement bodies only - multi-statement
/// branches retain their if/else form):
///
///   1. AND  - `if X then X = a end` → `X = X and a`
///             (also handles `local X = ...; if X then X = a end`)
///   2. OR   - `if not X then X = a end` → `X = X or a`
///   3. TER  - `if cond then X = a else X = b end` → `X = cond and a or b`
///             (no elseif; same target on both branches)
///
/// Only collapse when:
///   - the then/else bodies contain exactly ONE statement each;
///   - that statement is an `Assign` to a single `Name` target;
///   - for AND/OR, the condition is exactly `Name(X)` or `not Name(X)`
///     (so we know X was the cond reg);
///   - there are no elseif clauses (those keep their full form).
///
/// We are intentionally conservative: anything that does not cleanly match
/// the patterns above is left alone.
pub(super) fn collapse_short_circuit_assignments(stmts: &mut Vec<Stat>) {
    // First, recurse into nested blocks so we collapse innermost shapes
    // before considering an outer wrapper.
    for stmt in stmts.iter_mut() {
        match stmt {
            Stat::If {
                then_body,
                elseif_clauses,
                else_body,
                ..
            } => {
                collapse_short_circuit_assignments(then_body);
                for (_, body) in elseif_clauses.iter_mut() {
                    collapse_short_circuit_assignments(body);
                }
                if let Some(eb) = else_body {
                    collapse_short_circuit_assignments(eb);
                }
            }
            Stat::While { body, .. }
            | Stat::Repeat { body, .. }
            | Stat::DoBlock { body }
            | Stat::NumericFor { body, .. }
            | Stat::GenericFor { body, .. } => {
                collapse_short_circuit_assignments(body);
            }
            _ => {}
        }
    }

    // Now scan this level and replace matching If statements.
    let mut i = 0;
    while i < stmts.len() {
        if let Some(replacement) = try_collapse_if_to_short_circuit(&stmts[i]) {
            stmts[i] = replacement;
        }
        i += 1;
    }
}

/// Returns Some(new_assign_stat) if the given statement matches one of the
/// three short-circuit shapes, otherwise None.
pub(super) fn try_collapse_if_to_short_circuit(stmt: &Stat) -> Option<Stat> {
    let (condition, then_body, elseif_clauses, else_body) = match stmt {
        Stat::If {
            condition,
            then_body,
            elseif_clauses,
            else_body,
        } => (condition, then_body, elseif_clauses, else_body),
        _ => return None,
    };

    // No elseif - these always retain their full form.
    if !elseif_clauses.is_empty() {
        return None;
    }

    // The then-body must be exactly one Assign to a single Name target.
    let (then_name, then_value) = single_name_assign(then_body)?;

    match else_body {
        // Pattern TER (ternary): both branches assign the same name.
        // Phase B0.86: use Expr::Ternary instead of `cond and a or b`.
        // The and/or form is semantically wrong when `a` is falsy
        // (nil/false) - the or would short-circuit to `b` instead.
        // Ternary delegates the choice to the emitter, which uses
        // `cond and a or b` only when `a` is provably truthy, falling
        // back to Luau's native `if cond then a else b` otherwise.
        Some(eb) => {
            let (else_name, else_value) = single_name_assign(eb)?;
            if else_name != then_name {
                return None;
            }
            let ternary = Expr::Ternary {
                cond: Box::new(condition.clone()),
                then_expr: Box::new(then_value.clone()),
                else_expr: Box::new(else_value.clone()),
            };
            Some(Stat::Assign {
                targets: vec![Expr::Name(then_name.clone())],
                values: vec![ternary],
            })
        }
        // No else - must match AND or OR shape.
        None => {
            // Pattern AND: condition is exactly Name(then_name).
            if let Expr::Name(cond_name) = condition {
                if cond_name == &then_name {
                    let new_val = Expr::BinOp {
                        left: Box::new(Expr::Name(then_name.clone())),
                        op: BinOp::And,
                        right: Box::new(then_value.clone()),
                    };
                    return Some(Stat::Assign {
                        targets: vec![Expr::Name(then_name)],
                        values: vec![new_val],
                    });
                }
            }
            // Pattern OR: condition is exactly `not Name(then_name)`.
            if let Expr::UnOp {
                op: UnOp::Not,
                operand,
            } = condition
            {
                if let Expr::Name(cond_name) = operand.as_ref() {
                    if cond_name == &then_name {
                        let new_val = Expr::BinOp {
                            left: Box::new(Expr::Name(then_name.clone())),
                            op: BinOp::Or,
                            right: Box::new(then_value.clone()),
                        };
                        return Some(Stat::Assign {
                            targets: vec![Expr::Name(then_name)],
                            values: vec![new_val],
                        });
                    }
                }
            }
            None
        }
    }
}

/// If `body` is exactly `[Stat::Assign { targets: [Name(n)], values: [v] }]`,
/// return Some((n.clone(), v.clone())). Otherwise None.
///
/// Local declarations (`local x = a`) are intentionally NOT matched: the
/// resulting short-circuit assignment requires `x` to already be a live
/// variable, and collapsing a `local` would change scoping semantics.
pub(super) fn single_name_assign(body: &[Stat]) -> Option<(String, Expr)> {
    if body.len() != 1 {
        return None;
    }
    if let Stat::Assign { targets, values } = &body[0] {
        if targets.len() == 1 && values.len() == 1 {
            if let Expr::Name(n) = &targets[0] {
                return Some((n.clone(), values[0].clone()));
            }
        }
    }
    None
}

/// Phase B0.87 + B0.88: Collapse `local x = <init>` followed by a conditional
/// assignment into a single declaration with a ternary value.
///
/// Recognises three shapes:
///
///   Pattern A (both branches assign - init is dead):
///     `local x = <any>; if cond then x = a else x = b end`
///     → `local x = if cond then a else b`
///
///   Pattern B (no else, nil init - B0.87 original):
///     `local x = nil; if cond then x = a end`
///     → `local x = if cond then a else nil`
///
///   Pattern C (no else, literal init - B0.88):
///     `local x = <literal>; if cond then x = a end`
///     → `local x = if cond then a else <literal>`
///     where `<literal>` is Nil/Bool/Number/String (pure, re-evaluable).
///
/// In pattern A the init is dead because all branches overwrite `x`, so ANY
/// init expression is safe to discard.  In patterns B/C the init becomes the
/// else-branch, so it must be pure (no side effects from re-evaluation).
///
/// Constraints:
///   - No elseif clauses (those keep their full form).
///   - The condition and branch values must NOT reference `x` - otherwise
///     the rewrite changes the observable value of `x` at evaluation time
///     (the `local` declaration is moved past the condition evaluation).
///   - Both branches must be single-statement `Assign` to `Name(x)`.
///
/// This pass MUST run AFTER `collapse_short_circuit_assignments` which
/// handles the `if x then x = a end` self-referencing shape separately.
pub(super) fn collapse_nil_init_conditional(stmts: &mut Vec<Stat>) {
    // Recurse into nested blocks first.
    for stmt in stmts.iter_mut() {
        match stmt {
            Stat::If {
                then_body,
                elseif_clauses,
                else_body,
                ..
            } => {
                collapse_nil_init_conditional(then_body);
                for (_, body) in elseif_clauses.iter_mut() {
                    collapse_nil_init_conditional(body);
                }
                if let Some(eb) = else_body {
                    collapse_nil_init_conditional(eb);
                }
            }
            Stat::While { body, .. }
            | Stat::Repeat { body, .. }
            | Stat::DoBlock { body }
            | Stat::NumericFor { body, .. }
            | Stat::GenericFor { body, .. } => {
                collapse_nil_init_conditional(body);
            }
            _ => {}
        }
    }

    let mut i = 0;
    while i + 1 < stmts.len() {
        // Step 1: stmt[i] must be `local x = <init>` (single binding).
        let (local_name, init_expr) = match &stmts[i] {
            Stat::Local { names, values } if names.len() == 1 && values.len() == 1 => {
                (names[0].clone(), values[0].clone())
            }
            _ => {
                i += 1;
                continue;
            }
        };

        // Step 2: stmt[i+1] must be an if/else (no elseif) assigning local_name.
        let new_value = match &stmts[i + 1] {
            Stat::If {
                condition,
                then_body,
                elseif_clauses,
                else_body,
            } if elseif_clauses.is_empty() => {
                // Safety: cond must not reference the local.
                if expr_references_name(condition, &local_name) {
                    i += 1;
                    continue;
                }

                // Then branch must be a single `x = a` assign.
                let (then_name, then_value) = match single_name_assign(then_body) {
                    Some(pair) => pair,
                    None => {
                        i += 1;
                        continue;
                    }
                };
                if then_name != local_name {
                    i += 1;
                    continue;
                }
                if expr_references_name(&then_value, &local_name) {
                    i += 1;
                    continue;
                }

                match else_body {
                    // Pattern A: `if cond then x = a else x = b end`
                    // Init is dead - any init works.
                    Some(eb) => {
                        let (else_name, else_value) = match single_name_assign(eb) {
                            Some(pair) => pair,
                            None => {
                                i += 1;
                                continue;
                            }
                        };
                        if else_name != local_name {
                            i += 1;
                            continue;
                        }
                        if expr_references_name(&else_value, &local_name) {
                            i += 1;
                            continue;
                        }
                        Expr::Ternary {
                            cond: Box::new(condition.clone()),
                            then_expr: Box::new(then_value),
                            else_expr: Box::new(else_value),
                        }
                    }
                    // Patterns B/C: `if cond then x = a end` (no else)
                    // Init becomes the else-branch - must be pure literal.
                    None => {
                        if !is_inlinable_literal(&init_expr) {
                            i += 1;
                            continue;
                        }
                        Expr::Ternary {
                            cond: Box::new(condition.clone()),
                            then_expr: Box::new(then_value),
                            else_expr: Box::new(init_expr),
                        }
                    }
                }
            }
            _ => {
                i += 1;
                continue;
            }
        };

        // Merge: replace the Local's value, remove the If.
        stmts[i] = Stat::Local {
            names: vec![local_name],
            values: vec![new_value],
        };
        stmts.remove(i + 1);
        i += 1;
    }
}

/// Phase B0.89: Merge `local x = nil; x = expr` into `local x = expr`.
///
/// The lifter emits `local x = nil` for LOADNIL, then later `x = expr` when
/// the register gets a real value. If the two are consecutive (no intervening
/// statements that read x), the nil initialization is dead and the pair can
/// be merged into a single `local x = expr`.
///
/// Also merges pure-literal inits: `local x = 0; x = expr` → `local x = expr`
/// when the literal value is never read.
///
/// Constraints:
///   - The `Assign` target must be `Name(x)` matching the `Local` name.
///   - The `Assign` RHS must NOT reference x (otherwise it reads the init).
///   - Must be consecutive (i, i+1) - intervening statements break the merge.
pub(super) fn merge_dead_init_with_assignment(stmts: &mut Vec<Stat>) {
    // Recurse into nested blocks first.
    for stmt in stmts.iter_mut() {
        match stmt {
            Stat::If {
                then_body,
                elseif_clauses,
                else_body,
                ..
            } => {
                merge_dead_init_with_assignment(then_body);
                for (_, body) in elseif_clauses.iter_mut() {
                    merge_dead_init_with_assignment(body);
                }
                if let Some(eb) = else_body {
                    merge_dead_init_with_assignment(eb);
                }
            }
            Stat::While { body, .. }
            | Stat::Repeat { body, .. }
            | Stat::DoBlock { body }
            | Stat::NumericFor { body, .. }
            | Stat::GenericFor { body, .. } => {
                merge_dead_init_with_assignment(body);
            }
            _ => {}
        }
    }

    let mut i = 0;
    while i + 1 < stmts.len() {
        // Step 1: stmt[i] must be `local x = <literal>` (dead init).
        let local_name = match &stmts[i] {
            Stat::Local { names, values }
                if names.len() == 1 && values.len() == 1 && is_inlinable_literal(&values[0]) =>
            {
                names[0].clone()
            }
            _ => {
                i += 1;
                continue;
            }
        };

        // Step 2: stmt[i+1] must be `x = expr` (reassignment).
        let new_value = match &stmts[i + 1] {
            Stat::Assign { targets, values } if targets.len() == 1 && values.len() == 1 => {
                if let Expr::Name(n) = &targets[0] {
                    if n != &local_name {
                        i += 1;
                        continue;
                    }
                    // RHS must not reference the local (it would read the init).
                    if expr_references_name(&values[0], &local_name) {
                        i += 1;
                        continue;
                    }
                    values[0].clone()
                } else {
                    i += 1;
                    continue;
                }
            }
            _ => {
                i += 1;
                continue;
            }
        };

        // Merge: update Local's value, remove the Assign.
        stmts[i] = Stat::Local {
            names: vec![local_name],
            values: vec![new_value],
        };
        stmts.remove(i + 1);
        i += 1;
    }
}

/// Rotation 98 (16 Dec): residual class `declared_never_assigned`.
/// `local X = <expr>` where X is never read again in its scope: the store is
/// dead. Drop the statement entirely when <expr> carries no call; keep the
/// expression as an `ExprStat` when it does, so ordering survives.
/// Proof: lobby corpus 01927.lua `v102` / `min2` / `Y14`, each declared once
/// and referenced only by its own declaration (na_axis2/01927.lua).
///
/// Three shapes are KEPT (each pinned by a unit test):
/// - `source_locals`: a name the bytecode's debug info declares as a local is a
///   source local, dead or not; dropping it diverges from the source
///   (b11_debug_scope_enforcement_write_site). Stripped Roblox bytecode carries
///   no debug locals, so this never fires on the game corpora.
/// - an init holding a short-circuit `and`/`or` value-select: that is the lifted
///   JUMPIF/JUMPIFNOT diamond, and when nothing reads it the consumer was
///   mis-wired upstream (SCORES `Weapon.Image = ""` is the select's own LOADK
///   fallback). Dropping it erases the only copy of the real value and cascades
///   (`local ItemLibrary = require(..)` -> bare `require(..)`)
///   (value_select_body_is_not_an_or_guard).
/// - the last statements of a function body: a proto with instructions that lifts
///   to an EMPTY body is indistinguishable from a lifter that lost everything
///   (b043a_repeated_oob_loadk_stress_no_panic, meta_two_back_to_back_opcodes_*).
pub(super) fn drop_unused_init_locals(
    stmts: &mut Vec<Stat>,
    source_locals: &std::collections::HashSet<String>,
) {
    if std::env::var("R98_OFF").is_ok() {
        return;
    }
    /// The drop-guard only needs to protect the case the rule was written for:
    /// the init ITSELF is the lifted `and`/`or` value-select diamond (or a
    /// parenthesised / field / index wrapper around it), so dropping the local
    /// would erase the only copy of the selected value (`local ItemLibrary =
    /// require(..) or fallback`). A select merely NESTED inside arithmetic on a
    /// dead local (`local Global4 = SurfaceGui2 + (pageSize or 100)`, the
    /// `branch_local_discarded` shape) does not carry the value-select on its
    /// own: the whole init is dead with the local, so it is droppable.
    /// Descending through arithmetic operands would block that drop and leave
    /// the discarded arm-local in the output.
    fn spine_is_value_select(expr: &Expr) -> bool {
        match expr {
            Expr::BinOp {
                op: BinOp::And | BinOp::Or,
                ..
            } => true,
            Expr::Ternary { .. } => true,
            Expr::Paren(inner) => spine_is_value_select(inner),
            Expr::Field { object, .. } => spine_is_value_select(object),
            Expr::Index { object, .. } => spine_is_value_select(object),
            _ => false,
        }
    }
    fn carries_call(expr: &Expr) -> bool {
        match expr {
            // The call IS the effect: a dead local whose init is `f(...)` or
            // `obj:m(...)` keeps the call as a bare statement. (r4 gate caught
            // the first version looking only INSIDE the call and dropping it.)
            Expr::Call { .. } | Expr::MethodCall { .. } => true,
            Expr::Field { object, .. } | Expr::Index { object, .. } => carries_call(object),
            Expr::BinOp { left, right, .. } => carries_call(left) || carries_call(right),
            Expr::UnOp { operand, .. } => carries_call(operand),
            Expr::Ternary {
                cond,
                then_expr,
                else_expr,
                ..
            } => carries_call(cond) || carries_call(then_expr) || carries_call(else_expr),
            Expr::Paren(inner) => carries_call(inner),
            Expr::Table { fields, .. } => fields.iter().any(|f| match f {
                TableField::Sequential(e) => carries_call(e),
                TableField::Named(_, e) => carries_call(e),
                TableField::Indexed(k, e) => carries_call(k) || carries_call(e),
            }),
            _ => false,
        }
    }
    // `root`: this block is a whole function body (the proto's own statements
    // or an `Expr::Function` body). A drop that would leave a non-empty root
    // EMPTY is skipped. Decisions are taken on the original list: the read
    // scan only looks forward and only earlier statements are ever removed,
    // so this is exactly what the one-at-a-time loop decided.
    // A Luau expression statement must be a function call. `(f())` is not
    // one either, so a parenthesised call is unwrapped (one result or none:
    // a bare statement discards every result anyway).
    fn as_call_stat(expr: &Expr) -> Option<&Expr> {
        match expr {
            Expr::Call { .. } | Expr::MethodCall { .. } => Some(expr),
            Expr::Paren(inner) => as_call_stat(inner),
            _ => None,
        }
    }
    // Droppable: no call at all (the whole store goes), or the init IS a call
    // (the call survives as a bare statement). An init that only CONTAINS a
    // call (`{a, f()}`, `f() + 1`, `f().x`, `(g() * 2)`) has no legal
    // statement spelling: re-emitting it bare broke 21 bench_v2 files at
    // luau-compile (`got '{'`, `got '+'`, `Incomplete statement`). Extracting
    // just the calls would drop the index/arith around them (metamethods,
    // nil errors), so the local is kept as written.
    fn droppable_init(expr: &Expr) -> bool {
        !carries_call(expr) || as_call_stat(expr).is_some()
    }
    // `outer` is the statements AFTER the enclosing block (e.g. a
    // `return v2` after a `for` loop whose body wrote `local v2`). A local
    // whose only read lives there is loop-carried, not dead: the same-block
    // forward scan alone would drop it and leave the outer read unbound.
    // Scanned together with the block's own tail, in execution order, so a
    // shadowing `local` in the tail still wins over an outer read.
    fn block(
        stmts: &mut Vec<Stat>,
        keep: &std::collections::HashSet<String>,
        root: bool,
        outer: &[&Stat],
    ) {
        let dead: Vec<bool> = (0..stmts.len())
            .map(|i| match &stmts[i] {
                Stat::Local { names, values }
                    if names.len() == 1
                        && values.len() == 1
                        && !matches!(values[0], Expr::Function { .. })
                        && !keep.contains(&names[0])
                        && !spine_is_value_select(&values[0])
                        && droppable_init(&values[0]) =>
                {
                    let mut combined: Vec<&Stat> = stmts[i + 1..].iter().collect();
                    combined.extend_from_slice(outer);
                    !read_after_block_unshadowed(&combined, &names[0])
                }
                _ => false,
            })
            .collect();
        if root && !stmts.is_empty() {
            let survivors = stmts
                .iter()
                .zip(&dead)
                .filter(|(s, d)| {
                    !**d || matches!(s, Stat::Local { values, .. } if values.first().is_some_and(carries_call))
                })
                .count();
            if survivors == 0 {
                return;
            }
        }
        let old = std::mem::take(stmts);
        for (stmt, is_dead) in old.into_iter().zip(dead) {
            if !is_dead {
                stmts.push(stmt);
                continue;
            }
            if std::env::var("R98_TRACE").is_ok() {
                eprintln!("R98DROP\t{:?}", stmt);
            }
            if let Stat::Local { values, .. } = stmt {
                if let Some(expr) = values.into_iter().next() {
                    if let Some(call) = as_call_stat(&expr) {
                        stmts.push(Stat::ExprStat(call.clone()));
                    }
                }
            }
        }
    }
    fn walk(
        stmts: &mut Vec<Stat>,
        keep: &std::collections::HashSet<String>,
        root: bool,
        outer: &[&Stat],
    ) {
        block(stmts, keep, root, outer);
        let mut i = 0;
        while i < stmts.len() {
            // The statements after this one, in execution order ahead of
            // `outer`, form the nested block's `outer`: a local written in
            // the nested block and read only later is live, not dead.
            let (head, tail) = stmts.split_at_mut(i + 1);
            let mut child_outer: Vec<&Stat> = tail.iter().collect();
            child_outer.extend_from_slice(outer);
            let s = &mut head[i];
            match s {
                Stat::If {
                    then_body,
                    elseif_clauses,
                    else_body,
                    ..
                } => {
                    walk(then_body, keep, false, &child_outer);
                    for (_, body) in elseif_clauses {
                        walk(body, keep, false, &child_outer);
                    }
                    if let Some(e) = else_body {
                        walk(e, keep, false, &child_outer);
                    }
                }
                Stat::While { body, .. } => walk(body, keep, false, &child_outer),
                Stat::Repeat { body, .. } => walk(body, keep, false, &child_outer),
                Stat::NumericFor { body, .. } => walk(body, keep, false, &child_outer),
                Stat::GenericFor { body, .. } => walk(body, keep, false, &child_outer),
                Stat::DoBlock { body } => walk(body, keep, false, &child_outer),
                Stat::Local { values, .. } | Stat::Assign { values, .. } => {
                    for v in values.iter_mut() {
                        walk_expr(v, keep, outer);
                    }
                }
                Stat::ExprStat(e) => walk_expr(e, keep, outer),
                Stat::Return { values, .. } => {
                    for v in values.iter_mut() {
                        walk_expr(v, keep, outer);
                    }
                }
                _ => {}
            }
            i += 1;
        }
    }
    fn walk_expr(expr: &mut Expr, keep: &std::collections::HashSet<String>, outer: &[&Stat]) {
        match expr {
            Expr::Function { body, .. } => walk(body, keep, true, outer),
            Expr::Call { func, args, .. } => {
                walk_expr(func, keep, outer);
                for a in args.iter_mut() {
                    walk_expr(a, keep, outer);
                }
            }
            Expr::MethodCall { object, args, .. } => {
                walk_expr(object, keep, outer);
                for a in args.iter_mut() {
                    walk_expr(a, keep, outer);
                }
            }
            Expr::Field { object, .. } | Expr::Index { object, .. } => {
                walk_expr(object, keep, outer)
            }
            Expr::BinOp { left, right, .. } => {
                walk_expr(left, keep, outer);
                walk_expr(right, keep, outer);
            }
            Expr::UnOp { operand, .. } => walk_expr(operand, keep, outer),
            Expr::Ternary {
                cond,
                then_expr,
                else_expr,
                ..
            } => {
                walk_expr(cond, keep, outer);
                walk_expr(then_expr, keep, outer);
                walk_expr(else_expr, keep, outer);
            }
            Expr::Paren(inner) => walk_expr(inner, keep, outer),
            Expr::Table { fields, .. } => {
                for f in fields.iter_mut() {
                    match f {
                        TableField::Sequential(e) => walk_expr(e, keep, outer),
                        TableField::Named(_, e) => walk_expr(e, keep, outer),
                        TableField::Indexed(k, e) => {
                            walk_expr(k, keep, outer);
                            walk_expr(e, keep, outer);
                        }
                    }
                }
            }
            _ => {}
        }
    }
    walk(stmts, source_locals, true, &[]);
}

/// Generated register / upvalue / capture names: `v\d+`, `upval_\d+`,
/// `cap_\d+`. These are the names `free_var_decls` mints for registers the
/// lifter never materialized, so a read-only one is a stale alias.
fn is_generated_name(name: &str) -> bool {
    for prefix in ["v", "upval_", "cap_"] {
        if let Some(rest) = name.strip_prefix(prefix) {
            if !rest.is_empty() && rest.chars().all(|c| c.is_ascii_digit()) {
                return true;
            }
        }
    }
    false
}

/// Phase B0.79: Check if a name is a decompiler-generated function name (`fn\d+`).
/// These are anonymous closures that were assigned to temporary registers;
/// they are safe to inline back into their single use site.
fn is_generated_fn_name(name: &str) -> bool {
    if !name.starts_with("fn") {
        return false;
    }
    let rest = &name[2..];
    !rest.is_empty() && rest.chars().all(|c| c.is_ascii_digit())
}

/// B0.117: Check if an expression is a valid root for an assignment target.
/// Valid roots are Name identifiers or Field/Index chains ending in a Name.
fn is_valid_lvalue_root(expr: &Expr) -> bool {
    match expr {
        Expr::Name(n) => {
            let mut chars = n.chars();
            match chars.next() {
                Some(c) if c.is_ascii_alphabetic() || c == '_' => {}
                _ => return false,
            }
            chars.all(|c| c.is_ascii_alphanumeric() || c == '_')
        }
        Expr::Field { object, .. } | Expr::Index { object, .. } => is_valid_lvalue_root(object),
        _ => false,
    }
}

/// B0.117: Check if a statement (or any nested statement) uses `name` as the
/// root of an assignment target. Recurses into if/while/for/repeat/do blocks.
fn stmt_uses_name_as_target_root(stmt: &Stat, name: &str) -> bool {
    match stmt {
        Stat::Assign { targets, .. } => {
            for t in targets {
                if target_has_name_root(t, name) {
                    return true;
                }
            }
            false
        }
        Stat::If {
            then_body,
            elseif_clauses,
            else_body,
            ..
        } => {
            then_body
                .iter()
                .any(|s| stmt_uses_name_as_target_root(s, name))
                || elseif_clauses
                    .iter()
                    .any(|(_, body)| body.iter().any(|s| stmt_uses_name_as_target_root(s, name)))
                || else_body.as_ref().map_or(false, |eb| {
                    eb.iter().any(|s| stmt_uses_name_as_target_root(s, name))
                })
        }
        Stat::While { body, .. }
        | Stat::Repeat { body, .. }
        | Stat::NumericFor { body, .. }
        | Stat::GenericFor { body, .. }
        | Stat::DoBlock { body } => body.iter().any(|s| stmt_uses_name_as_target_root(s, name)),
        _ => false,
    }
}

/// B0.120: Check if an expression uses `name` as an expression base - i.e.,
/// as the object of Field/Index/MethodCall or the function of Call.
/// When a Table literal is inlined into such a position, it produces garbled
/// output like `({}).field`, `({}):Method()`, `({})("arg")`.
fn expr_uses_name_as_base(expr: &Expr, name: &str) -> bool {
    match expr {
        Expr::Field { object, .. } | Expr::Index { object, .. } => {
            // name is the object being accessed
            matches!(object.as_ref(), Expr::Name(n) if n == name)
                || expr_uses_name_as_base(object, name)
        }
        Expr::MethodCall { object, args, .. } => {
            // name is the object receiving the method call
            matches!(object.as_ref(), Expr::Name(n) if n == name)
            || expr_uses_name_as_base(object, name)
            // B0.123: recurse into args - nested `name(x)` inside
            // `f(name(x))` still produces `({})(x)` when inlined
            || args.iter().any(|a| expr_uses_name_as_base(a, name))
        }
        Expr::Call { func, args } => {
            // name is being called as a function
            matches!(func.as_ref(), Expr::Name(n) if n == name)
            || expr_uses_name_as_base(func, name)
            // B0.123: recurse into args for nested base usage
            || args.iter().any(|a| expr_uses_name_as_base(a, name))
        }
        Expr::BinOp { left, right, .. } => {
            expr_uses_name_as_base(left, name) || expr_uses_name_as_base(right, name)
        }
        Expr::UnOp { operand, .. } => expr_uses_name_as_base(operand, name),
        // B0.123b: recurse into Table constructor values - catches
        // `{ ["key"] = name.field }` patterns that produce `({}).field`
        Expr::Table { fields } => fields.iter().any(|f| match f {
            TableField::Sequential(e) => expr_uses_name_as_base(e, name),
            TableField::Named(_, e) => expr_uses_name_as_base(e, name),
            TableField::Indexed(k, v) => {
                expr_uses_name_as_base(k, name) || expr_uses_name_as_base(v, name)
            }
        }),
        // B0.123b: recurse into Function body statements
        Expr::Function { body, .. } => body.iter().any(|s| stmt_uses_name_as_expr_base(s, name)),
        _ => false,
    }
}

/// B0.120: Check if any expression in a statement uses `name` as a base.
fn stmt_uses_name_as_expr_base(stmt: &Stat, name: &str) -> bool {
    match stmt {
        Stat::Local { values, .. } => values.iter().any(|e| expr_uses_name_as_base(e, name)),
        Stat::Assign { targets, values } => {
            targets.iter().any(|e| expr_uses_name_as_base(e, name))
                || values.iter().any(|e| expr_uses_name_as_base(e, name))
        }
        Stat::ExprStat(e) => expr_uses_name_as_base(e, name),
        Stat::Return { values } => values.iter().any(|e| expr_uses_name_as_base(e, name)),
        Stat::If {
            condition,
            then_body,
            elseif_clauses,
            else_body,
        } => {
            expr_uses_name_as_base(condition, name)
                || then_body
                    .iter()
                    .any(|s| stmt_uses_name_as_expr_base(s, name))
                || elseif_clauses.iter().any(|(c, body)| {
                    expr_uses_name_as_base(c, name)
                        || body.iter().any(|s| stmt_uses_name_as_expr_base(s, name))
                })
                || else_body.as_ref().map_or(false, |eb| {
                    eb.iter().any(|s| stmt_uses_name_as_expr_base(s, name))
                })
        }
        Stat::While { condition, body } => {
            expr_uses_name_as_base(condition, name)
                || body.iter().any(|s| stmt_uses_name_as_expr_base(s, name))
        }
        Stat::Repeat { body, condition } => {
            body.iter().any(|s| stmt_uses_name_as_expr_base(s, name))
                || expr_uses_name_as_base(condition, name)
        }
        // B0.123: check iterators/start/stop/step - not just body
        Stat::GenericFor {
            iterators, body, ..
        } => {
            iterators.iter().any(|e| expr_uses_name_as_base(e, name))
                || body.iter().any(|s| stmt_uses_name_as_expr_base(s, name))
        }
        Stat::NumericFor {
            start,
            stop,
            step,
            body,
            ..
        } => {
            expr_uses_name_as_base(start, name)
                || expr_uses_name_as_base(stop, name)
                || step
                    .as_ref()
                    .map_or(false, |s| expr_uses_name_as_base(s, name))
                || body.iter().any(|s| stmt_uses_name_as_expr_base(s, name))
        }
        Stat::DoBlock { body } => body.iter().any(|s| stmt_uses_name_as_expr_base(s, name)),
        _ => false,
    }
}

/// Walk down Field/Index chain to see if the root is Name(name).
fn target_has_name_root(expr: &Expr, name: &str) -> bool {
    match expr {
        Expr::Name(n) => n == name,
        Expr::Field { object, .. } | Expr::Index { object, .. } => {
            target_has_name_root(object, name)
        }
        _ => false,
    }
}

/// Does `Name(name)` appear anywhere in `expr` in a slot that expands a
/// multi-result call - the last argument of a call, or the last array element
/// of a table constructor?
fn expr_uses_name_in_tail_position(expr: &Expr, name: &str) -> bool {
    let is_target = |e: &Expr| matches!(e, Expr::Name(n) if n == name);
    match expr {
        Expr::Call { func, args } => {
            args.last().map_or(false, &is_target)
                || expr_uses_name_in_tail_position(func, name)
                || args
                    .iter()
                    .any(|a| expr_uses_name_in_tail_position(a, name))
        }
        Expr::MethodCall { object, args, .. } => {
            args.last().map_or(false, &is_target)
                || expr_uses_name_in_tail_position(object, name)
                || args
                    .iter()
                    .any(|a| expr_uses_name_in_tail_position(a, name))
        }
        Expr::Table { fields } => {
            let tail_is_target = matches!(
                fields.last(),
                Some(TableField::Sequential(e)) if is_target(e)
            );
            tail_is_target
                || fields.iter().any(|f| match f {
                    TableField::Sequential(e) => expr_uses_name_in_tail_position(e, name),
                    TableField::Named(_, e) => expr_uses_name_in_tail_position(e, name),
                    TableField::Indexed(k, v) => {
                        expr_uses_name_in_tail_position(k, name)
                            || expr_uses_name_in_tail_position(v, name)
                    }
                })
        }
        Expr::Field { object, .. } => expr_uses_name_in_tail_position(object, name),
        Expr::Index { object, key } => {
            expr_uses_name_in_tail_position(object, name)
                || expr_uses_name_in_tail_position(key, name)
        }
        Expr::BinOp { left, right, .. } => {
            expr_uses_name_in_tail_position(left, name)
                || expr_uses_name_in_tail_position(right, name)
        }
        Expr::UnOp { operand, .. } => expr_uses_name_in_tail_position(operand, name),
        Expr::Ternary {
            cond,
            then_expr,
            else_expr,
        } => {
            expr_uses_name_in_tail_position(cond, name)
                || expr_uses_name_in_tail_position(then_expr, name)
                || expr_uses_name_in_tail_position(else_expr, name)
        }
        _ => false,
    }
}

/// Statement-level wrapper for [`expr_uses_name_in_tail_position`]; also treats
/// the final value of a `return` and the final value of a multi-value
/// assignment as expanding slots.
fn stmt_uses_name_in_tail_position(stmt: &Stat, name: &str) -> bool {
    let is_target = |e: &Expr| matches!(e, Expr::Name(n) if n == name);
    let tail_of = |vals: &Vec<Expr>| vals.last().map_or(false, &is_target);
    match stmt {
        Stat::Return { values } => {
            tail_of(values)
                || values
                    .iter()
                    .any(|v| expr_uses_name_in_tail_position(v, name))
        }
        Stat::Local { values, .. } => {
            tail_of(values)
                || values
                    .iter()
                    .any(|v| expr_uses_name_in_tail_position(v, name))
        }
        Stat::Assign { targets, values } => {
            tail_of(values)
                || values
                    .iter()
                    .any(|v| expr_uses_name_in_tail_position(v, name))
                || targets
                    .iter()
                    .any(|t| expr_uses_name_in_tail_position(t, name))
        }
        Stat::ExprStat(e) => expr_uses_name_in_tail_position(e, name),
        _ => false,
    }
}

/// Does `name` appear as the SOLE argument of a `Call`/`MethodCall`,
/// recursively? Unlike [`expr_uses_name_in_tail_position`] (which accepts
/// `name` as merely the LAST of possibly several arguments), this requires
/// `args.len() == 1` - there is no sibling expression before or after it in
/// that argument list to reorder relative to.
///
/// This is the exact shape a genuinely correct nested call restores:
/// `pack(pcall(f, ...))` compiles to one CALL with `results=multret`
/// (`pcall`) immediately followed by another CALL that consumes ALL of
/// those results as its sole argument list (`pack`). The lifter always
/// materializes a CALL's result as its own `Stat::Local` first - nesting
/// only happens later, via [`inline_single_use_temps_pinned`] re-splicing a
/// single-use temp back into its read site - so when that pass declines to
/// inline (`is_side_effect_call` - `pcall`, `require`, …), the temp is left
/// as a separate statement and Lua's `local x = pcall(...)` truncates the
/// multret result down to ONE value: `pack(x)` then only ever receives that
/// one value instead of every result `pcall` produced.
fn expr_uses_name_as_sole_call_arg(expr: &Expr, name: &str) -> bool {
    let is_target = |e: &Expr| matches!(e, Expr::Name(n) if n == name);
    match expr {
        Expr::Call { func, args } => {
            (args.len() == 1 && is_target(&args[0]))
                || expr_uses_name_as_sole_call_arg(func, name)
                || args
                    .iter()
                    .any(|a| expr_uses_name_as_sole_call_arg(a, name))
        }
        Expr::MethodCall { object, args, .. } => {
            (args.len() == 1 && is_target(&args[0]))
                || expr_uses_name_as_sole_call_arg(object, name)
                || args
                    .iter()
                    .any(|a| expr_uses_name_as_sole_call_arg(a, name))
        }
        Expr::Field { object, .. } => expr_uses_name_as_sole_call_arg(object, name),
        Expr::Index { object, key } => {
            expr_uses_name_as_sole_call_arg(object, name)
                || expr_uses_name_as_sole_call_arg(key, name)
        }
        Expr::BinOp { left, right, .. } => {
            expr_uses_name_as_sole_call_arg(left, name)
                || expr_uses_name_as_sole_call_arg(right, name)
        }
        Expr::UnOp { operand, .. } => expr_uses_name_as_sole_call_arg(operand, name),
        Expr::Ternary {
            cond,
            then_expr,
            else_expr,
        } => {
            expr_uses_name_as_sole_call_arg(cond, name)
                || expr_uses_name_as_sole_call_arg(then_expr, name)
                || expr_uses_name_as_sole_call_arg(else_expr, name)
        }
        _ => false,
    }
}

/// Statement-level wrapper for [`expr_uses_name_as_sole_call_arg`]. Also
/// treats a `return name` / `local x = name` / `x = name` whose value list
/// is exactly `[name]` as the same shape - nothing else is evaluated in
/// that slot either, so restoring the nested call there cannot reorder
/// anything.
fn stmt_uses_name_as_sole_call_arg(stmt: &Stat, name: &str) -> bool {
    let is_target = |e: &Expr| matches!(e, Expr::Name(n) if n == name);
    let sole_of = |vals: &Vec<Expr>| vals.len() == 1 && is_target(&vals[0]);
    match stmt {
        Stat::Return { values } => {
            sole_of(values)
                || values
                    .iter()
                    .any(|v| expr_uses_name_as_sole_call_arg(v, name))
        }
        Stat::Local { values, .. } => {
            sole_of(values)
                || values
                    .iter()
                    .any(|v| expr_uses_name_as_sole_call_arg(v, name))
        }
        Stat::Assign { targets, values } => {
            sole_of(values)
                || values
                    .iter()
                    .any(|v| expr_uses_name_as_sole_call_arg(v, name))
                || targets
                    .iter()
                    .any(|t| expr_uses_name_as_sole_call_arg(t, name))
        }
        Stat::ExprStat(e) => expr_uses_name_as_sole_call_arg(e, name),
        _ => false,
    }
}

/// True when one of `stmts` is a `local` declaring `name` at this level.
fn name_declared_in(stmts: &[Stat], name: &str) -> bool {
    stmts
        .iter()
        .any(|s| matches!(s, Stat::Local { names, .. } if names.iter().any(|n| n == name)))
}

/// True when `next` is `if <cond reading name> then ... break end`: the loop's
/// exit test on the value just written.
fn is_exit_test_of(next: Option<&Stat>, name: &str) -> bool {
    match next {
        Some(Stat::If {
            condition,
            then_body,
            ..
        }) => {
            expr_references_name(condition, name) && matches!(then_body.last(), Some(Stat::Break))
        }
        _ => false,
    }
}

/// Does the code that runs after a nested block (`after`, in execution order)
/// read `name` before a straight-line statement overwrites or re-declares it?
fn read_after_block(after: &[&Stat], name: &str) -> bool {
    for s in after {
        match s {
            Stat::Assign { targets, values }
                if targets.len() == 1
                    && matches!(&targets[0], Expr::Name(n) if n == name)
                    && !values.iter().any(|v| expr_references_name(v, name)) =>
            {
                return false;
            }
            Stat::Local { names, values }
                if names.iter().any(|n| n == name)
                    && !values.iter().any(|v| expr_references_name(v, name)) =>
            {
                return false;
            }
            _ => {}
        }
        if stmt_reads_name_deep(s, name) {
            return true;
        }
    }
    false
}

/// As [`read_after_block`], but a read inside a scope that re-binds `name`
/// (a `for` variable, or a nested `local` after its declaration) is a read of
/// the NEW binding and does not count. Cmdr Registry `RegisterCommandObject`:
/// the error slot `v = error` inside `if CommandMethods[k] == nil` was kept as
/// an outer write because a later `for k, v in Args(..)` read its own `v`, and
/// a later pass then inlined `local v = CommandMethods[k]` into the call, so
/// the output called nil instead of `error`.
fn read_after_block_unshadowed(after: &[&Stat], name: &str) -> bool {
    for s in after {
        match s {
            Stat::Assign { targets, values }
                if targets.len() == 1
                    && matches!(&targets[0], Expr::Name(n) if n == name)
                    && !values.iter().any(|v| super::expr_uses_name_deep(v, name)) =>
            {
                return false;
            }
            Stat::Local { names, values } if names.iter().any(|n| n == name) => {
                return values.iter().any(|v| super::expr_uses_name_deep(v, name));
            }
            _ => {}
        }
        if stmt_reads_outer_binding(s, name) {
            return true;
        }
    }
    false
}

fn block_reads_outer_binding(body: &[Stat], name: &str) -> bool {
    for s in body {
        if stmt_reads_outer_binding(s, name) {
            return true;
        }
        if matches!(s, Stat::Local { names, .. } if names.iter().any(|n| n == name)) {
            return false;
        }
    }
    false
}

fn stmt_reads_outer_binding(s: &Stat, name: &str) -> bool {
    match s {
        Stat::If {
            condition,
            then_body,
            elseif_clauses,
            else_body,
        } => {
            super::expr_uses_name_deep(condition, name)
                || block_reads_outer_binding(then_body, name)
                || elseif_clauses.iter().any(|(c, b)| {
                    super::expr_uses_name_deep(c, name) || block_reads_outer_binding(b, name)
                })
                || else_body
                    .as_ref()
                    .is_some_and(|b| block_reads_outer_binding(b, name))
        }
        Stat::While { condition, body } => {
            super::expr_uses_name_deep(condition, name) || block_reads_outer_binding(body, name)
        }
        Stat::DoBlock { body } => block_reads_outer_binding(body, name),
        Stat::NumericFor {
            var,
            start,
            stop,
            step,
            body,
        } => {
            super::expr_uses_name_deep(start, name)
                || super::expr_uses_name_deep(stop, name)
                || step
                    .as_ref()
                    .is_some_and(|e| super::expr_uses_name_deep(e, name))
                || (var != name && block_reads_outer_binding(body, name))
        }
        Stat::GenericFor {
            vars,
            iterators,
            body,
        } => {
            iterators
                .iter()
                .any(|e| super::expr_uses_name_deep(e, name))
                || (!vars.iter().any(|v| v == name) && block_reads_outer_binding(body, name))
        }
        // Repeat (its condition sees the body's locals), closures and every
        // leaf statement: the conservative deep scan.
        _ => stmt_reads_name_deep(s, name),
    }
}

/// Convenience entry point with no arity-pinned temps. Used by the unit tests,
/// which build ASTs directly and therefore have no bytecode-level arity info.
/// Advance the scan index one def in the sweep direction. In a backward
/// sweep, advancing from 0 wraps to `len` (past the end) to exit the loop.
fn advance_i(i: &mut usize, backward: bool, len: usize) {
    if backward {
        if *i == 0 {
            *i = len;
        } else {
            *i -= 1;
        }
    } else {
        *i += 1;
    }
}

/// True if the stmt (including nested bodies and function literals)
/// contains any `Expr::Function`. Prefilter for the captured-by-closure
/// scan: only such stmts can read a name inside a closure.
fn stmt_contains_function(stmt: &Stat) -> bool {
    match stmt {
        Stat::Local { values, .. } => values.iter().any(expr_contains_function),
        Stat::Assign { targets, values } => {
            targets.iter().any(expr_contains_function)
                || values.iter().any(expr_contains_function)
        }
        Stat::If {
            condition,
            then_body,
            elseif_clauses,
            else_body,
        } => {
            expr_contains_function(condition)
                || then_body.iter().any(stmt_contains_function)
                || elseif_clauses.iter().any(|(c, b)| {
                    expr_contains_function(c) || b.iter().any(stmt_contains_function)
                })
                || else_body
                    .as_ref()
                    .is_some_and(|b| b.iter().any(stmt_contains_function))
        }
        Stat::While { condition, body } => {
            expr_contains_function(condition) || body.iter().any(stmt_contains_function)
        }
        Stat::Repeat { body, condition } => {
            expr_contains_function(condition) || body.iter().any(stmt_contains_function)
        }
        Stat::NumericFor {
            start,
            stop,
            step,
            body,
            ..
        } => {
            expr_contains_function(start)
                || expr_contains_function(stop)
                || step.as_ref().is_some_and(|e| expr_contains_function(e))
                || body.iter().any(stmt_contains_function)
        }
        Stat::GenericFor { iterators, body, .. } => {
            iterators.iter().any(expr_contains_function)
                || body.iter().any(stmt_contains_function)
        }
        Stat::Return { values } => values.iter().any(expr_contains_function),
        Stat::Break | Stat::Continue | Stat::Comment(_) => false,
        Stat::DoBlock { body } => body.iter().any(stmt_contains_function),
        Stat::ExprStat(e) => expr_contains_function(e),
        Stat::LocalFunction { func, .. } => expr_contains_function(func),
        Stat::MethodFunction {
            receiver, func, ..
        } => expr_contains_function(receiver) || expr_contains_function(func),
    }
}

fn expr_contains_function(expr: &Expr) -> bool {
    match expr {
        Expr::Interp(parts) => crate::ast::InterpPart::values(parts).any(expr_contains_function),
        Expr::Nil | Expr::Bool(_) | Expr::Number(_) | Expr::String(_) | Expr::Varargs
        | Expr::Name(_) | Expr::Vector(..) => false,
        Expr::Field { object, .. } => expr_contains_function(object),
        Expr::Index { object, key } => {
            expr_contains_function(object) || expr_contains_function(key)
        }
        Expr::BinOp { left, right, .. } => {
            expr_contains_function(left) || expr_contains_function(right)
        }
        Expr::UnOp { operand, .. } => expr_contains_function(operand),
        Expr::Call { func, args } => {
            expr_contains_function(func) || args.iter().any(expr_contains_function)
        }
        Expr::MethodCall { object, args, .. } => {
            expr_contains_function(object) || args.iter().any(expr_contains_function)
        }
        Expr::Function { body, .. } => true,
        Expr::Table { fields } => fields.iter().any(|f| match f {
            TableField::Sequential(e) => expr_contains_function(e),
            TableField::Named(_, e) => expr_contains_function(e),
            TableField::Indexed(k, v) => expr_contains_function(k) || expr_contains_function(v),
        }),
        Expr::Ternary {
            cond,
            then_expr,
            else_expr,
        } => {
            expr_contains_function(cond)
                || expr_contains_function(then_expr)
                || expr_contains_function(else_expr)
        }
        Expr::Paren(inner) => expr_contains_function(inner),
    }
}

#[cfg(test)]
pub(super) fn inline_single_use_temps(stmts: &mut Vec<Stat>) {
    inline_single_use_temps_pinned(
        stmts,
        &std::collections::HashSet::new(),
        &std::collections::HashSet::new(),
    );
}

/// As [`inline_single_use_temps`], but refuses to inline a temp listed in
/// `arity_pinned` into a slot where a multi-result call would re-expand.
pub(super) fn inline_single_use_temps_pinned(
    stmts: &mut Vec<Stat>,
    arity_pinned: &std::collections::HashSet<String>,
    upvalues: &std::collections::HashSet<String>,
) {
    // p9_w21: every name a closure in this function refers to. A store to
    // such a name is observed by that closure wherever it sits, so the store
    // is never single-use (`conn = sig:Connect(function() conn:Disconnect()
    // end)` lost `conn = ...` when the closure came BEFORE the store).
    let captured = if super::capture_snapshot::enabled() {
        super::upvalue_live::closure_free_names(stmts)
    } else {
        std::collections::HashSet::new()
    };
    inline_single_use_temps_scoped(stmts, arity_pinned, upvalues, &captured, &[], &[], false);
}

/// `tail_reads` are expressions evaluated AFTER the last statement of `stmts`
/// by the enclosing construct: the `until` condition of a `repeat` reads the
/// body's locals and every name the body assigns. They are invisible to the
/// per-block read count, so without them a body-level `v = e` read once in the
/// body and once in `until v ...` looked single-use and was deleted, leaving
/// the condition to read the stale pre-loop value of `v`.
/// Is `name` read in a position `e` ALWAYS evaluates? The right operand of
/// `and`/`or`, ternary arms and closure bodies run only on some paths.
fn expr_reads_name_eagerly(e: &Expr, name: &str) -> bool {
    match e {
        Expr::Name(n) => n == name,
        Expr::Field { object, .. } => expr_reads_name_eagerly(object, name),
        Expr::Index { object, key } => {
            expr_reads_name_eagerly(object, name) || expr_reads_name_eagerly(key, name)
        }
        Expr::BinOp {
            left,
            op: BinOp::And | BinOp::Or,
            ..
        } => expr_reads_name_eagerly(left, name),
        Expr::BinOp { left, right, .. } => {
            expr_reads_name_eagerly(left, name) || expr_reads_name_eagerly(right, name)
        }
        Expr::UnOp { operand, .. } => expr_reads_name_eagerly(operand, name),
        Expr::Call { func, args } => {
            expr_reads_name_eagerly(func, name)
                || args.iter().any(|a| expr_reads_name_eagerly(a, name))
        }
        Expr::MethodCall { object, args, .. } => {
            expr_reads_name_eagerly(object, name)
                || args.iter().any(|a| expr_reads_name_eagerly(a, name))
        }
        Expr::Table { fields } => fields.iter().any(|f| match f {
            TableField::Sequential(v) | TableField::Named(_, v) => expr_reads_name_eagerly(v, name),
            TableField::Indexed(k, v) => {
                expr_reads_name_eagerly(k, name) || expr_reads_name_eagerly(v, name)
            }
        }),
        Expr::Ternary { cond, .. } => expr_reads_name_eagerly(cond, name),
        Expr::Paren(inner) => expr_reads_name_eagerly(inner, name),
        _ => false,
    }
}

/// Does executing `s` always evaluate a read of `name` (at its own level, not
/// in a nested body)? Loop conditions are excluded: they run more than once.
fn stmt_reads_name_eagerly(s: &Stat, name: &str) -> bool {
    let any = |v: &[Expr]| v.iter().any(|e| expr_reads_name_eagerly(e, name));
    match s {
        Stat::Local { values, .. } => any(values),
        Stat::Assign { targets, values } => {
            any(values)
                || targets.iter().any(|t| match t {
                    Expr::Field { object, .. } => expr_reads_name_eagerly(object, name),
                    Expr::Index { object, key } => {
                        expr_reads_name_eagerly(object, name) || expr_reads_name_eagerly(key, name)
                    }
                    _ => false,
                })
        }
        Stat::If { condition, .. } => expr_reads_name_eagerly(condition, name),
        Stat::Return { values } => any(values),
        Stat::ExprStat(e) => expr_reads_name_eagerly(e, name),
        Stat::NumericFor {
            start, stop, step, ..
        } => {
            expr_reads_name_eagerly(start, name)
                || expr_reads_name_eagerly(stop, name)
                || step
                    .as_ref()
                    .is_some_and(|e| expr_reads_name_eagerly(e, name))
        }
        Stat::GenericFor { iterators, .. } => any(iterators),
        _ => false,
    }
}

/// p4_w6: is `e` a call whose callee is exactly the name `name`?
fn call_callee_is(e: &Expr, name: &str) -> bool {
    matches!(e, Expr::Call { func, .. } if matches!(func.as_ref(), Expr::Name(n) if n == name))
}

/// p4_w6: does `s` evaluate a call of the name `name` FIRST, before anything
/// else it evaluates? Then reading `name` at the call is the same as reading
/// the expression `name` was bound to a statement earlier.
fn stmt_head_callee_is(s: &Stat, name: &str) -> bool {
    match s {
        Stat::ExprStat(e) => call_callee_is(e, name),
        Stat::Local { values, .. } => values.first().is_some_and(|v| call_callee_is(v, name)),
        Stat::Assign { targets, values } => {
            targets.iter().all(|t| matches!(t, Expr::Name(_)))
                && values.first().is_some_and(|v| call_callee_is(v, name))
        }
        Stat::Return { values } => values.first().is_some_and(|v| call_callee_is(v, name)),
        Stat::If { condition, .. } => {
            call_callee_is(condition, name)
                || matches!(condition, Expr::UnOp { operand, .. } if call_callee_is(operand, name))
        }
        _ => false,
    }
}

/// p4_w6: the capitalized-name keep rule protects module/service locals
/// (`local Players = game:GetService(..)`). It must not protect the two
/// artifacts the decompiler itself names after a callee field:
///   (A) `local IsOpen = Tab.IsOpen` read once, as the callee of the very
///       next statement's leading call: `IsOpen("x")`;
///   (B) `local IsOpen2 = Tab.IsOpen("x")` (name = callee field + digits)
///       read once, eagerly, by the next statement.
fn is_callee_alias_def(def_name: &str, def_expr: &Expr, next: &Stat, rest: &[Stat]) -> bool {
    // A closure that mentions the alias captures THAT binding; splicing the
    // expression into the one visible read would make the closure re-evaluate
    // it (a duplicated call, or a field read at a different time).
    if rest
        .iter()
        .any(|s| super::upvalue_live::stat_has_closure_mentioning(s, def_name))
    {
        return false;
    }
    match def_expr {
        Expr::Field { .. } | Expr::Index { .. } => {
            is_pure_expr(def_expr) && stmt_head_callee_is(next, def_name)
        }
        Expr::Call { func, .. } => {
            let callee = match func.as_ref() {
                Expr::Field { field, .. } => field.as_str(),
                Expr::Name(n) => n.as_str(),
                _ => return false,
            };
            let base = def_name.trim_end_matches(|c: char| c.is_ascii_digit());
            !base.is_empty()
                && base == callee
                && !is_side_effect_call(def_expr)
                && stmt_reads_name_eagerly(next, def_name)
        }
        _ => false,
    }
}

/// Bloom query bits for `name` (3 of 128, from FNV-1a over its bytes).
fn name_bloom(name: &str) -> u128 {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for b in name.bytes() {
        h ^= b as u64;
        h = h.wrapping_mul(0x0100_0000_01b3);
    }
    (1u128 << (h & 127)) | (1u128 << ((h >> 7) & 127)) | (1u128 << ((h >> 14) & 127))
}

/// `stmts[k]` may contain a string equal to the name whose bits are `q`
/// (a miss is certain: see `stat_string_bloom`). Fills `blooms[k]` lazily.
fn bloom_may_mention(blooms: &mut [Option<u128>], stmts: &[Stat], k: usize, q: u128) -> bool {
    let b = *blooms[k].get_or_insert_with(|| stat_string_bloom(&stmts[k]));
    b & q == q
}

/// Union of `name_bloom` over EVERY string held anywhere in `s` (names,
/// declared names, parameters, loop variables, fields, methods, string
/// literals, table keys, comments), closures included. The matches are
/// exhaustive on purpose: a new AST variant must be added here, or a
/// statement could hide a name from the inline pass's prefilter.
fn stat_string_bloom(s: &Stat) -> u128 {
    fn stats(v: &[Stat]) -> u128 {
        v.iter().fold(0, |a, s| a | stat_string_bloom(s))
    }
    fn exprs(v: &[Expr]) -> u128 {
        v.iter().fold(0, |a, e| a | expr_string_bloom(e))
    }
    fn strs(v: &[String]) -> u128 {
        v.iter().fold(0, |a, n| a | name_bloom(n))
    }
    match s {
        Stat::Local { names, values } => strs(names) | exprs(values),
        Stat::Assign { targets, values } => exprs(targets) | exprs(values),
        Stat::If {
            condition,
            then_body,
            elseif_clauses,
            else_body,
        } => {
            let mut b = expr_string_bloom(condition) | stats(then_body);
            for (c, body) in elseif_clauses {
                b |= expr_string_bloom(c) | stats(body);
            }
            if let Some(eb) = else_body {
                b |= stats(eb);
            }
            b
        }
        Stat::While { condition, body } => expr_string_bloom(condition) | stats(body),
        Stat::Repeat { body, condition } => stats(body) | expr_string_bloom(condition),
        Stat::NumericFor {
            var,
            start,
            stop,
            step,
            body,
        } => {
            name_bloom(var)
                | expr_string_bloom(start)
                | expr_string_bloom(stop)
                | step.as_ref().map_or(0, expr_string_bloom)
                | stats(body)
        }
        Stat::GenericFor {
            vars,
            iterators,
            body,
        } => strs(vars) | exprs(iterators) | stats(body),
        Stat::Return { values } => exprs(values),
        Stat::Break | Stat::Continue => 0,
        Stat::DoBlock { body } => stats(body),
        Stat::ExprStat(e) => expr_string_bloom(e),
        Stat::Comment(c) => name_bloom(c),
        Stat::LocalFunction { name, func } => name_bloom(name) | expr_string_bloom(func),
        Stat::MethodFunction {
            receiver,
            method,
            is_method: _,
            func,
        } => expr_string_bloom(receiver) | name_bloom(method) | expr_string_bloom(func),
    }
}

/// `stat_string_bloom` for an expression.
fn expr_string_bloom(e: &Expr) -> u128 {
    match e {
        Expr::Interp(parts) => crate::ast::InterpPart::values(parts).fold(0, |acc, v| acc | expr_string_bloom(v)),
        Expr::Nil | Expr::Bool(_) | Expr::Number(_) | Expr::Varargs | Expr::Vector(..) => 0,
        Expr::String(v) | Expr::Name(v) => name_bloom(v),
        Expr::Field { object, field } => expr_string_bloom(object) | name_bloom(field),
        Expr::Index { object, key } => expr_string_bloom(object) | expr_string_bloom(key),
        Expr::BinOp { left, op: _, right } => expr_string_bloom(left) | expr_string_bloom(right),
        Expr::UnOp { op: _, operand } => expr_string_bloom(operand),
        Expr::Call { func, args } => {
            args.iter().fold(expr_string_bloom(func), |a, x| a | expr_string_bloom(x))
        }
        Expr::MethodCall {
            object,
            method,
            args,
        } => args
            .iter()
            .fold(expr_string_bloom(object) | name_bloom(method), |a, x| a | expr_string_bloom(x)),
        Expr::Function {
            params,
            is_vararg: _,
            body,
        } => {
            params.iter().fold(0, |a, p| a | name_bloom(p))
                | body.iter().fold(0, |a, s| a | stat_string_bloom(s))
        }
        Expr::Table { fields } => fields.iter().fold(0, |a, f| {
            a | match f {
                TableField::Sequential(v) => expr_string_bloom(v),
                TableField::Named(k, v) => name_bloom(k) | expr_string_bloom(v),
                TableField::Indexed(k, v) => expr_string_bloom(k) | expr_string_bloom(v),
            }
        }),
        Expr::Ternary {
            cond,
            then_expr,
            else_expr,
        } => expr_string_bloom(cond) | expr_string_bloom(then_expr) | expr_string_bloom(else_expr),
        Expr::Paren(x) => expr_string_bloom(x),
    }
}

/// Slot class of a string for `fold_single_use_temp_runs`: `None` for any
/// string outside a plain value slot, `Some((parent_is_call, tail))` for a
/// `Name` in one, where `tail` is exactly the slot
/// `stmt_uses_name_in_tail_position` reports (last value of the statement,
/// last call argument, last field of a constructor when it is positional).
type RunSlot = Option<(bool, bool)>;

/// Every string held anywhere in `s`, closures included, with its slot class
/// (`run_fold_expr`). Exhaustive on purpose, like `stat_string_bloom`.
fn run_fold_stat(s: &Stat, f: &mut dyn FnMut(&str, RunSlot)) {
    fn stats(v: &[Stat], f: &mut dyn FnMut(&str, RunSlot)) {
        for s in v {
            run_fold_stat(s, f);
        }
    }
    let exprs = |v: &[Expr], f: &mut dyn FnMut(&str, RunSlot)| {
        for e in v {
            run_fold_expr(e, None, f);
        }
    };
    match s {
        Stat::Local { names, values } => {
            names.iter().for_each(|n| f(n, None));
            exprs(values, f);
        }
        Stat::Assign { targets, values } => {
            exprs(targets, f);
            exprs(values, f);
        }
        Stat::If {
            condition,
            then_body,
            elseif_clauses,
            else_body,
        } => {
            run_fold_expr(condition, None, f);
            stats(then_body, f);
            for (c, body) in elseif_clauses {
                run_fold_expr(c, None, f);
                stats(body, f);
            }
            if let Some(eb) = else_body {
                stats(eb, f);
            }
        }
        Stat::While { condition, body } | Stat::Repeat { body, condition } => {
            run_fold_expr(condition, None, f);
            stats(body, f);
        }
        Stat::NumericFor {
            var,
            start,
            stop,
            step,
            body,
        } => {
            f(var, None);
            run_fold_expr(start, None, f);
            run_fold_expr(stop, None, f);
            if let Some(st) = step {
                run_fold_expr(st, None, f);
            }
            stats(body, f);
        }
        Stat::GenericFor {
            vars,
            iterators,
            body,
        } => {
            vars.iter().for_each(|n| f(n, None));
            exprs(iterators, f);
            stats(body, f);
        }
        Stat::Return { values } => exprs(values, f),
        Stat::Break | Stat::Continue => {}
        Stat::DoBlock { body } => stats(body, f),
        Stat::ExprStat(e) => run_fold_expr(e, None, f),
        Stat::Comment(c) => f(c, None),
        Stat::LocalFunction { name, func } => {
            f(name, None);
            run_fold_expr(func, None, f);
        }
        Stat::MethodFunction {
            receiver,
            method,
            is_method: _,
            func,
        } => {
            run_fold_expr(receiver, None, f);
            f(method, None);
            run_fold_expr(func, None, f);
        }
    }
}

/// `run_fold_stat` for an expression in slot class `ctx`. A slot is "plain"
/// (`Some`) only along table-constructor values and call / method-call
/// arguments starting from a statement's value list: no closure, loop,
/// `and`/`or`, ternary, paren, operator, call base or index on the path.
/// A `Name` in such a slot is counted by `count_name_reads_in_stmt`, read by
/// `stmt_reads_name` and `stmt_reads_name_eagerly`, not inside a loop, not an
/// assignment-target root and not an expression base.
fn run_fold_expr(e: &Expr, ctx: RunSlot, f: &mut dyn FnMut(&str, RunSlot)) {
    let arg_ctx = |k: usize, len: usize| ctx.map(|_| (true, k + 1 == len));
    match e {
        Expr::Interp(parts) => crate::ast::InterpPart::values(parts).for_each(|v| run_fold_expr(v, ctx.map(|_| (false, false)), f)),
        Expr::Nil | Expr::Bool(_) | Expr::Number(_) | Expr::Varargs | Expr::Vector(..) => {}
        Expr::String(v) => f(v, None),
        Expr::Name(v) => f(v, ctx),
        Expr::Field { object, field } => {
            run_fold_expr(object, None, f);
            f(field, None);
        }
        Expr::Index { object, key } => {
            run_fold_expr(object, None, f);
            run_fold_expr(key, None, f);
        }
        Expr::BinOp { left, op: _, right } => {
            run_fold_expr(left, None, f);
            run_fold_expr(right, None, f);
        }
        Expr::UnOp { op: _, operand } => run_fold_expr(operand, None, f),
        Expr::Call { func, args } => {
            run_fold_expr(func, None, f);
            for (k, a) in args.iter().enumerate() {
                run_fold_expr(a, arg_ctx(k, args.len()), f);
            }
        }
        Expr::MethodCall {
            object,
            method,
            args,
        } => {
            run_fold_expr(object, None, f);
            f(method, None);
            for (k, a) in args.iter().enumerate() {
                run_fold_expr(a, arg_ctx(k, args.len()), f);
            }
        }
        Expr::Function {
            params,
            is_vararg: _,
            body,
        } => {
            params.iter().for_each(|p| f(p, None));
            for s in body {
                run_fold_stat(s, f);
            }
        }
        Expr::Table { fields } => {
            let last = fields.len().saturating_sub(1);
            for (i, fld) in fields.iter().enumerate() {
                match fld {
                    TableField::Sequential(v) => run_fold_expr(v, ctx.map(|_| (false, i == last)), f),
                    TableField::Named(k, v) => {
                        f(k, None);
                        run_fold_expr(v, ctx.map(|_| (false, false)), f);
                    }
                    TableField::Indexed(k, v) => {
                        run_fold_expr(k, None, f);
                        run_fold_expr(v, ctx.map(|_| (false, false)), f);
                    }
                }
            }
        }
        Expr::Ternary {
            cond,
            then_expr,
            else_expr,
        } => {
            run_fold_expr(cond, None, f);
            run_fold_expr(then_expr, None, f);
            run_fold_expr(else_expr, None, f);
        }
        Expr::Paren(x) => run_fold_expr(x, None, f),
    }
}

/// Substitute `Name(n)` for `subst[n]` along the plain slots of `e` (the
/// same paths `run_fold_expr` marks `Some`), moving each expression out.
fn run_fold_replace(e: &mut Expr, subst: &mut std::collections::HashMap<String, Expr>) {
    match e {
        Expr::Name(n) => {
            if let Some(r) = subst.remove(n.as_str()) {
                *e = r;
            }
        }
        Expr::Call { args, .. } | Expr::MethodCall { args, .. } => {
            for a in args {
                run_fold_replace(a, subst);
            }
        }
        Expr::Table { fields } => {
            for fld in fields {
                match fld {
                    TableField::Sequential(v) | TableField::Named(_, v) | TableField::Indexed(_, v) => {
                        run_fold_replace(v, subst)
                    }
                }
            }
        }
        _ => {}
    }
}

/// p3e (2753915549 00316): fold a RUN of single-use temps into the one
/// statement after it in a single walk.
///
/// The lifter materializes every CALL as `local vK = f(..)`. A data module
/// whose one table constructor holds thousands of calls therefore lifts to
/// `local v1 = CFrame.new(..) .. local vN = CFrame.new(..); return {.. v1 .. vN ..}`.
/// The general loop below can only inline the temp ADJACENT to the reader
/// (every earlier one has calls intervening, guard (B)), and it rescans the
/// whole block after each inline, walking the giant reader for every
/// candidate it rejects: N passes x N candidates x |reader| (00316: N = 6858,
/// >900 s). Here the whole run is decided with one walk of the reader and
/// one walk of the block, so the cost is linear.
///
/// Exactness: a member is folded only when, with every later member already
/// folded (so nothing intervenes), each guard of the general loop is known
/// to pass: the name occurs exactly twice in the block (its declaration and
/// one plain slot of the reader: one read, eagerly evaluated, not in a loop,
/// not captured, not written, not a target root or expression base), its
/// value is not a function, not a side-effect call, not a table passed to a
/// call (B0.114), the name is not capitalized, not arity-pinned when its slot
/// re-expands a call (tail), and not read by `tail_reads`. Members are visited from the reader backwards and the
/// fold stops at the first one that does not qualify; what is left is the
/// general loop's work exactly as before. The general loop would reach the
/// same tree: its cascade inlines the same members into the same slots
/// (substitutions of distinct leaf names commute).
fn fold_single_use_temp_runs(
    stmts: &mut Vec<Stat>,
    arity_pinned: &std::collections::HashSet<String>,
    tail_reads: &[Expr],
) {
    use std::collections::HashMap;
    let is_member = |s: &Stat| {
        matches!(s, Stat::Local { names, values }
            if names.len() == 1 && values.len() == 1
                && !matches!(values[0], Expr::Function { .. }))
    };
    if stmts.len() < 3 || std::env::var_os("LUAU_NO_TEMP_RUN_FOLD").is_some() {
        return;
    }
    // Occurrence count of every member name over the whole block (exact,
    // every string). Folding keeps it valid: a folded name leaves the block
    // and a moved value stays inside it.
    let mut counts: HashMap<String, usize> = HashMap::new();
    for s in stmts.iter() {
        if let Stat::Local { names, .. } = s {
            if is_member(s) {
                counts.entry(names[0].clone()).or_insert(0);
            }
        }
    }
    if counts.is_empty() {
        return;
    }
    for s in stmts.iter() {
        run_fold_stat(s, &mut |x, _| {
            if let Some(c) = counts.get_mut(x) {
                *c += 1;
            }
        });
    }
    let mut b = stmts.len() - 1;
    // Start of the member run ending at `b` (`stmts[a..b]` are all members).
    // Kept while `b` walks down inside the run, so finding it is linear.
    let mut run_start: Option<usize> = None;
    while b >= 2 {
        let reader_ok = matches!(
            stmts[b],
            Stat::Local { .. } | Stat::Return { .. } | Stat::Assign { .. }
        );
        let a = match run_start {
            Some(a) if a <= b => a,
            _ => {
                let mut a = b;
                while a > 0 && is_member(&stmts[a - 1]) {
                    a -= 1;
                }
                a
            }
        };
        run_start = Some(a);
        if !reader_ok || b - a < 2 {
            if b == a {
                run_start = None;
            }
            b -= 1;
            continue;
        }
        // Block-member names the reader mentions -> (occurrences in the
        // reader, slot class of the last one). Sized by the reader, not by
        // the run, so a long run that never folds stays linear.
        let mut seen: HashMap<&str, (usize, RunSlot)> = HashMap::new();
        {
            let mut hit = |x: &str, ctx: RunSlot| {
                if let Some((k, _)) = counts.get_key_value(x) {
                    let e = seen.entry(k.as_str()).or_insert((0, None));
                    e.0 += 1;
                    e.1 = ctx;
                }
            };
            match &stmts[b] {
                Stat::Local { names, values } => {
                    names.iter().for_each(|n| hit(n, None));
                    let len = values.len();
                    for (k, v) in values.iter().enumerate() {
                        run_fold_expr(v, Some((false, k + 1 == len)), &mut hit);
                    }
                }
                Stat::Return { values } => {
                    let len = values.len();
                    for (k, v) in values.iter().enumerate() {
                        run_fold_expr(v, Some((false, k + 1 == len)), &mut hit);
                    }
                }
                Stat::Assign { targets, values } => {
                    targets.iter().for_each(|t| run_fold_expr(t, None, &mut hit));
                    let len = values.len();
                    for (k, v) in values.iter().enumerate() {
                        run_fold_expr(v, Some((false, k + 1 == len)), &mut hit);
                    }
                }
                _ => unreachable!(),
            }
        }
        let mut first = b;
        for m in (a..b).rev() {
            let Stat::Local { names, values } = &stmts[m] else { unreachable!() };
            let (n, e) = (names[0].as_str(), &values[0]);
            let ok = counts.get(n) == Some(&2)
                && matches!(seen.get(n), Some(&(1, Some((pc, tail))))
                    if !(pc && matches!(e, Expr::Table { .. }))
                        && !(tail && arity_pinned.contains(n)))
                && !n.chars().next().is_some_and(|c| c.is_ascii_uppercase())
                && !is_side_effect_call(e)
                && !tail_reads.iter().any(|t| expr_references_name(t, n))
                // `local new2 = Color3.new(...)` read once by the next
                // statement: folding it makes the field string look like a
                // read of the temp (`sel = Color3.new(...)` is fine, but
                // `local new = Color3.new(...)` must stay so the numbered
                // siblings keep their identity; the plain `new` def has
                // counts==3 and never reaches here, the numbered ones do).
                // EXCEPT the callee / constructor-alias shape `newN =
                // <ctor>.new(..)` or `<base>(..)`: the base mention there is
                // the callee itself, not a sibling read, so a uniform
                // constructor run folds like any single-use call. This is the
                // same exemption the general loop grants at its
                // `base_is_callee`, and it is what lets 00316's 6858
                // `newK = CFrame.new(..)` temps fold in one linear pass
                // instead of the O(N^2) sweep.
                && {
                    let base = n.trim_end_matches(|c: char| c.is_ascii_digit());
                    base.is_empty()
                        || base == n
                        || !expr_has_string(e, base)
                        || matches!(
                            e,
                            Expr::Call { func, .. }
                                if matches!(
                                    func.as_ref(),
                                    Expr::Field { field, .. } if field == base
                                ) || matches!(func.as_ref(), Expr::Name(callee) if callee == base)
                        )
                };
            if !ok {
                break;
            }
            first = m;
        }
        if first == b {
            b -= 1;
            continue;
        }
        let mut subst: HashMap<String, Expr> = HashMap::new();
        for s in stmts.drain(first..b) {
            if let Stat::Local { mut names, mut values } = s {
                counts.remove(&names[0]);
                subst.insert(names.swap_remove(0), values.swap_remove(0));
            }
        }
        match &mut stmts[first] {
            Stat::Local { values, .. } | Stat::Return { values } | Stat::Assign { values, .. } => {
                for v in values.iter_mut() {
                    run_fold_replace(v, &mut subst);
                }
            }
            _ => unreachable!(),
        }
        debug_assert!(subst.is_empty(), "run fold left {:?}", subst.keys());
        if first < 2 {
            break;
        }
        b = first - 1;
    }
}

/// Does `e` contain `s` as a field / method / string / name anywhere
/// (not inside a nested function body)?
/// Like `expr_has_string` but a bare `Name` does not count: the
/// numbered-derivative guard is about the base being the constructor
/// *field* (`.new` in `Color3.new(..)`), not a callee or variable read.
/// `local decode4 = decode(nil)` inlined into its sole use gives the
/// source shape `result22(decode(nil))` (or_guard_body item_replication).
fn expr_has_field_or_string(e: &Expr, s: &str) -> bool {
    match e {
        Expr::Field { object, field } => field == s || expr_has_field_or_string(object, s),
        Expr::MethodCall { object, method, args } => {
            method == s
                || expr_has_field_or_string(object, s)
                || args.iter().any(|a| expr_has_field_or_string(a, s))
        }
        Expr::Call { func, args } => {
            expr_has_field_or_string(func, s) || args.iter().any(|a| expr_has_field_or_string(a, s))
        }
        Expr::Index { object, key } => {
            expr_has_field_or_string(object, s) || expr_has_field_or_string(key, s)
        }
        Expr::BinOp { left, right, .. } => {
            expr_has_field_or_string(left, s) || expr_has_field_or_string(right, s)
        }
        Expr::UnOp { operand, .. } => expr_has_field_or_string(operand, s),
        Expr::Paren(inner) => expr_has_field_or_string(inner, s),
        Expr::Ternary {
            cond,
            then_expr,
            else_expr,
        } => {
            expr_has_field_or_string(cond, s)
                || expr_has_field_or_string(then_expr, s)
                || expr_has_field_or_string(else_expr, s)
        }
        Expr::Table { fields } => fields.iter().any(|f| match f {
            TableField::Sequential(v) | TableField::Named(_, v) => expr_has_field_or_string(v, s),
            TableField::Indexed(k, v) => {
                expr_has_field_or_string(k, s) || expr_has_field_or_string(v, s)
            }
        }),
        Expr::String(n) => n == s,
        _ => false,
    }
}

fn expr_has_string(e: &Expr, s: &str) -> bool {
    match e {
        Expr::Field { object, field } => field == s || expr_has_string(object, s),
        Expr::MethodCall { object, method, args } => {
            method == s || expr_has_string(object, s) || args.iter().any(|a| expr_has_string(a, s))
        }
        Expr::Call { func, args } => {
            expr_has_string(func, s) || args.iter().any(|a| expr_has_string(a, s))
        }
        Expr::Index { object, key } => expr_has_string(object, s) || expr_has_string(key, s),
        Expr::BinOp { left, right, .. } => expr_has_string(left, s) || expr_has_string(right, s),
        Expr::UnOp { operand, .. } => expr_has_string(operand, s),
        Expr::Paren(inner) => expr_has_string(inner, s),
        Expr::Ternary { cond, then_expr, else_expr } => {
            expr_has_string(cond, s)
                || expr_has_string(then_expr, s)
                || expr_has_string(else_expr, s)
        }
        Expr::Table { fields } => fields.iter().any(|f| match f {
            TableField::Sequential(v) | TableField::Named(_, v) => expr_has_string(v, s),
            TableField::Indexed(k, v) => expr_has_string(k, s) || expr_has_string(v, s),
        }),
        Expr::Name(n) | Expr::String(n) => n == s,
        _ => false,
    }
}

/// Generous candidate-name walk over a stmt: every `Name` reachable in any
/// expression except inside a nested `Function` (mirrors `stmt_reads_name`'s
/// recursion; extra candidates are harmless, missed ones are not).
/// One-walk equivalent of `count_name_reads_in_stmt` restricted to the
/// names in `wanted` (same traversal rules: Assign Name targets are writes,
/// Function literals do not propagate, Ternary arms and LocalFunction
/// bodies do recurse).
fn count_in_set_in_stmt(
    stmt: &Stat,
    wanted: &std::collections::HashSet<&str>,
    counts: &mut std::collections::HashMap<String, usize>,
) {
    match stmt {
        Stat::Local { values, .. } => {
            for v in values {
                count_in_set_in_expr(v, wanted, counts);
            }
        }
        Stat::Assign { targets, values } => {
            for v in values {
                count_in_set_in_expr(v, wanted, counts);
            }
            for t in targets {
                if !matches!(t, Expr::Name(_)) {
                    count_in_set_in_expr(t, wanted, counts);
                }
            }
        }
        Stat::ExprStat(e) => count_in_set_in_expr(e, wanted, counts),
        Stat::Return { values } => {
            for v in values {
                count_in_set_in_expr(v, wanted, counts);
            }
        }
        Stat::If {
            condition,
            then_body,
            elseif_clauses,
            else_body,
        } => {
            count_in_set_in_expr(condition, wanted, counts);
            for s in then_body {
                count_in_set_in_stmt(s, wanted, counts);
            }
            for (cond, body) in elseif_clauses {
                count_in_set_in_expr(cond, wanted, counts);
                for s in body {
                    count_in_set_in_stmt(s, wanted, counts);
                }
            }
            if let Some(eb) = else_body {
                for s in eb {
                    count_in_set_in_stmt(s, wanted, counts);
                }
            }
        }
        Stat::While { condition, body } => {
            count_in_set_in_expr(condition, wanted, counts);
            for s in body {
                count_in_set_in_stmt(s, wanted, counts);
            }
        }
        Stat::Repeat { body, condition } => {
            for s in body {
                count_in_set_in_stmt(s, wanted, counts);
            }
            count_in_set_in_expr(condition, wanted, counts);
        }
        Stat::NumericFor {
            start,
            stop,
            step,
            body,
            ..
        } => {
            count_in_set_in_expr(start, wanted, counts);
            count_in_set_in_expr(stop, wanted, counts);
            if let Some(s) = step {
                count_in_set_in_expr(s, wanted, counts);
            }
            for s in body {
                count_in_set_in_stmt(s, wanted, counts);
            }
        }
        Stat::GenericFor { iterators, body, .. } => {
            for it in iterators {
                count_in_set_in_expr(it, wanted, counts);
            }
            for s in body {
                count_in_set_in_stmt(s, wanted, counts);
            }
        }
        Stat::DoBlock { body } => {
            for s in body {
                count_in_set_in_stmt(s, wanted, counts);
            }
        }
        Stat::LocalFunction { func, .. } | Stat::MethodFunction { func, .. } => {
            count_in_set_in_expr(func, wanted, counts);
        }
        _ => {}
    }
}

fn count_in_set_in_expr(
    expr: &Expr,
    wanted: &std::collections::HashSet<&str>,
    counts: &mut std::collections::HashMap<String, usize>,
) {
    match expr {
        Expr::Name(n) => {
            if wanted.contains(n.as_str()) {
                *counts.entry(n.clone()).or_insert(0) += 1;
            }
        }
        Expr::Field { object, .. } => count_in_set_in_expr(object, wanted, counts),
        Expr::Index { object, key } => {
            count_in_set_in_expr(object, wanted, counts);
            count_in_set_in_expr(key, wanted, counts);
        }
        Expr::BinOp { left, right, .. } => {
            count_in_set_in_expr(left, wanted, counts);
            count_in_set_in_expr(right, wanted, counts);
        }
        Expr::UnOp { operand, .. } => count_in_set_in_expr(operand, wanted, counts),
        Expr::Call { func, args } => {
            count_in_set_in_expr(func, wanted, counts);
            for a in args {
                count_in_set_in_expr(a, wanted, counts);
            }
        }
        Expr::MethodCall { object, args, .. } => {
            count_in_set_in_expr(object, wanted, counts);
            for a in args {
                count_in_set_in_expr(a, wanted, counts);
            }
        }
        Expr::Table { fields } => {
            for f in fields {
                match f {
                    TableField::Sequential(e) => count_in_set_in_expr(e, wanted, counts),
                    TableField::Named(_, e) => count_in_set_in_expr(e, wanted, counts),
                    TableField::Indexed(k, v) => {
                        count_in_set_in_expr(k, wanted, counts);
                        count_in_set_in_expr(v, wanted, counts);
                    }
                }
            }
        }
        Expr::Function { .. } => {}
        Expr::Ternary {
            cond,
            then_expr,
            else_expr,
        } => {
            count_in_set_in_expr(cond, wanted, counts);
            count_in_set_in_expr(then_expr, wanted, counts);
            count_in_set_in_expr(else_expr, wanted, counts);
        }
        _ => {}
    }
}

fn collect_stmt_candidate_names(stmt: &Stat, out: &mut Vec<String>) {
    match stmt {
        Stat::Local { values, .. } => {
            for v in values {
                collect_names_in_expr(v, out);
            }
        }
        Stat::Assign { targets, values } => {
            for t in targets {
                collect_names_in_expr(t, out);
            }
            for v in values {
                collect_names_in_expr(v, out);
            }
        }
        Stat::ExprStat(e) => collect_names_in_expr(e, out),
        Stat::Return { values } => {
            for v in values {
                collect_names_in_expr(v, out);
            }
        }
        Stat::If {
            condition,
            then_body,
            elseif_clauses,
            else_body,
        } => {
            collect_names_in_expr(condition, out);
            for s in then_body {
                collect_stmt_candidate_names(s, out);
            }
            for (c, b) in elseif_clauses {
                collect_names_in_expr(c, out);
                for s in b {
                    collect_stmt_candidate_names(s, out);
                }
            }
            if let Some(eb) = else_body {
                for s in eb {
                    collect_stmt_candidate_names(s, out);
                }
            }
        }
        Stat::While { condition, body } => {
            collect_names_in_expr(condition, out);
            for s in body {
                collect_stmt_candidate_names(s, out);
            }
        }
        Stat::Repeat { body, condition } => {
            for s in body {
                collect_stmt_candidate_names(s, out);
            }
            collect_names_in_expr(condition, out);
        }
        Stat::NumericFor {
            start,
            stop,
            step,
            body,
            ..
        } => {
            collect_names_in_expr(start, out);
            collect_names_in_expr(stop, out);
            if let Some(s) = step {
                collect_names_in_expr(s, out);
            }
            for s in body {
                collect_stmt_candidate_names(s, out);
            }
        }
        Stat::GenericFor { iterators, body, .. } => {
            for it in iterators {
                collect_names_in_expr(it, out);
            }
            for s in body {
                collect_stmt_candidate_names(s, out);
            }
        }
        Stat::DoBlock { body } => {
            for s in body {
                collect_stmt_candidate_names(s, out);
            }
        }
        _ => {}
    }
}

/// Read index keyed by stable slot id (the stmt's index at sweep start).
/// Slot order is the block order, so "first entry with slot > slot_of(i)"
/// is the first reader after i, and removing a stmt never shifts other
/// keys. Built once per sweep in one pass over the block so read-count
/// and reader lookups avoid rescanning the whole block per def.
struct ReadIndex {
    maps: std::collections::HashMap<String, std::collections::BTreeMap<usize, (usize, bool)>>,
    alive: Vec<bool>,
}

impl ReadIndex {
    fn build(stmts: &[Stat]) -> Self {
        let mut maps: std::collections::HashMap<
            String,
            std::collections::BTreeMap<usize, (usize, bool)>,
        > = std::collections::HashMap::new();
        for (slot, stmt) in stmts.iter().enumerate() {
            let mut cands = Vec::new();
            collect_stmt_candidate_names(stmt, &mut cands);
            cands.sort();
            cands.dedup();
            if cands.is_empty() {
                continue;
            }
            // One walk counts every candidate at once. The per-candidate
            // walks were O(candidates x statement): 00316's giant Return
            // table cost 1.5s per sweep build. `stmt_reads_name` walks the
            // same positions as `count_name_reads_in_stmt`, so r == c > 0.
            let wanted: std::collections::HashSet<&str> =
                cands.iter().map(String::as_str).collect();
            let mut counts: std::collections::HashMap<String, usize> =
                std::collections::HashMap::new();
            count_in_set_in_stmt(stmt, &wanted, &mut counts);
            for name in cands {
                if let Some(&c) = counts.get(&name) {
                    if c > 0 {
                        maps.entry(name).or_default().insert(slot, (c, true));
                    }
                }
            }
        }
        Self {
            maps,
            alive: vec![true; stmts.len()],
        }
    }

    fn read_count(&self, name: &str) -> usize {
        self.maps
            .get(name)
            .map(|m| {
                m.iter()
                    .filter(|(slot, _)| self.alive[**slot])
                    .map(|(_, (c, _))| c)
                    .sum()
            })
            .unwrap_or(0)
    }

    fn reader_after(&self, name: &str, slot: usize) -> Option<usize> {
        self.maps.get(name).and_then(|m| {
            m.range((slot + 1)..)
                .find(|(s, (_, r))| self.alive[**s] && *r)
                .map(|(s, _)| *s)
        })
    }

    /// Maintain the index across one inline: `stmts[pos_j]` has already
    /// been substituted, `stmts[i]` is still present (slot_i, slot_j are
    /// sweep-start slot ids; pos_j is the reader's current position).
    /// Marks slot_i dead, drops slot_j, recomputes the reader stmt.
    fn apply_inline(
        &mut self,
        def_expr: &Expr,
        slot_i: usize,
        slot_j: usize,
        def_name: &str,
        touched: &[String],
    ) {
        self.alive[slot_i] = false;
        for map in self.maps.values_mut() {
            map.remove(&slot_i);
        }
        // Substitution replaces the reader's single read of `def_name`
        // with `def_expr`. Only `def_name` and names occurring in
        // `def_expr` (the `touched` set) change count, and each new count
        // is old count - (1 if it is def_name) + reads in `def_expr`.
        // No walk over the (possibly huge) reader stmt is needed.
        let mut names: Vec<&str> = touched.iter().map(String::as_str).collect();
        names.push(def_name);
        names.sort_unstable();
        names.dedup();
        for name in names {
            let old = self
                .maps
                .get(name)
                .and_then(|m| m.get(&slot_j))
                .map(|&(c, _)| c)
                .unwrap_or(0);
            let in_expr = count_name_reads_in_expr(def_expr, name);
            let c = old.saturating_sub(if name == def_name { 1 } else { 0 }) + in_expr;
            if let Some(map) = self.maps.get_mut(name) {
                map.remove(&slot_j);
            }
            if c > 0 {
                self.maps.entry(name.to_string())
                    .or_default()
                    .insert(slot_j, (c, true));
            }
        }
    }
}

fn inline_single_use_temps_scoped(
    stmts: &mut Vec<Stat>,
    arity_pinned: &std::collections::HashSet<String>,
    upvalues: &std::collections::HashSet<String>,
    captured: &std::collections::HashSet<String>,
    tail_reads: &[Expr],
    after: &[&Stat],
    in_loop: bool,
) {
    // Recurse into nested blocks first. `after` is every statement that runs
    // once the nested block is left (the later siblings here, then the
    // parent's own `after`): a write to an OUTER variable that is read there
    // is not single-use, whatever the nested block alone shows.
    for k in 0..stmts.len() {
        // Only compound statements recurse; building `nested_after` for every
        // statement was O(n^2) on a flat block (p3c3: 00316 / svc_121_00915).
        if !matches!(
            stmts[k],
            Stat::If { .. }
                | Stat::While { .. }
                | Stat::Repeat { .. }
                | Stat::NumericFor { .. }
                | Stat::GenericFor { .. }
                | Stat::DoBlock { .. }
        ) {
            continue;
        }
        let (head, rest) = stmts.split_at_mut(k + 1);
        let stmt = &mut head[k];
        let nested_after: Vec<&Stat> = rest.iter().chain(after.iter().copied()).collect();
        let nested_after = nested_after.as_slice();
        match stmt {
            Stat::If {
                then_body,
                elseif_clauses,
                else_body,
                ..
            } => {
                inline_single_use_temps_scoped(
                    then_body,
                    arity_pinned,
                    upvalues,
                    captured,
                    tail_reads,
                    nested_after,
                    in_loop,
                );
                for (_, body) in elseif_clauses {
                    inline_single_use_temps_scoped(
                        body,
                        arity_pinned,
                        upvalues,
                        captured,
                        tail_reads,
                        nested_after,
                        in_loop,
                    );
                }
                if let Some(eb) = else_body {
                    inline_single_use_temps_scoped(
                        eb,
                        arity_pinned,
                        upvalues,
                        captured,
                        tail_reads,
                        nested_after,
                        in_loop,
                    );
                }
            }
            Stat::While { body, .. } => inline_single_use_temps_scoped(
                body,
                arity_pinned,
                upvalues,
                captured,
                tail_reads,
                nested_after,
                true,
            ),
            Stat::Repeat { body, condition } => inline_single_use_temps_scoped(
                body,
                arity_pinned,
                upvalues,
                captured,
                std::slice::from_ref(condition),
                nested_after,
                true,
            ),
            Stat::NumericFor { body, .. } => inline_single_use_temps_scoped(
                body,
                arity_pinned,
                upvalues,
                captured,
                tail_reads,
                nested_after,
                true,
            ),
            Stat::GenericFor { body, .. } => inline_single_use_temps_scoped(
                body,
                arity_pinned,
                upvalues,
                captured,
                tail_reads,
                nested_after,
                true,
            ),
            Stat::DoBlock { body } => inline_single_use_temps_scoped(
                body,
                arity_pinned,
                upvalues,
                captured,
                tail_reads,
                nested_after,
                in_loop,
            ),
            _ => {}
        }
    }

    // Runs of temps read once by the statement after them: linear fold
    // (p3e, 00316). Leaves exactly the general loop's remaining work.
    let __fold_t0 = PassClock::now();
    fold_single_use_temp_runs(stmts, arity_pinned, tail_reads);
    if std::env::var_os("LUAU_PASS_TIME").is_some() {
        eprintln!(
            "FOLD\tstmts={}\t{:.1}ms",
            stmts.len(),
            __fold_t0.elapsed().as_secs_f64() * 1000.0
        );
    }
    // Per-statement string blooms (see `stat_string_bloom`), computed lazily
    // and kept index-aligned with `stmts` across the one mutation below. A
    // statement whose bloom misses `def_name` contains no string equal to it,
    // so every name predicate used in this loop (read counts, reads, deep
    // reads, writes, closure writes) is 0 / false on it and it is skipped.
    // Exact: it only avoids walks whose answer is already known.
    let mut blooms: Vec<Option<u128>> = vec![None; stmts.len()];
    let mut has_closure: Vec<bool> = stmts.iter().map(stmt_contains_function).collect();
    // Sorted positions of stmts containing a function, kept parallel to
    // `has_closure` across the same removal below. The captured scan only
    // ever visits these, instead of every later statement.
    let mut closure_positions: Vec<usize> = (0..stmts.len())
        .filter(|&k| has_closure[k])
        .collect();
    // Iterate and find single-use temps to inline
    // Restart point for the next pass: only defs whose (def, reader) window
    // contained an inline, whose captured scan covered one, or that were
    // read-count rejected while an inline happened can change state. Earlier
    // passes restarted from 0 and rescanned the whole block per inline.
    let mut restart_from: Option<usize> = None;
    // Sweeps alternate forward/backward: a forward sweep inlines a def only
    // after every side-effect stmt in its window is gone, so it stalls on
    // descending chains; a backward sweep inlines the chain head first and
    // each link unblocks the previous one. A round ends when both inline 0.
    let mut phase_forward = true;
    let mut forward_inlined_last = false;
    let mut changed = true;
    let mut __sweeps: usize = 0;
    let mut __wb_hits: usize = 0;
    let __trace = std::env::var_os("LUAU_PASS_TIME").is_some();
    let mut __t_rc = 0f64;
    let mut __t_wb = 0f64;
    let mut __t_cap = 0f64;
    let mut __t_bc = 0f64;
    let mut __t_il = 0f64;
    let mut __t_note = 0f64;
    let mut __c_nd: usize = 0;
    let mut __c_cnt: usize = 0;
    let mut __c_cap: usize = 0;
    let mut __c_exam: usize = 0;
    let mut __c_b: usize = 0;
    let mut __c_il: usize = 0;
    let mut __t_ri = 0f64;
    let mut __t_sh = 0f64;
    let mut __t_rp = 0f64;
    let mut __t_rm = 0f64;
    while changed {
        let sweep_backward = !phase_forward;
        changed = false;
        let mut examined: Vec<(usize, usize)> = Vec::new();
        let mut inline_positions: Vec<usize> = Vec::new();
        let mut captured_rejected: Vec<usize> = Vec::new();
        let mut count_rejected: Vec<(usize, String)> = Vec::new();
        let mut inline_name_sets: Vec<Vec<String>> = Vec::new();
        let __ri_t0 = PassClock::now();
        let mut read_index = ReadIndex::build(&stmts);
        __sweeps += 1;
        if std::env::var_os("LUAU_PASS_TIME").is_some() {
            eprintln!(
                "SWEEP\t{}\tbuild={:.1}ms\tstmts={}",
                __sweeps,
                __ri_t0.elapsed().as_secs_f64() * 1000.0,
                stmts.len()
            );
        }
        // Current position -> sweep-start slot id (parallel to `stmts`).
        let mut slots: Vec<usize> = (0..stmts.len()).collect();
        let mut i = if sweep_backward {
            stmts.len().saturating_sub(1)
        } else {
            restart_from.unwrap_or(0)
        };
        while i < stmts.len() {
            // Extract definition: single variable = inlinable expression.
            // Inlinable: Call, MethodCall, Field, Index, Name, BinOp, UnOp,
            //            Number, String, Bool, Nil, Table.
            // Conditionally inlinable: Function - only when the name is a
            //   generated `fn\d+` pattern and the body is short (≤20 stmts).
            //   Phase B0.79: this converts `local fn4 = function() ... end;
            //   Event:Connect(fn4)` → `Event:Connect(function() ... end)`.
            // Phase B0.104: Tables are now inlinable. reconstruct_table_constructors
            //   runs BEFORE this pass, so all field mutations are already absorbed
            //   into the constructor. Single-use read count guards prevent inlining
            //   when the table is mutated or read multiple times.
            let (def_name, def_expr) = match &stmts[i] {
                Stat::Local { names, values } if names.len() == 1 && values.len() == 1 => {
                    match &values[0] {
                        Expr::Function { body, .. } => {
                            // Only inline short functions with generated names
                            if body.len() > 20 || !is_generated_fn_name(&names[0]) {
                                advance_i(&mut i, sweep_backward, stmts.len());
                                continue;
                            }
                            (names[0].clone(), values[0].clone())
                        }
                        _ => (names[0].clone(), values[0].clone()),
                    }
                }
                Stat::Assign { targets, values } if targets.len() == 1 && values.len() == 1 => {
                    match (&targets[0], &values[0]) {
                        // p9_w21: `x = e` where a closure in this function names
                        // `x` (a by-reference capture). The closure observes the
                        // store whether it sits before or after it; the check
                        // below only looks after. svc_119_01764 watchSlotValue:
                        // `fn3 = <Connect result>` was deleted and the closure's
                        // `fn3:Disconnect()` ran on nil.
                        (Expr::Name(n), _)
                            if super::capture_snapshot::assign_target_closure_captured(
                                n, captured,
                            ) =>
                        {
                            advance_i(&mut i, sweep_backward, stmts.len());
                            continue;
                        }
                        // `x = e` to one of this function's UPVALUES (that this
                        // block does not re-declare) is a SETUPVAL: the caller
                        // and every other closure sharing it see the write. The
                        // read count below only sees this block, so a write
                        // read once here looked single-use and was deleted: RIVALS Animate lost
                        // `v12 = v11` (SETUPVAL) from `if ... then v12 = v11;
                        // blend2D(Vector2.yAxis, v12) end`.
                        (Expr::Name(n), _)
                            if upvalues.contains(n)
                                && !name_declared_in(&stmts[..i], n)
                                && std::env::var("LUAU_NO_INLINE_ASSIGN_GUARD").is_err() =>
                        {
                            advance_i(&mut i, sweep_backward, stmts.len());
                            continue;
                        }
                        // `x = e` inside a nested block to a variable declared
                        // OUTSIDE it and read after the block is a write the
                        // later code observes (`friends = X:Get(id)` in a
                        // `while`, `cb(friends or {})` after it). The per-block
                        // read count cannot see that read.
                        (Expr::Name(n), v)
                            if !name_declared_in(&stmts[..i], n)
                                && in_loop
                                && super::expr_contains_call(v)
                                && is_exit_test_of(stmts.get(i + 1), n)
                                && read_after_block(after, n) =>
                        {
                            advance_i(&mut i, sweep_backward, stmts.len());
                            continue;
                        }
                        // The same for any nested block: `if not child then ..
                        // child = bone; child.Parent = att end; child.Name = "x"`
                        // read `child` once inside the arm, so the write was
                        // folded away and the arm's value never reached the
                        // read after the `if` (z1 / AdoptMe CustomPetRig,
                        // 1 Nov 2026).
                        (Expr::Name(n), _)
                            if !after.is_empty()
                                && !name_declared_in(&stmts[..i], n)
                                && !stmts[i + 1..].iter().any(|s| match s {
                                    Stat::Assign { targets, .. } => {
                                        targets.iter().any(|t| matches!(t, Expr::Name(m) if m == n))
                                    }
                                    Stat::Local { names, .. } => names.iter().any(|m| m == n),
                                    _ => false,
                                })
                                && read_after_block_unshadowed(after, n)
                                && std::env::var("LUAU_NO_OUTER_WRITE_GUARD").is_err() =>
                        {
                            advance_i(&mut i, sweep_backward, stmts.len());
                            continue;
                        }
                        (Expr::Name(n), v) => match v {
                            Expr::Function { body, .. } => {
                                if body.len() > 20 || !is_generated_fn_name(n) {
                                    advance_i(&mut i, sweep_backward, stmts.len());
                                    continue;
                                }
                                (n.clone(), values[0].clone())
                            }
                            _ => (n.clone(), values[0].clone()),
                        },
                        _ => {
                            advance_i(&mut i, sweep_backward, stmts.len());
                            continue;
                        }
                    }
                }
                _ => {
                    advance_i(&mut i, sweep_backward, stmts.len());
                    continue;
                }
            };

            // Guard: don't inline calls whose function is a known side-effect
            // global (require, pcall, etc.). These read/run external code and
            // moving them to the use site changes evaluation timing. Also skip
            // if the name is Konstant-style semantic (Capitalized, likely a
            // module-import local the user would want to keep visible).
            //
            // Exception: the temp is read exactly once, in the VERY NEXT
            // statement, as the SOLE argument of that statement's call (or
            // its sole return/assignment value) - `local x = pcall(...)`
            // immediately followed by `local y = pack(x)`. There is no
            // sibling statement between them and no sibling expression
            // beside `x` in that slot, so splicing the call back in cannot
            // reorder it against anything - the two forms run in identical
            // order. This is also the ONE shape this bytecode pattern
            // actually needs restored: `pcall(...)` compiles with
            // `results=multret` feeding directly into the next CALL's
            // argument list, so leaving it split truncates Lua's
            // single-value `local x = pcall(...)` down to just the first
            // result - `pack(x)` then silently drops pcall's error message /
            // extra results instead of forwarding all of them. See
            // `expr_uses_name_as_sole_call_arg` for the exact shape.
            if is_side_effect_call(&def_expr) {
                let adjacent_sole_use = stmts
                    .get(i + 1)
                    .is_some_and(|s| stmt_uses_name_as_sole_call_arg(s, &def_name));
                if !adjacent_sole_use {
                    advance_i(&mut i, sweep_backward, stmts.len());
                    continue;
                }
            }
            if def_name
                .chars()
                .next()
                .map_or(false, |c| c.is_ascii_uppercase())
            {
                // Capitalized name suggests a module/class import; keep as-is
                // to match Konstant's style of declaring requires at the top.
                // Exception (p4_w6): a callee alias the decompiler named
                // after the field it calls.
                let callee_alias = stmts
                    .get(i + 1)
                    .is_some_and(|nx| is_callee_alias_def(&def_name, &def_expr, nx, &stmts[i + 1..]));
                if !callee_alias {
                    advance_i(&mut i, sweep_backward, stmts.len());
                    continue;
                }
            }

            // A name the enclosing construct reads after this block (the
            // `until` condition) is not single-use whatever the block says.
            if tail_reads
                .iter()
                .any(|e| expr_references_name(e, &def_name))
            {
                advance_i(&mut i, sweep_backward, stmts.len());
                continue;
            }

            let q = name_bloom(&def_name);
            // Count how many times this name is read in ALL statements at
            // this level, from the per-sweep index (exact, maintained on
            // each inline).
            let read_count = read_index.read_count(&def_name);

            // Only inline if read exactly once (the definition's own value doesn't count)
            // Subtract 0 because we counted reads, not the definition itself
            if read_count != 1 {
                __c_cnt += 1;
                count_rejected.push((i, def_name.clone()));
                advance_i(&mut i, sweep_backward, stmts.len());
                continue;
            }

            // Numbered derivative of a name inside its own initializer
            // (`local new4 = Color3.new(..)`): the base name is the
            // constructor field, and the un-numbered `local new = ...` in a
            // sibling arm stays visible only because the field read counts
            // as a second mention. Keep the numbered temps visible too so
            // every arm of a merge ladder reads the same shape.
            let base = def_name.trim_end_matches(|c: char| c.is_ascii_digit());
            // A numbered call result whose un-numbered base is the CALLEE
            // itself (`local IsOpen2 = Tab.IsOpen("x")`) is the callee-alias
            // shape, not a constructor temp: the base mention is just the
            // callee, so it must fold like any single-use call.
            let base_is_callee = matches!(
                &def_expr,
                Expr::Call { func, .. }
                    if matches!(func.as_ref(), Expr::Field { field, .. } if field == base)
                        || matches!(func.as_ref(), Expr::Name(n) if n == base)
            );
            // The numbered-derivative shape is a constructor call
            // (`local new4 = Color3.new(..)`); a non-call def that merely
            // mentions the base as a field (`local fadeFrames7 = ...
            // .fadeFrames ~= nil or ..`) folds like any single-use temp.
            if !base.is_empty()
                && base != def_name
                && !base_is_callee
                && matches!(&def_expr, Expr::Call { .. } | Expr::MethodCall { .. })
                && expr_has_field_or_string(&def_expr, base)
            {
                // Exempt the terminal shape `local upper2 = cond and a or
                // b:upper(); return upper2`: the base appears only as a
                // method/field string in the RHS, and the sole reader is the
                // very next statement returning it. Splicing is
                // evaluation-identical, and it restores the source's direct
                // `return cond and a or b:upper()` instead of a numbered
                // temp (oor s2_value_carrying_return_guard).
                let adjacent_return = matches!(
                    stmts.get(i + 1),
                    Some(Stat::Return { values })
                        if values.len() == 1
                            && matches!(&values[0], Expr::Name(n) if n == &def_name)
                );
                if !adjacent_return {
                    __c_nd += 1;
                    advance_i(&mut i, sweep_backward, stmts.len());
                    continue;
                }
            }

            // A local captured as an upvalue must not be inlined or removed.
            // `count_name_reads_in_expr` returns 0 for `Expr::Function`, so a
            // binding read once at this level and otherwise only from inside a
            // closure body looks single-use: the value was substituted into the
            // visible read and the declaration deleted, turning the closure's
            // upvalue into an undeclared global (`local counter = 0` +
            // `api.inc` → `counter += 1` against nil). This is the same guard
            // `inline_pure_literals` already applies; it was never ported here.
            let __t0 = PassClock::now();
            let captured_by_closure = closure_positions.iter().copied().filter(|&k| k > i).any(|k| {
                if !bloom_may_mention(&mut blooms, stmts, k, q) {
                    return false;
                }
                let s = &stmts[k];
                (stmt_reads_name_deep(s, &def_name) && !stmt_reads_name(s, &def_name))
                    || (stmt_writes_name(s, &def_name)
                        && !stmt_writes_name_recursive(s, &def_name))
                    // A literal flag whose only writer is a closure passed as a
                    // call argument (`task.spawn(function() flag = true end)`)
                    // must not be folded into its one read: `while not flag`
                    // would become `while true`.
                    || (is_inlinable_literal(&def_expr)
                        && super::upvalue_live::stat_has_closure_writing(s, &def_name))
                    // A table is identity-sensitive: a closure that touches it
                    // (read, `t[k] = v`, `t.f = v`) shares THIS table. When that
                    // closure sits in the same compound statement as the one
                    // visible read, the check above sees a shallow read and
                    // lets `{}` replace the name, so the closure writes into a
                    // different fresh table (`({})[k] = v`, commented out by the
                    // emitter as `-- invalid lvalue`) and the loop iterates a
                    // third one. p3f_w2.
                    || (matches!(&def_expr, Expr::Table { .. })
                        && std::env::var_os("LUAU_NO_TABLE_CLOSURE_GUARD").is_none()
                        && super::upvalue_live::stat_has_closure_mentioning(s, &def_name))
            });
            __t_cap += __t0.elapsed().as_secs_f64() * 1000.0;
            if captured_by_closure {
                __c_cap += 1;
                captured_rejected.push(i);
                advance_i(&mut i, sweep_backward, stmts.len());
                continue;
            }

            // Find the use site (first reader at this block level).
            let __t6 = PassClock::now();
            let reader_idx = read_index
                .reader_after(&def_name, slots[i])
                .and_then(|slot| slots.iter().position(|&s| s == slot));
            __t_ri += __t6.elapsed().as_secs_f64() * 1000.0;

            let Some(j) = reader_idx else {
                advance_i(&mut i, sweep_backward, stmts.len());
                continue;
            };
            __c_exam += 1;
            examined.push((i, j));

            // The reader re-declares the name in a nested scope: its read may be
            // of the inner binding, which the substitution would overwrite.
            if super::opcode_handlers::midbody_lift_enabled()
                && is_inlinable_literal(&def_expr)
                && stmt_redeclares_name(&stmts[j], &def_name)
            {
                advance_i(&mut i, sweep_backward, stmts.len());
                continue;
            }

            // A write to `def_name` between the definition and the reader means
            // the reader observes the NEW value, not the initializer. Reads are
            // counted from expressions only, so an assignment target is
            // invisible to `read_count` and
            // `local t = false ; if c then t = e end ; x = t`
            // looked single-use and inlined the stale `false`.
            let __t1 = PassClock::now();
            let __wb = ((i + 1)..j).any(|k| {
                bloom_may_mention(&mut blooms, stmts, k, q)
                    && stmt_writes_name_recursive(&stmts[k], &def_name)
            });
            __t_wb += __t1.elapsed().as_secs_f64() * 1000.0;
            if __wb {
                if std::env::var_os("LUAU_PASS_TIME").is_some() {
                    __wb_hits += 1;
                }
                advance_i(&mut i, sweep_backward, stmts.len());
                continue;
            }
            // The reader itself writes the name: a compound statement can
            // assign it in an arm and read it later in the same statement.
            // `local c = arg3; if p then .. if q then c = arg3 + d end ..
            // return c, arg4 end` inlined `arg3` into the return and dropped
            // the declaration, so the arm wrote a global and the function
            // returned the unscaled value (DQR Poppercam_Classic, 1 Nov 2026).
            // A plain `x = x(..)` evaluates the read before the write: safe.
            let is_fn_literal = matches!(&def_expr, Expr::Function { .. });
            if !is_fn_literal {
                let __t3 = PassClock::now();
                // (B) Intervening-side-effect guard: if the RHS is NOT pure
                // (e.g. Field/Index/Call/MethodCall/BinOp-of-impure), check
                // that no intervening stmts (strictly between i and j)
                // have observable side effects.  Pure RHS (literals,
                // Name, BinOp-of-pure, etc.) is always safe to inline.
                // Hoisted above find_read_ctx: this guard reads only
                // def_expr and the window, so rejected candidates never
                // pay for the reader walk.
                let __pure = is_pure_expr(&def_expr);
                if !__pure {
                    let intervening = &stmts[i + 1..j];
                    if intervening.iter().any(stmt_has_observable_side_effect) {
                        __c_b += 1;
                        advance_i(&mut i, sweep_backward, stmts.len());
                        continue;
                    }
                } else if expr_reads_table_memory(&def_expr)
                    && std::env::var_os("LUAU_NO_FLUSH_READS").is_none()
                    && stmts[i + 1..j].iter().any(stmt_may_write_table_memory)
                {
                    // A field/index read is "pure" but not stable: a call or a
                    // store between the snapshot and its one use can change the
                    // table. `local c = t.x; f(); print(c)` must not become
                    // `f(); print(t.x)` (1 Nov 2026, p1/p3 repros).
                    advance_i(&mut i, sweep_backward, stmts.len());
                    continue;
                } else {
                    // (C) Pure-Name RHS: if RHS is just `Expr::Name(x)`, make sure
                    // `x` isn't reassigned between i and j.  Otherwise the
                    // inlined expression would observe the new value, not the
                    // captured snapshot.  (Deep Name-containing exprs like
                    // `t.field` also need this for the base name; we check
                    // all Names in the RHS conservatively.)
                    let intervening = &stmts[i + 1..j];
                    if !intervening.is_empty() {
                        // Collect all Name identifiers used in RHS.
                        let mut rhs_names: Vec<String> = Vec::new();
                        collect_names_in_expr(&def_expr, &mut rhs_names);
                        if rhs_names
                            .iter()
                            .any(|n| stmts_reassign_name(intervening, n))
                        {
                            advance_i(&mut i, sweep_backward, stmts.len());
                            continue;
                        }
                    }
                }
                __t_bc += __t3.elapsed().as_secs_f64() * 1000.0;
            }

            let __t2 = PassClock::now();
            let read_ctx = find_read_ctx(&stmts[j], &def_name);
            __t_rc += __t2.elapsed().as_secs_f64() * 1000.0;
            if !matches!(&stmts[j], Stat::Assign { .. } | Stat::Local { .. })
                && read_ctx.writes
                && std::env::var_os("LUAU_NO_READER_WRITE_GUARD").is_none()
            {
                advance_i(&mut i, sweep_backward, stmts.len());
                continue;
            }

            // Phase B0.45A safety checks ─────────────────────────────────
            //
            // Phase B0.79: Function literals are always safe to inline.
            // Creating a function has no side effects, and Luau closures
            // capture upvalues by reference, so moving the creation point
            // to the use site doesn't change behavior. Skip all safety
            // checks for Function expressions.
            if !is_fn_literal {
                // (A) Loop-body re-evaluation guard: if the reader is inside a
                //     loop body AND the RHS contains a call, inlining would make
                //     the call execute N times instead of once.  Skip.
                let rhs_has_call = expr_contains_call(&def_expr);
                let reader_in_loop = read_ctx.in_loop_top;
                if rhs_has_call && reader_in_loop {
                    advance_i(&mut i, sweep_backward, stmts.len());
                    continue;
                }

                // (A2) Identity guard (p4_w5): a table constructor builds ONE
                //     object where the bytecode's NEWTABLE runs. Splicing it
                //     into a read that runs once per loop iteration builds a
                //     fresh table each time, so a loop that fills it fills
                //     throwaways: `local t = {} ; for .. do table.insert(t, x)
                //     end` printed `table.insert({}, x)` inside the loop
                //     (PS99 Exclusive Shop proto 2). `read_is_inside_loop`
                //     stops at an `if`/`do`, so search through them.
                let __bt = expr_builds_table(&def_expr);
                if __bt
                    && std::env::var_os("LUAU_NO_TABLE_LOOP_GUARD").is_none()
                    && read_ctx.in_loop_deep
                {
                    advance_i(&mut i, sweep_backward, stmts.len());
                    continue;
                }

                // (D) Conditional-read guard: the bytecode ran the call ONCE,
                // unconditionally, at the definition. Splicing it into a read the
                // reader only evaluates on some paths (an `if` body, the right of
                // `and`/`or`, a ternary arm) skips the call on the other paths:
                // `local x = s.get(); if c then s.use(x) end` became
                // `if c then s.use(s.get()) end`, and AdoptMe PetProgression's
                // `useMemo(..)` hook moved inside `if is_egg then` (1 Nov 2026).
                if rhs_has_call && !read_ctx.eager {
                    advance_i(&mut i, sweep_backward, stmts.len());
                    continue;
                }
            } // end if !is_fn_literal

            // Phase B0.114: don't inline Table literals into require() arguments.
            // Table reconstruction absorbs field assignments into the constructor,
            // then this pass would inline the table into require(), producing
            // `require({Framework = v5})` - nonsensical Luau. Keep the local.
            if matches!(&def_expr, Expr::Table { .. })
                && stmt_passes_name_to_require(&stmts[j], &def_name)
            {
                advance_i(&mut i, sweep_backward, stmts.len());
                continue;
            }

            // B0.117: don't inline non-Name expressions into assignment target
            // roots. Inlining `local v5 = {}` into `v5.field = val` produces
            // `({}).field = val` which is syntactically invalid Luau. Only allow
            // inlining into targets when the replacement is itself a valid lvalue
            // root (Name or Field/Index chain rooted in Name).
            if !is_valid_lvalue_root(&def_expr) && read_ctx.is_target_root
            {
                advance_i(&mut i, sweep_backward, stmts.len());
                continue;
            }

            // B0.120: don't inline Table literals when the name is used as an
            // expression base (object of Field/Index/MethodCall or func of Call).
            // Produces garbled `({}).field`, `({}):Method()`, `({})("arg")` etc.
            // Keep the local declaration so the code remains readable.
            if matches!(&def_expr, Expr::Table { .. }) && read_ctx.is_expr_base
            {
                advance_i(&mut i, sweep_backward, stmts.len());
                continue;
            }

            // The temp holds a call the bytecode pinned to exactly one result
            // (`local x = (f())`). Splicing it into a tail-expanding slot - the
            // last argument of a call, the last return value, the last array
            // field of a table - would re-expand the call to all its results,
            // turning `print((s:gsub(a, b)))` back into `print(s:gsub(a, b))`.
            // Keep the temp visible instead; it is semantically exact.
            if arity_pinned.contains(&def_name) && read_ctx.is_tail
            {
                advance_i(&mut i, sweep_backward, stmts.len());
                continue;
            }

            // Safe to inline.
            if __trace && __c_il < 3 {
                let dbg = format!("{:?}", &stmts[j]);
                eprintln!(
                    "READER_PROBE\til={}\ti={}\tj={}\tlen={}\tdbg_len={}\treader={}",
                    __c_il,
                    i,
                    j,
                    stmts.len(),
                    dbg.len(),
                    dbg.chars().take(220).collect::<String>()
                );
            }
            // Track this inline in current coordinates for the restart
            // computation, shifting earlier entries down past the removal.
            let __t4 = PassClock::now();
            for e in examined.iter_mut() {
                if e.0 > i {
                    e.0 -= 1;
                }
                if e.1 > i {
                    e.1 -= 1;
                }
            }
            examined.retain(|&(d, _)| d != i);
            for p in inline_positions.iter_mut() {
                if *p > i {
                    *p -= 1;
                }
            }
            inline_positions.push(i);
            for d in captured_rejected.iter_mut() {
                if *d > i {
                    *d -= 1;
                }
            }
            for d in count_rejected.iter_mut() {
                if d.0 > i {
                    d.0 -= 1;
                }
            }
            __t_sh += __t4.elapsed().as_secs_f64() * 1000.0;
            let __t4b = PassClock::now();
            let mut touched: Vec<String> = Vec::new();
            collect_names_in_expr(&def_expr, &mut touched);
            if let Stat::Local { values, .. } = &stmts[i] {
                for v in values {
                    collect_names_in_expr(v, &mut touched);
                }
            }
            touched.sort();
            touched.dedup();
            read_index.apply_inline(&def_expr, slots[i], slots[j], &def_name, &touched);
            inline_name_sets.push(touched);
            __t_rp += __t4b.elapsed().as_secs_f64() * 1000.0;
            let __t4c = PassClock::now();
            stmts.remove(i);
            slots.remove(i);
            // Immediate replacement: the def removal shifted the reader to j-1.
            replace_name_in_stmt(&mut stmts[j - 1], &def_name, &def_expr);
            blooms[j] = None;
            blooms.remove(i);
            // `stmts.remove(i)` already shifted the spliced statement
            // to j-1; `has_closure` still holds its old length, so
            // setting slot j here lands it at j-1 after the removal.
            has_closure[j] = stmt_contains_function(&stmts[j - 1]);
            has_closure.remove(i);
            // Keep closure_positions aligned with the removal: drop i,
            // shift entries above it down, then reflect stmts[j]'s new
            // function-ness (the splice may have added a function literal).
            closure_positions.retain(|&k| k != i);
            for k in closure_positions.iter_mut() {
                if *k > i {
                    *k -= 1;
                }
            }
            // The spliced statement now sits at j-1.
            let now_closure = has_closure[j - 1];
            let listed = closure_positions.binary_search(&(j - 1)).is_ok();
            if now_closure && !listed {
                let at = closure_positions.partition_point(|&k| k < j - 1);
                closure_positions.insert(at, j - 1);
            } else if !now_closure && listed {
                closure_positions.retain(|&k| k != j - 1);
            }
            __t_rm += __t4c.elapsed().as_secs_f64() * 1000.0;
            __c_il += 1;
            __t_il += __t4.elapsed().as_secs_f64() * 1000.0;
            changed = true;
            // Forward: don't advance i - re-check from same position.
            // Backward: the next unexamined def is the one above.
            if sweep_backward {
                advance_i(&mut i, true, stmts.len());
            }
        }
        // Earliest def whose state an inline this pass could have changed:
        // window (def, reader] contains an inline, its captured scan covered
        // an inline, or it was read-count rejected and an inline happened.
        let __t5 = PassClock::now();
        let mut restart: Option<usize> = None;
        let mut note = |d: usize| {
            restart = Some(match restart {
                Some(x) => x.min(d),
                None => d,
            });
        };
        for &(d, r) in &examined {
            if inline_positions.iter().any(|&p| d < p && p <= r) {
                note(d);
            }
        }
        for &d in &captured_rejected {
            if inline_positions.iter().any(|&p| p > d) {
                note(d);
            }
        }
        for &(d, ref name) in &count_rejected {
            if inline_name_sets.iter().any(|names| names.contains(name)) {
                note(d);
            }
        }
        __t_note += __t5.elapsed().as_secs_f64() * 1000.0;
        if phase_forward {
            forward_inlined_last = !inline_positions.is_empty();
            // Always follow a forward sweep with a backward one: the
            // restart point stays at the chain tail (def 2 here), and only
            // a backward sweep inlines the whole descending chain at once.
            phase_forward = false;
            changed = true;
        } else if !inline_positions.is_empty() || forward_inlined_last {
            phase_forward = true;
            restart_from = None;
            changed = true;
        } else {
            changed = false;
        }
    }
    if __trace {
        eprintln!(
            "GUARDS\twb={}\tcnt={}\tnd={}\tcap={}\tb={}\texam={}\til={}\tsweeps={}",
            __wb_hits, __c_cnt, __c_nd, __c_cap, __c_b, __c_exam, __c_il, __sweeps
        );
        eprintln!(
            "GUARDT\trc={:.0}ms\twb={:.0}ms\tcap={:.0}ms\tbc={:.0}ms\til={:.0}ms\tnote={:.0}ms\tri={:.0}ms",
            __t_rc, __t_wb, __t_cap, __t_bc, __t_il, __t_note, __t_ri
        );
        eprintln!(
            "GUARDT2\til_sh={:.0}ms\til_rp={:.0}ms\til_rm={:.0}ms",
            __t_sh, __t_rp, __t_rm
        );
    }
}

// ═══════════════════════════════════════════════════════════════════
// Phase C10O - unwrap pre-materialized require() wrapper locals
// ═══════════════════════════════════════════════════════════════════
//
// C8 (opcode_handlers.rs) unwraps inline `require({K = inner})` at
// CALL-handler time. But the lifter frequently materializes the wrapper
// table into its own local before the CALL, so at CALL time the arg is
// `Name(R)`, not `Table`. B0.114 then blocks `inline_single_use_temps`
// from re-inlining the table into require() - correctly, because the
// untransformed shape `require({K = X})` is nonsense Luau that we never
// want to emit.
//
// This pass rewrites the pre-materialized form in one step:
//
//     local R = { K = inner }        -- exactly one Named field
//     [stmt referencing require(R)]  -- R is a direct arg to require()
//
// becomes
//
//     [stmt referencing require(inner)]
//
// Safety: R must be read exactly once across the block (so dropping the
// local is guaranteed safe), and `inner` must be a module-shaped
// expression (Name / Field / Index / MethodCall / Call) - matching the
// same gate C8 uses on the inline form.
pub(super) fn unwrap_require_wrapper_locals(stmts: &mut Vec<Stat>) {
    for stmt in stmts.iter_mut() {
        match stmt {
            Stat::If {
                then_body,
                elseif_clauses,
                else_body,
                ..
            } => {
                unwrap_require_wrapper_locals(then_body);
                for (_, body) in elseif_clauses {
                    unwrap_require_wrapper_locals(body);
                }
                if let Some(eb) = else_body {
                    unwrap_require_wrapper_locals(eb);
                }
            }
            Stat::While { body, .. }
            | Stat::Repeat { body, .. }
            | Stat::DoBlock { body }
            | Stat::NumericFor { body, .. }
            | Stat::GenericFor { body, .. } => unwrap_require_wrapper_locals(body),
            _ => {}
        }
    }

    let mut i = 0;
    while i + 1 < stmts.len() {
        let (name, inner) = match &stmts[i] {
            Stat::Local { names, values } if names.len() == 1 && values.len() == 1 => {
                match &values[0] {
                    Expr::Table { fields } if fields.len() == 1 => match &fields[0] {
                        TableField::Named(_, inner)
                            if matches!(
                                inner,
                                Expr::Name(_)
                                    | Expr::Field { .. }
                                    | Expr::Index { .. }
                                    | Expr::MethodCall { .. }
                                    | Expr::Call { .. }
                            ) =>
                        {
                            (names[0].clone(), inner.clone())
                        }
                        _ => {
                            i += 1;
                            continue;
                        }
                    },
                    _ => {
                        i += 1;
                        continue;
                    }
                }
            }
            _ => {
                i += 1;
                continue;
            }
        };

        if !stmt_passes_name_to_require(&stmts[i + 1], &name) {
            i += 1;
            continue;
        }

        let mut read_count = 0usize;
        for s in stmts.iter() {
            read_count += count_name_reads_in_stmt(s, &name);
            if read_count > 1 {
                break;
            }
        }
        if read_count != 1 {
            i += 1;
            continue;
        }

        replace_name_in_stmt(&mut stmts[i + 1], &name, &inner);
        stmts.remove(i);
        // don't advance - the replacement may expose another wrapper
    }
}

// ═══════════════════════════════════════════════════════════════════
// Phase B0.51B - INLINE PURE LITERALS at all read sites
// ═══════════════════════════════════════════════════════════════════
//
// `inline_single_use_temps` (B0.45A) only inlines when the RHS has read
// count == 1.  But for pure literal RHS values (Nil, Bool, Number,
// String) there is no semantic difference between inlining once and
// inlining N times - re-evaluating a literal cannot change its value
// or have side effects.  Vector, Import (= Field/Name), Table, and
// Function are intentionally excluded; see `is_inlinable_literal`.
//
// This pass targets the common Roblox pattern where a single register is
// reused with multiple LOADK loads of constant strings:
//
//   local v3 = "Players"
//   game:GetService(v3)        -- read 1
//   v3 = "Workspace"           -- reassigned
//   game:GetService(v3)        -- read 2
//
// AND the more common case where the lifter emits `local v3 = "X"` once
// but the call references it multiple times because the same register
// was consumed by repeated calls in the source code.
//
// Because literals are pure and immutable, inlining at every read site
// (between def and the next reassignment of `name`) is always safe.
//
// Constraints maintained:
//   * Capitalized names (Konstant-style imports) are skipped - they
//     mirror the user's original style and should remain visible.
//   * Multi-value Locals (e.g., `local a, b = pcall(f)`) are skipped.
//   * Reassignments of the name truncate the inlining range - reads
//     after the reassignment see the new value, not the literal.
//   * Recurses into nested blocks (If/While/Repeat/For/DoBlock) so the
//     pass operates at every scope.

/// Returns true for "small immutable" literal expressions whose
/// re-evaluation has no observable cost or side effect.
///
/// Includes: Nil, Bool, Number, String.
/// Excludes: Vector (multi-component, user preference to keep as
/// `Vector3.new(...)` at the declaration site), Import (becomes Field
/// or Name via constant_to_expr and is handled by B0.45A), Table
/// (identity-sensitive, mutable after construction), Function (closure
/// state), Call (side effects).
pub(super) fn is_inlinable_literal(expr: &Expr) -> bool {
    matches!(
        expr,
        Expr::Nil | Expr::Bool(_) | Expr::Number(_) | Expr::String(_)
    )
}

/// Returns true if any statement in `stmts` writes to a binding named
/// `name` - either by re-declaring it (`local name = ...`) or by
/// assigning to it (`name = ...`).  Recurses into control-flow blocks
/// (If/While/Repeat/For/DoBlock) so a deeply-nested reassignment is
/// detected.
///
/// Used by `inline_pure_literals` to find the first reassignment after
/// a definition; reads BEFORE the reassignment are safely inlinable,
/// reads AFTER refer to the new value and must be left alone.
/// One walk over the (unique) reader statement answering every
/// position predicate the inline pass used to compute separately:
/// loop position (top-level and deep), eager evaluation, assignment
/// target root, expression base, tail position, and whether the
/// reader writes the name itself. The predicates differ only in
/// which positions they descend into, so one descent tracking the
/// relevant flags is exact. Valid when the name is read exactly
/// once outside function bodies (the inline pass guarantees that
/// via `read_count` and the captured guard); the first occurrence
/// found is the read.
#[derive(Default, Clone, Copy)]
struct ReadCtx {
    found: bool,
    in_loop_top: bool,
    in_loop_deep: bool,
    eager: bool,
    is_target_root: bool,
    is_expr_base: bool,
    is_tail: bool,
    writes: bool,
}

#[derive(Clone, Copy)]
struct CtxFlags {
    top: bool,
    blocked: bool,
    in_loop_top: bool,
    in_loop_deep: bool,
    eager: bool,
    is_base: bool,
    is_tail: bool,
    target_chain: bool,
}

fn find_read_ctx(stmt: &Stat, name: &str) -> ReadCtx {
    let mut ctx = ReadCtx::default();
    let flags = CtxFlags {
        top: true,
        blocked: false,
        in_loop_top: false,
        in_loop_deep: false,
        eager: false,
        is_base: false,
        is_tail: false,
        target_chain: false,
    };
    walk_stmt_ctx(&mut ctx, stmt, name, flags);
    ctx
}


fn walk_stmt_ctx(ctx: &mut ReadCtx, stmt: &Stat, name: &str, f: CtxFlags) {
    match stmt {
        Stat::Local { names, values, .. } => {
            if names.iter().any(|n| n == name) {
                ctx.writes = true;
            }
            for (idx, v) in values.iter().enumerate() {
                let mut f2 = f;
                f2.top = false;
                f2.eager = f.top;
                f2.is_base = false;
                f2.target_chain = false;
                if idx + 1 == values.len() {
                    f2.is_tail = true;
                }
                walk_expr_ctx(ctx, v, name, f2);
            }
        }
        Stat::Assign { targets, values, .. } => {
            if targets
                .iter()
                .any(|t| matches!(t, Expr::Name(n) if n == name))
            {
                ctx.writes = true;
            }
            for t in targets {
                let mut f2 = f;
                f2.top = false;
                f2.is_tail = false;
                f2.is_base = false;
                // Only Field/Index chains carry a read; other target
                // shapes have none (handled in walk_expr_ctx).
                f2.eager = f.top && matches!(t, Expr::Field { .. } | Expr::Index { .. });
                f2.target_chain = true;
                walk_expr_ctx(ctx, t, name, f2);
            }
            for (idx, v) in values.iter().enumerate() {
                let mut f2 = f;
                f2.top = false;
                f2.eager = f.top;
                f2.is_base = false;
                f2.target_chain = false;
                if idx + 1 == values.len() {
                    f2.is_tail = true;
                }
                walk_expr_ctx(ctx, v, name, f2);
            }
        }
        Stat::ExprStat(e) => {
            let mut f2 = f;
            f2.top = false;
            f2.eager = f.top;
            walk_expr_ctx(ctx, e, name, f2)
        }
        Stat::Return { values } => {
            for (idx, v) in values.iter().enumerate() {
                let mut f2 = f;
                f2.top = false;
                f2.eager = f.top;
                f2.is_base = false;
                f2.target_chain = false;
                if idx + 1 == values.len() {
                    f2.is_tail = true;
                }
                walk_expr_ctx(ctx, v, name, f2);
            }
        }
        Stat::If {
            condition,
            then_body,
            elseif_clauses,
            else_body,
        } => {
            // Top-level if conditions evaluate eagerly; bodies do not.
            let mut f2 = f;
            f2.top = false;
            f2.eager = f.top;
            walk_expr_ctx(ctx, condition, name, f2);
            let mut fb = f;
            fb.top = false;
            fb.eager = false;
            if !f.in_loop_deep {
                fb.blocked = true;
            }
            body_walk_ctx(ctx, then_body, name, fb);
            for (cond, body) in elseif_clauses {
                walk_expr_ctx(ctx, cond, name, fb);
                body_walk_ctx(ctx, body, name, fb);
            }
            if let Some(eb) = else_body {
                body_walk_ctx(ctx, eb, name, fb);
            }
        }
        Stat::While { condition, body } => {
            let mut f2 = f;
            f2.top = false;
            f2.eager = false;
            if !f.in_loop_deep {
                f2.in_loop_top = !f.blocked;
            }
            f2.in_loop_deep = true;
            walk_expr_ctx(ctx, condition, name, f2);
            body_walk_ctx(ctx, body, name, f2)
        }
        Stat::Repeat { body, condition } => {
            let mut f2 = f;
            f2.top = false;
            f2.eager = false;
            if !f.in_loop_deep {
                f2.in_loop_top = !f.blocked;
            }
            f2.in_loop_deep = true;
            body_walk_ctx(ctx, body, name, f2);
            walk_expr_ctx(ctx, condition, name, f2)
        }
        Stat::NumericFor {
            start,
            stop,
            step,
            body,
            ..
        } => {
            // Headers evaluate once and eagerly at the top level.
            let mut fh = f;
            fh.top = false;
            fh.eager = f.top;
            walk_expr_ctx(ctx, start, name, fh);
            walk_expr_ctx(ctx, stop, name, fh);
            if let Some(step_expr) = step {
                walk_expr_ctx(ctx, step_expr, name, fh);
            }
            let mut f2 = f;
            f2.top = false;
            f2.eager = false;
            if !f.in_loop_deep {
                f2.in_loop_top = !f.blocked;
            }
            f2.in_loop_deep = true;
            body_walk_ctx(ctx, body, name, f2)
        }
        Stat::GenericFor { iterators, body, .. } => {
            let mut fh = f;
            fh.top = false;
            fh.eager = f.top;
            for it in iterators {
                walk_expr_ctx(ctx, it, name, fh);
            }
            let mut f2 = f;
            f2.top = false;
            f2.eager = false;
            if !f.in_loop_deep {
                f2.in_loop_top = !f.blocked;
            }
            f2.in_loop_deep = true;
            body_walk_ctx(ctx, body, name, f2)
        }
        Stat::DoBlock { body } => {
            let mut fb = f;
            fb.top = false;
            fb.eager = false;
            if !f.in_loop_deep {
                fb.blocked = true;
            }
            body_walk_ctx(ctx, body, name, fb)
        }
        _ => {}
    }
}

fn body_walk_ctx(ctx: &mut ReadCtx, body: &[Stat], name: &str, f: CtxFlags) {
    for s in body {
        walk_stmt_ctx(ctx, s, name, f);
    }
}

fn walk_expr_ctx(ctx: &mut ReadCtx, expr: &Expr, name: &str, f: CtxFlags) {
    match expr {
        Expr::Name(n) => {
            if n == name {
                // Flags are OR-accumulated over every read: each old
                // predicate was an independent `any()` scan.
                ctx.found = true;
                ctx.in_loop_top |= f.in_loop_top;
                ctx.in_loop_deep |= f.in_loop_deep;
                ctx.eager |= f.eager;
                ctx.is_target_root |= f.target_chain;
                ctx.is_expr_base |= f.is_base;
                ctx.is_tail |= f.is_tail;
            }
        }
        Expr::Field { object, .. } | Expr::Index { object, .. } => {
            // Only the object side continues an assignment target chain;
            // the key is a plain expression.
            let mut fo = f;
            fo.is_base = true;
            fo.is_tail = false;
            walk_expr_ctx(ctx, object, name, fo);
            let mut fk = f;
            fk.is_base = false;
            fk.is_tail = false;
            fk.target_chain = false;
            if matches!(expr, Expr::Index { .. }) {
                if let Expr::Index { key, .. } = expr {
                    walk_expr_ctx(ctx, key, name, fk);
                }
            }
        }
        Expr::Call { func, args } => {
            let mut ff = f;
            ff.is_base = true;
            ff.target_chain = false;
            walk_expr_ctx(ctx, func, name, ff);
            let last = args.len().saturating_sub(1);
            for (idx, a) in args.iter().enumerate() {
                let mut fa = f;
                fa.is_base = false;
                fa.target_chain = false;
                fa.is_tail = idx == last;
                walk_expr_ctx(ctx, a, name, fa);
            }
        }
        Expr::MethodCall { object, args, .. } => {
            let mut fo = f;
            fo.is_base = true;
            fo.is_tail = false;
            fo.target_chain = false;
            walk_expr_ctx(ctx, object, name, fo);
            let last = args.len().saturating_sub(1);
            for (idx, a) in args.iter().enumerate() {
                let mut fa = f;
                fa.is_base = false;
                fa.target_chain = false;
                fa.is_tail = idx == last;
                walk_expr_ctx(ctx, a, name, fa);
            }
        }
        Expr::Table { fields } => {
            let last = fields.len().saturating_sub(1);
            for (idx, field) in fields.iter().enumerate() {
                let mut ff = f;
                ff.is_base = false;
                ff.target_chain = false;
                ff.is_tail = false;
                match field {
                    TableField::Sequential(e) => {
                        if idx == last {
                            ff.is_tail = true;
                        }
                        walk_expr_ctx(ctx, e, name, ff);
                    }
                    TableField::Named(_, e) => {
                        walk_expr_ctx(ctx, e, name, ff);
                    }
                    TableField::Indexed(k, v) => {
                        walk_expr_ctx(ctx, k, name, ff);
                        walk_expr_ctx(ctx, v, name, ff);
                    }
                }
            }
        }
        Expr::BinOp { left, right, op, .. } => {
            let mut fl = f;
            fl.is_tail = false;
            walk_expr_ctx(ctx, left, name, fl);
            let mut fr = f;
            fr.is_tail = false;
            if matches!(op, BinOp::And | BinOp::Or) {
                fr.eager = false;
            }
            walk_expr_ctx(ctx, right, name, fr)
        }
        Expr::UnOp { operand, .. } => {
            let mut fo = f;
            fo.is_tail = false;
            walk_expr_ctx(ctx, operand, name, fo)
        }
        Expr::Ternary {
            cond,
            then_expr,
            else_expr,
        } => {
            let mut fc = f;
            fc.is_tail = false;
            walk_expr_ctx(ctx, cond, name, fc);
            let mut fb = f;
            fb.eager = false;
            fb.is_tail = false;
            walk_expr_ctx(ctx, then_expr, name, fb);
            walk_expr_ctx(ctx, else_expr, name, fb);
        }
        Expr::Function { body, .. } => {
            // Only expression-base positions descend into a body; reads
            // inside are captures, handled by the captured guard.
            let mut fb = f;
            fb.top = false;
            fb.eager = false;
            fb.in_loop_top = false;
            fb.in_loop_deep = false;
            fb.is_tail = false;
            fb.is_base = false;
            fb.target_chain = false;
            body_walk_ctx(ctx, body, name, fb)
        }
        Expr::Paren(inner) => walk_expr_ctx(ctx, inner, name, f),
        _ => {}
    }
}

pub(super) fn stmt_writes_name_recursive(stmt: &Stat, name: &str) -> bool {
    match stmt {
        Stat::Local { names, .. } => names.iter().any(|n| n == name),
        Stat::Assign { targets, .. } => targets
            .iter()
            .any(|t| matches!(t, Expr::Name(n) if n == name)),
        Stat::If {
            then_body,
            elseif_clauses,
            else_body,
            ..
        } => {
            then_body
                .iter()
                .any(|s| stmt_writes_name_recursive(s, name))
                || elseif_clauses
                    .iter()
                    .any(|(_, b)| b.iter().any(|s| stmt_writes_name_recursive(s, name)))
                || else_body.as_ref().map_or(false, |eb| {
                    eb.iter().any(|s| stmt_writes_name_recursive(s, name))
                })
        }
        Stat::While { body, .. }
        | Stat::Repeat { body, .. }
        | Stat::DoBlock { body }
        | Stat::NumericFor { body, .. }
        | Stat::GenericFor { body, .. } => body.iter().any(|s| stmt_writes_name_recursive(s, name)),
        _ => false,
    }
}

/// Does `stmt` declare a NEW local called `name` anywhere inside it (a nested
/// `local`, a `for` variable)? Name-based inlining resolves names, not scopes:
/// substituting an outer binding's value into a statement that re-declares the
/// name rewrites reads of the INNER binding too.
pub(super) fn stmt_redeclares_name(stmt: &Stat, name: &str) -> bool {
    let any = |b: &Vec<Stat>| b.iter().any(|s| stmt_redeclares_name(s, name));
    match stmt {
        Stat::Local { names, .. } => names.iter().any(|n| n == name),
        Stat::If {
            then_body,
            elseif_clauses,
            else_body,
            ..
        } => {
            any(then_body)
                || elseif_clauses.iter().any(|(_, b)| any(b))
                || else_body.as_ref().map_or(false, |b| any(b))
        }
        Stat::While { body, .. } | Stat::Repeat { body, .. } | Stat::DoBlock { body } => any(body),
        Stat::NumericFor { var, body, .. } => var == name || any(body),
        Stat::GenericFor { vars, body, .. } => vars.iter().any(|v| v == name) || any(body),
        _ => false,
    }
}

/// Phase B0.51B: inline pure literal locals at ALL read sites
/// (regardless of read count) up to the next reassignment of the name.
///
/// Removes the local declaration if it was successfully inlined and
/// the binding is not referenced past its inlining range.
pub(super) fn inline_pure_literals(stmts: &mut Vec<Stat>) {
    // Recurse into nested blocks first, so inner-scope inlining is
    // handled before the outer scope decides what to remove.
    for stmt in stmts.iter_mut() {
        match stmt {
            Stat::If {
                then_body,
                elseif_clauses,
                else_body,
                ..
            } => {
                inline_pure_literals(then_body);
                for (_, body) in elseif_clauses {
                    inline_pure_literals(body);
                }
                if let Some(eb) = else_body {
                    inline_pure_literals(eb);
                }
            }
            Stat::While { body, .. } => inline_pure_literals(body),
            Stat::Repeat { body, .. } => inline_pure_literals(body),
            Stat::NumericFor { body, .. } => inline_pure_literals(body),
            Stat::GenericFor { body, .. } => inline_pure_literals(body),
            Stat::DoBlock { body } => inline_pure_literals(body),
            _ => {}
        }
    }

    let mut i = 0;
    while i < stmts.len() {
        // Find a single-name local with a literal RHS.  We deliberately
        // exclude `Stat::Assign` here because re-binding a literal to an
        // existing name doesn't reduce reads (the binding still exists);
        // and we want to keep the visible reassignment in the output.
        let (def_name, def_expr) = match &stmts[i] {
            Stat::Local { names, values } if names.len() == 1 && values.len() == 1 => {
                if !is_inlinable_literal(&values[0]) {
                    i += 1;
                    continue;
                }
                (names[0].clone(), values[0].clone())
            }
            _ => {
                i += 1;
                continue;
            }
        };

        // Konstant-style: capitalized names are kept visible (matches the
        // existing `inline_single_use_temps` policy, see B0.45A).
        // Exception (p4_w6): a string literal whose single read is as the
        // receiver of a method call in the next statement, `local Raffle2 =
        // "x%*"; Raffle2:format(n)`. The capitalized name is a leftover of the
        // register's previous life, not a module import.
        if def_name
            .chars()
            .next()
            .map_or(false, |c| c.is_ascii_uppercase())
        {
            let single_receiver_read = matches!(def_expr, Expr::String(_))
                && stmts.get(i + 1).is_some_and(|nx| {
                    stmt_uses_name_as_expr_base(nx, &def_name)
                }) && {
                    let mut uses = 0usize;
                    count_name_uses_in_stmts(&stmts[i + 1..], &def_name, &mut uses);
                    uses == 1
                };
            if !single_receiver_read {
                i += 1;
                continue;
            }
        }

        // A local captured as an upvalue must not be inlined or removed.
        // `stmt_reads_name` / `stmt_writes_name_recursive` below do not descend
        // into `Expr::Function` bodies, so a captured local looked completely
        // dead: its literal was constant-propagated into the one visible read
        // site and the declaration was then deleted, silently turning the
        // upvalue into an undeclared global. Detect references that exist ONLY
        // inside a closure body and leave the binding alone.
        let captured_by_closure = stmts[(i + 1)..].iter().any(|s| {
            (stmt_reads_name_deep(s, &def_name) && !stmt_reads_name(s, &def_name))
                || (stmt_writes_name(s, &def_name)
                    && !stmt_writes_name_recursive(s, &def_name))
                // `task.spawn(function() flag = true end)`: the closure is a
                // call argument, which `stmt_writes_name` does not enter.
                || super::upvalue_live::stat_has_closure_writing(s, &def_name)
        });
        if captured_by_closure {
            i += 1;
            continue;
        }

        // Find the first reassignment of `def_name` after the definition.
        // Reads strictly between i and `reassign_idx` can be inlined;
        // reads at or after `reassign_idx` see the new value.
        let mut reassign_idx: Option<usize> = None;
        for j in (i + 1)..stmts.len() {
            if stmt_writes_name_recursive(&stmts[j], &def_name) {
                reassign_idx = Some(j);
                break;
            }
        }

        let end = reassign_idx.unwrap_or(stmts.len());

        // Inline at every read site in (i, end).  Replace any Name(def_name)
        // occurrence with the literal expression - `replace_name_in_stmt`
        // recurses into nested blocks/expressions for us.
        let mut any_inlined = false;
        for j in (i + 1)..end {
            if stmt_reads_name(&stmts[j], &def_name) {
                if super::opcode_handlers::midbody_lift_enabled()
                    && stmt_redeclares_name(&stmts[j], &def_name)
                {
                    continue;
                }
                replace_name_in_stmt(&mut stmts[j], &def_name, &def_expr);
                any_inlined = true;
            }
        }

        if any_inlined && reassign_idx.is_none() {
            // No reassignment ahead and we successfully inlined every
            // read - the local declaration is now dead, remove it.
            stmts.remove(i);
            // Don't advance i; re-check the same position.
            continue;
        }

        // If there's a future reassignment, keep the declaration so the
        // assign target remains valid; we still inlined the reads in the
        // pre-reassignment range, which is the win we wanted.
        i += 1;
    }
}

/// Phase B0.60 - reconstruct Luau method-function statements from the
/// two-step `local F = function(...) end; Base.X = F` pattern.
///
/// Most Roblox module code compiles to:
///
///   NEWCLOSURE R(tmp) -> stored as `local F = function(...)` (with some name)
///   SETTABLEKS R(base) K("X") R(tmp) -> stored as `Base.X = F`
///
/// Idiomatic Luau source would have been either
///   `function Base:X(...) ... end`     (when first param is self)
///   `function Base.X(...) ... end`     (when not a method)
///   `Base.X = function(...) ... end`   (raw assign - rare in modules)
///
/// This pass walks statement lists and fuses matching Local+Assign pairs
/// into `Stat::MethodFunction`, which emit.rs knows how to render
/// correctly. When the function's first parameter is used as a field or
/// method receiver (`self.field`, `self:method(...)`), we set
/// `is_method = true` so the emitter produces `:` syntax and strips the
/// leading self param from the rendered signature.
///
/// Conservative - only fires when:
///   * F has exactly one reader (the following assign) in the scope
///   * The receiver is a simple Name or Field (no Call / Index)
///   * The assign targets a field, not a global
///   * The function isn't reassigned or re-read later
pub(super) fn reconstruct_method_assignments(stmts: &mut Vec<Stat>) {
    // Recurse into nested bodies first so inner patterns convert before
    // outer ones (inner method-function wins don't leave stale Local
    // declarations that would confuse outer detection).
    for stmt in stmts.iter_mut() {
        match stmt {
            Stat::If {
                then_body,
                elseif_clauses,
                else_body,
                ..
            } => {
                reconstruct_method_assignments(then_body);
                for (_, body) in elseif_clauses.iter_mut() {
                    reconstruct_method_assignments(body);
                }
                if let Some(eb) = else_body {
                    reconstruct_method_assignments(eb);
                }
            }
            Stat::While { body, .. }
            | Stat::Repeat { body, .. }
            | Stat::NumericFor { body, .. }
            | Stat::GenericFor { body, .. }
            | Stat::DoBlock { body } => {
                reconstruct_method_assignments(body);
            }
            Stat::LocalFunction { func, .. } | Stat::MethodFunction { func, .. } => {
                if let Expr::Function { body, .. } = func {
                    reconstruct_method_assignments(body);
                }
            }
            Stat::Local { values, .. } | Stat::Assign { values, .. } => {
                for v in values.iter_mut() {
                    if let Expr::Function { body, .. } = v {
                        reconstruct_method_assignments(body);
                    }
                }
            }
            _ => {}
        }
    }

    let mut i = 0;
    while i + 1 < stmts.len() {
        // Match `local F = function(...) end` at position i.
        let (fname, params_first, is_vararg, is_single_local) = match &stmts[i] {
            Stat::Local { names, values } if names.len() == 1 && values.len() == 1 => {
                if let Expr::Function {
                    params, is_vararg, ..
                } = &values[0]
                {
                    (names[0].clone(), params.first().cloned(), *is_vararg, true)
                } else {
                    i += 1;
                    continue;
                }
            }
            _ => {
                i += 1;
                continue;
            }
        };
        let _ = params_first; // only used via body inspection below
        let _ = is_vararg;
        let _ = is_single_local;

        // Match `<receiver>.<method> = F` at position i+1.
        let (receiver, method) = match &stmts[i + 1] {
            Stat::Assign { targets, values } if targets.len() == 1 && values.len() == 1 => {
                if let (Expr::Field { object, field }, Expr::Name(n)) = (&targets[0], &values[0]) {
                    if n != &fname {
                        i += 1;
                        continue;
                    }
                    if !is_safe_receiver(object) {
                        i += 1;
                        continue;
                    }
                    ((**object).clone(), field.clone())
                } else {
                    i += 1;
                    continue;
                }
            }
            _ => {
                i += 1;
                continue;
            }
        };

        // Ensure `F` has no other readers / writers in later statements.
        let mut has_other_ref = false;
        for j in (i + 2)..stmts.len() {
            if count_name_reads_in_stmt(&stmts[j], &fname) > 0
                || stmts_reassign_name(&stmts[j..=j], &fname)
            {
                has_other_ref = true;
                break;
            }
        }
        if has_other_ref {
            i += 1;
            continue;
        }

        // Re-extract the Expr::Function (consume both statements).
        let func = match stmts.remove(i) {
            Stat::Local { mut values, .. } => values.remove(0),
            _ => {
                unreachable!();
            }
        };
        // Remove the Assign - it's now at index i after removing Local.
        let _ = stmts.remove(i);

        let is_method = match &func {
            Expr::Function { params, body, .. } => should_emit_as_method(params, body),
            _ => false,
        };

        stmts.insert(
            i,
            Stat::MethodFunction {
                receiver,
                method,
                is_method,
                func,
            },
        );
        // Skip past the just-inserted statement.
        i += 1;
    }
}

/// B0.60 - a receiver is safe for method-function shorthand if evaluating
/// it has no side effects AND it's syntactically valid as the LHS of
/// `function <receiver>:method(...)`. We allow Name, Field(Name), and
/// Field chains; reject Index (dynamic keys can be effectful) and Call.
///
/// Phase C10S: also reject `Name(n)` where `n` is a Luau stdlib *function*
/// (e.g. `setmetatable`, `pcall`, `require`). Those are never tables in
/// real code - surface-level output `function setmetatable.X()` is
/// guaranteed decompiler garbage from an upstream register-tracking miss.
fn is_safe_receiver(e: &Expr) -> bool {
    match e {
        Expr::Name(n) => !is_stdlib_function_only_shadow(n),
        Expr::Field { object, .. } => is_safe_receiver(object),
        _ => false,
    }
}

/// Phase C10S - names that are Luau **stdlib functions** (not tables).
/// Assigning to `setmetatable.X = ...` or reading `pcall:method(...)` is
/// never valid source code; any such AST node is a decompiler artifact
/// from a corrupted register hint.
///
/// Distinct from `is_stdlib_shadow_name` (which also covers stdlib *tables*
/// like `math`, `string`, `table` - those CAN legally appear as field
/// bases e.g. `math.floor`).
pub(super) fn is_stdlib_function_only_shadow(s: &str) -> bool {
    matches!(
        s,
        "setmetatable"
            | "getmetatable"
            | "pcall"
            | "xpcall"
            | "require"
            | "assert"
            | "error"
            | "select"
            | "tostring"
            | "tonumber"
            | "typeof"
            | "type"
            | "print"
            | "warn"
            | "next"
            | "pairs"
            | "ipairs"
            | "rawget"
            | "rawset"
            | "rawequal"
            | "rawlen"
            | "unpack"
            | "collectgarbage"
            | "loadstring"
            | "newproxy"
            | "tick"
            | "time"
            | "wait"
            | "delay"
            | "spawn"
    )
}

/// Phase C10S - drop `Stat::Assign { target: Field { object: Name(shadow), .. } }`
/// when `shadow` is a stdlib function. These are always corrupt lvalues:
/// real source code never writes `setmetatable.field = v`, and rendering
/// the artifact in output is pure noise. Also drops companion
/// `Stat::MethodFunction { receiver: Name(shadow), .. }` nodes that would
/// have been formed upstream if the `is_safe_receiver` guard hadn't fired.
///
/// Safety: only drops assigns / method-functions; never touches reads.
/// Reading `pcall.whatever` is still harmless (nil or runtime-error) and
/// typically gets elided by downstream dead-code passes.
pub(super) fn drop_stdlib_function_lvalue_artifacts(stmts: &mut Vec<Stat>) {
    // Recurse into nested bodies first.
    for stmt in stmts.iter_mut() {
        match stmt {
            Stat::If {
                then_body,
                elseif_clauses,
                else_body,
                ..
            } => {
                drop_stdlib_function_lvalue_artifacts(then_body);
                for (_, body) in elseif_clauses.iter_mut() {
                    drop_stdlib_function_lvalue_artifacts(body);
                }
                if let Some(eb) = else_body {
                    drop_stdlib_function_lvalue_artifacts(eb);
                }
            }
            Stat::While { body, .. }
            | Stat::Repeat { body, .. }
            | Stat::NumericFor { body, .. }
            | Stat::GenericFor { body, .. }
            | Stat::DoBlock { body } => {
                drop_stdlib_function_lvalue_artifacts(body);
            }
            Stat::LocalFunction { func, .. } | Stat::MethodFunction { func, .. } => {
                if let Expr::Function { body, .. } = func {
                    drop_stdlib_function_lvalue_artifacts(body);
                }
            }
            Stat::Local { values, .. } | Stat::Assign { values, .. } => {
                for v in values.iter_mut() {
                    if let Expr::Function { body, .. } = v {
                        drop_stdlib_function_lvalue_artifacts(body);
                    }
                }
            }
            _ => {}
        }
    }

    // Walk both Field and Index chains back to their Name root.
    // `require.X[v245] = v` has target Expr::Index { object: Expr::Field { object: Name("require") } }
    // so we must recurse through Index too.
    fn field_root_is_shadow(e: &Expr) -> bool {
        match e {
            Expr::Name(n) => is_stdlib_function_only_shadow(n),
            Expr::Field { object, .. } | Expr::Index { object, .. } => field_root_is_shadow(object),
            _ => false,
        }
    }

    stmts.retain(|s| match s {
        Stat::Assign { targets, .. } if targets.len() == 1 => {
            !matches!(&targets[0], Expr::Field { .. } | Expr::Index { .. }
                if field_root_is_shadow(&targets[0]))
        }
        Stat::MethodFunction { receiver, .. } => {
            !matches!(receiver, Expr::Name(n) if is_stdlib_function_only_shadow(n))
        }
        _ => true,
    });
}

/// B0.60 - heuristic: is `param` used at least twice as an object-position
/// receiver in the body? Looks for `param.field` and `param:method(...)`.
/// Two or more uses is a strong signal that the caller intended this as a
/// method and the first param is `self`.
fn is_self_used_as_receiver(body: &[Stat], param: &str) -> bool {
    let mut count = 0usize;
    count_receiver_uses_in_stmts(body, param, &mut count);
    count >= 2
}

/// B0.60 - decide whether to emit a function as Luau method syntax
/// (`function Base:X(...) end`). Two branches:
///
/// 1. **First param literally named `self`** - clear signal that the source
///    used method syntax; emit as method.
/// 2. **First param is generic (e.g. `Players2`, `arg1`) but the body uses
///    `self.field` / `self:method(...)` 2+ times AND never references the
///    first param by its name.** This is the Roblox-module idiom where the
///    bytecode encodes `function(self, ...)` but the hint system gave the
///    self register a misleading name inherited from a parent proto. In
///    this case the first param IS the self; emit.rs will strip it when
///    rendering method syntax, and the body's free `self.*` references
///    will resolve to the implicit self.
fn should_emit_as_method(params: &[String], body: &[Stat]) -> bool {
    let Some(first) = params.first() else {
        return false;
    };
    if first == "self" {
        return is_self_used_as_receiver(body, "self");
    }
    // Case B: the first param is generic but body looks method-y.
    let self_receiver_uses = {
        let mut c = 0usize;
        count_receiver_uses_in_stmts(body, "self", &mut c);
        c
    };
    if self_receiver_uses < 2 {
        return false;
    }
    // Conservative: if the first param is referenced ANYWHERE in the body
    // (not just as a receiver), the param has actual meaning and we can't
    // safely drop it via method syntax. Leave as field-function.
    let first_any_uses = {
        let mut c = 0usize;
        count_name_uses_in_stmts(body, first, &mut c);
        c
    };
    first_any_uses == 0
}

/// Does `name` appear anywhere in `stmts`, as a read OR an assignment target?
fn name_mentioned_in_stmts(stmts: &[Stat], name: &str) -> bool {
    fn targets_mention(stmts: &[Stat], name: &str) -> bool {
        stmts.iter().any(|s| match s {
            Stat::Assign { targets, .. } => targets.iter().any(|t| {
                let mut c = 0usize;
                count_name_uses_in_expr(t, name, &mut c);
                c > 0
            }),
            Stat::If {
                then_body,
                elseif_clauses,
                else_body,
                ..
            } => {
                targets_mention(then_body, name)
                    || elseif_clauses.iter().any(|(_, b)| targets_mention(b, name))
                    || else_body.as_ref().is_some_and(|b| targets_mention(b, name))
            }
            Stat::While { body, .. }
            | Stat::Repeat { body, .. }
            | Stat::NumericFor { body, .. }
            | Stat::GenericFor { body, .. }
            | Stat::DoBlock { body } => targets_mention(body, name),
            // Closures may assign a captured local: be conservative.
            Stat::LocalFunction { .. } | Stat::MethodFunction { .. } => true,
            Stat::Local { values, .. } => values.iter().any(|v| matches!(v, Expr::Function { .. })),
            Stat::ExprStat(e) => matches!(e, Expr::Function { .. }),
            _ => false,
        })
    }
    let mut c = 0usize;
    count_name_uses_in_stmts(stmts, name, &mut c);
    if c > 0 || targets_mention(stmts, name) {
        return true;
    }
    // Confirm with a structural scan so no AST shape is missed (closures nested
    // in call arguments, table fields, and so on).
    format!("{stmts:?}").contains(&format!("\"{name}\""))
}

/// Remove a bare `local x` whose name is never mentioned again in its block.
/// Left behind when a value join's arms are turned into direct returns; the
/// stray declaration is a never-assigned local that confuses later readers.
pub(super) fn drop_unreferenced_bare_locals(stmts: &mut Vec<Stat>) {
    for stmt in stmts.iter_mut() {
        match stmt {
            Stat::If {
                then_body,
                elseif_clauses,
                else_body,
                ..
            } => {
                drop_unreferenced_bare_locals(then_body);
                for (_, body) in elseif_clauses {
                    drop_unreferenced_bare_locals(body);
                }
                if let Some(eb) = else_body {
                    drop_unreferenced_bare_locals(eb);
                }
            }
            Stat::While { body, .. }
            | Stat::Repeat { body, .. }
            | Stat::NumericFor { body, .. }
            | Stat::GenericFor { body, .. }
            | Stat::DoBlock { body } => drop_unreferenced_bare_locals(body),
            Stat::LocalFunction { func, .. } | Stat::MethodFunction { func, .. } => {
                if let Expr::Function { body, .. } = func {
                    drop_unreferenced_bare_locals(body);
                }
            }
            _ => {}
        }
    }
    let mut i = 0;
    while i < stmts.len() {
        let drop_it = match &stmts[i] {
            Stat::Local { names, values } if names.len() == 1 && values.is_empty() => {
                !name_mentioned_in_stmts(&stmts[i + 1..], &names[0])
            }
            _ => false,
        };
        if drop_it {
            stmts.remove(i);
        } else {
            i += 1;
        }
    }
}

/// Does this statement transfer control out of the current block on every
/// path through it?
fn stmt_always_returns(s: &Stat) -> bool {
    match s {
        Stat::Return { .. } => true,
        Stat::DoBlock { body } => body.last().is_some_and(stmt_always_returns),
        Stat::If {
            then_body,
            elseif_clauses,
            else_body,
            ..
        } => {
            else_body.is_some()
                && then_body.last().is_some_and(stmt_always_returns)
                && elseif_clauses
                    .iter()
                    .all(|(_, b)| b.last().is_some_and(stmt_always_returns))
                && else_body
                    .as_ref()
                    .and_then(|b| b.last())
                    .is_some_and(stmt_always_returns)
        }
        _ => false,
    }
}

/// Drop statements after the first one that always returns, in every block.
///
/// The structurer sometimes lifts one exit region twice: once correctly (the
/// guard's fall-through, with the register's value inlined) and once stale,
/// after the loop's real tail. The stale copy reads a register whose write
/// only existed in the first lift, so `free_var_decls` mints a bare
/// `local vN` that is never assigned (BloxFruits `Routine`, AdoptMe
/// `CharUtil`: `do return v5 end` followed by `return unpack(v6)`).
/// Everything after an always-returning statement is unreachable, so the
/// stale copy (and any other leftover) is safe to drop.
pub(super) fn drop_unreachable_after_return(stmts: &mut Vec<Stat>) {
    for stmt in stmts.iter_mut() {
        match stmt {
            Stat::If {
                then_body,
                elseif_clauses,
                else_body,
                ..
            } => {
                drop_unreachable_after_return(then_body);
                for (_, body) in elseif_clauses {
                    drop_unreachable_after_return(body);
                }
                if let Some(eb) = else_body {
                    drop_unreachable_after_return(eb);
                }
            }
            Stat::While { body, .. }
            | Stat::Repeat { body, .. }
            | Stat::NumericFor { body, .. }
            | Stat::GenericFor { body, .. }
            | Stat::DoBlock { body } => drop_unreachable_after_return(body),
            Stat::LocalFunction { func, .. } | Stat::MethodFunction { func, .. } => {
                if let Expr::Function { body, .. } = func {
                    drop_unreachable_after_return(body);
                }
            }
            _ => {}
        }
    }
    if let Some(pos) = stmts.iter().position(stmt_always_returns) {
        stmts.truncate(pos + 1);
    }
}

/// Count reads and writes of `name` over a statement list, descending into
/// nested closures (a capture counts as a read, a write in a closure counts
/// as a write).
fn count_reads_writes(stmts: &[Stat], name: &str) -> (usize, usize) {
    let (mut reads, mut writes) = (0usize, 0usize);
    for s in stmts {
        match s {
            Stat::Local { names, values } => {
                if names.iter().any(|n| n == name) && !values.is_empty() {
                    writes += 1;
                }
                for v in values {
                    reads += count_name_in_expr(v, name);
                }
            }
            Stat::Assign { targets, values } => {
                if targets.iter().any(|t| matches!(t, Expr::Name(n) if n == name)) {
                    writes += 1;
                }
                for t in targets {
                    reads += count_name_in_expr(t, name);
                }
                for v in values {
                    reads += count_name_in_expr(v, name);
                }
            }
            Stat::Return { values } => {
                for e in values {
                    reads += count_name_in_expr(e, name);
                }
            }
            Stat::ExprStat(e) => {
                reads += count_name_in_expr(e, name);
            }
            Stat::If {
                condition,
                then_body,
                elseif_clauses,
                else_body,
                ..
            } => {
                reads += count_name_in_expr(condition, name);
                let (r, w) = count_reads_writes(then_body, name);
                reads += r;
                writes += w;
                for (c, b) in elseif_clauses {
                    reads += count_name_in_expr(c, name);
                    let (r, w) = count_reads_writes(b, name);
                    reads += r;
                    writes += w;
                }
                if let Some(eb) = else_body {
                    let (r, w) = count_reads_writes(eb, name);
                    reads += r;
                    writes += w;
                }
            }
            Stat::While { condition, body } | Stat::Repeat { condition, body } => {
                reads += count_name_in_expr(condition, name);
                let (r, w) = count_reads_writes(body, name);
                reads += r;
                writes += w;
            }
            Stat::NumericFor {
                body, start, stop, step, ..
            } => {
                reads += count_name_in_expr(start, name);
                reads += count_name_in_expr(stop, name);
                if let Some(e) = step {
                    reads += count_name_in_expr(e, name);
                }
                let (r, w) = count_reads_writes(body, name);
                reads += r;
                writes += w;
            }
            Stat::GenericFor {
                body, iterators, ..
            } => {
                for e in iterators {
                    reads += count_name_in_expr(e, name);
                }
                let (r, w) = count_reads_writes(body, name);
                reads += r;
                writes += w;
            }
            Stat::DoBlock { body } => {
                let (r, w) = count_reads_writes(body, name);
                reads += r;
                writes += w;
            }
            Stat::LocalFunction { func, .. } | Stat::MethodFunction { func, .. } => {
                if let Expr::Function { body, .. } = func {
                    let (r, w) = count_reads_writes(body, name);
                    reads += r;
                    writes += w;
                }
            }
            _ => {}
        }
    }
    (reads, writes)
}

fn count_name_in_expr(e: &Expr, name: &str) -> usize {
    let mut c = 0usize;
    count_name_in_expr_into(e, name, &mut c);
    c
}

fn count_name_in_expr_into(e: &Expr, name: &str, c: &mut usize) {
    match e {
        Expr::Name(n) => {
            if n == name {
                *c += 1;
            }
        }
        Expr::Function { body, .. } => {
            let (r, _) = count_reads_writes(body, name);
            *c += r;
        }
        _ => {
            // Generic fallback: count via Debug dump is fragile; walk the
            // common composite shapes explicitly.
            match e {
                Expr::Call { func, args } => {
                    count_name_in_expr_into(func, name, c);
                    for a in args {
                        count_name_in_expr_into(a, name, c);
                    }
                }
                Expr::BinOp { left, right, .. } => {
                    count_name_in_expr_into(left, name, c);
                    count_name_in_expr_into(right, name, c);
                }
                Expr::UnOp { operand, .. } => count_name_in_expr_into(operand, name, c),
                Expr::Index { object, key } => {
                    count_name_in_expr_into(object, name, c);
                    count_name_in_expr_into(key, name, c);
                }
                Expr::Field { object, .. } => count_name_in_expr_into(object, name, c),
                Expr::MethodCall { object, args, .. } => {
                    count_name_in_expr_into(object, name, c);
                    for a in args {
                        count_name_in_expr_into(a, name, c);
                    }
                }
                Expr::Table { fields } => {
                    for f in fields {
                        match f {
                            TableField::Sequential(v) => count_name_in_expr_into(v, name, c),
                            TableField::Named(_, v) => count_name_in_expr_into(v, name, c),
                            TableField::Indexed(k, v) => {
                                count_name_in_expr_into(k, name, c);
                                count_name_in_expr_into(v, name, c);
                            }
                        }
                    }
                }
                Expr::Ternary {
                    cond,
                    then_expr,
                    else_expr,
                } => {
                    count_name_in_expr_into(cond, name, c);
                    count_name_in_expr_into(then_expr, name, c);
                    count_name_in_expr_into(else_expr, name, c);
                }
                Expr::Paren(inner) => count_name_in_expr_into(inner, name, c),
                _ => {}
            }
        }
    }
}

/// Drop a top-level `dst = <generated>` copy whose right-hand name is never
/// written anywhere in the function and read only there.
///
/// The register was lifted under two names across a join: the break arm wrote
/// `v20 = Barista` while the post-loop copy read the same register as `v7`
/// (JuiceBar `getMyNPC`). The stale name is always nil, so deleting the copy
/// preserves `dst`'s earlier write (and leaves it nil if there was none).
/// Only direct statements of the current list are considered; a read inside
/// a branch or closure keeps the copy.
pub(super) fn drop_stale_register_copies(stmts: &mut Vec<Stat>) {
    for stmt in stmts.iter_mut() {
        match stmt {
            Stat::If {
                then_body,
                elseif_clauses,
                else_body,
                ..
            } => {
                drop_stale_register_copies(then_body);
                for (_, body) in elseif_clauses {
                    drop_stale_register_copies(body);
                }
                if let Some(eb) = else_body {
                    drop_stale_register_copies(eb);
                }
            }
            Stat::While { body, .. }
            | Stat::Repeat { body, .. }
            | Stat::NumericFor { body, .. }
            | Stat::GenericFor { body, .. }
            | Stat::DoBlock { body } => drop_stale_register_copies(body),
            Stat::LocalFunction { func, .. } | Stat::MethodFunction { func, .. } => {
                if let Expr::Function { body, .. } = func {
                    drop_stale_register_copies(body);
                }
            }
            _ => {}
        }
    }
    let mut i = 0;
    while i < stmts.len() {
        let drop_it = match &stmts[i] {
            Stat::Assign { targets, values } if targets.len() == 1 && values.len() == 1 => {
                match (&targets[0], &values[0]) {
                    (Expr::Name(dst), Expr::Name(n)) if is_generated_name(n) && dst != n => {
                        let (reads, writes) = count_reads_writes(stmts, n);
                        if !(reads == 1 && writes == 0) {
                            false
                        } else {
                            // The copy must not be dst's only write:
                            // otherwise dst itself becomes never-assigned.
                            let (_, dst_writes) = count_reads_writes(stmts, dst);
                            dst_writes > 1
                        }
                    }
                    _ => false,
                }
            }
            _ => false,
        };
        if drop_it {
            stmts.remove(i);
        } else {
            i += 1;
        }
    }
}

fn count_name_uses_in_stmts(stmts: &[Stat], name: &str, count: &mut usize) {
    for s in stmts {
        count_name_uses_in_stmt(s, name, count);
    }
}

fn count_name_uses_in_stmt(stmt: &Stat, name: &str, count: &mut usize) {
    match stmt {
        Stat::Local { values, .. } | Stat::Assign { values, .. } | Stat::Return { values } => {
            for v in values {
                count_name_uses_in_expr(v, name, count);
            }
        }
        Stat::ExprStat(e) => count_name_uses_in_expr(e, name, count),
        Stat::If {
            condition,
            then_body,
            elseif_clauses,
            else_body,
            ..
        } => {
            count_name_uses_in_expr(condition, name, count);
            count_name_uses_in_stmts(then_body, name, count);
            for (c, b) in elseif_clauses {
                count_name_uses_in_expr(c, name, count);
                count_name_uses_in_stmts(b, name, count);
            }
            if let Some(eb) = else_body {
                count_name_uses_in_stmts(eb, name, count);
            }
        }
        Stat::While { condition, body } | Stat::Repeat { condition, body } => {
            count_name_uses_in_expr(condition, name, count);
            count_name_uses_in_stmts(body, name, count);
        }
        Stat::NumericFor {
            start,
            stop,
            step,
            body,
            ..
        } => {
            count_name_uses_in_expr(start, name, count);
            count_name_uses_in_expr(stop, name, count);
            if let Some(s) = step {
                count_name_uses_in_expr(s, name, count);
            }
            count_name_uses_in_stmts(body, name, count);
        }
        Stat::GenericFor {
            iterators, body, ..
        } => {
            for e in iterators {
                count_name_uses_in_expr(e, name, count);
            }
            count_name_uses_in_stmts(body, name, count);
        }
        Stat::DoBlock { body } => count_name_uses_in_stmts(body, name, count),
        Stat::LocalFunction { func, .. } | Stat::MethodFunction { func, .. } => {
            count_name_uses_in_expr(func, name, count);
        }
        _ => {}
    }
}

fn count_name_uses_in_expr(expr: &Expr, name: &str, count: &mut usize) {
    match expr {
        Expr::Name(n) => {
            if n == name {
                *count += 1;
            }
        }
        Expr::Field { object, .. } => count_name_uses_in_expr(object, name, count),
        Expr::Index { object, key } => {
            count_name_uses_in_expr(object, name, count);
            count_name_uses_in_expr(key, name, count);
        }
        Expr::BinOp { left, right, .. } => {
            count_name_uses_in_expr(left, name, count);
            count_name_uses_in_expr(right, name, count);
        }
        Expr::UnOp { operand, .. } => count_name_uses_in_expr(operand, name, count),
        Expr::Call { func, args } => {
            count_name_uses_in_expr(func, name, count);
            for a in args {
                count_name_uses_in_expr(a, name, count);
            }
        }
        Expr::MethodCall { object, args, .. } => {
            count_name_uses_in_expr(object, name, count);
            for a in args {
                count_name_uses_in_expr(a, name, count);
            }
        }
        Expr::Function { body, .. } => count_name_uses_in_stmts(body, name, count),
        Expr::Table { fields } => {
            for f in fields {
                match f {
                    crate::ast::TableField::Sequential(e) => {
                        count_name_uses_in_expr(e, name, count)
                    }
                    crate::ast::TableField::Named(_, e) => count_name_uses_in_expr(e, name, count),
                    crate::ast::TableField::Indexed(k, v) => {
                        count_name_uses_in_expr(k, name, count);
                        count_name_uses_in_expr(v, name, count);
                    }
                }
            }
        }
        Expr::Ternary {
            cond,
            then_expr,
            else_expr,
        } => {
            count_name_uses_in_expr(cond, name, count);
            count_name_uses_in_expr(then_expr, name, count);
            count_name_uses_in_expr(else_expr, name, count);
        }
        _ => {}
    }
}

fn count_receiver_uses_in_stmts(stmts: &[Stat], param: &str, count: &mut usize) {
    for stmt in stmts {
        count_receiver_uses_in_stmt(stmt, param, count);
    }
}

fn count_receiver_uses_in_stmt(stmt: &Stat, param: &str, count: &mut usize) {
    match stmt {
        Stat::Local { values, .. } | Stat::Assign { values, .. } | Stat::Return { values } => {
            for v in values {
                count_receiver_uses_in_expr(v, param, count);
            }
        }
        Stat::ExprStat(e) => count_receiver_uses_in_expr(e, param, count),
        Stat::If {
            condition,
            then_body,
            elseif_clauses,
            else_body,
            ..
        } => {
            count_receiver_uses_in_expr(condition, param, count);
            count_receiver_uses_in_stmts(then_body, param, count);
            for (c, b) in elseif_clauses {
                count_receiver_uses_in_expr(c, param, count);
                count_receiver_uses_in_stmts(b, param, count);
            }
            if let Some(eb) = else_body {
                count_receiver_uses_in_stmts(eb, param, count);
            }
        }
        Stat::While { condition, body } | Stat::Repeat { condition, body } => {
            count_receiver_uses_in_expr(condition, param, count);
            count_receiver_uses_in_stmts(body, param, count);
        }
        Stat::NumericFor {
            start,
            stop,
            step,
            body,
            ..
        } => {
            count_receiver_uses_in_expr(start, param, count);
            count_receiver_uses_in_expr(stop, param, count);
            if let Some(s) = step {
                count_receiver_uses_in_expr(s, param, count);
            }
            count_receiver_uses_in_stmts(body, param, count);
        }
        Stat::GenericFor {
            iterators, body, ..
        } => {
            for e in iterators {
                count_receiver_uses_in_expr(e, param, count);
            }
            count_receiver_uses_in_stmts(body, param, count);
        }
        Stat::DoBlock { body } => count_receiver_uses_in_stmts(body, param, count),
        Stat::LocalFunction { func, .. } | Stat::MethodFunction { func, .. } => {
            count_receiver_uses_in_expr(func, param, count);
        }
        Stat::Break | Stat::Continue | Stat::Comment(_) => {}
    }
}

fn count_receiver_uses_in_expr(expr: &Expr, param: &str, count: &mut usize) {
    match expr {
        Expr::Field { object, .. } => {
            if let Expr::Name(n) = object.as_ref() {
                if n == param {
                    *count += 1;
                }
            }
            count_receiver_uses_in_expr(object, param, count);
        }
        Expr::MethodCall { object, args, .. } => {
            if let Expr::Name(n) = object.as_ref() {
                if n == param {
                    *count += 1;
                }
            }
            count_receiver_uses_in_expr(object, param, count);
            for a in args {
                count_receiver_uses_in_expr(a, param, count);
            }
        }
        Expr::Index { object, key } => {
            count_receiver_uses_in_expr(object, param, count);
            count_receiver_uses_in_expr(key, param, count);
        }
        Expr::BinOp { left, right, .. } => {
            count_receiver_uses_in_expr(left, param, count);
            count_receiver_uses_in_expr(right, param, count);
        }
        Expr::UnOp { operand, .. } => count_receiver_uses_in_expr(operand, param, count),
        Expr::Call { func, args } => {
            count_receiver_uses_in_expr(func, param, count);
            for a in args {
                count_receiver_uses_in_expr(a, param, count);
            }
        }
        Expr::Function { body, .. } => count_receiver_uses_in_stmts(body, param, count),
        Expr::Table { fields } => {
            for f in fields {
                match f {
                    crate::ast::TableField::Sequential(e) => {
                        count_receiver_uses_in_expr(e, param, count)
                    }
                    crate::ast::TableField::Named(_, e) => {
                        count_receiver_uses_in_expr(e, param, count)
                    }
                    crate::ast::TableField::Indexed(k, v) => {
                        count_receiver_uses_in_expr(k, param, count);
                        count_receiver_uses_in_expr(v, param, count);
                    }
                }
            }
        }
        Expr::Ternary {
            cond,
            then_expr,
            else_expr,
        } => {
            count_receiver_uses_in_expr(cond, param, count);
            count_receiver_uses_in_expr(then_expr, param, count);
            count_receiver_uses_in_expr(else_expr, param, count);
        }
        _ => {}
    }
}

/// Phase B0.93c: collapse `if cond then return true else return false end`
/// into `return cond` (and the inverse into `return not cond`).
///
/// Also handles the two-statement variant:
///   `if cond then return true end; return false` → `return cond`
///   `if cond then return false end; return true` → `return not cond`
///
/// This is common in Roblox predicate functions (e.g., `IsAlive`, `HasItem`,
/// `CanAfford`) where the compiler emits a conditional jump to two Return
/// branches rather than computing and returning the boolean directly.
///
/// Safety: only fires when both branches are pure `return <bool-literal>` with
/// no other statements in the bodies. The condition is preserved as-is.
pub(super) fn collapse_if_return_bool(stmts: &mut Vec<Stat>) {
    // Recurse into nested blocks first.
    for stmt in stmts.iter_mut() {
        match stmt {
            Stat::If {
                then_body,
                elseif_clauses,
                else_body,
                ..
            } => {
                collapse_if_return_bool(then_body);
                for (_, body) in elseif_clauses.iter_mut() {
                    collapse_if_return_bool(body);
                }
                if let Some(eb) = else_body {
                    collapse_if_return_bool(eb);
                }
            }
            Stat::While { body, .. }
            | Stat::Repeat { body, .. }
            | Stat::DoBlock { body }
            | Stat::NumericFor { body, .. }
            | Stat::GenericFor { body, .. } => {
                collapse_if_return_bool(body);
            }
            Stat::LocalFunction { func, .. } | Stat::MethodFunction { func, .. } => {
                if let Expr::Function { body, .. } = func {
                    collapse_if_return_bool(body);
                }
            }
            _ => {}
        }
    }

    let mut i = 0;
    while i < stmts.len() {
        // Pattern A: `if cond then return true else return false end`
        //         or `if cond then return false else return true end`
        if let Stat::If {
            condition,
            then_body,
            elseif_clauses,
            else_body,
        } = &stmts[i]
        {
            if elseif_clauses.is_empty() {
                if let Some(else_body) = else_body {
                    if let (Some(then_bool), Some(else_bool)) =
                        (single_return_bool(then_body), single_return_bool(else_body))
                    {
                        if then_bool && !else_bool {
                            // if cond then return true else return false end → return cond
                            stmts[i] = Stat::Return {
                                values: vec![condition.clone()],
                            };
                            continue;
                        } else if !then_bool && else_bool {
                            // if cond then return false else return true end → return not cond
                            stmts[i] = Stat::Return {
                                values: vec![Expr::UnOp {
                                    op: UnOp::Not,
                                    operand: Box::new(condition.clone()),
                                }],
                            };
                            continue;
                        }
                    }
                }
            }
        }

        // Pattern B: `if cond then return <bool> end; return <opposite-bool>`
        if i + 1 < stmts.len() {
            if let Stat::If {
                condition,
                then_body,
                elseif_clauses,
                else_body,
            } = &stmts[i]
            {
                if elseif_clauses.is_empty() && else_body.is_none() {
                    if let Some(then_bool) = single_return_bool(then_body) {
                        if let Stat::Return { values } = &stmts[i + 1] {
                            if values.len() == 1 {
                                if let Expr::Bool(next_bool) = &values[0] {
                                    if then_bool && !next_bool {
                                        // if cond then return true end; return false → return cond
                                        stmts[i] = Stat::Return {
                                            values: vec![condition.clone()],
                                        };
                                        stmts.remove(i + 1);
                                        continue;
                                    } else if !then_bool && *next_bool {
                                        // if cond then return false end; return true → return not cond
                                        stmts[i] = Stat::Return {
                                            values: vec![Expr::UnOp {
                                                op: UnOp::Not,
                                                operand: Box::new(condition.clone()),
                                            }],
                                        };
                                        stmts.remove(i + 1);
                                        continue;
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }

        i += 1;
    }
}

/// Helper: check if a body is exactly `[Return { values: [Bool(b)] }]`.
fn single_return_bool(body: &[Stat]) -> Option<bool> {
    if body.len() != 1 {
        return None;
    }
    match &body[0] {
        Stat::Return { values } if values.len() == 1 => {
            if let Expr::Bool(b) = &values[0] {
                Some(*b)
            } else {
                None
            }
        }
        _ => None,
    }
}

/// Phase B0.95: collapse `if cond then X = true else X = false end`
/// into `X = cond` (and the inverse into `X = not cond`).
///
/// Also handles the two-statement variant:
///   `if cond then X = true end; X = false` → `X = cond`
///   `if cond then X = false end; X = true` → `X = not cond`
///
/// Unlike `collapse_if_return_bool` (which handles return), this handles
/// assignment-to-same-target patterns. The short-circuit collapse (B0.42)
/// would convert these to `X = cond and true or false`, but that expression
/// doesn't simplify because `cond and true` ≠ `cond` in general (e.g.
/// `5 and true` = `true`, not `5`). At the statement level, however, the
/// intent is clearly boolean assignment, so direct collapse is correct.
pub(super) fn collapse_if_assign_bool(stmts: &mut Vec<Stat>) {
    // Recurse into nested blocks first.
    for stmt in stmts.iter_mut() {
        match stmt {
            Stat::If {
                then_body,
                elseif_clauses,
                else_body,
                ..
            } => {
                collapse_if_assign_bool(then_body);
                for (_, body) in elseif_clauses.iter_mut() {
                    collapse_if_assign_bool(body);
                }
                if let Some(eb) = else_body {
                    collapse_if_assign_bool(eb);
                }
            }
            Stat::While { body, .. }
            | Stat::Repeat { body, .. }
            | Stat::DoBlock { body }
            | Stat::NumericFor { body, .. }
            | Stat::GenericFor { body, .. } => {
                collapse_if_assign_bool(body);
            }
            Stat::LocalFunction { func, .. } | Stat::MethodFunction { func, .. } => {
                if let Expr::Function { body, .. } = func {
                    collapse_if_assign_bool(body);
                }
            }
            _ => {}
        }
    }

    let mut i = 0;
    while i < stmts.len() {
        // Pattern A: `if cond then X = true else X = false end`
        //         or `if cond then X = false else X = true end`
        if let Stat::If {
            condition,
            then_body,
            elseif_clauses,
            else_body,
        } = &stmts[i]
        {
            if elseif_clauses.is_empty() {
                if let Some(else_body) = else_body {
                    if let (Some((then_name, then_bool)), Some((else_name, else_bool))) =
                        (single_assign_bool(then_body), single_assign_bool(else_body))
                    {
                        if then_name == else_name && then_bool != else_bool {
                            let expr = if then_bool {
                                // if cond then X = true else X = false end → X = cond
                                condition.clone()
                            } else {
                                // if cond then X = false else X = true end → X = not cond
                                Expr::UnOp {
                                    op: UnOp::Not,
                                    operand: Box::new(condition.clone()),
                                }
                            };
                            stmts[i] = Stat::Assign {
                                targets: vec![Expr::Name(then_name)],
                                values: vec![expr],
                            };
                            continue;
                        }
                    }
                }
            }
        }

        // Pattern B: `if cond then X = <bool> end; X = <opposite-bool>`
        if i + 1 < stmts.len() {
            if let Stat::If {
                condition,
                then_body,
                elseif_clauses,
                else_body,
            } = &stmts[i]
            {
                if elseif_clauses.is_empty() && else_body.is_none() {
                    if let Some((then_name, then_bool)) = single_assign_bool(then_body) {
                        if let Some((next_name, next_bool)) = assign_bool_stmt(&stmts[i + 1]) {
                            if then_name == next_name && then_bool != next_bool {
                                let expr = if then_bool {
                                    condition.clone()
                                } else {
                                    Expr::UnOp {
                                        op: UnOp::Not,
                                        operand: Box::new(condition.clone()),
                                    }
                                };
                                stmts[i] = Stat::Assign {
                                    targets: vec![Expr::Name(then_name)],
                                    values: vec![expr],
                                };
                                stmts.remove(i + 1);
                                continue;
                            }
                        }
                    }
                }
            }
        }

        i += 1;
    }
}

/// Helper: check if a body is exactly `[Assign { targets: [Name(n)], values: [Bool(b)] }]`.
fn single_assign_bool(body: &[Stat]) -> Option<(String, bool)> {
    if body.len() != 1 {
        return None;
    }
    assign_bool_stmt(&body[0])
}

/// Helper: check if a statement is `Assign { targets: [Name(n)], values: [Bool(b)] }`.
fn assign_bool_stmt(stmt: &Stat) -> Option<(String, bool)> {
    match stmt {
        Stat::Assign { targets, values } if targets.len() == 1 && values.len() == 1 => {
            if let (Expr::Name(n), Expr::Bool(b)) = (&targets[0], &values[0]) {
                Some((n.clone(), *b))
            } else {
                None
            }
        }
        _ => None,
    }
}

// ═══════════════════════════════════════════════════════════════════
// Phase B0.97 - COLLAPSE IF/ELSE RETURN TO TERNARY RETURN
// ═══════════════════════════════════════════════════════════════════
//
// Converts:
//   Pattern A: `if cond then return a else return b end`
//            → `return if cond then a else b`
//
//   Pattern B: `if cond then return a end; return b`
//            → `return if cond then a else b`
//
// Constraints:
//   - No elseif clauses.
//   - Both returns must have exactly 1 value (multi-return can't be
//     represented as a single ternary expression).
//   - Must run AFTER `collapse_if_return_bool` so boolean-specific
//     simplifications (`return cond` / `return not cond`) fire first.
//   - Recurses into all nested block types.

/// Helper: if body is `[Return { values: [expr] }]`, return the expr.
fn single_return_expr(body: &[Stat]) -> Option<&Expr> {
    if body.len() != 1 {
        return None;
    }
    match &body[0] {
        Stat::Return { values } if values.len() == 1 => Some(&values[0]),
        _ => None,
    }
}

pub(super) fn collapse_if_return_ternary(stmts: &mut Vec<Stat>) {
    // Recurse into nested blocks first.
    for stmt in stmts.iter_mut() {
        match stmt {
            Stat::If {
                then_body,
                elseif_clauses,
                else_body,
                ..
            } => {
                collapse_if_return_ternary(then_body);
                for (_, body) in elseif_clauses.iter_mut() {
                    collapse_if_return_ternary(body);
                }
                if let Some(eb) = else_body {
                    collapse_if_return_ternary(eb);
                }
            }
            Stat::While { body, .. }
            | Stat::Repeat { body, .. }
            | Stat::DoBlock { body }
            | Stat::NumericFor { body, .. }
            | Stat::GenericFor { body, .. } => {
                collapse_if_return_ternary(body);
            }
            Stat::LocalFunction { func, .. } | Stat::MethodFunction { func, .. } => {
                if let Expr::Function { body, .. } = func {
                    collapse_if_return_ternary(body);
                }
            }
            _ => {}
        }
    }

    let mut i = 0;
    while i < stmts.len() {
        // Pattern A: `if cond then return a else return b end`
        if let Stat::If {
            condition,
            then_body,
            elseif_clauses,
            else_body,
        } = &stmts[i]
        {
            if elseif_clauses.is_empty() {
                if let Some(eb) = else_body {
                    if let (Some(then_val), Some(else_val)) =
                        (single_return_expr(then_body), single_return_expr(eb))
                    {
                        let ternary = Expr::Ternary {
                            cond: Box::new(condition.clone()),
                            then_expr: Box::new(then_val.clone()),
                            else_expr: Box::new(else_val.clone()),
                        };
                        stmts[i] = Stat::Return {
                            values: vec![ternary],
                        };
                        // Don't advance - the new return might enable further opts
                        continue;
                    }
                }
            }
        }

        // Pattern B: `if cond then return a end; return b`
        if i + 1 < stmts.len() {
            if let Stat::If {
                condition,
                then_body,
                elseif_clauses,
                else_body,
            } = &stmts[i]
            {
                if elseif_clauses.is_empty() && else_body.is_none() {
                    if let Some(then_val) = single_return_expr(then_body) {
                        if let Stat::Return { values } = &stmts[i + 1] {
                            if values.len() == 1 {
                                let ternary = Expr::Ternary {
                                    cond: Box::new(condition.clone()),
                                    then_expr: Box::new(then_val.clone()),
                                    else_expr: Box::new(values[0].clone()),
                                };
                                stmts[i] = Stat::Return {
                                    values: vec![ternary],
                                };
                                stmts.remove(i + 1);
                                continue;
                            }
                        }
                    }
                }
            }
        }

        i += 1;
    }
}

// ═══════════════════════════════════════════════════════════════════
// Phase C2 - convert `T.m = function(self, ...)` to `function T:m(...)`
// ═══════════════════════════════════════════════════════════════════

/// Phase C2 pass #5 - method-notation conversion.
///
/// When a function is emitted as `T.m = function(self, ...)` (the Assign-
/// with-Field-target shape) AND its body uses `self.x` or `self:y()` at
/// least twice, rewrite the declaration to idiomatic Luau method syntax:
/// `function T:m(...)`.
///
/// Walks recursively into nested function bodies and control-flow bodies.
/// Only fires for:
///   * `Stat::Assign` with a single `Field(_, _)` target whose value is an
///     `Expr::Function` with `self` as the first parameter AND the body
///     references `self` as a receiver at least twice.
///
/// The Local shape (`local f = function(self, ...)`) is not rewritten -
/// there is no receiver to place before `:m`, so method-sugar doesn't
/// apply. We still recurse into its body.
///
/// Skipped:
///   * Index targets (`T[m] = function` - dynamic key)
///   * Anonymous functions (inside an `ExprStat`, argument, etc.)
///   * Functions where `self` is not the first param
///   * Bodies with fewer than 2 self-receiver uses
pub(super) fn convert_dot_to_method_function(stmts: &mut Vec<Stat>) {
    // Recurse first so inner patterns convert before outer ones.
    for stmt in stmts.iter_mut() {
        match stmt {
            Stat::If {
                then_body,
                elseif_clauses,
                else_body,
                ..
            } => {
                convert_dot_to_method_function(then_body);
                for (_, body) in elseif_clauses.iter_mut() {
                    convert_dot_to_method_function(body);
                }
                if let Some(eb) = else_body {
                    convert_dot_to_method_function(eb);
                }
            }
            Stat::While { body, .. }
            | Stat::Repeat { body, .. }
            | Stat::NumericFor { body, .. }
            | Stat::GenericFor { body, .. }
            | Stat::DoBlock { body } => {
                convert_dot_to_method_function(body);
            }
            Stat::LocalFunction { func, .. } | Stat::MethodFunction { func, .. } => {
                if let Expr::Function { body, .. } = func {
                    convert_dot_to_method_function(body);
                }
            }
            Stat::Local { values, .. } | Stat::Assign { values, .. } => {
                for v in values.iter_mut() {
                    if let Expr::Function { body, .. } = v {
                        convert_dot_to_method_function(body);
                    }
                }
            }
            _ => {}
        }
    }

    // Convert matching Assign-with-Field-target statements in place.
    for stmt in stmts.iter_mut() {
        let (receiver, method) = match stmt {
            Stat::Assign { targets, values } if targets.len() == 1 && values.len() == 1 => {
                let is_func_with_self = matches!(
                    &values[0],
                    Expr::Function { params, .. }
                        if params.first().map_or(false, |p| p == "self")
                );
                if !is_func_with_self {
                    continue;
                }
                match &targets[0] {
                    Expr::Field { object, field } => ((**object).clone(), field.clone()),
                    // Index targets intentionally excluded (dynamic key).
                    _ => continue,
                }
            }
            _ => continue,
        };

        // Count self-receiver uses in the body.
        let self_uses = match stmt {
            Stat::Assign { values, .. } => match &values[0] {
                Expr::Function { body, .. } => {
                    let mut c = 0usize;
                    count_receiver_uses_in_stmts(body, "self", &mut c);
                    c
                }
                _ => 0,
            },
            _ => 0,
        };
        if self_uses < 2 {
            continue;
        }

        // Consume the Function expression and rewrite as MethodFunction.
        // Leave `self` in `params[0]` - emit.rs strips the leading param
        // when `is_method=true` (see Stat::MethodFunction emission path).
        let func = match stmt {
            Stat::Assign { values, .. } => std::mem::replace(&mut values[0], Expr::Nil),
            _ => continue,
        };

        *stmt = Stat::MethodFunction {
            receiver,
            method,
            is_method: true,
            func,
        };
    }
}

// ═══════════════════════════════════════════════════════════════════
// Phase B0.114 helper - detect name usage as require() argument
// ═══════════════════════════════════════════════════════════════════

/// Returns true if `name` appears as a direct argument to `require()` in `stmt`.
fn stmt_passes_name_to_require(stmt: &Stat, name: &str) -> bool {
    match stmt {
        Stat::Local { values, .. } => values.iter().any(|e| expr_passes_name_to_require(e, name)),
        Stat::Assign { values, .. } => values.iter().any(|e| expr_passes_name_to_require(e, name)),
        Stat::ExprStat(e) => expr_passes_name_to_require(e, name),
        Stat::Return { values } => values.iter().any(|e| expr_passes_name_to_require(e, name)),
        Stat::If {
            then_body,
            elseif_clauses,
            else_body,
            ..
        } => {
            then_body
                .iter()
                .any(|s| stmt_passes_name_to_require(s, name))
                || elseif_clauses
                    .iter()
                    .any(|(_, body)| body.iter().any(|s| stmt_passes_name_to_require(s, name)))
                || else_body.as_ref().map_or(false, |eb| {
                    eb.iter().any(|s| stmt_passes_name_to_require(s, name))
                })
        }
        _ => false,
    }
}

/// Returns true if this expression is `require(Name(name))` or contains such a sub-expression.
fn expr_passes_name_to_require(expr: &Expr, name: &str) -> bool {
    match expr {
        Expr::Call { func, args } => {
            let is_require = matches!(&**func, Expr::Name(n) if n == "require");
            if is_require && args.iter().any(|a| matches!(a, Expr::Name(n) if n == name)) {
                return true;
            }
            // Recurse into sub-expressions
            args.iter().any(|a| expr_passes_name_to_require(a, name))
        }
        Expr::MethodCall { object, args, .. } => {
            expr_passes_name_to_require(object, name)
                || args.iter().any(|a| expr_passes_name_to_require(a, name))
        }
        Expr::Field { object, .. } => expr_passes_name_to_require(object, name),
        Expr::Index { object, key } => {
            expr_passes_name_to_require(object, name) || expr_passes_name_to_require(key, name)
        }
        Expr::BinOp { left, right, .. } => {
            expr_passes_name_to_require(left, name) || expr_passes_name_to_require(right, name)
        }
        Expr::UnOp { operand, .. } => expr_passes_name_to_require(operand, name),
        _ => false,
    }
}

// ═══════════════════════════════════════════════════════════════════
// Phase C2 - FOLD MULTI-RETURN UNPACK into single multi-target assign
// ═══════════════════════════════════════════════════════════════════
//
// Lifts the common pattern produced when a multi-return call's results are
// scattered into separate temp locals and then re-homed into field/index
// targets one-by-one:
//
//     local v1, v2, v3 = f(...)        -- multi-return producing N temps
//     x.a = v1                         -- re-home #1
//     x.b = v2                         -- re-home #2
//     x.c = v3                         -- re-home #3
//
// Fold into the idiomatic Luau form:
//
//     x.a, x.b, x.c = f(...)
//
// The fold is gated on strict conditions so we never change observable
// behavior:
//
//   (1) The `Local` declares exactly N >= 2 names, with values.len() == 1
//       and values[0] is a Call or MethodCall (multi-return producers).
//   (2) The next N statements (strictly sequential, no intervening
//       statements) are all single-target / single-value `Assign`s whose
//       RHS is `Expr::Name(vK)` matching the K-th local name in order.
//   (3) Each temp `vK` has exactly one read in the entire block - the
//       corresponding Assign - verified via `count_name_reads_in_stmt`.
//
// Runs AFTER `inline_single_use_temps` so that pass has a chance to
// operate on its preferred one-to-one patterns first; any surviving
// multi-return cluster is what this pass targets.
pub(super) fn fold_multireturn_unpack(stmts: &mut Vec<Stat>) {
    // Recurse into nested blocks first.
    for stmt in stmts.iter_mut() {
        match stmt {
            Stat::If {
                then_body,
                elseif_clauses,
                else_body,
                ..
            } => {
                fold_multireturn_unpack(then_body);
                for (_, body) in elseif_clauses {
                    fold_multireturn_unpack(body);
                }
                if let Some(eb) = else_body {
                    fold_multireturn_unpack(eb);
                }
            }
            Stat::While { body, .. } => fold_multireturn_unpack(body),
            Stat::Repeat { body, .. } => fold_multireturn_unpack(body),
            Stat::NumericFor { body, .. } => fold_multireturn_unpack(body),
            Stat::GenericFor { body, .. } => fold_multireturn_unpack(body),
            Stat::DoBlock { body } => fold_multireturn_unpack(body),
            Stat::LocalFunction { func, .. } | Stat::MethodFunction { func, .. } => {
                if let Expr::Function { body, .. } = func {
                    fold_multireturn_unpack(body);
                }
            }
            _ => {}
        }
    }

    let mut i = 0;
    while i < stmts.len() {
        // (1) Find a `local v1, ..., vN = call(...)` with N >= 2.
        let (temp_names, call_expr) = match &stmts[i] {
            Stat::Local { names, values }
                if names.len() >= 2
                    && values.len() == 1
                    && matches!(&values[0], Expr::Call { .. } | Expr::MethodCall { .. }) =>
            {
                (names.clone(), values[0].clone())
            }
            _ => {
                i += 1;
                continue;
            }
        };

        let n = temp_names.len();

        // (2) Need N following statements available strictly after `i`.
        if i + n >= stmts.len() {
            i += 1;
            continue;
        }

        // Each of the next N must be `Assign { targets: [lhs], values: [Name(vK)] }`
        // with the K-th local name in order.
        let mut lhs_targets: Vec<Expr> = Vec::with_capacity(n);
        let mut pattern_ok = true;
        for k in 0..n {
            let s = &stmts[i + 1 + k];
            match s {
                Stat::Assign { targets, values } if targets.len() == 1 && values.len() == 1 => {
                    match &values[0] {
                        Expr::Name(n2) if n2 == &temp_names[k] => {
                            lhs_targets.push(targets[0].clone());
                        }
                        _ => {
                            pattern_ok = false;
                            break;
                        }
                    }
                }
                _ => {
                    pattern_ok = false;
                    break;
                }
            }
        }
        if !pattern_ok {
            i += 1;
            continue;
        }

        // (3) Each temp must be referenced exactly once across the whole
        // block. The one read we expect is the `values[0] = Name(vK)` entry
        // in its corresponding Assign; anything else (reader before the
        // Local, extra reader after the unpack tail, or an LHS that itself
        // references the temp) aborts the fold.
        let mut counts_ok = true;
        for (k, tname) in temp_names.iter().enumerate() {
            let mut total = 0usize;
            for s in stmts.iter() {
                total += count_name_reads_in_stmt(s, tname);
                if total > 1 {
                    break;
                }
            }
            if total != 1 {
                counts_ok = false;
                break;
            }
            // Also defend against the (unlikely) case where the single read
            // lives inside the LHS of our own Assign rather than the RHS
            // Name slot. count_name_reads_in_stmt would count that read, but
            // we'd then lose it by replacing the Assign with a multi-target
            // fold. Ensure the one read is actually the RHS Name we matched.
            if let Stat::Assign { targets, .. } = &stmts[i + 1 + k] {
                for t in targets {
                    if count_name_reads_in_expr_local(t, tname) > 0 {
                        counts_ok = false;
                        break;
                    }
                }
            }
            if !counts_ok {
                break;
            }
        }
        if !counts_ok {
            i += 1;
            continue;
        }

        // Fold: replace stmts[i..=i+n] with a single multi-target Assign.
        let folded = Stat::Assign {
            targets: lhs_targets,
            values: vec![call_expr],
        };
        stmts.splice(i..i + 1 + n, std::iter::once(folded));
        i += 1;
    }
}

/// Local helper: count reads of `name` in an expression.  Duplicates the
/// logic of the lifter's private `count_name_reads_in_expr` so the multi-
/// return fold pass can verify that no temp sneaks into an LHS root.
fn count_name_reads_in_expr_local(expr: &Expr, name: &str) -> usize {
    match expr {
        Expr::Name(n) => {
            if n == name {
                1
            } else {
                0
            }
        }
        Expr::Field { object, .. } => count_name_reads_in_expr_local(object, name),
        Expr::Index { object, key } => {
            count_name_reads_in_expr_local(object, name) + count_name_reads_in_expr_local(key, name)
        }
        Expr::BinOp { left, right, .. } => {
            count_name_reads_in_expr_local(left, name) + count_name_reads_in_expr_local(right, name)
        }
        Expr::UnOp { operand, .. } => count_name_reads_in_expr_local(operand, name),
        Expr::Call { func, args } => {
            count_name_reads_in_expr_local(func, name)
                + args
                    .iter()
                    .map(|a| count_name_reads_in_expr_local(a, name))
                    .sum::<usize>()
        }
        Expr::MethodCall { object, args, .. } => {
            count_name_reads_in_expr_local(object, name)
                + args
                    .iter()
                    .map(|a| count_name_reads_in_expr_local(a, name))
                    .sum::<usize>()
        }
        Expr::Ternary {
            cond,
            then_expr,
            else_expr,
        } => {
            count_name_reads_in_expr_local(cond, name)
                + count_name_reads_in_expr_local(then_expr, name)
                + count_name_reads_in_expr_local(else_expr, name)
        }
        _ => 0,
    }
}

// Phase C10P: rename `local serviceN = game:GetService("ClassName")` locals
// to the class name itself (e.g. `local RunService = game:GetService("RunService")`).
// Upstream naming (mod.rs:LITERAL_NAMING_METHODS) is supposed to propagate the
// string arg into the register name, but ~1112 corpus locals still surface as
// `serviceN` (generic "service" helper-prefix). This post-pass catches the
// survivors by rewriting at AST level.
//
// Scope rules:
//   - Only rewrites when the new name is a valid Luau identifier, is not a
//     reserved word or stdlib shadow, and does not collide with an existing
//     local in the same scope (including other rename targets we're about to
//     apply in this scope).
//   - Renames the Local's own declared name AND all subsequent references in
//     the current scope and nested child scopes (via replace_name_in_stmt).
//   - Recurses into nested function bodies / control-flow blocks so each
//     inner scope runs its own pass independently.
pub(super) fn rename_service_locals(stmts: &mut Vec<Stat>) {
    // Recurse into nested scopes first so outer renames observe the post-
    // recursion state of inner blocks (matches C10O's layout).
    for stmt in stmts.iter_mut() {
        rename_service_locals_in_stmt(stmt);
    }

    // Collect every local name declared anywhere in this scope (incl. nested
    // for our collision check - a nested `local Players = ...` would shadow
    // our rename, which is OK, but we still avoid picking a name that clashes
    // with a same-scope peer).
    let mut used: std::collections::HashSet<String> = std::collections::HashSet::new();
    collect_declared_local_names(stmts, &mut used);

    let mut renames: Vec<(String, String)> = Vec::new();
    for stmt in stmts.iter() {
        if let Stat::Local { names, values } = stmt {
            if names.len() == 1 && values.len() == 1 {
                let old = &names[0];
                if !is_generic_service_name(old) {
                    continue;
                }
                if let Some(class_name) = extract_getservice_classname(&values[0]) {
                    if used.contains(&class_name) {
                        continue;
                    }
                    if renames.iter().any(|(_, n)| n == &class_name) {
                        continue;
                    }
                    renames.push((old.clone(), class_name.clone()));
                    used.insert(class_name);
                }
            }
        }
    }

    if renames.is_empty() {
        return;
    }

    for (old, new) in &renames {
        let replacement = Expr::Name(new.clone());
        for stmt in stmts.iter_mut() {
            super::replace_name_in_stmt(stmt, old, &replacement);
        }
        // replace_name_in_stmt intentionally doesn't touch Local declaration
        // names (those are binding sites, not references), so rename the
        // binding ourselves.
        for stmt in stmts.iter_mut() {
            rename_local_binding(stmt, old, new);
        }
    }
}

/// Lowercase the first ASCII character: `GetAttribute` → `attribute`.
fn decapitalize(name: &str) -> String {
    let mut chars = name.chars();
    match chars.next() {
        Some(c) if c.is_ascii_uppercase() => {
            let mut owned = String::with_capacity(name.len());
            owned.push(c.to_ascii_lowercase());
            owned.push_str(chars.as_str());
            owned
        }
        Some(c) => {
            let mut owned = String::with_capacity(name.len());
            owned.push(c);
            owned.push_str(chars.as_str());
            owned
        }
        None => String::new(),
    }
}

/// Split a namer-suffixed name (`attribute2`, `pay3`) into its bare base
/// and suffix number. `None` for unsuffixed names, suffix 1 (the bare
/// form itself), suffix 0, or an all-digit name.
fn split_suffixed_name(name: &str) -> Option<(&str, u32)> {
    let bytes = name.as_bytes();
    let mut i = bytes.len();
    while i > 0 && bytes[i - 1].is_ascii_digit() {
        i -= 1;
    }
    if i == bytes.len() || i == 0 {
        return None;
    }
    let suffix: u32 = name[i..].parse().ok()?;
    if suffix < 2 {
        return None;
    }
    Some((&name[..i], suffix))
}

/// Roblox type globals that `unique_name` keeps off the bare form: a decl
/// named `Color3` is the type, not a namer-suffixed `Color`.
const TYPE_GLOBAL_BASES: &[&str] = &[
    "Color", "Color3", "Vector", "Vector2", "Vector3", "Vector2int16",
    "Vector3int16", "CFrame", "UDim", "UDim2", "BrickColor", "Instance",
    "Ray", "Enum", "Region3", "Region3int16", "NumberRange", "NumberSequence",
    "ColorSequence", "ColorSequenceKeypoint", "NumberSequenceKeypoint",
    "TweenInfo", "Font", "PathfindingService", "OverlapParams", "RaycastParams",
    "PhysicalProperties", "Random",
];

/// Generic short prefixes whose bare form is a fallback, not a semantic
/// name: promoting `v2` to `v` would collide with loop-var conventions.
const GENERIC_BARE_BASES: &[&str] = &[
    "v", "arg", "call", "temp", "tbl", "obj", "fn", "co", "vec", "cf", "buf",
    "ray", "seq", "udim", "rect", "range", "enum", "instance", "service",
    "properties", "random",
];

/// Promote a surviving suffixed local to its bare name when the bare name
/// was consumed by a temp that `inline_single_use_temps` folded away:
/// `local attribute = Barista:GetAttribute("NPCLoaded")` inlines into the
/// `and` condition, leaving the later materialized
/// `local attribute2 = Barista:GetAttribute("BaristaId")` as the only
/// visible `GetAttribute` local. Renaming it to `attribute` matches the
/// original source. Only the FIRST suffixed decl per base is promoted, and
/// only when the bare base never appears anywhere in the function (decl,
/// read, for-var, or closure param), so a genuinely live first holder or a
/// global of the same name blocks the promotion.
pub(super) fn promote_inlined_bare_names(stmts: &mut Vec<Stat>) {
    let mut used: std::collections::HashSet<String> = std::collections::HashSet::new();
    let mut bindings: std::collections::HashSet<String> = std::collections::HashSet::new();
    collect_all_names(stmts, &mut used, &mut bindings);

    let mut renames: Vec<(String, String)> = Vec::new();
    collect_bare_promotions(stmts, &used, &bindings, &mut renames);
    if renames.is_empty() {
        return;
    }
    for (old, new) in &renames {
        let replacement = Expr::Name(new.clone());
        for stmt in stmts.iter_mut() {
            super::replace_name_in_stmt(stmt, old, &replacement);
        }
        for stmt in stmts.iter_mut() {
            rename_local_binding(stmt, old, new);
        }
        for stmt in stmts.iter_mut() {
            rename_assign_targets(stmt, old, new);
        }
    }
}

/// Rename simple `Name` targets of `Assign` statements (read positions are
/// covered by `replace_name_in_stmt`, which skips Name targets).
fn rename_assign_targets(stmt: &mut Stat, old: &str, new: &str) {
    match stmt {
        Stat::Assign { targets, .. } => {
            for t in targets.iter_mut() {
                if let Expr::Name(n) = t {
                    if n == old {
                        *n = new.to_string();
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
            for s in then_body {
                rename_assign_targets(s, old, new);
            }
            for (_, body) in elseif_clauses {
                for s in body {
                    rename_assign_targets(s, old, new);
                }
            }
            if let Some(eb) = else_body {
                for s in eb {
                    rename_assign_targets(s, old, new);
                }
            }
        }
        Stat::While { body, .. }
        | Stat::Repeat { body, .. }
        | Stat::DoBlock { body }
        | Stat::NumericFor { body, .. }
        | Stat::GenericFor { body, .. } => {
            for s in body {
                rename_assign_targets(s, old, new);
            }
        }
        _ => {}
    }
}

fn collect_all_names(
    stmts: &[Stat],
    used: &mut std::collections::HashSet<String>,
    bindings: &mut std::collections::HashSet<String>,
) {
    for stmt in stmts {
        match stmt {
            Stat::Local { names, values, .. } => {
                for n in names {
                    used.insert(n.clone());
                }
                for v in values {
                    collect_all_names_in_expr(v, used, bindings);
                }
            }
            Stat::Assign { targets, values } => {
                for t in targets {
                    collect_all_names_in_expr(t, used, bindings);
                }
                for v in values {
                    collect_all_names_in_expr(v, used, bindings);
                }
            }
            Stat::NumericFor {
                var,
                start,
                stop,
                step,
                body,
                ..
            } => {
                used.insert(var.clone());
                bindings.insert(var.clone());
                collect_all_names_in_expr(start, used, bindings);
                collect_all_names_in_expr(stop, used, bindings);
                if let Some(s) = step {
                    collect_all_names_in_expr(s, used, bindings);
                }
                collect_all_names(body, used, bindings);
            }
            Stat::GenericFor {
                vars,
                iterators,
                body,
                ..
            } => {
                for v in vars {
                    used.insert(v.clone());
                    bindings.insert(v.clone());
                }
                for it in iterators {
                    collect_all_names_in_expr(it, used, bindings);
                }
                collect_all_names(body, used, bindings);
            }
            Stat::If {
                then_body,
                elseif_clauses,
                else_body,
                ..
            } => {
                collect_all_names(then_body, used, bindings);
                for (cond, body) in elseif_clauses {
                    collect_all_names_in_expr(cond, used, bindings);
                    collect_all_names(body, used, bindings);
                }
                if let Some(eb) = else_body {
                    collect_all_names(eb, used, bindings);
                }
            }
            Stat::While { condition, body, .. } => {
                collect_all_names_in_expr(condition, used, bindings);
                collect_all_names(body, used, bindings);
            }
            Stat::Repeat { body, condition, .. } => {
                collect_all_names(body, used, bindings);
                collect_all_names_in_expr(condition, used, bindings);
            }
            Stat::DoBlock { body } => collect_all_names(body, used, bindings),
            Stat::Return { values, .. } => {
                for v in values {
                    collect_all_names_in_expr(v, used, bindings);
                }
            }
            Stat::ExprStat(expr) => collect_all_names_in_expr(expr, used, bindings),
            Stat::LocalFunction { name, func } => {
                used.insert(name.clone());
                bindings.insert(name.clone());
                collect_all_names_in_expr(func, used, bindings);
            }
            Stat::MethodFunction { receiver, func, .. } => {
                collect_all_names_in_expr(receiver, used, bindings);
                collect_all_names_in_expr(func, used, bindings);
            }
            _ => {}
        }
    }
}

fn collect_all_names_in_expr(
    expr: &Expr,
    used: &mut std::collections::HashSet<String>,
    bindings: &mut std::collections::HashSet<String>,
) {
    match expr {
        Expr::Name(n) => {
            used.insert(n.clone());
        }
        Expr::Field { object, .. } => collect_all_names_in_expr(object, used, bindings),
        Expr::Index { object, key } => {
            collect_all_names_in_expr(object, used, bindings);
            collect_all_names_in_expr(key, used, bindings);
        }
        Expr::BinOp { left, right, .. } => {
            collect_all_names_in_expr(left, used, bindings);
            collect_all_names_in_expr(right, used, bindings);
        }
        Expr::UnOp { operand, .. } => collect_all_names_in_expr(operand, used, bindings),
        Expr::Call { func, args } => {
            collect_all_names_in_expr(func, used, bindings);
            for a in args {
                collect_all_names_in_expr(a, used, bindings);
            }
        }
        Expr::MethodCall { object, args, .. } => {
            collect_all_names_in_expr(object, used, bindings);
            for a in args {
                collect_all_names_in_expr(a, used, bindings);
            }
        }
        Expr::Function { params, body, .. } => {
            for p in params {
                used.insert(p.clone());
                bindings.insert(p.clone());
            }
            collect_all_names(body, used, bindings);
        }
        Expr::Table { fields } => {
            for f in fields {
                match f {
                    TableField::Sequential(e) => collect_all_names_in_expr(e, used, bindings),
                    TableField::Named(_, e) => collect_all_names_in_expr(e, used, bindings),
                    TableField::Indexed(k, v) => {
                        collect_all_names_in_expr(k, used, bindings);
                        collect_all_names_in_expr(v, used, bindings);
                    }
                }
            }
        }
        Expr::Ternary { cond, then_expr, else_expr } => {
            collect_all_names_in_expr(cond, used, bindings);
            collect_all_names_in_expr(then_expr, used, bindings);
            collect_all_names_in_expr(else_expr, used, bindings);
        }
        Expr::Paren(inner) => collect_all_names_in_expr(inner, used, bindings),
        _ => {}
    }
}

/// Find the first single-name `Stat::Local` per suffixed base whose bare
/// form is unused. `bindings` (decls, for-vars, params) blocks a promotion
/// when the suffixed name itself is a for-var or param anywhere, since a
/// global rename would then rewrite a different binding's reads.
fn collect_bare_promotions(
    stmts: &[Stat],
    used: &std::collections::HashSet<String>,
    bindings: &std::collections::HashSet<String>,
    renames: &mut Vec<(String, String)>,
) {
    for stmt in stmts {
        match stmt {
            Stat::Local { names, values } if names.len() == 1 => {
                let old = &names[0];
                if let Some((base, _)) = split_suffixed_name(old) {
                    // Only method-call results: `GetAttribute` mints
                    // `attribute`, so a surviving `attribute2` from the
                    // same method is the same source variable whose first
                    // use was folded into a condition. Plain calls mint
                    // generic `result`/`value` names that tests pin with
                    // their suffixes, so they stay suffixed.
                    let method_match = matches!(
                        values.first(),
                        Some(Expr::MethodCall { method, .. })
                            if decapitalize(method).as_str() == base
                                || method
                                    .strip_prefix("Get")
                                    .is_some_and(|rest| decapitalize(rest).as_str() == base)
                    );
                    if method_match
                        && base.len() >= 3
                        && !TYPE_GLOBAL_BASES.contains(&base)
                        && !GENERIC_BARE_BASES.contains(&base)
                        && !used.contains(base)
                        && !bindings.contains(old)
                        && !renames.iter().any(|(_, n)| n == base)
                    {
                        renames.push((old.clone(), base.to_string()));
                    }
                }
            }
            Stat::If {
                then_body,
                elseif_clauses,
                else_body,
                ..
            } => {
                collect_bare_promotions(then_body, used, bindings, renames);
                for (_, body) in elseif_clauses {
                    collect_bare_promotions(body, used, bindings, renames);
                }
                if let Some(eb) = else_body {
                    collect_bare_promotions(eb, used, bindings, renames);
                }
            }
            Stat::While { body, .. }
            | Stat::Repeat { body, .. }
            | Stat::DoBlock { body }
            | Stat::NumericFor { body, .. }
            | Stat::GenericFor { body, .. } => {
                collect_bare_promotions(body, used, bindings, renames);
            }
            _ => {}
        }
    }
}

fn rename_service_locals_in_stmt(stmt: &mut Stat) {
    match stmt {
        Stat::If {
            then_body,
            elseif_clauses,
            else_body,
            ..
        } => {
            rename_service_locals(then_body);
            for (_, body) in elseif_clauses {
                rename_service_locals(body);
            }
            if let Some(eb) = else_body {
                rename_service_locals(eb);
            }
        }
        Stat::While { body, .. }
        | Stat::Repeat { body, .. }
        | Stat::DoBlock { body }
        | Stat::NumericFor { body, .. }
        | Stat::GenericFor { body, .. } => rename_service_locals(body),
        Stat::Local { values, .. } | Stat::Assign { values, .. } => {
            for v in values {
                rename_service_locals_in_expr(v);
            }
        }
        Stat::Return { values } => {
            for v in values {
                rename_service_locals_in_expr(v);
            }
        }
        Stat::ExprStat(e) => rename_service_locals_in_expr(e),
        _ => {}
    }
}

fn rename_service_locals_in_expr(expr: &mut Expr) {
    match expr {
        Expr::Function { body, .. } => rename_service_locals(body),
        Expr::Call { func, args } => {
            rename_service_locals_in_expr(func);
            for a in args {
                rename_service_locals_in_expr(a);
            }
        }
        Expr::MethodCall { object, args, .. } => {
            rename_service_locals_in_expr(object);
            for a in args {
                rename_service_locals_in_expr(a);
            }
        }
        Expr::Field { object, .. } => rename_service_locals_in_expr(object),
        Expr::Index { object, key } => {
            rename_service_locals_in_expr(object);
            rename_service_locals_in_expr(key);
        }
        Expr::BinOp { left, right, .. } => {
            rename_service_locals_in_expr(left);
            rename_service_locals_in_expr(right);
        }
        Expr::UnOp { operand, .. } => rename_service_locals_in_expr(operand),
        Expr::Ternary {
            cond,
            then_expr,
            else_expr,
        } => {
            rename_service_locals_in_expr(cond);
            rename_service_locals_in_expr(then_expr);
            rename_service_locals_in_expr(else_expr);
        }
        Expr::Table { fields } => {
            for f in fields {
                match f {
                    TableField::Sequential(e) | TableField::Named(_, e) => {
                        rename_service_locals_in_expr(e);
                    }
                    TableField::Indexed(k, v) => {
                        rename_service_locals_in_expr(k);
                        rename_service_locals_in_expr(v);
                    }
                }
            }
        }
        _ => {}
    }
}

fn collect_declared_local_names(stmts: &[Stat], out: &mut std::collections::HashSet<String>) {
    for stmt in stmts {
        match stmt {
            Stat::Local { names, .. } => {
                for n in names {
                    out.insert(n.clone());
                }
            }
            Stat::NumericFor { var, body, .. } => {
                out.insert(var.clone());
                collect_declared_local_names(body, out);
            }
            Stat::GenericFor { vars, body, .. } => {
                for v in vars {
                    out.insert(v.clone());
                }
                collect_declared_local_names(body, out);
            }
            Stat::If {
                then_body,
                elseif_clauses,
                else_body,
                ..
            } => {
                collect_declared_local_names(then_body, out);
                for (_, body) in elseif_clauses {
                    collect_declared_local_names(body, out);
                }
                if let Some(eb) = else_body {
                    collect_declared_local_names(eb, out);
                }
            }
            Stat::While { body, .. } | Stat::Repeat { body, .. } | Stat::DoBlock { body } => {
                collect_declared_local_names(body, out)
            }
            _ => {}
        }
    }
}

fn rename_local_binding(stmt: &mut Stat, old: &str, new: &str) {
    match stmt {
        Stat::Local { names, .. } => {
            for n in names.iter_mut() {
                if n == old {
                    *n = new.to_string();
                }
            }
        }
        Stat::If {
            then_body,
            elseif_clauses,
            else_body,
            ..
        } => {
            for s in then_body {
                rename_local_binding(s, old, new);
            }
            for (_, body) in elseif_clauses {
                for s in body {
                    rename_local_binding(s, old, new);
                }
            }
            if let Some(eb) = else_body {
                for s in eb {
                    rename_local_binding(s, old, new);
                }
            }
        }
        Stat::While { body, .. }
        | Stat::Repeat { body, .. }
        | Stat::DoBlock { body }
        | Stat::NumericFor { body, .. }
        | Stat::GenericFor { body, .. } => {
            for s in body {
                rename_local_binding(s, old, new);
            }
        }
        _ => {}
    }
}

fn is_generic_service_name(name: &str) -> bool {
    // "service" or "serviceN" where N is all digits (from helper_name_for
    // "GetService" => "service" in mod.rs).
    if let Some(rest) = name.strip_prefix("service") {
        rest.is_empty() || rest.chars().all(|c| c.is_ascii_digit())
    } else {
        false
    }
}

fn extract_getservice_classname(expr: &Expr) -> Option<String> {
    let (object, method, args) = match expr {
        Expr::MethodCall {
            object,
            method,
            args,
        } => (object.as_ref(), method, args),
        _ => return None,
    };
    if method != "GetService" {
        return None;
    }
    // Phase C10T: accept any receiver that could plausibly expose a
    // :GetService method on a Roblox DataModel-ish object. In real source
    // the receiver is one of:
    //   game              / Name("game")
    //   UserSettings      / Name stdlib-global (Roblox)
    //   usersettings      / Name local holding UserSettings() result
    //   UserSettings()    / Call { callee: Name("UserSettings"), args: [] }
    //   game.Parent etc.  / Field chain rooted at game
    //
    // The *class name* argument is what matters for the rename - the
    // receiver is just "some object that exposes GetService". Rejecting
    // non-DataModel receivers was overly cautious: if the method name is
    // literally `GetService` and the argument is a string that's a valid
    // identifier, the local is almost certainly meant to hold the service.
    // False-positive risk: a user-defined :GetService method on an unrelated
    // class - acceptable collateral given Roblox convention.
    fn is_plausible_getservice_receiver(e: &Expr) -> bool {
        match e {
            Expr::Name(_) => true,
            Expr::Call { func, .. } => is_plausible_getservice_receiver(func),
            Expr::Field { object, .. } => is_plausible_getservice_receiver(object),
            _ => false,
        }
    }
    if !is_plausible_getservice_receiver(object) {
        return None;
    }
    if args.len() != 1 {
        return None;
    }
    let s = match &args[0] {
        Expr::String(s) => s,
        _ => return None,
    };
    if !crate::decompiler::is_valid_luau_identifier(s) {
        return None;
    }
    Some(s.clone())
}

#[cfg(test)]
mod c10o_tests {
    use super::*;
    use crate::ast::{Expr, Stat, TableField};

    fn local_wrapper(name: &str, field: &str, inner_name: &str) -> Stat {
        Stat::Local {
            names: vec![name.to_string()],
            values: vec![Expr::Table {
                fields: vec![TableField::Named(
                    field.to_string(),
                    Expr::Name(inner_name.to_string()),
                )],
            }],
        }
    }

    fn local_require(result: &str, arg: &str) -> Stat {
        Stat::Local {
            names: vec![result.to_string()],
            values: vec![Expr::Call {
                func: Box::new(Expr::Name("require".to_string())),
                args: vec![Expr::Name(arg.to_string())],
            }],
        }
    }

    fn assign_field(obj: &str, field: &str, value: &str) -> Stat {
        Stat::Assign {
            targets: vec![Expr::Field {
                object: Box::new(Expr::Name(obj.to_string())),
                field: field.to_string(),
            }],
            values: vec![Expr::Name(value.to_string())],
        }
    }

    /// Mirrors WorldMap.lua lines 120-134: interleaved
    /// `v1.Shared = vN; local resultM = {K=vN}; local resultM2 = require(resultM)`.
    #[test]
    fn worldmap_interleaved_wrappers_unwrap() {
        let mut stmts = vec![
            assign_field("v1", "Shared", "v17"),
            local_wrapper("result24", "Framework", "v17"),
            local_require("result25", "result24"),
            assign_field("v1", "Client", "v18"),
            local_wrapper("result26", "Gui", "v18"),
            local_require("result27", "result26"),
            assign_field("v1", "Shared", "v19"),
            local_wrapper("result28", "Framework", "v19"),
            local_require("result29", "result28"),
        ];

        unwrap_require_wrapper_locals(&mut stmts);

        // After C10O: each wrapper-local should be removed; require() arg = inner Name.
        // Remaining stmts: 3× Assign + 3× `local resultN = require(vM)`.
        assert_eq!(
            stmts.len(),
            6,
            "expected 6 stmts, got {}: {:#?}",
            stmts.len(),
            stmts
        );

        // Position 1: local result25 = require(v17)
        match &stmts[1] {
            Stat::Local { values, .. } => match &values[0] {
                Expr::Call { args, .. } => {
                    assert_eq!(args.len(), 1);
                    assert!(
                        matches!(&args[0], Expr::Name(n) if n == "v17"),
                        "got {:?}",
                        args[0]
                    );
                }
                other => panic!("expected Call, got {:?}", other),
            },
            other => panic!("expected Local, got {:?}", other),
        }
    }
}

#[cfg(test)]
mod c10p_tests {
    use super::*;
    use crate::ast::{Expr, Stat};

    fn local_service(name: &str, class: &str) -> Stat {
        Stat::Local {
            names: vec![name.to_string()],
            values: vec![Expr::MethodCall {
                object: Box::new(Expr::Name("game".to_string())),
                method: "GetService".to_string(),
                args: vec![Expr::String(class.to_string())],
            }],
        }
    }

    #[test]
    fn renames_service_local_and_uses() {
        let mut stmts = vec![
            local_service("service2", "RunService"),
            Stat::ExprStat(Expr::MethodCall {
                object: Box::new(Expr::Name("service2".to_string())),
                method: "Heartbeat".to_string(),
                args: vec![],
            }),
        ];

        rename_service_locals(&mut stmts);

        match &stmts[0] {
            Stat::Local { names, .. } => assert_eq!(names[0], "RunService"),
            other => panic!("expected Local, got {:?}", other),
        }
        match &stmts[1] {
            Stat::ExprStat(Expr::MethodCall { object, .. }) => {
                assert!(matches!(object.as_ref(), Expr::Name(n) if n == "RunService"));
            }
            other => panic!("expected ExprStat(MethodCall), got {:?}", other),
        }
    }

    #[test]
    fn skips_when_class_name_already_used() {
        // `local Players = ...` already exists; don't clobber it.
        let mut stmts = vec![
            Stat::Local {
                names: vec!["Players".to_string()],
                values: vec![Expr::Nil],
            },
            local_service("service1", "Players"),
        ];

        rename_service_locals(&mut stmts);

        match &stmts[1] {
            Stat::Local { names, .. } => assert_eq!(
                names[0], "service1",
                "rename must NOT fire when target name is already bound in scope"
            ),
            other => panic!("expected Local, got {:?}", other),
        }
    }

    #[test]
    fn skips_duplicate_getservice_with_same_class() {
        // First `service1 = GetService("Players")` renames to Players.
        // Second `service5 = GetService("Players")` would collide → skipped.
        let mut stmts = vec![
            local_service("service1", "Players"),
            local_service("service5", "Players"),
        ];

        rename_service_locals(&mut stmts);

        match &stmts[0] {
            Stat::Local { names, .. } => assert_eq!(names[0], "Players"),
            other => panic!("expected Local, got {:?}", other),
        }
        match &stmts[1] {
            Stat::Local { names, .. } => assert_eq!(
                names[0], "service5",
                "second duplicate must keep the old name to avoid collision"
            ),
            other => panic!("expected Local, got {:?}", other),
        }
    }

    #[test]
    fn renames_with_non_game_name_receiver() {
        // Phase C10T: non-`game` Name receivers (e.g. `usersettings`) also
        // accepted. The `service\d*` local-name guard + valid-ident class
        // name filter constrain this to real GetService results.
        let mut stmts = vec![Stat::Local {
            names: vec!["service1".to_string()],
            values: vec![Expr::MethodCall {
                object: Box::new(Expr::Name("usersettings".to_string())),
                method: "GetService".to_string(),
                args: vec![Expr::String("UserGameSettings".to_string())],
            }],
        }];

        rename_service_locals(&mut stmts);

        match &stmts[0] {
            Stat::Local { names, .. } => assert_eq!(names[0], "UserGameSettings"),
            other => panic!("expected Local, got {:?}", other),
        }
    }

    #[test]
    fn renames_with_call_receiver() {
        // Phase C10T: `UserSettings():GetService("UserGameSettings")` - the
        // receiver is a Call expression, not a raw Name.
        let mut stmts = vec![Stat::Local {
            names: vec!["service3".to_string()],
            values: vec![Expr::MethodCall {
                object: Box::new(Expr::Call {
                    func: Box::new(Expr::Name("UserSettings".to_string())),
                    args: vec![],
                }),
                method: "GetService".to_string(),
                args: vec![Expr::String("UserGameSettings".to_string())],
            }],
        }];

        rename_service_locals(&mut stmts);

        match &stmts[0] {
            Stat::Local { names, .. } => assert_eq!(names[0], "UserGameSettings"),
            other => panic!("expected Local, got {:?}", other),
        }
    }

    #[test]
    fn renames_with_field_receiver() {
        // Phase C10T: `game.Parent:GetService("Players")` - Field chain root.
        let mut stmts = vec![Stat::Local {
            names: vec!["service7".to_string()],
            values: vec![Expr::MethodCall {
                object: Box::new(Expr::Field {
                    object: Box::new(Expr::Name("game".to_string())),
                    field: "Parent".to_string(),
                }),
                method: "GetService".to_string(),
                args: vec![Expr::String("Players".to_string())],
            }],
        }];

        rename_service_locals(&mut stmts);

        match &stmts[0] {
            Stat::Local { names, .. } => assert_eq!(names[0], "Players"),
            other => panic!("expected Local, got {:?}", other),
        }
    }

    #[test]
    fn skips_non_plausible_receiver() {
        // Number receiver isn't plausibly a DataModel - don't rename.
        let mut stmts = vec![Stat::Local {
            names: vec!["service1".to_string()],
            values: vec![Expr::MethodCall {
                object: Box::new(Expr::Number(42.0)),
                method: "GetService".to_string(),
                args: vec![Expr::String("Players".to_string())],
            }],
        }];

        rename_service_locals(&mut stmts);

        match &stmts[0] {
            Stat::Local { names, .. } => assert_eq!(names[0], "service1"),
            other => panic!("expected Local, got {:?}", other),
        }
    }

    #[test]
    fn renames_inside_nested_function() {
        let mut stmts = vec![Stat::Local {
            names: vec!["fn1".to_string()],
            values: vec![Expr::Function {
                params: vec![],
                is_vararg: false,
                body: vec![
                    local_service("service3", "TweenService"),
                    Stat::ExprStat(Expr::MethodCall {
                        object: Box::new(Expr::Name("service3".to_string())),
                        method: "Create".to_string(),
                        args: vec![],
                    }),
                ],
            }],
        }];

        rename_service_locals(&mut stmts);

        let body = match &stmts[0] {
            Stat::Local { values, .. } => match &values[0] {
                Expr::Function { body, .. } => body,
                other => panic!("expected Function, got {:?}", other),
            },
            other => panic!("expected Local, got {:?}", other),
        };
        match &body[0] {
            Stat::Local { names, .. } => assert_eq!(names[0], "TweenService"),
            other => panic!("expected Local, got {:?}", other),
        }
        match &body[1] {
            Stat::ExprStat(Expr::MethodCall { object, .. }) => {
                assert!(matches!(object.as_ref(), Expr::Name(n) if n == "TweenService"));
            }
            other => panic!("expected ExprStat, got {:?}", other),
        }
    }
}

/// True when `e` reads a table slot (`t.x`, `t[k]`) anywhere inside it.
/// Can `stmt` change what a table read sees? A plain `name = <no call>`
/// cannot (it only rebinds a variable); field/index stores, calls and
/// nested blocks can. Narrower than `stmt_has_observable_side_effect`,
/// which also counts `style2 = "("` and kept a dead `(...)[i]` copy
/// (1 Nov 2026, exit_guard test).
fn stmt_may_write_table_memory(stmt: &Stat) -> bool {
    match stmt {
        Stat::Assign { targets, values } => {
            targets.iter().any(|t| !matches!(t, Expr::Name(_)))
                || values.iter().any(super::expr_contains_call)
        }
        other => stmt_has_observable_side_effect(other),
    }
}

fn expr_reads_table_memory(e: &Expr) -> bool {
    match e {
        Expr::Field { .. } | Expr::Index { .. } => true,
        Expr::BinOp { left, right, .. } => {
            expr_reads_table_memory(left) || expr_reads_table_memory(right)
        }
        Expr::UnOp { operand, .. } => expr_reads_table_memory(operand),
        Expr::Paren(inner) => expr_reads_table_memory(inner),
        Expr::Ternary {
            cond,
            then_expr,
            else_expr,
        } => {
            expr_reads_table_memory(cond)
                || expr_reads_table_memory(then_expr)
                || expr_reads_table_memory(else_expr)
        }
        _ => false,
    }
}

#[cfg(test)]
mod p3c3_inline_prefilter_tests {
    //! p3c3 (17 Dec 2026): `inline_single_use_temps_scoped` skips a statement
    //! whose string bloom misses the candidate name. These pin that the bloom
    //! covers every string position, that the pass still decides the same
    //! way around skipped statements, and that a flat block scales.
    use super::*;
    use crate::ast::{BinOp, Expr, Stat, TableField, UnOp};

    fn n(s: &str) -> Expr {
        Expr::Name(s.to_string())
    }
    fn call(f: &str, args: Vec<Expr>) -> Expr {
        Expr::Call {
            func: Box::new(n(f)),
            args,
        }
    }
    fn local(name: &str, v: Expr) -> Stat {
        Stat::Local {
            names: vec![name.to_string()],
            values: vec![v],
        }
    }
    fn assign(name: &str, v: Expr) -> Stat {
        Stat::Assign {
            targets: vec![n(name)],
            values: vec![v],
        }
    }

    /// One statement per Stat variant (and every Expr / TableField variant
    /// inside them), each string distinct, so a missed position shows up.
    fn every_shape() -> Vec<(Stat, Vec<&'static str>)> {
        let func = |p: &'static str, body: Vec<Stat>| Expr::Function {
            params: vec![p.to_string()],
            is_vararg: true,
            body,
        };
        vec![
            (local("s_local", n("s_lval")), vec!["s_local", "s_lval"]),
            (
                Stat::Assign {
                    targets: vec![Expr::Index {
                        object: Box::new(n("s_iobj")),
                        key: Box::new(Expr::String("s_ikey".into())),
                    }],
                    values: vec![Expr::BinOp {
                        left: Box::new(n("s_bl")),
                        op: BinOp::Add,
                        right: Box::new(Expr::UnOp {
                            op: UnOp::Negate,
                            operand: Box::new(n("s_un")),
                        }),
                    }],
                },
                vec!["s_iobj", "s_ikey", "s_bl", "s_un"],
            ),
            (
                Stat::If {
                    condition: n("s_cond"),
                    then_body: vec![Stat::ExprStat(call("s_then", vec![]))],
                    elseif_clauses: vec![(n("s_eic"), vec![Stat::Return { values: vec![n("s_eib")] }])],
                    else_body: Some(vec![Stat::Break, Stat::Continue, Stat::Comment("s_comment".into())]),
                },
                vec!["s_cond", "s_then", "s_eic", "s_eib", "s_comment"],
            ),
            (
                Stat::While {
                    condition: Expr::Paren(Box::new(n("s_wc"))),
                    body: vec![Stat::DoBlock { body: vec![assign("s_wb", Expr::Nil)] }],
                },
                vec!["s_wc", "s_wb"],
            ),
            (
                Stat::Repeat {
                    body: vec![assign("s_rb", Expr::Varargs)],
                    condition: n("s_rc"),
                },
                vec!["s_rb", "s_rc"],
            ),
            (
                Stat::NumericFor {
                    var: "s_nv".into(),
                    start: n("s_ns"),
                    stop: n("s_ne"),
                    step: Some(n("s_nst")),
                    body: vec![assign("s_nb", Expr::Number(1.0))],
                },
                vec!["s_nv", "s_ns", "s_ne", "s_nst", "s_nb"],
            ),
            (
                Stat::GenericFor {
                    vars: vec!["s_gk".into(), "s_gv".into()],
                    iterators: vec![n("s_git")],
                    body: vec![assign("s_gb", Expr::Bool(true))],
                },
                vec!["s_gk", "s_gv", "s_git", "s_gb"],
            ),
            (
                Stat::LocalFunction {
                    name: "s_lf".into(),
                    func: func("s_lfp", vec![assign("s_lfw", Expr::Vector(1.0, 2.0, 3.0))]),
                },
                vec!["s_lf", "s_lfp", "s_lfw"],
            ),
            (
                Stat::MethodFunction {
                    receiver: Expr::Field {
                        object: Box::new(n("s_mro")),
                        field: "s_mrf".into(),
                    },
                    method: "s_mm".into(),
                    is_method: true,
                    func: func("s_mp", vec![]),
                },
                vec!["s_mro", "s_mrf", "s_mm", "s_mp"],
            ),
            (
                Stat::ExprStat(Expr::MethodCall {
                    object: Box::new(n("s_mco")),
                    method: "s_mcm".into(),
                    args: vec![
                        Expr::Table {
                            fields: vec![
                                TableField::Sequential(n("s_tseq")),
                                TableField::Named("s_tnk".into(), n("s_tnv")),
                                TableField::Indexed(n("s_tik"), n("s_tiv")),
                            ],
                        },
                        Expr::Ternary {
                            cond: Box::new(n("s_tc")),
                            then_expr: Box::new(n("s_tt")),
                            else_expr: Box::new(func("s_tfp", vec![local("s_tfl", n("s_tfv"))])),
                        },
                    ],
                }),
                vec![
                    "s_mco", "s_mcm", "s_tseq", "s_tnk", "s_tnv", "s_tik", "s_tiv", "s_tc", "s_tt",
                    "s_tfp", "s_tfl", "s_tfv",
                ],
            ),
        ]
    }

    #[test]
    fn string_bloom_covers_every_string_position() {
        for (stat, strings) in every_shape() {
            let b = stat_string_bloom(&stat);
            for s in strings {
                let q = name_bloom(s);
                assert_eq!(b & q, q, "bloom of {stat:?} misses {s:?}");
            }
        }
    }

    #[test]
    fn inline_decides_the_same_around_skipped_statements() {
        // A pure temp read once, far below, past statements that never
        // mention it: still inlined.
        let mut stmts = vec![local("x", Expr::Number(7.0))];
        for i in 0..300 {
            stmts.push(assign(&format!("y{i}"), Expr::Number(i as f64)));
        }
        stmts.push(Stat::ExprStat(call("print", vec![n("x")])));
        inline_single_use_temps(&mut stmts);
        assert_eq!(stmts.len(), 301);
        match stmts.last() {
            Some(Stat::ExprStat(Expr::Call { args, .. })) => {
                assert!(matches!(args.as_slice(), [Expr::Number(v)] if *v == 7.0), "{args:?}")
            }
            other => panic!("{other:?}"),
        }

        // The same temp, but a closure far below writes it: the closure
        // statement mentions `c`, the bloom must let it through, and the
        // capture guard must keep the declaration.
        let mut stmts = vec![local("c", Expr::Number(0.0))];
        for i in 0..300 {
            stmts.push(assign(&format!("z{i}"), Expr::Number(i as f64)));
        }
        stmts.push(local(
            "fn1",
            Expr::Function {
                params: vec![],
                is_vararg: false,
                body: vec![assign("c", Expr::Number(1.0))],
            },
        ));
        stmts.push(Stat::ExprStat(call("spawn", vec![n("fn1")])));
        stmts.push(Stat::ExprStat(call("print", vec![n("c")])));
        inline_single_use_temps(&mut stmts);
        assert!(
            matches!(&stmts[0], Stat::Local { names, .. } if names[0] == "c"),
            "captured local must stay declared: {:?}",
            stmts[0]
        );
        assert!(matches!(
            stmts.last(),
            Some(Stat::ExprStat(Expr::Call { args, .. })) if matches!(args.as_slice(), [Expr::Name(v)] if v == "c")
        ));
    }

    #[test]
    fn flat_block_of_thousands_of_writes_scales() {
        // svc_121_00915 shape: `v7 = "k"; v8 = i; pcall(function() ... v7 ... v8 ... end)`
        // x 2000 in one block. Every `v7 = ..` is a candidate whose name is
        // only read inside closures, so the old pass scanned the whole block
        // per candidate (and built a `nested_after` copy per statement).
        let mut stmts = vec![Stat::Local {
            names: vec!["v7".into(), "v8".into()],
            values: vec![],
        }];
        for i in 0..2000 {
            stmts.push(assign("v7", Expr::String(format!("k{i}"))));
            stmts.push(assign("v8", Expr::Number(i as f64)));
            stmts.push(Stat::ExprStat(call(
                "pcall",
                vec![Expr::Function {
                    params: vec![],
                    is_vararg: false,
                    body: vec![Stat::ExprStat(call("use", vec![n("v7"), n("v8")]))],
                }],
            )));
        }
        let before = stmts.len();
        let t = std::time::Instant::now();
        inline_single_use_temps(&mut stmts);
        assert!(t.elapsed().as_secs_f64() < 20.0, "took {:?}", t.elapsed());
        // Closure-read writes are not single-use reads at this level: kept.
        assert_eq!(stmts.len(), before);
    }
}

/// p5_w11 (d): `X = <pure read>; X = <chain rooted at X>` -> one statement.
///
/// A join register written by consecutive field reads and a call prints as
///
///     OriginCFrame3 = OuwmitUtility
///     OriginCFrame3 = OriginCFrame3.OriginCFrame
///     OriginCFrame3 = OriginCFrame3(self2)
///
/// which is `OriginCFrame3 = OuwmitUtility.OriginCFrame(self2)`.
///
/// Order is preserved: the substituted read is evaluated where the first
/// statement evaluated it, ahead of everything else in the second value, because
/// the register may only be the LEFTMOST operand (a field/index base, a call's
/// function, a method receiver) and may not be read anywhere else in it. The
/// first value must be a plain read (names, field and index chains), never a
/// call: a call's effect is owned by `collapse_method_chains`.
///
/// A name some closure in the body refers to, or one this proto stores to an
/// upvalue, is skipped: the intermediate store (`X = A.f` just before the call
/// `X(..)`) is observable from the callee, so it must stay (same protected set
/// as dead-store elimination).
pub(super) fn fold_pure_read_chains(
    stmts: &mut Vec<Stat>,
    stored_upvalues: Option<&std::collections::HashSet<String>>,
) {
    if std::env::var_os("LUAU_NO_PURE_READ_CHAIN_FOLD").is_some() {
        return;
    }
    let mut protected = super::upvalue_live::closure_free_names(stmts);
    if let Some(names) = stored_upvalues {
        protected.extend(names.iter().cloned());
    }
    fold_pure_read_chains_in(stmts, &protected);
}

fn fold_pure_read_chains_in(
    stmts: &mut Vec<Stat>,
    protected: &std::collections::HashSet<String>,
) {
    for stmt in stmts.iter_mut() {
        match stmt {
            Stat::If {
                then_body,
                elseif_clauses,
                else_body,
                ..
            } => {
                fold_pure_read_chains_in(then_body, protected);
                for (_, body) in elseif_clauses.iter_mut() {
                    fold_pure_read_chains_in(body, protected);
                }
                if let Some(eb) = else_body {
                    fold_pure_read_chains_in(eb, protected);
                }
            }
            Stat::While { body, .. }
            | Stat::Repeat { body, .. }
            | Stat::NumericFor { body, .. }
            | Stat::GenericFor { body, .. }
            | Stat::DoBlock { body } => fold_pure_read_chains_in(body, protected),
            _ => {}
        }
    }
    let mut i = 0;
    while i + 1 < stmts.len() {
        let target = match &stmts[i] {
            Stat::Local { names, values } if names.len() == 1 && values.len() == 1 => {
                Some((names[0].clone(), values[0].clone()))
            }
            Stat::Assign { targets, values } if targets.len() == 1 && values.len() == 1 => {
                match &targets[0] {
                    Expr::Name(n) => Some((n.clone(), values[0].clone())),
                    _ => None,
                }
            }
            _ => None,
        };
        let folded = target.and_then(|(name, first)| {
            if protected.contains(&name) || !is_plain_read(&first) {
                return None;
            }
            let Stat::Assign { targets, values } = &stmts[i + 1] else {
                return None;
            };
            if targets.len() != 1 || values.len() != 1 {
                return None;
            }
            if !matches!(&targets[0], Expr::Name(n) if *n == name) {
                return None;
            }
            subst_leftmost_root(&values[0], &name, &first)
        });
        match folded {
            Some(new_value) => {
                match &mut stmts[i] {
                    Stat::Local { values, .. } | Stat::Assign { values, .. } => {
                        values[0] = new_value;
                    }
                    _ => unreachable!("matched as a single-value local/assign above"),
                }
                stmts.remove(i + 1);
                // The new statement may chain with the next one.
            }
            None => i += 1,
        }
    }
}

/// Names and field / constant-key index chains over them: no call, no
/// arithmetic (which would need parentheses in a base position).
fn is_plain_read(e: &Expr) -> bool {
    match e {
        Expr::Name(_) => true,
        Expr::Field { object, .. } => is_plain_read(object),
        Expr::Index { object, key } => {
            is_plain_read(object)
                && matches!(**key, Expr::Name(_) | Expr::String(_) | Expr::Number(_))
        }
        _ => false,
    }
}

/// Replace the leftmost root `Name(x)` of `e` by `repl`, only when `x` is read
/// exactly there and nowhere else in `e`.
fn subst_leftmost_root(e: &Expr, x: &str, repl: &Expr) -> Option<Expr> {
    let refs = |other: &Expr| expr_references_name(other, x);
    match e {
        Expr::Name(n) if n == x => Some(repl.clone()),
        Expr::Field { object, field } => Some(Expr::Field {
            object: Box::new(subst_leftmost_root(object, x, repl)?),
            field: field.clone(),
        }),
        Expr::Index { object, key } if !refs(key) => Some(Expr::Index {
            object: Box::new(subst_leftmost_root(object, x, repl)?),
            key: key.clone(),
        }),
        Expr::Call { func, args } if !args.iter().any(refs) => Some(Expr::Call {
            func: Box::new(subst_leftmost_root(func, x, repl)?),
            args: args.clone(),
        }),
        Expr::MethodCall {
            object,
            method,
            args,
        } if !args.iter().any(refs) => Some(Expr::MethodCall {
            object: Box::new(subst_leftmost_root(object, x, repl)?),
            method: method.clone(),
            args: args.clone(),
        }),
        _ => None,
    }
}
