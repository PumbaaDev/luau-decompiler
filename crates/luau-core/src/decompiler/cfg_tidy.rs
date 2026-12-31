// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 PumbaaDev - https://github.com/PumbaaDev/luau-decompiler

//! p5_w9: control-flow tidying that only removes noise.
//!
//! 1. Nested single-statement ifs: `if a then if b then X end end` becomes
//!    `if a and b then X end`. Exact: `a` is evaluated once and `b` only when
//!    `a` is truthy, in both forms, and `X` runs under the same two truths.
//!    Only when NEITHER `if` has an `elseif`/`else` and the outer body holds
//!    exactly the inner `if` (no comment, no other statement).
//! 2. Empty ifs: `if c then end` is dropped when `c` can have no effect: a
//!    literal, a name, `not`/`and`/`or` over those, or `==`/`~=` of those with a
//!    literal (no `__eq` can run when one side is not a table). Field reads,
//!    calls and `<` compares can run metamethods or raise, so those stay.
//! 3. Dead trivial tail: after `do ... return end` nothing can run, so a
//!    trailing bare `return` (or `do return end`) is dropped. That leaves the
//!    `do` last in its block, where `flatten_free_do_blocks` removes it. Dead
//!    code that holds any call or value is never touched.

use super::local_pressure::{expr_children_mut, stat_blocks_mut, stat_exprs_mut};
use crate::ast::{BinOp, Expr, Stat, UnOp};

/// Tidy a whole function body (closures included).
pub fn tidy_control_flow(stmts: &mut Vec<Stat>) {
    tidy_block(stmts);
}

fn tidy_block(stmts: &mut Vec<Stat>) {
    // Inner blocks first: a chain collapses from the inside out, and an `if`
    // whose body was emptied by an inner drop is seen as empty.
    for s in stmts.iter_mut() {
        stat_blocks_mut(s, &mut |b| tidy_block(b));
        stat_exprs_mut(s, &mut |e| tidy_in_expr(e));
    }
    trim_dead_tail(stmts);
    let old = std::mem::take(stmts);
    stmts.extend(old.into_iter().filter_map(simplify_if));
}

fn tidy_in_expr(e: &mut Expr) {
    if let Expr::Function { body, .. } = e {
        tidy_block(body);
        return;
    }
    expr_children_mut(e, &mut |c| tidy_in_expr(c));
}

/// `None` = drop the statement. Only a plain `if` (no `elseif`, no `else`) is
/// ever touched.
fn simplify_if(s: Stat) -> Option<Stat> {
    let Stat::If {
        condition,
        mut then_body,
        elseif_clauses,
        else_body,
    } = s
    else {
        return Some(s);
    };
    if !elseif_clauses.is_empty() || else_body.is_some() {
        return Some(Stat::If {
            condition,
            then_body,
            elseif_clauses,
            else_body,
        });
    }
    if then_body.is_empty() && is_effect_free(&condition) {
        return None;
    }
    let inner_is_plain_if = matches!(
        then_body.as_slice(),
        [Stat::If { elseif_clauses, else_body: None, .. }] if elseif_clauses.is_empty()
    );
    if !inner_is_plain_if {
        return Some(if_only(condition, then_body));
    }
    let Some(Stat::If {
        condition: inner_cond,
        then_body: inner_body,
        ..
    }) = then_body.pop()
    else {
        unreachable!("inner_is_plain_if checked a single plain `if`");
    };
    Some(if_only(and_join(condition, inner_cond), inner_body))
}

fn if_only(condition: Expr, then_body: Vec<Stat>) -> Stat {
    Stat::If {
        condition,
        then_body,
        elseif_clauses: vec![],
        else_body: None,
    }
}

/// `left and right`, with a right-nested `and` re-associated so the chain
/// prints flat (`a and b and c`, not `a and (b and c)`). `and` is associative
/// and both groupings evaluate the operands in the same order and stop at the
/// same first falsy one.
fn and_join(left: Expr, right: Expr) -> Expr {
    match right {
        Expr::BinOp {
            left: rl,
            op: BinOp::And,
            right: rr,
        } => and_join(and_join(left, *rl), *rr),
        r => Expr::BinOp {
            left: Box::new(left),
            op: BinOp::And,
            right: Box::new(r),
        },
    }
}

fn is_literal(e: &Expr) -> bool {
    matches!(
        e,
        Expr::Nil | Expr::Bool(_) | Expr::Number(_) | Expr::String(_)
    )
}

/// True when evaluating `e` cannot run user code or raise, so dropping an
/// `if e then end` cannot change behaviour.
fn is_effect_free(e: &Expr) -> bool {
    match e {
        Expr::Nil | Expr::Bool(_) | Expr::Number(_) | Expr::String(_) | Expr::Name(_) => true,
        Expr::Paren(inner) => is_effect_free(inner),
        Expr::UnOp {
            op: UnOp::Not,
            operand,
        } => is_effect_free(operand),
        Expr::BinOp { left, op, right } => match op {
            BinOp::And | BinOp::Or => is_effect_free(left) && is_effect_free(right),
            // `__eq` only runs when both sides are tables/userdata: a literal
            // on either side rules that out.
            BinOp::Eq | BinOp::NotEq => {
                is_effect_free(left)
                    && is_effect_free(right)
                    && (is_literal(left) || is_literal(right))
            }
            _ => false,
        },
        _ => false,
    }
}

/// A statement that does nothing and holds no value or call.
fn is_trivial_dead(s: &Stat) -> bool {
    match s {
        Stat::Return { values } => values.is_empty(),
        Stat::Break | Stat::Continue => true,
        Stat::DoBlock { body } => body.iter().all(is_trivial_dead),
        _ => false,
    }
}

/// No path through `s` reaches the next statement of its block: a bare
/// `return`/`break`/`continue` (the emitter prints one that is not last as
/// `do ... end`) or a `do ... return end`.
fn ends_every_path(s: &Stat) -> bool {
    match s {
        Stat::Return { .. } | Stat::Break | Stat::Continue => true,
        Stat::DoBlock { body } => matches!(body.last(), Some(Stat::Return { .. })),
        _ => false,
    }
}

fn trim_dead_tail(stmts: &mut Vec<Stat>) {
    let Some(k) = stmts.iter().position(ends_every_path) else {
        return;
    };
    if k + 1 < stmts.len() && stmts[k + 1..].iter().all(is_trivial_dead) {
        stmts.truncate(k + 1);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::decompiler::emit::emit_block;

    fn name(n: &str) -> Expr {
        Expr::Name(n.to_string())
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
    fn bin(l: Expr, op: BinOp, r: Expr) -> Expr {
        Expr::BinOp {
            left: Box::new(l),
            op,
            right: Box::new(r),
        }
    }
    fn if_then(c: Expr, body: Vec<Stat>) -> Stat {
        Stat::If {
            condition: c,
            then_body: body,
            elseif_clauses: vec![],
            else_body: None,
        }
    }
    fn text(stmts: &[Stat]) -> String {
        let mut s = String::new();
        emit_block(&mut s, stmts, 0);
        s
    }
    fn run(mut stmts: Vec<Stat>) -> String {
        tidy_control_flow(&mut stmts);
        crate::decompiler::readability::flatten_free_do_blocks(&mut stmts);
        text(&stmts)
    }

    // ---- nested single if ---------------------------------------------------

    #[test]
    fn nested_single_if_becomes_one_and_condition() {
        let t = run(vec![if_then(
            name("a"),
            vec![if_then(name("b"), vec![stat_call("x")])],
        )]);
        assert_eq!(t, "if a and b then\n    x()\nend\n", "got:\n{t}");
    }

    #[test]
    fn three_deep_chain_is_flat_and_without_parens() {
        let t = run(vec![if_then(
            name("a"),
            vec![if_then(
                name("b"),
                vec![if_then(name("c"), vec![stat_call("x")])],
            )],
        )]);
        assert_eq!(t, "if a and b and c then\n    x()\nend\n", "got:\n{t}");
    }

    #[test]
    fn or_operand_keeps_its_parens_when_merged() {
        let t = run(vec![if_then(
            bin(name("a"), BinOp::Or, name("b")),
            vec![if_then(name("c"), vec![stat_call("x")])],
        )]);
        assert_eq!(t, "if (a or b) and c then\n    x()\nend\n", "got:\n{t}");
    }

    #[test]
    fn nested_if_is_kept_when_either_side_has_else_or_a_sibling() {
        let mut with_else = if_then(name("b"), vec![stat_call("x")]);
        if let Stat::If { else_body, .. } = &mut with_else {
            *else_body = Some(vec![stat_call("y")]);
        }
        let t = run(vec![if_then(name("a"), vec![with_else])]);
        assert_eq!(t.matches("if ").count(), 2, "inner else blocks merge:\n{t}");

        let t = run(vec![if_then(
            name("a"),
            vec![
                if_then(name("b"), vec![stat_call("x")]),
                stat_call("sibling"),
            ],
        )]);
        assert_eq!(t.matches("if ").count(), 2, "sibling blocks merge:\n{t}");

        let mut outer = if_then(name("a"), vec![if_then(name("b"), vec![stat_call("x")])]);
        if let Stat::If { else_body, .. } = &mut outer {
            *else_body = Some(vec![stat_call("y")]);
        }
        let t = run(vec![outer]);
        assert_eq!(t.matches("if ").count(), 2, "outer else blocks merge:\n{t}");
    }

    #[test]
    fn nested_if_inside_a_closure_is_merged() {
        let func = Expr::Function {
            params: vec![],
            is_vararg: false,
            body: vec![if_then(
                name("a"),
                vec![if_then(name("b"), vec![stat_call("x")])],
            )],
        };
        let t = run(vec![Stat::Local {
            names: vec!["f".to_string()],
            values: vec![func],
        }]);
        assert!(t.contains("if a and b then"), "got:\n{t}");
    }

    // ---- empty if -----------------------------------------------------------

    #[test]
    fn empty_if_with_a_pure_condition_is_dropped() {
        let t = run(vec![
            stat_call("before"),
            if_then(name("arg2"), vec![]),
            stat_call("after"),
        ]);
        assert_eq!(t, "before()\nafter()\n", "got:\n{t}");
    }

    #[test]
    fn empty_if_with_an_effectful_condition_stays() {
        let t = run(vec![if_then(call("probe"), vec![])]);
        assert!(t.contains("probe()"), "call in the condition lost:\n{t}");
        let field = Expr::Field {
            object: Box::new(name("a")),
            field: "b".to_string(),
        };
        let t = run(vec![if_then(field, vec![])]);
        assert!(
            t.contains("a.b"),
            "field read (may raise/__index) lost:\n{t}"
        );
        let lt = bin(name("a"), BinOp::LT, name("b"));
        let t = run(vec![if_then(lt, vec![])]);
        assert!(t.contains("a < b"), "`<` (may run __lt) lost:\n{t}");
    }

    #[test]
    fn empty_if_with_else_or_elseif_stays() {
        let mut s = if_then(name("c"), vec![]);
        if let Stat::If { else_body, .. } = &mut s {
            *else_body = Some(vec![stat_call("y")]);
        }
        let t = run(vec![s]);
        assert!(t.contains("y()") && t.contains("if c"), "got:\n{t}");
    }

    #[test]
    fn nested_empty_ifs_collapse_bottom_up() {
        let t = run(vec![
            if_then(name("a"), vec![if_then(name("b"), vec![])]),
            stat_call("after"),
        ]);
        assert_eq!(t, "after()\n", "got:\n{t}");
    }

    #[test]
    fn pure_equality_with_a_literal_counts_as_pure() {
        let eq = bin(name("kind"), BinOp::Eq, Expr::String("x".to_string()));
        let t = run(vec![if_then(eq, vec![]), stat_call("after")]);
        assert_eq!(t, "after()\n", "got:\n{t}");
    }

    // ---- do-wrapped dead return --------------------------------------------

    #[test]
    fn dead_bare_return_after_do_return_lets_the_do_flatten() {
        let ret = Stat::Return { values: vec![] };
        let t = run(vec![
            stat_call("work"),
            Stat::DoBlock {
                body: vec![ret.clone()],
            },
            ret,
        ]);
        assert_eq!(t, "work()\nreturn\n", "got:\n{t}");
    }

    /// The emitter prints a mid-block terminator as `do return end`; the AST
    /// holds a bare `Return` followed by a dead bare `return`.
    #[test]
    fn mid_block_return_followed_by_a_dead_bare_return_prints_without_do() {
        let ret = Stat::Return { values: vec![] };
        let t = run(vec![stat_call("work"), ret.clone(), ret]);
        assert_eq!(t, "work()\nreturn\n", "got:\n{t}");
    }

    #[test]
    fn mid_block_break_followed_by_dead_trivial_stats_prints_without_do() {
        let ret = Stat::Return { values: vec![] };
        let body = vec![if_then(name("c"), vec![Stat::Break, ret, Stat::Continue])];
        let t = run(vec![Stat::While {
            condition: name("go"),
            body,
        }]);
        assert!(!t.lines().any(|l| l.trim() == "do"), "got:\n{t}");
        assert!(
            t.contains("break\n") && !t.contains("return") && !t.contains("continue"),
            "got:\n{t}"
        );
    }

    #[test]
    fn dead_code_that_holds_a_call_is_never_dropped() {
        let ret = Stat::Return { values: vec![] };
        let t = run(vec![
            Stat::DoBlock {
                body: vec![ret.clone()],
            },
            stat_call("deadButCounted"),
        ]);
        assert!(t.contains("deadButCounted()"), "got:\n{t}");
        let retv = Stat::Return {
            values: vec![call("finish")],
        };
        let t = run(vec![Stat::DoBlock { body: vec![ret] }, retv]);
        assert!(t.contains("finish()"), "got:\n{t}");
    }
}
