// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 PumbaaDev - https://github.com/PumbaaDev/luau-decompiler

//! p11_w28: declare a hoisted forward declaration where it is first needed.
//!
//! `free_var_decls` (and the lifter's own merges) leave a block-top
//! `local a, b, c` for names whose real declaration was lost. In a big file the
//! variables then sit hundreds of lines above the one block that uses them:
//!
//! ```luau
//! local value4                      -- line 8
//! ...
//!     value4 = typeof(Default)      -- line 18472, the only block that mentions it
//!     Type = value4
//! ```
//!
//! A name is moved when ALL hold:
//!  * its `local` has no value, the name is declared exactly once in the whole
//!    tree (no shadowing, parameter or loop variable of the same name), and
//!    every mention lies after the declaration in the same block;
//!  * the sink target is the LOWEST block that holds every mention;
//!  * there, the first mention is a direct `name = <expr>` statement whose
//!    `<expr>` does not read `name` (it becomes `local name = <expr>`), or the
//!    path from the declaration to that block crosses no loop and no function
//!    body (so the block runs at most once per run of the declaring scope and a
//!    plain `local name` placed right before the first mention is nil in the
//!    same places the old one was);
//!  * crossing a loop or function body is allowed only for the first form and
//!    only when no nested closure mentions the name: otherwise two closures
//!    created by two runs of the block would stop sharing one variable.
//!
//! Anything else stays hoisted. `LUAU_NO_P11_POLISH` / `LUAU_NO_DECL_SINK`
//! turn the pass off.

use super::free_var_decls::{count_name_expr, count_name_stat, count_name_stats, function_blocks};
use super::local_pressure::{
    census_block, expr_children_mut, stat_blocks_mut, stat_exprs_mut, Census,
};
use crate::ast::{Expr, Stat};

/// Entry point. Returns how many names were moved.
pub fn sink_hoisted_decls(stmts: &mut Vec<Stat>) -> usize {
    if std::env::var_os("LUAU_NO_P11_POLISH").is_some()
        || std::env::var_os("LUAU_NO_DECL_SINK").is_some()
    {
        return 0;
    }
    sink_hoisted_decls_impl(stmts)
}

pub(super) fn sink_hoisted_decls_impl(stmts: &mut Vec<Stat>) -> usize {
    let mut c = Census::default();
    census_block(stmts, &mut c, false);
    let mut moved = 0;
    sink_block(stmts, &c, &mut moved);
    moved
}

fn sink_block(block: &mut Vec<Stat>, c: &Census, moved: &mut usize) {
    let mut d = 0;
    let mut sunk: Vec<String> = Vec::new();
    while d < block.len() {
        let names = match &block[d] {
            Stat::Local { names, values } if values.is_empty() && !names.is_empty() => {
                names.clone()
            }
            _ => {
                d += 1;
                continue;
            }
        };
        let mut keep = Vec::with_capacity(names.len());
        for name in names {
            let total = count_name_stats(&block[d + 1..], &name);
            let sinkable = total > 0
                && c.decls.get(&name) == Some(&1)
                && c.uses.get(&name) == Some(&total);
            // A name sinks once: after remove(d) the inserted decl shifts into
            // d and would sink again, forever, when several decls share a
            // first mention.
            if !sunk.contains(&name) && sinkable && sink_in(block, d + 1, &name, total, false, true) {
                sunk.push(name.clone());
                *moved += 1;
            } else {
                keep.push(name);
            }
        }
        if keep.is_empty() {
            block.remove(d);
        } else {
            if let Stat::Local { names, .. } = &mut block[d] {
                *names = keep;
            }
            d += 1;
        }
    }
    for s in block.iter_mut() {
        stat_blocks_mut(s, &mut |b| sink_block(b, c, moved));
        stat_exprs_mut(s, &mut |e| sink_in_expr(e, c, moved));
    }
}

fn sink_in_expr(e: &mut Expr, c: &Census, moved: &mut usize) {
    if let Expr::Function { body, .. } = e {
        sink_block(body, c, moved);
        return;
    }
    expr_children_mut(e, &mut |ch| sink_in_expr(ch, c, moved));
}

/// Sink `name` into `block[start..]`, which holds all `total` mentions.
/// `multi`: the block may run more than once per run of the declaring scope.
fn sink_in(
    block: &mut Vec<Stat>,
    start: usize,
    name: &str,
    total: usize,
    multi: bool,
    declaring_block: bool,
) -> bool {
    let holders: Vec<usize> = (start..block.len())
        .filter(|&i| count_name_stat(&block[i], name) > 0)
        .collect();
    let Some(&first) = holders.first() else {
        return false;
    };
    // One statement holds everything: try the block inside it first.
    if holders.len() == 1 && descend(&mut block[first], name, total, multi) {
        return true;
    }
    // Form 1: the first mention is `name = <expr>`; it becomes the declaration.
    if is_plain_assign(&block[first], name) {
        let closure = block[first..]
            .iter_mut()
            .any(|s| closure_mentions_stat(s, name));
        if !multi || !closure {
            // Crossing a loop/function boundary (`multi`), a write-only name
            // stays hoisted: converting it would make a fresh local inside
            // the block, but the assign writes a shared outer variable (a
            // SETUPVAL back into a captured upvalue). Convert only when the
            // name is mentioned again later in this block.
            if multi && !block[first + 1..].iter().any(|s| count_name_stat(s, name) > 0) {
                return false;
            }
            if let Stat::Assign { values, .. } = &block[first] {
                block[first] = Stat::Local {
                    names: vec![name.to_string()],
                    values: values.clone(),
                };
            }
            return true;
        }
        return false;
    }
    // Form 2: a plain `local name` right before the first mention. Pointless
    // when it would land exactly where the declaration already is.
    if !multi && !(declaring_block && first == start) {
        block.insert(
            first,
            Stat::Local {
                names: vec![name.to_string()],
                values: Vec::new(),
            },
        );
        return true;
    }
    false
}

/// Try each block directly under `stat` that holds every mention.
fn descend(stat: &mut Stat, name: &str, total: usize, multi: bool) -> bool {
    let blocks: Vec<(&mut Vec<Stat>, bool)> = match stat {
        Stat::If {
            then_body,
            elseif_clauses,
            else_body,
            ..
        } => {
            let mut v: Vec<(&mut Vec<Stat>, bool)> = vec![(then_body, false)];
            v.extend(elseif_clauses.iter_mut().map(|(_, b)| (b, false)));
            if let Some(b) = else_body {
                v.push((b, false));
            }
            v
        }
        Stat::While { body, .. }
        | Stat::Repeat { body, .. }
        | Stat::NumericFor { body, .. }
        | Stat::GenericFor { body, .. } => vec![(body, true)],
        Stat::DoBlock { body } => vec![(body, false)],
        Stat::LocalFunction { func, .. } | Stat::MethodFunction { func, .. } => {
            function_blocks(func).into_iter().map(|b| (b, true)).collect()
        }
        Stat::Local { values, .. } | Stat::Assign { values, .. } | Stat::Return { values } => {
            values
                .iter_mut()
                .flat_map(function_blocks)
                .map(|b| (b, true))
                .collect()
        }
        Stat::ExprStat(e) => function_blocks(e).into_iter().map(|b| (b, true)).collect(),
        Stat::Break | Stat::Continue | Stat::Comment(_) => Vec::new(),
    };
    for (b, crosses) in blocks {
        if count_name_stats(b, name) == total
            && sink_in(b, 0, name, total, multi || crosses, false)
        {
            return true;
        }
    }
    false
}

/// `name = <expr>` with a single target and value, `<expr>` not reading `name`.
fn is_plain_assign(s: &Stat, name: &str) -> bool {
    matches!(
        s,
        Stat::Assign { targets, values }
            if targets.len() == 1
                && values.len() == 1
                && matches!(&targets[0], Expr::Name(n) if n == name)
                && count_name_expr(&values[0], name) == 0
    )
}

fn closure_mentions_stat(s: &mut Stat, name: &str) -> bool {
    let mut hit = false;
    stat_exprs_mut(s, &mut |e| hit |= closure_mentions_expr(e, name));
    stat_blocks_mut(s, &mut |b| {
        hit |= b.iter_mut().any(|x| closure_mentions_stat(x, name));
    });
    hit
}

fn closure_mentions_expr(e: &mut Expr, name: &str) -> bool {
    if let Expr::Function { body, .. } = e {
        return count_name_stats(body, name) > 0;
    }
    let mut hit = false;
    expr_children_mut(e, &mut |ch| hit |= closure_mentions_expr(ch, name));
    hit
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::decompiler::emit::emit_block;

    fn name(n: &str) -> Expr {
        Expr::Name(n.to_string())
    }
    fn call(f: &str, args: Vec<Expr>) -> Stat {
        Stat::ExprStat(Expr::Call {
            func: Box::new(name(f)),
            args,
        })
    }
    fn decl(names: &[&str]) -> Stat {
        Stat::Local {
            names: names.iter().map(|s| s.to_string()).collect(),
            values: Vec::new(),
        }
    }
    fn set(n: &str, v: Expr) -> Stat {
        Stat::Assign {
            targets: vec![name(n)],
            values: vec![v],
        }
    }
    fn if_(cond: &str, body: Vec<Stat>) -> Stat {
        Stat::If {
            condition: name(cond),
            then_body: body,
            elseif_clauses: Vec::new(),
            else_body: None,
        }
    }
    fn render(stmts: &[Stat]) -> String {
        let mut out = String::new();
        emit_block(&mut out, stmts, 0);
        out
    }
    fn closure_using(n: &str) -> Expr {
        Expr::Function {
            params: vec![],
            is_vararg: false,
            body: vec![Stat::Return {
                values: vec![name(n)],
            }],
        }
    }

    #[test]
    fn p11_decl_moves_to_its_first_assignment_in_the_same_block() {
        let mut stmts = vec![
            decl(&["a", "b"]),
            call("setup", vec![]),
            set("a", Expr::Number(1.0)),
            call("use", vec![name("a")]),
            call("keep", vec![name("b")]),
        ];
        // `b` is only read: it moves to just before its first mention.
        assert_eq!(sink_hoisted_decls(&mut stmts), 2);
        let out = render(&stmts);
        assert!(out.contains("local a = 1"), "{out}");
        assert!(out.starts_with("setup()"), "{out}");
        assert!(out.contains("local b\nkeep(b)"), "{out}");
    }

    #[test]
    fn p11_decl_sinks_into_the_one_block_that_uses_it() {
        let mut stmts = vec![
            decl(&["v"]),
            call("setup", vec![]),
            if_("c", vec![set("v", Expr::Number(2.0)), call("use", vec![name("v")])]),
        ];
        assert_eq!(sink_hoisted_decls(&mut stmts), 1);
        let out = render(&stmts);
        assert!(out.contains("    local v = 2"), "{out}");
        assert!(!out.starts_with("local v"), "{out}");
    }

    #[test]
    fn p11_conditional_first_write_gets_a_plain_local_outside_loops() {
        let mut stmts = vec![
            decl(&["v"]),
            call("setup", vec![]),
            if_(
                "c",
                vec![
                    if_("d", vec![set("v", Expr::Number(1.0))]),
                    call("use", vec![name("v")]),
                ],
            ),
        ];
        assert_eq!(sink_hoisted_decls(&mut stmts), 1);
        let out = render(&stmts);
        assert!(out.contains("    local v\n    if d then"), "{out}");
    }

    #[test]
    fn p11_loop_body_never_gets_the_declaration_for_a_conditional_first_write() {
        // The value written in one iteration is read in the next: the local
        // may move down to the loop, never into it.
        let mut stmts = vec![
            decl(&["v"]),
            call("setup", vec![]),
            Stat::While {
                condition: name("c"),
                body: vec![
                    call("use", vec![name("v")]),
                    if_("d", vec![set("v", Expr::Number(1.0))]),
                ],
            },
        ];
        assert_eq!(sink_hoisted_decls(&mut stmts), 1);
        let out = render(&stmts);
        assert!(out.starts_with("setup()\nlocal v\nwhile c do"), "{out}");
        assert!(!out.contains("    local v"), "{out}");
    }

    #[test]
    fn p11_loop_first_write_moves_unless_a_closure_captures_it() {
        let body = |capture: bool| {
            let mut b = vec![set("v", name("i"))];
            b.push(if capture {
                call("f", vec![closure_using("v")])
            } else {
                call("use", vec![name("v")])
            });
            vec![
                decl(&["v"]),
                call("setup", vec![]),
                Stat::GenericFor {
                    vars: vec!["i".into()],
                    iterators: vec![name("xs")],
                    body: b,
                },
            ]
        };
        let mut plain = body(false);
        assert_eq!(sink_hoisted_decls(&mut plain), 1);
        assert!(render(&plain).contains("    local v = i"), "{}", render(&plain));

        // Two iterations would otherwise get two variables where one was
        // shared: the declaration stays outside the loop.
        let mut captured = body(true);
        assert_eq!(sink_hoisted_decls(&mut captured), 1);
        let out = render(&captured);
        assert!(out.contains("local v\nfor i in xs do"), "{out}");
        assert!(!out.contains("local v = i"), "{out}");
    }

    #[test]
    fn p11_shadowed_or_self_reading_names_stay_hoisted() {
        // `v` is also a parameter somewhere: two bindings share the name.
        let mut stmts = vec![
            decl(&["v"]),
            call("setup", vec![]),
            set("v", Expr::Number(1.0)),
            Stat::ExprStat(Expr::Function {
                params: vec!["v".into()],
                is_vararg: false,
                body: vec![],
            }),
            call("use", vec![name("v")]),
        ];
        let before = render(&stmts);
        assert_eq!(sink_hoisted_decls(&mut stmts), 0);
        assert_eq!(render(&stmts), before);

        // `w = w or 1` reads the hoisted value: never `local w = w or 1`.
        let mut stmts = vec![
            decl(&["w"]),
            call("setup", vec![]),
            set(
                "w",
                Expr::BinOp {
                    left: Box::new(name("w")),
                    op: crate::ast::BinOp::Or,
                    right: Box::new(Expr::Number(1.0)),
                },
            ),
        ];
        sink_hoisted_decls(&mut stmts);
        let out = render(&stmts);
        assert!(out.contains("local w\nw = w or 1"), "{out}");
        assert!(!out.contains("local w = "), "{out}");
    }

    #[test]
    fn p11_mentions_in_two_blocks_sink_to_the_common_block_only() {
        let mut stmts = vec![
            decl(&["v"]),
            call("setup", vec![]),
            if_("a", vec![set("v", Expr::Number(1.0))]),
            if_("b", vec![call("use", vec![name("v")])]),
        ];
        assert_eq!(sink_hoisted_decls(&mut stmts), 1);
        let out = render(&stmts);
        assert!(out.starts_with("setup()\nlocal v\nif a then"), "{out}");
    }
}
