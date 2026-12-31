// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 PumbaaDev - https://github.com/PumbaaDev/luau-decompiler

//! Emit AST nodes as Luau source code with proper indentation.

use crate::ast::*;
use crate::limits;

const INDENT: &str = "    ";

/// Printed for an expression past the nesting cap. It is valid Luau, and it
/// carries the `-- [DEPTH CAP]` text that hosts look for.
const EXPR_DEPTH_CAPPED: &str = "(nil --[==[ -- [DEPTH CAP] nesting limit reached ]==])";

thread_local! {
    /// Expression levels being rendered on this thread. `depth` is the indent
    /// and only grows at a block, so alone it does not bound the recursion of
    /// [`emit_expr`]; the two together do.
    static EXPR_NESTING: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

/// One level of [`emit_expr`] recursion, released on drop.
struct ExprLevel;

impl ExprLevel {
    /// Enter one level and return the number of levels already open.
    fn enter() -> (Self, usize) {
        let open = EXPR_NESTING.with(|n| n.replace(n.get() + 1));
        (ExprLevel, open)
    }
}

impl Drop for ExprLevel {
    fn drop(&mut self) {
        let _ = EXPR_NESTING.try_with(|n| n.set(n.get().saturating_sub(1)));
    }
}

/// The start of `text`, at most `max` bytes, cut on a char boundary.
fn cut(text: &str, max: usize) -> &str {
    let mut end = text.len().min(max);
    while !text.is_char_boundary(end) {
        end -= 1;
    }
    &text[..end]
}

/// Emit a block of statements
pub fn emit_block(out: &mut String, stmts: &[Stat], depth: usize) {
    for (i, stmt) in stmts.iter().enumerate() {
        let before = out.len();
        // Luau requires `return`, `break` and `continue` to be the LAST
        // statement of a block. When the lifter leaves one mid-block (code
        // that is reachable by another path follows it), wrap it in `do ... end`
        // so the program keeps its exact behaviour and still parses.
        if i + 1 < stmts.len() && is_block_terminator(stmt) {
            indent(out, depth);
            out.push_str(
                "do
",
            );
            emit_stat(out, stmt, depth + 1);
            indent(out, depth);
            out.push_str(
                "end
",
            );
        } else {
            emit_stat(out, stmt, depth);
        }

        // A statement that begins with '(' fuses with the line above it. Lua's
        // grammar does not treat a newline as a separator, so
        //
        //     local Size = Parent.Size
        //     (function() ... end)()
        //
        // parses as `local Size = Parent.Size(function() ... end)()` -- the
        // preceding expression is called with the closure as its argument. That
        // is not a formatting nit: it is a different program, and here it also
        // failed the compile gate as "Ambiguous syntax".
        //
        // A leading ';' is the standard disambiguator and is valid Lua wherever
        // a statement may appear. Applied only from the second statement on,
        // because the first in a block has nothing above it to fuse with, which
        // keeps this from rewriting files that were never ambiguous.
        if i > 0 {
            let insert_at = {
                let emitted = &out[before..];
                emitted
                    .find(|c: char| !c.is_whitespace())
                    .filter(|&p| emitted.as_bytes()[p] == b'(')
                    .map(|p| before + p)
            };
            if let Some(at) = insert_at {
                out.insert(at, ';');
            }
        }
    }
}

/// True when `stat` holds a `continue` that targets the enclosing loop
/// (nested loops and function bodies own their own `continue`).
fn has_loop_continue(stat: &Stat) -> bool {
    let any = |b: &[Stat]| b.iter().any(has_loop_continue);
    match stat {
        Stat::Continue => true,
        Stat::If {
            then_body,
            elseif_clauses,
            else_body,
            ..
        } => {
            any(then_body)
                || elseif_clauses.iter().any(|(_, b)| any(b))
                || else_body.as_deref().is_some_and(any)
        }
        Stat::DoBlock { body } => any(body),
        _ => false,
    }
}

/// True when `name` occurs in `text` as a whole identifier.
fn mentions_identifier(text: &str, name: &str) -> bool {
    let is_id = |c: char| c.is_ascii_alphanumeric() || c == '_';
    text.match_indices(name).any(|(i, _)| {
        let before = text[..i].chars().next_back();
        let after = text[i + name.len()..].chars().next();
        !before.is_some_and(is_id) && !after.is_some_and(is_id)
    })
}

/// Luau rejects `repeat ... continue ... local x ... until x`: the `continue`
/// jumps over a local that the `until` condition reads. The bytecode keeps the
/// value in a register that survives the jump, so declaring the local before
/// the loop and assigning it inside matches that behaviour. Returns the names
/// to declare before the loop and the rewritten body.
fn hoist_repeat_locals(body: &[Stat], cond_str: &str) -> (Vec<String>, Vec<Stat>) {
    let Some(first_continue) = body.iter().position(has_loop_continue) else {
        return (Vec::new(), body.to_vec());
    };
    let mut hoisted = Vec::new();
    let mut out = Vec::with_capacity(body.len());
    for (i, stat) in body.iter().enumerate() {
        match stat {
            Stat::Local { names, values }
                if i > first_continue && names.iter().any(|n| mentions_identifier(cond_str, n)) =>
            {
                hoisted.extend(names.iter().cloned());
                if !values.is_empty() {
                    out.push(Stat::Assign {
                        targets: names.iter().map(|n| Expr::Name(n.clone())).collect(),
                        values: values.clone(),
                    });
                }
            }
            other => out.push(other.clone()),
        }
    }
    (hoisted, out)
}

/// True when `target` is a Field/Index chain whose innermost object is a
/// string literal (`("s").f`, `("s")[k].g`). Such a target is valid Luau once
/// the literal is parenthesised, which `emit_expr` does for a string object.
fn string_rooted_lvalue(target: &Expr) -> bool {
    let mut cur = match target {
        Expr::Field { object, .. } | Expr::Index { object, .. } => object.as_ref(),
        _ => return false,
    };
    loop {
        match cur {
            Expr::Field { object, .. } | Expr::Index { object, .. } => cur = object.as_ref(),
            Expr::String(_) => return true,
            _ => return false,
        }
    }
}

/// True for statements Luau only accepts as the last statement of a block.
/// A `return` of a single non-truthy-then ternary is expanded to an
/// `if/else` statement by the emitter and so is not a terminator.
fn is_block_terminator(stmt: &Stat) -> bool {
    match stmt {
        Stat::Break | Stat::Continue => true,
        Stat::Return { values } => match values.as_slice() {
            [Expr::Ternary { then_expr, .. }] => is_provably_truthy(then_expr),
            _ => true,
        },
        _ => false,
    }
}

fn indent(out: &mut String, depth: usize) {
    for _ in 0..depth {
        out.push_str(INDENT);
    }
}

fn emit_stat(out: &mut String, stmt: &Stat, depth: usize) {
    // Nesting cap: a deeply nested input must degrade, not stack-overflow.
    // Statements inside function expressions count the expression levels too.
    if depth + EXPR_NESTING.with(std::cell::Cell::get) >= limits::current_limits().max_emit_depth {
        out.push_str("-- [DEPTH CAP] nesting limit reached\n");
        return;
    }
    match stmt {
        Stat::Local { names, values } => {
            // Phase B0.108: single-name local with non-truthy ternary →
            // expand to `local x; if cond then x = a else x = b end`.
            if names.len() == 1 && values.len() == 1 {
                if let Expr::Ternary {
                    cond,
                    then_expr,
                    else_expr,
                } = &values[0]
                {
                    if !is_provably_truthy(then_expr) {
                        indent(out, depth);
                        out.push_str(&format!("local {}\n", names[0]));
                        indent(out, depth);
                        out.push_str(&format!("if {} then\n", emit_expr(cond, depth)));
                        indent(out, depth + 1);
                        out.push_str(&format!(
                            "{} = {}\n",
                            names[0],
                            emit_expr(then_expr, depth + 1)
                        ));
                        indent(out, depth);
                        out.push_str("else\n");
                        indent(out, depth + 1);
                        out.push_str(&format!(
                            "{} = {}\n",
                            names[0],
                            emit_expr(else_expr, depth + 1)
                        ));
                        indent(out, depth);
                        out.push_str("end\n");
                        return;
                    }
                }
            }
            indent(out, depth);
            out.push_str("local ");
            out.push_str(&names.join(", "));
            // Phase B0.94b: strip trailing nil values from local declarations.
            // `local x = nil` → `local x`, `local x, y = 1, nil` → `local x, y = 1`.
            // Non-trailing nils are preserved: `local x, y = nil, 1` stays as-is.
            let trimmed: Vec<&Expr> = {
                let mut v: Vec<&Expr> = values.iter().collect();
                while v.last().map_or(false, |e| matches!(e, Expr::Nil)) {
                    v.pop();
                }
                v
            };
            // KEEP `= nil` WHEN NIL IS THE WHOLE VALUE.
            //
            // Stripping every trailing nil turns `local x = nil` into
            // `local x`. Identical to Lua - but it DESTROYS THE EVIDENCE that
            // the register was assigned at all, and the semantic checker works
            // on the emitted text.
            //
            // Measured 19 Aug 2026 on 623_Beesmas2024BQuests: 110 declarations
            // were rendered bare by this strip, and ALL SIX names the checker
            // reported as `declared_never_assigned` were among them. That file's
            // bytecode carries 122 LOADNIL instructions, 12 of them writing the
            // register behind `v14` alone - so nil IS what the bytecode assigned
            // and nothing was dropped. The finding was a false positive created
            // by this cosmetic strip.
            //
            // Strip trailing nils only when a REAL value survives
            // (`local x, y = 1, nil` -> `local x, y = 1`, still tidy). When the
            // whole initialiser is nil, keep it: `local x = nil` says what the
            // bytecode did.
            let all_nil = !values.is_empty() && values.iter().all(|e| matches!(e, Expr::Nil));
            if all_nil {
                out.push_str(" = ");
                let exprs: Vec<String> = values.iter().map(|e| emit_expr(e, depth)).collect();
                out.push_str(&exprs.join(", "));
            } else if !trimmed.is_empty() {
                out.push_str(" = ");
                let exprs: Vec<String> = trimmed.iter().map(|e| emit_expr(e, depth)).collect();
                out.push_str(&exprs.join(", "));
            }
            out.push('\n');
        }

        Stat::Assign { targets, values } => {
            // B0.111: final safety net - reject assignments whose emitted
            // target is not a valid Luau lvalue.  Post-passes like table
            // reconstruction can inline definitions into targets, creating
            // forms like `(expr + {table})[k] = v` that aren't syntactically
            // valid.  Emit as a comment instead of broken syntax.
            if targets.len() == 1 {
                let probe = emit_expr(&targets[0], 0);
                // Only Name / Field / Index are assignable; `v + 3 = 8` and
                // `f() = x` print without a leading quote or paren.
                let not_an_lvalue = !matches!(
                    &targets[0],
                    Expr::Name(_) | Expr::Field { .. } | Expr::Index { .. }
                );
                // p3g_w4: a Field/Index chain rooted in a STRING literal is a
                // real statement, not a mis-track. Lua 5.1 deobf-tools
                // captures load a string into the register and then write
                // through it (1c49c23f: `LOADK R12 "Frame"` pc 931 is the only
                // definition reaching `SETTABLE R12 "Name" "Credit"` pc 1219).
                // `("Frame").Name = "Credit"` is valid Luau (prefixexp
                // `(exp)`); `emit_block` adds the `;` disambiguator. The other
                // `(`-led roots (`({})[k]`, `(a and b).x`) stay comments: those
                // are the shapes lifter mis-tracks produce (p3f_w2).
                // Kill switch: LUAU_NO_STRING_ROOT_LVALUE=1.
                let string_root = string_rooted_lvalue(&targets[0])
                    && std::env::var_os("LUAU_NO_STRING_ROOT_LVALUE").is_none();
                if not_an_lvalue
                    || (!string_root
                        && (probe.starts_with('(')
                            || probe.starts_with('"')
                            || probe.starts_with('\'')))
                {
                    indent(out, depth);
                    let trunc = cut(&probe, 80);
                    let val_str = if values.len() == 1 {
                        cut(&emit_expr(&values[0], 0), 80).to_string()
                    } else {
                        "...".to_string()
                    };
                    out.push_str(&format!("-- invalid lvalue: {} = {}\n", trunc, val_str));
                    return;
                }
            }
            // Phase B0.108: single-target assign with non-truthy ternary →
            // expand to `if cond then x = a else x = b end`.
            if targets.len() == 1 && values.len() == 1 {
                if let Expr::Ternary {
                    cond,
                    then_expr,
                    else_expr,
                } = &values[0]
                {
                    if !is_provably_truthy(then_expr) {
                        indent(out, depth);
                        out.push_str(&format!("if {} then\n", emit_expr(cond, depth)));
                        indent(out, depth + 1);
                        out.push_str(&format!(
                            "{} = {}\n",
                            emit_expr(&targets[0], depth + 1),
                            emit_expr(then_expr, depth + 1)
                        ));
                        indent(out, depth);
                        out.push_str("else\n");
                        indent(out, depth + 1);
                        out.push_str(&format!(
                            "{} = {}\n",
                            emit_expr(&targets[0], depth + 1),
                            emit_expr(else_expr, depth + 1)
                        ));
                        indent(out, depth);
                        out.push_str("end\n");
                        return;
                    }
                }
            }
            indent(out, depth);
            // Phase B0.98: compound assignment - x = x + 1 → x += 1
            let emitted_compound = if targets.len() == 1 && values.len() == 1 {
                if let Expr::BinOp { left, op, right } = &values[0] {
                    // Phase B0.103: only emit compound ops that Luau supports.
                    // Luau supports: +=, -=, *=, /=, %=, ^=, ..=
                    // Luau does NOT support: //= (floor div compound)
                    let compound_op = match op {
                        BinOp::Add => Some("+="),
                        BinOp::Sub => Some("-="),
                        BinOp::Mul => Some("*="),
                        BinOp::Div => Some("/="),
                        BinOp::Mod => Some("%="),
                        BinOp::Pow => Some("^="),
                        BinOp::Concat => Some("..="),
                        _ => None,
                    };
                    // Only a name, field or index can print like the target;
                    // rendering anything else just to compare would render a
                    // nested closure twice per level.
                    let comparable = matches!(
                        left.as_ref(),
                        Expr::Name(_) | Expr::Field { .. } | Expr::Index { .. }
                    );
                    if let Some(cop) = compound_op.filter(|_| comparable) {
                        let target_str = emit_expr(&targets[0], depth);
                        let left_str = emit_expr(left, depth);
                        if target_str == left_str {
                            out.push_str(&target_str);
                            out.push_str(" ");
                            out.push_str(cop);
                            out.push_str(" ");
                            out.push_str(&emit_expr(right, depth));
                            out.push('\n');
                            true
                        } else {
                            false
                        }
                    } else {
                        false
                    }
                } else {
                    false
                }
            } else {
                false
            };
            if !emitted_compound {
                let lhs: Vec<String> = targets.iter().map(|e| emit_expr(e, depth)).collect();
                out.push_str(&lhs.join(", "));
                out.push_str(" = ");
                let rhs: Vec<String> = values.iter().map(|e| emit_expr(e, depth)).collect();
                out.push_str(&rhs.join(", "));
                out.push('\n');
            }
        }

        Stat::If {
            condition,
            then_body,
            elseif_clauses,
            else_body,
        } => {
            indent(out, depth);
            out.push_str(&format!("if {} then\n", emit_expr(condition, depth)));
            emit_block(out, then_body, depth + 1);
            for (cond, body) in elseif_clauses {
                indent(out, depth);
                out.push_str(&format!("elseif {} then\n", emit_expr(cond, depth)));
                emit_block(out, body, depth + 1);
            }
            if let Some(else_body) = else_body {
                indent(out, depth);
                out.push_str("else\n");
                emit_block(out, else_body, depth + 1);
            }
            indent(out, depth);
            out.push_str("end\n");
        }

        Stat::While { condition, body } => {
            indent(out, depth);
            out.push_str(&format!("while {} do\n", emit_expr(condition, depth)));
            emit_block(out, body, depth + 1);
            indent(out, depth);
            out.push_str("end\n");
        }

        Stat::Repeat { body, condition } => {
            let cond_str = emit_expr(condition, depth);
            let (hoisted, body) = hoist_repeat_locals(body, &cond_str);
            if !hoisted.is_empty() {
                indent(out, depth);
                out.push_str(&format!("local {}\n", hoisted.join(", ")));
            }
            indent(out, depth);
            out.push_str("repeat\n");
            emit_block(out, &body, depth + 1);
            indent(out, depth);
            out.push_str(&format!("until {}\n", cond_str));
        }

        Stat::NumericFor {
            var,
            start,
            stop,
            step,
            body,
        } => {
            indent(out, depth);
            let step_str = step
                .as_ref()
                .map(|s| format!(", {}", emit_expr(s, depth)))
                .unwrap_or_default();
            out.push_str(&format!(
                "for {} = {}, {}{} do\n",
                var,
                emit_expr(start, depth),
                emit_expr(stop, depth),
                step_str
            ));
            emit_block(out, body, depth + 1);
            indent(out, depth);
            out.push_str("end\n");
        }

        Stat::GenericFor {
            vars,
            iterators,
            body,
        } => {
            indent(out, depth);
            let iters: Vec<String> = iterators.iter().map(|e| emit_expr(e, depth)).collect();
            out.push_str(&format!(
                "for {} in {} do\n",
                vars.join(", "),
                iters.join(", ")
            ));
            emit_block(out, body, depth + 1);
            indent(out, depth);
            out.push_str("end\n");
        }

        Stat::Return { values } => {
            indent(out, depth);
            if values.is_empty() {
                out.push_str("return\n");
            } else if values.len() == 1 {
                if let Expr::Ternary {
                    cond,
                    then_expr,
                    else_expr,
                } = &values[0]
                {
                    if !is_provably_truthy(then_expr) {
                        // Phase B0.107: full_moon 2.1.1 doesn't support Luau
                        // if-expressions.  When a return has a single Ternary
                        // value whose then-branch isn't provably truthy, we
                        // can't use `return cond and a or b` (semantically
                        // wrong) or `return if c then a else b` (unparseable).
                        // Expand to if-statement form instead.
                        //
                        // Each arm is emitted as a `return` STATEMENT, not an
                        // expression, so a ternary nested in an arm gets the
                        // same expansion. As an expression it rendered
                        // `return #f == 0 and nil or g(f)`, which returns g(f)
                        // when #f == 0 (AdoptMe alert_lure_ready
                        // find_furniture_function, RIVALS LootLibrary).
                        out.push_str(&format!("if {} then\n", emit_expr(cond, depth)));
                        emit_stat(
                            out,
                            &Stat::Return {
                                values: vec![(**then_expr).clone()],
                            },
                            depth + 1,
                        );
                        indent(out, depth);
                        out.push_str("else\n");
                        emit_stat(
                            out,
                            &Stat::Return {
                                values: vec![(**else_expr).clone()],
                            },
                            depth + 1,
                        );
                        indent(out, depth);
                        out.push_str("end\n");
                        return;
                    }
                }
                out.push_str(&format!("return {}\n", emit_expr(&values[0], depth)));
            } else {
                let exprs: Vec<String> = values.iter().map(|e| emit_expr(e, depth)).collect();
                out.push_str(&format!("return {}\n", exprs.join(", ")));
            }
        }

        Stat::Break => {
            indent(out, depth);
            out.push_str("break\n");
        }

        Stat::Continue => {
            indent(out, depth);
            out.push_str("continue\n");
        }

        Stat::DoBlock { body } => {
            indent(out, depth);
            out.push_str("do\n");
            emit_block(out, body, depth + 1);
            indent(out, depth);
            out.push_str("end\n");
        }

        Stat::ExprStat(expr) => {
            indent(out, depth);
            out.push_str(&emit_expr(expr, depth));
            out.push('\n');
        }

        Stat::Comment(text) => {
            indent(out, depth);
            out.push_str(&format!("-- {}\n", text));
        }

        // Phase B0.52P10: `local function NAME(params) ... end`.
        // We only accept `func` being an `Expr::Function` - any other shape
        // is a lifter bug; defensively fall back to the assign-form rather
        // than crashing.
        Stat::LocalFunction { name, func } => {
            indent(out, depth);
            if let Expr::Function {
                params,
                is_vararg,
                body,
            } = func
            {
                let mut param_list = params.join(", ");
                if *is_vararg {
                    if !params.is_empty() {
                        param_list.push_str(", ");
                    }
                    param_list.push_str("...");
                }
                out.push_str(&format!("local function {}({})\n", name, param_list));
                emit_block(out, body, depth + 1);
                indent(out, depth);
                out.push_str("end\n");
            } else {
                out.push_str(&format!("local {} = {}\n", name, emit_expr(func, depth)));
            }
        }

        // Phase B0.52P10: `function obj:method(params) ... end` shorthand.
        // When `is_method` is true we expect `self` to be the FIRST formal
        // parameter of the underlying `Expr::Function` - we strip it so the
        // rendered source matches the idiomatic `:method` sugar.  When
        // false we render as `function obj.method(params) ... end`.
        Stat::MethodFunction {
            receiver,
            method,
            is_method,
            func,
        } => {
            indent(out, depth);
            // `function a.b.c()` only accepts a Name{.Name} path and a plain
            // identifier method; anything else must use the assign form.
            let sugar_ok = is_valid_identifier(method) && is_function_name_path(receiver);
            if let (
                true,
                Expr::Function {
                    params,
                    is_vararg,
                    body,
                },
            ) = (sugar_ok, func)
            {
                let sep = if *is_method { ":" } else { "." };
                // For `:method` sugar, skip a leading implicit `self` param
                // if present.  If the lifter produced method-function shape
                // but didn't include self as first param, we still render
                // the remaining params verbatim - this is defensive.
                let params_slice: &[String] = if *is_method && !params.is_empty() {
                    &params[1..]
                } else {
                    &params[..]
                };
                let mut param_list = params_slice.join(", ");
                if *is_vararg {
                    if !params_slice.is_empty() {
                        param_list.push_str(", ");
                    }
                    param_list.push_str("...");
                }
                out.push_str(&format!(
                    "function {}{}{}({})\n",
                    emit_prefix_expr(receiver, depth),
                    sep,
                    method,
                    param_list
                ));
                emit_block(out, body, depth + 1);
                indent(out, depth);
                out.push_str("end\n");
            } else {
                // Assign form. `self` stays an explicit first parameter in
                // `func`, so `recv.method = function(self, ...)` is equivalent
                // to the `:method` sugar. Non-identifier names use `[...]`.
                let field = Expr::Field {
                    object: Box::new(receiver.clone()),
                    field: method.clone(),
                };
                out.push_str(&format!(
                    "{} = {}\n",
                    emit_expr(&field, depth),
                    emit_expr(func, depth)
                ));
            }
        }
    }
}

pub(crate) fn emit_expr(expr: &Expr, depth: usize) -> String {
    // Nesting cap: same ladder as emit_stat, for the expression tree. The
    // recursive calls below hand `depth` on unchanged because it is also the
    // indent; the levels they add are counted here.
    let (_level, open) = ExprLevel::enter();
    if depth + open >= limits::current_limits().max_emit_depth {
        return EXPR_DEPTH_CAPPED.to_string();
    }
    match expr {
        Expr::Nil => "nil".to_string(),
        Expr::Bool(b) => b.to_string(),
        Expr::Number(n) => emit_number(*n),
        Expr::String(s) => emit_string(s),
        Expr::Varargs => "...".to_string(),
        Expr::Interp(parts) => emit_interp(parts, depth),
        Expr::Name(n) => {
            // Defence-in-depth: if the name is not a valid identifier, it's a
            // data string that leaked through the lifter as Expr::Name. Emit it
            // as a quoted string to avoid bare-text parse errors (e.g., apostrophes
            // in "we've" → unterminated string literal in full_moon).
            if is_valid_identifier(n) {
                n.clone()
            } else {
                emit_string(n)
            }
        }

        Expr::Field { object, field } => {
            let obj_str = emit_prefix_expr(object, depth);
            if is_valid_identifier(field) {
                format!("{}.{}", obj_str, field)
            } else {
                let s = emit_string(field);
                // Phase B0.109: avoid `[[[` ambiguity (see Index handler).
                if s.starts_with('[') {
                    format!("{}[ {}]", obj_str, s)
                } else {
                    format!("{}[{}]", obj_str, s)
                }
            }
        }

        Expr::Index { object, key } => {
            let obj_str = emit_prefix_expr(object, depth);
            // Phase C10M: flatten `obj["Ident"]` → `obj.Ident` when the key is
            // a string literal that forms a valid Luau identifier. Semantically
            // identical, far easier to read. Reserved words stay bracketed.
            if let Expr::String(s) = key.as_ref() {
                if is_valid_identifier(s) {
                    return format!("{}.{}", obj_str, s);
                }
            }
            let key_str = emit_expr(key, depth);
            // Phase B0.109: avoid `[[[` ambiguity when key is a long string.
            // `foo[[[str]]]` is parsed as `foo` + index-open `[` + long-string
            // `[[str]]` + unmatched `]`, causing a parse error.  Insert a space
            // between `[` and `[[` to break the ambiguity.
            if key_str.starts_with('[') {
                format!("{}[ {}]", obj_str, key_str)
            } else {
                format!("{}[{}]", obj_str, key_str)
            }
        }

        Expr::BinOp { left, op, right } => {
            // Phase B0.103: bitwise operators must emit as bit32.* function calls
            // for Luau compatibility. Roblox Luau doesn't support C-style `&`,
            // `|`, `~`, `<<`, `>>` operator syntax - these parse as invalid tokens.
            // The VM has native BAND/BOR/etc opcodes but the source must use the
            // bit32 library.
            match op {
                BinOp::BAnd => format!(
                    "bit32.band({}, {})",
                    emit_expr(left, depth),
                    emit_expr(right, depth)
                ),
                BinOp::BOr => format!(
                    "bit32.bor({}, {})",
                    emit_expr(left, depth),
                    emit_expr(right, depth)
                ),
                BinOp::BXor => format!(
                    "bit32.bxor({}, {})",
                    emit_expr(left, depth),
                    emit_expr(right, depth)
                ),
                BinOp::Shl => format!(
                    "bit32.lshift({}, {})",
                    emit_expr(left, depth),
                    emit_expr(right, depth)
                ),
                BinOp::Shr => format!(
                    "bit32.rshift({}, {})",
                    emit_expr(left, depth),
                    emit_expr(right, depth)
                ),
                _ => {
                    let left_str = emit_expr_with_parens(left, Some(*op), true, depth);
                    let right_str = emit_expr_with_parens(right, Some(*op), false, depth);
                    format!("{} {} {}", left_str, op.as_str(), right_str)
                }
            }
        }

        Expr::UnOp { op, operand } => {
            // B0.49b: if we see `~"some_identifier"` on the string literal of a
            // known identifier, this is a lifter quirk where an upvalue-inferred
            // name (B0.43B) got materialized as an Expr::String and then a Bnot
            // opcode was applied.  Bitwise-NOT on a string literal is a hard
            // runtime error in Luau - it cannot possibly be what the source
            // said.  Strip the BNot and emit the string as a bare identifier.
            if let (UnOp::BNot, Expr::String(s)) = (op, operand.as_ref()) {
                if crate::decompiler::is_valid_luau_identifier(s) {
                    return s.clone();
                }
            }
            let needs_parens = match op {
                // `-(-x)` would emit `--x` (comment syntax!) so we must
                // parenthesise.  Similarly `-<binop>` can change meaning:
                // `-(a - b)` must NOT become `-a - b`.
                UnOp::Negate => matches!(operand.as_ref(), Expr::UnOp { .. } | Expr::BinOp { .. }),
                // `not <binop>` needs parens: `not a or b` != `not (a or b)`.
                UnOp::Not => matches!(operand.as_ref(), Expr::BinOp { .. }),
                // `#<binop>` needs parens: `#a .. b` != `#(a .. b)`.
                UnOp::Length => matches!(operand.as_ref(), Expr::BinOp { .. }),
                // `~<binop>` is unambiguous in Luau bitwise context - no parens needed.
                UnOp::BNot => false,
            };
            let operand_str = if needs_parens {
                format!("({})", emit_expr(operand, depth))
            } else {
                emit_expr(operand, depth)
            };
            match op {
                UnOp::Not => format!("not {}", operand_str),
                UnOp::Negate => format!("-{}", operand_str),
                UnOp::Length => format!("#{}", operand_str),
                // Phase B0.103: BNot emits as bit32.bnot() for Luau compatibility.
                // Reuses `operand_str` (never parenthesised for BNot):
                // rendering the operand again doubled the work per level.
                UnOp::BNot => format!("bit32.bnot({})", operand_str),
            }
        }

        Expr::Call { func, args } => {
            let func_str = emit_prefix_expr(func, depth);
            let args_str: Vec<String> = args.iter().map(|a| emit_expr(a, depth)).collect();
            format!("{}({})", func_str, args_str.join(", "))
        }

        Expr::MethodCall {
            object,
            method,
            args,
        } => {
            let obj_str = emit_prefix_expr(object, depth);
            let args_str: Vec<String> = args.iter().map(|a| emit_expr(a, depth)).collect();
            if is_valid_identifier(method) {
                format!("{}:{}({})", obj_str, method, args_str.join(", "))
            } else {
                // Desugar to index + call, passing self explicitly
                let s = emit_string(method);
                // Phase B0.109: avoid `[[[` ambiguity.
                if s.starts_with('[') {
                    format!("{}[ {}]({})", obj_str, s, args_str.join(", "))
                } else {
                    format!("{}[{}]({})", obj_str, s, args_str.join(", "))
                }
            }
        }

        Expr::Function {
            params,
            is_vararg,
            body,
        } => {
            let mut param_list = params.join(", ");
            if *is_vararg {
                if !params.is_empty() {
                    param_list.push_str(", ");
                }
                param_list.push_str("...");
            }

            let mut out = format!("function({})\n", param_list);
            emit_block(&mut out, body, depth + 1);
            indent(&mut out, depth);
            out.push_str("end");
            out
        }

        Expr::Table { fields } => {
            if fields.is_empty() {
                return "{}".to_string();
            }

            // Short tables (1-3 simple sequential values) can be inline
            // `...` / `(...)` is a one-token value: `{...}` and `{a, ...}`
            // read as the source wrote them, not as a three-line table.
            let is_vararg_token = |e: &Expr| match e {
                Expr::Varargs => true,
                Expr::Paren(inner) => matches!(**inner, Expr::Varargs),
                _ => false,
            };
            let is_short_inline = fields.len() <= 3
                && fields.iter().all(|f| {
                    matches!(f, TableField::Sequential(e)
                        if is_simple_literal(e) || is_vararg_token(e))
                });

            if is_short_inline {
                let items: Vec<String> = fields
                    .iter()
                    .map(|f| match f {
                        TableField::Sequential(val) => emit_expr(val, depth),
                        _ => unreachable!(),
                    })
                    .collect();
                return format!("{{{}}}", items.join(", "));
            }

            let mut out = "{\n".to_string();

            for (i, field) in fields.iter().enumerate() {
                let is_sequential = matches!(field, TableField::Sequential(_));

                indent(&mut out, depth + 1);
                match field {
                    TableField::Sequential(val) => {
                        out.push_str(&emit_expr(val, depth + 1));
                    }
                    TableField::Named(name, val) => {
                        if is_valid_identifier(name) {
                            out.push_str(&format!("{} = {}", name, emit_expr(val, depth + 1)));
                        } else {
                            let s = emit_string(name);
                            let val_s = emit_expr(val, depth + 1);
                            // Phase B0.109: avoid `[[[` ambiguity.
                            if s.starts_with('[') {
                                out.push_str(&format!("[ {}] = {}", s, val_s));
                            } else {
                                out.push_str(&format!("[{}] = {}", s, val_s));
                            }
                        }
                    }
                    TableField::Indexed(key, val) => {
                        // Phase C10M: flatten `["Ident"] = val` → `Ident = val`
                        // when the key is a string literal that forms a valid
                        // Luau identifier. Matches the Named table-field form.
                        let ident_key = if let Expr::String(s) = key {
                            if is_valid_identifier(s) {
                                Some(s.clone())
                            } else {
                                None
                            }
                        } else {
                            None
                        };
                        let val_s = emit_expr(val, depth + 1);
                        if let Some(s) = ident_key {
                            out.push_str(&format!("{} = {}", s, val_s));
                        } else {
                            let key_s = emit_expr(key, depth + 1);
                            // Phase B0.109: avoid `[[[` ambiguity.
                            if key_s.starts_with('[') {
                                out.push_str(&format!("[ {}] = {}", key_s, val_s));
                            } else {
                                out.push_str(&format!("[{}] = {}", key_s, val_s));
                            }
                        }
                    }
                }
                // Use a semicolon at transitions between sequential (array) and
                // keyed (hash) sections; commas within a section.  This makes
                // the output unambiguous for the Luau parser.
                if i + 1 < fields.len() {
                    let next_is_sequential = matches!(fields[i + 1], TableField::Sequential(_));
                    if is_sequential != next_is_sequential {
                        out.push(';');
                    } else {
                        out.push(',');
                    }
                }
                out.push('\n');
            }
            indent(&mut out, depth);
            out.push('}');
            out
        }

        Expr::Vector(x, y, z) => {
            // Emit common Roblox shorthands when applicable
            if *x == 0.0 && *y == 0.0 && *z == 0.0 {
                "Vector3.zero".to_string()
            } else if *x == 1.0 && *y == 1.0 && *z == 1.0 {
                "Vector3.one".to_string()
            } else if *x == 1.0 && *y == 0.0 && *z == 0.0 {
                "Vector3.xAxis".to_string()
            } else if *x == 0.0 && *y == 1.0 && *z == 0.0 {
                "Vector3.yAxis".to_string()
            } else if *x == 0.0 && *y == 0.0 && *z == 1.0 {
                "Vector3.zAxis".to_string()
            } else {
                format!(
                    "Vector3.new({}, {}, {})",
                    emit_f32(*x),
                    emit_f32(*y),
                    emit_f32(*z)
                )
            }
        }

        // Phase B0.52P10: ternary expression - pick the cleanest safe form.
        //
        // `cond and a or b` is the classical Lua ternary pattern.  It only
        // produces `a` when BOTH `cond` is truthy AND `a` is truthy; if `a`
        // evaluates to `false` or `nil` the expression silently returns `b`
        // instead, which is wrong.  We therefore only emit the `and/or`
        // form when `a` is provably truthy (known-safe literal shapes).
        // Otherwise we fall back to Luau's native if-expression, which
        // has correct ternary semantics regardless of operand values.
        //
        // The emitted expression is wrapped in parentheses when embedded in
        // a larger expression where the precedence/associativity would
        // otherwise parse ambiguously - but at the top level we prefer the
        // minimal flat form.  We delegate the parenthesisation decision to
        // `emit_prefix_expr` via the existing needs_parens rules (Ternary
        // is added to that list below).
        Expr::Paren(inner) => format!("({})", emit_expr(inner, depth)),
        Expr::Ternary {
            cond,
            then_expr,
            else_expr,
        } => {
            // Phase B0.107: full_moon 2.1.1 (our parse validator) doesn't
            // support Luau if-expressions (`if c then a else b` as expr).
            // Always use `cond and a or b` form.  When then_expr is provably
            // truthy this is semantically correct.  When not (e.g., Name,
            // Call results), `cond and a or b` can differ from the true
            // ternary when `a` evaluates to nil/false at runtime - but this
            // is the best we can do without if-expression support in the
            // validator.  Return-statement ternaries get special expansion
            // in the Stat::Return handler instead.
            //
            // p9_w24: a literal-bool arm has an EXACT and/or form, so the
            // lossy `c and a or b` is not used there (5489 initSerialFX:
            // `c and (d ~= nil) or true` was constantly true).
            if let Some(exact) = exact_bool_arm_ternary(cond, then_expr, else_expr) {
                return emit_expr(&exact, depth);
            }
            let cond_s = emit_expr_with_parens(cond, Some(BinOp::And), true, depth);
            let a_s = emit_expr_with_parens(then_expr, Some(BinOp::And), false, depth);
            let ab_s = format!("{} and {}", cond_s, a_s);
            let b_s = emit_expr_with_parens(else_expr, Some(BinOp::Or), false, depth);
            format!("{} or {}", ab_s, b_s)
        }
    }
}

/// `not cond`, flipping a plain `==` / `~=` (both exact for any operands) and
/// wrapping anything else in `not (..)`.
fn negate_for_ternary(cond: &Expr) -> Expr {
    match cond {
        Expr::BinOp {
            left,
            op: op @ (BinOp::Eq | BinOp::NotEq),
            right,
        } => Expr::BinOp {
            left: left.clone(),
            op: if *op == BinOp::Eq { BinOp::NotEq } else { BinOp::Eq },
            right: right.clone(),
        },
        _ => Expr::UnOp {
            op: UnOp::Not,
            operand: Box::new(cond.clone()),
        },
    }
}

/// p9_w24: exact boolean-algebra forms of a ternary with a literal-bool arm.
///
/// * `c ? false : true`            = `not c`
/// * `c ? false : b`               = `not c and b`
/// * `c ? a : true` (a maybe falsy) = `not c or a`
///
/// `c and a or b` is wrong in all three (`c and false or b` is always `b`;
/// `c and a or true` is always true when `a` is false/nil). Other shapes keep
/// the compact form. `LUAU_NO_P9_W24_TERNARY_BOOL=1` restores the old output.
fn exact_bool_arm_ternary(cond: &Expr, then_expr: &Expr, else_expr: &Expr) -> Option<Expr> {
    if std::env::var_os("LUAU_NO_P9_W24_TERNARY_BOOL").is_some() {
        return None;
    }
    let not_c = negate_for_ternary(cond);
    match (then_expr, else_expr) {
        (Expr::Bool(false), Expr::Bool(true)) => Some(not_c),
        (Expr::Bool(false), b) => Some(Expr::BinOp {
            left: Box::new(not_c),
            op: BinOp::And,
            right: Box::new(b.clone()),
        }),
        (a, Expr::Bool(true)) if !is_provably_truthy(a) => Some(Expr::BinOp {
            left: Box::new(not_c),
            op: BinOp::Or,
            right: Box::new(a.clone()),
        }),
        _ => None,
    }
}

/// Phase B0.52P10: is this expression provably truthy at runtime?
///
/// Used by the ternary emitter to decide between the compact
/// `cond and a or b` form (requires `a` to be truthy) and the safe
/// `if cond then a else b` form.
///
/// In Lua/Luau semantics, ONLY `false` and `nil` are falsy.  Everything
/// else - including 0, "", NaN - is truthy.  We return `true` for shapes
/// that CANNOT be `false` or `nil`:
///  - `true` literal
///  - numeric literals (incl. 0, NaN - all truthy in Lua)
///  - string literals (incl. "" - truthy in Lua)
///  - table literals (always truthy)
///  - function literals (always truthy)
///  - vector literals (always truthy)
///
/// Any expression whose value depends on runtime state (Name, Call, Index,
/// BinOp, UnOp, etc.) is NOT provably truthy and forces the safe form.
pub(crate) fn is_provably_truthy(e: &Expr) -> bool {
    match e {
        Expr::Bool(true)
        | Expr::Number(_)
        | Expr::String(_)
        | Expr::Table { .. }
        | Expr::Function { .. }
        | Expr::Vector(..) => true,
        // `a or b` yields `a` when `a` is truthy and `b` otherwise, so the
        // result cannot be falsy once `b` cannot be. This is what makes the
        // null-safe accessor `t and (t.n or default) or default` expressible
        // as `and`/`or`: the inner `or` is always truthy even though neither
        // operand is on its own.
        Expr::BinOp {
            op: BinOp::Or,
            right,
            ..
        } => is_provably_truthy(right),
        // `a and b` yields `a` when `a` is falsy, so BOTH sides must be truthy.
        Expr::BinOp {
            op: BinOp::And,
            left,
            right,
        } => is_provably_truthy(left) && is_provably_truthy(right),
        // A ternary is truthy exactly when both of its arms are.
        Expr::Ternary {
            then_expr,
            else_expr,
            ..
        } => is_provably_truthy(then_expr) && is_provably_truthy(else_expr),
        _ => false,
    }
}

/// p11_w28: integers up to this value are always decimal. A bytecode number is
/// an f64 with no radix, so `0x1E` vs `30` cannot be recovered; decimal reads
/// better for the small values (timeouts, sizes, colour channels) that fill
/// real code. Larger bitmask-shaped values keep the hex form.
const DECIMAL_SMALL_MAX: i64 = 0x7FF;

/// `LUAU_NO_P11_POLISH` (all p11_w28 polish) or `LUAU_HEX_SMALL` restores the
/// old heuristic. Read once: `emit_number` runs for every literal.
fn decimal_small_enabled() -> bool {
    static ON: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *ON.get_or_init(|| {
        std::env::var_os("LUAU_NO_P11_POLISH").is_none()
            && std::env::var_os("LUAU_HEX_SMALL").is_none()
    })
}

fn emit_number(n: f64) -> String {
    emit_number_with(n, decimal_small_enabled())
}

fn emit_number_with(n: f64, decimal_small: bool) -> String {
    if n.is_nan() {
        return "0/0".to_string();
    }
    if n.is_infinite() {
        return if n > 0.0 {
            "math.huge".to_string()
        } else {
            "-math.huge".to_string()
        };
    }
    // Negative zero must stay negative so `-0 == 0` semantics are preserved
    // in contexts where the sign matters (e.g. `1 / -0` == `-inf`).
    if n == 0.0 && n.is_sign_negative() {
        return "-0".to_string();
    }
    // Use integer form only when the value round-trips exactly and fits i64.
    // Values beyond 2^53 cannot be represented exactly as f64 integers, so
    // we fall through to float formatting for those.
    let as_i64 = n as i64;
    if n == as_i64 as f64 && n.abs() <= 9_007_199_254_740_992.0 {
        // Heuristic: positive integers that look like bitmasks render as hex
        // for readability - power-of-two flags, low/high anchored masks, and
        // sparse bit patterns.  Conservative: ordinary numbers stay decimal.
        let hex_floor = if decimal_small { DECIMAL_SMALL_MAX } else { 8 };
        if as_i64 > hex_floor && as_i64 <= u32::MAX as i64 {
            let u = as_i64 as u32;
            if looks_like_bitmask(u) {
                return format!("0x{:X}", u);
            }
        }
        return format!("{}", as_i64);
    }
    // Use Rust's Debug format which guarantees round-trip fidelity (prints
    // enough decimal digits so that parsing the string back yields the exact
    // same f64 value).  This avoids silent precision loss from Display.
    let s = format!("{:?}", n);
    // Rust Debug may emit e.g. "1.5e-10" which Luau accepts, or "0.3" -
    // both are fine.  However it always includes a decimal point or 'e',
    // so there is no risk of confusion with an integer literal.
    s
}

/// Heuristic: does this u32 look like a bitmask?  Used to decide between
/// decimal and hex literal formatting.
///
/// Conservative: ordinary numbers like 10, 100, 1000, 12345 must stay
/// decimal.  Small values < 16 ALWAYS stay decimal regardless of shape.
/// We only flag values that have an obvious bitmask shape:
///   - powers of two >= 16
///   - low-anchored full masks (0xFF, 0xFFFF, 0xFFFFFFFF)
///   - high-anchored masks (0xFF00, 0xFF000000, etc.)
///   - sparse bit patterns (<= 4 bits set) for VALUES >= 256 only -
///     small sparse values like 10 = 0b1010 are usually counts, not flags.
///
/// Defense-in-depth: every branch below requires `u >= 16`.  Even if a
/// future caller forgets the outer guard, small values are pinned to
/// decimal output.  The `>= 16` floor also rules out 12 (= 0xC, would
/// otherwise hit the high-anchored-mask branch), 14 (= 0xE, high-anchor),
/// and 15 (= 0xF, low-anchor) - all should be decimal per spec.
fn looks_like_bitmask(u: u32) -> bool {
    // Small values are NEVER hex - counts/indices/sizes dominate this range.
    // This is a hard floor applied to every branch below.  16 = 0x10 is the
    // smallest value worth rendering as hex (first two-hex-digit literal).
    if u < 16 {
        return false;
    }
    // Power of two - classic single-flag mask.  Smallest power-of-two we
    // accept is 16 (u >= 16 above rules out 1, 2, 4, 8).
    if u.is_power_of_two() {
        return true;
    }
    // Low-anchored full mask: 0x...FF style - checked_add prevents overflow.
    // u >= 16 above rules out 3, 7, 15 (which are also `(2^k) - 1` shapes).
    if let Some(plus_one) = u.checked_add(1) {
        if plus_one.is_power_of_two() {
            return true;
        }
    } else {
        // u == u32::MAX (== 0xFFFFFFFF) - definitely a mask.
        return true;
    }
    // High-anchored mask: 0xFF00, 0xFFFF0000, 0xFF000000 etc.  The trailing
    // zeros can be cleared and the result is still a low-anchored full mask.
    // u >= 16 rules out 12, 14 (which otherwise hit this branch).
    let tz = u.trailing_zeros();
    if tz > 0 && tz < 32 {
        let shifted = u >> tz;
        if let Some(plus_one) = shifted.checked_add(1) {
            if plus_one.is_power_of_two() {
                return true;
            }
        }
    }
    // Sparse bit pattern - at most 4 bits set, likely a flag combination.
    // Restricted to values >= 256 so that small "ordinary" numbers
    // (10, 12, 100, 1000) stay decimal - they happen to have few bits set
    // but are clearly not bitmasks in practice.
    if u >= 256 && u.count_ones() <= 4 {
        return true;
    }
    false
}

/// Format an f32 value for use inside Vector3.new().
/// Mirrors emit_number logic but operates on f32 precision:
///  - NaN  -> 0/0
///  - Inf  -> math.huge / -math.huge
///  - Exact integers (within f32 range) -> integer form (e.g. 3, -10)
///  - Otherwise -> shortest round-trip representation via Debug format
fn emit_f32(n: f32) -> String {
    if n.is_nan() {
        return "0/0".to_string();
    }
    if n.is_infinite() {
        return if n > 0.0 {
            "math.huge".to_string()
        } else {
            "-math.huge".to_string()
        };
    }
    if n == 0.0 && n.is_sign_negative() {
        return "-0".to_string();
    }
    // Use integer form when the value is an exact integer within f32 range.
    // f32 can represent integers exactly up to 2^24 = 16777216.
    let as_i32 = n as i32;
    if n == as_i32 as f32 && n.abs() <= 16_777_216.0 {
        return format!("{}", as_i32);
    }
    // Use Debug format for round-trip fidelity (e.g. "0.3", "1.5e-10").
    format!("{:?}", n)
}

fn emit_string(s: &str) -> String {
    // Try long-string form for multi-line / heavily-escaped content.
    if let Some(long) = try_emit_long_string(s) {
        return long;
    }
    let mut escaped = String::with_capacity(s.len() + 2);
    escaped.push('"');
    for b in s.bytes() {
        match b {
            b'\\' => escaped.push_str("\\\\"),
            b'"' => escaped.push_str("\\\""),
            b'\n' => escaped.push_str("\\n"),
            b'\r' => escaped.push_str("\\r"),
            b'\t' => escaped.push_str("\\t"),
            0 => escaped.push_str("\\000"),
            // Remaining control characters and non-ASCII: use zero-padded
            // 3-digit decimal escape so a following digit character is never
            // absorbed into the escape sequence (e.g. "\0055" vs "\55").
            b if b < 0x20 || b >= 0x80 => {
                escaped.push_str(&format!("\\{:03}", b));
            }
            b => escaped.push(b as char),
        }
    }
    escaped.push('"');
    escaped
}

/// True when `e` is a `Name` or `Name.Name...` path, the only receiver shapes
/// the `function a.b.c()` statement accepts.
/// Emit a backtick string. A hole starting with `{` needs a space, because
/// `{{` is a syntax error in Luau.
fn emit_interp(parts: &[InterpPart], depth: usize) -> String {
    let mut out = String::from("`");
    for part in parts {
        match part {
            InterpPart::Lit(text) => {
                for b in text.bytes() {
                    match b {
                        b'\\' => out.push_str("\\\\"),
                        b'`' => out.push_str("\\`"),
                        b'{' => out.push_str("\\{"),
                        b'\n' => out.push_str("\\n"),
                        b'\r' => out.push_str("\\r"),
                        b'\t' => out.push_str("\\t"),
                        b if b < 0x20 || b >= 0x7f => out.push_str(&format!("\\{:03}", b)),
                        b => out.push(b as char),
                    }
                }
            }
            InterpPart::Value(value) => {
                let code = emit_expr(value, depth);
                out.push('{');
                if code.starts_with('{') {
                    out.push(' ');
                }
                out.push_str(&code);
                out.push('}');
            }
        }
    }
    out.push('`');
    out
}

fn is_function_name_path(e: &Expr) -> bool {
    match e {
        Expr::Name(n) => is_valid_identifier(n),
        Expr::Field { object, field } => {
            is_valid_identifier(field) && is_function_name_path(object)
        }
        _ => false,
    }
}

/// Try to render `s` as a Luau long-string literal `[[...]]` (or `[=[...]=]`
/// etc., picking the shortest level that doesn't appear inside).  Returns
/// `None` if long-string form is unsuitable for this content.
fn try_emit_long_string(s: &str) -> Option<String> {
    // Skip if leading newline - Luau long-string syntax eats a leading `\n`.
    if s.starts_with('\n') {
        return None;
    }
    // Long-strings cannot represent NUL or arbitrary control characters
    // verbatim (they would emit literally and produce invalid source / lossy
    // output).  Allow only printable ASCII plus \n \r \t.
    for b in s.bytes() {
        let ok = matches!(b, b'\n' | b'\r' | b'\t') || (0x20..=0x7E).contains(&b);
        if !ok {
            return None;
        }
    }
    // Decide whether long-string form is *worth* it.  Trigger if the string
    // contains an embedded literal newline, or if a quoted form would need
    // more than two backslash escapes.
    let has_newline = s.contains('\n');
    let escape_count = s.bytes().filter(|&b| matches!(b, b'\\' | b'"')).count();
    if !has_newline && escape_count <= 2 {
        return None;
    }
    // Pick the shortest level (number of `=` signs) such that neither
    // `]<eq>]` nor a closing-bracket-of-shorter-level appears inside.
    // We start at 0 and bump until we find a free level.
    for level in 0..=8 {
        let eq: String = "=".repeat(level);
        let close = format!("]{}]", eq);
        // The first occurrence of the closer in `content + closer` must be the
        // real closer. Content ending in `]` (level 0) or `]=` (level 1) would
        // otherwise close early and leave a stray bracket.
        let probe = format!("{}{}", s, close);
        if probe.find(&close) == Some(s.len()) {
            // Insert a leading newline only if user content begins with `]`,
            // which would otherwise be ambiguous; not strictly required.
            return Some(format!("[{}[{}]{}]", eq, s, eq));
        }
    }
    // Couldn't find a free delimiter level - fall back to quoted form.
    None
}

/// Returns true if `name` is a valid Luau identifier that can be used bare
/// in dot-access or as a plain table key (starts with letter/underscore,
/// contains only alphanumeric/underscore, and is not a reserved word).
pub(crate) fn is_valid_identifier(name: &str) -> bool {
    if name.is_empty() {
        return false;
    }
    let mut chars = name.chars();
    match chars.next() {
        Some(c) if c.is_ascii_alphabetic() || c == '_' => {}
        _ => return false,
    }
    if !chars.all(|c| c.is_ascii_alphanumeric() || c == '_') {
        return false;
    }
    !matches!(
        name,
        "and"
            | "break"
            | "continue"
            | "do"
            | "else"
            | "elseif"
            | "end"
            | "false"
            | "for"
            | "function"
            | "if"
            | "in"
            | "local"
            | "nil"
            | "not"
            | "or"
            | "repeat"
            | "return"
            | "then"
            | "true"
            | "until"
            | "while" // NOTE: `type` and `export` are CONTEXTUAL keywords in Luau, not
                      // reserved words - `local type = 5` and `t.export` are both legal.
                      // Listing them here turned the stdlib global `type` into the string
                      // literal `("type")`, which is not callable.
    )
}

/// Emit an expression that appears in "prefix" position (the object of a
/// field access, index, call, or method call).  In Luau only Names, field
/// accesses, index accesses, and calls are valid prefix expressions; anything
/// else (function literal, table literal, binop, unop, number, string, etc.)
/// must be wrapped in parentheses to avoid a syntax error.
fn emit_prefix_expr(expr: &Expr, depth: usize) -> String {
    let needs_parens = match expr {
        Expr::Function { .. }
        | Expr::Table { .. }
        | Expr::Number(_)
        | Expr::String(_)
        | Expr::Bool(_)
        | Expr::Nil
        | Expr::BinOp { .. }
        | Expr::UnOp { .. }
        | Expr::Varargs
        | Expr::Vector(..)
        | Expr::Interp(_)
        | Expr::Ternary { .. } => true,
        // Non-identifier names are emitted as quoted strings by emit_expr,
        // so they need parens in prefix position (e.g., ("string"):Method()).
        Expr::Name(n) if !is_valid_identifier(n) => true,
        _ => false,
    };
    if needs_parens {
        format!("({})", emit_expr(expr, depth))
    } else {
        emit_expr(expr, depth)
    }
}

fn emit_expr_with_parens(
    expr: &Expr,
    parent_op: Option<BinOp>,
    is_left: bool,
    depth: usize,
) -> String {
    let s = emit_expr(expr, depth);
    if let Expr::BinOp { op, .. } = expr {
        if let Some(parent) = parent_op {
            let child_prec = op.precedence();
            let parent_prec = parent.precedence();
            let parent_right_assoc = matches!(parent, BinOp::Pow | BinOp::Concat);
            let needs_parens = if child_prec < parent_prec {
                // Strictly lower precedence - always parenthesize.
                true
            } else if child_prec == parent_prec {
                // Equal precedence - depends on associativity of the parent.
                // RIGHT-associative parent (^, ..): wrap LEFT operand only.
                //   `a^b^c` = `a^(b^c)`, so `(a^b)^c` needs parens on left;
                //   `a^(b^c)` does NOT - emit as `a^b^c` flat.
                // LEFT-associative parent (everything else): wrap RIGHT only.
                //   `a-b-c` = `(a-b)-c`, so `a-(b-c)` needs parens on right;
                //   `(a-b)-c` does NOT - emit as `a-b-c` flat.
                if parent_right_assoc {
                    is_left
                } else {
                    !is_left
                }
            } else {
                // Strictly higher precedence - never need parens.
                false
            };
            if needs_parens {
                return format!("({})", s);
            }
        }
    }
    // Phase B0.107: Ternary emits as `cond and X or Y`, effective
    // precedence = Or.  When nested inside And (higher prec), wrap.
    if matches!(expr, Expr::Ternary { .. }) {
        if let Some(parent) = parent_op {
            if BinOp::Or.precedence() < parent.precedence() {
                return format!("({})", s);
            }
        }
    }
    s
}

/// Check if an expression is a simple literal (for inline table formatting)
fn is_simple_literal(expr: &Expr) -> bool {
    matches!(
        expr,
        Expr::Nil | Expr::Bool(_) | Expr::Number(_) | Expr::String(_) | Expr::Name(_)
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn binop(left: Expr, op: BinOp, right: Expr) -> Expr {
        Expr::BinOp {
            left: Box::new(left),
            op,
            right: Box::new(right),
        }
    }
    fn name(s: &str) -> Expr {
        Expr::Name(s.to_string())
    }

    // ---------- p11_w28: small integers are decimal ----------

    #[test]
    fn p11_integers_up_to_0x7ff_are_decimal() {
        // The bytecode stores every number as an f64: there is no record of
        // whether the source wrote 0x1E or 30, and decimal reads better.
        for (v, want) in [
            (16.0, "16"),
            (30.0, "30"),
            (60.0, "60"),
            (120.0, "120"),
            (255.0, "255"),
            (256.0, "256"),
            (300.0, "300"),
            (400.0, "400"),
            (600.0, "600"),
            (1024.0 - 1.0, "1023"),
            (1800.0, "1800"),
            (2047.0, "2047"),
        ] {
            assert_eq!(emit_number(v), want, "value {v}");
        }
    }

    #[test]
    fn p11_hex_still_fires_above_0x7ff() {
        assert_eq!(emit_number(2048.0), "0x800");
        assert_eq!(emit_number(4096.0), "0x1000");
        assert_eq!(emit_number(65535.0), "0xFFFF");
        assert_eq!(emit_number(0xFF00 as f64), "0xFF00");
        assert_eq!(emit_number(4294967295.0), "0xFFFFFFFF");
    }

    #[test]
    fn p11_kill_switch_restores_the_old_hex_heuristic() {
        assert_eq!(emit_number_with(255.0, false), "0xFF");
        assert_eq!(emit_number_with(300.0, false), "0x12C");
        assert_eq!(emit_number_with(255.0, true), "255");
    }

    // ---------- Hex literal output ----------

    #[test]
    fn hex_emits_for_power_of_two_above_threshold() {
        // p11_w28: the legacy heuristic (LUAU_HEX_SMALL), now off by default.
        // 16 is power-of-two, >= 16 → hex
        assert_eq!(emit_number_with(16.0, false), "0x10");
        assert_eq!(emit_number_with(256.0, false), "0x100");
        assert_eq!(emit_number_with(65536.0, false), "0x10000");
        // B0.44C spec examples
        assert_eq!(emit_number_with(1024.0, false), "0x400");
        assert_eq!(emit_number_with(4096.0, false), "0x1000");
    }

    #[test]
    fn hex_emits_for_low_anchored_full_mask() {
        // p11_w28: the legacy heuristic (LUAU_HEX_SMALL), now off by default.
        // 0xFF, 0xFFFF, 0xFFFFFFFF - classic masks
        assert_eq!(emit_number_with(255.0, false), "0xFF");
        assert_eq!(emit_number_with(65535.0, false), "0xFFFF");
        assert_eq!(emit_number_with(4294967295.0, false), "0xFFFFFFFF");
    }

    #[test]
    fn hex_emits_for_high_anchored_mask() {
        // 0xFF00, 0xFFFF0000
        assert_eq!(emit_number(0xFF00 as f64), "0xFF00");
        assert_eq!(emit_number(0xFFFF0000u32 as f64), "0xFFFF0000");
        assert_eq!(emit_number(0xFF000000u32 as f64), "0xFF000000");
    }

    #[test]
    fn hex_emits_for_sparse_bit_pattern() {
        // p11_w28: the legacy heuristic (LUAU_HEX_SMALL), now off by default.
        // 0x101 = 257 has 2 bits set, >= 256 → hex
        assert_eq!(emit_number_with(257.0, false), "0x101");
        // 0x808 = 2056 has 2 bits set, >= 256 → hex
        assert_eq!(emit_number_with(2056.0, false), "0x808");
        // Below the >= 256 threshold, sparse small values stay decimal:
        // 0x88 = 136 has 2 bits set BUT < 256 → decimal (could be a count)
        assert_eq!(emit_number_with(136.0, false), "136");
        // 10 (existing lifter test value) - sparse but small, stays decimal
        assert_eq!(emit_number_with(10.0, false), "10");
    }

    #[test]
    fn hex_does_not_emit_for_ordinary_integers() {
        // Ordinary numbers stay decimal
        assert_eq!(emit_number(100.0), "100");
        assert_eq!(emit_number(1000.0), "1000");
        assert_eq!(emit_number(12345.0), "12345");
        assert_eq!(emit_number(42.0), "42");
        // Threshold: <= 8 stays decimal even if power-of-two
        assert_eq!(emit_number(8.0), "8");
        assert_eq!(emit_number(4.0), "4");
        assert_eq!(emit_number(1.0), "1");
        assert_eq!(emit_number(0.0), "0");
    }

    // B0.44C - pin down small-value-stays-decimal for every value 0..=8.
    // Previously corpus showed values 0-8 slipping through as 0x00-0x08 via
    // sparse/power-of-two/low-mask branches.  The `u <= 8 => false` floor
    // inside looks_like_bitmask plus the outer caller guard guarantee that
    // no branch of the heuristic leaks through.
    #[test]
    fn hex_never_fires_for_zero() {
        assert_eq!(emit_number(0.0), "0");
        assert_ne!(emit_number(0.0), "0x00");
        assert_ne!(emit_number(0.0), "0x0");
    }

    #[test]
    fn hex_never_fires_for_small_powers_of_two() {
        // 1, 2, 4, 8 are powers of two - must stay decimal despite shape.
        assert_eq!(emit_number(1.0), "1");
        assert_eq!(emit_number(2.0), "2");
        assert_eq!(emit_number(4.0), "4");
        assert_eq!(emit_number(8.0), "8");
        for v in [1.0_f64, 2.0, 4.0, 8.0] {
            assert!(
                !emit_number(v).starts_with("0x"),
                "value {v} incorrectly rendered as hex: {}",
                emit_number(v)
            );
        }
    }

    #[test]
    fn hex_never_fires_for_small_low_anchored_masks() {
        // 1 (0b1), 3 (0b11), 7 (0b111) are `(2^k)-1` shapes that would
        // otherwise hit the low-anchored-mask branch.  All stay decimal.
        assert_eq!(emit_number(3.0), "3");
        assert_eq!(emit_number(5.0), "5");
        assert_eq!(emit_number(6.0), "6");
        assert_eq!(emit_number(7.0), "7");
        for v in [3.0_f64, 5.0, 6.0, 7.0] {
            assert!(
                !emit_number(v).starts_with("0x"),
                "value {v} incorrectly rendered as hex: {}",
                emit_number(v)
            );
        }
    }

    #[test]
    fn hex_never_fires_for_any_value_0_to_8_inclusive() {
        // Loop over every value 0..=8 to pin down the full range.
        for i in 0_i64..=8 {
            let s = emit_number(i as f64);
            assert_eq!(
                s,
                format!("{i}"),
                "value {i} rendered wrong (got {s:?}, expected decimal)"
            );
            assert!(!s.starts_with("0x"), "value {i} leaked as hex: {s:?}");
        }
    }

    #[test]
    fn looks_like_bitmask_rejects_small_values_directly() {
        // Direct unit-test of the heuristic - every value 0..=8 must
        // return false from every branch.  Defense-in-depth check so
        // future refactors don't silently reintroduce the over-fire.
        for u in 0_u32..=8 {
            assert!(
                !looks_like_bitmask(u),
                "looks_like_bitmask({u}) returned true - must be false for small values"
            );
        }
        // But 16 (first legal power-of-two) should still fire:
        assert!(looks_like_bitmask(16));
        // And 9..=15 should stay decimal too (too small for readability win).
        for u in 9_u32..=15 {
            assert!(
                !looks_like_bitmask(u),
                "looks_like_bitmask({u}) fires - values 9..=15 should stay decimal"
            );
        }
    }

    #[test]
    fn hex_does_not_emit_for_negatives_or_floats() {
        // Negatives stay decimal
        assert_eq!(emit_number(-256.0), "-256");
        assert_eq!(emit_number(-255.0), "-255");
        // Additional negative values per B0.44C spec
        assert_eq!(emit_number(-1.0), "-1");
        assert_eq!(emit_number(-100.0), "-100");
        assert_eq!(emit_number(-1000.0), "-1000");
        // Negative bitmask-shaped values - must still stay decimal
        assert_eq!(emit_number(-255.0), "-255");
        assert_eq!(emit_number(-4096.0), "-4096");
        for v in [-1.0_f64, -100.0, -1000.0, -255.0, -4096.0] {
            assert!(
                !emit_number(v).starts_with("0x") && !emit_number(v).starts_with("-0x"),
                "negative value {v} incorrectly rendered as hex: {}",
                emit_number(v)
            );
        }
        // Floats stay decimal - must contain '.' or 'e'
        let s = emit_number(1.5);
        assert!(s.contains('.') || s.contains('e'));
        let s2 = emit_number(0.5);
        assert!(s2.contains('.') || s2.contains('e'));
    }

    #[test]
    fn hex_handles_u32_max_without_overflow() {
        // u32::MAX must not panic on (u + 1) overflow
        assert_eq!(emit_number(u32::MAX as f64), "0xFFFFFFFF");
        // Above u32 - fall back to decimal (not a u32 mask)
        let big = (u32::MAX as f64) + 1.0;
        assert_eq!(emit_number(big), "4294967296");
    }

    // ---------- Long-string literals ----------

    #[test]
    fn long_string_used_for_embedded_newline() {
        let out = emit_string("line1\nline2");
        assert!(out.starts_with("[["), "expected long-string, got: {out}");
        assert!(out.ends_with("]]"));
        assert!(out.contains("line1\nline2"));
    }

    #[test]
    fn long_string_used_for_many_escapes() {
        // Three quotes triggers long-string
        let out = emit_string(r#"a"b"c"d"#);
        assert!(out.starts_with("[["), "expected long-string, got: {out}");
        assert!(out.contains(r#"a"b"c"d"#));
    }

    #[test]
    fn long_string_picks_higher_level_when_brackets_inside() {
        // String contains `]]` → must use `[=[ ... ]=]`
        let out = emit_string("foo\n]]bar");
        assert!(out.starts_with("[=["), "expected level-1, got: {out}");
        assert!(out.ends_with("]=]"));
    }

    #[test]
    fn long_string_ending_in_bracket_does_not_close_early() {
        // Content ending in `]` plus the closer `]]` reads `]]]`, which the
        // lexer closes after two brackets, leaving a stray `]`.
        let out = emit_string(
            "[%* %* remaining]
x]",
        );
        assert!(out.starts_with("[=["), "expected level-1, got: {out}");
        // Level 1 also closes early on content ending `]=`, so use level 2.
        let out = emit_string(
            "a
]]b]=",
        );
        assert!(out.starts_with("[==["), "expected level-2, got: {out}");
    }

    #[test]
    fn long_string_skipped_for_leading_newline() {
        // Luau eats leading newline of long-string → fall back to quoted form
        let out = emit_string("\nhello");
        assert!(out.starts_with('"'), "expected quoted, got: {out}");
        assert!(out.contains("\\n"));
    }

    #[test]
    fn long_string_skipped_for_non_ascii_or_control() {
        // NUL → must stay quoted
        let out = emit_string("foo\nbar\0baz");
        assert!(out.starts_with('"'), "expected quoted, got: {out}");
        // Non-ASCII byte → must stay quoted
        let out2 = emit_string("foo\nbar\u{00FF}");
        assert!(out2.starts_with('"'), "expected quoted, got: {out2}");
        // Other control char → must stay quoted
        let out3 = emit_string("foo\nbar\x01baz");
        assert!(out3.starts_with('"'), "expected quoted, got: {out3}");
    }

    #[test]
    fn long_string_skipped_for_short_clean_strings() {
        // Plain short string stays quoted
        assert_eq!(emit_string("hello"), "\"hello\"");
        // One backslash, no newline - stays quoted
        let out = emit_string("a\\b");
        assert!(out.starts_with('"'));
    }

    // ---------- Paren reduction ----------

    #[test]
    fn paren_pow_right_assoc_flat() {
        // a^b^c should emit flat (not a^(b^c))
        let e = binop(
            name("a"),
            BinOp::Pow,
            binop(name("b"), BinOp::Pow, name("c")),
        );
        assert_eq!(emit_expr(&e, 0), "a ^ b ^ c");
    }

    #[test]
    fn paren_pow_left_grouping_keeps_parens() {
        // (a^b)^c needs parens on left
        let e = binop(
            binop(name("a"), BinOp::Pow, name("b")),
            BinOp::Pow,
            name("c"),
        );
        assert_eq!(emit_expr(&e, 0), "(a ^ b) ^ c");
    }

    #[test]
    fn paren_concat_right_assoc_flat() {
        // a..b..c should emit flat
        let e = binop(
            name("a"),
            BinOp::Concat,
            binop(name("b"), BinOp::Concat, name("c")),
        );
        assert_eq!(emit_expr(&e, 0), "a .. b .. c");
    }

    #[test]
    fn paren_sub_left_assoc_keeps_right_parens() {
        // a-(b-c) MUST keep parens - left-assoc, equal-prec on right
        let e = binop(
            name("a"),
            BinOp::Sub,
            binop(name("b"), BinOp::Sub, name("c")),
        );
        assert_eq!(emit_expr(&e, 0), "a - (b - c)");
    }

    #[test]
    fn paren_sub_left_assoc_left_flat() {
        // (a-b)-c should be flat
        let e = binop(
            binop(name("a"), BinOp::Sub, name("b")),
            BinOp::Sub,
            name("c"),
        );
        assert_eq!(emit_expr(&e, 0), "a - b - c");
    }

    #[test]
    fn paren_lower_prec_child_keeps_parens() {
        // (a + b) * c - `+` has lower prec than `*`
        let e = binop(
            binop(name("a"), BinOp::Add, name("b")),
            BinOp::Mul,
            name("c"),
        );
        assert_eq!(emit_expr(&e, 0), "(a + b) * c");
        // a * (b + c)
        let e2 = binop(
            name("a"),
            BinOp::Mul,
            binop(name("b"), BinOp::Add, name("c")),
        );
        assert_eq!(emit_expr(&e2, 0), "a * (b + c)");
    }

    #[test]
    fn paren_higher_prec_child_no_parens() {
        // a + b * c - `*` has higher prec
        let e = binop(
            name("a"),
            BinOp::Add,
            binop(name("b"), BinOp::Mul, name("c")),
        );
        assert_eq!(emit_expr(&e, 0), "a + b * c");
        // a * b + c
        let e2 = binop(
            binop(name("a"), BinOp::Mul, name("b")),
            BinOp::Add,
            name("c"),
        );
        assert_eq!(emit_expr(&e2, 0), "a * b + c");
    }

    #[test]
    fn paren_add_left_assoc_flat() {
        // a+b+c should be flat (left-assoc, equal-prec on left = no parens)
        let e = binop(
            binop(name("a"), BinOp::Add, name("b")),
            BinOp::Add,
            name("c"),
        );
        assert_eq!(emit_expr(&e, 0), "a + b + c");
    }

    #[test]
    fn paren_add_left_assoc_right_grouping_keeps_parens() {
        // a + (b + c) - left-assoc, equal-prec on right needs parens
        let e = binop(
            name("a"),
            BinOp::Add,
            binop(name("b"), BinOp::Add, name("c")),
        );
        assert_eq!(emit_expr(&e, 0), "a + (b + c)");
    }

    #[test]
    fn paren_concat_left_grouping_keeps_parens() {
        // (a..b)..c - right-assoc parent, equal-prec on left needs parens
        let e = binop(
            binop(name("a"), BinOp::Concat, name("b")),
            BinOp::Concat,
            name("c"),
        );
        assert_eq!(emit_expr(&e, 0), "(a .. b) .. c");
    }

    // ---------- Phase B0.52P10: LocalFunction / MethodFunction / Ternary ----------

    fn func(params: Vec<&str>, is_vararg: bool, body: Vec<Stat>) -> Expr {
        Expr::Function {
            params: params.iter().map(|s| s.to_string()).collect(),
            is_vararg,
            body,
        }
    }

    fn emit_stmt_str(s: &Stat) -> String {
        let mut out = String::new();
        emit_stat(&mut out, s, 0);
        out
    }

    #[test]
    fn local_function_emits_shorthand() {
        // local function foo() end
        let s = Stat::LocalFunction {
            name: "foo".to_string(),
            func: func(vec![], false, vec![]),
        };
        let out = emit_stmt_str(&s);
        assert_eq!(out, "local function foo()\nend\n");
    }

    #[test]
    fn local_function_with_params_and_body() {
        // local function add(a, b) return a + b end
        let s = Stat::LocalFunction {
            name: "add".to_string(),
            func: func(
                vec!["a", "b"],
                false,
                vec![Stat::Return {
                    values: vec![binop(name("a"), BinOp::Add, name("b"))],
                }],
            ),
        };
        let out = emit_stmt_str(&s);
        assert_eq!(out, "local function add(a, b)\n    return a + b\nend\n");
    }

    #[test]
    fn local_function_with_vararg() {
        // local function pack(...) end
        let s = Stat::LocalFunction {
            name: "pack".to_string(),
            func: func(vec![], true, vec![]),
        };
        let out = emit_stmt_str(&s);
        assert_eq!(out, "local function pack(...)\nend\n");
        // mixed named + vararg
        let s2 = Stat::LocalFunction {
            name: "log".to_string(),
            func: func(vec!["level"], true, vec![]),
        };
        let out2 = emit_stmt_str(&s2);
        assert_eq!(out2, "local function log(level, ...)\nend\n");
    }

    #[test]
    fn local_function_defensive_fallback_on_non_function_expr() {
        // If `func` field is somehow not Expr::Function, fall back to assign
        // form rather than panicking.
        let s = Stat::LocalFunction {
            name: "x".to_string(),
            func: Expr::Number(42.0),
        };
        let out = emit_stmt_str(&s);
        assert_eq!(out, "local x = 42\n");
    }

    #[test]
    fn method_function_emits_colon_shorthand() {
        // function Obj:method(a) end  - `self` is implicit first param
        let s = Stat::MethodFunction {
            receiver: name("Obj"),
            method: "method".to_string(),
            is_method: true,
            func: func(vec!["self", "a"], false, vec![]),
        };
        let out = emit_stmt_str(&s);
        assert_eq!(out, "function Obj:method(a)\nend\n");
    }

    #[test]
    fn method_function_with_non_identifier_name_uses_assign_form() {
        // `function tbl2.nil(a)` and `function t["1"].1(a)` do not parse.
        let s = Stat::MethodFunction {
            receiver: name("tbl2"),
            method: "nil".to_string(),
            is_method: false,
            func: func(vec!["a"], false, vec![]),
        };
        assert_eq!(
            emit_stmt_str(&s),
            "tbl2[\"nil\"] = function(a)
end
"
        );
        let s = Stat::MethodFunction {
            receiver: Expr::Field {
                object: Box::new(name("tbl")),
                field: "1".to_string(),
            },
            method: "1".to_string(),
            is_method: false,
            func: func(vec!["a"], false, vec![]),
        };
        assert_eq!(
            emit_stmt_str(&s),
            "tbl[\"1\"][\"1\"] = function(a)
end
"
        );
        let s = Stat::MethodFunction {
            receiver: Expr::Field {
                object: Box::new(name("tbl")),
                field: "1".to_string(),
            },
            method: "go".to_string(),
            is_method: true,
            func: func(vec!["self", "a"], false, vec![]),
        };
        assert_eq!(
            emit_stmt_str(&s),
            "tbl[\"1\"].go = function(self, a)
end
"
        );
    }

    #[test]
    fn mid_block_terminators_are_wrapped_in_do_end() {
        let ret = Stat::Return { values: vec![] };
        let call = Stat::ExprStat(Expr::Call {
            func: Box::new(name("f")),
            args: vec![],
        });
        for (term, text) in [
            (ret.clone(), "return"),
            (Stat::Break, "break"),
            (Stat::Continue, "continue"),
        ] {
            let mut out = String::new();
            emit_block(&mut out, &[term.clone(), call.clone()], 0);
            assert_eq!(
                out,
                format!(
                    "do
    {text}
end
f()
"
                )
            );
            let mut last = String::new();
            emit_block(&mut last, &[call.clone(), term], 0);
            assert_eq!(
                last,
                format!(
                    "f()
{text}
"
                ),
                "last statement stays bare"
            );
        }
    }

    #[test]
    fn repeat_local_read_by_until_is_hoisted_past_a_continue() {
        let guard = Stat::If {
            condition: name("c"),
            then_body: vec![Stat::Continue],
            elseif_clauses: vec![],
            else_body: None,
        };
        let decl = Stat::Local {
            names: vec!["ready".to_string()],
            values: vec![name("g")],
        };
        let other = Stat::Local {
            names: vec!["unused".to_string()],
            values: vec![name("h")],
        };
        let s = Stat::Repeat {
            body: vec![guard.clone(), decl, other],
            condition: name("ready"),
        };
        let out = emit_stmt_str(&s);
        assert_eq!(
            out,
            "local ready
repeat
    if c then
        continue
    end
    ready = g
    local unused = h
until ready
"
        );
        // No continue before the local: untouched.
        let decl = Stat::Local {
            names: vec!["ready".to_string()],
            values: vec![name("g")],
        };
        let s = Stat::Repeat {
            body: vec![decl, guard],
            condition: name("ready"),
        };
        assert!(emit_stmt_str(&s).starts_with(
            "repeat
    local ready = g
"
        ));
    }

    #[test]
    fn assignment_to_an_arithmetic_expression_is_commented_not_emitted() {
        let s = Stat::Assign {
            targets: vec![Expr::BinOp {
                left: Box::new(name("v83")),
                op: BinOp::Add,
                right: Box::new(Expr::Number(3.0)),
            }],
            values: vec![Expr::Number(8.0)],
        };
        assert_eq!(emit_stmt_str(&s), "-- invalid lvalue: v83 + 3 = 8\n");
    }

    fn sfield(root: &str, field: &str) -> Expr {
        Expr::Field {
            object: Box::new(Expr::String(root.to_string())),
            field: field.to_string(),
        }
    }

    /// p3g_w4: a write through a register that really holds a string (Lua 5.1
    /// deobf-tools captures: `LOADK R12 "Frame"` then `SETTABLE R12 "Name"
    /// "Credit"`) is the statement `("Frame").Name = "Credit"`. That is valid
    /// Lua/Luau syntax (prefixexp `(exp)`), so it must be emitted, not turned
    /// into a comment: commenting it drops a statement the bytecode executes.
    #[test]
    fn string_rooted_field_assignment_is_emitted_not_commented() {
        let s = Stat::Assign {
            targets: vec![sfield("Frame", "Name")],
            values: vec![Expr::String("Credit".to_string())],
        };
        assert_eq!(emit_stmt_str(&s), "(\"Frame\").Name = \"Credit\"\n");
    }

    #[test]
    fn string_rooted_index_chain_assignment_is_emitted_not_commented() {
        // ("getfenv").getfenv[("getfenv").getfenv] = "getfenv"
        let s = Stat::Assign {
            targets: vec![Expr::Index {
                object: Box::new(sfield("getfenv", "getfenv")),
                key: Box::new(sfield("getfenv", "getfenv")),
            }],
            values: vec![Expr::String("getfenv".to_string())],
        };
        assert_eq!(
            emit_stmt_str(&s),
            "(\"getfenv\").getfenv[(\"getfenv\").getfenv] = \"getfenv\"\n"
        );
    }

    /// The emitted line starts with `(`; after another statement it must get
    /// the `;` disambiguator or Luau parses it as a call on the line above.
    #[test]
    fn string_rooted_assignment_after_a_statement_gets_the_semicolon() {
        let first = Stat::Assign {
            targets: vec![name("x")],
            values: vec![Expr::Field {
                object: Box::new(name("a")),
                field: "b".to_string(),
            }],
        };
        let second = Stat::Assign {
            targets: vec![sfield("Frame", "Parent")],
            values: vec![name("x")],
        };
        let mut out = String::new();
        emit_block(&mut out, &[first, second], 0);
        assert_eq!(out, "x = a.b\n;(\"Frame\").Parent = x\n");
    }

    /// Only a string-literal root is relaxed. A table-literal root such as
    /// `({})[k] = v` is the shape lifter mis-tracks produce (p3f_w2) and stays
    /// a comment.
    #[test]
    fn table_rooted_assignment_stays_commented() {
        let s = Stat::Assign {
            targets: vec![Expr::Index {
                object: Box::new(Expr::Table { fields: vec![] }),
                key: Box::new(name("k")),
            }],
            values: vec![name("v")],
        };
        assert!(
            emit_stmt_str(&s).starts_with("-- invalid lvalue: "),
            "{}",
            emit_stmt_str(&s)
        );
    }

    #[test]
    fn method_function_emits_dot_shorthand() {
        // function Obj.method(a) end  - no `self` param
        let s = Stat::MethodFunction {
            receiver: name("Obj"),
            method: "method".to_string(),
            is_method: false,
            func: func(vec!["a"], false, vec![]),
        };
        let out = emit_stmt_str(&s);
        assert_eq!(out, "function Obj.method(a)\nend\n");
    }

    #[test]
    fn method_function_with_field_receiver() {
        // function M.Class:init() end - receiver is a field expr
        let s = Stat::MethodFunction {
            receiver: Expr::Field {
                object: Box::new(name("M")),
                field: "Class".to_string(),
            },
            method: "init".to_string(),
            is_method: true,
            func: func(vec!["self"], false, vec![]),
        };
        let out = emit_stmt_str(&s);
        assert_eq!(out, "function M.Class:init()\nend\n");
    }

    #[test]
    fn method_function_with_vararg() {
        // function Obj:log(...) end
        let s = Stat::MethodFunction {
            receiver: name("Obj"),
            method: "log".to_string(),
            is_method: true,
            func: func(vec!["self"], true, vec![]),
        };
        let out = emit_stmt_str(&s);
        assert_eq!(out, "function Obj:log(...)\nend\n");
    }

    #[test]
    fn method_function_with_body() {
        // function Obj:greet(who) return who end
        let s = Stat::MethodFunction {
            receiver: name("Obj"),
            method: "greet".to_string(),
            is_method: true,
            func: func(
                vec!["self", "who"],
                false,
                vec![Stat::Return {
                    values: vec![name("who")],
                }],
            ),
        };
        let out = emit_stmt_str(&s);
        assert_eq!(out, "function Obj:greet(who)\n    return who\nend\n");
    }

    #[test]
    fn method_function_defensive_fallback_on_non_function_expr() {
        // If `func` is not Expr::Function, fall back to assign form
        let s = Stat::MethodFunction {
            receiver: name("Obj"),
            method: "x".to_string(),
            is_method: false,
            func: Expr::Number(5.0),
        };
        let out = emit_stmt_str(&s);
        assert_eq!(out, "Obj.x = 5\n");
    }

    #[test]
    fn ternary_uses_and_or_form_when_then_is_provably_truthy() {
        // cond and "yes" or "no"  - "yes" is a string literal (truthy)
        let e = Expr::Ternary {
            cond: Box::new(name("cond")),
            then_expr: Box::new(Expr::String("yes".to_string())),
            else_expr: Box::new(Expr::String("no".to_string())),
        };
        assert_eq!(emit_expr(&e, 0), r#"cond and "yes" or "no""#);
    }

    #[test]
    fn ternary_uses_and_or_form_for_table_then() {
        // cond and {1,2} or {} - table literal is always truthy
        let e = Expr::Ternary {
            cond: Box::new(name("cond")),
            then_expr: Box::new(Expr::Table {
                fields: vec![
                    TableField::Sequential(Expr::Number(1.0)),
                    TableField::Sequential(Expr::Number(2.0)),
                ],
            }),
            else_expr: Box::new(Expr::Table { fields: vec![] }),
        };
        let out = emit_expr(&e, 0);
        assert!(out.contains(" and "));
        assert!(out.contains(" or "));
        assert!(out.starts_with("cond"));
    }

    #[test]
    fn ternary_uses_and_or_for_non_truthy_then() {
        // Phase B0.107: always use and/or form since full_moon doesn't
        // support if-expressions.  x is Name (not provably truthy) but
        // we use and/or anyway - return-statement ternaries get expanded
        // to if-statement form in the Stat::Return handler.
        let e = Expr::Ternary {
            cond: Box::new(name("cond")),
            then_expr: Box::new(name("x")),
            else_expr: Box::new(name("y")),
        };
        assert_eq!(emit_expr(&e, 0), "cond and x or y");
    }

    #[test]
    fn ternary_uses_and_or_for_call_then() {
        // Phase B0.107: always and/or in expression context
        let e = Expr::Ternary {
            cond: Box::new(name("cond")),
            then_expr: Box::new(Expr::Call {
                func: Box::new(name("f")),
                args: vec![],
            }),
            else_expr: Box::new(Expr::Number(0.0)),
        };
        assert_eq!(emit_expr(&e, 0), "cond and f() or 0");
    }

    #[test]
    fn ternary_uses_and_or_for_bool_false_then() {
        // Phase B0.107 printed `cond and false or true`, which is constantly
        // `true`; p9_w24 prints the exact `not cond` for a false/true pair.
        let e = Expr::Ternary {
            cond: Box::new(name("cond")),
            then_expr: Box::new(Expr::Bool(false)),
            else_expr: Box::new(Expr::Bool(true)),
        };
        assert_eq!(emit_expr(&e, 0), "not cond");
    }

    #[test]
    fn ternary_uses_and_or_for_number_then() {
        // In Lua 0 is truthy - numeric literal is always safe
        let e = Expr::Ternary {
            cond: Box::new(name("cond")),
            then_expr: Box::new(Expr::Number(0.0)),
            else_expr: Box::new(Expr::Number(1.0)),
        };
        assert_eq!(emit_expr(&e, 0), "cond and 0 or 1");
    }

    #[test]
    fn ternary_parenthesised_when_used_as_prefix() {
        // (cond and "a" or "b").field  - ternary in prefix position
        let t = Expr::Ternary {
            cond: Box::new(name("cond")),
            then_expr: Box::new(Expr::String("a".to_string())),
            else_expr: Box::new(Expr::String("b".to_string())),
        };
        let e = Expr::Field {
            object: Box::new(t),
            field: "x".to_string(),
        };
        let out = emit_expr(&e, 0);
        assert!(out.starts_with('('), "expected parens, got: {out}");
        assert!(out.contains(").x"));
    }

    // ---------- Backwards-compat: existing shapes unchanged ----------

    #[test]
    fn backcompat_local_assign_still_works() {
        // Old shape: local foo = function() end should still emit correctly.
        let s = Stat::Local {
            names: vec!["foo".to_string()],
            values: vec![func(vec![], false, vec![])],
        };
        let out = emit_stmt_str(&s);
        assert_eq!(out, "local foo = function()\nend\n");
    }

    #[test]
    fn backcompat_assign_to_method_slot_still_works() {
        // Obj.method = function(self) end - old shape without MethodFunction
        let s = Stat::Assign {
            targets: vec![Expr::Field {
                object: Box::new(name("Obj")),
                field: "method".to_string(),
            }],
            values: vec![func(vec!["self"], false, vec![])],
        };
        let out = emit_stmt_str(&s);
        assert_eq!(out, "Obj.method = function(self)\nend\n");
    }

    #[test]
    fn backcompat_short_circuit_stays_binop() {
        // Explicit a and b written via BinOp must still work - Ternary is
        // opt-in only.
        let e = binop(name("cond"), BinOp::And, name("a"));
        assert_eq!(emit_expr(&e, 0), "cond and a");
        let e2 = binop(
            binop(name("cond"), BinOp::And, name("a")),
            BinOp::Or,
            name("b"),
        );
        assert_eq!(emit_expr(&e2, 0), "cond and a or b");
    }

    // ---------- Round-trip via Display-like path ----------

    #[test]
    fn roundtrip_local_function_compiles_shape() {
        // emit_block should handle LocalFunction inside a normal body.
        let stmts = vec![
            Stat::LocalFunction {
                name: "helper".to_string(),
                func: func(
                    vec!["x"],
                    false,
                    vec![Stat::Return {
                        values: vec![name("x")],
                    }],
                ),
            },
            Stat::Return {
                values: vec![Expr::Call {
                    func: Box::new(name("helper")),
                    args: vec![Expr::Number(1.0)],
                }],
            },
        ];
        let mut out = String::new();
        emit_block(&mut out, &stmts, 0);
        assert!(out.contains("local function helper(x)\n"));
        assert!(out.contains("    return x\n"));
        assert!(out.ends_with("return helper(1)\n"));
    }

    #[test]
    fn roundtrip_method_function_in_block() {
        // emit_block should handle MethodFunction alongside other statements.
        let stmts = vec![
            Stat::Local {
                names: vec!["Obj".to_string()],
                values: vec![Expr::Table { fields: vec![] }],
            },
            Stat::MethodFunction {
                receiver: name("Obj"),
                method: "init".to_string(),
                is_method: true,
                func: func(vec!["self"], false, vec![]),
            },
        ];
        let mut out = String::new();
        emit_block(&mut out, &stmts, 0);
        assert!(out.contains("local Obj = {}\n"));
        assert!(out.contains("function Obj:init()\n"));
        assert!(out.contains("end\n"));
    }

    #[test]
    fn roundtrip_ternary_inside_assignment() {
        // local x = cond and 1 or 2
        let stmts = vec![Stat::Local {
            names: vec!["x".to_string()],
            values: vec![Expr::Ternary {
                cond: Box::new(name("cond")),
                then_expr: Box::new(Expr::Number(1.0)),
                else_expr: Box::new(Expr::Number(2.0)),
            }],
        }];
        let mut out = String::new();
        emit_block(&mut out, &stmts, 0);
        assert_eq!(out, "local x = cond and 1 or 2\n");
    }

    #[test]
    fn return_ternary_non_truthy_expands_to_if_statement() {
        // Phase B0.107: return with non-truthy ternary expands to if-statement
        let stmts = vec![Stat::Return {
            values: vec![Expr::Ternary {
                cond: Box::new(name("cond")),
                then_expr: Box::new(name("x")),
                else_expr: Box::new(name("y")),
            }],
        }];
        let mut out = String::new();
        emit_block(&mut out, &stmts, 0);
        assert_eq!(out, "if cond then\n    return x\nelse\n    return y\nend\n");
    }

    #[test]
    fn return_ternary_nested_non_truthy_arm_expands_too() {
        // `if f then (if empty then return nil end; return g) else return nil end`
        // folded to nested ternaries must not emit `empty and nil or g`,
        // which returns g when `empty` holds.
        let inner = Expr::Ternary {
            cond: Box::new(name("empty")),
            then_expr: Box::new(Expr::Nil),
            else_expr: Box::new(name("g")),
        };
        let stmts = vec![Stat::Return {
            values: vec![Expr::Ternary {
                cond: Box::new(name("f")),
                then_expr: Box::new(inner),
                else_expr: Box::new(Expr::Nil),
            }],
        }];
        let mut out = String::new();
        emit_block(&mut out, &stmts, 0);
        assert_eq!(
            out,
            "if f then\n    if empty then\n        return nil\n    else\n        return g\n    end\nelse\n    return nil\nend\n"
        );
    }

    #[test]
    fn return_ternary_truthy_stays_inline() {
        // return cond and "yes" or "no" - string is provably truthy
        let stmts = vec![Stat::Return {
            values: vec![Expr::Ternary {
                cond: Box::new(name("cond")),
                then_expr: Box::new(Expr::String("yes".to_string())),
                else_expr: Box::new(Expr::String("no".to_string())),
            }],
        }];
        let mut out = String::new();
        emit_block(&mut out, &stmts, 0);
        assert_eq!(out, "return cond and \"yes\" or \"no\"\n");
    }

    #[test]
    fn local_ternary_non_truthy_expands_to_if_block() {
        // Phase B0.108: local x = <ternary with non-truthy then> →
        // local x; if cond then x = a else x = b end
        let stmts = vec![Stat::Local {
            names: vec!["x".to_string()],
            values: vec![Expr::Ternary {
                cond: Box::new(name("cond")),
                then_expr: Box::new(name("a")),
                else_expr: Box::new(name("b")),
            }],
        }];
        let mut out = String::new();
        emit_block(&mut out, &stmts, 0);
        assert_eq!(
            out,
            "local x\nif cond then\n    x = a\nelse\n    x = b\nend\n"
        );
    }

    #[test]
    fn local_ternary_truthy_stays_inline() {
        // Phase B0.108: local x = cond and "yes" or "no" - provably truthy
        let stmts = vec![Stat::Local {
            names: vec!["x".to_string()],
            values: vec![Expr::Ternary {
                cond: Box::new(name("cond")),
                then_expr: Box::new(Expr::String("yes".to_string())),
                else_expr: Box::new(Expr::String("no".to_string())),
            }],
        }];
        let mut out = String::new();
        emit_block(&mut out, &stmts, 0);
        assert_eq!(out, "local x = cond and \"yes\" or \"no\"\n");
    }

    #[test]
    fn assign_ternary_non_truthy_expands_to_if_block() {
        // Phase B0.108: x = <ternary with non-truthy then> →
        // if cond then x = a else x = b end
        let stmts = vec![Stat::Assign {
            targets: vec![name("x")],
            values: vec![Expr::Ternary {
                cond: Box::new(name("cond")),
                then_expr: Box::new(name("a")),
                else_expr: Box::new(name("b")),
            }],
        }];
        let mut out = String::new();
        emit_block(&mut out, &stmts, 0);
        assert_eq!(out, "if cond then\n    x = a\nelse\n    x = b\nend\n");
    }

    #[test]
    fn assign_ternary_truthy_stays_inline() {
        // Phase B0.108: x = cond and 42 or 0 - number is provably truthy
        let stmts = vec![Stat::Assign {
            targets: vec![name("x")],
            values: vec![Expr::Ternary {
                cond: Box::new(name("cond")),
                then_expr: Box::new(Expr::Number(42.0)),
                else_expr: Box::new(Expr::Number(0.0)),
            }],
        }];
        let mut out = String::new();
        emit_block(&mut out, &stmts, 0);
        assert_eq!(out, "x = cond and 42 or 0\n");
    }

    #[test]
    fn roundtrip_nested_ternary_uses_and_or() {
        // Phase B0.107: nested ternary always uses and/or form
        let inner = Expr::Ternary {
            cond: Box::new(name("c2")),
            then_expr: Box::new(name("a")),
            else_expr: Box::new(name("b")),
        };
        let outer = Expr::Ternary {
            cond: Box::new(name("c1")),
            then_expr: Box::new(inner),
            else_expr: Box::new(name("d")),
        };
        // Both levels use and/or; inner is parenthesized because Ternary
        // appears in parent-op context.
        let out = emit_expr(&outer, 0);
        assert_eq!(out, "c1 and (c2 and a or b) or d");
    }

    #[test]
    fn index_long_string_key_avoids_bracket_ambiguity() {
        // Phase B0.109: obj[[[str]]] → obj[ [[str]]] to avoid parse error
        let e = Expr::Index {
            object: Box::new(name("v0")),
            key: Box::new(Expr::String("foo\nbar".to_string())),
        };
        let out = emit_expr(&e, 0);
        // The string "foo\nbar" should render as long string [[foo\nbar]]
        // and be spaced from the opening [ to avoid [[[
        assert!(
            out.starts_with("v0[ "),
            "expected space after `[`, got: {out}"
        );
        assert!(
            !out.contains("[[["),
            "must not contain [[[ ambiguity: {out}"
        );
    }

    #[test]
    fn index_normal_key_no_extra_space() {
        // Normal index should NOT have extra space
        let e = Expr::Index {
            object: Box::new(name("t")),
            key: Box::new(Expr::Number(1.0)),
        };
        let out = emit_expr(&e, 0);
        assert_eq!(out, "t[1]");
    }

    // Phase B0.52P10: helper function tests.

    #[test]
    fn is_provably_truthy_accepts_known_truthy_literals() {
        assert!(is_provably_truthy(&Expr::Bool(true)));
        assert!(is_provably_truthy(&Expr::Number(0.0)));
        assert!(is_provably_truthy(&Expr::Number(1.0)));
        assert!(is_provably_truthy(&Expr::Number(-1.0)));
        assert!(is_provably_truthy(&Expr::String("".to_string())));
        assert!(is_provably_truthy(&Expr::String("x".to_string())));
        assert!(is_provably_truthy(&Expr::Table { fields: vec![] }));
        assert!(is_provably_truthy(&func(vec![], false, vec![])));
        assert!(is_provably_truthy(&Expr::Vector(0.0, 0.0, 0.0)));
        // `a or b` cannot be falsy once `b` cannot be.
        assert!(is_provably_truthy(&binop(
            name("x"),
            BinOp::Or,
            Expr::Number(-1.0)
        )));
        assert!(is_provably_truthy(&binop(
            Expr::Field {
                object: Box::new(name("t")),
                field: "n".to_string()
            },
            BinOp::Or,
            Expr::String("d".to_string())
        )));
        // Both sides of an `and` have to be truthy.
        assert!(is_provably_truthy(&binop(
            Expr::Number(1.0),
            BinOp::And,
            Expr::Number(2.0)
        )));
        assert!(is_provably_truthy(&Expr::Ternary {
            cond: Box::new(name("c")),
            then_expr: Box::new(Expr::Number(1.0)),
            else_expr: Box::new(Expr::String("a".to_string())),
        }));
    }

    #[test]
    fn is_provably_truthy_rejects_unproven_and_or_shapes() {
        // The right operand of `or` decides, and a bare name does not qualify.
        assert!(!is_provably_truthy(&binop(name("x"), BinOp::Or, name("y"))));
        assert!(!is_provably_truthy(&binop(
            Expr::Number(1.0),
            BinOp::Or,
            Expr::Nil
        )));
        // `a and b` is `a` when `a` is falsy, so a runtime left operand blocks it.
        assert!(!is_provably_truthy(&binop(
            name("x"),
            BinOp::And,
            Expr::Number(1.0)
        )));
        assert!(!is_provably_truthy(&binop(
            Expr::Number(1.0),
            BinOp::And,
            name("y")
        )));
        assert!(!is_provably_truthy(&Expr::Ternary {
            cond: Box::new(name("c")),
            then_expr: Box::new(Expr::Number(1.0)),
            else_expr: Box::new(Expr::Nil),
        }));
    }

    #[test]
    fn is_provably_truthy_rejects_falsy_and_runtime_shapes() {
        assert!(!is_provably_truthy(&Expr::Bool(false)));
        assert!(!is_provably_truthy(&Expr::Nil));
        assert!(!is_provably_truthy(&name("x")));
        assert!(!is_provably_truthy(&Expr::Call {
            func: Box::new(name("f")),
            args: vec![],
        }));
        assert!(!is_provably_truthy(&Expr::Field {
            object: Box::new(name("t")),
            field: "k".to_string(),
        }));
        assert!(!is_provably_truthy(&binop(
            name("a"),
            BinOp::Add,
            name("b")
        )));
        assert!(!is_provably_truthy(&Expr::UnOp {
            op: UnOp::Negate,
            operand: Box::new(name("x")),
        }));
        // Varargs can be nil
        assert!(!is_provably_truthy(&Expr::Varargs));
    }

    // ---------- Phase B0.94b: trailing nil strip in local declarations ----------

    #[test]
    fn b094b_local_nil_strips_to_bare_local() {
        // CORRECTED 19 Aug 2026: `local x = nil` now KEEPS its initialiser.
        //
        // This test pinned a COSMETIC choice, not a correctness property - the
        // two forms are identical to Lua. Measured on 623_Beesmas2024BQuests:
        // stripping rendered 110 declarations bare, and all six names the
        // semantic checker reported as `declared_never_assigned` were among
        // them. That file's bytecode carries 122 LOADNIL instructions, 12 of
        // them writing the register behind `v14`, so nil was genuinely the
        // assigned value. The strip destroyed the evidence and manufactured 61
        // false-positive defects corpus-wide (93 -> 32).
        let mut out = String::new();
        emit_stat(
            &mut out,
            &Stat::Local {
                names: vec!["x".into()],
                values: vec![Expr::Nil],
            },
            0,
        );
        assert_eq!(out.trim(), "local x = nil");
    }

    #[test]
    fn b094b_local_trailing_nils_stripped() {
        // local x, y = 1, nil → local x, y = 1
        let mut out = String::new();
        emit_stat(
            &mut out,
            &Stat::Local {
                names: vec!["x".into(), "y".into()],
                values: vec![Expr::Number(1.0), Expr::Nil],
            },
            0,
        );
        assert_eq!(out.trim(), "local x, y = 1");
    }

    #[test]
    fn b094b_local_all_nils_stripped() {
        // CORRECTED 19 Aug 2026, same reason as above: an all-nil initialiser
        // is kept. Trailing nils are still stripped when a REAL value survives
        // (see b094b_local_trailing_nils_stripped, unchanged and still passing).
        let mut out = String::new();
        emit_stat(
            &mut out,
            &Stat::Local {
                names: vec!["x".into(), "y".into()],
                values: vec![Expr::Nil, Expr::Nil],
            },
            0,
        );
        assert_eq!(out.trim(), "local x, y = nil, nil");
    }

    #[test]
    fn b094b_local_non_trailing_nil_preserved() {
        // local x, y = nil, 1 → stays as local x, y = nil, 1
        let mut out = String::new();
        emit_stat(
            &mut out,
            &Stat::Local {
                names: vec!["x".into(), "y".into()],
                values: vec![Expr::Nil, Expr::Number(1.0)],
            },
            0,
        );
        assert_eq!(out.trim(), "local x, y = nil, 1");
    }

    #[test]
    fn b094b_local_non_nil_preserved() {
        // local x = 42 → stays as local x = 42
        let mut out = String::new();
        emit_stat(
            &mut out,
            &Stat::Local {
                names: vec!["x".into()],
                values: vec![Expr::Number(42.0)],
            },
            0,
        );
        assert_eq!(out.trim(), "local x = 42");
    }

    // ---------- Phase B0.98: compound assignment ----------

    #[test]
    fn b098_add_compound_assignment() {
        // x = x + 1 → x += 1
        let s = Stat::Assign {
            targets: vec![name("x")],
            values: vec![binop(name("x"), BinOp::Add, Expr::Number(1.0))],
        };
        assert_eq!(emit_stmt_str(&s), "x += 1\n");
    }

    #[test]
    fn b098_sub_compound_assignment() {
        // count = count - 1 → count -= 1
        let s = Stat::Assign {
            targets: vec![name("count")],
            values: vec![binop(name("count"), BinOp::Sub, Expr::Number(1.0))],
        };
        assert_eq!(emit_stmt_str(&s), "count -= 1\n");
    }

    #[test]
    fn b098_mul_compound_assignment() {
        // scale = scale * 2 → scale *= 2
        let s = Stat::Assign {
            targets: vec![name("scale")],
            values: vec![binop(name("scale"), BinOp::Mul, Expr::Number(2.0))],
        };
        assert_eq!(emit_stmt_str(&s), "scale *= 2\n");
    }

    #[test]
    fn b098_div_compound_assignment() {
        // x = x / y → x /= y
        let s = Stat::Assign {
            targets: vec![name("x")],
            values: vec![binop(name("x"), BinOp::Div, name("y"))],
        };
        assert_eq!(emit_stmt_str(&s), "x /= y\n");
    }

    #[test]
    fn b098_idiv_no_compound_assignment() {
        // x = x // 2 stays as-is (Luau doesn't support //=)
        let s = Stat::Assign {
            targets: vec![name("x")],
            values: vec![binop(name("x"), BinOp::IDiv, Expr::Number(2.0))],
        };
        assert_eq!(emit_stmt_str(&s), "x = x // 2\n");
    }

    #[test]
    fn b098_mod_compound_assignment() {
        // x = x % 10 → x %= 10
        let s = Stat::Assign {
            targets: vec![name("x")],
            values: vec![binop(name("x"), BinOp::Mod, Expr::Number(10.0))],
        };
        assert_eq!(emit_stmt_str(&s), "x %= 10\n");
    }

    #[test]
    fn b098_pow_compound_assignment() {
        // x = x ^ 2 → x ^= 2
        let s = Stat::Assign {
            targets: vec![name("x")],
            values: vec![binop(name("x"), BinOp::Pow, Expr::Number(2.0))],
        };
        assert_eq!(emit_stmt_str(&s), "x ^= 2\n");
    }

    #[test]
    fn b098_concat_compound_assignment() {
        // s = s .. "!" → s ..= "!"
        let s = Stat::Assign {
            targets: vec![name("s")],
            values: vec![binop(name("s"), BinOp::Concat, Expr::String("!".into()))],
        };
        assert_eq!(emit_stmt_str(&s), "s ..= \"!\"\n");
    }

    #[test]
    fn b098_field_compound_assignment() {
        // self.x = self.x + delta → self.x += delta
        let field = Expr::Field {
            object: Box::new(name("self")),
            field: "x".to_string(),
        };
        let s = Stat::Assign {
            targets: vec![field.clone()],
            values: vec![binop(field, BinOp::Add, name("delta"))],
        };
        assert_eq!(emit_stmt_str(&s), "self.x += delta\n");
    }

    #[test]
    fn b098_no_compound_when_lhs_differs() {
        // x = y + 1  (target x ≠ left y) - normal assignment
        let s = Stat::Assign {
            targets: vec![name("x")],
            values: vec![binop(name("y"), BinOp::Add, Expr::Number(1.0))],
        };
        assert_eq!(emit_stmt_str(&s), "x = y + 1\n");
    }

    #[test]
    fn b098_no_compound_for_comparison_ops() {
        // x = x == y - comparison, no compound form
        let s = Stat::Assign {
            targets: vec![name("x")],
            values: vec![binop(name("x"), BinOp::Eq, name("y"))],
        };
        assert_eq!(emit_stmt_str(&s), "x = x == y\n");
    }

    #[test]
    fn b098_no_compound_for_logical_ops() {
        // x = x and y - logical, no compound form
        let s = Stat::Assign {
            targets: vec![name("x")],
            values: vec![binop(name("x"), BinOp::And, name("y"))],
        };
        assert_eq!(emit_stmt_str(&s), "x = x and y\n");
    }

    #[test]
    fn b098_no_compound_for_multi_assign() {
        // x, y = x + 1, y + 1 - multi-assignment stays normal
        let s = Stat::Assign {
            targets: vec![name("x"), name("y")],
            values: vec![
                binop(name("x"), BinOp::Add, Expr::Number(1.0)),
                binop(name("y"), BinOp::Add, Expr::Number(1.0)),
            ],
        };
        assert_eq!(emit_stmt_str(&s), "x, y = x + 1, y + 1\n");
    }

    #[test]
    fn b098_no_compound_for_non_binop_value() {
        // x = f() - value is a call, not a binop
        let s = Stat::Assign {
            targets: vec![name("x")],
            values: vec![Expr::Call {
                func: Box::new(name("f")),
                args: vec![],
            }],
        };
        assert_eq!(emit_stmt_str(&s), "x = f()\n");
    }
}

#[cfg(test)]
mod depth_cap_tests {
    use super::*;

    fn tower(levels: usize, wrap: impl Fn(Expr) -> Expr) -> Expr {
        (0..levels).fold(Expr::Name("x".to_string()), |e, _| wrap(e))
    }

    fn with_cap<T>(cap: usize, f: impl FnOnce() -> T) -> T {
        let caps = limits::DecodeLimits {
            max_emit_depth: cap,
            ..limits::DecodeLimits::default()
        };
        limits::with_limits(caps, f)
    }

    #[test]
    fn every_recursive_shape_stops_at_the_cap() {
        let paren = |e: Expr| Expr::Paren(Box::new(e));
        let field = |e: Expr| Expr::Field {
            object: Box::new(e),
            field: "f".to_string(),
        };
        let call = |e: Expr| Expr::Call {
            func: Box::new(Expr::Name("f".to_string())),
            args: vec![e],
        };
        let method = |e: Expr| Expr::MethodCall {
            object: Box::new(e),
            method: "m".to_string(),
            args: Vec::new(),
        };
        let binop = |e: Expr| Expr::BinOp {
            left: Box::new(e),
            op: BinOp::Add,
            right: Box::new(Expr::Number(1.0)),
        };
        for wrap in [&paren as &dyn Fn(Expr) -> Expr, &field, &call, &method, &binop] {
            let e = tower(64, wrap);
            let capped = with_cap(16, || emit_expr(&e, 0));
            assert!(capped.contains("[DEPTH CAP]"), "{capped}");
            let whole = with_cap(4096, || emit_expr(&e, 0));
            assert!(!whole.contains("[DEPTH CAP]"), "{whole}");
        }
        // The counter is released: a later render starts from zero.
        assert_eq!(EXPR_NESTING.with(std::cell::Cell::get), 0);
    }

    #[test]
    fn nesting_does_not_change_the_indent_of_a_function_argument() {
        let e = Expr::Call {
            func: Box::new(Expr::Name("f".to_string())),
            args: vec![Expr::Function {
                params: Vec::new(),
                is_vararg: false,
                body: vec![Stat::Break],
            }],
        };
        assert_eq!(emit_expr(&e, 0), "f(function()\n    break\nend)");
    }

    #[test]
    fn a_bnot_tower_is_linear() {
        let e = tower(64, |e| Expr::UnOp {
            op: UnOp::BNot,
            operand: Box::new(e),
        });
        assert_eq!(emit_expr(&e, 0).matches("bit32.bnot(").count(), 64);
    }
}

