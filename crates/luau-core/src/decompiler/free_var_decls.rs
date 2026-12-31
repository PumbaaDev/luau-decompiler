// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 PumbaaDev - https://github.com/PumbaaDev/luau-decompiler

//! Declare captured upvalues that no scope ever declares.
//!
//! ── THE BUG ─────────────────────────────────────────────────────────────
//! Measured on a 1,273-file corpus: **556 files, 2,118 occurrences** - 98.8%
//! of every provably-wrong defect found. One root cause, hit repeatedly.
//!
//! A closure that captures a parent local gets the reference but never the
//! declaration. From `PopperCam.lua`:
//!
//! ```luau
//! local function OnCameraSubjectChanged()
//!     v13 = true                      -- upvalue, never declared anywhere
//!     v8  = CameraSubject.Torso       -- upvalue, never declared anywhere
//! end
//! local function OnWorkspaceChanged2(arg1)
//!     CurrentCamera3 = CurrentCamera2 -- upvalue, never declared anywhere
//!     v7:disconnect()                 -- upvalue, never declared anywhere
//! end
//! ```
//!
//! The original had module-level `local` declarations that these closures
//! captured. Lifting kept the *uses* and lost the *declarations*, so the
//! output assigns to globals instead of the intended locals. It still parses,
//! which is exactly why marker-counting scored these files clean.
//!
//! Note this is a different problem from working out what an upvalue should be
//! *called*. A perfect name is still broken output if nothing declares it.
//! (An unwired `capture_chain.rs` used to attempt the naming half; it was never
//! declared as a module, and wiring it in was measured byte-identical on 400
//! corpus files, so it was deleted rather than finished.)
//!
//! ── THE FIX ─────────────────────────────────────────────────────────────
//! After lifting, walk the chunk and collect every name that is **assigned**
//! but never **bound**. Emit `local <names>` at the top of the chunk, which is
//! where the original module-level locals lived.
//!
//! ── WHY THIS IS SOUND ───────────────────────────────────────────────────
//! The pass only declares a name when ALL of these hold:
//!
//!   1. it is an assignment target somewhere in the chunk - a name that is
//!      only ever *read* is far more likely a global we do not know about,
//!      and declaring it would shadow that global to nil, which is a
//!      regression rather than a fix;
//!   2. no scope binds it - not a local, parameter, loop variable, or
//!      function name anywhere in the chunk;
//!   3. it is not a known Luau or Roblox global.
//!
//! Together these mean: assigned, undeclared, and not a global. In a
//! decompilation that is an upvalue whose declaration was lost. The one
//! remaining possibility is a script deliberately writing a new global, which
//! condition 3's list covers for the realistic cases and which is rare enough
//! in module code to be the right trade.
//!
//! Declaring at chunk top rather than at first use is deliberate: a capture
//! may be written in one closure and read in another that runs earlier, so
//! only the outermost scope is guaranteed to dominate every use.

use crate::ast::{Expr, Stat, TableField};
use std::collections::BTreeSet;

/// Globals that must never be shadowed by a generated declaration.
/// Shadowing one of these to `nil` turns working output into broken output.
const KNOWN_GLOBALS: &[&str] = &[
    // Luau base library
    "assert",
    "error",
    "getfenv",
    "getmetatable",
    "ipairs",
    "next",
    "pairs",
    "pcall",
    "print",
    "rawequal",
    "rawget",
    "rawlen",
    "rawset",
    "require",
    "select",
    "setfenv",
    "setmetatable",
    "tonumber",
    "tostring",
    "type",
    "typeof",
    "unpack",
    "xpcall",
    "newproxy",
    "loadstring",
    "collectgarbage",
    "coroutine",
    "debug",
    "math",
    "os",
    "string",
    "table",
    "utf8",
    "bit32",
    "buffer",
    "task",
    "vector",
    "_G",
    "_VERSION",
    "shared",
    // Roblox globals and common types
    "game",
    "workspace",
    "script",
    "Enum",
    "Instance",
    "Vector2",
    "Vector3",
    "CFrame",
    "Color3",
    "BrickColor",
    "UDim",
    "UDim2",
    "Ray",
    "Rect",
    "Region3",
    "TweenInfo",
    "NumberRange",
    "NumberSequence",
    "ColorSequence",
    "PhysicalProperties",
    "Random",
    "Faces",
    "Axes",
    "DateTime",
    "Font",
    "OverlapParams",
    "RaycastParams",
    "PathWaypoint",
    "delay",
    "spawn",
    "wait",
    "tick",
    "time",
    "elapsedTime",
    "settings",
    "UserSettings",
    "PluginManager",
    "DebuggerManager",
    "stats",
    "version",
    "warn",
];

pub(crate) fn is_known_global(name: &str) -> bool {
    KNOWN_GLOBALS.contains(&name)
}

/// Is this a name the decompiler invented, rather than one recovered from
/// debug info or the constant table?
///
/// Matches `v0`, `v30`, `upval_3`, `cap_1`, `arg_2` - shapes no real Luau or
/// Roblox global ever has. That matters: a read-only name of this shape is
/// provably ours, so declaring it cannot shadow anything that exists.
fn is_generated_name(name: &str) -> bool {
    for prefix in ["upval_", "cap_", "arg_", "field_"] {
        if let Some(rest) = name.strip_prefix(prefix) {
            return !rest.is_empty() && rest.chars().all(|c| c.is_ascii_digit());
        }
    }
    // `v12` but not `v`, `vec`, `value`
    if let Some(rest) = name.strip_prefix('v') {
        return !rest.is_empty() && rest.chars().all(|c| c.is_ascii_digit());
    }
    false
}

/// Names bound, names assigned, and names merely read.
#[derive(Default)]
struct Scan {
    bound: BTreeSet<String>,
    assigned: BTreeSet<String>,
    /// Read but never written. Only actionable for generated names - see
    /// [`is_generated_name`].
    read: BTreeSet<String>,
    /// Read at least once OUTSIDE any closure body.
    ///
    /// This is the discriminant that separates a genuine captured upvalue from
    /// a value the lifter dropped. A capture, by definition, is a reference
    /// from inside a nested function to a name in an enclosing scope - so a
    /// real capture is read INSIDE a closure. A name read at chunk top level
    /// that nothing ever assigns is not a capture; it is a hole.
    ///
    /// Declaring a hole is worse than leaving it undeclared, because it makes
    /// the output parse while every use evaluates to nil. See the admission
    /// rules in [`declare_free_vars`].
    read_outside_closure: BTreeSet<String>,
    /// Closure nesting depth during the walk. 0 == chunk top level.
    closure_depth: usize,
}

/// Insert declarations for captured upvalues that nothing declares.
/// Returns the names declared, for diagnostics.
pub fn declare_free_vars(body: &mut Vec<Stat>, globals: &std::collections::HashSet<String>) -> Vec<String> {
    localize_table_orphans(body, globals);
    drop_dead_table_seeds(body);
    let mut scan = Scan::default();
    scan_stats(body, &mut scan);

    // Two sources, with deliberately different admission rules.
    //
    //   assigned  - any name written but never bound. Writing to an
    //               undeclared name is an upvalue whose declaration was lost.
    //
    //   read-only - ONLY names the decompiler invented (`v30`, `upval_3`).
    //               An upvalue a closure merely reads is still an upvalue,
    //               and this is the majority case: the first version of this
    //               pass skipped all read-only names and left 48 of 53
    //               defects standing. But an unrecognised name that is only
    //               read could be a real global, and declaring that would
    //               shadow it to nil - turning working output into broken
    //               output. Restricting to generated shapes removes that
    //               risk entirely, since nothing real is ever named `v30`.
    let mut free: BTreeSet<String> = scan
        .assigned
        .iter()
        .filter(|n| !scan.bound.contains(*n))
        .filter(|n| !is_known_global(n))
        .filter(|n| !globals.contains(*n))
        .filter(|n| !n.is_empty())
        .cloned()
        .collect();

    // Read-only names: declare ONLY if the reads are consistent with a capture.
    //
    // ── WHY THIS GUARD EXISTS ───────────────────────────────────────────
    // The earlier version declared every generated read-only name. It took
    // `undefined_local` from 48 to 0 and that was reported as a fix. It was
    // not: the win conflated two different situations.
    //
    //   * a genuine captured upvalue missing its declaration -> declaring is right
    //   * a value the lifter dropped                          -> declaring is WRONG
    //
    // The second case is worse than the defect it replaces, because it is
    // silent. `undefined_local` cannot see it - the name IS declared - so the
    // output parses while every use evaluates to nil.
    //
    // Measured cost of getting this wrong: on a 628-script corpus a check that
    // free_var_decls could not hide from (`declared_never_assigned`) put the
    // clean rate at 13.7%, not the 94.9% reported while the masking was in
    // place. 532 of 628 files carried silently-nil values.
    //
    // Concretely, `ReplicatedStorage.Badges` inlines a helper at 25 call sites
    // with only its receiver substituted:
    //
    //     if Honey.Count then
    //         Honey.Count = v12      -- declared at chunk top, never assigned
    //     end
    //
    // - so 25 badge counts silently became nil.
    //
    // ── THE DISCRIMINANT ────────────────────────────────────────────────
    // A capture is BY DEFINITION a reference from inside a nested function to a
    // name in an enclosing scope. So a real capture is read INSIDE a closure.
    // A generated name read at chunk top level that nothing ever assigns is not
    // a capture - it is a hole where the lifter dropped a value.
    //
    // Declaring holes hides them. Leaving them undeclared keeps them visible to
    // `undefined_local`, which is the honest outcome: still broken, but broken
    // in a way the tooling reports.
    for n in &scan.read {
        if scan.bound.contains(n) || is_known_global(n) || !is_generated_name(n) {
            continue;
        }
        // Read only from inside closures -> consistent with a capture.
        if !scan.read_outside_closure.contains(n) {
            free.insert(n.clone());
        }
        // Otherwise: leave undeclared on purpose, so the defect stays visible.
    }

    let free: Vec<String> = free.into_iter().collect();

    // Emitted here rather than at each mint site because this is the only point
    // that knows which branch hoisted the name -- ASSIGNED names are written
    // somewhere in the body and are defensible, READONLY ones evaluate to nil.
    if crate::decompiler::mint_trace::enabled() {
        for n in &free {
            let branch = if scan.assigned.contains(n) {
                "ASSIGNED"
            } else {
                "READONLY"
            };
            let in_closure = scan.read.contains(n) && !scan.read_outside_closure.contains(n);
            eprintln!(
                "MINT\t{}\t{}\tinclosure={}\tsites={}",
                branch,
                n,
                in_closure,
                crate::decompiler::mint_trace::sites_for(n)
            );
        }
        crate::decompiler::mint_trace::clear();
    }

    if free.is_empty() {
        return free;
    }

    // Chunk top, but after any leading comment header so the banner stays put.
    let insert_at = body
        .iter()
        .position(|s| !matches!(s, Stat::Comment(_)))
        .unwrap_or(0);

    body.insert(
        insert_at,
        Stat::Local {
            names: free.clone(),
            values: Vec::new(),
        },
    );
    free
}

// ── Table orphans: declare where the constructor runs ───────────────────

/// Give an orphan table binding the scope of the statement that creates it.
///
/// A register bound to a fresh table (`NEWTABLE` / `DUPTABLE`) is written with
/// `name = { ... }`. When the lifter believes the register is already declared
/// but no `local` for it survives, the statement stays a bare assignment and
/// the chunk-top hoist below turns it into ONE file-level variable shared by
/// every call of the enclosing function:
///
/// ```luau
/// local tbl7                      -- file level: shared across extend() calls
/// local function extend(self, name)
///     tbl7 = { __componentName = name }
///     tbl7.__index = tbl7
///     function tbl7.__ctor() ... end
///     return tbl7
/// end
/// ```
///
/// (ReactBaseClasses `extend`: the bytecode builds a new class table per call.)
///
/// When the FIRST occurrence of an orphan name is a `name = <table>` statement
/// and every other occurrence in the chunk lies in the same block after it,
/// nothing before that statement can observe the name, so rewriting it to
/// `local name = <table>` is exactly the original scope. Anything less certain
/// (a use elsewhere, a first occurrence that is not a table constructor) is
/// left to the chunk-top hoist, as before. Statements directly at chunk level
/// are skipped: that is where the hoist already puts the declaration.
fn localize_table_orphans(body: &mut Vec<Stat>, globals: &std::collections::HashSet<String>) {
    let mut scan = Scan::default();
    scan_stats(body, &mut scan);
    let orphans: Vec<String> = scan
        .assigned
        .iter()
        .filter(|n| !scan.bound.contains(*n) && !is_known_global(n) && !globals.contains(*n) && !n.is_empty())
        .cloned()
        .collect();
    for name in orphans {
        let total = count_name_stats(body, &name);
        for stat in body.iter_mut() {
            if localize_in_stat(stat, &name, total) {
                break;
            }
        }
    }
}

/// Every statement block that hangs directly off `stat`: branch and loop
/// bodies, and the bodies of function expressions reachable without crossing
/// another expression (`local function f`, `x = function`, `f(function)`).
fn child_blocks(stat: &mut Stat) -> Vec<&mut Vec<Stat>> {
    match stat {
        Stat::If {
            then_body,
            elseif_clauses,
            else_body,
            ..
        } => {
            let mut v: Vec<&mut Vec<Stat>> = vec![then_body];
            v.extend(elseif_clauses.iter_mut().map(|(_, b)| b));
            if let Some(b) = else_body {
                v.push(b);
            }
            v
        }
        Stat::While { body, .. }
        | Stat::Repeat { body, .. }
        | Stat::NumericFor { body, .. }
        | Stat::GenericFor { body, .. }
        | Stat::DoBlock { body } => vec![body],
        Stat::LocalFunction { func, .. } | Stat::MethodFunction { func, .. } => {
            function_blocks(func)
        }
        Stat::Local { values, .. } | Stat::Assign { values, .. } | Stat::Return { values } => {
            values.iter_mut().flat_map(function_blocks).collect()
        }
        Stat::ExprStat(e) => function_blocks(e),
        Stat::Break | Stat::Continue | Stat::Comment(_) => Vec::new(),
    }
}

/// A function expression, or a call whose arguments are function expressions
/// (`signal:Connect(function() ... end)`).
pub(super) fn function_blocks(expr: &mut Expr) -> Vec<&mut Vec<Stat>> {
    match expr {
        Expr::Function { body, .. } => vec![body],
        Expr::Call { args, .. } | Expr::MethodCall { args, .. } => {
            args.iter_mut().flat_map(function_blocks).collect()
        }
        _ => Vec::new(),
    }
}

fn localize_in_stat(stat: &mut Stat, name: &str, total: usize) -> bool {
    child_blocks(stat)
        .into_iter()
        .any(|b| localize_in_block(b, name, total))
}

fn localize_in_block(block: &mut Vec<Stat>, name: &str, total: usize) -> bool {
    for i in 0..block.len() {
        if is_table_assign_to(&block[i], name)
            && has_self_store(&block[i + 1..], name)
            && count_name_stats(&block[i..], name) == total
        {
            if let Stat::Assign { values, .. } = &block[i] {
                block[i] = Stat::Local {
                    names: vec![name.to_string()],
                    values: values.clone(),
                };
            }
            return true;
        }
        if localize_in_stat(&mut block[i], name, total) {
            return true;
        }
    }
    false
}

/// Drop a generated `local tblN = {}` seed that nothing can observe.
///
/// A branch-merge seed can declare the register before an `if`, and the arm
/// that really builds the table then re-assigns it. If every later occurrence
/// of the name sits in one nested block at or after a `tblN = <table>`
/// statement, the seed value is never read: the assignment becomes the
/// declaration and the seed goes. Only `tbl` names are touched, because those
/// are the decompiler's own names for constructed tables.
fn drop_dead_table_seeds(block: &mut Vec<Stat>) {
    let mut i = 0;
    while i < block.len() {
        let name = match &block[i] {
            Stat::Local { names, values }
                if names.len() == 1
                    && names[0].starts_with("tbl")
                    && matches!(values.as_slice(), [Expr::Table { fields }] if fields.is_empty()) =>
            {
                Some(names[0].clone())
            }
            _ => None,
        };
        if let Some(name) = name {
            let total = count_name_stats(&block[i + 1..], &name);
            let moved = total > 0
                && block[i + 1..]
                    .iter_mut()
                    .any(|s| localize_in_stat(s, &name, total));
            if moved {
                block.remove(i);
                continue;
            }
        }
        i += 1;
    }
    for stat in block.iter_mut() {
        for child in child_blocks(stat) {
            drop_dead_table_seeds(child);
        }
    }
}

/// Does a statement store the table into itself (`t.__index = t`)?
///
/// That store is what made the lifter bind the table (a parked constructor
/// would have been cloned empty), so it marks the population this pass exists
/// for. Tables that were already hoisted before that rule are left alone.
fn has_self_store(stats: &[Stat], name: &str) -> bool {
    stats.iter().any(|s| match s {
        Stat::Assign { targets, values } => {
            values.len() == 1
                && matches!(&values[0], Expr::Name(n) if n == name)
                && targets.iter().any(|t| match t {
                    Expr::Field { object, .. } | Expr::Index { object, .. } => {
                        matches!(object.as_ref(), Expr::Name(n) if n == name)
                    }
                    _ => false,
                })
        }
        _ => false,
    })
}

fn is_table_assign_to(stat: &Stat, name: &str) -> bool {
    matches!(
        stat,
        Stat::Assign { targets, values }
            if targets.len() == 1
                && values.len() == 1
                && matches!(&targets[0], Expr::Name(n) if n == name)
                && matches!(&values[0], Expr::Table { .. })
    )
}

/// Every occurrence of `name` as an identifier (reads and assignment targets),
/// at any closure depth.
pub(super) fn count_name_stats(stats: &[Stat], name: &str) -> usize {
    stats.iter().map(|s| count_name_stat(s, name)).sum()
}

pub(super) fn count_name_stat(stat: &Stat, name: &str) -> usize {
    match stat {
        Stat::Local { values, .. } | Stat::Return { values } => {
            values.iter().map(|v| count_name_expr(v, name)).sum()
        }
        Stat::Assign { targets, values } => {
            targets
                .iter()
                .map(|t| count_name_expr(t, name))
                .sum::<usize>()
                + values
                    .iter()
                    .map(|v| count_name_expr(v, name))
                    .sum::<usize>()
        }
        Stat::If {
            condition,
            then_body,
            elseif_clauses,
            else_body,
        } => {
            count_name_expr(condition, name)
                + count_name_stats(then_body, name)
                + elseif_clauses
                    .iter()
                    .map(|(c, b)| count_name_expr(c, name) + count_name_stats(b, name))
                    .sum::<usize>()
                + else_body.as_ref().map_or(0, |b| count_name_stats(b, name))
        }
        Stat::While { condition, body } | Stat::Repeat { body, condition } => {
            count_name_expr(condition, name) + count_name_stats(body, name)
        }
        Stat::NumericFor {
            start,
            stop,
            step,
            body,
            ..
        } => {
            count_name_expr(start, name)
                + count_name_expr(stop, name)
                + step.as_ref().map_or(0, |s| count_name_expr(s, name))
                + count_name_stats(body, name)
        }
        Stat::GenericFor {
            iterators, body, ..
        } => {
            iterators
                .iter()
                .map(|e| count_name_expr(e, name))
                .sum::<usize>()
                + count_name_stats(body, name)
        }
        Stat::DoBlock { body } => count_name_stats(body, name),
        Stat::ExprStat(e) => count_name_expr(e, name),
        Stat::LocalFunction { func, .. } => count_name_expr(func, name),
        Stat::MethodFunction { receiver, func, .. } => {
            count_name_expr(receiver, name) + count_name_expr(func, name)
        }
        Stat::Break | Stat::Continue | Stat::Comment(_) => 0,
    }
}

pub(super) fn count_name_expr(expr: &Expr, name: &str) -> usize {
    match expr {
        Expr::Interp(parts) => crate::ast::InterpPart::values(parts).map(|v| count_name_expr(v, name)).sum(),
        Expr::Name(n) => usize::from(n == name),
        Expr::Field { object, .. } => count_name_expr(object, name),
        Expr::Index { object, key } => count_name_expr(object, name) + count_name_expr(key, name),
        Expr::BinOp { left, right, .. } => {
            count_name_expr(left, name) + count_name_expr(right, name)
        }
        Expr::UnOp { operand, .. } => count_name_expr(operand, name),
        Expr::Call { func, args } => {
            count_name_expr(func, name)
                + args.iter().map(|a| count_name_expr(a, name)).sum::<usize>()
        }
        Expr::MethodCall { object, args, .. } => {
            count_name_expr(object, name)
                + args.iter().map(|a| count_name_expr(a, name)).sum::<usize>()
        }
        Expr::Function { body, .. } => count_name_stats(body, name),
        Expr::Table { fields } => fields
            .iter()
            .map(|f| match f {
                TableField::Sequential(v) | TableField::Named(_, v) => count_name_expr(v, name),
                TableField::Indexed(k, v) => count_name_expr(k, name) + count_name_expr(v, name),
            })
            .sum(),
        Expr::Ternary {
            cond,
            then_expr,
            else_expr,
        } => {
            count_name_expr(cond, name)
                + count_name_expr(then_expr, name)
                + count_name_expr(else_expr, name)
        }
        Expr::Paren(inner) => count_name_expr(inner, name),
        Expr::Nil
        | Expr::Bool(_)
        | Expr::Number(_)
        | Expr::String(_)
        | Expr::Varargs
        | Expr::Vector(..) => 0,
    }
}

// ── Scanning ────────────────────────────────────────────────────────────

fn scan_stats(stats: &[Stat], out: &mut Scan) {
    for s in stats {
        scan_stat(s, out);
    }
}

fn scan_stat(stat: &Stat, out: &mut Scan) {
    match stat {
        Stat::Local { names, values } => {
            for n in names {
                out.bound.insert(n.clone());
            }
            for v in values {
                scan_expr(v, out);
            }
        }
        Stat::Assign { targets, values } => {
            for t in targets {
                // A bare `Name` target is an assignment to that identifier.
                // `a.b = x` and `a[k] = x` assign to a FIELD of `a`, which
                // still requires `a` to exist - recorded as a read below.
                if let Expr::Name(n) = t {
                    out.assigned.insert(n.clone());
                } else {
                    scan_expr(t, out);
                }
            }
            for v in values {
                scan_expr(v, out);
            }
        }
        Stat::If {
            condition,
            then_body,
            elseif_clauses,
            else_body,
        } => {
            scan_expr(condition, out);
            scan_stats(then_body, out);
            for (c, b) in elseif_clauses {
                scan_expr(c, out);
                scan_stats(b, out);
            }
            if let Some(b) = else_body {
                scan_stats(b, out);
            }
        }
        Stat::While { condition, body } => {
            scan_expr(condition, out);
            scan_stats(body, out);
        }
        Stat::Repeat { body, condition } => {
            scan_stats(body, out);
            scan_expr(condition, out);
        }
        Stat::NumericFor {
            var,
            start,
            stop,
            step,
            body,
        } => {
            out.bound.insert(var.clone());
            scan_expr(start, out);
            scan_expr(stop, out);
            if let Some(s) = step {
                scan_expr(s, out);
            }
            scan_stats(body, out);
        }
        Stat::GenericFor {
            vars,
            iterators,
            body,
        } => {
            for v in vars {
                out.bound.insert(v.clone());
            }
            for it in iterators {
                scan_expr(it, out);
            }
            scan_stats(body, out);
        }
        Stat::Return { values } => {
            for v in values {
                scan_expr(v, out);
            }
        }
        Stat::DoBlock { body } => scan_stats(body, out),
        Stat::ExprStat(e) => scan_expr(e, out),
        Stat::LocalFunction { name, func } => {
            out.bound.insert(name.clone());
            scan_expr(func, out);
        }
        Stat::MethodFunction { receiver, func, .. } => {
            scan_expr(receiver, out);
            scan_expr(func, out);
        }
        Stat::Break | Stat::Continue | Stat::Comment(_) => {}
    }
}

fn scan_expr(expr: &Expr, out: &mut Scan) {
    match expr {
        Expr::Interp(parts) => crate::ast::InterpPart::values(parts).for_each(|v| scan_expr(v, out)),
        // Reads are recorded separately from writes. They are only ever
        // actionable for decompiler-generated names - see the admission
        // rules in `declare_free_vars`.
        Expr::Name(n) => {
            out.read.insert(n.clone());
            if out.closure_depth == 0 {
                out.read_outside_closure.insert(n.clone());
            }
        }
        Expr::Field { object, .. } => scan_expr(object, out),
        Expr::Index { object, key } => {
            scan_expr(object, out);
            scan_expr(key, out);
        }
        Expr::BinOp { left, right, .. } => {
            scan_expr(left, out);
            scan_expr(right, out);
        }
        Expr::UnOp { operand, .. } => scan_expr(operand, out),
        Expr::Call { func, args } => {
            scan_expr(func, out);
            for a in args {
                scan_expr(a, out);
            }
        }
        Expr::MethodCall { object, args, .. } => {
            scan_expr(object, out);
            for a in args {
                scan_expr(a, out);
            }
        }
        Expr::Function { params, body, .. } => {
            // Parameters bind INSIDE the closure. Recording them as bound
            // chunk-wide is intentional and conservative: it can only cause
            // us to declare fewer names, never more, so it cannot introduce
            // a shadowing regression.
            for p in params {
                out.bound.insert(p.clone());
            }
            // Track nesting so reads can be attributed to inside-a-closure
            // (a possible capture) or chunk top level (never a capture).
            out.closure_depth += 1;
            scan_stats(body, out);
            out.closure_depth -= 1;
        }
        Expr::Table { fields } => {
            for f in fields {
                match f {
                    TableField::Sequential(v) => scan_expr(v, out),
                    TableField::Named(_, value) => scan_expr(value, out),
                    TableField::Indexed(key, value) => {
                        scan_expr(key, out);
                        scan_expr(value, out);
                    }
                }
            }
        }
        Expr::Ternary {
            cond,
            then_expr,
            else_expr,
        } => {
            scan_expr(cond, out);
            scan_expr(then_expr, out);
            scan_expr(else_expr, out);
        }
        Expr::Paren(inner) => scan_expr(inner, out),
        Expr::Nil
        | Expr::Bool(_)
        | Expr::Number(_)
        | Expr::String(_)
        | Expr::Varargs
        | Expr::Vector(..) => {}
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn name(n: &str) -> Expr {
        Expr::Name(n.to_string())
    }

    /// The PopperCam shape: a closure assigns to a captured upvalue that
    /// nothing declares.
    #[test]
    fn declares_assigned_but_unbound() {
        let mut body = vec![Stat::LocalFunction {
            name: "f".into(),
            func: Expr::Function {
                params: vec![],
                is_vararg: false,
                body: vec![Stat::Assign {
                    targets: vec![name("v7")],
                    values: vec![Expr::Bool(true)],
                }],
            },
        }];
        let declared = declare_free_vars(&mut body, &std::collections::HashSet::new());
        assert_eq!(declared, vec!["v7".to_string()]);
        assert!(matches!(&body[0], Stat::Local { names, .. } if names == &vec!["v7".to_string()]));
    }

    /// Writing to a real global must NOT be shadowed - that would turn
    /// working output into broken output.
    #[test]
    fn never_shadows_known_globals() {
        let mut body = vec![Stat::Assign {
            targets: vec![name("workspace")],
            values: vec![Expr::Nil],
        }];
        let declared = declare_free_vars(&mut body, &std::collections::HashSet::new());
        assert!(
            declared.is_empty(),
            "must not declare a known global: {:?}",
            declared
        );
    }

    /// An UNRECOGNISED name that is only read is left alone - it may be a
    /// global we do not know about, and declaring it would shadow it to nil.
    #[test]
    fn unknown_read_only_name_is_left_alone() {
        let mut body = vec![Stat::ExprStat(Expr::Call {
            func: Box::new(name("SomeUnknownGlobal")),
            args: vec![],
        })];
        let declared = declare_free_vars(&mut body, &std::collections::HashSet::new());
        assert!(
            declared.is_empty(),
            "read-only name declared: {:?}",
            declared
        );
    }

    // ── Read-only generated names: WHERE the read happens decides ─────────
    //
    // These two tests differ in exactly one thing - whether the read sits
    // inside a closure - and they must disagree about the outcome. That
    // difference IS the pass's central judgement, so it is pinned from both
    // sides.
    //
    // An earlier version declared every generated read-only name. It took
    // `undefined_local` from 48 to 0 and was reported as a fix; it was
    // masking. The check that free_var_decls cannot hide from
    // (`declared_never_assigned`) later put the corpus clean rate at 13.7%,
    // not the 94.9% claimed while the masking was in place - 532 of 628 files
    // carried values that were declared and then never assigned.

    /// A generated name read ONLY from inside a closure is a captured upvalue
    /// whose declaration was lost. Declaring it at chunk top is the fix this
    /// pass exists for.
    #[test]
    fn generated_name_read_only_inside_a_closure_is_declared() {
        let mut body = vec![Stat::LocalFunction {
            name: "f".into(),
            func: Expr::Function {
                params: vec![],
                is_vararg: false,
                body: vec![Stat::ExprStat(Expr::Call {
                    func: Box::new(name("print")),
                    args: vec![name("v30")],
                })],
            },
        }];
        let declared = declare_free_vars(&mut body, &std::collections::HashSet::new());
        assert_eq!(
            declared,
            vec!["v30".to_string()],
            "a name referenced from inside a nested function, and bound by no \
             scope, is a capture - declaring it is the whole point of the pass"
        );
    }

    /// The same name read at chunk top level is NOT a capture - a capture is by
    /// definition a reference from inside a nested function. It is a hole where
    /// the lifter dropped a value, and it must stay undeclared so
    /// `undefined_local` keeps reporting it.
    ///
    /// Declaring it would be worse than the defect it replaces, because the
    /// output would parse while every use evaluated to nil - silently.
    #[test]
    fn generated_name_read_at_top_level_stays_undeclared() {
        let mut body = vec![Stat::Local {
            names: vec!["x".into()],
            values: vec![Expr::BinOp {
                left: Box::new(name("v30")),
                op: crate::ast::BinOp::Add,
                right: Box::new(name("v29")),
            }],
        }];
        let declared = declare_free_vars(&mut body, &std::collections::HashSet::new());
        assert!(
            declared.is_empty(),
            "declared {:?} - a top-level read-only name is a dropped value, not \
             a capture. Declaring it hides the defect instead of fixing it.",
            declared
        );
    }

    /// The generated-name test must be tight: real identifiers that merely
    /// start with `v` are not ours and must never be declared.
    #[test]
    fn generated_name_test_is_tight() {
        assert!(is_generated_name("v0"));
        assert!(is_generated_name("v30"));
        assert!(is_generated_name("upval_3"));
        assert!(is_generated_name("cap_1"));
        assert!(!is_generated_name("v"));
        assert!(!is_generated_name("value"));
        assert!(!is_generated_name("vec3"));
        assert!(!is_generated_name("velocity"));
        assert!(!is_generated_name("workspace"));
    }

    /// Already-declared locals must not be re-declared.
    #[test]
    fn respects_existing_declarations() {
        let mut body = vec![
            Stat::Local {
                names: vec!["x".into()],
                values: vec![Expr::Number(1.0)],
            },
            Stat::Assign {
                targets: vec![name("x")],
                values: vec![Expr::Number(2.0)],
            },
        ];
        let declared = declare_free_vars(&mut body, &std::collections::HashSet::new());
        assert!(
            declared.is_empty(),
            "re-declared a bound local: {:?}",
            declared
        );
    }

    /// Loop variables bind, so assigning to one is not a free variable.
    #[test]
    fn loop_vars_count_as_bound() {
        let mut body = vec![Stat::NumericFor {
            var: "i".into(),
            start: Expr::Number(1.0),
            stop: Expr::Number(10.0),
            step: None,
            body: vec![Stat::Assign {
                targets: vec![name("i")],
                values: vec![Expr::Number(0.0)],
            }],
        }];
        let declared = declare_free_vars(&mut body, &std::collections::HashSet::new());
        assert!(declared.is_empty(), "loop var declared: {:?}", declared);
    }

    /// Field assignment (`a.b = x`) requires `a` but does not assign `a`
    /// itself, so it must not create a declaration for `a`.
    #[test]
    fn field_assignment_does_not_declare_object() {
        let mut body = vec![Stat::Assign {
            targets: vec![Expr::Field {
                object: Box::new(name("SomeTable")),
                field: "k".into(),
            }],
            values: vec![Expr::Number(1.0)],
        }];
        let declared = declare_free_vars(&mut body, &std::collections::HashSet::new());
        assert!(
            declared.is_empty(),
            "declared a field-assign object: {:?}",
            declared
        );
    }

    // ── Table orphans keep the scope of the constructor ───────────────────

    fn table() -> Expr {
        Expr::Table { fields: vec![] }
    }

    fn self_index(n: &str) -> Stat {
        Stat::Assign {
            targets: vec![Expr::Field {
                object: Box::new(name(n)),
                field: "__index".into(),
            }],
            values: vec![name(n)],
        }
    }

    /// ReactBaseClasses `extend`: the class table is built per call and used
    /// only inside the function (and its closure). The declaration must sit in
    /// the function, not at file level where one variable serves every call.
    #[test]
    fn table_orphan_is_declared_in_the_function_that_builds_it() {
        let ctor = Expr::Function {
            params: vec![],
            is_vararg: false,
            body: vec![Stat::Return {
                values: vec![name("tbl7")],
            }],
        };
        let mut body = vec![Stat::LocalFunction {
            name: "extend".into(),
            func: Expr::Function {
                params: vec!["self".into()],
                is_vararg: false,
                body: vec![
                    Stat::Assign {
                        targets: vec![name("tbl7")],
                        values: vec![table()],
                    },
                    self_index("tbl7"),
                    Stat::Assign {
                        targets: vec![Expr::Field {
                            object: Box::new(name("tbl7")),
                            field: "__ctor".into(),
                        }],
                        values: vec![ctor],
                    },
                    Stat::Return {
                        values: vec![name("tbl7")],
                    },
                ],
            },
        }];
        let declared = declare_free_vars(&mut body, &std::collections::HashSet::new());
        assert!(declared.is_empty(), "hoisted to file level: {:?}", declared);
        assert_eq!(body.len(), 1, "no chunk-top local");
        let Stat::LocalFunction {
            func: Expr::Function { body: fb, .. },
            ..
        } = &body[0]
        else {
            panic!("shape");
        };
        assert!(matches!(&fb[0], Stat::Local { names, values }
            if names == &vec!["tbl7".to_string()] && values.len() == 1));
    }

    /// A second function also uses the name: it is genuinely shared, so it
    /// stays a chunk-top declaration.
    #[test]
    fn table_orphan_used_by_two_functions_stays_at_chunk_top() {
        let mk = |n: &str| Stat::LocalFunction {
            name: n.into(),
            func: Expr::Function {
                params: vec![],
                is_vararg: false,
                body: vec![
                    Stat::Assign {
                        targets: vec![name("tbl7")],
                        values: vec![table()],
                    },
                    self_index("tbl7"),
                ],
            },
        };
        let mut body = vec![mk("a"), mk("b")];
        let declared = declare_free_vars(&mut body, &std::collections::HashSet::new());
        assert_eq!(declared, vec!["tbl7".to_string()]);
    }

    /// Only self-referencing tables (the ones the lifter now binds) are
    /// narrowed; an ordinary orphan table keeps its chunk-top hoist.
    #[test]
    fn table_orphan_without_self_store_keeps_chunk_top_hoist() {
        let mut body = vec![Stat::LocalFunction {
            name: "f".into(),
            func: Expr::Function {
                params: vec![],
                is_vararg: false,
                body: vec![
                    Stat::Assign {
                        targets: vec![name("tbl7")],
                        values: vec![table()],
                    },
                    Stat::Return {
                        values: vec![name("tbl7")],
                    },
                ],
            },
        }];
        let declared = declare_free_vars(&mut body, &std::collections::HashSet::new());
        assert_eq!(declared, vec!["tbl7".to_string()]);
    }

    /// A read before the constructor means the name is live from outside:
    /// do not narrow it.
    #[test]
    fn table_orphan_read_before_constructor_is_not_localized() {
        let mut body = vec![Stat::LocalFunction {
            name: "f".into(),
            func: Expr::Function {
                params: vec![],
                is_vararg: false,
                body: vec![
                    Stat::ExprStat(Expr::Call {
                        func: Box::new(name("use")),
                        args: vec![name("tbl7")],
                    }),
                    Stat::Assign {
                        targets: vec![name("tbl7")],
                        values: vec![table()],
                    },
                ],
            },
        }];
        let declared = declare_free_vars(&mut body, &std::collections::HashSet::new());
        assert_eq!(declared, vec!["tbl7".to_string()]);
    }

    /// DateTime (lune-util): a pre-branch `local tbl2 = {}` seed, then the
    /// branch builds the table. The seed is unobservable and must go; the
    /// branch assignment becomes the declaration.
    #[test]
    fn dead_table_seed_before_branch_is_dropped() {
        let mut body = vec![
            Stat::Local {
                names: vec!["tbl2".into()],
                values: vec![table()],
            },
            Stat::If {
                condition: name("flag"),
                then_body: vec![
                    Stat::Assign {
                        targets: vec![name("tbl2")],
                        values: vec![table()],
                    },
                    self_index("tbl2"),
                ],
                elseif_clauses: vec![],
                else_body: None,
            },
        ];
        declare_free_vars(&mut body, &std::collections::HashSet::new());
        assert_eq!(body.len(), 1, "seed not dropped");
        let Stat::If { then_body, .. } = &body[0] else {
            panic!("shape")
        };
        assert!(matches!(&then_body[0], Stat::Local { names, .. } if names[0] == "tbl2"));
    }

    /// A use after the branch can observe the seed: keep it.
    #[test]
    fn table_seed_read_after_branch_is_kept() {
        let mut body = vec![
            Stat::Local {
                names: vec!["tbl2".into()],
                values: vec![table()],
            },
            Stat::If {
                condition: name("flag"),
                then_body: vec![Stat::Assign {
                    targets: vec![name("tbl2")],
                    values: vec![table()],
                }],
                elseif_clauses: vec![],
                else_body: None,
            },
            self_index("tbl2"),
        ];
        declare_free_vars(&mut body, &std::collections::HashSet::new());
        assert_eq!(body.len(), 3);
    }

    #[test]
    fn declares_multiple_in_one_statement() {
        let mut body = vec![Stat::Assign {
            targets: vec![name("a1"), name("b2")],
            values: vec![Expr::Nil, Expr::Nil],
        }];
        let mut declared = declare_free_vars(&mut body, &std::collections::HashSet::new());
        declared.sort();
        assert_eq!(declared, vec!["a1".to_string(), "b2".to_string()]);
    }
}
