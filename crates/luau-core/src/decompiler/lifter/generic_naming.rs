// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 PumbaaDev - https://github.com/PumbaaDev/luau-decompiler

//! p6_w12: name decompiler-generic locals after the call / field they hold.
//!
//! The namer falls back to `v23`, `result5`, `value`, `tbl2`, `import` ... when
//! no debug name survives. When such a local is bound exactly once, to ONE
//! call result or ONE field read, the call site already says what it is:
//!
//!     local v23 = self.Tween                  ->  local tween = self.Tween
//!     local result13 = self:GetClickToMoveController()
//!                                             ->  local clickToMoveController = ...
//!     local result5 = math.noise(a, b, c)     ->  local noise = ...
//!
//! Conservative by construction. A local is renamed only when ALL hold:
//!  * `local <one name> = <one value>` and the name is decompiler-generic
//!    (`v`/`value`/`result`/`tbl`/`fn`/`arg`/`call`/`import`, optional digits),
//!    or `<Base><digits>` whose base is already the proposed name;
//!  * the value is a field read, a string-key index, a method call, or a call
//!    of a field (never a call of a bare name: `pcall(f)` names nothing);
//!  * the proposed name is a valid, non-generic, non-global identifier of 3+
//!    chars that is not a throwaway verb (`new`, `Connect`, ...);
//!  * in the rest of the declaring block (nested functions included) the old
//!    name is never re-declared, assigned, or read by a repeat-until
//!    condition, and the new name is never mentioned in ANY slot (declaration,
//!    parameter, loop variable, read, assignment, global use), compared
//!    ignoring case (`position` never lands beside a live `Position`). Not even in the
//!    declaring statement's own value.
//!
//! Scoping is lexical (declaration to end of block), so unrelated re-uses of
//! the same generic name in sibling blocks or other functions do not block it.

use super::require_naming::{
    direct_functions, strip_trailing_digits, walk_expr, walk_stat, FnList, Slot,
};
use crate::ast::{Expr, Stat};
use crate::decompiler::{is_valid_luau_identifier, is_well_known_global};

/// Generic bases the lifter's name fallbacks mint.
const GENERIC_BASES: &[&str] = &["v", "value", "result", "tbl", "fn", "arg", "call", "import"];

/// Method / field names that carry no information about the value.
const THROWAWAY: &[&str] = &[
    "new", "Clone", "clone", "Connect", "connect", "Once", "Wait", "wait", "Fire", "FireServer",
    "FireClient", "Invoke", "InvokeServer", "InvokeClient", "Create", "create", "Get", "get", "Set",
    "set", "Find", "find", "Destroy", "Disconnect", "IsA", "Value", "value", "Name", "Parent",
    "Play", "Stop", "Run", "run", "Init", "init", "Start", "start", "Update", "update", "call",
    "Call", "apply", "Apply", "unpack", "insert", "remove", "concat", "format", "gsub", "match",
    "find", "sub", "len", "rep", "byte", "char",
];

fn is_generic_name(name: &str) -> bool {
    GENERIC_BASES.contains(&strip_trailing_digits(name))
}

fn lower_first(s: &str) -> String {
    let mut cs = s.chars();
    match (cs.next(), cs.next()) {
        // `CFrame`, `UI`, `HTTP`: acronym prefix, leave alone.
        (Some(a), Some(b)) if a.is_ascii_uppercase() && b.is_ascii_uppercase() => s.to_string(),
        (Some(a), _) if a.is_ascii_uppercase() => {
            let mut out = String::with_capacity(s.len());
            out.push(a.to_ascii_lowercase());
            out.push_str(&s[a.len_utf8()..]);
            out
        }
        _ => s.to_string(),
    }
}

/// `GetClickToMoveController` -> `clickToMoveController`; `_connectionUtil` ->
/// `connectionUtil`; `Tween` -> `tween`.
pub(super) fn derive(raw: &str) -> Option<String> {
    if THROWAWAY.contains(&raw) {
        return None;
    }
    let mut s = raw.trim_start_matches('_');
    for prefix in ["Get", "get"] {
        if let Some(rest) = s.strip_prefix(prefix) {
            if rest.chars().next().is_some_and(|c| c.is_ascii_uppercase()) {
                s = rest;
                break;
            }
        }
    }
    let name = lower_first(s);
    (name.len() >= 3
        && is_valid_luau_identifier(&name)
        && !is_well_known_global(&name)
        && !is_generic_name(&name)
        && !THROWAWAY.contains(&name.as_str()))
    .then_some(name)
}

/// p11_w28: `LUAU_NO_P11_POLISH` or `LUAU_NO_ATTR_NAMING` restores the p6 rules.
/// Read once; tests run in whatever state the process started in.
fn p11_naming_enabled() -> bool {
    static ON: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *ON.get_or_init(|| {
        std::env::var_os("LUAU_NO_P11_POLISH").is_none()
            && std::env::var_os("LUAU_NO_ATTR_NAMING").is_none()
    })
}

/// p11_w28: `x:GetAttribute("EmitDelay", 0)` / `Util.GetAttribute(self, "EmitDelay", 0)`
/// holds the attribute's own name: the first string argument that makes a name.
fn attribute_literal_name(args: &[Expr]) -> Option<String> {
    args.iter().find_map(|a| match a {
        Expr::String(s) => derive(s),
        _ => None,
    })
}

/// The identifier a call / field read is named after before any collision
/// suffix: `Items` for `x.Items`, `GetAttribute` for `U.GetAttribute(..)`.
fn callee_raw(value: &Expr) -> Option<&str> {
    match value {
        Expr::Field { field, .. } => Some(field),
        Expr::Index { key, .. } => match key.as_ref() {
            Expr::String(s) => Some(s),
            _ => None,
        },
        Expr::MethodCall { method, .. } => Some(method),
        Expr::Call { func, .. } => match func.as_ref() {
            Expr::Field { field, .. } => Some(field),
            _ => None,
        },
        _ => None,
    }
}

/// The name a single call result / field read proves, if any.
///
/// r13: wrappers that return their operand (`tonumber(x)`, `x or 0`) are named
/// like the operand, and constant strings / remote names name results whose
/// callee says nothing (`remote:InvokeServer("GetInventory")` -> `inventory`).
/// The string evidence runs first: `x:GetData("Coins")` is `coins`, not `data`.
fn proposed_name(value: &Expr) -> Option<String> {
    let value = super::string_naming::peeled(value);
    super::string_naming::string_evidence_name(value).or_else(|| callee_proposed_name(value))
}

fn callee_proposed_name(value: &Expr) -> Option<String> {
    match value {
        Expr::Field { field, .. } => derive(field),
        Expr::Index { key, .. } => match key.as_ref() {
            Expr::String(s) => derive(s),
            _ => None,
        },
        Expr::MethodCall { method, args, .. } => {
            // `:FindFirstChild("Prize")` and friends: the child's own name.
            if let Some(child) = super::chain_literal_name(value) {
                return Some(child);
            }
            if method == "GetAttribute" && p11_naming_enabled() {
                if let Some(n) = attribute_literal_name(args) {
                    return Some(n);
                }
            }
            if method == "GetService" {
                return match args.first() {
                    Some(Expr::String(s))
                        if is_valid_luau_identifier(s) && !is_well_known_global(s) =>
                    {
                        Some(s.clone())
                    }
                    _ => None,
                };
            }
            derive(method)
        }
        Expr::Call { func, args } => match func.as_ref() {
            Expr::Field { object, field } if field == "new" => match object.as_ref() {
                // `Vector3.new(..)` -> `vector3`: the constructor's own name.
                Expr::Name(n) => derive(n),
                _ => None,
            },
            Expr::Field { field, .. } => {
                if field == "GetAttribute" && p11_naming_enabled() {
                    if let Some(n) = attribute_literal_name(args) {
                        return Some(n);
                    }
                }
                derive(field)
            }
            _ => None,
        },
        _ => None,
    }
}

#[derive(Default)]
struct Scan {
    old_decls: usize,
    old_writes: usize,
    new_mentions: usize,
}

fn scan(stmts: &mut [Stat], old: &str, new: &str) -> Scan {
    let mut sc = Scan::default();
    let mut f = |n: &mut String, slot: Slot| {
        if n == old {
            match slot {
                Slot::Decl => sc.old_decls += 1,
                Slot::Write => sc.old_writes += 1,
                Slot::Use => {}
            }
        }
        // Case-insensitive: `position` beside a live `Position` reads as a typo.
        if n.eq_ignore_ascii_case(new) {
            sc.new_mentions += 1;
        }
    };
    stmts.iter_mut().for_each(|s| walk_stat(s, &mut f));
    sc
}

fn rename_in(stmts: &mut [Stat], old: &str, new: &str) {
    let mut f = |n: &mut String, _slot: Slot| {
        if n == old {
            *n = new.to_string();
        }
    };
    stmts.iter_mut().for_each(|s| walk_stat(s, &mut f));
}

fn expr_mentions(e: &Expr, name: &str) -> bool {
    let mut e = e.clone();
    let mut hit = false;
    walk_expr(&mut e, &mut |n: &mut String, _| {
        if n.eq_ignore_ascii_case(name) {
            hit = true;
        }
    });
    hit
}

/// p11_w28: `GetAttribute125`, `Items352`, `gameSettings21`: a collision suffix
/// (always 2 or more: the first holder keeps the bare name) on a name the
/// decompiler minted. Two shapes are provably generated:
///  * the base IS the call / field the value reads (`GetAttribute` for a
///    `GetAttribute(..)` call): the namer built the name from it;
///  * the base is another local already in scope, and the value does not spell
///    it (`gameSettings2 = RunService:IsServer()` beside the module
///    `gameSettings`): the namer reused a stale register name and uniquified it.
fn collision_suffixed(old: &str, new: &str, value: &Expr, scope: &[String]) -> bool {
    if !p11_naming_enabled() {
        return false;
    }
    let base = strip_trailing_digits(old);
    let digits = &old[base.len()..];
    if base.len() < 3 || digits.is_empty() || digits.parse::<u64>().map_or(true, |n| n < 2) {
        return false;
    }
    if base.eq_ignore_ascii_case(new) || is_generic_name(base) {
        return false;
    }
    callee_raw(value) == Some(base) || scope.iter().any(|s| s == base)
}

/// Is `old` a generated name this pass may replace with `new`?
fn replaceable(old: &str, new: &str, value: &Expr, scope: &[String]) -> bool {
    if old == new {
        return false;
    }
    if is_generic_name(old) {
        return true;
    }
    if collision_suffixed(old, new, value, scope) {
        return true;
    }
    // `Tween5` for a `...Tween` read: the digits are the only generated part.
    let base = strip_trailing_digits(old);
    base != old && !base.is_empty() && (base == new || lower_first(base) == new) && {
        // the base must itself be what the value spells (not a human name)
        proposed_name(value).as_deref() == Some(new)
    }
}

/// Rename in one block. `scope` holds every name visible at the block's start
/// (enclosing declarations, parameters, loop variables); this block's own
/// declarations are pushed as it goes and popped on exit. `until` is the
/// repeat-until condition when this block is a repeat body (its locals are
/// visible there).
fn process_block(
    stmts: &mut Vec<Stat>,
    until: Option<&Expr>,
    scope: &mut Vec<String>,
    renamed: &mut usize,
) {
    let base = scope.len();
    for i in 0..stmts.len() {
        let cand = match &stmts[i] {
            Stat::Local { names, values } if names.len() == 1 && values.len() == 1 => {
                proposed_name(&values[0]).and_then(|new| {
                    replaceable(&names[0], &new, &values[0], scope)
                        .then(|| (names[0].clone(), new, values[0].clone()))
                })
            }
            _ => None,
        };
        if let Some((old, new, value)) = cand {
            let sc = scan(&mut stmts[i + 1..], &old, &new);
            let in_until = until.is_some_and(|c| expr_mentions(c, &old) || expr_mentions(c, &new));
            // A collision-suffixed name (`pay3`) whose value is stored straight
            // into the in-scope base (`pay = pay3`) is the base identity's next
            // link, not a stale reuse: the lifter minted the suffix from a
            // hint for `pay` itself. Renaming it to the callee (`add_item`)
            // hides that both arms feed `pay`. Keep the chain.
            let base_name = strip_trailing_digits(&old);
            let feeds_base = base_name != old
                && scope.iter().any(|s| s == base_name)
                && stmts[i + 1..].iter().any(|s| {
                    matches!(s, Stat::Assign { targets, values }
                        if targets.len() == 1 && values.len() == 1
                            && matches!(&targets[0], Expr::Name(n) if n == &base_name)
                            && matches!(&values[0], Expr::Name(n) if n == &old))
                });
            if !feeds_base
                && !scope.iter().any(|s| s.eq_ignore_ascii_case(&new))
                && !expr_mentions(&value, &new)
                && !in_until
                && sc.new_mentions == 0
                && sc.old_decls == 0
                && sc.old_writes == 0
            {
                rename_in(&mut stmts[i + 1..], &old, &new);
                if let Stat::Local { names, .. } = &mut stmts[i] {
                    names[0] = new;
                }
                *renamed += 1;
            }
        }
        // Child blocks see everything declared so far (not this statement's own
        // locals, which the block-level push below adds afterwards).
        let s = &mut stmts[i];
        match s {
            Stat::If {
                then_body,
                elseif_clauses,
                else_body,
                ..
            } => {
                process_block(then_body, None, scope, renamed);
                for (_, b) in elseif_clauses {
                    process_block(b, None, scope, renamed);
                }
                if let Some(eb) = else_body {
                    process_block(eb, None, scope, renamed);
                }
            }
            Stat::Repeat { body, condition } => {
                let cond = condition.clone();
                process_block(body, Some(&cond), scope, renamed);
            }
            Stat::While { body, .. } | Stat::DoBlock { body } => {
                process_block(body, None, scope, renamed)
            }
            Stat::NumericFor { var, body, .. } => {
                scope.push(var.clone());
                process_block(body, None, scope, renamed);
                scope.pop();
            }
            Stat::GenericFor { vars, body, .. } => {
                let n = scope.len();
                scope.extend(vars.iter().cloned());
                process_block(body, None, scope, renamed);
                scope.truncate(n);
            }
            _ => {}
        }
        // Functions written in this statement's own expressions.
        let mut fns: FnList = Vec::new();
        direct_functions(std::slice::from_mut(&mut stmts[i]), &mut fns, false);
        for (params, body) in fns {
            let n = scope.len();
            scope.extend(params.iter().cloned());
            process_block(body, None, scope, renamed);
            scope.truncate(n);
        }
        match &stmts[i] {
            Stat::Local { names, .. } => scope.extend(names.iter().cloned()),
            Stat::LocalFunction { name, .. } => scope.push(name.clone()),
            _ => {}
        }
    }
    scope.truncate(base);
}

/// Entry point. Returns how many locals were renamed.
pub(super) fn name_generic_locals(stmts: &mut Vec<Stat>) -> usize {
    if std::env::var_os("LUAU_NO_GENERIC_NAMING").is_some() {
        return 0;
    }
    let mut renamed = 0;
    process_block(stmts, None, &mut Vec::new(), &mut renamed);
    renamed
}

#[cfg(test)]
mod tests {
    use super::*;

    fn n(s: &str) -> Expr {
        Expr::Name(s.into())
    }
    fn field(o: Expr, f: &str) -> Expr {
        Expr::Field {
            object: Box::new(o),
            field: f.into(),
        }
    }
    fn mcall(o: Expr, m: &str, args: Vec<Expr>) -> Expr {
        Expr::MethodCall {
            object: Box::new(o),
            method: m.into(),
            args,
        }
    }
    fn local(name: &str, v: Expr) -> Stat {
        Stat::Local {
            names: vec![name.into()],
            values: vec![v],
        }
    }
    fn names(stmts: &[Stat]) -> Vec<String> {
        stmts
            .iter()
            .filter_map(|s| match s {
                Stat::Local { names, .. } => Some(names[0].clone()),
                _ => None,
            })
            .collect()
    }
    fn use_stat(name: &str) -> Stat {
        Stat::ExprStat(Expr::Call {
            func: Box::new(n("print")),
            args: vec![n(name)],
        })
    }

    #[test]
    fn names_field_and_method_locals_and_rewrites_reads() {
        let mut stmts = vec![
            local("v23", field(n("self"), "Tween")),
            local("result13", mcall(n("self"), "GetClickToMoveController", vec![])),
            use_stat("v23"),
            use_stat("result13"),
        ];
        assert_eq!(name_generic_locals(&mut stmts), 2);
        assert_eq!(names(&stmts), vec!["tween", "clickToMoveController"]);
        let Stat::ExprStat(Expr::Call { args, .. }) = &stmts[2] else {
            panic!()
        };
        assert!(matches!(&args[0], Expr::Name(x) if x == "tween"));
    }

    #[test]
    fn names_call_of_a_field_but_not_a_bare_function_call() {
        let mut stmts = vec![
            local(
                "result5",
                Expr::Call {
                    func: Box::new(field(n("math"), "noise")),
                    args: vec![n("a")],
                },
            ),
            local(
                "result6",
                Expr::Call {
                    func: Box::new(n("pcall")),
                    args: vec![n("f")],
                },
            ),
        ];
        assert_eq!(name_generic_locals(&mut stmts), 1);
        assert_eq!(names(&stmts), vec!["noise", "result6"]);
    }

    #[test]
    fn collision_negative_control_keeps_old_name() {
        // `tween` is already a parameter-like name read later: no rename.
        let mut stmts = vec![
            local("tween", Expr::Nil),
            local("v23", field(n("self"), "Tween")),
            use_stat("v23"),
        ];
        assert_eq!(name_generic_locals(&mut stmts), 0);
        assert_eq!(names(&stmts), vec!["tween", "v23"]);

        // new name used as a loop variable later in the block.
        let mut stmts = vec![
            local("v23", field(n("self"), "Tween")),
            Stat::GenericFor {
                vars: vec!["tween".into()],
                iterators: vec![n("list")],
                body: vec![use_stat("v23")],
            },
        ];
        assert_eq!(name_generic_locals(&mut stmts), 0);
        assert_eq!(names(&stmts), vec!["v23"]);

        // new name read as a global inside a nested closure.
        let mut stmts = vec![
            local("v23", field(n("self"), "Tween")),
            Stat::ExprStat(Expr::Function {
                params: vec![],
                is_vararg: false,
                body: vec![use_stat("tween")],
            }),
        ];
        assert_eq!(name_generic_locals(&mut stmts), 0);
    }

    #[test]
    fn keeps_name_when_reassigned_or_shadowed_or_not_generic() {
        let mut stmts = vec![
            local("v1", field(n("self"), "Tween")),
            Stat::Assign {
                targets: vec![n("v1")],
                values: vec![Expr::Nil],
            },
        ];
        assert_eq!(name_generic_locals(&mut stmts), 0);

        let mut stmts = vec![
            local("v1", field(n("self"), "Tween")),
            local("v1", Expr::Nil),
        ];
        assert_eq!(name_generic_locals(&mut stmts), 0);

        // a human name is never touched, and a name like `tween` is not generic.
        let mut stmts = vec![local("humanName", field(n("self"), "Tween"))];
        assert_eq!(name_generic_locals(&mut stmts), 0);

        // throwaway verbs and short names give nothing to name from.
        let mut stmts = vec![
            local("v1", mcall(n("x"), "Clone", vec![])),
            local("v2", field(n("x"), "Id")),
        ];
        assert_eq!(name_generic_locals(&mut stmts), 0);
    }

    #[test]
    fn same_generic_name_in_sibling_blocks_is_renamed_independently() {
        let blk = |f: &str| Stat::DoBlock {
            body: vec![local("result", field(n("self"), f)), use_stat("result")],
        };
        let mut stmts = vec![blk("Alpha"), blk("Beta")];
        assert_eq!(name_generic_locals(&mut stmts), 2);
        let Stat::DoBlock { body } = &stmts[0] else {
            panic!()
        };
        assert_eq!(names(body), vec!["alpha"]);
        let Stat::DoBlock { body } = &stmts[1] else {
            panic!()
        };
        assert_eq!(names(body), vec!["beta"]);
    }

    #[test]
    fn repeat_until_condition_reading_the_local_blocks_the_rename() {
        let mut stmts = vec![Stat::Repeat {
            body: vec![local("v1", field(n("self"), "Ready"))],
            condition: n("v1"),
        }];
        assert_eq!(name_generic_locals(&mut stmts), 0);
    }

    #[test]
    fn numbered_suffix_of_the_proposed_name_is_dropped_when_free() {
        let mut stmts = vec![local("Tween5", field(n("self"), "Tween")), use_stat("Tween5")];
        assert_eq!(name_generic_locals(&mut stmts), 1);
        assert_eq!(names(&stmts), vec!["tween"]);
    }

    #[test]
    fn case_only_twin_of_a_live_name_counts_as_a_collision() {
        // `Position` is live in scope and read later: `position` would sit
        // beside it, so `Position2` keeps its suffix.
        let mut stmts = vec![
            local("Position", Expr::Nil),
            local("Position2", field(n("self"), "Position")),
            use_stat("Position2"),
        ];
        assert_eq!(name_generic_locals(&mut stmts), 0);
        assert_eq!(names(&stmts), vec!["Position", "Position2"]);

        // read-only twin later in the block (a global), same verdict.
        let mut stmts = vec![
            local("v1", field(n("self"), "Tween")),
            use_stat("Tween"),
        ];
        assert_eq!(name_generic_locals(&mut stmts), 0);
    }

    #[test]
    fn enclosing_function_parameter_with_the_new_name_blocks_the_rename() {
        // `function(tween) local v1 = self.Tween ... end`: `tween` is in scope.
        let body = vec![local("v1", field(n("self"), "Tween")), use_stat("v1")];
        let mut stmts = vec![Stat::ExprStat(Expr::Function {
            params: vec!["tween".into()],
            is_vararg: false,
            body,
        })];
        assert_eq!(name_generic_locals(&mut stmts), 0);

        // control: same function without the clashing parameter is renamed.
        let body = vec![local("v1", field(n("self"), "Tween")), use_stat("v1")];
        let mut stmts = vec![Stat::ExprStat(Expr::Function {
            params: vec!["other".into()],
            is_vararg: false,
            body,
        })];
        assert_eq!(name_generic_locals(&mut stmts), 1);
    }
    // ---------- p11_w28: attribute names and collision-suffixed families ----------

    fn call_of(o: Expr, f: &str, args: Vec<Expr>) -> Expr {
        Expr::Call {
            func: Box::new(field(o, f)),
            args,
        }
    }
    fn str_(s: &str) -> Expr {
        Expr::String(s.into())
    }

    #[test]
    fn p11_get_attribute_locals_are_named_after_the_attribute() {
        let mut stmts = vec![
            local(
                "GetAttribute2",
                call_of(n("OuwmitUtility"), "GetAttribute", vec![n("self"), str_("EmitDelay"), Expr::Number(0.0)]),
            ),
            local("GetAttribute125", mcall(n("self"), "GetAttribute", vec![str_("DestroyDelay")])),
            local("v9", mcall(n("self"), "GetAttribute", vec![str_("Scale")])),
            use_stat("GetAttribute2"),
            use_stat("GetAttribute125"),
            use_stat("v9"),
        ];
        assert_eq!(name_generic_locals(&mut stmts), 3);
        assert_eq!(names(&stmts), vec!["emitDelay", "destroyDelay", "scale"]);
    }

    #[test]
    fn p11_collision_suffix_on_a_field_read_is_dropped() {
        let mut stmts = vec![
            local("Items353", field(n("self"), "Items")),
            use_stat("Items353"),
        ];
        assert_eq!(name_generic_locals(&mut stmts), 1);
        assert_eq!(names(&stmts), vec!["items"]);
    }

    #[test]
    fn p11_stale_register_name_beside_its_owner_is_replaced() {
        let mut stmts = vec![
            local("gameSettings", Expr::Nil),
            local("gameSettings2", mcall(n("RunService"), "IsServer", vec![])),
            use_stat("gameSettings2"),
            use_stat("gameSettings"),
        ];
        assert_eq!(name_generic_locals(&mut stmts), 1);
        assert_eq!(names(&stmts), vec!["gameSettings", "isServer"]);
    }

    #[test]
    fn collision_suffixed_name_stored_into_its_base_keeps_the_chain() {
        // `pay3` is the `pay` register's next link (the else arm's add_item
        // result is stored straight into `pay`); renaming it to the callee
        // `add_item` hides that both arms feed `pay`.
        let mut stmts = vec![
            local("pay", Expr::Nil),
            local("pay3", mcall(n("get_store4"), "add_item", vec![n("tbl2")])),
            Stat::Assign {
                targets: vec![n("pay")],
                values: vec![n("pay3")],
            },
        ];
        assert_eq!(name_generic_locals(&mut stmts), 0);
        assert_eq!(names(&stmts), vec!["pay", "pay3"]);
    }

    #[test]
    fn p11_naming_guards_keep_real_looking_names() {
        // no owner of the base in scope and the callee is not the base.
        let mut stmts = vec![
            local("gameSettings2", mcall(n("RunService"), "IsServer", vec![])),
            use_stat("gameSettings2"),
        ];
        assert_eq!(name_generic_locals(&mut stmts), 0);
        // the attribute's name is already taken by a live local.
        let mut stmts = vec![
            local("emitDelay", Expr::Nil),
            local("GetAttribute2", mcall(n("self"), "GetAttribute", vec![str_("EmitDelay")])),
            use_stat("GetAttribute2"),
        ];
        assert_eq!(name_generic_locals(&mut stmts), 0);
        // suffix 1 is not a collision suffix, and `Foo7` is not `x.Items`' family.
        let mut stmts = vec![local("Foo7", field(n("self"), "Items")), use_stat("Foo7")];
        assert_eq!(name_generic_locals(&mut stmts), 0);
        // an uninitialised merge local has nothing to name it from.
        let mut stmts = vec![
            local("gameSettings", Expr::Nil),
            Stat::Local {
                names: vec!["gameSettings22".into()],
                values: vec![],
            },
        ];
        assert_eq!(name_generic_locals(&mut stmts), 0);
    }
}
