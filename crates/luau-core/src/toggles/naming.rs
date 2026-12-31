// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 PumbaaDev - https://github.com/PumbaaDev/luau-decompiler

//! Oracle naming: rename generated locals after what they hold, without ever
//! changing which declaration any name in the program refers to.
//!
//! Pass one resolves every reference and records each binding's live range.
//! Pass two hands out names, accepting one only when every affected reference
//! still resolves to the same declaration. The finished tree is then checked
//! again from scratch by [`verify_lexical_resolution`].

use std::collections::{BTreeSet, HashMap};

use crate::ast::{Expr, Stat};
use crate::decompiler::emit::is_valid_identifier;
use crate::decompiler::{is_stdlib_shadow_name, is_well_known_global};

use super::walk::{walk_program, BindKind, Decl, Scope, Visit};

#[derive(Clone, Debug)]
struct Binding {
    name: String,
    decl: Decl,
    /// Visible strictly between these two positions.
    start: usize,
    end: usize,
    /// Bindings declared by one statement or parameter list share a group.
    group: usize,
    hint: Option<Hint>,
}

#[derive(Clone, Debug)]
struct Reference {
    name: String,
    pos: usize,
    target: Option<usize>,
}

/// What a declaration's value says the local should be called.
#[derive(Clone, Debug)]
struct Hint(String);

#[derive(Default)]
struct Resolver {
    scope: Scope,
    bindings: Vec<Binding>,
    refs: Vec<Reference>,
    pos: usize,
    group: usize,
    pending: std::collections::VecDeque<Option<Hint>>,
    /// `(k, v)` or `(i, v)` names for the next generic-for variables.
    loop_names: std::collections::VecDeque<&'static str>,
}

impl Resolver {
    fn tick(&mut self) -> usize {
        self.pos += 1;
        self.pos
    }
}

impl Visit for Resolver {
    fn open(&mut self) {
        self.scope.open();
        self.group += 1;
    }

    fn close(&mut self) {
        let end = self.tick();
        for id in self.scope.close() {
            self.bindings[id].end = end;
        }
        self.group += 1;
    }

    fn declare(&mut self, name: &mut String, decl: Decl) {
        let start = self.tick();
        let hint = match decl.kind {
            BindKind::Local => self.pending.pop_front().flatten(),
            BindKind::NumericFor => Some(Hint("i".to_string())),
            BindKind::GenericFor => self.loop_names.pop_front().map(|n| Hint(n.to_string())),
            _ => None,
        };
        let id = self.bindings.len();
        self.bindings.push(Binding {
            name: name.clone(),
            decl,
            start,
            end: usize::MAX,
            group: self.group,
            hint,
        });
        self.scope.push(name, id);
    }

    fn reference(&mut self, name: &mut String) {
        let pos = self.tick();
        self.refs.push(Reference {
            name: name.clone(),
            pos,
            target: self.scope.lookup(name),
        });
    }

    fn local_stmt(&mut self, names: usize, values: &[Expr]) {
        self.group += 1;
        self.pending = (0..names)
            .map(|i| values.get(i).and_then(value_hint))
            .collect();
    }

    fn generic_for(&mut self, iterators: &[Expr], vars: usize) {
        self.loop_names.clear();
        if let Some(names) = loop_names(iterators, vars) {
            self.loop_names.extend(names.into_iter().take(vars));
        }
    }
}

/// The conventional variable names for a generic `for` over `iterators`.
fn loop_names(iterators: &[Expr], count: usize) -> Option<[&'static str; 2]> {
    let first = iterators.first()?;
    if count == 0 || count > 2 {
        return None;
    }
    let ipairs = matches!(first, Expr::Call { func, .. }
        if matches!(func.as_ref(), Expr::Name(n) if n == "ipairs"));
    Some(if ipairs { ["i", "v"] } else { ["k", "v"] })
}

fn string_arg(args: &[Expr]) -> Option<&str> {
    match args.first() {
        Some(Expr::String(s)) => Some(s),
        _ => None,
    }
}

/// Turn arbitrary text into an identifier, or `None` when nothing is left.
fn identifier_from(text: &str) -> Option<String> {
    let mut out: String = text
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || *c == '_')
        .collect();
    if out.starts_with(|c: char| c.is_ascii_digit()) {
        out.insert(0, '_');
    }
    (!out.is_empty() && out.len() <= 40 && out != "_").then_some(out)
}

/// The module a `require` argument names.
fn module_name(path: &Expr) -> Option<String> {
    let name = match path {
        Expr::Field { field, .. } => field.as_str(),
        Expr::Index { key, .. } => match key.as_ref() {
            Expr::String(s) => s,
            _ => return None,
        },
        Expr::MethodCall { method, args, .. }
            if method == "WaitForChild" || method == "FindFirstChild" =>
        {
            string_arg(args)?
        }
        _ => return None,
    };
    if name == "Parent" {
        return None;
    }
    identifier_from(name)
}

fn value_hint(mut value: &Expr) -> Option<Hint> {
    // Parentheses are stripped in a loop, not by recursion.
    while let Expr::Paren(inner) = value {
        value = inner;
    }
    let name = match value {
        Expr::MethodCall {
            object,
            method,
            args,
        } => match method.as_str() {
            "GetService" | "FindFirstChild" | "WaitForChild" => identifier_from(string_arg(args)?)?,
            "Connect" | "Once" | "ConnectParallel" => match object.as_ref() {
                Expr::Field { field, .. } => {
                    let event = identifier_from(field)?;
                    let mut chars = event.chars();
                    let head = chars.next()?.to_ascii_lowercase();
                    format!("{head}{}Conn", chars.as_str())
                }
                _ => "conn".to_string(),
            },
            _ => return None,
        },
        Expr::Call { func, args } => match func.as_ref() {
            Expr::Name(n) if n == "require" => module_name(args.first()?)?,
            Expr::Field { object, field }
                if field == "new"
                    && matches!(object.as_ref(), Expr::Name(n) if n == "Instance") =>
            {
                identifier_from(string_arg(args)?)?
            }
            _ => return None,
        },
        _ => return None,
    };
    Some(Hint(name))
}

/// Names the lifter invents, as opposed to names that came from the bytecode.
fn is_generated(name: &str) -> bool {
    const BASES: &[&str] = &[
        "v", "value", "result", "tbl", "arg", "call", "import", "var", "formatted", "upval_",
    ];
    let base = name.trim_end_matches(|c: char| c.is_ascii_digit());
    BASES.contains(&base)
}

/// Said when a program is nested too deeply to be resolved in full.
const TOO_DEEP: &str = "nesting depth cap reached, names not resolved";

/// `None` when the nesting cap cut the walk short.
fn resolve(stmts: &mut [Stat]) -> Option<Resolver> {
    let mut resolver = Resolver::default();
    walk_program(stmts, &mut resolver).then_some(resolver)
}

/// Visits everything and does nothing: tells whether a full walk is possible.
struct Probe;

impl Visit for Probe {}

struct Table {
    bindings: Vec<Binding>,
    refs: Vec<Reference>,
    by_name: HashMap<String, Vec<usize>>,
    refs_by_name: HashMap<String, Vec<usize>>,
    refs_by_target: Vec<Vec<usize>>,
}

impl Table {
    fn new(bindings: Vec<Binding>, refs: Vec<Reference>) -> Self {
        let mut by_name: HashMap<String, Vec<usize>> = HashMap::new();
        for (id, b) in bindings.iter().enumerate() {
            by_name.entry(b.name.clone()).or_default().push(id);
        }
        let mut refs_by_name: HashMap<String, Vec<usize>> = HashMap::new();
        let mut refs_by_target = vec![Vec::new(); bindings.len()];
        for (i, r) in refs.iter().enumerate() {
            match r.target {
                Some(id) => refs_by_target[id].push(i),
                None => refs_by_name.entry(r.name.clone()).or_default().push(i),
            }
        }
        for (i, r) in refs.iter().enumerate() {
            if r.target.is_some() {
                refs_by_name.entry(r.name.clone()).or_default().push(i);
            }
        }
        Self {
            bindings,
            refs,
            by_name,
            refs_by_name,
            refs_by_target,
        }
    }

    /// The innermost binding called `name` that is visible at `pos`.
    fn visible(&self, name: &str, pos: usize) -> Option<usize> {
        self.by_name
            .get(name)?
            .iter()
            .copied()
            .filter(|&id| self.bindings[id].start < pos && pos < self.bindings[id].end)
            .max_by_key(|&id| self.bindings[id].start)
    }

    fn set_name(&mut self, id: usize, name: &str) {
        let old = std::mem::replace(&mut self.bindings[id].name, name.to_string());
        if let Some(ids) = self.by_name.get_mut(&old) {
            ids.retain(|&other| other != id);
        }
        self.by_name.entry(name.to_string()).or_default().push(id);
        let mine = self.refs_by_target[id].clone();
        if let Some(list) = self.refs_by_name.get_mut(&old) {
            list.retain(|&i| self.refs[i].target != Some(id));
        }
        for &i in &mine {
            self.refs[i].name = name.to_string();
        }
        self.refs_by_name
            .entry(name.to_string())
            .or_default()
            .extend(mine);
    }

    fn try_rename(&mut self, id: usize, name: &str) -> bool {
        let group = self.bindings[id].group;
        let twin = self
            .by_name
            .get(name)
            .is_some_and(|ids| ids.iter().any(|&o| o != id && self.bindings[o].group == group));
        if twin {
            return false;
        }
        let old = self.bindings[id].name.clone();
        self.set_name(id, name);
        let ok = self.refs_by_name.get(name).map_or(true, |list| {
            list.iter().all(|&i| {
                let r = &self.refs[i];
                self.visible(name, r.pos) == r.target
            })
        });
        if !ok {
            self.set_name(id, &old);
        }
        ok
    }
}

fn is_reserved(name: &str) -> bool {
    matches!(name, "self" | "continue" | "type" | "typeof" | "export" | "_")
        || !is_valid_identifier(name)
        || is_well_known_global(name)
        || is_stdlib_shadow_name(name)
}

/// The new name of every binding, or `None` where it keeps its own.
fn plan(table: &mut Table) -> Vec<Option<String>> {
    let globals: BTreeSet<String> = table
        .refs
        .iter()
        .filter(|r| r.target.is_none())
        .map(|r| r.name.clone())
        .collect();
    // The emitter may move these before their `repeat`, widening their scope.
    let hoistable: BTreeSet<String> = table
        .bindings
        .iter()
        .filter(|b| b.decl.in_repeat)
        .map(|b| b.name.clone())
        .collect();

    let mut renames = vec![None; table.bindings.len()];
    for id in 0..table.bindings.len() {
        let binding = &table.bindings[id];
        let Some(Hint(base)) = binding.hint.clone() else {
            continue;
        };
        let kind = binding.decl.kind;
        let loop_var = matches!(kind, BindKind::NumericFor | BindKind::GenericFor);
        let numbered = binding.name.ends_with(|c: char| c.is_ascii_digit());
        if binding.decl.in_repeat
            || !is_generated(&binding.name)
            || (loop_var && !numbered)
            || binding.name == base
        {
            continue;
        }
        for suffix in 1..=50usize {
            let candidate = if suffix == 1 {
                base.clone()
            } else {
                format!("{base}{suffix}")
            };
            if is_reserved(&candidate)
                || globals.contains(&candidate)
                || hoistable.contains(&candidate)
            {
                continue;
            }
            if table.try_rename(id, &candidate) {
                renames[id] = Some(candidate);
                break;
            }
        }
    }
    renames
}

struct Apply<'a> {
    renames: &'a [Option<String>],
    refs: &'a [Reference],
    next_binding: usize,
    next_ref: usize,
}

impl Visit for Apply<'_> {
    fn declare(&mut self, name: &mut String, _decl: Decl) {
        if let Some(Some(new)) = self.renames.get(self.next_binding) {
            name.clone_from(new);
        }
        self.next_binding += 1;
    }

    fn reference(&mut self, name: &mut String) {
        let target = self.refs.get(self.next_ref).and_then(|r| r.target);
        if let Some(Some(new)) = target.and_then(|id| self.renames.get(id)) {
            name.clone_from(new);
        }
        self.next_ref += 1;
    }
}

/// Check that `after` is `before` with only consistent renames: the same
/// declarations and references in the same order, every reference bound to the
/// same declaration, and every global keeping its name.
pub fn verify_lexical_resolution(before: &[Stat], after: &[Stat]) -> Result<(), Vec<String>> {
    let (Some(old), Some(new)) = (
        resolve(&mut before.to_vec()),
        resolve(&mut after.to_vec()),
    ) else {
        return Err(vec![TOO_DEEP.to_string()]);
    };
    let mut problems = Vec::new();
    if old.bindings.len() != new.bindings.len() || old.refs.len() != new.refs.len() {
        problems.push(format!(
            "shape changed: {} declarations and {} references became {} and {}",
            old.bindings.len(),
            old.refs.len(),
            new.bindings.len(),
            new.refs.len()
        ));
        return Err(problems);
    }
    for (a, b) in old.refs.iter().zip(&new.refs) {
        if a.target != b.target {
            problems.push(format!(
                "`{}` renamed to `{}` now refers to another declaration",
                a.name, b.name
            ));
        } else if a.target.is_none() && a.name != b.name {
            problems.push(format!("global `{}` renamed to `{}`", a.name, b.name));
        }
        if problems.len() >= 5 {
            break;
        }
    }
    if problems.is_empty() {
        Ok(())
    } else {
        Err(problems)
    }
}

/// Rename in place. On a verification failure `stmts` is left untouched.
pub(super) fn apply_oracle(stmts: &mut Vec<Stat>) -> Result<usize, Vec<String>> {
    // Before the clone, which recurses as deep as the tree. A tree too deep to
    // walk keeps its default names; nothing was renamed, so it is not a fault.
    if !walk_program(stmts, &mut Probe) {
        return Ok(0);
    }
    let mut renamed = stmts.clone();
    let Some(resolver) = resolve(&mut renamed) else {
        return Ok(0);
    };
    let original_refs = resolver.refs.clone();
    let mut table = Table::new(resolver.bindings, resolver.refs);
    let renames = plan(&mut table);
    let count = renames.iter().flatten().count();
    if count == 0 {
        return Ok(0);
    }
    let mut apply = Apply {
        renames: &renames,
        refs: &original_refs,
        next_binding: 0,
        next_ref: 0,
    };
    if !walk_program(&mut renamed, &mut apply) {
        return Ok(0);
    }
    verify_lexical_resolution(stmts, &renamed)?;
    *stmts = renamed;
    Ok(count)
}
