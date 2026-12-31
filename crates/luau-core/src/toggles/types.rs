// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 PumbaaDev - https://github.com/PumbaaDev/luau-decompiler

//! Conservative type annotations for locals and parameters.
//!
//! A local is annotated only when every value ever written to it has a known
//! type: literals, operators, and a small table of standard library and
//! Roblox signatures. Parameters are annotated only from the bytecode's own
//! type information. Anything uncertain is left bare, tables are never
//! annotated, and a union holds at most three members.

use std::collections::{BTreeSet, HashMap, VecDeque};

use crate::ast::{BinOp, Expr, Stat, UnOp};
use crate::limits;
use crate::parser::types::{Chunk, Proto};

use super::walk::{walk_program, BindKind, Decl, Depth, Scope, Visit};
use super::TypesEnv;

const MAX_UNION: usize = 3;

/// The inferred type of one binding or expression.
#[derive(Clone, Debug, PartialEq, Eq)]
enum Ty {
    /// Nothing is known yet (only during solving).
    Bottom,
    Known {
        names: BTreeSet<String>,
        nil: bool,
    },
    Unknown,
}

impl Ty {
    fn of(name: &str) -> Self {
        Ty::Known {
            names: BTreeSet::from([name.to_string()]),
            nil: false,
        }
    }

    fn nil() -> Self {
        Ty::Known {
            names: BTreeSet::new(),
            nil: true,
        }
    }

    fn join(self, other: Ty) -> Ty {
        match (self, other) {
            (Ty::Unknown, _) | (_, Ty::Unknown) => Ty::Unknown,
            (Ty::Bottom, t) | (t, Ty::Bottom) => t,
            (
                Ty::Known { mut names, nil: a },
                Ty::Known {
                    names: more,
                    nil: b,
                },
            ) => {
                names.extend(more);
                let nil = a || b;
                if names.len() + usize::from(nil) > MAX_UNION {
                    Ty::Unknown
                } else {
                    Ty::Known { names, nil }
                }
            }
        }
    }

    fn is_only(&self, allowed: &[&str]) -> bool {
        matches!(self, Ty::Known { names, nil: false }
            if !names.is_empty() && names.iter().all(|n| allowed.contains(&n.as_str())))
    }

    fn annotation(&self) -> Option<String> {
        let Ty::Known { names, nil } = self else {
            return None;
        };
        let joined = names.iter().cloned().collect::<Vec<_>>().join(" | ");
        match (names.len(), *nil) {
            (0, _) => None,
            (_, false) => Some(joined),
            (1, true) => Some(format!("{joined}?")),
            (_, true) => Some(format!("({joined})?")),
        }
    }
}

/// An expression reduced to what decides its type, with names already
/// resolved to bindings.
#[derive(Clone, Debug)]
enum Term {
    Fixed(Ty),
    Ref(usize),
    /// Arithmetic: a number when both sides are.
    Arith(Box<Term>, Box<Term>),
    /// Unary minus: a number when its operand is. One child, never cloned:
    /// reusing [`Term::Arith`] with two copies doubles the term per level.
    Negate(Box<Term>),
    /// `..`: a string when both sides are strings or numbers.
    Concat(Box<Term>, Box<Term>),
    Union(Box<Term>, Box<Term>),
    And(Box<Term>, Box<Term>),
    Or(Box<Term>, Box<Term>),
    /// A method result that only holds for a receiver of the right kind.
    Method(Box<Term>, Receiver, Ty),
}

#[derive(Clone, Copy, Debug)]
enum Receiver {
    Text,
    Instance,
}

/// Roblox datatypes: everything else this module names with a capital letter
/// is an Instance class.
const DATATYPES: &[&str] = &[
    "BrickColor",
    "CFrame",
    "Color3",
    "ColorSequence",
    "NumberRange",
    "NumberSequence",
    "OverlapParams",
    "RBXScriptConnection",
    "Ray",
    "RaycastParams",
    "Rect",
    "Region3",
    "TweenInfo",
    "UDim",
    "UDim2",
    "Vector2",
    "Vector3",
];

/// The type a term has under `types`. A term nested past the cap is unknown.
fn solve(term: &Term, types: &[Ty]) -> Ty {
    solve_within(term, types, &Depth::default())
}

fn solve_within(term: &Term, types: &[Ty], d: &Depth) -> Ty {
    let Some(_level) = d.enter() else {
        return Ty::Unknown;
    };
    let solve = |term: &Term| solve_within(term, types, d);
    match term {
        Term::Fixed(t) => t.clone(),
        Term::Ref(id) => types[*id].clone(),
        Term::Arith(a, b) => {
            let (a, b) = (solve(a), solve(b));
            match (&a, &b) {
                (Ty::Bottom, _) | (_, Ty::Bottom) => Ty::Bottom,
                _ if a.is_only(&["number"]) && b.is_only(&["number"]) => Ty::of("number"),
                _ => Ty::Unknown,
            }
        }
        Term::Negate(a) => match solve(a) {
            Ty::Bottom => Ty::Bottom,
            a if a.is_only(&["number"]) => Ty::of("number"),
            _ => Ty::Unknown,
        },
        Term::Concat(a, b) => {
            let (a, b) = (solve(a), solve(b));
            let text = ["string", "number"];
            match (&a, &b) {
                (Ty::Bottom, _) | (_, Ty::Bottom) => Ty::Bottom,
                _ if a.is_only(&text) && b.is_only(&text) => Ty::of("string"),
                _ => Ty::Unknown,
            }
        }
        Term::Union(a, b) => solve(a).join(solve(b)),
        Term::And(a, b) => match solve(a) {
            Ty::Known { names, nil } => {
                let boolean = names.contains("boolean");
                let mut out = solve(b);
                if nil {
                    out = out.join(Ty::nil());
                }
                if boolean {
                    out = out.join(Ty::of("boolean"));
                }
                out
            }
            other => other,
        },
        Term::Or(a, b) => match solve(a) {
            Ty::Known { names, nil } => {
                if !nil && !names.contains("boolean") {
                    Ty::Known { names, nil }
                } else {
                    Ty::Known { names, nil: false }.join(solve(b))
                }
            }
            other => other,
        },
        Term::Method(receiver, kind, result) => match solve(receiver) {
            Ty::Bottom => Ty::Bottom,
            Ty::Unknown => Ty::Unknown,
            Ty::Known { names, .. } => {
                let fits = !names.is_empty()
                    && names.iter().all(|n| match kind {
                        Receiver::Text => n == "string",
                        Receiver::Instance => {
                            n.starts_with(|c: char| c.is_ascii_uppercase())
                                && !DATATYPES.contains(&n.as_str())
                        }
                    });
                if fits {
                    result.clone()
                } else {
                    Ty::Unknown
                }
            }
        },
    }
}

/// Return type of `library.name(...)`, or of a bare global `name(...)`.
fn library_result(library: Option<&str>, name: &str) -> Option<Ty> {
    let optional = |t: &str| Ty::of(t).join(Ty::nil());
    Some(match (library, name) {
        (None, "tostring" | "type" | "typeof") => Ty::of("string"),
        (None, "tonumber") => optional("number"),
        (None, "tick" | "time") => Ty::of("number"),
        (Some("os"), "time" | "clock") => Ty::of("number"),
        (
            Some("math"),
            "abs" | "acos" | "asin" | "atan" | "atan2" | "ceil" | "clamp" | "cos" | "cosh"
            | "deg" | "exp" | "floor" | "fmod" | "log" | "log10" | "max" | "min" | "noise" | "pow"
            | "rad" | "random" | "round" | "sign" | "sin" | "sinh" | "sqrt" | "tan" | "tanh",
        ) => Ty::of("number"),
        (Some("string"), "char" | "format" | "lower" | "rep" | "reverse" | "sub" | "upper") => {
            Ty::of("string")
        }
        (Some("string"), "len") => Ty::of("number"),
        (Some("table"), "concat") => Ty::of("string"),
        (Some("table"), "find") => optional("number"),
        (
            Some("bit32"),
            "arshift" | "band" | "bnot" | "bor" | "bxor" | "countlz" | "countrz" | "extract"
            | "lrotate" | "lshift" | "replace" | "rrotate" | "rshift",
        ) => Ty::of("number"),
        (Some("bit32"), "btest") => Ty::of("boolean"),
        _ => return None,
    })
}

/// Return type of a Roblox datatype constructor.
fn constructor_result(library: &str, name: &str) -> Option<Ty> {
    let ty = match (library, name) {
        ("Vector3", "new") => "Vector3",
        ("Vector2", "new") => "Vector2",
        ("CFrame", "new" | "Angles" | "lookAt" | "fromEulerAnglesXYZ" | "fromAxisAngle") => {
            "CFrame"
        }
        ("Color3", "new" | "fromRGB" | "fromHSV" | "fromHex") => "Color3",
        ("UDim2", "new" | "fromScale" | "fromOffset") => "UDim2",
        ("UDim", "new") => "UDim",
        ("TweenInfo", "new") => "TweenInfo",
        ("Ray", "new") => "Ray",
        ("Rect", "new") => "Rect",
        ("Region3", "new") => "Region3",
        ("NumberRange", "new") => "NumberRange",
        ("NumberSequence", "new") => "NumberSequence",
        ("ColorSequence", "new") => "ColorSequence",
        ("BrickColor", "new") => "BrickColor",
        ("RaycastParams", "new") => "RaycastParams",
        ("OverlapParams", "new") => "OverlapParams",
        _ => return None,
    };
    Some(Ty::of(ty))
}

/// A class or service name usable as a type annotation.
fn class_name(args: &[Expr]) -> Option<&str> {
    let Some(Expr::String(name)) = args.first() else {
        return None;
    };
    let ok = name.starts_with(|c: char| c.is_ascii_uppercase())
        && name.chars().all(|c| c.is_ascii_alphanumeric());
    ok.then_some(name.as_str())
}

/// The variable a field, index or method chain starts from. A loop rather
/// than recursion, giving up on a chain longer than the nesting cap.
fn root_name(mut e: &Expr) -> Option<&str> {
    for _ in 0..limits::current_limits().max_nesting_depth {
        e = match e {
            Expr::Name(n) => return Some(n),
            Expr::Field { object, .. } | Expr::Index { object, .. } => object,
            Expr::MethodCall { object, .. } => object,
            Expr::Paren(inner) => inner,
            _ => return None,
        };
    }
    None
}

/// Every global the program reads or writes.
#[derive(Default)]
struct Globals {
    scope: Scope,
    read: BTreeSet<String>,
    written: BTreeSet<String>,
}

impl Visit for Globals {
    fn open(&mut self) {
        self.scope.open();
    }

    fn close(&mut self) {
        self.scope.close();
    }

    fn declare(&mut self, name: &mut String, _decl: Decl) {
        self.scope.push(name, 0);
    }

    fn reference(&mut self, name: &mut String) {
        if self.scope.lookup(name).is_none() {
            self.read.insert(name.clone());
        }
    }

    fn assign_stmt(&mut self, targets: &[Expr], _values: &[Expr]) {
        for target in targets {
            if let Expr::Name(name) = target {
                if self.scope.lookup(name).is_none() {
                    self.written.insert(name.clone());
                }
            }
        }
    }
}

struct Binding {
    annotatable: bool,
    /// Set from bytecode type information; overrides inference.
    declared: Option<String>,
    defs: Vec<Term>,
}

struct Collector<'a> {
    chunk: &'a Chunk,
    roblox: bool,
    written_globals: BTreeSet<String>,
    /// Functions in the program per name, to match them to protos safely.
    function_names: &'a HashMap<String, usize>,
    scope: Scope,
    bindings: Vec<Binding>,
    /// Bounds the recursion of [`Collector::term`].
    depth: Depth,
    pending: VecDeque<Term>,
    params: VecDeque<Option<String>>,
}

impl Collector<'_> {
    /// The global `name`, when no local or assignment replaces it.
    fn global<'n>(&self, name: &'n str) -> Option<&'n str> {
        (self.scope.lookup(name).is_none() && !self.written_globals.contains(name)).then_some(name)
    }

    fn term(&self, e: &Expr) -> Term {
        let unknown = Term::Fixed(Ty::Unknown);
        let Some(_level) = self.depth.enter() else {
            return unknown;
        };
        let fixed = |name: &str| Term::Fixed(Ty::of(name));
        let pair = |a: &Expr, b: &Expr| (Box::new(self.term(a)), Box::new(self.term(b)));
        match e {
            Expr::Nil => Term::Fixed(Ty::nil()),
            Expr::Bool(_) => fixed("boolean"),
            Expr::Number(_) => fixed("number"),
            Expr::String(_) | Expr::Interp(_) => fixed("string"),
            Expr::Vector(..) => fixed(if self.roblox { "Vector3" } else { "vector" }),
            Expr::Name(n) => self.scope.lookup(n).map_or(unknown, Term::Ref),
            Expr::Paren(inner) => self.term(inner),
            Expr::UnOp { op, operand } => match op {
                UnOp::Not => fixed("boolean"),
                UnOp::Length => fixed("number"),
                UnOp::Negate => Term::Negate(Box::new(self.term(operand))),
                UnOp::BNot => fixed("number"),
            },
            Expr::BinOp { left, op, right } => match op {
                BinOp::And => {
                    let (a, b) = pair(left, right);
                    Term::And(a, b)
                }
                BinOp::Or => {
                    let (a, b) = pair(left, right);
                    Term::Or(a, b)
                }
                BinOp::Concat => {
                    let (a, b) = pair(left, right);
                    Term::Concat(a, b)
                }
                BinOp::Eq | BinOp::NotEq | BinOp::LT | BinOp::LE | BinOp::GT | BinOp::GE => {
                    fixed("boolean")
                }
                BinOp::BAnd | BinOp::BOr | BinOp::BXor | BinOp::Shl | BinOp::Shr => fixed("number"),
                _ => {
                    let (a, b) = pair(left, right);
                    Term::Arith(a, b)
                }
            },
            Expr::Ternary {
                then_expr,
                else_expr,
                ..
            } => {
                let (a, b) = pair(then_expr, else_expr);
                Term::Union(a, b)
            }
            Expr::Call { func, args } => self.call_term(func, args).unwrap_or(unknown),
            Expr::MethodCall {
                object,
                method,
                args,
            } => self.method_term(object, method, args).unwrap_or(unknown),
            _ => unknown,
        }
    }

    fn call_term(&self, func: &Expr, args: &[Expr]) -> Option<Term> {
        let ty = match func {
            Expr::Name(n) => library_result(None, self.global(n)?)?,
            Expr::Field { object, field } => {
                let Expr::Name(library) = object.as_ref() else {
                    return None;
                };
                let library = self.global(library)?;
                if self.roblox && library == "Instance" && field == "new" {
                    Ty::of(class_name(args)?)
                } else {
                    library_result(Some(library), field).or_else(|| {
                        self.roblox
                            .then(|| constructor_result(library, field))
                            .flatten()
                    })?
                }
            }
            _ => return None,
        };
        Some(Term::Fixed(ty))
    }

    fn method_term(&self, object: &Expr, method: &str, args: &[Expr]) -> Option<Term> {
        if matches!(method, "format" | "lower" | "rep" | "sub" | "upper") {
            let receiver = Box::new(self.term(object));
            return Some(Term::Method(receiver, Receiver::Text, Ty::of("string")));
        }
        if !self.roblox {
            return None;
        }
        let optional = |t: &str| Ty::of(t).join(Ty::nil());
        let result = match method {
            "GetService" => {
                let game = matches!(object, Expr::Name(n) if self.global(n) == Some("game"));
                return game
                    .then(|| class_name(args).map(|c| Term::Fixed(Ty::of(c))))
                    .flatten();
            }
            "FindFirstChild" | "FindFirstChildOfClass" | "FindFirstAncestor" => {
                optional("Instance")
            }
            // With a timeout `WaitForChild` can give up and return nil.
            "WaitForChild" if args.len() > 1 => optional("Instance"),
            "WaitForChild" => Ty::of("Instance"),
            "IsA" | "IsDescendantOf" => Ty::of("boolean"),
            "Connect" | "Once" => Ty::of("RBXScriptConnection"),
            _ => return None,
        };
        let root = root_name(object)?;
        let receiver = match self.scope.lookup(root) {
            Some(id) => Term::Ref(id),
            None => match self.global(root)? {
                "game" | "workspace" | "script" => Term::Fixed(Ty::of("Instance")),
                _ => return None,
            },
        };
        Some(Term::Method(Box::new(receiver), Receiver::Instance, result))
    }
}

impl Visit for Collector<'_> {
    fn open(&mut self) {
        self.scope.open();
    }

    fn close(&mut self) {
        self.scope.close();
    }

    fn local_stmt(&mut self, names: usize, values: &[Expr]) {
        let spreads = matches!(
            values.last(),
            Some(Expr::Call { .. } | Expr::MethodCall { .. } | Expr::Varargs)
        );
        self.pending = (0..names)
            .map(|i| match values.get(i) {
                Some(value) => self.term(value),
                None if spreads => Term::Fixed(Ty::Unknown),
                None => Term::Fixed(Ty::nil()),
            })
            .collect();
    }

    fn assign_stmt(&mut self, targets: &[Expr], values: &[Expr]) {
        let spreads = matches!(
            values.last(),
            Some(Expr::Call { .. } | Expr::MethodCall { .. } | Expr::Varargs)
        );
        for (i, target) in targets.iter().enumerate() {
            let Expr::Name(name) = target else { continue };
            let Some(id) = self.scope.lookup(name) else {
                continue;
            };
            let term = match values.get(i) {
                Some(value) => self.term(value),
                None if spreads => Term::Fixed(Ty::Unknown),
                None => Term::Fixed(Ty::nil()),
            };
            self.bindings[id].defs.push(term);
        }
    }

    fn function(&mut self, params: &[String], is_vararg: bool, name: Option<&str>) {
        let declared = name
            .filter(|n| self.function_names.get(*n) == Some(&1))
            .and_then(|n| matching_proto(self.chunk, n, params.len(), is_vararg))
            .map(|p| param_types(p, self.chunk.types_version, self.roblox));
        self.params = declared.unwrap_or_default().into();
        self.params.resize(params.len(), None);
    }

    fn declare(&mut self, name: &mut String, decl: Decl) {
        let id = self.bindings.len();
        let binding = match decl.kind {
            BindKind::Local => Binding {
                annotatable: !decl.in_repeat && !decl.split_ternary,
                declared: None,
                defs: vec![self
                    .pending
                    .pop_front()
                    .unwrap_or(Term::Fixed(Ty::Unknown))],
            },
            BindKind::NumericFor => Binding {
                annotatable: false,
                declared: None,
                defs: vec![Term::Fixed(Ty::of("number"))],
            },
            BindKind::Param => {
                let declared = self.params.pop_front().flatten();
                Binding {
                    annotatable: declared.is_some(),
                    declared,
                    defs: vec![Term::Fixed(Ty::Unknown)],
                }
            }
            BindKind::SelfParam => {
                self.params.pop_front();
                Binding {
                    annotatable: false,
                    declared: None,
                    defs: vec![Term::Fixed(Ty::Unknown)],
                }
            }
            BindKind::GenericFor | BindKind::LocalFunction => Binding {
                annotatable: false,
                declared: None,
                defs: vec![Term::Fixed(Ty::Unknown)],
            },
        };
        self.bindings.push(binding);
        self.scope.push(name, id);
    }
}

/// The only proto called `name`, when its signature matches.
fn matching_proto<'c>(
    chunk: &'c Chunk,
    name: &str,
    params: usize,
    is_vararg: bool,
) -> Option<&'c Proto> {
    let mut named = chunk
        .protos
        .iter()
        .filter(|p| p.debug_name.as_deref() == Some(name));
    let proto = named.next()?;
    let matches = usize::from(proto.num_params) == params && proto.is_vararg == is_vararg;
    (named.next().is_none() && matches).then_some(proto)
}

fn read_varint(bytes: &[u8], at: &mut usize) -> Option<usize> {
    let mut value = 0usize;
    for shift in (0..35).step_by(7) {
        let byte = *bytes.get(*at)?;
        *at += 1;
        value |= usize::from(byte & 0x7f) << shift;
        if byte & 0x80 == 0 {
            return Some(value);
        }
    }
    None
}

/// The annotation for one `LuauBytecodeType` tag, or `None` when it says
/// nothing worth writing (any, nil, table, function, userdata).
fn tag_name(tag: u8, roblox: bool) -> Option<String> {
    let name = match tag & 0x7f {
        1 => "boolean",
        2 => "number",
        3 => "string",
        6 => "thread",
        8 if roblox => "Vector3",
        8 => "vector",
        9 => "buffer",
        _ => return None,
    };
    let optional = if tag & 0x80 != 0 { "?" } else { "" };
    Some(format!("{name}{optional}"))
}

/// Parameter annotations from the proto's type information. Version 1 stores
/// the function signature alone; later versions prefix three varint sizes.
fn param_types(proto: &Proto, types_version: u8, roblox: bool) -> Vec<Option<String>> {
    const FUNCTION_TAG: u8 = 5;
    let none = Vec::new();
    let Some(info) = proto.typeinfo.as_deref() else {
        return none;
    };
    let mut at = 0usize;
    if types_version >= 2 {
        for _ in 0..3 {
            if read_varint(info, &mut at).is_none() {
                return none;
            }
        }
    }
    let count = usize::from(proto.num_params);
    match info.get(at..at + 2 + count) {
        Some([FUNCTION_TAG, n, params @ ..]) if usize::from(*n) == count => {
            params.iter().map(|&t| tag_name(t, roblox)).collect()
        }
        _ => none,
    }
}

#[derive(Default)]
struct FunctionNames(HashMap<String, usize>);

impl Visit for FunctionNames {
    fn function(&mut self, _params: &[String], _is_vararg: bool, name: Option<&str>) {
        if let Some(name) = name {
            *self.0.entry(name.to_string()).or_default() += 1;
        }
    }
}

struct Annotate {
    annotations: Vec<Option<String>>,
    next: usize,
}

impl Visit for Annotate {
    fn declare(&mut self, name: &mut String, _decl: Decl) {
        if let Some(Some(ty)) = self.annotations.get(self.next) {
            name.push_str(": ");
            name.push_str(ty);
        }
        self.next += 1;
    }
}

fn is_roblox(env: TypesEnv, read: &BTreeSet<String>) -> bool {
    const MARKERS: &[&str] = &[
        "game",
        "workspace",
        "script",
        "Instance",
        "Vector3",
        "CFrame",
        "Color3",
        "UDim2",
        "Enum",
        "task",
    ];
    match env {
        TypesEnv::Roblox => true,
        TypesEnv::Generic => false,
        TypesEnv::Auto => MARKERS.iter().any(|m| read.contains(*m)),
    }
}

/// Append `: T` to the declarations whose type is certain.
pub(super) fn annotate(stmts: &mut [Stat], chunk: &Chunk, env: TypesEnv) {
    let mut globals = Globals::default();
    // Annotations from part of a tree would miss writes, so a program nested
    // past the cap gets none. The later walks visit the same tree.
    if !walk_program(stmts, &mut globals) {
        return;
    }
    let mut names = FunctionNames::default();
    if !walk_program(stmts, &mut names) {
        return;
    }

    let mut collector = Collector {
        chunk,
        roblox: is_roblox(env, &globals.read),
        written_globals: globals.written,
        function_names: &names.0,
        scope: Scope::default(),
        depth: Depth::default(),
        bindings: Vec::new(),
        pending: VecDeque::new(),
        params: VecDeque::new(),
    };
    if !walk_program(stmts, &mut collector) {
        return;
    }
    let bindings = collector.bindings;

    // Types only move up (bottom, a small union, unknown), so this settles.
    // The pass cap is a backstop; an unsettled solve annotates nothing
    // inferred.
    let mut types = vec![Ty::Bottom; bindings.len()];
    let mut settled = false;
    for _ in 0..32 {
        let mut changed = false;
        for (id, binding) in bindings.iter().enumerate() {
            let next = binding
                .defs
                .iter()
                .fold(types[id].clone(), |acc, t| acc.join(solve(t, &types)));
            if next != types[id] {
                types[id] = next;
                changed = true;
            }
        }
        if !changed {
            settled = true;
            break;
        }
    }

    let annotations = bindings
        .iter()
        .zip(&types)
        .map(|(b, ty)| {
            if !b.annotatable {
                return None;
            }
            b.declared
                .clone()
                .or_else(|| settled.then(|| ty.annotation()).flatten())
        })
        .collect();
    // Cannot be cut short: the same tree was walked in full above.
    let _ = walk_program(
        stmts,
        &mut Annotate {
            annotations,
            next: 0,
        },
    );
}

#[cfg(test)]
mod tests {
    use super::*;

    fn union(names: &[&str]) -> Ty {
        names.iter().fold(Ty::Bottom, |acc, n| acc.join(Ty::of(n)))
    }

    fn negated(levels: usize) -> Expr {
        (0..levels).fold(Expr::Number(1.0), |e, _| Expr::UnOp {
            op: UnOp::Negate,
            operand: Box::new(e),
        })
    }

    /// `local x = - - ... 1`, 40 deep. With the operand cloned per level this
    /// needed 2^40 term nodes; it has to finish and still infer `number`.
    #[test]
    fn negate_tower_is_linear() {
        let mut stmts = vec![Stat::Local {
            names: vec!["x".to_string()],
            values: vec![negated(40)],
        }];
        let chunk = Chunk {
            version: 4,
            types_version: 0,
            strings: Vec::new(),
            protos: Vec::new(),
            main_proto: 0,
        };
        annotate(&mut stmts, &chunk, TypesEnv::Generic);
        let Stat::Local { names, .. } = &stmts[0] else {
            panic!("statement changed kind");
        };
        assert_eq!(names[0], "x: number");
    }

    #[test]
    fn past_the_nesting_cap_nothing_is_annotated() {
        let mut stmts = vec![Stat::Local {
            names: vec!["x".to_string()],
            values: vec![negated(100_000)],
        }];
        let chunk = Chunk {
            version: 4,
            types_version: 0,
            strings: Vec::new(),
            protos: Vec::new(),
            main_proto: 0,
        };
        // Built and dropped on a big stack: the AST's own drop is recursive.
        std::thread::Builder::new()
            .stack_size(256 * 1024 * 1024)
            .spawn(move || {
                annotate(&mut stmts, &chunk, TypesEnv::Generic);
                let Stat::Local { names, .. } = &stmts[0] else {
                    panic!("statement changed kind");
                };
                assert_eq!(names[0], "x");
            })
            .unwrap()
            .join()
            .unwrap();
    }

    #[test]
    fn unions_are_capped_and_top_is_silent() {
        assert_eq!(
            union(&["number", "string"]).annotation().as_deref(),
            Some("number | string")
        );
        assert_eq!(union(&["a", "b", "c", "d"]), Ty::Unknown);
        assert_eq!(
            union(&["number"]).join(Ty::nil()).annotation().as_deref(),
            Some("number?")
        );
        assert_eq!(Ty::Unknown.annotation(), None);
        assert_eq!(Ty::nil().annotation(), None);
    }

    #[test]
    fn reads_parameter_types_from_both_encodings() {
        let mut proto = Proto {
            max_stack_size: 2,
            num_params: 2,
            num_upvalues: 0,
            is_vararg: false,
            flags: 0,
            typeinfo: Some(vec![5, 2, 2, 0x83]),
            code: Vec::new(),
            constants: Vec::new(),
            child_protos: Vec::new(),
            line_defined: 0,
            debug_name: None,
            line_info: None,
            debug_info: None,
        };
        let want = vec![Some("number".to_string()), Some("string?".to_string())];
        assert_eq!(param_types(&proto, 1, true), want);
        proto.typeinfo = Some(vec![4, 0, 0, 5, 2, 2, 0x83]);
        assert_eq!(param_types(&proto, 3, true), want);
        proto.typeinfo = Some(vec![5, 1, 2]);
        assert!(param_types(&proto, 1, true).is_empty());
    }
}
