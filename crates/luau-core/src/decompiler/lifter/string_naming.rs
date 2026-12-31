// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 PumbaaDev - https://github.com/PumbaaDev/luau-decompiler

//! r13: name generic locals from the constant strings / remote names that
//! produced them.
//!
//! `generic_naming` already names a local after the field or method its single
//! value reads. It deliberately says nothing when that callee carries no
//! information (`InvokeServer`, `Get`, `GetValue`, `tonumber`, ...), so these
//! survive as `result` / `v7` / `import3`:
//!
//!     local result = remote:InvokeServer("GetInventory")  ->  local inventory = ...
//!     local v4 = Remotes.BuyItem:InvokeServer(id)         ->  local buyItemResult = ...
//!     local v9 = Data:Get("Coins")                        ->  local coins = ...
//!     local import = tonumber(v:GetAttribute("EmitCount")) ->  local emitCount = ...
//!
//! This module only PROPOSES a name. Whether the rename is applied is decided
//! by `generic_naming::process_block` (single declaration, old name never
//! re-declared or written afterwards, new name never mentioned in any slot,
//! not a global, not generic), so semantics cannot change: the pass renames one
//! binding and its reads, nothing else. When the evidence is ambiguous, or the
//! name would not be a valid non-generic identifier, `None` keeps the original.
//!
//! Kill-switch: `LUAU_NO_STRING_NAMING`.

use super::generic_naming::derive;
use crate::ast::{BinOp, Expr};
use crate::decompiler::{is_valid_luau_identifier, is_well_known_global};

/// Calls whose RESULT is the answer to the request named by their first
/// argument (or by the remote object they are called on).
const REMOTE_REQUESTS: &[&str] = &["InvokeServer", "InvokeClient", "Invoke"];

/// Accessors whose first string argument names the thing they return, and whose
/// own name says nothing (`Get`, `GetValue`, ...).
const STRING_KEYED_GETTERS: &[&str] = &[
    "Get",
    "get",
    "GetValue",
    "GetData",
    "GetStat",
    "GetSetting",
    "GetFlag",
    "GetConfig",
    "GetState",
    "Fetch",
];

/// Transparent coercions: `tonumber(x)` / `tostring(x)` are named like `x`.
const COERCIONS: &[&str] = &["tonumber", "tostring"];

pub(super) fn string_naming_enabled() -> bool {
    static ON: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *ON.get_or_init(|| std::env::var_os("LUAU_NO_STRING_NAMING").is_none())
}

/// A string literal usable as a name base: a real identifier, not a global.
fn literal_base(s: &str) -> Option<String> {
    (is_valid_luau_identifier(s) && !is_well_known_global(s)).then(|| s.to_string())
}

/// `GetInventory` -> `inventory` (a read); `BuyItem` -> `buyItemResult` (an
/// action's outcome, not the item). Either way the result is only returned if
/// it is a valid, non-generic, non-global identifier.
fn request_name(raw: &str) -> Option<String> {
    let reads = ["Get", "get", "Fetch", "Request", "Load"].iter().any(|p| {
        raw.strip_prefix(p)
            .and_then(|r| r.chars().next())
            .is_some_and(|c| c.is_ascii_uppercase())
    });
    if reads {
        // `derive` strips Get/get and lowers the first letter. Fetch/Request/
        // Load are stripped here for the same reason.
        let rest = ["Fetch", "Request", "Load"]
            .iter()
            .find_map(|p| raw.strip_prefix(p).filter(|r| r.starts_with(|c: char| c.is_ascii_uppercase())))
            .unwrap_or(raw);
        return derive(rest);
    }
    let base = derive(raw)?;
    let name = format!("{base}Result");
    (is_valid_luau_identifier(&name) && !is_well_known_global(&name)).then_some(name)
}

/// The last name a remote object chain spells: `Remotes.GetData`,
/// `Remotes:WaitForChild("GetData")`, `Remotes["GetData"]`.
fn receiver_leaf(object: &Expr) -> Option<&str> {
    match object {
        Expr::Field { field, .. } => Some(field),
        Expr::Index { key, .. } => match key.as_ref() {
            Expr::String(s) => Some(s),
            _ => None,
        },
        Expr::MethodCall { method, args, .. }
            if method == "WaitForChild" || method == "FindFirstChild" =>
        {
            match args.first() {
                Some(Expr::String(s)) => Some(s),
                _ => None,
            }
        }
        _ => None,
    }
}

/// Name for `<remote>:InvokeServer(args)` / `Net.Invoke(args)`.
///
/// The first argument, when it is a string, is the request. When there is NO
/// string first argument the remote object's own leaf name is the request.
/// A first argument that is a string we cannot use (`"get data"`) is ambiguous:
/// no fallback to the receiver, because the two disagree on what is asked.
fn remote_request_name(receiver: Option<&Expr>, args: &[Expr]) -> Option<String> {
    match args.first() {
        Some(Expr::String(s)) => literal_base(s).and_then(|b| request_name(&b)),
        _ => receiver_leaf(receiver?).and_then(|leaf| {
            // `Remote`, `Event`, ... carry no request name.
            literal_base(leaf).and_then(|b| request_name(&b))
        }),
    }
}

/// `x:Get("Coins")` / `Data.Get(self, "Coins")`: the first string argument.
fn getter_name(args: &[Expr]) -> Option<String> {
    match args.iter().find(|a| matches!(a, Expr::String(_)))? {
        Expr::String(s) => literal_base(s).and_then(|b| derive(&b)),
        _ => None,
    }
}

/// Strip wrappers that return their operand's value unchanged for naming
/// purposes: `(e)`, `tonumber(e)`, `tostring(e)`, `e or <literal default>`.
fn peel(mut value: &Expr) -> &Expr {
    loop {
        value = match value {
            Expr::Paren(inner) => inner,
            Expr::Call { func, args }
                if args.len() == 1
                    && matches!(func.as_ref(), Expr::Name(n) if COERCIONS.contains(&n.as_str())) =>
            {
                &args[0]
            }
            Expr::BinOp {
                left,
                op: BinOp::Or,
                right,
            } if matches!(
                right.as_ref(),
                Expr::Number(_) | Expr::String(_) | Expr::Bool(_) | Expr::Nil
            ) =>
            {
                left
            }
            _ => return value,
        };
    }
}

/// The name the constant strings of `value` prove, if any. `proposed_name`'s
/// callee-based rules run first; this only fills the gaps they leave.
pub(super) fn string_evidence_name(value: &Expr) -> Option<String> {
    if !string_naming_enabled() {
        return None;
    }
    match peel(value) {
        Expr::MethodCall {
            object,
            method,
            args,
        } => {
            if REMOTE_REQUESTS.contains(&method.as_str()) {
                remote_request_name(Some(object), args)
            } else if STRING_KEYED_GETTERS.contains(&method.as_str()) {
                getter_name(args)
            } else {
                None
            }
        }
        Expr::Call { func, args } => match func.as_ref() {
            // `Net.Invoke("GetData")`: no receiver object to fall back on.
            Expr::Field { field, .. } if REMOTE_REQUESTS.contains(&field.as_str()) => {
                match args.iter().find(|a| matches!(a, Expr::String(_))) {
                    Some(Expr::String(s)) => literal_base(s).and_then(|b| request_name(&b)),
                    _ => None,
                }
            }
            Expr::Field { field, .. } if STRING_KEYED_GETTERS.contains(&field.as_str()) => {
                getter_name(args)
            }
            _ => None,
        },
        _ => None,
    }
}

/// Wrapper-aware entry used by `generic_naming::proposed_name`: the peeled
/// expression, or `value` itself when nothing was peeled.
pub(super) fn peeled(value: &Expr) -> &Expr {
    if string_naming_enabled() {
        peel(value)
    } else {
        value
    }
}
