// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 PumbaaDev - https://github.com/PumbaaDev/luau-decompiler

//! Opt-in output toggles: type annotations, string interpolation recovery,
//! oracle naming, plus the structured decompile and CFG export entry points.
//!
//! Every toggle is off by default. With all of them off nothing in this module
//! touches the AST, so default output is unchanged.

use std::cell::{Cell, RefCell};
use std::str::FromStr;

use crate::ast::Stat;
use crate::parser::types::Chunk;

pub mod cfg_export;
pub mod detail;
mod interp;
pub mod naming;
mod types;
mod walk;

#[cfg(test)]
mod tests;

/// Which type environment `types` annotations are inferred against.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum TypesEnv {
    /// Roblox when the program reads a Roblox global, otherwise generic.
    #[default]
    Auto,
    /// Standard library plus Roblox datatypes and services.
    Roblox,
    /// Luau standard library only.
    Generic,
}

impl FromStr for TypesEnv {
    type Err = anyhow::Error;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "auto" => Ok(Self::Auto),
            "roblox" => Ok(Self::Roblox),
            "generic" => Ok(Self::Generic),
            other => Err(anyhow::anyhow!(
                "types environment must be 'auto', 'roblox' or 'generic', not {other:?}"
            )),
        }
    }
}

/// How `string.format` style chains are turned back into backtick strings.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StringInterpMode {
    /// Only `%*` format calls with a literal format string.
    Format,
    /// `Format`, plus `..` chains made of string literals and `tostring(x)`.
    Concat,
}

impl FromStr for StringInterpMode {
    type Err = anyhow::Error;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "format" => Ok(Self::Format),
            "concat" => Ok(Self::Concat),
            other => Err(anyhow::anyhow!(
                "string interpolation mode must be 'format' or 'concat', not {other:?}"
            )),
        }
    }
}

/// Which naming scheme generated locals get.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum NamingMode {
    /// The lifter's own names.
    #[default]
    Default,
    /// Names derived from what each local holds.
    Oracle,
}

impl FromStr for NamingMode {
    type Err = anyhow::Error;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "default" => Ok(Self::Default),
            "oracle" => Ok(Self::Oracle),
            other => Err(anyhow::anyhow!(
                "naming must be 'default' or 'oracle', not {other:?}"
            )),
        }
    }
}

/// The output toggles of one decode.
#[derive(Clone, Copy, Debug, Default)]
pub(crate) struct Flags {
    pub types: bool,
    pub types_env: TypesEnv,
    pub string_interp: Option<StringInterpMode>,
    pub naming: NamingMode,
}

impl Flags {
    pub(crate) fn any(self) -> bool {
        self.types || self.string_interp.is_some() || self.naming != NamingMode::Default
    }
}

thread_local! {
    static FLAGS: Cell<Flags> = Cell::new(Flags::default());
    static DEGRADED: Cell<usize> = const { Cell::new(0) };
    static WARNINGS: RefCell<Vec<String>> = const { RefCell::new(Vec::new()) };
    static PROTOS: Cell<usize> = const { Cell::new(0) };
}

struct FlagsGuard(Flags);

impl Drop for FlagsGuard {
    fn drop(&mut self) {
        FLAGS.with(|f| f.set(self.0));
    }
}

/// Run `job` with `flags` active on this thread. Flags that are all off leave
/// whatever an outer scope installed in place.
pub(crate) fn with_flags<R>(flags: Flags, job: impl FnOnce() -> R) -> R {
    if !flags.any() {
        return job();
    }
    let _guard = FlagsGuard(FLAGS.with(|f| f.replace(flags)));
    job()
}

/// Forget what the previous decode on this thread recorded.
pub(crate) fn reset_counters() {
    DEGRADED.with(|c| c.set(0));
    PROTOS.with(|c| c.set(0));
    WARNINGS.with(|w| w.borrow_mut().clear());
}

/// A function was emitted truncated or as a disassembly stub.
pub(crate) fn note_degraded() {
    DEGRADED.with(|c| c.set(c.get() + 1));
}

pub(crate) fn degraded_count() -> usize {
    DEGRADED.with(Cell::get)
}

/// The reachable proto count of the chunk being decompiled.
pub(crate) fn note_protos(count: usize) {
    PROTOS.with(|c| c.set(count));
}

pub(crate) fn proto_count() -> usize {
    PROTOS.with(Cell::get)
}

pub(crate) fn warn(message: String) {
    WARNINGS.with(|w| w.borrow_mut().push(message));
}

pub(crate) fn take_warnings() -> Vec<String> {
    WARNINGS.with(|w| std::mem::take(&mut *w.borrow_mut()))
}

/// Apply the active toggles to a whole lifted program, just before it is
/// emitted. Naming runs first, type annotation last because it decorates
/// declaration names.
pub(crate) fn apply(stmts: &mut Vec<Stat>, chunk: &Chunk) {
    let flags = FLAGS.with(Cell::get);
    if !flags.any() {
        return;
    }
    if flags.naming == NamingMode::Oracle {
        if let Err(problems) = naming::apply_oracle(stmts) {
            let message = format!(
                "oracle naming changed name resolution, default names kept: {}",
                problems.join("; ")
            );
            #[cfg(test)]
            panic!("{message}");
            #[cfg(not(test))]
            warn(message);
        }
    }
    if let Some(mode) = flags.string_interp {
        interp::recover(stmts, mode);
    }
    if flags.types {
        types::annotate(stmts, chunk, flags.types_env);
    }
}
