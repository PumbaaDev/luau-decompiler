// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 PumbaaDev - https://github.com/PumbaaDev/luau-decompiler

//! Graceful handling of damaged containers (crash class p3e_w2).
//!
//! Two pieces of shared state live here:
//!
//! * [`Truncated`] — the typed error the readers raise when the input ends (or
//!   a length read off the input points past its end). Its `Display` text is
//!   the historic message, so nothing that matched on it changes; callers use
//!   [`is_truncation`] to tell "the container is cut/corrupt" from every other
//!   failure (unsupported version, refused v10+ chunk, compile-error chunk...),
//!   which must keep failing loudly.
//! * A per-thread **tolerance switch** and **note list**. In tolerant mode the
//!   Luau reader keeps every proto it read completely and drops the damaged
//!   tail instead of failing the whole chunk; every salvage (here, and in the
//!   Lua 5.1 transcoder) records a human-readable note that the library then
//!   prints as a `-- [PARTIAL DECODE]` marker at the top of the output.

use std::cell::{Cell, RefCell};
use std::fmt;

/// The input ended before a read could complete.
#[derive(Debug, Clone)]
pub struct Truncated(pub String);

impl fmt::Display for Truncated {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for Truncated {}

/// Does any error in `err`'s chain come from a truncated/corrupt container?
pub fn is_truncation(err: &anyhow::Error) -> bool {
    err.chain().any(|e| e.downcast_ref::<Truncated>().is_some())
}

thread_local! {
    static TOLERANT: Cell<bool> = const { Cell::new(false) };
    static NOTES: RefCell<Vec<String>> = const { RefCell::new(Vec::new()) };
}

/// Is the Luau reader allowed to drop a damaged proto tail on this thread?
pub fn tolerant() -> bool {
    TOLERANT.with(|t| t.get())
}

/// Run `f` with tolerant container reading enabled on this thread.
pub fn with_tolerance<R>(f: impl FnOnce() -> R) -> R {
    struct Restore(bool);
    impl Drop for Restore {
        fn drop(&mut self) {
            TOLERANT.with(|t| t.set(self.0));
        }
    }
    let _restore = Restore(TOLERANT.with(|t| t.replace(true)));
    f()
}

/// Record that the decode salvaged something (or dropped something).
pub fn note(message: impl Into<String>) {
    let message = message.into();
    log::warn!("partial decode: {}", message);
    NOTES.with(|n| n.borrow_mut().push(message));
}

/// Forget the notes of any earlier decode on this thread.
pub fn clear_notes() {
    NOTES.with(|n| n.borrow_mut().clear());
}

/// Take (and clear) this thread's notes.
pub fn take_notes() -> Vec<String> {
    NOTES.with(|n| std::mem::take(&mut *n.borrow_mut()))
}

/// The marker block that is prepended to a salvaged decode: one comment line
/// per note, newline-terminated; empty when there are no notes.
pub fn marker_block(notes: &[String]) -> String {
    notes
        .iter()
        .map(|n| format!("-- [PARTIAL DECODE] {}\n", n.replace('\n', " ")))
        .collect()
}
