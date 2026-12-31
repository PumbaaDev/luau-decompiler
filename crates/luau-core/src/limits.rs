// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 PumbaaDev - https://github.com/PumbaaDev/luau-decompiler

//! Hard resource limits for untrusted bytecode.
//!
//! Every count in the Luau container (strings, constants, protos,
//! instructions) is read off the input, so a corrupt or hostile chunk can
//! claim four billion of anything. The parser already caps every
//! `Vec::with_capacity` hint by the remaining input (see
//! `parser::BytecodeReader::capacity_for`); this module adds the four
//! remaining bounds the dossier asks for:
//!
//! * [`DecodeLimits`] - the cap table itself (input bytes, protos,
//!   instructions per proto, total instructions, constants, nesting depth,
//!   output bytes, work steps).
//! * [`DecompileBudget`] - an amortized work budget: the real check runs
//!   every 1,024 ticks so the hot loop pays one increment per instruction,
//!   with an optional `Arc<AtomicBool>` cancel flag a GUI or FFI host can
//!   set from another thread.
//! * [`BoundedWriter`] - an output sink that returns a clean error instead
//!   of allocating megabytes for an output bomb.
//! * [`DepthGuard`] - an RAII nesting counter for the recursive traversals
//!   (CFG reverse post-order walk, emitter) that a deeply nested input can
//!   otherwise blow the stack on.
//!
//! The current limits and budget live in thread-locals installed by
//! [`with_limits`] / [`with_budget`] around one decompilation, mirroring the
//! existing `v10plus::with_policy` and `STMT_BUDGET` patterns, so no public
//! signature changes.

use std::cell::RefCell;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

use thiserror::Error;

/// Every way a decode can stop because an input is too big or a run is too
/// long. Distinct from parse errors: these are resource caps, so callers
/// (CLI, WASM, PyO3) can map them to their own exit / exception codes.
#[derive(Debug, Error)]
pub enum LimitError {
    #[error("input of {len} bytes exceeds max_input_bytes ({max_input_bytes})")]
    InputTooLarge { len: usize, max_input_bytes: usize },
    #[error("proto count {count} exceeds max_protos ({max_protos})")]
    TooManyProtos { count: usize, max_protos: usize },
    #[error("proto of {count} instructions exceeds max_instructions_per_proto ({max})")]
    TooManyInstructions { count: usize, max: usize },
    #[error("constant count {count} exceeds max_constants ({max})")]
    TooManyConstants { count: usize, max: usize },
    #[error("output of {len} bytes exceeds max_output_bytes ({max_output_bytes})")]
    OutputTooLarge { len: usize, max_output_bytes: usize },
    #[error("work budget exhausted after {steps} steps")]
    StepsExhausted { steps: u64 },
    #[error("decompilation cancelled by the cancel flag")]
    Cancelled,
    #[error("nesting depth {depth} exceeds max_nesting_depth ({max_nesting_depth})")]
    NestingDepthExceeded { depth: usize, max_nesting_depth: usize },
}

/// The cap table. Defaults are deliberately generous: the input-bytes cap
/// already bounds every declared count (each proto costs at least one byte),
/// so a valid corpus file can never hit these. Tight values (see
/// [`DecodeLimits::adversarial`] and the WASM / PyO3 hosts) are what make
/// the caps bite on hostile input.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct DecodeLimits {
    pub max_input_bytes: usize,
    pub max_protos: usize,
    pub max_instructions_per_proto: usize,
    pub max_total_instructions: usize,
    pub max_constants: usize,
    pub max_nesting_depth: usize,
    /// Separate, more generous nesting cap for the EMITTER ladder: real
    /// obfuscated files nest statement ladders deeper than the walker cap
    /// without overloading a 2 MiB stack, so emitting must not truncate
    /// them at the walker's number.
    pub max_emit_depth: usize,
    pub max_output_bytes: usize,
    pub max_steps: u64,
}

impl Default for DecodeLimits {
    fn default() -> Self {
        Self {
            max_input_bytes: 32 * 1024 * 1024,
            max_protos: 1 << 20,
            max_instructions_per_proto: 1 << 24,
            max_total_instructions: 1 << 28,
            max_constants: 1 << 24,
            max_nesting_depth: 128,
            max_emit_depth: 4096,
            max_output_bytes: 16 * 1024 * 1024,
            max_steps: 1 << 40,
        }
    }
}

impl DecodeLimits {
    /// Tight caps for fuzzing, WASM and PyO3 hosts: small enough that any
    /// untrusted input terminates quickly on a 2 MiB stack.
    pub const fn adversarial() -> Self {
        Self {
            max_input_bytes: 2 * 1024 * 1024,
            max_protos: 4096,
            max_instructions_per_proto: 250_000,
            max_total_instructions: 1_000_000,
            max_constants: 65_536,
            max_nesting_depth: 128,
            max_emit_depth: 4096,
            max_output_bytes: 16 * 1024 * 1024,
            max_steps: 1 << 28,
        }
    }
}

/// Amortized work budget with an optional cross-thread cancel flag.
///
/// `tick()` is called once per proto (before lifting) and once per lifted
/// statement push site. The expensive checks (step cap, cancel poll) run
/// only every 1,024 ticks, so the hot loop pays a counter increment plus
/// one bit test per tick.
pub struct DecompileBudget {
    steps: std::cell::Cell<u64>,
    max_steps: u64,
    cancel: Option<Arc<AtomicBool>>,
    tripped: std::cell::Cell<bool>,
}

impl DecompileBudget {
    pub fn new(max_steps: u64) -> Self {
        Self {
            steps: std::cell::Cell::new(0),
            max_steps,
            cancel: None,
            tripped: std::cell::Cell::new(false),
        }
    }

    pub fn with_cancel(max_steps: u64, cancel: Arc<AtomicBool>) -> Self {
        Self {
            cancel: Some(cancel),
            ..Self::new(max_steps)
        }
    }

    /// One unit of work. Returns `Err` once on the tripping tick; later
    /// ticks keep returning the same error while the budget stays tripped.
    pub fn tick(&self) -> Result<(), LimitError> {
        if self.tripped.get() {
            return Err(self.tripped_error());
        }
        let steps = self.steps.get() + 1;
        self.steps.set(steps);
        if steps & 1023 != 0 {
            return Ok(());
        }
        if steps >= self.max_steps {
            self.tripped.set(true);
            return Err(LimitError::StepsExhausted { steps });
        }
        if self
            .cancel
            .as_ref()
            .is_some_and(|c| c.load(Ordering::Relaxed))
        {
            self.tripped.set(true);
            return Err(LimitError::Cancelled);
        }
        Ok(())
    }

    fn tripped_error(&self) -> LimitError {
        if self.cancel.as_ref().is_some_and(|c| c.load(Ordering::Relaxed)) {
            LimitError::Cancelled
        } else {
            LimitError::StepsExhausted {
                steps: self.steps.get(),
            }
        }
    }

    pub fn tripped(&self) -> bool {
        self.tripped.get()
    }

    pub fn steps(&self) -> u64 {
        self.steps.get()
    }

    pub fn cancel_flag(&self) -> Option<Arc<AtomicBool>> {
        self.cancel.clone()
    }
}

thread_local! {
    static CURRENT_BUDGET: RefCell<Option<DecompileBudget>> =
        const { RefCell::new(None) };
    static CURRENT_LIMITS: RefCell<DecodeLimits> = RefCell::new(DecodeLimits::default());
}

/// Puts the previous budget back when dropped, so a caught panic inside the
/// scope cannot leave this thread's budget installed for the next decode.
struct BudgetRestore(Option<DecompileBudget>);

impl Drop for BudgetRestore {
    fn drop(&mut self) {
        let prev = self.0.take();
        // `try_` forms: a second panic while unwinding would abort.
        let _ = CURRENT_BUDGET.try_with(|b| {
            if let Ok(mut current) = b.try_borrow_mut() {
                *current = prev;
            }
        });
    }
}

/// Install `budget` as the current work budget for the duration of `f`.
pub fn with_budget<T>(budget: DecompileBudget, f: impl FnOnce() -> T) -> T {
    let _restore = BudgetRestore(CURRENT_BUDGET.with(|b| b.replace(Some(budget))));
    f()
}

/// Run `f` under the installed budget, or under a fresh one capped at the
/// current `max_steps` when the caller installed none.
pub(crate) fn with_ambient_budget<T>(f: impl FnOnce() -> T) -> T {
    let (cap, cancel) = CURRENT_BUDGET.with(|b| match b.borrow().as_ref() {
        Some(ob) => (ob.max_steps.min(current_limits().max_steps), ob.cancel.clone()),
        None => (current_limits().max_steps, None),
    });
    with_budget(DecompileBudget { cancel, ..DecompileBudget::new(cap) }, f)
}

/// One amortized budget tick; `Ok(())` when no budget is installed.
pub fn budget_tick() -> Result<(), LimitError> {
    CURRENT_BUDGET.with(|b| match b.borrow().as_ref() {
        Some(budget) => budget.tick(),
        None => Ok(()),
    })
}

pub fn budget_tripped() -> bool {
    CURRENT_BUDGET.with(|b| b.borrow().as_ref().is_some_and(|b| b.tripped()))
}

/// Puts the previous cap table back when dropped, panics included.
struct LimitsRestore(DecodeLimits);

impl Drop for LimitsRestore {
    fn drop(&mut self) {
        let prev = self.0;
        let _ = CURRENT_LIMITS.try_with(|l| {
            if let Ok(mut current) = l.try_borrow_mut() {
                *current = prev;
            }
        });
    }
}

/// Install `limits` as the current cap table for the duration of `f`.
pub fn with_limits<T>(limits: DecodeLimits, f: impl FnOnce() -> T) -> T {
    let _restore = LimitsRestore(CURRENT_LIMITS.with(|l| l.replace(limits)));
    f()
}

pub fn current_limits() -> DecodeLimits {
    CURRENT_LIMITS.with(|l| *l.borrow())
}

/// Enforce the input-bytes cap; call at every public decode entry.
pub fn check_input_limits(bytecode: &[u8]) -> Result<(), LimitError> {
    let limits = current_limits();
    if bytecode.len() > limits.max_input_bytes {
        return Err(LimitError::InputTooLarge {
            len: bytecode.len(),
            max_input_bytes: limits.max_input_bytes,
        });
    }
    Ok(())
}

/// Enforce the container-level caps (proto count) on a parsed header.
pub fn check_chunk_limits(bytecode_len: usize, proto_count: usize) -> Result<(), LimitError> {
    let limits = current_limits();
    if bytecode_len > limits.max_input_bytes {
        return Err(LimitError::InputTooLarge {
            len: bytecode_len,
            max_input_bytes: limits.max_input_bytes,
        });
    }
    if proto_count > limits.max_protos {
        return Err(LimitError::TooManyProtos {
            count: proto_count,
            max_protos: limits.max_protos,
        });
    }
    Ok(())
}

/// Enforce the per-proto caps (instructions, constants).
pub fn check_proto_limits(size_code: usize, size_k: usize) -> Result<(), LimitError> {
    let limits = current_limits();
    if size_code > limits.max_instructions_per_proto {
        return Err(LimitError::TooManyInstructions {
            count: size_code,
            max: limits.max_instructions_per_proto,
        });
    }
    if size_k > limits.max_constants {
        return Err(LimitError::TooManyConstants {
            count: size_k,
            max: limits.max_constants,
        });
    }
    Ok(())
}

/// Enforce the output cap on an assembled decompilation.
pub fn check_output_limits(source: &str) -> Result<(), LimitError> {
    let limits = current_limits();
    if source.len() > limits.max_output_bytes {
        return Err(LimitError::OutputTooLarge {
            len: source.len(),
            max_output_bytes: limits.max_output_bytes,
        });
    }
    Ok(())
}

/// A sink that refuses to grow past its cap. Used by the WASM wire and the
/// PyO3 buffer path, where a 4 GiB output bomb must be an error and not an
/// allocation failure inside the guest.
#[derive(Debug)]
pub struct BoundedWriter {
    limit: usize,
    written: usize,
}

impl BoundedWriter {
    pub fn new(limit: usize) -> Self {
        Self {
            limit,
            written: 0,
        }
    }

    pub fn written(&self) -> usize {
        self.written
    }

    pub fn limit(&self) -> usize {
        self.limit
    }

    /// Append `s`, or return [`LimitError::OutputTooLarge`] without writing.
    pub fn push_str(&mut self, s: &str) -> Result<(), LimitError> {
        self.count(s.len())
    }

    /// Account for `len` more bytes; only the length matters to the cap.
    fn count(&mut self, len: usize) -> Result<(), LimitError> {
        match self.written.checked_add(len) {
            Some(total) if total <= self.limit => {
                self.written = total;
                Ok(())
            }
            total => Err(LimitError::OutputTooLarge {
                len: total.unwrap_or(usize::MAX),
                max_output_bytes: self.limit,
            }),
        }
    }
}

impl std::fmt::Write for BoundedWriter {
    fn write_str(&mut self, s: &str) -> std::fmt::Result {
        self.push_str(s).map_err(|_| std::fmt::Error)
    }
}

impl std::io::Write for BoundedWriter {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.count(buf.len())
            .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;
        Ok(buf.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// RAII nesting counter. `new` fails with [`LimitError::NestingDepthExceeded`]
/// before entering the node, `Drop` always decrements, so a `?` in the middle
/// of a deep traversal cannot leak the level.
pub struct DepthGuard<'a> {
    cell: &'a std::cell::Cell<u32>,
}

impl<'a> DepthGuard<'a> {
    pub fn new(cell: &'a std::cell::Cell<u32>) -> Result<Self, LimitError> {
        let limits = current_limits();
        let depth = cell.get().saturating_add(1);
        if depth as usize > limits.max_nesting_depth {
            return Err(LimitError::NestingDepthExceeded {
                depth: depth as usize,
                max_nesting_depth: limits.max_nesting_depth,
            });
        }
        cell.set(depth);
        Ok(Self { cell })
    }
}

impl Drop for DepthGuard<'_> {
    fn drop(&mut self) {
        self.cell.set(self.cell.get().saturating_sub(1));
    }
}

/// Longest debug name a stub prints.
const STUB_NAME_MAX_CHARS: usize = 128;

/// Make an untrusted debug name safe inside `--[===[ ... ]===]`: no control
/// characters or line separators, and no `]` or `=`, so it cannot spell the
/// closing bracket. Cut to [`STUB_NAME_MAX_CHARS`] characters.
fn stub_name(name: &str) -> String {
    name.chars()
        .filter(|&c| !c.is_control() && !matches!(c, '\u{2028}' | '\u{2029}'))
        .take(STUB_NAME_MAX_CHARS)
        .map(|c| if matches!(c, ']' | '=') { '_' } else { c })
        .collect()
}

/// Tier 3 of the graceful-degradation ladder: a bounded sanitized
/// disassembly stub for a proto the budget or the structurer gave up on.
/// Emits at most `max_lines` instruction hex lines inside a long-bracket
/// comment so the output stays valid Luau and never claims more than it
/// shows.
pub fn tier3_stub(debug_name: Option<&str>, code: &[u32], max_lines: usize) -> String {
    let mut out = String::new();
    out.push_str("--[===[ ");
    match debug_name {
        Some(name) => {
            out.push_str("tier-3 stub for ");
            out.push_str(&stub_name(name));
            out.push(' ');
        }
        None => out.push_str("tier-3 stub for "),
    }
    out.push_str("a proto the decompiler gave up on (budget, depth or structurer cap) ");
    out.push_str(&format!(
        "{} of {} instructions shown:\n",
        code.len().min(max_lines),
        code.len()
    ));
    for (i, word) in code.iter().take(max_lines).enumerate() {
        out.push_str(&format!("{i:04}: {word:08x}\n"));
    }
    if code.len() > max_lines {
        out.push_str(&format!("... {} more instructions omitted\n", code.len() - max_lines));
    }
    out.push_str("]===]\n");
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn budget_ticks_are_amortized_and_cap_bites_once() {
        let budget = DecompileBudget::new(2048);
        for _ in 0..2047 {
            assert!(budget.tick().is_ok());
        }
        assert!(matches!(
            budget.tick(),
            Err(LimitError::StepsExhausted { steps: 2048 })
        ));
        // Tripped stays tripped and keeps reporting.
        assert!(matches!(budget.tick(), Err(LimitError::StepsExhausted { .. })));
        assert!(budget.tripped());
        assert_eq!(budget.steps(), 2048);
    }

    #[test]
    fn budget_cancel_flag_stops_a_run() {
        let cancel = Arc::new(AtomicBool::new(false));
        let budget = DecompileBudget::with_cancel(1 << 40, cancel.clone());
        assert!(budget.tick().is_ok());
        cancel.store(true, Ordering::Relaxed);
        // Ticks 2..=1023 stay Ok; the tick that lands on step 1024 is the
        // amortized probe and must observe the cancel.
        for _ in 0..1022 {
            assert!(budget.tick().is_ok());
        }
        assert!(matches!(budget.tick(), Err(LimitError::Cancelled)));
    }

    #[test]
    fn bounded_writer_refuses_the_bomb() {
        let mut w = BoundedWriter::new(8);
        assert!(w.push_str("abc").is_ok());
        assert_eq!(w.written(), 3);
        assert!(matches!(
            w.push_str("abcdef"),
            Err(LimitError::OutputTooLarge { .. })
        ));
        assert_eq!(w.written(), 3);
    }

    #[test]
    fn depth_guard_releases_on_both_paths() {
        let cell = std::cell::Cell::new(0u32);
        let limits = DecodeLimits {
            max_nesting_depth: 2,
            ..DecodeLimits::default()
        };
        with_limits(limits, || {
            {
                let _g = DepthGuard::new(&cell).unwrap();
                {
                    let _g = DepthGuard::new(&cell).unwrap();
                    // Third level trips.
                    assert!(matches!(
                        DepthGuard::new(&cell),
                        Err(LimitError::NestingDepthExceeded { depth: 3, .. })
                    ));
                }
            }
            assert_eq!(cell.get(), 0);
            let _g = DepthGuard::new(&cell).unwrap();
            assert_eq!(cell.get(), 1);
        });
    }

    #[test]
    fn chunk_and_proto_caps_enforce() {
        with_limits(
            DecodeLimits {
                max_protos: 2,
                max_instructions_per_proto: 4,
                max_constants: 1,
                ..DecodeLimits::default()
            },
            || {
                assert!(matches!(
                    check_chunk_limits(100, 3),
                    Err(LimitError::TooManyProtos { count: 3, max_protos: 2 })
                ));
                assert!(check_chunk_limits(100, 2).is_ok());
                assert!(matches!(
                    check_proto_limits(5, 0),
                    Err(LimitError::TooManyInstructions { count: 5, max: 4 })
                ));
                assert!(matches!(
                    check_proto_limits(0, 2),
                    Err(LimitError::TooManyConstants { count: 2, max: 1 })
                ));
                assert!(check_proto_limits(4, 1).is_ok());
            },
        );
    }

    #[test]
    fn tier3_stub_is_valid_comment_and_bounded() {
        let code: Vec<u32> = (0..50).collect();
        let stub = tier3_stub(Some("fn_x"), &code, 10);
        assert!(stub.starts_with("--[===["));
        assert!(stub.ends_with("]===]\n"));
        assert!(stub.contains("0009: 00000009"));
        assert!(stub.contains("40 more instructions omitted"));
        assert!(!stub.contains('\u{2014}'));
    }

    #[test]
    fn scopes_restore_after_a_caught_panic() {
        let tight = DecodeLimits {
            max_output_bytes: 7,
            ..DecodeLimits::default()
        };
        let caught = std::panic::catch_unwind(|| {
            with_limits(tight, || {
                with_budget(DecompileBudget::new(1), || {
                    for _ in 0..1024 {
                        let _ = budget_tick();
                    }
                    assert!(budget_tripped());
                    panic!("boom");
                })
            })
        });
        assert!(caught.is_err());
        assert_eq!(current_limits(), DecodeLimits::default());
        assert!(!budget_tripped());
        assert!(budget_tick().is_ok());
    }

    #[test]
    fn bounded_writer_counts_raw_bytes_and_survives_overflow() {
        use std::io::Write as _;
        let mut w = BoundedWriter::new(4);
        assert_eq!(w.write(&[0xFF, 0x80, 0xC3]).unwrap(), 3);
        assert!(w.write(&[0xFF, 0xFF]).is_err());
        assert_eq!(w.written(), 3);
        let mut huge = BoundedWriter::new(usize::MAX);
        huge.written = usize::MAX - 1;
        assert!(matches!(
            huge.push_str("ab"),
            Err(LimitError::OutputTooLarge { .. })
        ));
    }

    #[test]
    fn tier3_stub_name_cannot_close_the_comment() {
        let hostile = format!("x]===]\nos.exit()--{}", "A".repeat(500));
        let stub = tier3_stub(Some(&hostile), &[0], 1);
        assert_eq!(stub.matches("]===]").count(), 1);
        assert!(stub.ends_with("]===]\n"));
        assert!(!stub.contains("\nos.exit()"));
        assert!(stub.matches('A').count() < 128);
    }
}
