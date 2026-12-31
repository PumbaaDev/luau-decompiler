// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 PumbaaDev - https://github.com/PumbaaDev/luau-decompiler

//! A condition-block prefix that the structurer lifted twice.
//!
//! The numeric-for/loop-body structurer ("old split", `structuring.rs`
//! `cond_prefix_cut`) emits a `Linear` region up to the branch pc AND an
//! `IfThenElse` whose condition block starts at the same pc, so the prefix
//! `[block.start, branch_pc)` is lifted twice. For parked values that is
//! harmless (the second lift just re-parks them), and a prefix with a CALL is
//! already cut at the block start. A prefix that updates a NAMED local is not
//! harmless: the second lift prints the same assignment again
//!
//!     arg63 = #arg63[arg13] / 3
//!     arg63 = #arg63[arg13] / 3        -- (bytecode: LENGTH; DIVK; runs once)
//!
//! `lift_cond_prefix` lifts the prefix as before (the register state it leaves
//! is what the condition and the arms were built on) but into a scratch list,
//! and drops that list when the earlier lift of exactly the same pc range left
//! exactly the same statements at the end of `stmts`. Anything that differs
//! (a shadow declaration, a different name) is appended unchanged.
//!
//! Kill switch: `LUAU_NO_PREFIX_DUP_SKIP`.

use std::cell::Cell;
use std::collections::HashMap;

use super::naming::{LocalTracker, RegVal};
use super::rename_expr;
use super::opcode_handlers::lift_instruction_range;
use crate::ast::Stat;
use crate::decompiler::DecompileContext;
use crate::parser::types::Proto;

thread_local! {
    /// `(proto addr, start, end, stmts addr, stmts len after)` of the most
    /// recent `lift_instruction_range` call.
    static LAST: Cell<Option<(usize, usize, usize, usize, usize, usize)>> =
        const { Cell::new(None) };
}

/// Record a finished flat lift. `before` is `stmts.len()` when it started.
pub(super) fn note_lift(proto: &Proto, start: usize, end: usize, before: usize, stmts: &[Stat]) {
    LAST.with(|c| {
        c.set(Some((
            proto as *const Proto as usize,
            start,
            end,
            stmts.as_ptr() as usize,
            before,
            stmts.len(),
        )))
    });
}

/// `(lo, hi)`: the slice of `stmts` the immediately preceding flat lift of
/// exactly `[start, end)` produced, when it is still the tail of `stmts`.
fn previous_identical(
    proto: &Proto,
    start: usize,
    end: usize,
    stmts: &[Stat],
) -> Option<(usize, usize)> {
    let (p, s, e, ptr, before, after) = LAST.with(|c| c.get())?;
    (p == proto as *const Proto as usize
        && s == start
        && e == end
        && ptr == stmts.as_ptr() as usize
        && after == stmts.len()
        && before < after)
        .then_some((before, after))
}

#[allow(clippy::too_many_arguments)]
pub(super) fn lift_cond_prefix(
    ctx: &mut DecompileContext,
    proto: &Proto,
    proto_index: usize,
    depth: usize,
    start: usize,
    end: usize,
    regs: &mut Vec<RegVal>,
    locals: &mut LocalTracker,
    stmts: &mut Vec<Stat>,
) {
    let dup = if std::env::var_os("LUAU_NO_PREFIX_DUP_SKIP").is_some() {
        None
    } else {
        previous_identical(proto, start, end, stmts)
    };
    if std::env::var_os("LUAU_PREFIX_TRACE").is_some() {
        eprintln!("PREFIXDUP {start}..{end} dup={dup:?} last={:?} ptr={} len={}", LAST.with(|c| c.get()), stmts.as_ptr() as usize, stmts.len());
    }
    let Some((lo, hi)) = dup else {
        lift_instruction_range(
            ctx,
            proto,
            proto_index,
            depth,
            start,
            end,
            regs,
            locals,
            stmts,
            false,
        );
        return;
    };
    let first_stmts: Vec<Stat> = stmts[lo..hi].to_vec();
    let first = format!("{:?}", first_stmts);
    let mut scratch: Vec<Stat> = Vec::new();
    lift_instruction_range(
        ctx,
        proto,
        proto_index,
        depth,
        start,
        end,
        regs,
        locals,
        &mut scratch,
        false,
    );
    // The second lift mints fresh names for the locals it declares
    // (`arg13158` then `arg13159`): map them back, position by position, and
    // compare. A mismatch (different statements, not just different names)
    // keeps the old behaviour.
    let mut renames: HashMap<String, String> = HashMap::new();
    if first_stmts.len() == scratch.len() {
        for (a, b) in first_stmts.iter().zip(scratch.iter()) {
            if let (Stat::Local { names: na, .. }, Stat::Local { names: nb, .. }) = (a, b) {
                if na.len() == nb.len() {
                    for (x, y) in na.iter().zip(nb.iter()) {
                        if x != y {
                            renames.insert(y.clone(), x.clone());
                        }
                    }
                }
            }
        }
    }
    let mut second = format!("{:?}", scratch);
    for (from, to) in &renames {
        second = second.replace(&format!("\"{from}\""), &format!("\"{to}\""));
    }
    if std::env::var_os("LUAU_PREFIX_TRACE").is_some() {
        eprintln!("PREFIXDUP-CMP same={}\n first={first}\n second={second}", second == first);
    }
    if second != first {
        stmts.append(&mut scratch);
        return;
    }
    // Identical up to fresh local names: drop the repeat and keep the first
    // lift's names everywhere the second lift's state mentions them.
    if renames.is_empty() {
        return;
    }
    for r in 0..regs.len() {
        if let Some(cur) = locals.current_name(r) {
            if let Some(to) = renames.get(cur) {
                let to = to.clone();
                locals.record_name(r, &to);
            }
        }
        if let RegVal::Expr(e) = &mut regs[r] {
            rename_expr(e, &renames);
        }
    }
}
