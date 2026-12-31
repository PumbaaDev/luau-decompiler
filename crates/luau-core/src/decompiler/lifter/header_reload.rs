// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 PumbaaDev - https://github.com/PumbaaDev/luau-decompiler

//! `while <field read> ...` loops whose header re-read is a PURE LOAD.
//!
//! A `while` header that ends in a conditional jump is re-executed by the
//! JUMPBACK, so the lifter prints the header's pre-branch instructions again at
//! the bottom of the body (the "tail re-lift"). For a header CALL
//! (`header_call_tail_pins`) that re-lift assigns the loop's condition local.
//! A header LOAD (`GETTABLEKS R4 R0."RevealedAll"; JUMPIF R4 -> exit`) is only
//! parked in `regs` as a lazy expression, so the tail re-lift prints nothing:
//! the pre-loop lift had pinned it as `local RevealedAll = self.RevealedAll`
//! (the body reuses the register), the condition tests that local, and nothing
//! ever re-reads the field. A 4 s poll
//! `while not self.RevealedAll and time() - t0 < 4 do task.wait(0.1) end`
//! became `local R = self.RevealedAll; while not R do R = time() - t0; ...`.
//!
//! `header_reload_pins` finds those registers up front (from the bytecode: the
//! last writer in the header is a GETTABLE*/GETUPVAL/GETGLOBAL and the register
//! holds the loop condition's local); `apply_header_reloads` runs after the
//! tail re-lift and emits `name = <field read>` for each one whose register
//! still holds the lazy expression. A non-empty pin set also marks the loop as
//! having a trailing recompute, so a jump to the latch is not printed as
//! `continue` (it would skip the re-read).
//!
//! Kill switch: `LUAU_NO_HEADER_RELOAD`.

use super::naming::{LocalTracker, RegVal};
use super::{collect_body_writes, expr_references_name};
use crate::ast::{Expr, Stat};
use crate::parser::opcodes::LuauOpcode;
use crate::parser::types::{insn_op, Proto};

fn disabled() -> bool {
    std::env::var_os("LUAU_NO_HEADER_RELOAD").is_some()
}

fn is_pure_load(op: LuauOpcode) -> bool {
    matches!(
        op,
        LuauOpcode::GetTableKS
            | LuauOpcode::GetTable
            | LuauOpcode::GetTableN
            | LuauOpcode::GetUpval
            | LuauOpcode::GetGlobal
    )
}

/// `(reg, name)` for each register whose header re-read is a pure load and
/// which the pre-loop lift bound to the local `name` the condition reads.
pub(super) fn header_reload_pins(
    proto: &Proto,
    start: usize,
    branch_pc: usize,
    regs: &[RegVal],
    locals: &LocalTracker,
    condition: &Expr,
) -> Vec<(usize, String)> {
    let mut pins = Vec::new();
    if disabled() || start >= branch_pc {
        return pins;
    }
    // Last writer of every register in `[start, branch_pc)`.
    let mut last_writer: Vec<(usize, LuauOpcode)> = Vec::new();
    let mut pc = start;
    while pc < branch_pc && pc < proto.code.len() {
        let op = LuauOpcode::from_u8(insn_op(proto.code[pc]));
        for r in collect_body_writes(&proto.code, pc, pc + 1) {
            last_writer.retain(|&(reg, _)| reg != r);
            last_writer.push((r, op));
        }
        pc += 1 + op.has_aux() as usize;
    }
    for (reg, op) in last_writer {
        if !is_pure_load(op) {
            continue;
        }
        let Some(RegVal::Expr(Expr::Name(name))) = regs.get(reg) else {
            continue;
        };
        if locals.current_name(reg) == Some(name.as_str()) && expr_references_name(condition, name)
        {
            pins.push((reg, name.clone()));
        }
    }
    pins
}

/// After the tail re-lift: re-assign each pinned local from the lazy load the
/// re-lift left in its register.
pub(super) fn apply_header_reloads(
    regs: &mut [RegVal],
    stmts: &mut Vec<Stat>,
    pins: &[(usize, String)],
) {
    for (reg, name) in pins {
        let Some(RegVal::Expr(e)) = regs.get(*reg) else {
            continue;
        };
        if matches!(e, Expr::Name(_)) {
            continue;
        }
        stmts.push(Stat::Assign {
            targets: vec![Expr::Name(name.clone())],
            values: vec![e.clone()],
        });
        regs[*reg] = RegVal::Expr(Expr::Name(name.clone()));
    }
}
