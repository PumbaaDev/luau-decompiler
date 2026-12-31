// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 PumbaaDev - https://github.com/PumbaaDev/luau-decompiler

//! p9_w21: by-value and by-reference CAPTURE fidelity.
//!
//! Two lost-capture shapes from the p6 verifier (family A, rank 2):
//!
//! 1. **By-value snapshot of an upvalue.** The stale-token guard
//!
//!    ```lua
//!    gen += 1
//!    local token = gen            -- GETUPVAL R1 U7
//!    task.spawn(function()        -- CAPTURE val R1 ; CAPTURE upval U7
//!        if token ~= gen then return end
//!    end)
//!    ```
//!
//!    lifted `GETUPVAL R1 U7` as a pure alias (`regs[1] = Name("gen")`), so the
//!    `CAPTURE val 1` inherited the upvalue's own name and the child compared
//!    `gen ~= gen`: an always-false cancel test (ldv2_livefix
//!    live_after_capacity proto 8; svc_119_01764 bindSlotFolders, 21 sites).
//!    A register captured BY VALUE is by construction a source-level local (the
//!    compiler only captures locals), and the closure sees the value the register
//!    held at closure creation. When that value came from an upvalue, the alias
//!    is wrong as soon as the upvalue changes; the copy must be declared.
//!    [`val_captured_before_rewrite`] tells the GETUPVAL handler to declare it.
//!
//! 2. **By-reference slot that receives a later store.** `local conn; conn =
//!    sig:Connect(function() conn:Disconnect() end)` lifts to a declared `conn`,
//!    the closure, then `conn = <result>`. The single-use inliner only looked for
//!    closures AFTER the store, saw one plain read (`table.insert(list, conn)`),
//!    and deleted the store, so the closure's `conn` stayed nil
//!    (svc_119_01764 watchSlotValue `fn3`, `arg33`).
//!    [`assign_target_closure_captured`] keeps such stores.
//!
//! Kill-switch for both: `LUAU_NO_CAPTURE_FIX`.

use crate::parser::opcodes::LuauOpcode;
use crate::parser::types::{insn_a, insn_b, insn_op};
use std::collections::HashSet;

/// Both fixes are on unless `LUAU_NO_CAPTURE_FIX` is set.
pub(super) fn enabled() -> bool {
    std::env::var_os("LUAU_NO_CAPTURE_FIX").is_none()
}

/// Is `reg`, as written at `pc`, captured BY VALUE (`CAPTURE 0, reg`) before
/// anything rewrites it?
///
/// Linear forward scan from the instruction after `pc`. Stops (false) at the
/// first instruction that writes `reg`. Only a real, remapped `CAPTURE` opcode
/// counts: a structural guess must not inject a declaration.
pub(super) fn val_captured_before_rewrite(code: &[u32], pc: usize, reg: usize) -> bool {
    let Some(&first) = code.get(pc) else {
        return false;
    };
    let first_op = LuauOpcode::from_u8(insn_op(first));
    let mut i = pc + if first_op.has_aux() { 2 } else { 1 };
    while i < code.len() {
        let insn = code[i];
        let op = LuauOpcode::from_u8(insn_op(insn));
        if op == LuauOpcode::Capture {
            if insn_a(insn) == 0 && insn_b(insn) as usize == reg {
                return true;
            }
        } else if super::opcode_handlers::insn_writes_regs(code, i).contains(&reg) {
            return false;
        }
        i += if op.has_aux() { 2 } else { 1 };
    }
    false
}

/// Must the store `name = <value>` be kept because a closure in the function
/// refers to `name`?
///
/// `captured` is [`super::upvalue_live::closure_free_names`] of the whole
/// function body. A closure that names the variable observes every later
/// store to it, wherever the closure sits relative to the store, so the store
/// is never single-use. Over-approximate on purpose: a closure that names a
/// DIFFERENT variable of the same name only costs a kept assignment.
pub(super) fn assign_target_closure_captured(name: &str, captured: &HashSet<String>) -> bool {
    enabled() && captured.contains(name)
}

#[cfg(test)]
mod tests {
    use super::*;

    const OP_GETUPVAL: u32 = 9;
    const OP_ADDK: u32 = 39;
    const OP_NEWCLOSURE: u32 = 19;
    const OP_CAPTURE: u32 = 70;
    const OP_LOADN: u32 = 4;

    fn abc(op: u32, a: u32, b: u32, c: u32) -> u32 {
        op | (a << 8) | (b << 16) | (c << 24)
    }

    #[test]
    fn val_capture_after_getupval_is_detected() {
        let code = vec![
            abc(OP_GETUPVAL, 1, 7, 0),
            abc(OP_NEWCLOSURE, 3, 0, 0),
            abc(OP_CAPTURE, 0, 1, 0),
            abc(OP_CAPTURE, 2, 7, 0),
        ];
        assert!(val_captured_before_rewrite(&code, 0, 1));
    }

    #[test]
    fn rewrite_before_capture_is_not_a_snapshot() {
        // GETUPVAL R0; ADDK R0 (rewrite) -> the read-modify-write prefix.
        let code = vec![
            abc(OP_GETUPVAL, 0, 0, 0),
            abc(OP_ADDK, 0, 0, 0),
            abc(OP_NEWCLOSURE, 3, 0, 0),
            abc(OP_CAPTURE, 0, 0, 0),
        ];
        assert!(!val_captured_before_rewrite(&code, 0, 0));
        // LOADN overwrites too.
        let code = vec![
            abc(OP_GETUPVAL, 0, 0, 0),
            abc(OP_LOADN, 0, 0, 0),
            abc(OP_NEWCLOSURE, 3, 0, 0),
            abc(OP_CAPTURE, 0, 0, 0),
        ];
        assert!(!val_captured_before_rewrite(&code, 0, 0));
    }

    #[test]
    fn ref_or_upval_capture_is_not_a_val_capture() {
        let code = vec![
            abc(OP_GETUPVAL, 1, 7, 0),
            abc(OP_NEWCLOSURE, 3, 0, 0),
            abc(OP_CAPTURE, 1, 1, 0),
            abc(OP_CAPTURE, 2, 1, 0),
        ];
        assert!(!val_captured_before_rewrite(&code, 0, 1));
    }
}
