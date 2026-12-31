// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 PumbaaDev - https://github.com/PumbaaDev/luau-decompiler

//! Recognition of the compiler's "materialize a comparison as a boolean" idiom.
//!
//! Luau compiles `local x = a < b` to a *branch*, not to a value-producing
//! instruction:
//!
//! ```text
//!     JUMPIF<cmp> ... -> L      ; jump taken  => value is code[L].B
//!     LOADB Rx <v> +1           ; fallthrough => value is <v>; C=1 skips one word
//!   L: LOADB Rx <!v>
//! ```
//!
//! Left alone, the two halves land in different basic blocks and are lowered
//! into two different shapes — the fallthrough `LOADB` becomes a real statement
//! inside an `if`, while the target `LOADB` is merely parked in a register. The
//! result is a dead `local _ = false` plus an unconditional `true`, i.e. the
//! comparison is silently replaced by a constant.
//!
//! Recognising the pair up front lets the CFG keep it inside one basic block and
//! lets the lifter store the comparison straight into the destination register.

use crate::parser::opcodes::LuauOpcode;
use crate::parser::types::*;

/// A recognised compare-to-boolean region.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BoolIdiom {
    /// Register the boolean is written to.
    pub dest: usize,
    /// First pc after the whole idiom.
    pub end_pc: usize,
    /// Value produced when the conditional jump is TAKEN.
    pub taken_value: bool,
}

/// Is `op` a conditional jump whose target is encoded in the D field?
pub(crate) fn is_conditional_jump(op: LuauOpcode) -> bool {
    matches!(
        op,
        LuauOpcode::JumpIf
            | LuauOpcode::JumpIfNot
            | LuauOpcode::JumpIfEq
            | LuauOpcode::JumpIfNotEq
            | LuauOpcode::JumpIfLE
            | LuauOpcode::JumpIfNotLE
            | LuauOpcode::JumpIfLT
            | LuauOpcode::JumpIfNotLT
            | LuauOpcode::JumpXEqKNil
            | LuauOpcode::JumpXEqKB
            | LuauOpcode::JumpXEqKN
            | LuauOpcode::JumpXEqKS
    )
}

/// Does `op` deliver its result to `R(A)`?
///
/// Only opcodes whose `A` field is genuinely a destination register belong
/// here. Every jump is deliberately excluded: a `JUMP`'s `A` field is unused
/// and reads back as `0`, so a span that merely *ends* in a jump would
/// otherwise be accepted as a writer of register 0 by pure coincidence.
/// `FASTCALL*` is excluded for the same reason — its `A` is a builtin id, not
/// a register.
pub(crate) fn writes_reg_a(op: LuauOpcode) -> bool {
    matches!(
        op,
        LuauOpcode::LoadNil
            | LuauOpcode::LoadB
            | LuauOpcode::LoadN
            | LuauOpcode::LoadK
            | LuauOpcode::LoadKX
            | LuauOpcode::Move
            | LuauOpcode::GetGlobal
            | LuauOpcode::GetUpval
            | LuauOpcode::GetImport
            | LuauOpcode::GetTable
            | LuauOpcode::GetTableKS
            | LuauOpcode::GetTableN
            | LuauOpcode::NewClosure
            | LuauOpcode::DupClosure
            | LuauOpcode::NewTable
            | LuauOpcode::DupTable
            | LuauOpcode::Add
            | LuauOpcode::Sub
            | LuauOpcode::Mul
            | LuauOpcode::Div
            | LuauOpcode::Mod
            | LuauOpcode::Pow
            | LuauOpcode::IDiv
            | LuauOpcode::AddK
            | LuauOpcode::SubK
            | LuauOpcode::MulK
            | LuauOpcode::DivK
            | LuauOpcode::ModK
            | LuauOpcode::PowK
            | LuauOpcode::IDivK
            | LuauOpcode::And
            | LuauOpcode::Or
            | LuauOpcode::AndK
            | LuauOpcode::OrK
            | LuauOpcode::Concat
            | LuauOpcode::Not
            | LuauOpcode::Minus
            | LuauOpcode::Length
            | LuauOpcode::SubRK
            | LuauOpcode::DivRK
            | LuauOpcode::NameCall
            | LuauOpcode::Call
            | LuauOpcode::Band
            | LuauOpcode::Bor
            | LuauOpcode::Bxor
            | LuauOpcode::Bnot
            | LuauOpcode::Shl
            | LuauOpcode::Shr
            | LuauOpcode::Bandk
            | LuauOpcode::Bork
            | LuauOpcode::RbxExt92
            | LuauOpcode::RbxExt93
            | LuauOpcode::RbxExt94
            | LuauOpcode::RbxExt95
            | LuauOpcode::RbxExt96
            | LuauOpcode::RbxExt97
            | LuauOpcode::RbxExt98
            | LuauOpcode::RbxExt99
            | LuauOpcode::RbxExt100
            | LuauOpcode::RbxExt101
            | LuauOpcode::RbxExt102
            | LuauOpcode::RbxExt103
            | LuauOpcode::RbxExt104
            | LuauOpcode::RbxExt105
            | LuauOpcode::GetVarargs
    )
}

/// A recognised short-circuit `and` / `or` chain that merges its operands in a
/// single register.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OrAndChain {
    /// Register holding both the tested value and the result.
    pub dest: usize,
    /// The join pc — first instruction after the chain.
    pub end_pc: usize,
    /// `true` for `or` (JUMPIF short-circuits on truthy), `false` for `and`.
    pub is_or: bool,
    /// Instruction ranges, one per operand after the first. The first operand
    /// is whatever `dest` already holds at the chain's first jump.
    pub segments: Vec<(usize, usize)>,
    /// `true` when an operand ends in a CALLFB pair (CALL + NOP). Keeping such
    /// a chain whole in the CFG can merge a long prefix into the following
    /// condition block; `cond_prefix_cut` uses this to avoid lifting that
    /// prefix (and its calls) twice.
    pub has_callfb_operand: bool,
}

/// Try to recognise `a or b or c` / `a and b and c` merged in one register:
///
/// ```text
///     MOVE  Rt, Ra
///     JUMPIF Rt -> L        ; `or`  (JUMPIFNOT for `and`)
///     MOVE  Rt, Rb
///     JUMPIF Rt -> L
///     MOVE  Rt, Rc
///   L: <Rt is the result>
/// ```
///
/// The defining feature — and the whole shape gate — is that the register being
/// TESTED is the same register each arm WRITES, and every jump in the chain
/// targets the same join. A plain `if cond then <other reg> = x end` writes a
/// different register and therefore cannot match.
pub fn recognize_or_and_chain(code: &[u32], pc: usize) -> Option<OrAndChain> {
    if pc >= code.len() {
        return None;
    }
    let insn = code[pc];
    let op = LuauOpcode::from_u8(insn_op(insn));
    if !matches!(op, LuauOpcode::JumpIf | LuauOpcode::JumpIfNot) {
        return None;
    }
    let dest = insn_a(insn) as usize;
    let join = (pc as i32 + insn_d(insn) as i32 + 1) as usize;
    if join <= pc + 1 || join > code.len() {
        return None;
    }

    let mut segments: Vec<(usize, usize)> = Vec::new();
    // Set when an operand ends in the CALL + NOP pair of a CALLFB, and when any
    // operand contains a conditional jump of its own. The two together are not a
    // straight-line `a and f()` chain (see the check after the loop).
    let mut callfb_operand = false;
    let mut operand_has_branch = false;
    let mut jump_pc = pc;
    loop {
        let seg_start = jump_pc + 1;
        // Look for the next jump of the SAME kind, on the SAME register, to the
        // SAME join. Scan instruction-aligned so AUX words are never decoded.
        let mut next_jump: Option<usize> = None;
        let mut i = seg_start;
        while i < join {
            let cur = code[i];
            let cur_op = LuauOpcode::from_u8(insn_op(cur));
            if cur_op == op
                && insn_a(cur) as usize == dest
                && (i as i32 + insn_d(cur) as i32 + 1) as usize == join
            {
                next_jump = Some(i);
                break;
            }
            if is_conditional_jump(cur_op) {
                operand_has_branch = true;
                // A test on ANOTHER register that leaves the operand skips the
                // operand's write: `if p and next(p) == nil then p = nil end`
                // is control flow, not `p = p and <operand>` (the `p and`
                // guard was lost and `next(nil)` called; RideAPet satchel).
                // A nested `dest or c` re-tests `dest` itself and stays.
                let t = i as i64 + 1 + insn_d(cur) as i64;
                let leaves = t < seg_start as i64 || t > join as i64 || t == join as i64;
                let retests_dest = matches!(cur_op, LuauOpcode::JumpIf | LuauOpcode::JumpIfNot)
                    && insn_a(cur) as usize == dest;
                if leaves && !retests_dest {
                    return None;
                }
            }
            // An operand of a short-circuit expression is straight-line value
            // code. A back-edge, loop header or return inside the span means
            // this is real control flow that merely happens to write `dest` on
            // its last instruction — e.g. a whole `while` body whose final
            // statement assigns the tested register. Folding that into
            // `dest = dest or <body>` would delete the loop.
            if matches!(
                cur_op,
                LuauOpcode::JumpBack
                    | LuauOpcode::Return
                    | LuauOpcode::ForNPrep
                    | LuauOpcode::ForNLoop
                    | LuauOpcode::ForGPrep
                    | LuauOpcode::ForGPrepINext
                    | LuauOpcode::ForGPrepNext
                    | LuauOpcode::ForGLoop
            ) {
                return None;
            }
            i += if cur_op.has_aux() { 2 } else { 1 };
        }
        let seg_end = next_jump.unwrap_or(join);
        if seg_end <= seg_start {
            return None;
        }
        // Each operand must END by writing the shared register, otherwise this
        // is ordinary control flow that happens to test `dest`.
        //
        // Walk the segment instruction-aligned so an AUX word is never decoded
        // as an instruction, then require the final instruction to be a genuine
        // writer of `dest`. Checking only `insn_a` is not enough: the last word
        // of an ordinary `if/else` then-arm is the else-skipping `JUMP`, whose
        // unused `A` field reads as 0 — which matches `dest == 0` by pure
        // coincidence and swallows the else arm.
        let mut writer_pc: Option<usize> = None;
        let mut w = seg_start;
        while w < seg_end {
            // remap_chunk demotes a CALLFB's feedback AUX word to a standalone NOP.
            // It is not an operand writer; the CALL before it is.
            if LuauOpcode::from_u8(insn_op(code[w])) != LuauOpcode::Nop {
                writer_pc = Some(w);
            }
            w += if LuauOpcode::from_u8(insn_op(code[w])).has_aux() {
                2
            } else {
                1
            };
        }
        let writer_pc = writer_pc?;
        let writer = code[writer_pc];
        // The word after the writer's own AUX (an AUX of 0 decodes as NOP).
        let after_writer = writer_pc
            + if LuauOpcode::from_u8(insn_op(writer)).has_aux() {
                2
            } else {
                1
            };
        let followed_by_nop = after_writer < seg_end
            && LuauOpcode::from_u8(insn_op(code[after_writer])) == LuauOpcode::Nop;
        callfb_operand |= followed_by_nop;
        // A CALL with zero results (C == 1) leaves no value in `dest`: it is the
        // last statement of an ordinary `if` body that happens to reuse the
        // tested register (`if v and v ~= x then v.Cancel() end`), not an
        // operand. Only judged for the CALLFB pair, where the NOP made it newly
        // visible.
        if followed_by_nop
            && LuauOpcode::from_u8(insn_op(writer)) == LuauOpcode::Call
            && insn_c(writer) == 1
        {
            return None;
        }
        // A zero-result CALL leaves no value in `dest` for ANY chain, not only a
        // CALLFB one: a body that ends in `t.insert(..)` on the tested register
        // is an ordinary `if` body, not an operand (AdoptMe hide_billboards, a
        // whole loop body read as `R6 = R6 and <body>`; the guard was lost).
        if LuauOpcode::from_u8(insn_op(writer)) == LuauOpcode::Call && insn_c(writer) == 1 {
            return None;
        }
        if !writes_reg_a(LuauOpcode::from_u8(insn_op(writer))) || insn_a(writer) as usize != dest {
            return None;
        }
        segments.push((seg_start, seg_end));
        match next_jump {
            Some(j) => jump_pc = j,
            None => break,
        }
    }

    if segments.is_empty() {
        return None;
    }
    // A CALLFB operand became visible only by skipping its NOP. When the span
    // also contains a comparison or test jump of its own, it is an `if` ladder
    // (`a and 1 < a and b and f()` lowered with inner branches), not a flat
    // chain: folding it drops the inner conditions. Leave those to control flow.
    if callfb_operand && operand_has_branch {
        return None;
    }
    // Likewise when an earlier branch lands INSIDE the span: that is the
    // `typeof(x) == "T" and a + b or T.new(..)` ternary, whose guard jumps into
    // the middle of what looks like a chain.
    if callfb_operand && span_has_external_entry(code, pc, join) {
        return None;
    }
    // Inside a loop, keeping the chain whole merges the loop's prefix into its
    // header block: the structurer then rotates the `while`, duplicating the
    // prefix (RideAPet Weather's egg-polling loop). Leave those to control flow.
    if callfb_operand && span_is_inside_loop(code, pc, join) {
        return None;
    }
    Some(OrAndChain {
        dest,
        end_pc: join,
        is_or: op == LuauOpcode::JumpIf,
        segments,
        has_callfb_operand: callfb_operand,
    })
}

/// `(A and B) or C` merged into one register, where `A` is tested in a
/// register other than the result:
///
/// ```text
///     JUMPIFNOT Ra -> T      ; A falsy: go straight to the `or` fallback
///     <body>                 ; writes Rd (B)
///     JUMPIF Rd -> E         ; B truthy: keep it
///   T: <fallback>            ; writes Rd (C)
///   E: <Rd is the result>
/// ```
///
/// The first jump lands INSIDE the `or` chain's last operand, so the plain
/// chain recogniser never sees it and the flat lift split it into
/// `if A then Rd = B end; Rd = C`, which overwrites B unconditionally.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AndOrValue {
    pub dest: usize,
    pub body: (usize, usize),
    pub fallback: (usize, usize),
    pub end_pc: usize,
}

fn is_plain_value_op(op: LuauOpcode) -> bool {
    !(is_conditional_jump(op)
        || matches!(
            op,
            LuauOpcode::Jump
                | LuauOpcode::JumpBack
                | LuauOpcode::JumpX
                | LuauOpcode::Return
                | LuauOpcode::ForNPrep
                | LuauOpcode::ForNLoop
                | LuauOpcode::ForGPrep
                | LuauOpcode::ForGLoop
                | LuauOpcode::ForGPrepINext
                | LuauOpcode::ForGPrepNext
        ))
}

/// Does `[start, end)` hold only straight-line value code whose last real
/// instruction leaves a value in `dest`?
fn straight_span_writes(code: &[u32], start: usize, end: usize, dest: usize) -> bool {
    let mut last: Option<usize> = None;
    let mut w = start;
    while w < end {
        let op = LuauOpcode::from_u8(insn_op(code[w]));
        if !is_plain_value_op(op) {
            return false;
        }
        if op != LuauOpcode::Nop {
            last = Some(w);
        }
        w += if op.has_aux() { 2 } else { 1 };
    }
    let Some(l) = last else { return false };
    let insn = code[l];
    let op = LuauOpcode::from_u8(insn_op(insn));
    writes_reg_a(op)
        && insn_a(insn) as usize == dest
        && !(op == LuauOpcode::Call && insn_c(insn) == 1)
}

/// [`straight_span_writes`] for an and/or BODY, which may also hold whole
/// value diamonds `JUMPIF[NOT] p -> F; <values>; JUMP -> E; F: <values>; E:`
/// (`c and (s .. (p and " * " or "*") .. t) or s`, Stringify `CFrame`). Each
/// diamond is self-contained: its jumps land inside it and both arms are plain
/// values ending in the same register, so the body is still one value. Split,
/// the outer `c and` jump left its gap unlifted and the test was dropped.
fn body_span_writes(code: &[u32], start: usize, end: usize, dest: usize) -> bool {
    if std::env::var_os("LUAU_NO_ANDOR_INNER_TERNARY").is_some() {
        return straight_span_writes(code, start, end, dest);
    }
    let mut seg = start;
    let mut w = start;
    while w < end {
        let op = LuauOpcode::from_u8(insn_op(code[w]));
        if matches!(op, LuauOpcode::JumpIf | LuauOpcode::JumpIfNot) {
            let Some(after) = value_diamond_end(code, w, end) else {
                return false;
            };
            if seg < w && !span_is_plain(code, seg, w) {
                return false;
            }
            w = after;
            seg = after;
            continue;
        }
        w += if op.has_aux() { 2 } else { 1 };
    }
    if seg == start {
        return straight_span_writes(code, start, end, dest);
    }
    seg < end && straight_span_writes(code, seg, end, dest)
}

/// Every instruction of `[start, end)` is a plain value op.
fn span_is_plain(code: &[u32], start: usize, end: usize) -> bool {
    let mut w = start;
    while w < end {
        let op = LuauOpcode::from_u8(insn_op(code[w]));
        if !is_plain_value_op(op) {
            return false;
        }
        w += if op.has_aux() { 2 } else { 1 };
    }
    w == end
}

/// The pc after a value diamond opened at `j` that fits in `[j, end)`, if any.
pub fn value_diamond_end(code: &[u32], j: usize, end: usize) -> Option<usize> {
    let f = (j as i64 + insn_d(code[j]) as i64 + 1) as usize;
    if f <= j + 2 || f >= end {
        return None;
    }
    let jmp = f - 1;
    if LuauOpcode::from_u8(insn_op(code[jmp])) != LuauOpcode::Jump {
        return None;
    }
    let e = (jmp as i64 + insn_d(code[jmp]) as i64 + 1) as usize;
    if e <= f || e > end {
        return None;
    }
    let reg = insn_a(code[j]) as usize;
    let then_dest = last_value_dest(code, j + 1, jmp)?;
    let else_dest = last_value_dest(code, f, e)?;
    (then_dest == else_dest && then_dest != reg).then_some(e)
}

/// The register written by the last instruction of a plain value span.
pub fn last_value_dest(code: &[u32], start: usize, end: usize) -> Option<usize> {
    if !span_is_plain(code, start, end) {
        return None;
    }
    let mut w = start;
    let mut last = None;
    while w < end {
        let op = LuauOpcode::from_u8(insn_op(code[w]));
        if op != LuauOpcode::Nop {
            last = Some(w);
        }
        w += if op.has_aux() { 2 } else { 1 };
    }
    let insn = code[last?];
    let op = LuauOpcode::from_u8(insn_op(insn));
    (writes_reg_a(op) && op != LuauOpcode::Call).then_some(insn_a(insn) as usize)
}

/// The opening jump of an and/or value: any conditional jump whose TAKEN edge
/// means "the `and` part failed" (`JUMPIFNOT a`, `JUMPXEQKNIL x` for
/// `x ~= nil and ..`). Returns the first body pc (past an AUX word) and the
/// fallback start `T`.
fn and_or_head(code: &[u32], pc: usize, end: usize) -> Option<(usize, usize)> {
    if pc >= end {
        return None;
    }
    let op = LuauOpcode::from_u8(insn_op(code[pc]));
    if !(matches!(
        op,
        LuauOpcode::JumpIfNot
            | LuauOpcode::JumpXEqKNil
            | LuauOpcode::JumpXEqKB
            | LuauOpcode::JumpXEqKN
            | LuauOpcode::JumpXEqKS
    ) || (is_compare_jump(op) && cmp_andor_enabled()))
    {
        return None;
    }
    let first = pc + if op.has_aux() { 2 } else { 1 };
    let t = (pc as i32 + insn_d(code[pc]) as i32 + 1) as usize;
    if t <= first + 1 || t >= end {
        return None;
    }
    Some((first, t))
}

/// The `or` step at `last`, the instruction just before the fallback `T`.
/// Returns `(dest, E)`.
///
/// * `JUMPIF Rd -> E`: keep the body's value when truthy (`c and X or F`).
/// * `JUMP -> E`: keep it unconditionally. That is `c and X or F` only when
///   `X` cannot be falsy there. Accepted for `MOVE Rd Rs` where a link has
///   already proven `Rs` truthy: `JUMPIFNOT Rs`, or `JUMPXEQKNIL Rs` (not
///   nil) plus an index or method call on `Rs` (errors on `false`). The v14
///   compiler emits this for `x ~= nil and x:IsA(..) and x or nil` (SAE
///   AssetBillboardController Heartbeat, pc 31-41).
fn and_or_tail(
    code: &[u32],
    head: usize,
    guards: &[usize],
    first: usize,
    last: usize,
    t: usize,
    end: usize,
) -> Option<(usize, usize)> {
    let jinsn = code[last];
    let jop = LuauOpcode::from_u8(insn_op(jinsn));
    let e = (last as i32 + insn_d(jinsn) as i32 + 1) as usize;
    if e <= t || e > end {
        return None;
    }
    match jop {
        LuauOpcode::JumpIf => Some((insn_a(jinsn) as usize, e)),
        LuauOpcode::Jump => {
            let (dest, src) = last_move_before(code, first, last)?;
            if src_proven_truthy(code, head, guards, first, last, src) {
                Some((dest, e))
            } else {
                None
            }
        }
        _ => None,
    }
}

/// The last real instruction of `[first, last)` as `MOVE dest src`.
fn last_move_before(code: &[u32], first: usize, last: usize) -> Option<(usize, usize)> {
    let mut w = first;
    let mut prev: Option<usize> = None;
    while w < last {
        let op = LuauOpcode::from_u8(insn_op(code[w]));
        if op != LuauOpcode::Nop {
            prev = Some(w);
        }
        w += if op.has_aux() { 2 } else { 1 };
    }
    let p = prev?;
    let insn = code[p];
    if LuauOpcode::from_u8(insn_op(insn)) != LuauOpcode::Move {
        return None;
    }
    Some((insn_a(insn) as usize, insn_b(insn) as usize))
}

/// Is `src` truthy whenever the body's final `MOVE` runs? Only when nothing
/// in the body rewrites `src` and a link proves it (see [`and_or_tail`]).
fn src_proven_truthy(
    code: &[u32],
    head: usize,
    guards: &[usize],
    first: usize,
    last: usize,
    src: usize,
) -> bool {
    let mut nonnil = false;
    let mut truthy = false;
    for &j in std::iter::once(&head).chain(guards.iter()) {
        let insn = code[j];
        let op = LuauOpcode::from_u8(insn_op(insn));
        if insn_a(insn) as usize != src {
            continue;
        }
        match op {
            LuauOpcode::JumpIfNot => truthy = true,
            LuauOpcode::JumpXEqKNil if j + 1 < code.len() && code[j + 1] & 0x8000_0000 == 0 => {
                nonnil = true
            }
            _ => {}
        }
    }
    let mut indexed = false;
    let mut w = first;
    while w < last {
        let insn = code[w];
        let op = LuauOpcode::from_u8(insn_op(insn));
        let a = insn_a(insn) as usize;
        let b = insn_b(insn) as usize;
        match op {
            LuauOpcode::NameCall
            | LuauOpcode::GetTableKS
            | LuauOpcode::GetTable
            | LuauOpcode::GetTableN
                if b == src =>
            {
                indexed = true;
            }
            _ => {}
        }
        let is_final_move = op == LuauOpcode::Move && a != src;
        let clobbers = match op {
            // A call leaves every register from A up undefined past its results.
            LuauOpcode::Call => src >= a,
            LuauOpcode::NameCall => src == a || src == a + 1 && b != src,
            _ => !is_final_move && writes_reg_a(op) && a == src,
        };
        if clobbers {
            return false;
        }
        w += if op.has_aux() { 2 } else { 1 };
    }
    truthy || (nonnil && indexed)
}

pub fn recognize_and_or_value(code: &[u32], pc: usize, end: usize) -> Option<AndOrValue> {
    let end = end.min(code.len());
    let (first, t) = and_or_head(code, pc, end)?;
    // The instruction just before T must be the `or` jump (walk aligned).
    let mut w = first;
    let mut last = pc;
    while w < t {
        last = w;
        w += if LuauOpcode::from_u8(insn_op(code[w])).has_aux() {
            2
        } else {
            1
        };
    }
    if w != t || last <= pc {
        return None;
    }
    if let Some((dest, e)) = and_or_tail(code, pc, &[], first, last, t, end) {
        if body_span_writes(code, first, last, dest) && !span_has_external_entry(code, pc, e) {
            // `(A and B) or C`, and (p7_w16) `(A and B) or C or D`: the fallback
            // is itself an `or` chain on `dest` converging on the same `E`
            // (svc_119_01182 emitBurst `(arg2 and arg2.Parent) or
            // workspace:FindFirstChild("Debree") or workspace.Terrain`, whose
            // `A and B` arm and `.Terrain` default were both lost).
            if straight_span_writes(code, t, e, dest)
                || (w16_sub_enabled("LUAU_NO_W16_ANDOR_FALLBACK")
                    && or_chain_span_writes(code, t, e, dest))
            {
                return Some(AndOrValue {
                    dest,
                    body: (first, last),
                    fallback: (t, e),
                    end_pc: e,
                });
            }
        }
    }
    threaded_and_or_value(code, pc, first, last, t, end)
}

/// p7_w16 kill switch for the lost value-join / or-default family fixes:
/// `LUAU_NO_W16_VALUE_JOIN=1` restores the previous behaviour of all three
/// (stale upvalue-alias chain gate, the `or`-chain / threaded and-or fallback
/// shapes here, and the one-arm merge seed on structured inline ifs).
pub fn w16_value_join_enabled() -> bool {
    std::env::var_os("LUAU_NO_W16_VALUE_JOIN").is_none()
}

/// One p7_w16 fix, under the master switch: `LUAU_NO_W16_STALE_ALIAS`,
/// `LUAU_NO_W16_ANDOR_FALLBACK`, `LUAU_NO_W16_ANDOR_ALIAS_FRESH` or
/// `LUAU_NO_W16_INLINE_SEED` turns off just that one (for bisecting a
/// regression without a rebuild).
pub fn w16_sub_enabled(sub: &str) -> bool {
    w16_value_join_enabled() && std::env::var_os(sub).is_none()
}

/// `[start, end)` is an `or` chain on `dest` ending at `end`: straight-line
/// value segments, each ending by writing `dest`, separated by
/// `JUMPIF dest -> end`. At least one such link must exist.
fn or_chain_span_writes(code: &[u32], start: usize, end: usize, dest: usize) -> bool {
    let mut seg = start;
    let mut links = 0usize;
    let mut w = start;
    while w < end {
        let insn = code[w];
        let op = LuauOpcode::from_u8(insn_op(insn));
        let step = if op.has_aux() { 2 } else { 1 };
        if op == LuauOpcode::JumpIf
            && insn_a(insn) as usize == dest
            && (w as i64 + insn_d(insn) as i64 + 1) == end as i64
        {
            if !straight_span_writes(code, seg, w, dest) {
                return false;
            }
            links += 1;
            seg = w + step;
        }
        w += step;
    }
    w == end && links > 0 && seg < end && straight_span_writes(code, seg, end, dest)
}

/// p7_w16: `(A and B) or C` whose `JUMPIF Rd -> E` is THREADED past the
/// fallback: the expression is the last value of an if/elseif arm, so the
/// compiler sends the truthy `B` straight to the end of the whole ladder and
/// the fallback ends in that arm's own `JUMP -> E`:
///
/// ```text
///     JUMPIFNOT Ra -> T
///     <body>                 ; writes Rd (B)
///     JUMPIF Rd -> E         ; E is past this arm
///   T: <fallback>            ; writes Rd (C)
///     JUMP -> E              ; the arm's exit
/// ```
///
/// Both paths reach `E` with `Rd` holding the value and nothing between the
/// fallback and `E` runs on either path, so the value ends at the `JUMP`.
/// Accepted only when that `JUMP` is where the lifted range ends (the arm's
/// own exit), so no code after it is claimed. svc_119_01182 proto 53
/// `y = (T13 and T13.WorldPosition) or End.WorldPosition` lost its first arm.
fn threaded_and_or_value(
    code: &[u32],
    pc: usize,
    first: usize,
    last: usize,
    t: usize,
    end: usize,
) -> Option<AndOrValue> {
    if !w16_sub_enabled("LUAU_NO_W16_ANDOR_FALLBACK") {
        return None;
    }
    let jinsn = code[last];
    if LuauOpcode::from_u8(insn_op(jinsn)) != LuauOpcode::JumpIf {
        return None;
    }
    let dest = insn_a(jinsn) as usize;
    let e = (last as i64 + insn_d(jinsn) as i64 + 1) as usize;
    // The fallback: plain value code from T up to the arm's exit JUMP.
    let mut j = t;
    while j < code.len() && j <= end {
        let op = LuauOpcode::from_u8(insn_op(code[j]));
        if !is_plain_value_op(op) {
            break;
        }
        j += if op.has_aux() { 2 } else { 1 };
    }
    if j >= code.len() || !(j == end || j + 1 == end) || j <= t || e <= j {
        return None;
    }
    let jop = LuauOpcode::from_u8(insn_op(code[j]));
    if jop != LuauOpcode::Jump || (j as i64 + insn_d(code[j]) as i64 + 1) != e as i64 {
        return None;
    }
    if !body_span_writes(code, first, last, dest)
        || !straight_span_writes(code, t, j, dest)
        || span_has_external_entry(code, pc, j)
    {
        return None;
    }
    Some(AndOrValue {
        dest,
        body: (first, last),
        fallback: (t, j),
        end_pc: j,
    })
}

/// `a and b and B or C` with extra guards: the same shape as
/// [`recognize_and_or_value`], except the body holds further conditional jumps
/// that ALL land on the fallback start `T` (`w and w ~= "" and w:match(..) or
/// "Regular"`). Returns the shape plus the pcs of those inner guards in order;
/// the code between guards and after the last one must be straight-line, and
/// the span after the last guard must leave the value in `dest`.
pub fn recognize_guarded_and_or_value(
    code: &[u32],
    pc: usize,
    end: usize,
) -> Option<(AndOrValue, Vec<usize>)> {
    let end = end.min(code.len());
    let (first, t) = and_or_head(code, pc, end)?;
    let mut guards: Vec<usize> = Vec::new();
    let mut w = first;
    let mut last = pc;
    while w < t {
        let op = LuauOpcode::from_u8(insn_op(code[w]));
        last = w;
        let step = if op.has_aux() { 2 } else { 1 };
        if is_conditional_jump(op) && w + step < t {
            if (w as i32 + insn_d(code[w]) as i32 + 1) as usize != t {
                return None;
            }
            guards.push(w);
        }
        w += step;
    }
    if w != t || last <= pc || guards.is_empty() {
        return None;
    }
    let (dest, e) = and_or_tail(code, pc, &guards, first, last, t, end)?;
    let mut seg_start = first;
    for &g in &guards {
        let gop = LuauOpcode::from_u8(insn_op(code[g]));
        let mut x = seg_start;
        while x < g {
            let op = LuauOpcode::from_u8(insn_op(code[x]));
            if !is_plain_value_op(op) {
                return None;
            }
            x += if op.has_aux() { 2 } else { 1 };
        }
        seg_start = g + if gop.has_aux() { 2 } else { 1 };
    }
    if !straight_span_writes(code, seg_start, last, dest)
        || !straight_span_writes(code, t, e, dest)
        || span_has_external_entry(code, pc, e)
    {
        return None;
    }
    Some((
        AndOrValue {
            dest,
            body: (seg_start, last),
            fallback: (t, e),
            end_pc: e,
        },
        guards,
    ))
}

/// Is `[start, end)` in the HEADER prefix of a loop? True when a backward jump
/// at or after `end` lands at or before `start` AND nothing between that loop
/// head and `start` branches out of the prefix, so the chain's block would swallow the whole
/// prefix. A chain after the loop's own condition (a `while c do` body) is a
/// plain statement and stays recognised.
fn span_is_inside_loop(code: &[u32], start: usize, end: usize) -> bool {
    let is_jump = |op: LuauOpcode| {
        is_conditional_jump(op)
            || matches!(
                op,
                LuauOpcode::Jump
                    | LuauOpcode::JumpBack
                    | LuauOpcode::ForNLoop
                    | LuauOpcode::ForGLoop
            )
    };
    let mut head: Option<usize> = None;
    let mut w = end.min(code.len());
    while w < code.len() {
        let op = LuauOpcode::from_u8(insn_op(code[w]));
        if is_jump(op) {
            let target = w as i64 + insn_d(code[w]) as i64 + 1;
            if target >= 0 && target <= start as i64 {
                let t = target as usize;
                head = Some(head.map_or(t, |h| h.min(t)));
            }
        }
        w += if op.has_aux() { 2 } else { 1 };
    }
    let Some(head) = head else {
        return false;
    };
    let mut w = head;
    while w < start {
        let op = LuauOpcode::from_u8(insn_op(code[w]));
        if is_jump(op) {
            // A short forward skip that lands at or before the chain is part of the
            // same prefix (`a and a.b` feeding the chain, AdoptMe DevConsoleButtonApp
            // `while true do`); only the loop's own exit or a back edge ends it.
            let target = w as i64 + insn_d(code[w]) as i64 + 1;
            let internal_skip =
                is_conditional_jump(op) && target > w as i64 && target <= start as i64;
            if !internal_skip {
                return false;
            }
        }
        w += if op.has_aux() { 2 } else { 1 };
    }
    true
}

/// Does any instruction *outside* `[start, end)` jump to a pc strictly inside
/// it?
///
/// `recognize_or_and_chain` decides, from a raw instruction window, that a span
/// is one value-producing expression. That decision is only safe if nothing
/// else branches into the middle of the span: the CFG suppresses block splits
/// for a recognised chain, and an external edge into a suppressed interior
/// silently disappears — taking the block it pointed at with it.
///
/// The span is walked instruction-aligned so AUX words are never decoded.
pub fn span_has_external_entry(code: &[u32], start: usize, end: usize) -> bool {
    let mut pc = 0usize;
    while pc < code.len() {
        let insn = code[pc];
        let op = LuauOpcode::from_u8(insn_op(insn));
        let target = match op {
            LuauOpcode::Jump | LuauOpcode::JumpBack => {
                Some((pc as i32 + insn_d(insn) as i32 + 1) as usize)
            }
            LuauOpcode::JumpX => Some((pc as i32 + insn_e(insn) + 1) as usize),
            _ if is_conditional_jump(op)
                || matches!(
                    op,
                    LuauOpcode::ForNPrep
                        | LuauOpcode::ForNLoop
                        | LuauOpcode::ForGPrep
                        | LuauOpcode::ForGLoop
                        | LuauOpcode::ForGPrepINext
                        | LuauOpcode::ForGPrepNext
                        | LuauOpcode::Deprecated61
                ) =>
            {
                Some((pc as i32 + insn_d(insn) as i32 + 1) as usize)
            }
            _ => None,
        };
        if let Some(t) = target {
            let inside_span = pc >= start && pc < end;
            if !inside_span && t > start && t < end {
                return true;
            }
        }
        pc += if op.has_aux() { 2 } else { 1 };
    }
    false
}

/// Try to recognise the compare-to-boolean idiom starting at the conditional
/// jump at `pc`.
///
/// The shape gate is deliberately exact — every one of these must hold, so a
/// hand-written `if c then x = false end` (which has no paired second LOADB at
/// the target) can never match:
///
/// * the instruction right after the jump (and its AUX word) is `LOADB` with
///   `C == 1`, i.e. it skips exactly one word;
/// * the word it skips over is precisely the jump's own target;
/// * the target is also a `LOADB`;
/// * both `LOADB`s write the same register with opposite values.
pub fn recognize_bool_idiom(code: &[u32], pc: usize) -> Option<BoolIdiom> {
    if pc >= code.len() {
        return None;
    }
    let insn = code[pc];
    let op = LuauOpcode::from_u8(insn_op(insn));
    if !is_conditional_jump(op) {
        return None;
    }

    let next_pc = if op.has_aux() { pc + 2 } else { pc + 1 };
    let target = (pc as i32 + insn_d(insn) as i32 + 1) as usize;

    // The fallthrough LOADB must sit immediately after the jump, and the word
    // its `C == 1` skip jumps over must be exactly the jump's own target.
    // `LOADB A B C` is `R(A) = B; pc += C`, so a LOADB at P with C == 1 resumes
    // at P + 2 and the skipped word is P + 1 — hence `target == next_pc + 1`.
    if target != next_pc + 1 || target >= code.len() {
        return None;
    }

    let fall = code[next_pc];
    let taken = code[target];
    if LuauOpcode::from_u8(insn_op(fall)) != LuauOpcode::LoadB
        || LuauOpcode::from_u8(insn_op(taken)) != LuauOpcode::LoadB
    {
        return None;
    }
    // C is the skip count: 1 on the fallthrough half, 0 on the target half.
    if insn_c(fall) != 1 || insn_c(taken) != 0 {
        return None;
    }
    // Same destination register, opposite boolean values.
    if insn_a(fall) != insn_a(taken) || insn_b(fall) == insn_b(taken) {
        return None;
    }

    Some(BoolIdiom {
        dest: insn_a(taken) as usize,
        end_pc: target + 1,
        taken_value: insn_b(taken) != 0,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn abc(op: LuauOpcode, a: u8, b: u8, c: u8) -> u32 {
        (op as u32) | ((a as u32) << 8) | ((b as u32) << 16) | ((c as u32) << 24)
    }
    fn ad(op: LuauOpcode, a: u8, d: i16) -> u32 {
        (op as u32) | ((a as u32) << 8) | (((d as u16) as u32) << 16)
    }

    /// The then-arm of an ordinary `if c then ... else ... end` ends in the
    /// else-skipping `JUMP`, whose unused `A` field reads back as 0. When the
    /// condition also lives in register 0 that used to match `dest` by
    /// coincidence, the CFG suppressed the split and the else arm became
    /// unreachable — silently deleting it from the output.
    #[test]
    fn if_else_then_arm_ending_in_jump_is_not_an_or_and_chain() {
        // 0: JUMPIFNOT R0 -> 6      (else arm at 6)
        // 1: GETIMPORT R1 (+aux)
        // 3: LOADK     R2
        // 4: CALL      R1
        // 5: JUMP      -> 7         (A field unused, reads as 0 == dest)
        // 6: <else arm>
        let code = vec![
            ad(LuauOpcode::JumpIfNot, 0, 5),
            ad(LuauOpcode::GetImport, 1, 0),
            0,
            abc(LuauOpcode::LoadK, 2, 0, 0),
            abc(LuauOpcode::Call, 1, 2, 1),
            ad(LuauOpcode::Jump, 0, 1),
            abc(LuauOpcode::LoadNil, 1, 0, 0),
            abc(LuauOpcode::LoadNil, 2, 0, 0),
        ];
        assert_eq!(recognize_or_and_chain(&code, 0), None);
    }

    /// A genuine `a or b or c` merged in one register must still be recognised:
    /// every operand ends in a real writer of the shared register.
    #[test]
    fn genuine_or_chain_with_call_operands_is_recognised() {
        // 0: JUMPIF R3 -> 8     4: JUMPIF R3 -> 8      (both target the join)
        let code = vec![
            ad(LuauOpcode::JumpIf, 3, 7),
            abc(LuauOpcode::Move, 3, 2, 0),
            abc(LuauOpcode::LoadK, 4, 0, 0),
            abc(LuauOpcode::Call, 3, 2, 2),
            ad(LuauOpcode::JumpIf, 3, 3),
            abc(LuauOpcode::Move, 3, 2, 0),
            abc(LuauOpcode::LoadK, 4, 0, 0),
            abc(LuauOpcode::Call, 3, 2, 2),
            abc(LuauOpcode::Return, 3, 2, 0),
        ];
        let chain = recognize_or_and_chain(&code, 0).expect("genuine or-chain");
        assert_eq!(chain.dest, 3);
        assert!(chain.is_or);
        assert_eq!(chain.segments.len(), 2);
    }

    /// `a and f()` where the right operand ends in `CALL` + the NOP that
    /// `remap_chunk` leaves in place of a CALLFB feedback word. The NOP is not
    /// an operand writer; the CALL before it is, so the chain must be seen.
    #[test]
    fn chain_whose_last_operand_is_a_callfb_pair_is_recognised() {
        // 0: JUMPIFNOT R3 -> 5 ; 1: MOVE ; 2: LOADK ; 3: CALL R3 ; 4: NOP ; 5: RETURN
        let code = vec![
            ad(LuauOpcode::JumpIfNot, 3, 4),
            abc(LuauOpcode::Move, 3, 2, 0),
            abc(LuauOpcode::LoadK, 4, 0, 0),
            abc(LuauOpcode::Call, 3, 2, 2),
            abc(LuauOpcode::Nop, 0, 0, 0),
            abc(LuauOpcode::Return, 3, 2, 0),
        ];
        let chain = recognize_or_and_chain(&code, 0).expect("and-chain with CALLFB operand");
        assert_eq!(chain.dest, 3);
        assert!(!chain.is_or);
        assert_eq!(chain.segments, vec![(1, 5)]);
    }

    /// The same chain inside a loop (a JUMPBACK after the join targets a pc at
    /// or before the chain) is left to control flow: keeping it whole made the
    /// structurer rotate the `while` and duplicate the loop prefix.
    #[test]
    fn callfb_chain_inside_a_loop_is_not_a_chain() {
        let code = vec![
            ad(LuauOpcode::JumpIfNot, 3, 4),
            abc(LuauOpcode::Move, 3, 2, 0),
            abc(LuauOpcode::LoadK, 4, 0, 0),
            abc(LuauOpcode::Call, 3, 2, 2),
            abc(LuauOpcode::Nop, 0, 0, 0),
            ad(LuauOpcode::JumpBack, 0, -6),
        ];
        assert_eq!(recognize_or_and_chain(&code, 0), None);
    }

    /// `if v and v ~= x then v.Cancel() end`: the body's CALLFB pair has zero
    /// results, so it writes no value into the tested register. Not a chain.
    #[test]
    fn discarded_callfb_call_is_not_an_operand() {
        let code = vec![
            ad(LuauOpcode::JumpIfNot, 3, 4),
            abc(LuauOpcode::Move, 3, 2, 0),
            abc(LuauOpcode::LoadK, 4, 0, 0),
            abc(LuauOpcode::Call, 3, 2, 1),
            abc(LuauOpcode::Nop, 0, 0, 0),
            abc(LuauOpcode::Return, 3, 2, 0),
        ];
        assert_eq!(recognize_or_and_chain(&code, 0), None);
    }

    /// A CALLFB operand in a span that also holds a comparison jump is an `if`
    /// ladder, not a flat chain; folding it would drop the comparison.
    #[test]
    fn callfb_operand_with_inner_comparison_is_not_a_chain() {
        // 0: JUMPIFNOT R3 -> 7 ; 1: LOADN R4 ; 2: JUMPIFNOTLT R4 R3 -> 7 (+aux 3)
        // 4: LOADK ; 5: CALL R3 ; 6: NOP ; 7: RETURN
        let code = vec![
            ad(LuauOpcode::JumpIfNot, 3, 6),
            abc(LuauOpcode::LoadN, 4, 1, 0),
            ad(LuauOpcode::JumpIfNotLT, 4, 4),
            3,
            abc(LuauOpcode::LoadK, 4, 0, 0),
            abc(LuauOpcode::Call, 3, 2, 2),
            abc(LuauOpcode::Nop, 0, 0, 0),
            abc(LuauOpcode::Return, 3, 2, 0),
        ];
        assert_eq!(recognize_or_and_chain(&code, 0), None);
    }

    /// An earlier guard that jumps into the middle of the span means the span is
    /// a ternary arm, not a flat chain, even when its last operand is a CALLFB.
    #[test]
    fn callfb_operand_with_a_branch_into_the_span_is_not_a_chain() {
        // 0: JUMPIFNOT R9 -> 3 (lands on the 2nd operand) ; 1: MOVE R3 ;
        // 2: JUMPIF R3 -> 7 ; 3: LOADK ; 4: LOADK ; 5: CALL R3 ; 6: NOP ; 7: RETURN
        let code = vec![
            ad(LuauOpcode::JumpIfNot, 9, 2),
            abc(LuauOpcode::Move, 3, 2, 0),
            ad(LuauOpcode::JumpIf, 3, 4),
            abc(LuauOpcode::LoadK, 4, 0, 0),
            abc(LuauOpcode::LoadK, 5, 0, 0),
            abc(LuauOpcode::Call, 3, 2, 2),
            abc(LuauOpcode::Nop, 0, 0, 0),
            abc(LuauOpcode::Return, 3, 2, 0),
        ];
        assert_eq!(recognize_or_and_chain(&code, 2), None);
    }

    /// The inner `or` of `t and t.n or -1`: a one-instruction operand that does
    /// write the shared register.
    #[test]
    fn single_load_operand_is_recognised() {
        // 0: JUMPIF R7 -> 2 ; 1: LOADN R7 -1 ; 2: CALL
        let code = vec![
            ad(LuauOpcode::JumpIf, 7, 1),
            abc(LuauOpcode::LoadN, 7, 0xFF, 0xFF),
            abc(LuauOpcode::Call, 6, 1, 1),
        ];
        let chain = recognize_or_and_chain(&code, 0).expect("inner or operand");
        assert_eq!(chain.dest, 7);
        assert_eq!(chain.end_pc, 2);
        assert_eq!(chain.segments, vec![(1, 2)]);
    }

    /// An operand whose last word is an AUX must be judged on the instruction
    /// that owns the AUX, not on the AUX word itself.
    #[test]
    fn aux_word_is_never_decoded_as_the_writer() {
        // 0: JUMPIF R7 -> 3 ; 1: GETTABLEKS R7 R5.k (aux at 2) ; 3: CALL
        let code = vec![
            ad(LuauOpcode::JumpIf, 7, 2),
            abc(LuauOpcode::GetTableKS, 7, 5, 0),
            17, // AUX: constant index, decodes as insn_a == 0
            abc(LuauOpcode::Call, 6, 1, 1),
        ];
        let chain = recognize_or_and_chain(&code, 0).expect("GETTABLEKS operand");
        assert_eq!(chain.dest, 7);
        assert_eq!(chain.segments, vec![(1, 3)]);

        // Same shape, but the AUX belongs to a write of a DIFFERENT register.
        // The old code stepped back onto the AUX word (insn_a == 0) and, for
        // dest 0, accepted it.
        let code0 = vec![
            ad(LuauOpcode::JumpIf, 0, 2),
            abc(LuauOpcode::GetTableKS, 7, 5, 0),
            17,
            abc(LuauOpcode::Call, 6, 1, 1),
        ];
        assert_eq!(recognize_or_and_chain(&code0, 0), None);
    }

    /// `FASTCALL`'s `A` is a builtin id, not a destination register.
    #[test]
    fn fastcall_a_field_is_not_a_register_write() {
        assert!(!writes_reg_a(LuauOpcode::FastCall));
        assert!(!writes_reg_a(LuauOpcode::FastCall1));
        assert!(!writes_reg_a(LuauOpcode::Jump));
        assert!(!writes_reg_a(LuauOpcode::JumpBack));
        assert!(!writes_reg_a(LuauOpcode::Nop));
        assert!(writes_reg_a(LuauOpcode::Call));
        assert!(writes_reg_a(LuauOpcode::Move));
    }
}

/// A register-register compare jump (`JUMPIFNOTLT a, aux`): as the head of an
/// and/or value its TAKEN edge also means "the `and` part failed"
/// (`dots = dots < 3 and dots + 1 or 0`, PS99 Leagues initSearchBar).
pub fn is_compare_jump(op: LuauOpcode) -> bool {
    matches!(
        op,
        LuauOpcode::JumpIfEq
            | LuauOpcode::JumpIfNotEq
            | LuauOpcode::JumpIfLE
            | LuauOpcode::JumpIfNotLE
            | LuauOpcode::JumpIfLT
            | LuauOpcode::JumpIfNotLT
    )
}

/// A compare-to-constant jump (`JUMPXEQKNIL/KB/KN/KS`). As the head of an
/// and/or value its taken edge means "the `and` part failed" whichever way its
/// NOT bit points; the lifter derives the fall-through condition from that bit.
pub fn is_xeqk_jump(op: LuauOpcode) -> bool {
    matches!(
        op,
        LuauOpcode::JumpXEqKNil
            | LuauOpcode::JumpXEqKB
            | LuauOpcode::JumpXEqKN
            | LuauOpcode::JumpXEqKS
    )
}

/// Kill switch for compare-headed and/or values: `LUAU_NO_CMP_ANDOR`.
pub fn cmp_andor_enabled() -> bool {
    std::env::var_os("LUAU_NO_CMP_ANDOR").is_none()
}
