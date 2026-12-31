// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 PumbaaDev - https://github.com/PumbaaDev/luau-decompiler

//! Per-opcode lifting — the inner match arms that turn each bytecode
//! instruction into an AST node update.
//!
//! Extracted from `lifter.rs` as part of Phase B0.52P6 (part 3/3).
//! The entry point is `lift_instruction_range`, a ~1700-line function
//! whose body is one giant `match op { ... }` over every Luau opcode.
//!
//! Roughly half of the helpers invoked from this file live here (private
//! top-level `fn` with no explicit visibility), and the rest (register
//! setup, store/emit primitives, aux-string resolution, import decoding)
//! are imported from `super::*` — i.e., the `lifter/mod.rs` that owns
//! `DecompileContext`-adjacent state.
//!
//! Because the match body directly manipulates `regs: &mut Vec<RegVal>`
//! and a `LocalTracker`, both of those types are re-exported with
//! `pub(super)` visibility from `naming.rs`; we pull them in via
//! `super::{RegVal, LocalTracker, WriteKind}`.

use crate::analysis::bool_idiom::{
    recognize_and_or_value, recognize_bool_idiom, recognize_guarded_and_or_value,
    recognize_or_and_chain, OrAndChain,
};
use crate::ast::{BinOp, Expr, Stat, TableField, UnOp};
use crate::decompiler::{
    constant_to_expr, is_stdlib_shadow_name, is_valid_luau_identifier, DecompileContext,
    EmittedLoop,
};
use crate::parser::opcodes::{builtin_name, LuauOpcode};
use crate::parser::types::{
    decode_import, insn_a, insn_b, insn_c, insn_d, insn_e, insn_op, Constant, Proto,
};

use super::oor_guard;
use super::{
    // Register-write primitives.
    emit_assign,
    emit_local_or_assign,
    ensure_lvalue_base_materialized,
    ensure_table_reg_declared,
    expr_references_name,
    // Constant / global / aux-string resolvers.
    get_const_expr,
    get_method_string_from_aux,
    get_table_string_from_aux,
    is_inferred_opmap_decode,
    // Small expression builders.
    is_roblox_method_lvalue_artifact,
    is_self_referential_field_assign,
    // Recursive closure lifting — called on every `NewClosure` opcode.
    lift_proto_inner,
    method_receiver_expr,
    mk_binop,
    mk_binop_k,
    mk_concat,
    mk_unop,
    nil_tail_call_arm_reg,
    // Phase C1: proto-wide statement budget introspection.
    note_stmts_pushed,
    premateralize_branch_escapes_split,
    record_last_value,
    reg_expr,
    resolve_global_name,
    sanitize_leaked_global_string,
    simplify_expr,
    stmt_budget_tripped,
    stmt_reads_name,
    store_complex,
    table_expr,
    // Per-proto naming types (declared in `naming.rs`).
    LocalTracker,
    RegVal,
    WriteKind,
};

/// p11_w27: a nil constant loaded by LOADK counts as an explicit nil argument.
/// Kill-switch: set `LUAU_NO_P11_W27_NIL_ARG` to restore the old trimming.
pub(super) fn p11_w27_nil_const_arg_enabled() -> bool {
    std::env::var_os("LUAU_NO_P11_W27_NIL_ARG").is_none()
}

/// p11_w27: NEWCLOSURE/DUPCLOSURE operands are not register reads in the exact
/// liveness walk. Kill-switch: `LUAU_NO_P11_W27_CLOSURE_LIVENESS`.
pub(super) fn p11_w27_closure_liveness_enabled() -> bool {
    std::env::var_os("LUAU_NO_P11_W27_CLOSURE_LIVENESS").is_none()
}

/// Phase C4: emit a `Stat::Comment` when a self-arithmetic instruction
/// (A==B==C) operates on a register whose value is provably non-numeric —
/// specifically a `Function` literal or `Nil`.  These patterns are always
/// the result of a misidentified opmap (real Luau code never compiles
/// `x = x op x` where x is a function or nil), so surfacing a Comment in
/// the emitted source preserves full_moon parse-validity while making the
/// corruption visible.
fn maybe_emit_self_arith_guard(
    regs: &[RegVal],
    stmts: &mut Vec<Stat>,
    a: usize,
    insn: u32,
    op_name: &str,
) {
    let bad_kind: Option<&'static str> = match regs.get(a) {
        Some(RegVal::Expr(Expr::Function { .. })) => Some("Function"),
        Some(RegVal::Expr(Expr::Nil)) => Some("Nil"),
        _ => None,
    };
    if let Some(k) = bad_kind {
        let b0 = (insn & 0xFF) as u8;
        let b1 = ((insn >> 8) & 0xFF) as u8;
        let b2 = ((insn >> 16) & 0xFF) as u8;
        let b3 = ((insn >> 24) & 0xFF) as u8;
        stmts.push(Stat::Comment(format!(
            "-- lifter error: self-arith {} on non-numeric {}  raw={:02x}{:02x}{:02x}{:02x}",
            op_name, k, b0, b1, b2, b3
        )));
    }
}

/// p6_w13: is `A==B==C` arithmetic (`x = x - x`, `x = x + x`) real code here?
///
/// B0.71/B0.73 drop it as a misidentified Roblox passthrough opcode. That
/// premise holds only when the opcode map is a detector guess. On an exact
/// decode (measured DB entry, canonical Luau, unshuffled chunk, transcoded
/// Lua 5.1) the instruction is what it says: the Luau compiler emits
/// `ADD R0 R0 R0` for `x = x + x` and does not fold `x - x` (NaN,
/// metamethods), and Lua 5.1's `SUB A A A` on nil raises at runtime. Dropping
/// it loses the write (`return 5` for `x = 5; x = x + x; return x`) or the
/// error. Same gating pattern as B0.127. Pure so tests need no env mutation.
pub(super) fn self_arith_is_real(inferred: bool, killed: bool) -> bool {
    !inferred && !killed
}

/// [`self_arith_is_real`] for the decode in progress. Kill switch:
/// `LUAU_NO_EXACT_SELF_ARITH` restores the B0.71/B0.73 drop everywhere.
fn exact_self_arith() -> bool {
    self_arith_is_real(
        is_inferred_opmap_decode(),
        std::env::var_os("LUAU_NO_EXACT_SELF_ARITH").is_some(),
    )
}

/// p6_w13: lift `A==B==C` arithmetic as a statement? Only on an exact decode
/// ([`exact_self_arith`]) and only when R(a) is not a literal that arithmetic
/// cannot consume: nil, a boolean, a function literal, or a string that is not
/// a number. Those keep the legacy handling (Phase C4 comment for nil and
/// function) even on an exact decode, because downstream salvage rewrites them
/// anyway: the nil-arithmetic post-pass folds `nil - nil` to `0`, and
/// `"getfenv" - "getfenv"` is reduced to a redundant `v = "getfenv"` store
/// (deobf-tools junk, 919 lines in 8c4497b261462f31). Lifting them would only
/// trade a marker for a silent wrong value or noise.
fn lift_self_arith(regs: &[RegVal], a: usize) -> bool {
    let literal_non_number = match regs.get(a) {
        Some(RegVal::Expr(Expr::Function { .. }))
        | Some(RegVal::Expr(Expr::Nil))
        | Some(RegVal::Expr(Expr::Bool(_))) => true,
        Some(RegVal::Expr(Expr::String(s))) => s.trim().parse::<f64>().is_err(),
        _ => false,
    };
    exact_self_arith() && !literal_non_number
}

/// p6_w13: the value of a register-register arithmetic instruction. Reached
/// for `A==B==C` only when [`lift_self_arith`] holds (the arms above route
/// every other case to the B0.71/B0.73 drop), so it is built as written:
/// `R(a) op R(a)`. Not via `mk_binop`, whose B0.58 literal salvage would turn
/// `"5" + "5"` (10: Luau coerces numeric strings) into `"5"`.
fn self_or_binop(regs: &[RegVal], a: usize, b: usize, c: usize, op: BinOp) -> Expr {
    if a == b && b == c {
        let v = reg_expr(regs, a);
        return Expr::BinOp { left: Box::new(v.clone()), op, right: Box::new(v) };
    }
    mk_binop(regs, b, c, op)
}

/// B0.54B helper — is this a generic-family register name that shouldn't
/// be used to promote a CALL arg from another generic (lateral swap)?
/// Matches `v12`, `fn3`, `call7`, `arg4`, `upval_2`. Rejects real names
/// that happen to share a prefix (`value`, `vec3`, `argon`, `calling`).
/// `pub(super)` since round 4: the branch-seed pass in `mod.rs` must mint
/// names OUTSIDE this family (a `vN` seed is folded chunk-wide by
/// `free_var_decls` and treated as disposable by cleanup passes — the
/// 551_Shop compile failure).
pub(super) fn is_generic_placeholder(name: &str) -> bool {
    let rest = name
        .strip_prefix("upval_")
        .or_else(|| name.strip_prefix("call"))
        .or_else(|| name.strip_prefix("arg"))
        .or_else(|| name.strip_prefix("fn"))
        .or_else(|| name.strip_prefix('v'));
    match rest {
        Some(r) if !r.is_empty() && r.chars().all(|c| c.is_ascii_digit()) => true,
        _ => false,
    }
}

/// Detect the `if/else` diamond behind an inline forward branch.
///

/// Recognise a multi-term short-circuit guard: a run of consecutive
/// `JUMPIF`/`JUMPIFNOT` converging on exactly two pcs, the guard BODY and the
/// construct EXIT.
///
/// Returns `(condition, body_start, exit)` where `condition` is true exactly
/// when the body runs. Deliberately narrow: at least THREE terms (two is the
/// ordinary `a and b` the existing path already handles), every term but the
/// last targeting the body, the last targeting the exit, and both pcs inside
/// the range being lifted. Anything else returns None and the caller behaves
/// exactly as before.
fn compose_guard_chain(
    code: &[u32],
    regs: &[RegVal],
    pc: usize,
    end: usize,
) -> Option<(Expr, usize, usize)> {
    let mut terms: Vec<(bool, usize, usize)> = Vec::new();
    let mut w = pc;
    while w < end && w < code.len() {
        let op = LuauOpcode::from_u8(insn_op(code[w]));
        if !matches!(op, LuauOpcode::JumpIf | LuauOpcode::JumpIfNot) {
            break;
        }
        let t = (w as i64 + insn_d(code[w]) as i64 + 1) as usize;
        terms.push((op == LuauOpcode::JumpIf, insn_a(code[w]) as usize, t));
        w += 1;
    }
    if terms.len() < 3 {
        return None;
    }
    let body = w;
    let (last_is_if, last_reg, last_target) = *terms.last()?;
    if last_target <= body || last_target > end {
        return None;
    }
    // Every term but the last must jump to the body.
    if terms[..terms.len() - 1].iter().any(|t| t.2 != body) {
        return None;
    }
    // FIRE condition of a term: JUMPIFNOT fires on `not r`, JUMPIF on `r`.
    let fire = |is_if: bool, reg: usize| -> Expr {
        let r = reg_expr_ref(regs, reg);
        if is_if {
            r
        } else {
            Expr::UnOp {
                op: UnOp::Not,
                operand: Box::new(r),
            }
        }
    };
    let mut cond: Option<Expr> = None;
    for &(is_if, reg, _) in &terms[..terms.len() - 1] {
        let t = fire(is_if, reg);
        cond = Some(match cond {
            None => t,
            Some(c) => Expr::BinOp {
                left: Box::new(c),
                op: BinOp::Or,
                right: Box::new(t),
            },
        });
    }
    // The final jump SKIPS the body, so the body runs when it does NOT fire.
    let last_fire = fire(last_is_if, last_reg);
    let last_term = Expr::UnOp {
        op: UnOp::Not,
        operand: Box::new(last_fire),
    };
    let cond = match cond {
        None => last_term,
        Some(c) => Expr::BinOp {
            left: Box::new(c),
            op: BinOp::Or,
            right: Box::new(last_term),
        },
    };
    Some((cond, body, last_target))
}

/// `reg_expr` without the &mut - the chain only READS its test registers.
fn reg_expr_ref(regs: &[RegVal], idx: usize) -> Expr {
    match regs.get(idx) {
        Some(RegVal::Expr(e)) => e.clone(),
        Some(RegVal::LoopVar(s)) => Expr::Name(s.clone()),
        _ => Expr::Name(format!("v{}", idx)),
    }
}

/// How many registers a multi-value `GETVARARGS A B` (or its RBX_EXT_97
/// twin) destructures into `local r0, r1, ... = ...`.
///
/// RULE: the instruction writes exactly `count = B-1` registers
/// R(A)..R(A+count-1), and the proto declares its frame, so the bytecode
/// bounds this exactly. A count that fits the frame is real whatever its size
/// and every register gets a name; only a count that does NOT fit (a garbage
/// B from a misdecode) falls back to the old 10-name cap.
///
/// This used to be a flat `count.min(10)`. EVIDENCE: PetSim99
/// `ExclusiveEggCmds_GargantuanHatch` proto 23 (`play(arg1, arg2, arg3, ...)`)
/// PC 42 is `GETVARARGS R6 count=14` in a 26+-register frame. The cap named
/// only R6..R15, so R16..R19 were never written by the lifter: every read of
/// them - all inside nested `task.delay` / event closures that CAPTURE them -
/// became an unbound `v16`/`v17`/`v18`/`v19` that evaluates to nil at runtime.
/// Same rule and the same removal as the CALL-argument `.min(10)` guess, which
/// was replaced by the exact `max_stack_size` bound for the same reason.
pub(crate) fn vararg_unpack_width(a: usize, count: usize, max_stack_size: u8) -> usize {
    let fits_frame = a + count <= max_stack_size as usize;
    if fits_frame {
        count
    } else {
        count.min(10)
    }
}

/// The register value of a one-register `GETVARARGS A B` (or RBX_EXT_97).
///
/// `B == 2` writes exactly ONE value: `(...)`. `B == 0` is multret: the bare
/// `...`, consumed by the next CALL/RETURN/SETLIST with a 0 count. They used
/// to be the same node, so the one-value form re-expanded wherever a
/// fixed-count consumer put it last (p3f_w1, runtime-proven with luau.exe):
/// `return (...)` became `return ...`, `f(x, (...))` became `f(x, ...)`,
/// `{(...)}` became `{...}`, and `local v = ...; f(v)` became `f(...)`.
/// `B == 1` (zero values) is never emitted by the compiler; it keeps the old
/// bare form.
pub(crate) fn one_or_all_varargs(b: usize) -> Expr {
    if b == 2 {
        Expr::Paren(Box::new(Expr::Varargs))
    } else {
        Expr::Varargs
    }
}

/// May `op` appear in a foldable type-guard span?
///
/// A type-guard span is a short straight-line computation whose result feeds a
/// conditional jump — the `x:IsA(T)` / `type(x)` idiom. Only value setup plus
/// the guard's own call is allowed; a `SET*`, table build, closure or capture
/// is a real side effect that must stay a statement in the arm, so it rejects
/// the fold.
fn is_guard_span_op(op: LuauOpcode) -> bool {
    matches!(
        op,
        LuauOpcode::Nop
            | LuauOpcode::LoadNil
            | LuauOpcode::LoadB
            | LuauOpcode::LoadN
            | LuauOpcode::LoadK
            | LuauOpcode::LoadKX
            | LuauOpcode::Move
            | LuauOpcode::GetUpval
            | LuauOpcode::GetGlobal
            | LuauOpcode::GetImport
            | LuauOpcode::GetTable
            | LuauOpcode::GetTableKS
            | LuauOpcode::GetTableN
            | LuauOpcode::Not
            | LuauOpcode::Minus
            | LuauOpcode::Length
            | LuauOpcode::NameCall
            | LuauOpcode::Call
            | LuauOpcode::FastCall
            | LuauOpcode::FastCall1
            | LuauOpcode::FastCall2
            | LuauOpcode::FastCall2K
            | LuauOpcode::FastCall3
    )
}

/// Within a then-arm `[arm_start, then_end)`, is the leading run of value
/// computation a short-circuit `and` term — a call whose result gates the arm
/// by jumping to the arm's own else on failure?
///
/// `if x and x:IsA(T) then keep else make end` compiles to two `JUMPIFNOT`s
/// that BOTH skip to the else; lifted one jump at a time the second — whose
/// target is the else, one past this arm's end — is silently dropped and the
/// `x:IsA(T)` call parks as a dead `local`, losing the type check. This spots
/// that inner guard so the caller can fold it back into the condition.
///
/// Returns `(guard_pc, is_jumpif, tested_register)`. Deliberately narrow: the
/// span before the jump must be pure value setup ending in a call that DEFINES
/// the tested register (`is_guard_span_op`), and the FIRST control-flow op seen
/// must be that guard jump to `else_start` — anything else is real nested
/// control flow and returns None, so an ordinary `a and b` register test (no
/// call, empty span) or a genuine inner branch is left untouched.
fn find_leading_guard_jump(
    code: &[u32],
    arm_start: usize,
    then_end: usize,
    else_start: usize,
) -> Option<(usize, bool, usize)> {
    find_leading_guard_jump_ex(code, arm_start, then_end, else_start, false)
}

/// As `find_leading_guard_jump`; `allow_pure` also accepts a guard span with no
/// call (`GETTABLEKS` then `JUMPXEQKS`): a jump straight to the else is an `and`
/// term of the arm's condition whatever computed the tested register.
fn find_leading_guard_jump_ex(
    code: &[u32],
    arm_start: usize,
    then_end: usize,
    else_start: usize,
    allow_pure: bool,
) -> Option<(usize, bool, usize)> {
    let mut w = arm_start;
    let mut saw_call = false;
    let mut defines_reg = false;
    let mut last_def: Option<usize> = None;
    while w < then_end && w < code.len() {
        let op = LuauOpcode::from_u8(insn_op(code[w]));
        match op {
            LuauOpcode::JumpIf
            | LuauOpcode::JumpIfNot
            | LuauOpcode::JumpXEqKNil
            | LuauOpcode::JumpXEqKB
            | LuauOpcode::JumpXEqKN
            | LuauOpcode::JumpXEqKS => {
                let t = (w as i64 + insn_d(code[w]) as i64 + 1) as usize;
                let reg = insn_a(code[w]) as usize;
                // The tested register must be the value this span just computed
                // with a call: the guard idiom, not a bare second register test.
                if t == else_start
                    && (saw_call || allow_pure)
                    && last_def == Some(reg)
                    && defines_reg
                {
                    return Some((w, op == LuauOpcode::JumpIf, reg));
                }
                return None;
            }
            _ => {}
        }
        if !is_guard_span_op(op) {
            return None;
        }
        if matches!(op, LuauOpcode::NameCall | LuauOpcode::Call) {
            saw_call = true;
        }
        if insn_defines_reg_a(op) {
            defines_reg = true;
            last_def = Some(insn_a(code[w]) as usize);
        }
        w += if op.has_aux() { 2 } else { 1 };
    }
    None
}

/// Recover the value a folded guard span left in `g_reg` as an expression,
/// so it can move into the `if` condition. The lift of the span either parks
/// the call in the register (no statement) or, because its only reader — the
/// guard jump — is out of range and gets dropped, materialises it as a single
/// dead `local n = <call>`. In the latter case the dead declaration is removed
/// (nothing reads it) and its value returned. Any other shape returns None and
/// the caller abandons the fold.
fn recover_guard_expr(
    stmts: &mut Vec<Stat>,
    regs: &mut [RegVal],
    g_reg: usize,
    before_len: usize,
) -> Option<Expr> {
    match regs.get(g_reg) {
        Some(RegVal::Expr(Expr::Name(n))) => {
            let n = n.clone();
            // The tested register was already a bound temp name, so the span's
            // write came out as `n = <value>`; the guard is its only reader.
            if stmts.len() == before_len + 1 {
                if let Some(Stat::Assign { targets, values }) = stmts.last() {
                    if targets.len() == 1
                        && values.len() == 1
                        && matches!(&targets[0], Expr::Name(t) if *t == n)
                        && !expr_references_name(&values[0], &n)
                    {
                        let v = values[0].clone();
                        stmts.truncate(before_len);
                        regs[g_reg] = RegVal::Expr(v.clone());
                        return Some(v);
                    }
                }
            }
            if stmts.len() == before_len + 1 {
                if let Some(Stat::Local { names, values }) = stmts.last() {
                    if names.len() == 1
                        && values.len() == 1
                        && names[0] == n
                        && !expr_references_name(&values[0], &n)
                    {
                        let v = values[0].clone();
                        stmts.truncate(before_len);
                        return Some(v);
                    }
                }
            }
            None
        }
        Some(RegVal::Expr(e)) if stmts.len() == before_len => Some(e.clone()),
        _ => None,
    }
}

/// The term a leading guard jump at `g` adds to the arm's condition: the
/// condition under which the jump does NOT fire (the arm body runs).
/// `rc` is the guarded call's value.
fn guard_pass_term(ctx: &DecompileContext, proto: &Proto, g: usize, rc: Expr) -> Expr {
    let code = &proto.code;
    let op = LuauOpcode::from_u8(insn_op(code[g]));
    match op {
        // JUMPIFNOT fires on falsy (needs `rc`), JUMPIF on truthy (needs `not rc`).
        LuauOpcode::JumpIf => Expr::UnOp {
            op: UnOp::Not,
            operand: Box::new(rc),
        },
        LuauOpcode::JumpIfNot => rc,
        // `JUMPXEQK* R, K` fires on `R == K` (or `R ~= K` with the NOT bit).
        _ => {
            let aux = code.get(g + 1).copied().unwrap_or(0);
            let right = match op {
                LuauOpcode::JumpXEqKNil => Expr::Nil,
                LuauOpcode::JumpXEqKB => Expr::Bool((aux & 1) != 0),
                _ => get_const_expr(proto, &ctx.chunk.strings, aux & 0x00FF_FFFF),
            };
            let pass = if aux & 0x8000_0000 != 0 {
                BinOp::Eq
            } else {
                BinOp::NotEq
            };
            Expr::BinOp {
                left: Box::new(rc),
                op: pass,
                right: Box::new(right),
            }
        }
    }
}

/// Words a guard jump occupies (the constant-compare forms carry an AUX word).
fn guard_jump_size(code: &[u32], g: usize) -> usize {
    1 + LuauOpcode::from_u8(insn_op(code[g])).has_aux() as usize
}

/// Is `[start, g)` a guard span with exactly ONE call, the one that feeds the
/// guard jump? Anything more means a second call (a side effect) sits between
/// the tests and the span is not a plain operand computation.
fn guard_span_has_single_call(code: &[u32], start: usize, g: usize) -> bool {
    let mut calls = 0;
    let mut w = start;
    while w < g {
        let op = LuauOpcode::from_u8(insn_op(code[w]));
        // A method call is NAMECALL + CALL: count the CALL, which ends each one.
        calls += matches!(op, LuauOpcode::Call) as usize;
        w += if op.has_aux() { 2 } else { 1 };
    }
    calls == 1
}

/// Does the value-select arm pair carry a register that is read after the
/// construct? Then the `if` selects a live value and survives later passes
/// even when both arms are pure.
fn arms_carry_live_value(
    code: &[u32],
    arm: (usize, usize),
    else_range: Option<(usize, usize)>,
    construct_end: usize,
) -> bool {
    let mut written = range_writes_regs(code, arm.0, arm.1);
    if let Some((es, ee)) = else_range {
        written.extend(range_writes_regs(code, es, ee));
    }
    written
        .into_iter()
        .any(|r| reg_maybe_live(code, construct_end, r))
}

/// Is `[start, end)` a short run that only selects a constant or register
/// (`LOADB`/`LOADN`/`LOADK`/`LOADNIL`/`MOVE`)? Such an else arm can be repeated
/// in front of each nested guard without repeating any side effect.
fn range_is_pure_select(code: &[u32], start: usize, end: usize) -> bool {
    const MAX_WORDS: usize = 6;
    if end <= start || end - start > MAX_WORDS || end > code.len() {
        return false;
    }
    let mut pc = start;
    while pc < end {
        let op = LuauOpcode::from_u8(insn_op(code[pc]));
        if !matches!(
            op,
            LuauOpcode::Nop
                | LuauOpcode::LoadNil
                | LuauOpcode::LoadB
                | LuauOpcode::LoadN
                | LuauOpcode::LoadK
                | LuauOpcode::Move
        ) {
            return false;
        }
        pc += if op.has_aux() { 2 } else { 1 };
    }
    true
}

/// Lift a guard chain as NESTED `if`s, the way the source nests them, when the
/// chain cannot become one `and` condition. Each guard span is lifted as plain
/// statements (its calls keep their locals, so nothing is evaluated twice), the
/// guard becomes `if <test> then <rest> else <else arm> end`, and the pure
/// select else arm is repeated per guard. Nothing is hoisted above a guard.
/// Returns `then_end` so the caller's own range lift is empty.
#[allow(clippy::too_many_arguments)]
fn lift_guard_chain_nested(
    ctx: &mut DecompileContext,
    proto: &Proto,
    proto_index: usize,
    depth: usize,
    regs: &mut Vec<RegVal>,
    locals: &mut LocalTracker,
    in_loop: bool,
    arm_start: usize,
    then_end: usize,
    else_range: Option<(usize, usize)>,
    stmts: &mut Vec<Stat>,
) -> usize {
    let code = &proto.code;
    let Some((else_start, else_end)) = else_range else {
        return arm_start;
    };
    let guard = find_leading_guard_jump(code, arm_start, then_end, else_start)
        .filter(|(g, _, _)| *g > arm_start);
    let Some((g, _, g_reg)) = guard else {
        lift_instruction_range(
            ctx,
            proto,
            proto_index,
            depth + 1,
            arm_start,
            then_end,
            regs,
            locals,
            stmts,
            in_loop,
        );
        return then_end;
    };
    lift_instruction_range(
        ctx,
        proto,
        proto_index,
        depth + 1,
        arm_start,
        g,
        regs,
        locals,
        stmts,
        in_loop,
    );
    let test = simplify_expr(&guard_pass_term(ctx, proto, g, reg_expr(regs, g_reg)));
    let after_span = regs.clone();
    let mut inner = Vec::new();
    lift_guard_chain_nested(
        ctx,
        proto,
        proto_index,
        depth,
        regs,
        locals,
        in_loop,
        g + guard_jump_size(code, g),
        then_end,
        else_range,
        &mut inner,
    );
    *regs = after_span;
    let mut else_stmts = Vec::new();
    lift_instruction_range(
        ctx,
        proto,
        proto_index,
        depth + 1,
        else_start,
        else_end,
        regs,
        locals,
        &mut else_stmts,
        in_loop,
    );
    stmts.push(Stat::If {
        condition: test,
        then_body: inner,
        elseif_clauses: vec![],
        else_body: Some(else_stmts),
    });
    then_end
}

/// SHORT-CIRCUIT TYPE-GUARD FOLD.
///
/// `if x and x:IsA(T) then keep else make end` compiles to two JUMPIFNOTs that
/// BOTH skip to the else: the first tests `x`, the second tests the `x:IsA(T)`
/// call. The outer jump owns `if x`; the inner one -- whose target is the else,
/// one past the arm's end -- is otherwise dropped, parking the call as a dead
/// `local` and running the arm body unconditionally, so the type check is lost
/// (`rc_0051`, and the corpus-wide `dropped_arm_value` shape). Each such leading
/// guard is folded into `condition` as an `and` term so the check survives and
/// the arm body starts past it. The inner guard may also be a constant compare
/// (`typeof(r) == "string"`, `JUMPXEQK*`). Gated to the call-producing guard
/// idiom; kill-switch `LUAU_NO_TG` restores the old behaviour. Returns the pc
/// the arm body starts at.
///
/// Decide the fold PURELY STRUCTURALLY first, before lifting anything: the
/// guard-span lift mints names into the shared context, which cannot be rolled
/// back, so a lift-then-abort corrupts later naming. Phase 1 walks the guard
/// chain with no side effects; phase 2 gates it; only then does phase 3 lift.
///
/// Gate (phase 2): the resulting `if` must survive later passes. A pure
/// value-select branch can be dropped once its register turns out dead, which
/// would degrade the short-circuit guard call into an unconditional one that
/// errors on nil (`rc_0066`). So either an arm carries a real side effect, or
/// a register the arms write is read after the construct (a live and/or
/// value, e.g. `c and typeof(r) == "string" and r or "x"`) AND every guard
/// span holds exactly one call (the feeding one); a span with any other call
/// is left untouched.
#[allow(clippy::too_many_arguments)]
fn fold_type_guard_chain(
    ctx: &mut DecompileContext,
    proto: &Proto,
    proto_index: usize,
    depth: usize,
    regs: &mut Vec<RegVal>,
    locals: &mut LocalTracker,
    in_loop: bool,
    jump_next: usize,
    then_end: usize,
    else_range: Option<(usize, usize)>,
    raw_target: usize,
    construct_end: usize,
    condition: &mut Expr,
    base_condition: &Expr,
    regs_snapshot: &Vec<RegVal>,
    then_stmts: &mut Vec<Stat>,
) -> usize {
    let code = &proto.code;
    let mut arm_start = jump_next;
    if std::env::var("LUAU_NO_TG").is_ok() {
        return arm_start;
    }
    // Only fold when this jump skips DIRECTLY to the else. If
    // `extended_arm_end` moved the target, the jump lands inside the then-arm
    // -- an `a or b` whose first operand jumps to the body -- and folding it as
    // `and` would drop that operand's path (`rc_0136`).
    let Some((else_start, _)) = else_range.filter(|(es, _)| *es == raw_target) else {
        return arm_start;
    };
    // Phase 1: locate the guard chain (no lifting).
    let mut probe = jump_next;
    let mut single_call = true;
    while let Some((g, _, _)) = find_leading_guard_jump_ex(code, probe, then_end, else_start, true)
    {
        if g <= probe {
            break;
        }
        single_call &= guard_span_has_single_call(code, probe, g);
        probe = g + guard_jump_size(code, g);
    }
    // Phase 2: only fold when the `if` will survive.
    let else_effect = else_range.map_or(false, |(es, ee)| range_has_side_effect(code, es, ee));
    let do_fold = probe > jump_next
        && (range_has_side_effect(code, probe, then_end)
            || else_effect
            || (single_call
                && arms_carry_live_value(code, (probe, then_end), else_range, construct_end)));
    if !do_fold {
        // A chain the expression fold refuses because a span holds a nested
        // feeder call (`type(rawget(mt, "__call")) == "function"`) keeps every
        // test as a nested `if` instead of dropping the tests.
        if probe > jump_next
            && !single_call
            && else_range.map_or(false, |(es, ee)| range_is_pure_select(code, es, ee))
            && arms_carry_live_value(code, (probe, then_end), else_range, construct_end)
        {
            return lift_guard_chain_nested(
                ctx,
                proto,
                proto_index,
                depth,
                regs,
                locals,
                in_loop,
                jump_next,
                then_end,
                else_range,
                then_stmts,
            );
        }
        return arm_start;
    }
    // Phase 3: lift each guard span and fold its call into the condition.
    while let Some((g, _, g_reg)) =
        find_leading_guard_jump_ex(code, arm_start, then_end, else_start, true)
    {
        if g <= arm_start {
            break;
        }
        let before_len = then_stmts.len();
        lift_instruction_range(
            ctx,
            proto,
            proto_index,
            depth + 1,
            arm_start,
            g,
            regs,
            locals,
            then_stmts,
            in_loop,
        );
        let Some(rc) = recover_guard_expr(then_stmts, regs, g_reg, before_len) else {
            // Defensive: the structural match said this was a clean call guard
            // but the lift disagreed. Abandon and lift the arm as it was (rare;
            // naming may drift).
            *regs = regs_snapshot.clone();
            *condition = base_condition.clone();
            then_stmts.clear();
            return jump_next;
        };
        let term = guard_pass_term(ctx, proto, g, rc);
        *condition = Expr::BinOp {
            left: Box::new(condition.clone()),
            op: BinOp::And,
            right: Box::new(simplify_expr(&term)),
        };
        arm_start = g + guard_jump_size(code, g);
    }
    arm_start
}

/// Does `[start, end)` contain an observable side effect — a call or a store?
///
/// Used to keep the type-guard fold safe. Folding the guard's call into the
/// condition is only sound if the resulting `if` will SURVIVE: a branch whose
/// arms merely select a value into a register can be dropped by a later pass
/// once that register turns out dead, and dropping `if x and x:m() then r=a
/// else r=b end` degrades the short-circuit call `x:m()` into an unconditional
/// one that errors when `x` is nil (`rc_0066`). Requiring a real side effect in
/// an arm means the branch keeps its shape and the guard stays protected.
pub(super) fn range_has_side_effect(code: &[u32], start: usize, end: usize) -> bool {
    let mut pc = start;
    while pc < end && pc < code.len() {
        let op = LuauOpcode::from_u8(insn_op(code[pc]));
        if matches!(
            op,
            LuauOpcode::Call
                | LuauOpcode::NameCall
                | LuauOpcode::SetGlobal
                | LuauOpcode::SetUpval
                | LuauOpcode::SetTable
                | LuauOpcode::SetTableKS
                | LuauOpcode::SetTableN
                | LuauOpcode::SetList
                | LuauOpcode::CloseUpvals
                | LuauOpcode::FastCall
                | LuauOpcode::FastCall1
                | LuauOpcode::FastCall2
                | LuauOpcode::FastCall2K
                | LuauOpcode::FastCall3
        ) {
            return true;
        }
        pc += if op.has_aux() { 2 } else { 1 };
    }
    false
}

/// Given a then-body spanning `[then_start, target)`, check whether its final
/// instruction is an unconditional forward JUMP that lands past `target` but
/// still inside `end`. That jump is the compiler's else-skip, so the real then
/// body stops before it and `[target, jump_target)` is the else body.
///
/// Returns `(then_end, else_range)`; `else_range` is `None` when the shape does
/// not match, in which case `then_end == target` and the caller behaves exactly
/// as it did before.
/// Where a constant-test arm really ends.
///
/// `[arm_start, target)` is the fallthrough arm of a `JumpXEqK*`. A conditional
/// branch INSIDE it whose target lies past `target` is the construct's own
/// continuation, and `lift_instruction_range` only lifts a branch when
/// `target <= end` - so cutting the arm at the first target strands it, and in
/// a loop it degrades to a bare `continue`.
///
/// `rc_0030 Cleanup` loses nine of ten calls to this:
///
///     19: JUMPXEQKS R6 ==     "string" -> 23      arm = [21, 23)
///     21: JUMPXEQKS R6 not == "number" -> 26      PAST 23 -> stranded
///     23..25: JUMP -> 103                         the "is number" path: continue
///     26..102: the real cleanup work, 9 calls
///
/// Extending to 26 puts the branch back in range and `detect_else_skip` finds
/// the `JUMP -> 103` at pc 25, resolving both arms.
///
/// Gated hard: the swallowed region must end in a `Return`, or in an
/// unconditional JUMP whose target is EXACTLY the enclosing range end. The
/// second condition is what makes it a continue-to-the-back-edge rather than an
/// arbitrary forward jump; without it this same extension demoted a real
/// `:IsA("BasePart")` guard in `rc_0089` to a discarded local.
fn extended_arm_end(code: &[u32], arm_start: usize, target: usize, end: usize) -> usize {
    if target <= arm_start || target > end {
        return target;
    }
    let mut w = arm_start;
    let mut furthest = target;
    while w < target && w < code.len() {
        let wop = LuauOpcode::from_u8(insn_op(code[w]));
        let wsz = if wop.has_aux() { 2 } else { 1 };
        if matches!(
            wop,
            LuauOpcode::JumpIf
                | LuauOpcode::JumpIfNot
                | LuauOpcode::JumpXEqKNil
                | LuauOpcode::JumpXEqKB
                | LuauOpcode::JumpXEqKN
                | LuauOpcode::JumpXEqKS
        ) {
            let t = (w as i64 + insn_d(code[w]) as i64 + 1) as usize;
            if t > furthest && t <= end {
                furthest = t;
            }
        }
        w += wsz;
    }
    if furthest <= target {
        return target;
    }
    // A CONDITION CHAIN, NOT A CONSTRUCT BOUNDARY.
    //
    // If another conditional inside the swallowed region converges on the SAME
    // exit as the escaping branch, the two are terms of one compound condition
    // and the "arm" between them is a short-circuit step, not a body.
    // `rc_0089 CameraUtils`:
    //
    //     174: JUMPIF    R10 -> 176     outer; arm = [175, 176)
    //     175: JUMPIFNOT R11 -> 186     escaping branch
    //     176..179: (..):IsA("BasePart")
    //     180: JUMPIFNOT R16 -> 186     <- SAME exit
    //     186..188: else
    //
    // that is `(a or b) and x:IsA("BasePart")`. Extending merges the terms, and
    // the `:IsA` result stops being the condition and becomes a discarded
    // local - the call still prints, so no call counter sees it.
    //
    // Only when the extension would leave a TRAILING BLOCK. If `furthest ==
    // end` the escaping branch targets the very end of the range, so extending
    // just makes the arm the remainder and there is nothing after it to
    // mis-assign - `lv_0142 Beequip` needs that and is wrecked without it,
    // turning `if arg3 then if not File2 then return false end end` into
    // `if arg3 then return false`, which aborts whenever arg3 is set.
    if furthest < end {
        let mut c = target;
        while c < furthest && c < code.len() {
            let cop = LuauOpcode::from_u8(insn_op(code[c]));
            if matches!(
                cop,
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
            ) {
                let ct = (c as i64 + insn_d(code[c]) as i64 + 1) as usize;
                if ct == furthest {
                    if std::env::var("LUAU_XARM_TRACE").is_ok() {
                        eprintln!(
                            "XARM-CHAIN arm_start={} target={} end={} furthest={} conv_pc={} -> blocked",
                            arm_start, target, end, furthest, c
                        );
                    }
                    return target;
                }
            }
            c += if cop.has_aux() { 2 } else { 1 };
        }
    }
    let mut k = target;
    let mut last: Option<(usize, LuauOpcode)> = None;
    while k < furthest && k < code.len() {
        let kop = LuauOpcode::from_u8(insn_op(code[k]));
        last = Some((k, kop));
        k += if kop.has_aux() { 2 } else { 1 };
    }
    let out = match last {
        Some((_, LuauOpcode::Return)) => furthest,
        // The swallowed region must NOT REJOIN inside this range - the same
        // property `Return` has. A jump landing at or past `end` leaves the
        // range (in `rc_0030` it is the loop back-edge at 103, while the
        // enclosing Linear region ends at 61), so the region is a terminal skip
        // path and the arm genuinely continues past it. A jump landing INSIDE
        // the range rejoins it, which is ordinary code - extending through that
        // is what demoted a real `:IsA("BasePart")` guard in `rc_0089`.
        Some((jpc, LuauOpcode::Jump)) => {
            let m = (jpc as i64 + insn_d(code[jpc]) as i64 + 1) as usize;
            if m >= end {
                furthest
            } else {
                target
            }
        }
        Some((jpc, LuauOpcode::JumpX)) => {
            let m = (jpc as i64 + insn_e(code[jpc]) as i64 + 1) as usize;
            if m >= end {
                furthest
            } else {
                target
            }
        }
        _ => target,
    };
    if std::env::var("LUAU_XARM_TRACE").is_ok() {
        eprintln!(
            "XARM arm_start={} target={} end={} furthest={} last={:?} -> {}",
            arm_start,
            target,
            end,
            furthest,
            last.map(|l| l.1),
            out
        );
    }
    out
}

/// Does a forward jump to `target` stay inside the loop being lifted (not its
/// latch, not past its end)? Then it is neither `continue` nor `break`, and
/// the S1 exit alias (`range_exit_alias`) is as path-preserving as outside a
/// loop: `if c then <a>; if d then <b> end else <e> end` where the compiler
/// threads `d`'s false edge to the merge, past the then-arm's end. Without
/// the alias that edge became `continue`, skipping the rest of the iteration.
fn target_stays_in_loop(ctx: &DecompileContext, target: usize) -> bool {
    let Some(le) = ctx.current_loop_end else {
        return false;
    };
    let Some(latch) = ctx.emitted_latches.last().and_then(|l| l.latch) else {
        return false;
    };
    target < le && target < latch
}

/// [`extended_arm_end`], except a pure `or` chain arm is NOT extended:
/// `if a or b or c then X else Y end` whose last link fires to the else. The
/// then-body's else-skip lands on the range end, which the extension reads as
/// a terminal skip, and it split the chain into nested ifs with a `continue`
/// (compound_cond_if_tests loop fixtures).
///
/// Only when the then-body's else-skip lands inside this range (the
/// compound_cond_if loop fixtures: it lands on the range end), so the plain
/// if/else lift builds the else. When it jumps past the range (to a loop
/// latch), the unextended arm read it as `continue` and dropped the whole
/// else: lv_0905 LocalCubs lost 10 calls, BloxFruits CombatController and
/// RideAPet HatchInteraction lost calls the same way. Those keep the
/// extension.
///
/// Returns the arm end plus the extension it declined (`Some(ext)`). The skip
/// only holds when `fold_or_link_condition` then takes the chain; the caller
/// restores `ext` when the fold refuses, or the unextended arm dropped every
/// later `elseif` (RIVALS SettingsInfo lost 18 calls: its link preludes
/// rewrite the bound local `InputType`, so the fold refuses).
fn arm_end_unless_or_chain(
    code: &[u32],
    arm_start: usize,
    target: usize,
    end: usize,
) -> (usize, Option<usize>) {
    let ext = extended_arm_end(code, arm_start, target, end);
    if ext == target {
        return (ext, None);
    }
    match or_link_shape(code, arm_start, target, end) {
        Some((_, exit)) if else_skip_lands_in_range(code, exit, end) => (target, Some(ext)),
        // The body closes exactly at the range end and its last JUMP leaves
        // to an outer join (an `elseif A or B then` arm lifted on its own
        // range: BloxFruits DialoguesList pc 22/24 `s == "Marine" or s ==
        // "Marine2"`, exit 51 = end, `50 JUMP -> 55`). There is no else in
        // this range, so the or-link fold owns the whole arm; extending lost
        // the second link and ran the Marine2 body on `not Marine`.
        Some((_, exit))
            if exit == end
                && body_jump_leaves_range(code, exit, end)
                && std::env::var_os("LUAU_NO_ORLINK_AT_END").is_none() =>
        {
            (target, Some(ext))
        }
        _ => (ext, None),
    }
}

/// Is the instruction before `exit` a forward `JUMP` that lands PAST `end`
/// (the arm's skip to a join outside this range)?
fn body_jump_leaves_range(code: &[u32], exit: usize, end: usize) -> bool {
    if exit == 0 || exit > code.len() {
        return false;
    }
    let j = code[exit - 1];
    if LuauOpcode::from_u8(insn_op(j)) != LuauOpcode::Jump {
        return false;
    }
    let t = (exit - 1) as i64 + insn_d(j) as i64 + 1;
    t > end as i64
}

/// Is the instruction before `exit` a forward `JUMP` (the then-body's
/// else-skip) that lands at or before `end`, on ordinary code? Then the plain
/// if/else lift (`detect_else_skip`) builds the else inside this range. A
/// landing on the loop's back-edge (`FORGLOOP` at the range end, lv_0905
/// LocalCubs) is a `continue`, not an else-skip.
fn else_skip_lands_in_range(code: &[u32], exit: usize, end: usize) -> bool {
    if exit == 0 || exit > code.len() {
        return false;
    }
    let j = code[exit - 1];
    if LuauOpcode::from_u8(insn_op(j)) != LuauOpcode::Jump {
        return false;
    }
    let t = (exit - 1) as i64 + insn_d(j) as i64 + 1;
    if t < exit as i64 || t > end as i64 || t as usize >= code.len() {
        return false;
    }
    !matches!(
        LuauOpcode::from_u8(insn_op(code[t as usize])),
        LuauOpcode::ForGLoop | LuauOpcode::ForNLoop | LuauOpcode::JumpBack
    )
}

/// Is `op` one of the twelve CONDITIONAL jumps?
pub(super) fn is_cond_jump_op(op: LuauOpcode) -> bool {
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

/// May the instruction at `pc` appear in the operand computation of an `or`
/// link? Value setup only (the guard-span set plus arithmetic); a store or any
/// control flow of its own means the segment is not a condition operand.
fn is_or_link_operand_op(code: &[u32], pc: usize, op: LuauOpcode) -> bool {
    if op == LuauOpcode::LoadB && insn_c(code[pc]) != 0 {
        return false; // LOADB with a skip is control flow
    }
    is_guard_span_op(op)
        || matches!(
            op,
            // r12 fix (16 Dec, or_chain_with_an_and_tail): a CALL operand
            // (`require(game.G)` inside `not q or (G.GetQueue and G.GetQueue(b))`)
            // is part of the chain's operand span; the fold already accepts a
            // segment that lifts to one `local n = v` whose n the link tests,
            // so refusing CALL here made or_link_shape miss the whole chain
            // and the and-tail nested under `if q then` (JuiceBar regression).
            LuauOpcode::Call
                | LuauOpcode::Add
                | LuauOpcode::Sub
                | LuauOpcode::Mul
                | LuauOpcode::Div
                | LuauOpcode::Mod
                | LuauOpcode::Pow
                | LuauOpcode::AddK
                | LuauOpcode::SubK
                | LuauOpcode::MulK
                | LuauOpcode::DivK
                | LuauOpcode::ModK
                | LuauOpcode::PowK
                | LuauOpcode::SubRK
                | LuauOpcode::DivRK
                | LuauOpcode::IDiv
                | LuauOpcode::IDivK
                | LuauOpcode::Concat
        )
        // p3d2: `(p.RobuxEach or 0) <= 0` puts an ORK in the last link's
        // operand span (`GETTABLEKS R4; ORK R3 R4 K; LOADN R4 0; JUMPIFNOTLE`).
        // ORK/ANDK/OR/AND only compute a value into A, like the arithmetic
        // above. Refusing them made the shape miss, the last link's exit
        // became an out-of-range jump that `oor_guard` dropped (`not_terminal`)
        // and BOTH arms of the value diamond vanished (RIVALS 02602
        // GetOreContent / Ouwland svc_119_01783: the inlined
        // `if p == nil or p.Item == nil or (p.RobuxEach or 0) <= 0 then
        // return nil end return p` read an unbound `v4`).
        || (std::env::var_os("LUAU_NO_ORLINK_ORK").is_none()
            && matches!(
                op,
                LuauOpcode::OrK | LuauOpcode::AndK | LuauOpcode::Or | LuauOpcode::And
            ))
}

/// The value of an or-chain's links `0..` as a boolean expression, where link
/// `i` either fires to the body (`to_body`, an `or` term), skips the body (an
/// `and` term, `skips[i] == None`), or - `skips[i] == Some(k)` - falls through
/// to the next link when truthy and jumps to link `k`'s start when falsy, so
/// links `i+1..k` are its `and` partners: `(B and (C1 or C2)) or <links k..>`.
/// `None` when the links between `i` and `k` are not plain or-terms.
fn compose_skip_chain(terms: &[(Expr, bool)], skips: &[Option<usize>]) -> Option<Expr> {
    fn chain(terms: &[(Expr, bool)], skips: &[Option<usize>], i: usize) -> Option<Expr> {
        let (term, to_body) = terms.get(i)?;
        if i + 1 == terms.len() {
            return Some(term.clone());
        }
        let bin = |l: Expr, op: BinOp, r: Expr| Expr::BinOp {
            left: Box::new(l),
            op,
            right: Box::new(r),
        };
        match skips[i] {
            Some(k) => {
                // links i+1..k must be plain `or` terms (they fire to the body).
                let mut inner = terms.get(i + 1)?.0.clone();
                if !terms[i + 1..k].iter().all(|(_, b)| *b) {
                    return None;
                }
                for (t, _) in &terms[i + 2..k] {
                    inner = bin(inner, BinOp::Or, t.clone());
                }
                let group = bin(term.clone(), BinOp::And, inner);
                Some(bin(group, BinOp::Or, chain(terms, skips, k)?))
            }
            None => {
                let rest = chain(terms, skips, i + 1)?;
                Some(bin(term.clone(), if *to_body { BinOp::Or } else { BinOp::And }, rest))
            }
        }
    }
    chain(terms, skips, 0)
}

/// A link segment of the form `n = n.f1; n = n.f2; ..` (one named register
/// rewritten with successive field reads of its own entry value): the name and
/// the composed `n.f1.f2` expression.
fn self_field_chain(seg: &[Stat]) -> Option<(String, Expr)> {
    let mut name: Option<String> = None;
    let mut cur: Option<Expr> = None;
    for st in seg {
        let Stat::Assign { targets, values } = st else {
            return None;
        };
        let ([Expr::Name(n)], [Expr::Field { object, field }]) =
            (targets.as_slice(), values.as_slice())
        else {
            return None;
        };
        if !matches!(&**object, Expr::Name(on) if on == n) {
            return None;
        }
        match &name {
            None => name = Some(n.clone()),
            Some(m) if m != n => return None,
            _ => {}
        }
        let base = cur.take().unwrap_or_else(|| Expr::Name(n.clone()));
        cur = Some(Expr::Field {
            object: Box::new(base),
            field: field.clone(),
        });
    }
    Some((name?, cur?))
}

/// Is every jump to `want` a conditional jump inside `[from, want)`?
///
/// Used by `or_link_shape` to let a link START be a branch target: in
/// `A or (B and C) or D` the `B` link's falsy jump lands on `D`'s first
/// instruction, and that jump is part of the chain, not a foreign entry.
fn only_chain_links_enter(code: &[u32], from: usize, want: usize) -> bool {
    let mut pc = 0usize;
    let mut found = false;
    while pc < code.len() {
        let op = LuauOpcode::from_u8(insn_op(code[pc]));
        if is_control_flow_op(op) {
            let t = match op {
                LuauOpcode::JumpX => pc as i64 + insn_e(code[pc]) as i64 + 1,
                _ => pc as i64 + insn_d(code[pc]) as i64 + 1,
            };
            if t == want as i64 {
                if !(is_cond_jump_op(op) && pc >= from && pc < want) {
                    return false;
                }
                found = true;
            }
        }
        pc += if op.has_aux() { 2 } else { 1 };
    }
    found
}

/// The bytecode shape of `if A or B [or C ..] then <body> end` behind a
/// conditional jump whose FIRE path goes to `target` (the body).
///
/// `[jump_next, target)` is what an inline `if` would lift as the then-arm.
/// It is an `or` link instead when it holds nothing but operand computation
/// and conditional jumps: every jump but the last fires to `target` (more `or`
/// terms) and the LAST one, which falls through into `target`, fires PAST it
/// to `exit` (the body's skip). Returns the segments `(start, jump_pc)` in
/// order, and `exit`.
///
/// Lifted as an inline `if`, the last link's `exit` lies past the arm
/// `[jump_next, target)`, so `lift_instruction_range` drops it as out of range
/// and the body runs on every path where the first link does not fire
/// (`PropsBillboardSlider` proto@190 pc 59/68: `if 0.05 < |X| or 0.05 < |Y|`
/// became `if 0.05 >= |X| then <|Y| discarded> end` and an unconditional body).
///
/// Refused unless `exit <= end` (the skip stays in this range), no pc of the
/// segment is reached by any other jump (it is entered only by falling out of
/// the first link), and no register the segment writes is read at the body or
/// at the exit before being rewritten (that would be a value `or`).
fn or_link_shape(
    code: &[u32],
    jump_next: usize,
    target: usize,
    end: usize,
) -> Option<(Vec<(usize, usize)>, usize)> {
    if target <= jump_next || target > end || target >= code.len() {
        if std::env::var("LUAU_OR_LINK_SHAPE_TRACE").is_ok() {
            eprintln!("SHAPE none bounds jn={} t={} end={}", jump_next, target, end);
        }
        return None;
    }
    if std::env::var("LUAU_OR_LINK_DUMP").is_ok() {
        let mut row = String::new();
        let mut ww = jump_next;
        while ww <= (target + 8).min(code.len() - 1) {
            let op = LuauOpcode::from_u8(insn_op(code[ww]));
            let size = if op.has_aux() { 2 } else { 1 };
            row.push_str(&format!("{}:{:?}({},{}) ", ww, op, insn_d(code[ww]), if size > 1 { insn_c(code[ww]) } else { 0 }));
            ww += size;
        }
        eprintln!("SHAPE_DUMP jn={} t={} end={} {}", jump_next, target, end, row);
    }
    let mut segs = Vec::new();
    let mut seg_start = jump_next;
    let mut exit = None;
    let mut w = jump_next;
    // p7_w18: `A or (B and C) or D`: B's falsy jump lands on D's first
    // instruction (a link boundary), so a link start may be a branch target
    // when every jump to it is one of this chain's own conditional links.
    let skip_links = std::env::var_os("LUAU_NO_ORLINK_SKIP_LINK").is_none();
    // (segment, its jump's fire target) before the exit is known.
    let mut fires = Vec::new();
    while w < target && w < code.len() {
        let op = LuauOpcode::from_u8(insn_op(code[w]));
        let size = if op.has_aux() { 2 } else { 1 };
        if pc_is_branch_target(code, w)
            && !(skip_links && w == seg_start && w != jump_next && only_chain_links_enter(code, jump_next, w))
        {
            if std::env::var("LUAU_OR_LINK_SHAPE_TRACE").is_ok() {
                eprintln!("SHAPE none branch_target w={} t={}", w, target);
            }
            return None;
        }
        // r12 fix (16 Dec): the compiler's redundant tail Jump into the body
        // (pc 59 -> 60 in the JuiceBar fixture) is a pass-through, not an
        // operand; counting it as one made or_link_shape miss the chain.
        if op == LuauOpcode::Jump {
            let t = (w as i64 + insn_d(code[w]) as i64 + 1) as usize;
            if std::env::var("LUAU_OR_LINK_SHAPE_TRACE").is_ok() {
                eprintln!("SHAPE jumpbranch w={} t={} target={} exit={:?} size={}", w, t, target, exit, size);
            }
            // r12 fix (16 Dec): the chain tail's FALSE-path unconditional Jump
            // to `exit` sits inside [jump_next, target) (pc 59 -> 66 in the
            // JuiceBar fixture: the last link's JUMPIF fired at 58, and the
            // fall-through jump to exit is the tail, not an operand).
            if t == target || exit.is_some_and(|e| t == e) {
                w += size;
                continue;
            }
        }
        if is_cond_jump_op(op) {
            let t = (w as i64 + insn_d(code[w]) as i64 + 1) as usize;
            if w + size == target {
                // r12 fix (16 Dec): the chain tail's exit can sit PAST the
                // caller's lift range end (JuiceBar fixture: exit 66 vs end 64
                // because the arm extension swallowed the tail Join). Refusing
                // it there lost the whole or-chain; only a self/backward exit
                // is a true rejection now.
                // r13 bound (16 Dec): gate r6 dropped lobby 99.70 -> 99.57 and
                // ouwland 99.84 -> 99.74 vs r5, so an UNBOUNDED past-end exit
                // folds chains it should refuse. The JuiceBar fixture overshoots
                // end by 2 (exit 66 vs end 64); anything further past end is a
                // mis-fold, so bound the loosening to +2 instructions.
                if t <= target || t > end + 2 {
                    return None;
                }
                if t > end && std::env::var("LUAU_OR_LINK_DUMP").is_ok() {
                    eprintln!("SHAPE exit_past_end w={} t={} end={}", w, t, end);
                }
                exit = Some(t);
            }
            fires.push(t);
            segs.push((seg_start, w));
            seg_start = w + size;
        } else if !is_or_link_operand_op(code, w, op) {
            if std::env::var("LUAU_OR_LINK_SHAPE_TRACE").is_ok() {
                eprintln!("SHAPE none operand_op w={} op={:?} t={}", w, op, target);
            }
            return None;
        }
        w += size;
    }
    if w != target {
        if std::env::var("LUAU_OR_LINK_SHAPE_TRACE").is_ok() {
            eprintln!("SHAPE none overrun w={} t={}", w, target);
        }
        return None;
    }
    let exit = exit?;
    // A middle link may also fire to `exit`: `if A or (B and C) then` (the
    // `B` link skips the body like the last one). BloxFruits JuiceBar
    // getMyNPC `if not q or (GetQueue and GetQueue(b)) then`: refused, the
    // id checks were nested under `if q then` and the `not q` path lost.
    let and_terms = std::env::var_os("LUAU_NO_ORLINK_AND_TERMS").is_none();
    let last = fires.len().saturating_sub(1);
    if fires.iter().take(last).any(|&t| {
        t != target
            && !(and_terms && t == exit)
            && !(skip_links && segs.iter().skip(1).any(|&(s0, _)| s0 == t))
    }) {
        if std::env::var("LUAU_OR_LINK_SHAPE_TRACE").is_ok() {
            eprintln!("SHAPE none mid_fire fires={:?} target={} exit={}", fires, target, exit);
        }
        return None;
    }
    // Followed along every control-flow path, counting every operand as a
    // read. `reg_read_before_write` never counts a conditional jump's A, which
    // let `local s = a == b and a or a:Clone()` through (v9
    // LocalPoppablePlants pc 174-181: R14 read by the exit's JUMPIFEQ), and a
    // straight-line scan let `local x = c and a + b or a` through (TopbarPlus
    // `Overflow` updateBoundary pc 157-161: R18 rewritten at pc 183 on the
    // fall-through, but read at pc 200 on the path that skips it).
    // A NAMECALL writes its self slot A + 1 too: an operand register reused
    // as that slot is dead, not carried (BloxFruits Animate stepAnimate: the
    // `"run"` argument R6 is the next statement's NAMECALL self slot, and the
    // refused chain lifted as `if not walk then local r = run end`).
    let self_kill = std::env::var_os("LUAU_NO_ORLINK_NAMECALL_KILL").is_none();
    let writes: Vec<usize> = range_writes_regs(code, jump_next, target);
    let carries: Vec<usize> = writes
        .iter()
        .copied()
        .filter(|&r| {
            reg_maybe_live_ex(code, target, r, self_kill)
                || reg_maybe_live_ex(code, exit, r, self_kill)
        })
        .collect();
    if std::env::var("LUAU_OR_LINK_DUMP").is_ok() && !carries.is_empty() {
        eprintln!(
            "SHAPE carries jn={} t={} end={} writes={:?} carries={:?} live_target={:?} live_exit={:?}",
            jump_next, target, end, writes, carries,
            carries.iter().map(|&r| reg_maybe_live_ex(code, target, r, self_kill)).collect::<Vec<_>>(),
            carries.iter().map(|&r| reg_maybe_live_ex(code, exit, r, self_kill)).collect::<Vec<_>>()
        );
    }
    if !carries.is_empty() {
        return None;
    }
    Some((segs, exit))
}

/// May `reg` be read at or after `start` before every path rewrites it?
/// A bounded search over the control-flow graph (all jump kinds, LOADB skips,
/// loop edges) counting any operand that names `reg` as a read
/// ([`insn_reads_reg`], whose opcode list bounds what counts as a read).
/// Running out of budget answers true.
pub(super) fn reg_maybe_live(code: &[u32], start: usize, reg: usize) -> bool {
    reg_maybe_live_ex(code, start, reg, false)
}

/// [`reg_maybe_live`]; with `namecall_self_write` a NAMECALL also kills `A + 1`
/// (the self slot it writes), which `insn_writes_regs` does not list.
pub(super) fn reg_maybe_live_ex(
    code: &[u32],
    start: usize,
    reg: usize,
    namecall_self_write: bool,
) -> bool {
    const BUDGET: usize = 4096;
    let n = code.len();
    let mut seen = vec![false; n];
    let mut work = vec![start];
    let mut steps = 0usize;
    while let Some(pc) = work.pop() {
        if pc >= n || seen[pc] {
            continue;
        }
        seen[pc] = true;
        steps += 1;
        if steps > BUDGET {
            return true;
        }
        if insn_reads_reg(code, pc, reg) {
            return true;
        }
        if insn_writes_regs(code, pc).contains(&reg) {
            continue;
        }
        if namecall_self_write
            && LuauOpcode::from_u8(insn_op(code[pc])) == LuauOpcode::NameCall
            && insn_a(code[pc]) as usize + 1 == reg
        {
            continue;
        }
        let insn = code[pc];
        let op = LuauOpcode::from_u8(insn_op(insn));
        let next = pc + if op.has_aux() { 2 } else { 1 };
        let jump = |d: i64| (pc as i64 + d + 1).max(0) as usize;
        match op {
            LuauOpcode::Return => {}
            LuauOpcode::Jump | LuauOpcode::JumpBack => work.push(jump(insn_d(insn) as i64)),
            LuauOpcode::JumpX => work.push(jump(insn_e(insn) as i64)),
            LuauOpcode::LoadB if insn_c(insn) != 0 => work.push(pc + 1 + insn_c(insn) as usize),
            _ if is_cond_jump_op(op)
                || matches!(
                    op,
                    LuauOpcode::ForNPrep
                        | LuauOpcode::ForNLoop
                        | LuauOpcode::ForGPrep
                        | LuauOpcode::ForGPrepINext
                        | LuauOpcode::ForGPrepNext
                        | LuauOpcode::ForGLoop
                ) =>
            {
                work.push(jump(insn_d(insn) as i64));
                work.push(next);
            }
            _ => work.push(next),
        }
    }
    false
}

/// Registers the instruction at `pc` writes, per [`super::collect_body_writes`]
/// minus the FASTCALL family: their A is a builtin id, not a register (the
/// builtin's result lands in the CALL that follows). Counting it as a write
/// made `math.abs`'s id 2 look like a write of R2 (PropsBillboardSlider).
pub(super) fn insn_writes_regs(code: &[u32], pc: usize) -> Vec<usize> {
    let op = LuauOpcode::from_u8(insn_op(code[pc]));
    if matches!(
        op,
        LuauOpcode::FastCall
            | LuauOpcode::FastCall1
            | LuauOpcode::FastCall2
            | LuauOpcode::FastCall2K
            | LuauOpcode::FastCall3
    ) {
        return Vec::new();
    }
    super::collect_body_writes(code, pc, pc + 1)
}

/// Registers written anywhere in `[start, end)` (see [`insn_writes_regs`]).
pub(super) fn range_writes_regs(code: &[u32], start: usize, end: usize) -> Vec<usize> {
    let mut out = Vec::new();
    let mut pc = start;
    while pc < end && pc < code.len() {
        for r in insn_writes_regs(code, pc) {
            if !out.contains(&r) {
                out.push(r);
            }
        }
        let op = LuauOpcode::from_u8(insn_op(code[pc]));
        pc += if op.has_aux() { 2 } else { 1 };
    }
    out
}

/// Registers a conditional jump at `jpc` reads.
fn cond_jump_reads(code: &[u32], jpc: usize) -> Vec<usize> {
    let insn = code[jpc];
    let op = LuauOpcode::from_u8(insn_op(insn));
    let mut read = vec![insn_a(insn) as usize];
    if matches!(
        op,
        LuauOpcode::JumpIfEq
            | LuauOpcode::JumpIfNotEq
            | LuauOpcode::JumpIfLE
            | LuauOpcode::JumpIfNotLE
            | LuauOpcode::JumpIfLT
            | LuauOpcode::JumpIfNotLT
    ) {
        read.push((code.get(jpc + 1).copied().unwrap_or(0) & 0xFF) as usize);
    }
    read
}

/// Is `reg` read anywhere in `[body, upto]` (straight line) at or before the
/// write at `upto`? The write instruction's own operands count.
fn body_reads_before_write(code: &[u32], body: usize, upto: usize, reg: usize) -> bool {
    let mut pc = body;
    while pc <= upto && pc < code.len() {
        if insn_reads_reg(code, pc, reg) {
            return true;
        }
        let op = LuauOpcode::from_u8(insn_op(code[pc]));
        pc += if op.has_aux() { 2 } else { 1 };
    }
    false
}

/// Does the body `[body, exit)` write a register that holds a bound name and
/// may be read after the construct (on any path from `exit`), where the write
/// cannot be carried out under that name? Returns the pc of that write.
///
/// Unpinned, neither way the inline `if` carries the write out is sound: a
/// literal load parks the literal and the join restores the pre-branch file,
/// so the store vanishes (v12 oracle `655ee3a6` proto@296: `if not D or
/// type(D) ~= "string" then D = "error" end` lost `"error"`), and other writes
/// are left to the arm merge seeding. Pinned, the write keeps its name unless
/// the body also READS the entry value (an accumulator, `R1 = R1 .. x`): the
/// two-arm merge seed assumes the arms never observe it and declares a FRESH
/// local without the old value (BloxFruits `TextUtil` sanitizeStringForSave:
/// the accumulator `len` became `local sel1` and every non-empty string
/// concatenated nil). The old flat lift is wrong too, but it keeps the
/// variable; such a chain is left to it.
fn bound_join_write(
    ctx: &DecompileContext,
    code: &[u32],
    regs: &[RegVal],
    body: usize,
    exit: usize,
) -> Option<usize> {
    let n = code.len();
    // p7_w18: the `reads the entry value` hazard is the TWO-ARM merge seed
    // (see above). With no else arm the folded construct is an ordinary
    // elseless `if`, whose body may read and rewrite a bound local
    // (`dps = HealthDisplay(zone, dps, world)` under
    // `if not inst or not inst.config.DisableHealthScaling`, PS99
    // 1166_BreakableFrontend updateBreakable pc 1103-1120). Leaving such a
    // chain to the flat lift dropped the guard and ran the call
    // unconditionally. Kill-switch: LUAU_NO_ORLINK_ELSELESS_ACC.
    let elseless = std::env::var_os("LUAU_NO_ORLINK_ELSELESS_ACC").is_none()
        && exit > body
        && exit <= n
        && !matches!(
            LuauOpcode::from_u8(insn_op(code[exit - 1])),
            LuauOpcode::Jump | LuauOpcode::JumpX | LuauOpcode::JumpBack
        );
    let mut w = body;
    while w < exit && w < n {
        let op = LuauOpcode::from_u8(insn_op(code[w]));
        let size = if op.has_aux() { 2 } else { 1 };
        for r in insn_writes_regs(code, w) {
            if matches!(regs.get(r), Some(RegVal::Expr(Expr::Name(_))))
                && (!ctx.is_pinned_reg(r as u8, w)
                    || (!elseless && body_reads_before_write(code, body, w, r)))
                && reg_maybe_live(code, exit, r)
            {
                return Some(w);
            }
        }
        w += size;
    }
    None
}

/// Does the body `[body, exit)` copy (`MOVE x, r`) a register `r` that holds
/// a parked, unnamed expression at the branch and is rewritten after the copy?
/// Returns the pc of that MOVE.
///
/// The arm pre-materialisation names such a stale parked register as a local
/// and pins it across the body, so the MOVE aliases the copy to that local and
/// the later rewrite of `r` clobbers it (v9 `Morpher` makeInvisible pc 32-54:
/// `self.className` parked in R2 by the chain before, body `MOVE R1 R2` then
/// `LOADK R2`; the folded lift lost the `.Name` and `.Value` stores). The
/// hazard is in the generic arm lift, not in the `or` fold, so such a chain is
/// left to the old path rather than traded for a different wrong output.
fn parked_alias_hazard(code: &[u32], regs: &[RegVal], body: usize, exit: usize) -> Option<usize> {
    let n = code.len();
    let mut w = body;
    while w < exit && w < n {
        let op = LuauOpcode::from_u8(insn_op(code[w]));
        let size = if op.has_aux() { 2 } else { 1 };
        if op == LuauOpcode::Move {
            let r = insn_b(code[w]) as usize;
            let parked =
                matches!(regs.get(r), Some(RegVal::Expr(e)) if !matches!(e, Expr::Name(_)));
            if parked && range_writes_regs(code, w + size, exit).contains(&r) {
                return Some(w);
            }
        }
        w += size;
    }
    None
}

/// Is `pc` the AUX word of an instruction, walking from `start`?
fn aux_word_at(code: &[u32], start: usize, pc: usize) -> bool {
    let mut w = start;
    while w < pc && w < code.len() {
        let op = LuauOpcode::from_u8(insn_op(code[w]));
        w += if op.has_aux() { 2 } else { 1 };
    }
    w != pc
}

/// Does a CONDITIONAL jump in the body `[body, exit)` land past `exit`?
/// Returns its pc.
///
/// Then `exit` is not the join of an `if` statement but one arm of a value
/// expression: `(A or B) and x or ""` compiles to the same links, a body that
/// computes `x` and `JUMPIF`s over the `""` load at `exit` (RIVALS `Utility`
/// TimeFormat2 pc 116-126). Lifted as `if A or B then <x> end` the `""` arm
/// and the join are lost (the function's return collapsed to `return ""`).
///
/// A jump landing exactly ON `exit` is refused too when the body ends in an
/// else-skip (`exit` starts an `else` arm): it is an `and` into that arm,
/// `if (A or B) and C then <body> else <exit..>`, which a nested
/// `if C then .. end` inside the body cannot express (v9 `lv_0907`
/// CameraScript OnCameraMovementModeChange pc 84-118: the
/// `arg1 == Classic.Name` test at pc 92 vanished).
///
/// A last-word JUMP that leaves the enclosing loop (`loop_end`) is a `break`,
/// not an else-skip (BloxFruits JuiceBar getMyNPC: `elseif a.id == id then
/// found = b break end` closing an `if not q or (G and G(b))` body).
fn body_value_branch(
    code: &[u32],
    body: usize,
    exit: usize,
    loop_end: Option<usize>,
) -> Option<usize> {
    let n = code.len();
    let mut skip_target: Option<i64> = None;
    let has_else = exit > body && exit <= n && {
        let last = exit - 1;
        let op = LuauOpcode::from_u8(insn_op(code[last]));
        let t = last as i64 + insn_d(code[last]) as i64 + 1;
        // A one-word JUMP is the only way an arm's last word can be an
        // else-skip; an AUX word at `exit - 1` decodes as garbage here, so it
        // must also not be the second word of an AUX-carrying instruction.
        let is_break = std::env::var_os("LUAU_NO_VALUE_BRANCH_BREAK").is_none()
            && loop_end.map_or(false, |le| t >= le as i64);
        let is_skip = op == LuauOpcode::Jump
            && t > exit as i64
            && !is_break
            && !aux_word_at(code, body, last);
        if is_skip {
            skip_target = Some(t);
        }
        is_skip
    };
    let mut w = body;
    while w < exit && w < n {
        let op = LuauOpcode::from_u8(insn_op(code[w]));
        let size = if op.has_aux() { 2 } else { 1 };
        if is_cond_jump_op(op) {
            let t = w as i64 + insn_d(code[w]) as i64 + 1;
            // A nested `if` in the then-body whose false edge the compiler
            // threaded straight to the merge (the else-skip's own target) is
            // statement control flow, not a value arm.
            if skip_target == Some(t) {
                w += size;
                continue;
            }
            if t > exit as i64 || (has_else && t == exit as i64) {
                return Some(w);
            }
        }
        w += size;
    }
    None
}

/// Does the body `[body, exit)` MOVE a table it built (NEWTABLE / DUPTABLE)
/// into a register whose merge [`table_move_blocked`] keeps parked? Returns
/// the pc of that MOVE.
///
/// That park exists for OR-guarded arms lifted the old, flat way, where a
/// later phi path recovers the guard; it does not run once the `or` is folded,
/// so the table would be lost outright (BloxFruits `ImageUtil` getAssetSprite
/// pc 222-233: `if k2 == a or k2 == b then sel = {k, v2}` became an empty arm
/// and a `sel` declared but never assigned). Such a chain is left to the old
/// path.
fn blocked_table_move(code: &[u32], body: usize, exit: usize) -> Option<usize> {
    let n = code.len();
    let mut last_table_write: Vec<usize> = Vec::new();
    let mut w = body;
    while w < exit && w < n {
        let op = LuauOpcode::from_u8(insn_op(code[w]));
        let size = if op.has_aux() { 2 } else { 1 };
        let a = insn_a(code[w]) as usize;
        if op == LuauOpcode::Move {
            let b = insn_b(code[w]) as usize;
            if last_table_write.contains(&b) && table_move_blocked(code, w, a) {
                // p7_w18: a MOVE into a register that is dead at the exit (a
                // call argument: `for _, f in ipairs({..})`) carries no value
                // across the join, so there is nothing for the old park to
                // recover and the chain can fold. Kill-switch:
                // LUAU_NO_ORLINK_DEAD_MOVE.
                let dead_at_exit = std::env::var_os("LUAU_NO_ORLINK_DEAD_MOVE").is_none()
                    && !reg_maybe_live_ex(code, exit, a, true);
                if !dead_at_exit {
                    return Some(w);
                }
            }
        }
        let writes = insn_writes_regs(code, w);
        last_table_write.retain(|r| !writes.contains(r));
        if matches!(op, LuauOpcode::NewTable | LuauOpcode::DupTable) {
            last_table_write.push(a);
        }
        w += size;
    }
    None
}

/// Fold the remaining links of `if A or B .. then` into one condition.
///
/// `first_fire` is the condition under which the jump at the head of the
/// chain FIRES (jumps to the body at `target`). On a match of
/// [`or_link_shape`] each segment's operand computation is lifted and its jump
/// turned into a term: a link that fires to the body contributes its fire
/// condition, the last link (which skips the body) its fall-through
/// condition. Returns the condition under which the body runs and the exit
/// pc; the caller then lifts the body `[target, exit)` exactly like an
/// ordinary inline `if`.
///
/// A segment must lift to no statement, or to one `local n = v` where `n` is
/// what its link tests (it is folded back into the term, keeping the operand
/// short-circuited). Anything else returns None with the register file and
/// the local tracker restored, and the caller lifts the old way. On success
/// both are restored too: the operands exist only on the paths that reached
/// their link, so nothing after the construct may read them.
#[allow(clippy::too_many_arguments)]
fn fold_or_link_condition(
    ctx: &mut DecompileContext,
    proto: &Proto,
    proto_index: usize,
    depth: usize,
    regs: &mut Vec<RegVal>,
    locals: &mut LocalTracker,
    in_loop: bool,
    first_fire: &Expr,
    jump_next: usize,
    target: usize,
    end: usize,
) -> Option<(Expr, usize)> {
    if std::env::var("LUAU_NO_OR_LINK").is_ok() {
        return None;
    }
    let code = &proto.code;
    let (segs, exit) = or_link_shape(code, jump_next, target, end)?;
    if std::env::var("LUAU_OR_LINK_DUMP").is_ok() {
        eprintln!(
            "FOLD_SHAPE jn={} t={} end={} segs={:?} exit={:?} le={:?}",
            jump_next, target, end, segs, exit, ctx.current_loop_end
        );
    }
    if ctx.current_loop_end.map_or(false, |le| exit >= le) {
        if std::env::var("LUAU_OR_LINK_DUMP").is_ok() {
            eprintln!("FOLD_GUARD_LOOP_END exit={:?} le={:?}", exit, ctx.current_loop_end);
        }
        return None;
    }
    let trace = std::env::var("LUAU_OR_LINK_TRACE").is_ok();
    if let Some(w) = bound_join_write(ctx, code, regs, target, exit) {
        if trace {
            eprintln!(
                "ORLINK\t{}\trefused\tbody={}\texit={}\tbound_join_write_pc={}",
                super::current_dce_proto(),
                target,
                exit,
                w
            );
        }
        return None;
    }
    if let Some(w) = body_value_branch(code, target, exit, ctx.current_loop_end) {
        if trace {
            eprintln!(
                "ORLINK	{}	refused	body={}	exit={}	value_branch_pc={}",
                super::current_dce_proto(),
                target,
                exit,
                w
            );
        }
        return None;
    }
    if let Some(w) = blocked_table_move(code, target, exit) {
        if trace {
            eprintln!(
                "ORLINK	{}	refused	body={}	exit={}	blocked_table_move_pc={}",
                super::current_dce_proto(),
                target,
                exit,
                w
            );
        }
        return None;
    }
    if let Some(w) = parked_alias_hazard(code, regs, target, exit) {
        if trace {
            eprintln!(
                "ORLINK	{}	refused	body={}	exit={}	parked_alias_move_pc={}",
                super::current_dce_proto(),
                target,
                exit,
                w
            );
        }
        return None;
    }
    // The segment lifts are speculative: their operands are folded into the
    // condition, and nothing they named or pinned may leak into the body lift.
    let ctx_pre = ctx.clone();
    let regs_pre = regs.clone();
    let locals_pre = locals.clone();
    let last = segs.len() - 1;
    // Each link's term and whether it fires to the body (an `or` term) or
    // skips it (an `and` term, see `or_link_shape`); combined right to left.
    let mut terms: Vec<(Expr, bool)> = Vec::with_capacity(segs.len());
    // p7_w18: for a link whose falsy jump lands on a LATER link's start (the
    // `B` of `A or (B and C) or D`), the index of that link.
    let mut skips: Vec<Option<usize>> = Vec::with_capacity(segs.len());
    for (i, &(s, jpc)) in segs.iter().enumerate() {
        let mut seg = Vec::new();
        lift_instruction_range(
            ctx,
            proto,
            proto_index,
            depth + 1,
            s,
            jpc,
            regs,
            locals,
            &mut seg,
            in_loop,
        );
        let fall = super::extract_branch_condition(ctx, proto, jpc, regs);
        let jt = (jpc as i64 + insn_d(code[jpc]) as i64 + 1) as usize;
        let to_body = i != last && jt == target;
        let skip_to = if i != last && jt != target && jt != exit {
            segs.iter().position(|&(s0, _)| s0 == jt).filter(|&k| k > i)
        } else {
            None
        };
        let mut term = if to_body {
            super::negate_condition(&fall)
        } else {
            fall
        };
        let ok = match seg.as_slice() {
            [] => true,
            [Stat::Local { names, values }] if names.len() == 1 && values.len() == 1 => {
                let name = &names[0];
                let holds = cond_jump_reads(code, jpc)
                    .iter()
                    .filter(
                        |&&r| matches!(regs.get(r), Some(RegVal::Expr(Expr::Name(n))) if n == name),
                    )
                    .count();
                if holds == 1 && !expr_references_name(&values[0], name) {
                    super::replace_name_in_expr(&mut term, name, &values[0]);
                    !expr_references_name(&term, name)
                } else if holds == 0 && std::env::var_os("LUAU_NO_ORLINK_INNER_LOCAL").is_none() {
                    // `local G = require(m)` read once inside the test
                    // (`if G.GetQueue`): the call result exists only for this
                    // operand (JuiceBar getMyNPC `require(game.G).GetQueue`).
                    fold_link_locals(code, regs, &seg, &mut term, jpc)
                } else {
                    false
                }
            }
            // p7_w18: `inst.config.Flag` when one register carries the whole
            // chain (`Rate2 = Rate2.config; Rate2 = Rate2.Flag`, the entry
            // value being the tested `inst`): fold it into the link's term.
            chain if std::env::var_os("LUAU_NO_ORLINK_SELF_FIELD").is_none()
                && self_field_chain(chain).is_some() =>
            {
                let Some((name, composed)) = self_field_chain(chain) else {
                    return None;
                };
                let holds = cond_jump_reads(code, jpc)
                    .iter()
                    .filter(
                        |&&r| matches!(regs.get(r), Some(RegVal::Expr(Expr::Name(n))) if *n == name),
                    )
                    .count();
                if holds == 1 {
                    super::replace_name_in_expr(&mut term, &name, &composed);
                    true
                } else {
                    false
                }
            }
            many if many.len() > 1 && std::env::var_os("LUAU_NO_ORLINK_INNER_LOCAL").is_none() => {
                fold_link_locals(code, regs, many, &mut term, jpc)
            }
            _ => false,
        };
        if !ok {
            *ctx = ctx_pre;
            *regs = regs_pre;
            *locals = locals_pre;
            if trace {
                eprintln!("ORLINK\tseg stmts={:?}\tterm={:?}", seg, term);
                eprintln!(
                    "ORLINK\t{}\trefused\tbody={}\texit={}\tseg={}..{}",
                    super::current_dce_proto(),
                    target,
                    exit,
                    s,
                    jpc
                );
            }
            return None;
        }
        terms.push((simplify_expr(&term), to_body));
        skips.push(skip_to);
    }
    if std::env::var("LUAU_OR_LINK_DUMP").is_ok() {
        for (i, (t, b)) in terms.iter().enumerate() {
            eprintln!("TERMS[{}] to_body={} {:?}", i, b, t);
        }
    }
    let n_terms = terms.len();
    if skips.iter().any(|k| k.is_some()) {
        // `A or (B and C) or D`: compose with the skip links. Refused (state
        // restored) for any shape the composition does not model.
        let cond = compose_skip_chain(&terms, &skips).map(|rest| Expr::BinOp {
            left: Box::new(first_fire.clone()),
            op: BinOp::Or,
            right: Box::new(rest),
        });
        *ctx = ctx_pre;
        *regs = regs_pre;
        *locals = locals_pre;
        if trace {
            eprintln!(
                "ORLINK\t{}\tskipfold\tbody={}\texit={}\tlinks={}\tok={}",
                super::current_dce_proto(),
                target,
                exit,
                n_terms,
                cond.is_some()
            );
        }
        return cond.map(|c| (c, exit));
    }
    if terms.iter().take(n_terms - 1).all(|(_, b)| *b) {
        // A plain `or` chain: keep the left-nested shape it always had.
        let cond = terms
            .into_iter()
            .fold(first_fire.clone(), |acc, (t, _)| Expr::BinOp {
                left: Box::new(acc),
                op: BinOp::Or,
                right: Box::new(t),
            });
        *ctx = ctx_pre;
        *regs = regs_pre;
        *locals = locals_pre;
        if trace {
            eprintln!(
                "ORLINK	{}	fold	body={}	exit={}	links={}",
                super::current_dce_proto(),
                target,
                exit,
                n_terms
            );
        }
        return Some((cond, exit));
    }
    let mut rest: Option<Expr> = None;
    for (term, to_body) in terms.into_iter().rev() {
        rest = Some(match rest {
            None => term,
            Some(r) => Expr::BinOp {
                left: Box::new(term),
                op: if to_body { BinOp::Or } else { BinOp::And },
                right: Box::new(r),
            },
        });
    }
    let cond = Expr::BinOp {
        left: Box::new(first_fire.clone()),
        op: BinOp::Or,
        right: Box::new(rest?),
    };
    *ctx = ctx_pre;
    *regs = regs_pre;
    *locals = locals_pre;
    if trace {
        eprintln!(
            "ORLINK\t{}\tfold\tbody={}\texit={}\tlinks={}",
            super::current_dce_proto(),
            target,
            exit,
            segs.len()
        );
    }
    Some((cond, exit))
}

/// Fold a segment that lifted to a chain of `local n = v` statements back
/// into its link `term`, innermost last: each local must be read exactly once,
/// by the next local's value (or by `term` for the last), and the host must
/// evaluate nothing else that calls (so substituting cannot reorder side
/// effects). A local still held in a register must be dead on both edges of
/// the link's jump. Leaves `term` unchanged and returns false on a refusal.
fn fold_link_locals(
    code: &[u32],
    regs: &[RegVal],
    seg: &[Stat],
    term: &mut Expr,
    jpc: usize,
) -> bool {
    let mut host = term.clone();
    let mut held_values: Vec<(String, Expr)> = Vec::new();
    for st in seg {
        match st {
            Stat::Local { names, values } if names.len() == 1 && values.len() == 1 => {
                held_values.push((names[0].clone(), values[0].clone()));
            }
            _ => return false,
        }
    }
    // Substitute front to back; the host of local i is the value of local
    // i + 1 (which then carries it on) or `term` for the last.
    let n = held_values.len();
    let mut values: Vec<Expr> = held_values.iter().map(|(_, v)| v.clone()).collect();
    for i in 0..n {
        let (name, _) = &held_values[i];
        let value = values[i].clone();
        if expr_references_name(&value, name) {
            return false;
        }
        // Later locals may not read it either.
        if values
            .iter()
            .skip(i + 2)
            .any(|v| expr_references_name(v, name))
        {
            return false;
        }
        let target_expr: &mut Expr = if i + 1 == n {
            &mut host
        } else {
            &mut values[i + 1]
        };
        if super::count_name_reads_in_expr(target_expr, name) != 1 {
            return false;
        }
        if super::expr_contains_call(&value) && !host_calls_only_at_top(target_expr, name) {
            return false;
        }
        let held = regs
            .iter()
            .any(|v| matches!(v, RegVal::Expr(Expr::Name(x)) if x == name));
        if held && !local_reg_dead_after_jump(code, regs, name, jpc) {
            return false;
        }
        super::replace_name_in_expr(target_expr, name, &value);
        if expr_references_name(target_expr, name) {
            return false;
        }
    }
    *term = host;
    true
}

/// With `name` blanked out, does `host` call nothing except (possibly) at its
/// top level, a call whose callee and arguments are call-free?
fn host_calls_only_at_top(host: &Expr, name: &str) -> bool {
    let mut blank = host.clone();
    super::replace_name_in_expr(&mut blank, name, &Expr::Nil);
    match &blank {
        Expr::Call { func, args } => {
            !super::expr_contains_call(func) && !args.iter().any(super::expr_contains_call)
        }
        Expr::MethodCall { object, args, .. } => {
            !super::expr_contains_call(object) && !args.iter().any(super::expr_contains_call)
        }
        other => !super::expr_contains_call(other),
    }
}

/// Is every register holding the local `name` dead on both edges of the
/// conditional jump at `jpc` (the fall-through and the fire target)?
fn local_reg_dead_after_jump(code: &[u32], regs: &[RegVal], name: &str, jpc: usize) -> bool {
    let op = LuauOpcode::from_u8(insn_op(code[jpc]));
    let next = jpc + if op.has_aux() { 2 } else { 1 };
    let fire = (jpc as i64 + insn_d(code[jpc]) as i64 + 1) as usize;
    let held: Vec<usize> = regs
        .iter()
        .enumerate()
        .filter(|(_, v)| matches!(v, RegVal::Expr(Expr::Name(n)) if n == name))
        .map(|(r, _)| r)
        .collect();
    !held.is_empty()
        && held.iter().all(|&r| {
            !reg_maybe_live_ex(code, next, r, true) && !reg_maybe_live_ex(code, fire, r, true)
        })
}

/// `a and <value> or c` over computed values compiles to
///
/// ```text
///     JUMPIF*  cond -> ELSE        ; cond false: take the `or` arm
///     <THEN: computes Rx>
///     JUMPIF   Rx   -> JOIN        ; Rx truthy: keep it, skip the `or` arm
/// ELSE: <pure arithmetic into Rx>  ; reached from the cond jump AND from the
///                                  ; fall-through when Rx was falsy
/// JOIN:
/// ```
///
/// The `then` arm ends in a conditional jump PAST the arm (`target`), which the
/// arm lift discards, so the `or` arm ran unconditionally after the `if`.
/// Returns `JOIN` when the shape matches, so the caller can lift the `then` arm
/// as `[then_start, JOIN)` (its own `JUMPIF` then becomes an inline
/// `if not Rx then <ELSE> end`) with ELSE also as the plain else arm. ELSE is
/// duplicated in the output, so it must be straight-line, call-free arithmetic
/// that nothing else jumps into.
fn cond_else_skip_join(
    code: &[u32],
    then_start: usize,
    target: usize,
    end: usize,
) -> Option<usize> {
    if std::env::var("LUAU_NO_COND_ELSE_SKIP").is_ok() {
        return None;
    }
    if target <= then_start + 1 || target > code.len() {
        return None;
    }
    let last_pc = target - 1;
    let last = code[last_pc];
    let lop = LuauOpcode::from_u8(insn_op(last));
    if !matches!(lop, LuauOpcode::JumpIf | LuauOpcode::JumpIfNot) {
        return None;
    }
    let join = (last_pc as i32 + insn_d(last) as i32 + 1) as usize;
    if join <= target || join > end || join > code.len() {
        return None;
    }
    // The tested register must be computed by the arm itself.
    let reg = insn_a(last) as usize;
    let mut computed = false;
    let mut pc = then_start;
    while pc < last_pc {
        let op = LuauOpcode::from_u8(insn_op(code[pc]));
        if is_control_flow_op(op) {
            return None;
        }
        if insn_a(code[pc]) as usize == reg {
            computed = true;
        }
        pc += if op.has_aux() { 2 } else { 1 };
    }
    if !computed {
        return None;
    }
    // ELSE: call-free arithmetic and loads only.
    let mut pc = target;
    let mut has_arith = false;
    while pc < join {
        let op = LuauOpcode::from_u8(insn_op(code[pc]));
        match op {
            LuauOpcode::Add
            | LuauOpcode::Sub
            | LuauOpcode::Mul
            | LuauOpcode::Div
            | LuauOpcode::Pow
            | LuauOpcode::AddK
            | LuauOpcode::SubK
            | LuauOpcode::MulK
            | LuauOpcode::DivK
            | LuauOpcode::PowK
            | LuauOpcode::SubRK
            | LuauOpcode::DivRK => {
                has_arith = true;
            }
            LuauOpcode::LoadN | LuauOpcode::LoadK | LuauOpcode::LoadB | LuauOpcode::Move => {}
            _ => return None,
        }
        pc += if op.has_aux() { 2 } else { 1 };
    }
    if !has_arith {
        return None;
    }
    // Nothing may jump into the middle of ELSE.
    let mut pc = 0usize;
    while pc < code.len() {
        let op = LuauOpcode::from_u8(insn_op(code[pc]));
        if is_control_flow_op(op) {
            let t = match op {
                LuauOpcode::JumpX => pc as i64 + insn_e(code[pc]) as i64 + 1,
                _ => pc as i64 + insn_d(code[pc]) as i64 + 1,
            };
            if t > target as i64 && t < join as i64 {
                return None;
            }
        }
        pc += if op.has_aux() { 2 } else { 1 };
    }
    Some(join)
}

fn detect_else_skip(
    code: &[u32],
    then_start: usize,
    target: usize,
    end: usize,
    exit_ctx: Option<(&Proto, usize, bool)>,
) -> (usize, Option<(usize, usize)>) {
    if target <= then_start || target > code.len() {
        return (target, None);
    }
    let last_pc = target - 1;
    if last_pc < then_start {
        return (target, None);
    }
    let last = code[last_pc];
    let lop = LuauOpcode::from_u8(insn_op(last));
    let jump_target = match lop {
        LuauOpcode::Jump => (last_pc as i32 + insn_d(last) as i32 + 1) as usize,
        LuauOpcode::JumpX => (last_pc as i32 + insn_e(last) + 1) as usize,
        _ => return (target, None),
    };
    let ok = jump_target > target && jump_target <= end;
    // S1 (guard_to_shared_exit): an else-skip whose destination is where this
    // range exits to is a jump to the range end; the else arm runs to `end`.
    // See `oor_guard::else_skip_exit_alias`. Non-loop only (`exit_ctx`).
    let exit_alias = !ok
        && jump_target > target
        && exit_ctx.map_or(false, |(proto, pc, in_loop)| {
            oor_guard::else_skip_exit_alias(
                code,
                proto,
                pc,
                then_start,
                target,
                end,
                last_pc,
                jump_target,
                in_loop,
            )
        });
    if exit_alias {
        return (last_pc, Some((target, end)));
    }
    // Threaded join (in loops too): the compiler sent the then-arm straight
    // to the ENCLOSING join because the instruction at `end` is that
    // enclosing arm's own `JUMP -> jump_target`. The else arm [target, end)
    // falls off its end into the same jump, so the diamond closes at `end`.
    // Without this the then-arm's jump is minted as `continue` and skips the
    // latch (`if v == 31 then n += 1 else n -= 1 end; i += 1` hung).
    if !ok && jump_target > end && threaded_join_else(code, target, end, jump_target) {
        if std::env::var("LUAU_ELSE_TRACE").is_ok() {
            eprintln!(
                "ELSE_SKIP threaded then=[{},{}) else=[{},{}) join={}",
                then_start, last_pc, target, end, jump_target
            );
        }
        return (last_pc, Some((target, end)));
    }
    if std::env::var("LUAU_ELSE_TRACE").is_ok() {
        eprintln!(
            "ELSE_SKIP then_start={} target={} end={} last_pc={} jump_target={} -> {}",
            then_start,
            target,
            end,
            last_pc,
            jump_target,
            if ok { "ELSE" } else { "reject" }
        );
    }
    if ok {
        (last_pc, Some((target, jump_target)))
    } else {
        (target, None)
    }
}

/// Is `[target, end)` an else arm whose fall-off reaches `code[end]`, an
/// unconditional `JUMP` to `join`? Only then do the then-arm's `JUMP join`
/// and the else arm meet at `end`. Kill switch `LUAU_NO_THREADED_ELSE`.
fn threaded_join_else(code: &[u32], target: usize, end: usize, join: usize) -> bool {
    if std::env::var_os("LUAU_NO_THREADED_ELSE").is_some() || target >= end || end >= code.len() {
        return false;
    }
    if LuauOpcode::from_u8(insn_op(code[end])) != LuauOpcode::Jump {
        return false;
    }
    if (end as i64 + insn_d(code[end]) as i64 + 1) != join as i64 {
        return false;
    }
    // The else arm must be straight-line up to `end`: its last instruction
    // must not leave (RETURN/JUMP/JUMPBACK) and nothing inside it may jump
    // outside [target, end].
    let mut pc = target;
    let mut last = target;
    while pc < end {
        let op = LuauOpcode::from_u8(insn_op(code[pc]));
        if is_control_flow_op(op) {
            let t = match op {
                LuauOpcode::JumpX => pc as i64 + insn_e(code[pc]) as i64 + 1,
                _ => pc as i64 + insn_d(code[pc]) as i64 + 1,
            };
            if t < target as i64 || t > end as i64 {
                return false;
            }
        }
        last = pc;
        pc += if op.has_aux() { 2 } else { 1 };
    }
    if pc != end {
        return false;
    }
    let lop = LuauOpcode::from_u8(insn_op(code[last]));
    !matches!(
        lop,
        LuauOpcode::Return | LuauOpcode::Jump | LuauOpcode::JumpBack | LuauOpcode::JumpX
    )
}

/// Does any branch or jump in this proto target `want`?
///
/// Used to tell a genuinely dead tail from one the walk merely stopped short
/// of: an instruction something jumps TO is reachable regardless of the path
/// that was just abandoned.
pub(super) fn pc_is_branch_target(code: &[u32], want: usize) -> bool {
    let mut pc = 0usize;
    while pc < code.len() {
        let op = LuauOpcode::from_u8(insn_op(code[pc]));
        if is_control_flow_op(op) {
            let t = match op {
                LuauOpcode::JumpX => pc as i64 + insn_e(code[pc]) as i64 + 1,
                _ => pc as i64 + insn_d(code[pc]) as i64 + 1,
            };
            if t == want as i64 {
                return true;
            }
        }
        pc += if op.has_aux() { 2 } else { 1 };
    }
    false
}

/// Does control resuming at `resume_pc` leave the loop?
///
/// A `while true` loop is lifted block by block, and a block the structurer
/// left out of the loop body (a loop-exit `return`) is lifted AFTER the loop.
/// When a guard `if c then continue end` is followed by such a block, control
/// reaching it exits the loop, and the loop body must end in a `break` there
/// rather than run on into its latch. Refuses unless every body block at or
/// past `resume_pc` is a bare back edge, so no real body code can be shadowed
/// by the `break`.
pub(super) fn fallthrough_leaves_loop(
    body: Option<&[(usize, usize)]>,
    code: &[u32],
    resume_pc: usize,
) -> bool {
    let Some(body) = body else { return false };
    if body.iter().any(|&(s, e)| s <= resume_pc && resume_pc < e) {
        return false;
    }
    body.iter()
        .filter(|&&(s, _)| s >= resume_pc)
        .all(|&(s, e)| {
            e == s + 1
                && s < code.len()
                && matches!(
                    LuauOpcode::from_u8(insn_op(code[s])),
                    LuauOpcode::JumpBack | LuauOpcode::ForNLoop | LuauOpcode::ForGLoop
                )
        })
}

/// Emit the out-of-range in-loop guard `if <condition> then continue|break end`.
/// A `continue` whose fall-through leaves the loop is followed by a `break`.
#[allow(clippy::too_many_arguments)]
pub(super) fn push_oor_loop_guard(
    stmts: &mut Vec<Stat>,
    condition: Expr,
    code: &[u32],
    next_pc: usize,
    end: usize,
    target: usize,
    loop_end: Option<usize>,
    loop_body: Option<&[(usize, usize)]>,
    emitted: Option<EmittedLoop>,
) {
    let jump_pc = next_pc.saturating_sub(1);
    let is_continue = forward_target_is_continue(code, jump_pc, target, loop_end, emitted)
        && !lands_on_loop_exit_pad(code, jump_pc, target, loop_body);
    stmts.push(Stat::If {
        condition,
        then_body: vec![if is_continue {
            Stat::Continue
        } else {
            Stat::Break
        }],
        elseif_clauses: vec![],
        else_body: None,
    });
    if is_continue && next_pc == end && fallthrough_leaves_loop(loop_body, code, next_pc) {
        stmts.push(Stat::Break);
    }
}

/// In-loop out-of-range conditional at `cond_pc`'s successor `jump_pc`: when the
/// conditional skips exactly one instruction (`target == jump_pc + 1`) and that
/// instruction is a forward `JUMP`, the shape is `if <not taken> then
/// continue|break end`. Returns `Some(is_continue)`.
pub(super) fn lone_exit_jump_after(
    code: &[u32],
    jump_pc: usize,
    target: usize,
    loop_end: Option<usize>,
    emitted: Option<EmittedLoop>,
) -> Option<bool> {
    if jump_pc >= code.len() || target != jump_pc + 1 {
        return None;
    }
    let jt = match LuauOpcode::from_u8(insn_op(code[jump_pc])) {
        LuauOpcode::Jump => (jump_pc as i64 + insn_d(code[jump_pc]) as i64 + 1) as usize,
        LuauOpcode::JumpX => (jump_pc as i64 + insn_e(code[jump_pc]) as i64 + 1) as usize,
        _ => return None,
    };
    if jt <= target {
        return None;
    }
    // Only the INNERMOST enclosing loop's own latch is a `continue`. A target
    // past that latch (even an outer loop's latch, which is where an inner
    // loop's exit lands when it is the last statement of the outer body) is a
    // `break`. A mid-body forward skip is neither: leave it alone.
    // A jump to the latch of the innermost EMITTED loop is a `continue` even
    // when collapsed raw loops sit between (they are not in the output).
    // A loop that prints its condition recompute as trailing body statements
    // must not gain a `continue` from the latch rule: the jump would skip the
    // recompute. Such a loop keeps the pre-latch-fix reading (`jt < loop_end`).
    let keeps_recompute = emitted.map_or(false, |e| e.trailing_recompute);
    let before_latch_rule = loop_end.map_or(false, |le| jt < le);
    if is_emitted_latch(code, jump_pc, jt, emitted.and_then(|e| e.latch)) {
        return Some(if keeps_recompute {
            before_latch_rule
        } else {
            true
        });
    }
    match own_latch(code, jump_pc) {
        Some(latch) if jt == latch => Some(if keeps_recompute {
            before_latch_rule
        } else {
            true
        }),
        Some(latch) if jt < latch => None,
        Some(_) => Some(false),
        None => {
            if loop_end.map_or(false, |le| jt < le) {
                None
            } else {
                Some(false)
            }
        }
    }
}

/// Does `[start, end)` hold a call? A loop header that recomputes its condition
/// through a call (`Ended()`, `task.wait()`, `IsFocused()`) prints that call as
/// a trailing body statement; pure loads fold into the condition expression and
/// leave nothing for a `continue` to skip.
pub(super) fn range_has_call(code: &[u32], start: usize, end: usize) -> bool {
    let mut pc = start;
    while pc < end.min(code.len()) {
        let op = LuauOpcode::from_u8(insn_op(code[pc]));
        if matches!(op, LuauOpcode::Call | LuauOpcode::NameCall) {
            return true;
        }
        pc += 1 + op.has_aux() as usize;
    }
    false
}

fn is_back_edge_op(op: LuauOpcode) -> bool {
    matches!(
        op,
        LuauOpcode::ForNLoop | LuauOpcode::ForGLoop | LuauOpcode::JumpBack
    )
}

/// The pc of the back-edge instruction (FORNLOOP, FORGLOOP or JUMPBACK) of the
/// innermost loop that encloses `pc`: the first back-edge after `pc` whose
/// target (the loop head) is at or before `pc`. For FORGLOOP this is the pc of
/// the op itself, not its aux word.
pub(super) fn own_latch(code: &[u32], pc: usize) -> Option<usize> {
    if pc >= code.len() {
        return None;
    }
    // Walk instruction by instruction: an AUX word can carry any low byte, so
    // reading it as an opcode would invent a back edge.
    let mut l = pc + 1 + LuauOpcode::from_u8(insn_op(code[pc])).has_aux() as usize;
    while l < code.len() {
        let op = LuauOpcode::from_u8(insn_op(code[l]));
        if is_back_edge_op(op) {
            let head = l as i64 + insn_d(code[l]) as i64 + 1;
            if head <= pc as i64 {
                return Some(l);
            }
        }
        l += 1 + op.has_aux() as usize;
    }
    None
}

/// Is `jt` the back-edge op of the innermost EMITTED loop (`emitted`) and does
/// that loop enclose a jump at `pc`? The raw loops between `pc` and it were
/// collapsed or peeled, so such a jump is a `continue` of the emitted loop.
pub(super) fn is_emitted_latch(code: &[u32], pc: usize, jt: usize, emitted: Option<usize>) -> bool {
    emitted == Some(jt)
        && jt > pc
        && jt < code.len()
        && is_back_edge_op(LuauOpcode::from_u8(insn_op(code[jt])))
        && jt as i64 + insn_d(code[jt]) as i64 + 1 <= pc as i64
}

/// Is `reg` read at or after `from` before the first instruction that
/// overwrites it, scanning in pc order (call results and the NAMECALL self slot
/// count as overwrites)? Linear, so it ignores branches: a miss only means the
/// register is rewritten on the straight-line path first.
pub(super) fn reg_read_before_overwrite(code: &[u32], from: usize, reg: usize) -> bool {
    let mut pc = from;
    while pc < code.len() {
        let insn = code[pc];
        let op = LuauOpcode::from_u8(insn_op(insn));
        if insn_reads_reg(code, pc, reg) {
            return true;
        }
        let a = insn_a(insn) as usize;
        let c = insn_c(insn) as usize;
        let overwrites = match op {
            LuauOpcode::Call => reg >= a && (c == 0 || reg + 1 < a + c),
            LuauOpcode::NameCall => reg == a || reg == a + 1,
            _ => a == reg && insn_defines_reg_a(op),
        };
        if overwrites {
            return false;
        }
        pc += 1 + op.has_aux() as usize;
    }
    false
}

/// Kill switch for the in-loop mid-body forward-skip lift and the loop-exit-pad
/// `break` reading that goes with it. Set `LUAU_NO_MIDBODY_LIFT` to restore the
/// previous behaviour.
pub(super) fn midbody_lift_enabled() -> bool {
    std::env::var("LUAU_NO_MIDBODY_LIFT").is_err()
}

/// Does a forward jump from `pc` to `target` land on a loop-exit landing pad?
/// The pad is code between the loop body's last body block and its latch that
/// the structurer left OUT of the body (it is lifted after the loop). Its pc is
/// inside the loop's pc span, so the `jt < loop_end` reading called the jump a
/// `continue`; it leaves the loop, so it is a `break`.
pub(super) fn lands_on_loop_exit_pad(
    code: &[u32],
    pc: usize,
    target: usize,
    loop_body: Option<&[(usize, usize)]>,
) -> bool {
    midbody_lift_enabled()
        && loop_body.is_some_and(|body| {
            !body.is_empty()
                && !body.iter().any(|&(s, e)| s <= target && target < e)
                && own_latch(code, pc) != Some(target)
        })
}

/// Does a forward jump from `pc` to `jt` inside a loop read as `continue`?
/// True when `jt` is the latch of the innermost enclosing loop. A back-edge
/// target that is NOT that latch (an outer loop's) is a `break`. Otherwise the
/// older `jt < loop_end` reading applies.
pub(super) fn forward_target_is_continue(
    code: &[u32],
    pc: usize,
    jt: usize,
    loop_end: Option<usize>,
    emitted: Option<EmittedLoop>,
) -> bool {
    let keeps_recompute = emitted.map_or(false, |e| e.trailing_recompute);
    if own_latch(code, pc) == Some(jt)
        || is_emitted_latch(code, pc, jt, emitted.and_then(|e| e.latch))
    {
        return !keeps_recompute || loop_end.map_or(false, |le| jt < le);
    }
    if jt < code.len() && is_back_edge_op(LuauOpcode::from_u8(insn_op(code[jt]))) {
        return false;
    }
    loop_end.map_or(false, |le| jt < le)
}

/// Is `op` a control-flow instruction (any branch, jump, loop header or return)?
pub(super) fn is_control_flow_op(op: LuauOpcode) -> bool {
    matches!(
        op,
        LuauOpcode::Jump
            | LuauOpcode::JumpBack
            | LuauOpcode::JumpX
            | LuauOpcode::JumpIf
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
            | LuauOpcode::ForNPrep
            | LuauOpcode::ForNLoop
            | LuauOpcode::ForGPrep
            | LuauOpcode::ForGPrepINext
            | LuauOpcode::ForGPrepNext
            | LuauOpcode::ForGLoop
            | LuauOpcode::Return
    )
}

/// Is register `a` a live local that an earlier closure captured BY REFERENCE?
///
/// Luau's register allocator may not reuse a REF-captured slot for a *different*
/// local before a CLOSEUPVALS on it, so every write to such a register between
/// the CAPTURE and that CLOSEUPVALS is by construction an assignment to the SAME
/// variable — never the declaration of a new one. Without this the classic
/// forward-declaration shape
///
/// ```luau
/// local isOdd
/// local function isEven(n) ... isOdd(n - 1) ... end   -- CAPTURE REF R0
/// function isOdd(n) ... end                           -- DUPCLOSURE R0
/// ```
///
/// re-derives R0's name through the uniquing allocator, gets `isOdd3`, and
/// declares a second binding — leaving `isEven`'s upvalue pointing at the
/// still-nil original.
///
/// Only a properly remapped `CAPTURE` counts. The structural fallback used
/// elsewhere for shuffled Roblox bytecode merely *guesses*, and a misfire must
/// not be escalated into silently dropping a binding.
pub(super) fn reg_is_open_ref_capture(code: &[u32], upto_pc: usize, a: usize) -> bool {
    let mut open = false;
    let mut i = 0usize;
    let end = upto_pc.min(code.len());
    while i < end {
        let insn = code[i];
        let op = LuauOpcode::from_u8(insn_op(insn));
        match op {
            // CAPTURE A B: A is the capture kind (1 == LCL_REF), B the register.
            LuauOpcode::Capture => {
                if insn_a(insn) == 1 && insn_b(insn) as usize == a {
                    open = true;
                }
            }
            // CLOSEUPVALS A closes every upvalue at or above register A, which
            // is exactly where Luau is free to rebind the slot.
            LuauOpcode::CloseUpvals => {
                if (insn_a(insn) as usize) <= a {
                    open = false;
                }
            }
            _ => {}
        }
        i += if op.has_aux() { 2 } else { 1 };
    }
    open
}

/// Will `reg`, as written by the instruction at `pc`, be captured BY REFERENCE
/// before anything else rewrites or releases it?
///
/// Such a value is observed through the closure's upvalue, so it has no
/// register-file reader the lazy inliner can see: parking it (a leaf-leaf
/// `BinOp` such as `ADDK R8 R9 + K` looks inlinable) drops the write and the
/// closure reads a never-assigned local (HugePartyUtil `isOver = now + 90`).
/// The scan is linear and stops at the next write of `reg`, a `CLOSEUPVALS`
/// that releases it, or a `RETURN`.
///
/// Only a capture that some forward jump SKIPS counts (the first capture sits
/// in a conditional arm): that is where the parked value is lost at the join.
/// When every path reaches the capture, the existing flush-at-capture logic
/// already materialises the value at its first use.
pub(super) fn reg_ref_captured_ahead(code: &[u32], pc: usize, reg: usize) -> bool {
    let first = LuauOpcode::from_u8(insn_op(code[pc]));
    let mut i = pc + if first.has_aux() { 2 } else { 1 };
    let mut furthest_jump = 0usize;
    while i < code.len() {
        let insn = code[i];
        let op = LuauOpcode::from_u8(insn_op(insn));
        match op {
            LuauOpcode::Capture => {
                if insn_a(insn) == 1 && insn_b(insn) as usize == reg {
                    return furthest_jump > i;
                }
            }
            LuauOpcode::CloseUpvals if (insn_a(insn) as usize) <= reg => return false,
            LuauOpcode::Return => return false,
            _ => {
                if insn_writes_regs(code, i).contains(&reg) {
                    return false;
                }
                if is_control_flow_op(op) {
                    let target = i as i64 + 1 + ((insn >> 16) as u16 as i16) as i64;
                    if target > i as i64 {
                        furthest_jump = furthest_jump.max(target as usize);
                    }
                }
            }
        }
        i += if op.has_aux() { 2 } else { 1 };
    }
    false
}

/// Forward-looking twin of [`reg_is_open_ref_capture`]: the pc of the first
/// `CLOSEUPVALS` at or after `from_pc` whose A operand closes `reg`
/// (`A <= reg`), or `code.len()` when the capture stays open to the end of
/// the proto.
///
/// That pc is exactly where Luau is again free to rebind the slot; up to it,
/// every write to `reg` is by construction an assignment to the SAME captured
/// variable, never the declaration of a new one.
fn ref_capture_close_pc(code: &[u32], from_pc: usize, reg: usize) -> usize {
    let mut i = from_pc;
    while i < code.len() {
        let insn = code[i];
        let op = LuauOpcode::from_u8(insn_op(insn));
        if op == LuauOpcode::CloseUpvals && (insn_a(insn) as usize) <= reg {
            return i;
        }
        i += if op.has_aux() { 2 } else { 1 };
    }
    code.len()
}

/// p11_w29 kill-switch: `LUAU_NO_P11W29_ALIAS_PIN` restores the old behaviour
/// (a pinned write may assign through a read-only upvalue alias).
pub(super) fn p11_w29_alias_pin_enabled() -> bool {
    std::env::var_os("LUAU_NO_P11W29_ALIAS_PIN").is_none()
}

/// p11_w29: the pinned register currently holds a READ-ONLY alias of an
/// upvalue (a plain GETUPVAL park, `record_alias_name`), the alias name is the
/// binding the write would target, and this proto never stores that upvalue
/// back (no SETUPVAL of it anywhere). Assigning to the alias name would then
/// write the upvalue itself, which the bytecode never does.
///
/// Measured shape (v9 FacialAnimationStreaming onAnimatorAdded, pc70-75, the
/// inlined `clearConnection`):
///
/// ```text
///   GETUPVAL R4 U3          ; R4 = connections   (R4 pinned for the and-chain join)
///   GETTABLEKS R5 R0 "UserId"
///   GETTABLE R3 R4[R5]
///   LOADNIL  R4             ; a NEW value in the scratch slot
///   SETTABLE R3[R2] R4      ; connections[uid][name] = nil
/// ```
///
/// The pin gate saw `regs[R4] == Name("tbl") == current_name(R4)` and emitted
/// `tbl = nil` (the module-level connection registry overwritten with nil),
/// then indexed nil with `tbl[self.UserId][...] = tbl`. Two distinct slots
/// (the upvalue and the scratch register) were collapsed into one name.
/// Returning "not consumed" lets the caller park the value in the register,
/// so the SETTABLE reads `nil` and the upvalue is left untouched.
fn pinned_alias_write_would_clobber_upvalue(
    ctx: &DecompileContext,
    locals: &LocalTracker,
    a: usize,
    bound: &str,
) -> bool {
    if !p11_w29_alias_pin_enabled() {
        return false;
    }
    let Some((upval, alias, _)) = locals.alias_upval_of(a) else {
        return false;
    };
    if alias != bound {
        return false;
    }
    let Some(proto) = ctx.current_proto_index.and_then(|pi| ctx.chunk.protos.get(pi)) else {
        return false;
    };
    proto_never_setupvals(&proto.code, upval)
}

/// A write to a register the premateralizer PINNED must be EMITTED as an
/// assignment to the pinned binding — the pin's whole contract is that the
/// register's value is observable through another route (a post-join read, a
/// closure's upvalue, a loop back-edge), so a register-file-only park is
/// annihilated before that observer sees it (`merge_regs` collapses
/// disagreeing parks to `Unknown`; the inline paths hard-restore the
/// snapshot).
///
/// `store_complex` and the MOVE handler already honor the pin. This helper
/// gives the DIRECT-PARK handlers (GETUPVAL / LOADNIL / GETGLOBAL — writers
/// that never route through `store_complex`) the same path. Measured shape
/// (538_RingPulse child "OnUpdate"): six nil-seeded locals, both diamond arms
/// filling them purely via GETUPVAL — every arm write was parked, annihilated
/// at the join, and the post-join reads minted six permanently-nil names.
///
/// Returns `true` when it consumed the write. Gates:
///  * the register is pinned AT THIS PC — outside a pin span, parking is the
///    correct, deliberate inlining behavior;
///  * the register currently holds its own bound local (`regs` name ==
///    tracker name) — a pin whose seed never materialized has no binding to
///    assign to, and a stale alias must not become an assignment target;
///  * a self-assign (`n = n`) emits nothing but still counts as consumed, so
///    the caller does not re-park an alias over the binding.
/// The write to `reg` at `pc` is a scratch value for the SETTABLEKS/SETTABLE
/// immediately after it (the instruction after `pc`, skipping an AUX word),
/// and the pinned binding's name is still held by another register (the
/// object alias). Then the write must PARK in `regs[reg]`: reassigning the
/// pinned name would clobber the object itself (sakura incubator: `R5` pinned
/// to the Attachment, `LOADK R5 "ChargeGlow"` then `SETTABLEKS R2 Name R5`
/// became `proximityPrompt2 = "ChargeGlow"` and the field write vanished).
/// `reg` counts in either slot: as the value (A) or as the object (B) — the
/// latter is the PointLight build, where parking lets the SETTABLEKS
/// materialize the constructor as a fresh local instead of reassigning the
/// attachment's name.
pub(super) fn pinned_write_is_settable_value(
    code: &[u32],
    pc: usize,
    reg: usize,
    regs: &[RegVal],
    name: &str,
) -> bool {
    // The first instruction after `pc` (skipping an AUX word) that reads or
    // writes `reg` must be the SETTABLEKS — a value load for the field
    // (GETTABLEKS/LOADK into a scratch reg) may sit between the CALL and
    // the store, but nothing may touch `reg` itself first.
    let mut next = pc + 1;
    if code
        .get(pc)
        .is_some_and(|&w| LuauOpcode::from_u8(insn_op(w)).has_aux())
    {
        next += 1;
    }
    let mut i = next;
    let w = loop {
        let Some(&w) = code.get(i) else { return false };
        let op = LuauOpcode::from_u8(insn_op(w));
        if insn_reads_reg(code, i, reg) || insn_writes_regs(code, i).contains(&reg) {
            break w;
        }
        i += if op.has_aux() { 2 } else { 1 };
    };
    let op = LuauOpcode::from_u8(insn_op(w));
    if !matches!(
        op,
        LuauOpcode::SetTableKS | LuauOpcode::SetTable | LuauOpcode::SetTableN
    ) || (insn_a(w) as usize != reg && insn_b(w) as usize != reg)
    {
        return false;
    }
    regs.iter().enumerate().any(|(o, r)| {
        o != reg && matches!(r, RegVal::Expr(Expr::Name(n)) if n == name)
    })
}

/// Is the first instruction ahead of `pc` that touches `reg` (straight-line,
/// stopping at any jump) one that both reads and overwrites it — a
/// NAMECALL/CALL/GETTABLEKS consuming the value as its receiver? Then the
/// value never needs an assignment of its own before the chain.
fn pinned_write_chain_receiver(code: &[u32], pc: usize, reg: usize) -> bool {
    let mut next = pc + 1;
    if code
        .get(pc)
        .is_some_and(|&w| LuauOpcode::from_u8(insn_op(w)).has_aux())
    {
        next += 1;
    }
    let mut i = next;
    loop {
        let Some(&w) = code.get(i) else { return false };
        let op = LuauOpcode::from_u8(insn_op(w));
        if op == LuauOpcode::Jump || is_cond_jump_op(op) || op == LuauOpcode::Return {
            return false;
        }
        if insn_reads_reg(code, i, reg) || insn_writes_regs(code, i).contains(&reg) {
            // Only a call consumes the write directly; a GETTABLEKS first
            // touch is handled by store_complex once the alias is recorded.
            return insn_reads_reg(code, i, reg)
                && insn_writes_regs(code, i).contains(&reg)
                && matches!(
                    op,
                    LuauOpcode::NameCall | LuauOpcode::Call | LuauOpcode::CallFb
                );
        }
        i += if op.has_aux() { 2 } else { 1 };
    }
}

fn pinned_write_consumed(
    ctx: &DecompileContext,
    code: &[u32],
    regs: &mut [RegVal],
    locals: &LocalTracker,
    stmts: &mut Vec<Stat>,
    a: usize,
    pc: usize,
    value: Expr,
) -> bool {
    if !ctx.is_pinned_reg(a as u8, pc) {
        return false;
    }
    // The pinned identity is an upvalue ALIAS and this write gives the register
    // a value of its own that no SETUPVAL stores back: assigning to the pinned
    // name would assign to the upvalue.
    if locals.alias_retire_pending(a) {
        return false;
    }
    let bound = match regs.get(a) {
        Some(RegVal::Expr(Expr::Name(n))) if locals.current_name(a) == Some(n.as_str()) => {
            n.clone()
        }
        // A CALL's callee overwrote regs[a] (GETTABLEKS parked the field
        // expression), so the register no longer holds its own name — but
        // the tracker binding is still the pinned identity, and a value
        // consumed by the SETTABLEKS right after must park, not reassign.
        _ => match locals.current_name(a) {
            Some(n)
                if pinned_write_is_settable_value(code, pc, a, regs, n) =>
            {
                regs[a] = RegVal::Expr(value);
                return true;
            }
            other => {
                let _ = other;
                return false;
            }
        },
    };
    // A value consumed by the SETTABLEKS right after never needs the
    // assignment at all (in either slot), so it parks even when the pinned
    // name aliases an upvalue — the clobber veto below is for values read
    // later through the pinned name.
    if pinned_write_is_settable_value(code, pc, a, regs, &bound) {
        regs[a] = RegVal::Expr(value);
        return true;
    }
    if pinned_alias_write_would_clobber_upvalue(ctx, locals, a, &bound) {
        return false;
    }
    // A generic `vN` binding is NOT a safe assignment target. Those names are
    // minted per-register (`reg_expr`'s v{idx} family) with no chunk-wide
    // uniqueness, `free_var_decls` folds every same-named orphan into ONE
    // chunk-top `local vN`, and the artifact-cleanup passes deliberately
    // treat `v\d+` locals as disposable (C10j drops, literal propagation).
    // Routing real dataflow through such a name conflates unrelated
    // variables: on 551_Shop the seed "v16" collided with an upvalue and two
    // other protos' mints, a cleanup pass const-propagated a stale `0` into
    // the new reads, and the output gained `(0):TweenPosition(...)` — a
    // compile failure. Falling through keeps the old alias-park behavior for
    // exactly the generic-named minority.
    // A parameter's `argN` is declared in the signature: a real, unique
    // binding, not a minted placeholder (BeeTypeStatsBox pushRowDef
    // `else arg3 = Offset`, GETUPVAL into the parameter's register).
    let is_param_binding = locals.is_param(a) && std::env::var_os("LUAU_NO_PARAM_PIN").is_none();
    if is_generic_placeholder(&bound) && !is_param_binding {
        return false;
    }
    if matches!(&value, Expr::Name(s) if *s == bound) {
        return true;
    }
    // A write whose value is consumed immediately as a chain receiver
    // (NAMECALL/CALL/GETTABLEKS on the same register, straight-line ahead)
    // needs no assignment of its own: the overwriting instruction reads the
    // register through `regs`, and emitting `pinned = value` first would make
    // the receiver read back as the pinned name instead of the value
    // (MusicController `_UpdateSoundGroups`: GETUPVAL into pinned R5 then
    // `Utility2:GetSetting(..)` emitted `Volume = Utility2` and the call
    // parked, so the else arm lost the call entirely). Park the value and let
    // the chain consume it; the CALL's own pinned write then assigns.
    if std::env::var_os("LUAU_NO_CHAIN_PARK").is_none() && pinned_write_chain_receiver(code, pc, a) {
        if std::env::var_os("LUAU_CHAIN_PARK_TRACE").is_some() {
            eprintln!("CHAINPARK pc={pc} a={a} bound={bound} value={value:?}");
        }
        regs[a] = RegVal::Expr(value);
        return true;
    }
    stmts.push(Stat::Assign {
        targets: vec![Expr::Name(bound.clone())],
        values: vec![value],
    });
    regs[a] = RegVal::Expr(Expr::Name(bound));
    true
}

/// Inline lift of `r = c and f(..) or nil`:
/// `JUMPIFNOT c -> L; ..; CALL Rr .. 1; JUMPIF Rr -> L+1; L: LOADNIL Rr`.
///
/// The arm defines `r` (its old value is dead on both edges), so it starts a
/// fresh binding. The generic inline-if path lifts the arm as a block-scoped
/// `local`, then lets the LOADNIL park nil over the register, so the join reads
/// a name nothing assigns. Returns the pc to resume at (the LOADNIL, which the
/// caller's LOADNIL handler then skips) once the selection has been emitted.
#[allow(clippy::too_many_arguments)]
fn lift_nil_tail_call_select(
    ctx: &mut DecompileContext,
    proto: &Proto,
    proto_index: usize,
    depth: usize,
    regs: &mut Vec<RegVal>,
    locals: &mut LocalTracker,
    stmts: &mut Vec<Stat>,
    in_loop: bool,
    branch_pc: usize,
    jump_next: usize,
    target: usize,
    guard: &Expr,
) -> Option<usize> {
    if !super::nil_tail_gate::enabled(proto) {
        return None;
    }
    let code = &proto.code;
    let r = nil_tail_call_arm_reg(code, jump_next - 1, branch_pc, target)?;
    if r >= regs.len()
        || !locals.is_non_param(r)
        || !super::nil_tail_gate::register_value_is_replaceable(&regs[r])
    {
        return None;
    }
    let regs_snapshot = regs.clone();
    locals.forget_binding(r);
    regs[r] = RegVal::Unknown;
    let mut then_stmts = Vec::new();
    // The arm ends with the `JUMPIF Rr` that skips the LOADNIL; it is the
    // selection itself, not arm code.
    lift_instruction_range(
        ctx,
        proto,
        proto_index,
        depth + 1,
        jump_next,
        target - 1,
        regs,
        locals,
        &mut then_stmts,
        in_loop,
    );
    let bound = match (&regs[r], then_stmts.last()) {
        (RegVal::Expr(Expr::Name(n)), Some(Stat::Local { names, values }))
            if names.len() == 1 && names[0] == *n && values.len() == 1 =>
        {
            Some((n.clone(), values[0].clone()))
        }
        _ => None,
    };
    *regs = regs_snapshot;
    let Some((name, value)) = bound else {
        // Unrecognised arm: emit it as the plain guarded block and let the
        // LOADNIL handler run as before.
        stmts.push(Stat::If {
            condition: guard.clone(),
            then_body: then_stmts,
            elseif_clauses: vec![],
            else_body: None,
        });
        return Some(target);
    };
    if then_stmts.len() == 1 {
        let selected = Expr::BinOp {
            left: Box::new(Expr::BinOp {
                left: Box::new(guard.clone()),
                op: BinOp::And,
                right: Box::new(value),
            }),
            op: BinOp::Or,
            right: Box::new(Expr::Nil),
        };
        stmts.push(Stat::Local {
            names: vec![name.clone()],
            values: vec![selected],
        });
    } else {
        // The arm needs statements of its own (materialised argument calls):
        // keep them in a real if/else over one declaration.
        let last = then_stmts.len() - 1;
        then_stmts[last] = Stat::Assign {
            targets: vec![Expr::Name(name.clone())],
            values: vec![value],
        };
        stmts.push(Stat::Local {
            names: vec![name.clone()],
            values: Vec::new(),
        });
        stmts.push(Stat::If {
            condition: guard.clone(),
            then_body: then_stmts,
            elseif_clauses: vec![],
            else_body: Some(vec![Stat::Assign {
                targets: vec![Expr::Name(name.clone())],
                values: vec![Expr::Nil],
            }]),
        });
    }
    regs[r] = RegVal::Expr(Expr::Name(name));
    ctx.default_merged_loads.insert((proto_index, target));
    super::nil_tail_gate::note_fired(proto);
    Some(target)
}

/// Restore the pre-branch register view after an arm, optionally KEEPING values
/// the arm defined into slots that were dead before it.
///
/// Rotation 120 printed the loss: `MERGE renderPoint@49 reg=7 before=Unknown
/// self=Unknown other=Unknown` for a register whose arm did `LOADNIL R7`. The
/// blanket `*regs = regs_snapshot` exists so arm writes cannot corrupt the
/// fall-through view, which is right for a register that path still relies on
/// and wrong for a slot that held NOTHING before the branch.
///
/// MEASURED (rotations 121-122), ADOPTED:
///     clean 1,125 -> 1,128   defects 17 -> 14
///     FIXES 22_NewClickToMove, 53_PathDisplay, 85_Badges - exactly the three
///           `UNK_CALL_CLEAR` orphans diagnosed in r117/r118. NO new findings.
///     42 files changed; ifs lost 0, loops lost 0, no code removed anywhere.
///
/// CONSTANTS ARE EXCLUDED, and that exclusion is load-bearing. Keeping them let
/// `collapse_constant_ifs` fold a guard away: with constants in,
/// `21_ClickToMove` lost its entire auto-jump guard, `doAutoJump()` included,
/// twice (534 -> 528 calls, 348 -> 344 ifs). Keeping nils ALONE was separately
/// measured byte-neutral, so constants contribute nothing to the fix and all of
/// the damage.
///
/// `LUAU_ARM_KEEP_TRACE` prints every value kept.
/// Does any NEWCLOSURE/DUPCLOSURE in `code[from..to]` capture register `reg`
/// by reference (CAPTURE type 1, B == reg)?
fn arm_ref_captures(code: &[u32], from: usize, to: usize, reg: usize) -> bool {
    let mut pc = from;
    while pc < to && pc < code.len() {
        let op = LuauOpcode::from_u8((code[pc] & 0xFF) as u8);
        if matches!(op, LuauOpcode::NewClosure | LuauOpcode::DupClosure) {
            let mut cap_pc = pc + 1;
            while cap_pc < to && cap_pc < code.len() {
                let cap = code[cap_pc];
                if LuauOpcode::from_u8((cap & 0xFF) as u8) != LuauOpcode::Capture {
                    break;
                }
                if insn_a(cap) == 1 && insn_b(cap) as usize == reg {
                    return true;
                }
                cap_pc += 1;
            }
        }
        pc += if op.has_aux() { 2 } else { 1 };
    }
    false
}

fn restore_regs_keeping_dead_defs(
    regs: &mut Vec<RegVal>,
    snapshot: &[RegVal],
    pc: usize,
    code: &[u32],
    join: usize,
) {
    let trace = std::env::var("LUAU_ARM_KEEP_TRACE").is_ok();
    // A register nothing reads after the join has no use for the arm's value,
    // and that value holds on the arm's path only: kept, a later
    // materialisation printed it after the `if` (Slayers2 Ranked_Rules
    // `local RepeatWindow = v122 + 1` after a loop, 1 Nov 2026).
    let keep_dead = std::env::var_os("LUAU_ARM_KEEP_DEAD").is_some();
    let arm = std::mem::take(regs);
    regs.extend_from_slice(snapshot);
    // A register that held a plain constant (e.g. `nil` from LOADNIL) before
    // the guard but was bound to a live local by a ref-capture inside the
    // arm (`emit_local_or_assign` in the NEWCLOSURE handler) keeps that
    // name: the arm's `local vN = <value>` is function-scoped in Luau, and
    // while the upvalue is open the allocator cannot rebind the slot, so
    // post-guard reads must use the name, not the stale constant (folded
    // `if not nil` and dropped the outer guard, DungeonQuest CaseScript
    // `frameCamera`). Only when the arm itself ref-captures the register.
    for (i, slot) in regs.iter_mut().enumerate() {
        let snap_is_const = matches!(snapshot.get(i), Some(RegVal::Expr(e))
            if matches!(e, Expr::Nil | Expr::Bool(_) | Expr::Number(_) | Expr::String(_)));
        if !snap_is_const {
            continue;
        }
        let Some(RegVal::Expr(Expr::Name(_))) = arm.get(i) else {
            continue;
        };
        if !arm_ref_captures(code, pc, join, i) {
            continue;
        }
        if let Some(v @ RegVal::Expr(_)) = arm.get(i) {
            if trace {
                let t = format!("{:?}", v);
                eprintln!(
                    "ARMKEEP	{}	pc={}	reg={}	value={}",
                    crate::decompiler::lifter::current_dce_proto(),
                    pc,
                    i,
                    &t[..t.len().min(70)]
                );
            }
            *slot = v.clone();
        }
    }
    for (i, slot) in regs.iter_mut().enumerate() {
        if !matches!(slot, RegVal::Unknown) {
            continue;
        }
        // NO CONSTANTS. A kept constant is what lets `collapse_constant_ifs`
        // fold a guard away: rotation 122 traced `21_ClickToMove` keeping
        // `Nil` into `Step@449` reg 2 and `Number(2.0)` into `?@674` reg 8,
        // and that file lost its whole auto-jump guard. Keeping nils ALONE was
        // separately measured byte-neutral (rotation 121), so constants
        // contribute nothing to the fix and everything to the damage.
        if let Some(v @ RegVal::Expr(e)) = arm.get(i) {
            if matches!(
                e,
                Expr::Nil | Expr::Bool(_) | Expr::Number(_) | Expr::String(_)
            ) {
                continue;
            }
            if !keep_dead && reg_dead_from(code, join, i) {
                continue;
            }
            if trace {
                let t = format!("{:?}", e);
                eprintln!(
                    "ARMKEEP	{}	pc={}	reg={}	value={}",
                    crate::decompiler::lifter::current_dce_proto(),
                    pc,
                    i,
                    &t[..t.len().min(70)]
                );
            }
            *slot = v.clone();
        }
    }
}

/// Bind an arm's final value for a premateralized MERGE-SEED register to the
/// seed name.
///
/// `premateralize_branch_escapes_split` seeds `local Seed` before a diamond and
/// pins the merge register to `Seed` across the arms so BOTH arms write it and
/// the post-join read is defined. When an arm carries an INTERNAL short-circuit
/// on that register (`x = f(a) or f(b)`), the pin is deliberately WITHHELD for
/// that arm (see mod.rs `DO NOT PIN ACROSS A NESTED SHORT-CIRCUIT`): pinning
/// during the operand lifts would collapse the `or` chain and drop operands.
/// But withholding the pin lets the arm's FINAL collapsed write MINT A FRESH
/// local (`local Text6 = .. or ..`) instead of assigning the seed, so the seed
/// is never written and the merge reads it undefined. The sibling arm is lost
/// too: the fresh mint poisons `current_names[reg]` (not snapshotted per-arm),
/// so its `pinned_write_consumed` name-match guard fails and its write is parked
/// and annihilated. Measured on `rc_0047 setTile` R6:
///
///     local Text4                       -- seed, never assigned
///     if arg2 then
///         local Text6 = RARITY_COLOR[..] or Color3.new(1,1,1)   -- dropped
///     end                               -- else `Text4 = color` GONE
///     TextColor34.TextColor3 = Text4    -- undefined
///
/// This runs AFTER an arm is fully lifted — the `or` chain has already collapsed
/// cleanly (recognize_or_and_chain ran with the pin withheld, so its operand
/// folds were not sabotaged), so the arm's final value is known and correct. It
/// routes that value through the seed binding:
///  * Case A — the arm's LAST statement is `local Fresh = <value>` and the
///    register now holds `Fresh`: rewrite it to `Seed = <value>`.
///  * Case B — the arm parked its final value as a bare bound name with no
///    statement (a MOVE / GETUPVAL inlined into the register file): append
///    `Seed = <name>` — exactly what the withheld pin would have emitted.
///
/// Also repairs `current_names[reg]` to the seed via `record_name`, which un-
/// poisons the sibling arm's pin guard so it binds the seed on its own.
///
/// Gated to premat merge seeds ONLY: the register must have entered the branch
/// bound to a non-generic named local that is PINNED somewhere in the construct
/// span. Only `premateralize_*` pins registers, and inside a branch diamond a
/// pinned register is a merge seed — an ordinary carried local is never pinned,
/// so never matches. An arm that already bound the seed leaves it in the
/// register and is skipped, so a correctly-lifted diamond is byte-identical.
pub(super) fn bind_arm_merge_seeds(
    ctx: &DecompileContext,
    regs: &mut [RegVal],
    locals: &mut LocalTracker,
    arm_stmts: &mut Vec<Stat>,
    regs_snapshot: &[RegVal],
    construct_start: usize,
    construct_end: usize,
) {
    let nregs = regs.len().min(regs_snapshot.len());
    let trace = std::env::var_os("LUAU_ARM_TRACE").is_some();
    for reg in 0..nregs {
        if trace {
            eprintln!(
                "ARMCALL reg={} cs={} ce={} snapshot={:?}",
                reg, construct_start, construct_end, regs_snapshot[reg]
            );
        }
        // The seed name the register carried INTO the branch.
        let seed = match &regs_snapshot[reg] {
            RegVal::Expr(Expr::Name(n)) => n.clone(),
            _ => continue,
        };
        if is_generic_placeholder(&seed) {
            continue;
        }
        // The seed is only the NAME of an upvalue this register was a read-only
        // alias of, and the arm gave the register a value of its own with no
        // SETUPVAL: writing it back to the seed would assign to the upvalue.
        if locals.retired_alias_of(reg) == Some(seed.as_str()) {
            continue;
        }
        // Only a premateralized merge seed is pinned inside the construct span.
        let is_merge_seed =
            (construct_start..construct_end).any(|pc| ctx.is_pinned_reg(reg as u8, pc));
        if trace {
            eprintln!(
                "ARMSEED reg={} seed={} is_merge_seed={} snapshot={:?}",
                reg, seed, is_merge_seed, regs_snapshot[reg]
            );
        }
        if !is_merge_seed {
            continue;
        }
        // What the arm actually left in the register.
        let arm_final = match &regs[reg] {
            RegVal::Expr(Expr::Name(n)) => n.clone(),
            _ => continue,
        };
        if trace {
            let last = arm_stmts.last().map(|s| match s {
                Stat::Local { names, .. } => format!("Local({:?})", names),
                Stat::Assign { targets, .. } => format!("Assign({:?})", targets),
                _ => "other".to_string(),
            });
            eprintln!(
                "ARMFINAL reg={} seed={} arm_final={:?} last={:?} cs={} ce={}",
                reg, seed, arm_final, last, construct_start, construct_end
            );
        }
        if arm_final == seed {
            // Arm already bound the seed: nothing to do.
            continue;
        }
        // Case A: the arm's last statement declares `arm_final` as a fresh local
        // holding its final value. Rebind that value onto the seed. The value
        // must NOT read `arm_final` (a self-referential `local x = x + 1` would
        // become an undefined read once the declaration is gone).
        let case_a = matches!(
            arm_stmts.last(),
            Some(Stat::Local { names, values })
                if names.len() == 1
                    && values.len() == 1
                    && names[0] == arm_final
                    && !expr_references_name(&values[0], &arm_final)
        );
        if trace {
            eprintln!(
                "ARMCASE reg={} seed={} arm_final={:?} case_a={}",
                reg, seed, arm_final, case_a
            );
        }
        if case_a {
            if let Some(Stat::Local { values, .. }) = arm_stmts.last() {
                let value = values[0].clone();
                *arm_stmts.last_mut().unwrap() = Stat::Assign {
                    targets: vec![Expr::Name(seed.clone())],
                    values: vec![value],
                };
                regs[reg] = RegVal::Expr(Expr::Name(seed.clone()));
                locals.record_name(reg, &seed);
                if trace {
                    eprintln!("ARMREBOUND seed={} new_last={:?}", seed, arm_stmts.last());
                }
            }
            continue;
        }
        // Case B: the arm parked its final value as a bare bound name with no
        // emitted statement. Emit the assignment the withheld pin would have.
        // `is_bound_name` confirms the name is a live local/alias — a pure,
        // side-effect-free reference safe to assign to the seed here (still
        // inside the arm's own scope).
        if locals.is_bound_name(&arm_final) {
            arm_stmts.push(Stat::Assign {
                targets: vec![Expr::Name(seed.clone())],
                values: vec![Expr::Name(arm_final.clone())],
            });
            regs[reg] = RegVal::Expr(Expr::Name(seed.clone()));
            locals.record_name(reg, &seed);
        }
    }
}

/// Does this opcode define (write) register R(A)?
///
/// Used by `table_needs_binding` to stop scanning once the constructor's
/// register has been reused for an unrelated value. Written as an EXCLUSION
/// list so an unrecognised or Roblox-extension opcode counts as a definition:
/// stopping the scan early under-counts reads, which is the safe direction —
/// it keeps the historical park-the-literal behaviour.
pub(super) fn insn_defines_reg_a(op: LuauOpcode) -> bool {
    !matches!(
        op,
        LuauOpcode::Nop
            | LuauOpcode::Break
            | LuauOpcode::Coverage
            // A is a value being READ out of, not written into.
            | LuauOpcode::SetGlobal
            | LuauOpcode::SetUpval
            | LuauOpcode::SetTable
            | LuauOpcode::SetTableKS
            | LuauOpcode::SetTableN
            // A is the table / range base, not a fresh definition.
            | LuauOpcode::SetList
            | LuauOpcode::CloseUpvals
            | LuauOpcode::Return
            // A is a tested register.
            | LuauOpcode::Jump
            | LuauOpcode::JumpBack
            | LuauOpcode::JumpX
            | LuauOpcode::JumpIf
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
            // A is a capture kind / builtin id / param count.
            | LuauOpcode::Capture
            | LuauOpcode::FastCall
            | LuauOpcode::FastCall1
            | LuauOpcode::FastCall2
            | LuauOpcode::FastCall2K
            | LuauOpcode::FastCall3
            | LuauOpcode::PrepVarargs
    )
}

/// How far ahead `table_needs_binding` will look for a later use.
/// Bounded so a proto with many table constructors stays linear-ish; a use
/// beyond this keeps the historical park-the-literal behaviour. 1024 was too
/// short: a module's top-level table is stored into its export early and
/// captured by a closure 1,000+ instructions later, and the two uses never
/// met. The scan ends at the first redefinition of the register, so temps
/// still stop almost at once.
const TABLE_USE_SCAN_LIMIT: usize = 8192;

/// Should the table created at `pc` in register `a` be materialised as a real
/// `local NAME = {}` binding instead of being parked as a pending literal?
///
/// A parked table is handed out as a fresh CLONE at every read (`reg_expr`),
/// which is correct only while the whole constructor is one straight-line run.
/// The moment the table is filled or read on the far side of a branch — the
/// `local t = {} ; for i = 1, n do t[i] = ... end ; print(#t)` shape — cloning
/// silently forks it: the loop body mutates a throwaway copy and the read after
/// the loop sees an undeclared name. Binding it first keeps one identity.
///
/// Cloning also forks the table when it is simply READ twice in straight-line
/// code — `local names = {...} ; table.sort(names) ; table.concat(names, ",")`
/// compiles to `MOVE Rarg, Rtable` twice with no branch anywhere between the
/// constructor and either read. Each read would materialise an independent
/// literal, so `table.sort` sorts a throwaway and `table.concat` reads a
/// different one. Two or more reads therefore force a binding regardless of
/// branches.
///
/// Returns false for straight-line constructors read at most once, so
/// one-shot literals like `print(#{1, 2, 3})` and `table.concat({}, ",")`
/// still inline exactly as before.
pub(in crate::decompiler::lifter) fn table_needs_binding(
    code: &[u32],
    pc: usize,
    a: usize,
) -> bool {
    if pc >= code.len() {
        return false;
    }
    let start_op = LuauOpcode::from_u8(insn_op(code[pc]));
    let mut i = pc + if start_op.has_aux() { 2 } else { 1 };
    let scan_end = code.len().min(pc + TABLE_USE_SCAN_LIMIT);
    let mut crossed_branch = false;
    let mut reads = 0usize;
    let mut captured = false;
    while i < scan_end {
        let insn = code[i];
        let op = LuauOpcode::from_u8(insn_op(insn));
        let ia = insn_a(insn) as usize;
        let ib = insn_b(insn) as usize;
        if is_control_flow_op(op) {
            crossed_branch = true;
            // RETURN is classed as control flow but is also a hand-out of
            // the table when its value range covers `a`.
            if matches!(op, LuauOpcode::Return) && a >= ia && (ib == 0 || a + 1 < ia + ib) {
                reads += 1;
                if reads >= 2 {
                    return true;
                }
            }
        } else {
            // A multret SETLIST (`{ 1, 2, f() }`) splices ALL of the call's
            // results into the array part. There is no statement form that
            // reproduces that against a bound name — `t[21] = f()` truncates to
            // one value — so such a table must stay a pending literal and be
            // emitted as a constructor, whatever its read count.
            if matches!(op, LuauOpcode::SetList) && ia == a && insn_c(insn) == 0 {
                return false;
            }
            // A read hands the table's value to another register or consumer.
            // The constructor's own fill run (SETLIST with A == a, SETTABLE*
            // with B == a) is deliberately NOT counted here — it builds the
            // literal rather than aliasing it.
            let reads_table = matches!(
                op,
                LuauOpcode::GetTable
                    | LuauOpcode::GetTableKS
                    | LuauOpcode::GetTableN
                    | LuauOpcode::NameCall
                    | LuauOpcode::Length
                    | LuauOpcode::Move
            ) && ib == a;
            // The table ESCAPING counts as a use too: stored as a value into
            // another table (SETTABLE* A == a, B != a), captured by a closure,
            // or returned. Each is a hand-out of the one object, so a second
            // use of any kind must see the same binding rather than a fresh
            // constructor.
            let escapes = match op {
                LuauOpcode::SetTable | LuauOpcode::SetTableKS | LuauOpcode::SetTableN => {
                    ia == a && ib != a
                }
                // SETUPVAL / SETGLOBAL read R(A) and store it: the table is
                // handed out under another name. Not counting them cloned the
                // literal at each store (p4_w5, jsdotlua SchedulerProfiling:
                // `table.insert({}, log) ; buffer = {} ; log = {}` for ONE
                // NEWTABLE filled once and stored into two upvalues).
                LuauOpcode::SetUpval | LuauOpcode::SetGlobal => {
                    ia == a && std::env::var_os("LUAU_NO_TABLE_STORE_USE").is_none()
                }
                // CAPTURE A=kind (0 val, 1 ref, 2 upval) B=register or, for
                // kind 2, an UPVALUE INDEX that is not a register at all.
                // Closures capturing the table share one materialised binding
                // (the first capture declares it), so only the FIRST capture
                // is a use that can meet another kind of use.
                LuauOpcode::Capture => {
                    let first = ia != 2 && ib == a && !captured;
                    captured |= ia != 2 && ib == a;
                    first
                }
                _ => false,
            };
            // A store with A == B == a is the self reference `t.__index = t`.
            // Folding it into the pending constructor snapshots an EMPTY clone
            // of the literal (`__index = {}`), so that shape always needs a
            // binding.
            if matches!(
                op,
                LuauOpcode::SetTableKS | LuauOpcode::SetTableN | LuauOpcode::SetTable
            ) && ia == a
                && ib == a
            {
                return true;
            }
            if reads_table || escapes {
                reads += 1;
                if reads >= 2 {
                    return true;
                }
            }
            if crossed_branch {
                let touches = match op {
                    // R(A) is the table being filled.
                    LuauOpcode::SetList => ia == a,
                    // R(B) is the table being indexed, read or copied out.
                    LuauOpcode::SetTable
                    | LuauOpcode::SetTableKS
                    | LuauOpcode::SetTableN
                    | LuauOpcode::GetTable
                    | LuauOpcode::GetTableKS
                    | LuauOpcode::GetTableN
                    | LuauOpcode::NameCall
                    | LuauOpcode::Length
                    | LuauOpcode::Move => ib == a,
                    _ => false,
                };
                if touches {
                    return true;
                }
            }
            // The register now holds an unrelated value; every later mention of
            // it refers to a different object, so stop counting.
            if ia == a && insn_defines_reg_a(op) {
                return false;
            }
        }
        i += if op.has_aux() { 2 } else { 1 };
    }
    false
}

/// Is the pending table in register `reg` still UNCONSUMED when the MOVE at
/// `move_pc` copies it out?
///
/// Walks from the table's constructor (the last NEWTABLE / DUPTABLE with
/// A == `reg` before `move_pc`) up to the MOVE and accepts only the
/// constructor's own fill run: SETTABLE* with B == `reg` storing some OTHER
/// register, and SETLIST into `reg` from registers above it. Anything else
/// that mentions `reg` -- the table stored as a value, passed to a call,
/// captured, returned, concatenated, method-called, field-read, copied, or the
/// slot overwritten -- means the literal has already been handed out once, so
/// materialising it again at the MOVE (`bound = {..}`) would mint a SECOND
/// object where the bytecode has one. Those cases return false and keep the
/// historical park. A constructor that is not found (the table arrived through
/// another route) also returns false.
fn pending_table_unconsumed(code: &[u32], move_pc: usize, reg: usize) -> bool {
    let end = move_pc.min(code.len());
    let mut ctor: Option<usize> = None;
    let mut i = 0usize;
    while i < end {
        let insn = code[i];
        let op = LuauOpcode::from_u8(insn_op(insn));
        if matches!(op, LuauOpcode::NewTable | LuauOpcode::DupTable) && insn_a(insn) as usize == reg
        {
            ctor = Some(i);
        }
        i += if op.has_aux() { 2 } else { 1 };
    }
    let Some(ctor_pc) = ctor else {
        return false;
    };
    let ctor_op = LuauOpcode::from_u8(insn_op(code[ctor_pc]));
    let mut i = ctor_pc + if ctor_op.has_aux() { 2 } else { 1 };
    while i < end {
        let insn = code[i];
        let op = LuauOpcode::from_u8(insn_op(insn));
        let a = insn_a(insn) as usize;
        let b = insn_b(insn) as usize;
        let c = insn_c(insn) as usize;
        if is_control_flow_op(op) {
            return false;
        }
        let consumed = match op {
            // The fill run itself: R(B) is the table, R(A) the stored value.
            LuauOpcode::SetTableKS | LuauOpcode::SetTableN => a == reg,
            LuauOpcode::SetTable => a == reg || c == reg,
            // SETLIST A B C: values R(B)..R(B+C-2); C == 0 is multret to top.
            LuauOpcode::SetList => {
                let in_values = reg >= b && (c == 0 || reg + 1 < b + c);
                if a == reg {
                    b <= reg
                } else {
                    in_values
                }
            }
            // A call's base and everything above it are read or clobbered.
            LuauOpcode::Call => a <= reg,
            LuauOpcode::NameCall => a == reg || a + 1 == reg || b == reg,
            LuauOpcode::Concat => a == reg || (reg >= b && reg <= c),
            LuauOpcode::Capture => b == reg,
            // FASTCALL*'s A is a builtin id, not a register; the CALL that
            // follows it is what reads the arguments.
            LuauOpcode::FastCall
            | LuauOpcode::FastCall1
            | LuauOpcode::FastCall2
            | LuauOpcode::FastCall2K
            | LuauOpcode::FastCall3 => false,
            // GETVARARGS writes R(A) upward.
            LuauOpcode::GetVarargs => a <= reg,
            // B and C both name registers.
            LuauOpcode::GetTable
            | LuauOpcode::Add
            | LuauOpcode::Sub
            | LuauOpcode::Mul
            | LuauOpcode::Div
            | LuauOpcode::Mod
            | LuauOpcode::Pow
            | LuauOpcode::IDiv
            | LuauOpcode::And
            | LuauOpcode::Or => a == reg || b == reg || c == reg,
            // Only B names a register (C is a constant, hash slot or index).
            LuauOpcode::Move
            | LuauOpcode::GetTableKS
            | LuauOpcode::GetTableN
            | LuauOpcode::AddK
            | LuauOpcode::SubK
            | LuauOpcode::MulK
            | LuauOpcode::DivK
            | LuauOpcode::ModK
            | LuauOpcode::PowK
            | LuauOpcode::IDivK
            | LuauOpcode::AndK
            | LuauOpcode::OrK
            | LuauOpcode::Not
            | LuauOpcode::Minus
            | LuauOpcode::Length => a == reg || b == reg,
            // Only C names a register (B is a constant).
            LuauOpcode::SubRK | LuauOpcode::DivRK => a == reg || c == reg,
            // Every other opcode: an A match is a use (SETUPVAL, SETGLOBAL) or
            // a redefinition; either way the pending literal is no longer the
            // sole, untouched value.
            _ => a == reg,
        };
        if consumed {
            return false;
        }
        i += if op.has_aux() { 2 } else { 1 };
    }
    true
}

/// Does the instruction at `move_pc` sit in the body of an OR-guarded `if`
/// (`if A or B then ... end`)?
///
/// The shape is a conditional branch `b` that jumps FORWARD INTO the body
/// (target `t`, `b < t <= move_pc`: A held, skip testing B) with another
/// conditional branch `c` between them (`b < c < t`) that jumps PAST
/// `move_pc` (B failed: skip the body). The canonical instance is the loop
/// "keep the best candidate" idiom,
///
/// ```text
///   JUMPXEQKNIL R7 == nil -> body      ; best == nil      (b)
///   GETTABLEKS  R26 R7."Score"
///   JUMPIFNOTLT R25 >= R26 -> latch    ; score >= best    (c)
///   body: DUPTABLE R26 ; SETTABLEKS ... ; MOVE R7 R26
///   latch: FORGLOOP
/// ```
///
/// (BloxFruits `AimAssist`, PS99 `SphereCast` / `Machines` / `Pet_Slots` /
/// `SpendFarmingToken`). The lifter only recovers that guard through the
/// statement-free phi reconstruction; an arm that EMITS a statement is laid
/// out flat, so emitting the pinned table write there turned a conditional
/// `best = {..}` into an unconditional one. Callers keep the old park for
/// such a MOVE.
fn cond_branch_target(code: &[u32], pc: usize) -> Option<usize> {
    let insn = code[pc];
    let op = LuauOpcode::from_u8(insn_op(insn));
    let conditional = matches!(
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
    );
    if !conditional {
        return None;
    }
    let t = pc as i64 + insn_d(insn) as i64 + 1;
    (t >= 0).then_some(t as usize)
}

fn move_in_or_guarded_arm(code: &[u32], move_pc: usize) -> bool {
    let end = move_pc.min(code.len());
    let mut branches: Vec<(usize, usize)> = Vec::new();
    let mut i = 0usize;
    while i < end {
        let op = LuauOpcode::from_u8(insn_op(code[i]));
        if let Some(t) = cond_branch_target(code, i) {
            branches.push((i, t));
        }
        i += if op.has_aux() { 2 } else { 1 };
    }
    // An arm whose links form a clean `if A or B then` chain is folded by
    // `fold_or_link_condition`, not laid out flat, so its MOVE is recovered
    // like any other arm's (BloxFruits DialoguesList `elseif s == "Marine" or
    // s == "Marine2" then boats = {..}`: blocking it refused the fold, and the
    // flat lift lost both the second link and the table write).
    let fold_aware = std::env::var_os("LUAU_NO_ORLINK_UNBLOCK").is_none();
    branches.iter().any(|&(b, t)| {
        b < t
            && t <= move_pc
            && branches
                .iter()
                .any(|&(c, ct)| b < c && c < t && ct > move_pc)
            && !(fold_aware && {
                let size = if LuauOpcode::from_u8(insn_op(code[b])).has_aux() {
                    2
                } else {
                    1
                };
                or_link_shape(code, b + size, t, code.len()).is_some()
            })
    })
}

/// Does the instruction at `pc` read register `reg`? Covers the opcodes whose
/// operands genuinely name registers; anything unlisted counts as no read,
/// which only WIDENS the window `table_move_blocked` inspects (the safe
/// direction).
pub(super) fn insn_reads_reg(code: &[u32], pc: usize, reg: usize) -> bool {
    let insn = code[pc];
    let op = LuauOpcode::from_u8(insn_op(insn));
    let a = insn_a(insn) as usize;
    let b = insn_b(insn) as usize;
    let c = insn_c(insn) as usize;
    match op {
        LuauOpcode::Move
        | LuauOpcode::GetTableKS
        | LuauOpcode::GetTableN
        | LuauOpcode::Not
        | LuauOpcode::Minus
        | LuauOpcode::Length
        | LuauOpcode::AddK
        | LuauOpcode::SubK
        | LuauOpcode::MulK
        | LuauOpcode::DivK
        | LuauOpcode::ModK
        | LuauOpcode::PowK
        | LuauOpcode::IDivK
        | LuauOpcode::AndK
        | LuauOpcode::OrK
        | LuauOpcode::NameCall => b == reg,
        LuauOpcode::GetTable
        | LuauOpcode::Add
        | LuauOpcode::Sub
        | LuauOpcode::Mul
        | LuauOpcode::Div
        | LuauOpcode::Mod
        | LuauOpcode::Pow
        | LuauOpcode::IDiv
        | LuauOpcode::And
        | LuauOpcode::Or => b == reg || c == reg,
        LuauOpcode::SubRK | LuauOpcode::DivRK => c == reg,
        LuauOpcode::SetTableKS | LuauOpcode::SetTableN => a == reg || b == reg,
        LuauOpcode::SetTable => a == reg || b == reg || c == reg,
        LuauOpcode::JumpIf
        | LuauOpcode::JumpIfNot
        | LuauOpcode::JumpXEqKNil
        | LuauOpcode::JumpXEqKB
        | LuauOpcode::JumpXEqKN
        | LuauOpcode::JumpXEqKS
        | LuauOpcode::SetUpval
        | LuauOpcode::SetGlobal => a == reg,
        LuauOpcode::JumpIfEq
        | LuauOpcode::JumpIfNotEq
        | LuauOpcode::JumpIfLE
        | LuauOpcode::JumpIfNotLE
        | LuauOpcode::JumpIfLT
        | LuauOpcode::JumpIfNotLT => {
            a == reg || code.get(pc + 1).is_some_and(|&aux| aux as usize == reg)
        }
        // CALL A B: R(A) is the function, R(A+1)..R(A+B-1) the arguments.
        LuauOpcode::Call => a <= reg && (b == 0 || reg < a + b),
        // RETURN A B: R(A)..R(A+B-2).
        LuauOpcode::Return => a <= reg && (b == 0 || reg + 1 < a + b),
        LuauOpcode::SetList => a == reg || (reg >= b && (c == 0 || reg + 1 < b + c)),
        LuauOpcode::Concat => reg >= b && reg <= c,
        LuauOpcode::Capture => b == reg,
        LuauOpcode::ForNPrep
        | LuauOpcode::ForNLoop
        | LuauOpcode::ForGPrep
        | LuauOpcode::ForGPrepINext
        | LuauOpcode::ForGPrepNext
        | LuauOpcode::ForGLoop => reg >= a && reg <= a + 2,
        _ => false,
    }
}

/// Should the pending-table MOVE into `a` at `move_pc` keep the historical
/// park because ONE OF ITS SIBLING ARMS cannot be recovered?
///
/// The sibling arms of a diamond / if-chain all MOVE into the same merge
/// register between the last read of it before `move_pc` and the first read
/// after (the join). If any of those MOVEs sits in an OR-guarded arm
/// ([`move_in_or_guarded_arm`], which the lifter lays out flat), emitting the
/// others would recover only part of the merge and silence the orphan-read
/// symptom while the OR-guarded arm's value is still lost -- RideAPet
/// `EggPlacing` Conceal (BasePart arm recoverable, `Decal or Texture` and
/// `ProximityPrompt or ... or Highlight` arms not). The whole merge therefore
/// stays on the old path, uniformly.
fn table_move_blocked(code: &[u32], move_pc: usize, a: usize) -> bool {
    let end = code.len();
    let mut lo = 0usize;
    let mut hi = end;
    let mut i = 0usize;
    while i < end {
        let op = LuauOpcode::from_u8(insn_op(code[i]));
        if i != move_pc && insn_reads_reg(code, i, a) {
            if i < move_pc {
                lo = i;
            } else if hi == end {
                hi = i;
            }
        }
        i += if op.has_aux() { 2 } else { 1 };
    }
    let mut i = lo;
    while i < hi {
        let insn = code[i];
        let op = LuauOpcode::from_u8(insn_op(insn));
        if op == LuauOpcode::Move && insn_a(insn) as usize == a && move_in_or_guarded_arm(code, i) {
            return true;
        }
        i += if op.has_aux() { 2 } else { 1 };
    }
    post_move_guarded_field_write(code, move_pc, a)
}

/// The first instruction at or after `from` that consumes register `a`'s
/// CURRENT value as something other than one of its own fill-run field
/// writes -- i.e. the table is handed off whole (call argument, return,
/// stored into another table/upvalue/global, concatenated, etc). A plain
/// SETTABLEKS/SETTABLEN/SETTABLE/SETLIST that TARGETS `a` (writes a field
/// into it, guarded or not) does not count, so callers can see every field
/// write up to the point the finished table actually leaves the register.
fn table_consumption_point(code: &[u32], from: usize, a: usize) -> usize {
    let mut i = from;
    while i < code.len() {
        let insn = code[i];
        let op = LuauOpcode::from_u8(insn_op(insn));
        let is_own_fill = match op {
            LuauOpcode::SetTableKS | LuauOpcode::SetTableN | LuauOpcode::SetTable => {
                insn_b(insn) as usize == a
            }
            LuauOpcode::SetList => insn_a(insn) as usize == a,
            _ => false,
        };
        if !is_own_fill && insn_reads_reg(code, i, a) {
            return i;
        }
        i += if op.has_aux() { 2 } else { 1 };
    }
    code.len()
}

/// Is there a field write into register `a` between `move_pc` and `hi` (the
/// bound table's next read) that only runs on one side of a later `if` --
/// i.e. a conditional branch between `move_pc` and `hi` whose SKIPPED region
/// (branch pc+1 .. its jump target) contains a SETTABLEKS/SETTABLEN/SETTABLE/
/// SETLIST write to `a`?
///
/// Reproduced on RIVALS `WrapController`: after the pinned MOVE binds `props`
/// to a real name, `if v:IsA("MeshPart") then props.TextureID = v.TextureID
/// end` (pc70 `JUMPIFNOT R10 -> +130`, pc73 `SETTABLEKS R9."TextureID"`) is a
/// conditional fill on the now-bound register. While `props` stays a parked
/// pending `Expr::Table`, that guard is preserved by the ordinary statement
/// structurer around the SETTABLEKS statement. Once the MOVE materialises it
/// (`bound = {..}`), the existing jump-threaded-if flattening this single-
/// statement shape goes through folds it into an unconditional
/// `bound.TextureID = v.TextureID` -- wrong for every non-MeshPart BasePart,
/// which the baseline never emitted. Any MOVE with such a downstream guarded
/// write keeps the historical park; sites with a clean, unconditional run to
/// `hi` still materialise.
fn post_move_guarded_field_write(code: &[u32], move_pc: usize, a: usize) -> bool {
    // `table_move_blocked`'s own `hi` (first `insn_reads_reg` hit) is the
    // WRONG boundary here: for SETTABLEKS/SETTABLEN/SETTABLE,
    // `insn_reads_reg` counts B == a (the table being fielded into) as a
    // read, so `hi` lands on the very guarded write this scan exists to
    // find, and the `j < scan_end` search never reaches it. Use a boundary
    // that skips over the table's own fill-run writes (including guarded
    // ones) and only stops at a genuine hand-off -- the table read as a
    // whole value (call argument, return, stored into another table, etc).
    let hi = table_consumption_point(code, move_pc + 1, a);
    let move_op = LuauOpcode::from_u8(insn_op(code[move_pc]));
    let mut i = move_pc + if move_op.has_aux() { 2 } else { 1 };
    while i < hi {
        let op = LuauOpcode::from_u8(insn_op(code[i]));
        if let Some(t) = cond_branch_target(code, i) {
            let scan_end = t.min(hi);
            let branch_len = if op.has_aux() { 2 } else { 1 };
            let mut j = i + branch_len;
            while j < scan_end {
                let insn = code[j];
                let jop = LuauOpcode::from_u8(insn_op(insn));
                // SETTABLEKS/SETTABLEN/SETTABLE: A is the stored VALUE, B is the
                // table register (see `pending_table_unconsumed`'s identical
                // convention above) -- the table being written into is B, not A.
                // SETLIST: A is the table register itself.
                let writes_a = match jop {
                    LuauOpcode::SetTableKS | LuauOpcode::SetTableN | LuauOpcode::SetTable => {
                        insn_b(insn) as usize == a
                    }
                    LuauOpcode::SetList => insn_a(insn) as usize == a,
                    _ => false,
                };
                if writes_a {
                    return true;
                }
                j += if jop.has_aux() { 2 } else { 1 };
            }
        }
        i += if op.has_aux() { 2 } else { 1 };
    }
    false
}

/// p3f_w1: fold `local t = {..}; t.k1 = v1; ...; t.kN = vN` plus a multret
/// SETLIST tail into `local t = {.., k1 = v1, ..., kN = vN, <values>}`.
///
/// Only string keys are folded (a numeric `t[i] = x` before the SETLIST would
/// be overwritten by it, so moving it into the constructor ahead of the array
/// part would invert that). Bails, changing nothing, when a field value or a
/// SETLIST value reads `t` (it does not exist yet inside its own
/// constructor), when a key already appears in the constructor, or when the
/// statements above are anything else. Returns whether it folded.
fn try_fold_multret_setlist(stmts: &mut Vec<Stat>, target: &str, values: &[Expr]) -> bool {
    use super::expr_references_name;
    use super::table_reconstruction::is_valid_luau_identifier;

    let field_key = |s: &Stat| -> Option<String> {
        let Stat::Assign { targets, values: v } = s else {
            return None;
        };
        if targets.len() != 1 || v.len() != 1 || expr_references_name(&v[0], target) {
            return None;
        }
        match &targets[0] {
            Expr::Field { object, field } if matches!(&**object, Expr::Name(n) if n == target) => {
                Some(field.clone())
            }
            Expr::Index { object, key } if matches!(&**object, Expr::Name(n) if n == target) => {
                match &**key {
                    Expr::String(k) => Some(k.clone()),
                    _ => None,
                }
            }
            _ => None,
        }
    };

    let mut seed = stmts.len();
    let mut keys: Vec<String> = Vec::new();
    while seed > 0 {
        match field_key(&stmts[seed - 1]) {
            Some(k) => {
                keys.push(k);
                seed -= 1;
            }
            None => break,
        }
    }
    if keys.is_empty() || seed == 0 {
        return false;
    }
    if values.iter().any(|v| expr_references_name(v, target)) {
        return false;
    }
    // Duplicate keys among the moved statements would change nothing at
    // runtime, but keep the shape simple: one constructor entry per key.
    let mut seen = std::collections::HashSet::new();
    if !keys.iter().all(|k| seen.insert(k.clone())) {
        return false;
    }
    let seed_ok = match &stmts[seed - 1] {
        Stat::Local { names, values: lv } if names.len() == 1 && names[0] == target && lv.len() == 1 => {
            match &lv[0] {
                Expr::Table { fields } => !fields.iter().any(|f| match f {
                    TableField::Named(n, _) => seen.contains(n),
                    TableField::Indexed(Expr::String(n), _) => seen.contains(n),
                    _ => false,
                }),
                _ => false,
            }
        }
        _ => false,
    };
    if !seed_ok {
        return false;
    }

    let moved: Vec<Stat> = stmts.drain(seed..).collect();
    let Some(Stat::Local { values: lv, .. }) = stmts.last_mut() else {
        return false; // unreachable: checked above
    };
    let Some(Expr::Table { fields }) = lv.first_mut() else {
        return false; // unreachable: checked above
    };
    for s in moved {
        let key = field_key(&s);
        if let (Some(k), Stat::Assign { mut values, .. }) = (key, s) {
            if let Some(val) = values.pop() {
                if is_valid_luau_identifier(&k) {
                    fields.push(TableField::Named(k, val));
                } else {
                    fields.push(TableField::Indexed(Expr::String(k), val));
                }
            }
        }
    }
    for val in values {
        fields.push(TableField::Sequential(val.clone()));
    }
    true
}

/// Recover SETLIST values when the destination register no longer holds a
/// pending `Expr::Table`.
///
/// The NEWTABLE arm materializes `local M = {}` eagerly for a table at the
/// start of a proto (the Roblox ModuleScript shape), which overwrites `regs[a]`
/// with an `Expr::Name`. A later SETLIST then found no pending table and — with
/// no `else` on its match — silently discarded every value: no field added, no
/// assignment emitted, no diagnostic. In canonical Luau a main proto always
/// starts with PREPVARARGS, so a top-level table literal on the first source
/// line always tripped this and `{10, 20, 30}` decompiled to `{}`.
///
/// Preferred recovery is to back-patch the `local NAME = {}` that the NEWTABLE
/// arm just emitted, which restores the clean `local t = {10, 20, 30}`.
/// Otherwise fall back to explicit `t[i] = v` assignments, which are correct
/// for any shape (including a table that reached this register some other way).
fn store_setlist_values(
    regs: &mut [RegVal],
    stmts: &mut Vec<Stat>,
    a: usize,
    aux: Option<u32>,
    values: Vec<Expr>,
    multret_tail: bool,
) {
    if values.is_empty() {
        return;
    }
    // AUX is the 1-based index of the first value.
    let start_index = aux.unwrap_or(1).max(1) as usize;

    let target = match regs.get(a) {
        Some(RegVal::Expr(Expr::Name(n))) => n.clone(),
        _ => return,
    };

    // p3f_w1: a multret tail (`{ n = 1, ... }`) cannot be written as
    // `t[k] = ...` - an assignment keeps only the FIRST value. A table with a
    // hash part is materialized as `local t = {}` at NEWTABLE, so its string
    // keys arrive as `t.n = 1` statements and the plain back-patch below
    // (which needs the `local` to be the last statement) misses it. Fold
    // those field statements into the constructor first, in order, which is
    // exactly the source's evaluation order, then append the values.
    if start_index == 1 && multret_tail && try_fold_multret_setlist(stmts, &target, &values) {
        return;
    }

    // Back-patch the immediately preceding `local <target> = { .. }`.
    if start_index == 1 {
        if let Some(Stat::Local {
            names,
            values: lvals,
        }) = stmts.last_mut()
        {
            if names.len() == 1 && names[0] == target && lvals.len() == 1 {
                if let Expr::Table { fields } = &mut lvals[0] {
                    for val in values {
                        fields.push(TableField::Sequential(val));
                    }
                    return;
                }
            }
        }
    }

    for (i, val) in values.into_iter().enumerate() {
        stmts.push(Stat::Assign {
            targets: vec![Expr::Index {
                object: Box::new(Expr::Name(target.clone())),
                key: Box::new(Expr::Number((start_index + i) as f64)),
            }],
            values: vec![val],
        });
    }
}

/// Phase C6: extract a semantic name from a `require(arg)` argument expression.
/// Returns the rightmost identifier of the path when it's a valid Luau identifier.
///
/// Handled shapes:
///   `require(script.Foo)`              → "Foo"
///   `require(game.X.Y.Module)`         → "Module"
///   `require(script.Parent:WaitForChild("Foo"))` → "Foo"
///   `require(x:GetService("Players"))` → "Players"
///   `require(importedPath)`            → "importedPath" when identifier
///
/// Returns None when the arg is dynamic (Index, Call with non-string arg, etc.).
fn require_arg_to_name(arg: &Expr) -> Option<String> {
    match arg {
        Expr::Field { field, .. } => {
            if is_valid_luau_identifier(field) && !is_generic_placeholder(field) {
                Some(field.clone())
            } else {
                None
            }
        }
        Expr::MethodCall { method, args, .. } => {
            if matches!(method.as_str(), "WaitForChild" | "FindFirstChild") {
                if let Some(Expr::String(s)) = args.first() {
                    if is_valid_luau_identifier(s) && !is_generic_placeholder(s) {
                        return Some(s.clone());
                    }
                }
            }
            if matches!(method.as_str(), "GetService") {
                if let Some(Expr::String(s)) = args.first() {
                    if is_valid_luau_identifier(s) {
                        return Some(s.clone());
                    }
                }
            }
            None
        }
        Expr::Name(n) => {
            if is_valid_luau_identifier(n)
                && !is_generic_placeholder(n)
                && !matches!(n.as_str(), "script" | "game" | "workspace" | "require")
            {
                Some(n.clone())
            } else {
                None
            }
        }
        _ => None,
    }
}

/// A lifted operand prelude as `local` temps: the bound temp names turn each
/// write into an assignment, but they are straight-line dataflow all the same,
/// so they fold as a prelude. `None` when any statement is something else.
/// After `MOVE dst src` at `pc`: is `dst` next written inside a conditional
/// arm (a forward jump after the MOVE skips over the write) and read at that
/// jump's target before being overwritten? Then the copy is a variable of its
/// own, not an alias of `src`.
/// A source register no instruction can name (registers are 8-bit): passed
/// when the copy comes from an upvalue, not a register.
const NO_SOURCE_REG: usize = 256;

/// Does any back edge (`JUMPBACK`, `FORNLOOP`, `FORGLOOP`, backward `JUMP`)
/// at or after `from` land at or before `pc`?
fn back_edge_returns_to(code: &[u32], from: usize, pc: usize) -> bool {
    let mut k = from;
    while k < code.len() {
        let insn = code[k];
        let op = LuauOpcode::from_u8(insn_op(insn));
        if matches!(
            op,
            LuauOpcode::JumpBack | LuauOpcode::ForNLoop | LuauOpcode::ForGLoop | LuauOpcode::Jump
        ) {
            let target = k as i64 + 1 + insn_d(insn) as i64;
            if target <= pc as i64 {
                return true;
            }
        }
        k += if op.has_aux() { 2 } else { 1 };
    }
    false
}

/// Does any conditional jump sit in `[from, to)`? An arm with its own branches
/// (a ternary, a guard) is not the single straight-line expression the and/or
/// value path binds under the source's name.
fn arm_has_nested_branch(code: &[u32], from: usize, to: usize) -> bool {
    let mut k = from;
    let to = to.min(code.len());
    while k < to {
        let op = LuauOpcode::from_u8(insn_op(code[k]));
        if is_cond_jump_op(op) {
            return true;
        }
        k += if op.has_aux() { 2 } else { 1 };
    }
    false
}

/// Is `upval` never the target of a SETUPVAL anywhere in this proto? Then a
/// register loaded from it can only ever be a private copy: a write to it that
/// the emitter spells as an assignment to the upvalue's name is fabricated.
fn proto_never_setupvals(code: &[u32], upval: usize) -> bool {
    let mut i = 0;
    while i < code.len() {
        let op = LuauOpcode::from_u8(insn_op(code[i]));
        if op == LuauOpcode::SetUpval && insn_b(code[i]) as usize == upval {
            return false;
        }
        i += if op.has_aux() { 2 } else { 1 };
    }
    true
}

fn move_copy_rewritten_in_arm(
    code: &[u32],
    pc: usize,
    dst: usize,
    src: usize,
    nested_arm_is_copy: bool,
) -> bool {
    // `MOVE dst src; JUMPIF[NOT] dst -> t` opens `src and e` / `src or e`.
    // When `e` makes no call and `src` is dead from `t` on, the and/or path
    // binds it as one value under `src`'s name, which is correct and clean;
    // the copy split it into a copy plus an expression re-read at every use
    // (SAB TraitIncubator `traits = overhead and overhead.BillboardGui.Traits`).
    // With a call in `e` that path drops the arm value (`v223 = Color:Find..`
    // never read, same file), so the copy stays.
    // p9_w22: `GETUPVAL R U; JUMPIF[NOT] R -> t; <arm with its own branches>`
    // where the proto never stores U back: the register is a private copy.
    let or_shape = nested_arm_is_copy
        && code.get(pc + 1).is_some_and(|&next| {
            matches!(
                LuauOpcode::from_u8(insn_op(next)),
                LuauOpcode::JumpIf | LuauOpcode::JumpIfNot
            ) && insn_a(next) as usize == dst
                && insn_d(next) > 0
                && arm_has_nested_branch(code, pc + 2, pc + 2 + insn_d(next) as usize)
        });
    if let Some(&next) = code.get(pc + 1) {
        let op = LuauOpcode::from_u8(insn_op(next));
        if matches!(op, LuauOpcode::JumpIf | LuauOpcode::JumpIfNot)
            && insn_a(next) as usize == dst
            && insn_d(next) > 0
            && std::env::var_os("LUAU_MOVE_ARM_ANDOR_TOO").is_none()
        {
            let t = pc + 2 + insn_d(next) as usize;
            let arm_calls = (pc + 2..t.min(code.len()))
                .any(|k| LuauOpcode::from_u8(insn_op(code[k])) == LuauOpcode::Call);
            // p9_w22: `GETUPVAL R U; JUMPIF R -> t; <arm with its own branches>`
            // (`Zoom = zoom or (1.5 - s) / (12 - s)` with `s` a ternary) is NOT
            // the one-expression `U or e` the and/or path takes; it refuses,
            // and the arm's write then lands on the upvalue's own name
            // (`v54 = ...`, an upvalue store the bytecode never makes).
            if !arm_calls
                && t < code.len()
                && !super::reg_read_before_write(code, t, code.len(), src)
                && !or_shape
            {
                return false;
            }
        }
    }
    let mut i = pc + 1;
    let mut jumps: Vec<usize> = Vec::new();
    while i < code.len() {
        let insn = code[i];
        let op = LuauOpcode::from_u8(insn_op(insn));
        // A back edge to the MOVE or above it means the MOVE runs inside that
        // loop: give up. A loop wholly after the MOVE is ordinary forward code
        // (Poppercam_Classic Update: two scans sit between the copy and the
        // arm that rewrites it), unless LUAU_MOVE_ARM_LOOP_STRICT is set.
        if op == LuauOpcode::JumpBack || op == LuauOpcode::ForGLoop || op == LuauOpcode::ForNLoop {
            let target = i as i64 + 1 + insn_d(insn) as i64;
            if target <= pc as i64 || std::env::var_os("LUAU_MOVE_ARM_LOOP_STRICT").is_some() {
                return false;
            }
        }
        if is_cond_jump_op(op) && insn_d(insn) > 0 {
            jumps.push(i + 1 + insn_d(insn) as usize);
        }
        // A register-range consumer (call argument, return value, concat or
        // list slot) means the MOVE staged a temp, not a variable.
        let (a, b, c) = (
            insn_a(insn) as usize,
            insn_b(insn) as usize,
            insn_c(insn) as usize,
        );
        let in_range = match op {
            LuauOpcode::Call => dst > a && (b == 0 || dst < a + b),
            LuauOpcode::Return => dst >= a && (b == 0 || dst + 1 < a + b),
            LuauOpcode::Concat => dst >= b && dst <= c,
            LuauOpcode::SetList => dst > a,
            _ => false,
        };
        if in_range {
            return false;
        }
        if insn_a(insn) as usize == dst && insn_defines_reg_a(op) && !is_control_flow_op(op) {
            // A join read by a conditional jump (`if copy ~= last then`)
            // is a read too: `reg_read_before_write` sees only B/C, and
            // missing it left `local isDark = eq and eq:f() == k` an alias
            // of `eq` whose arm value was dropped. Kill-switch
            // `LUAU_NO_MOVE_ARM_JUMP_READ`.
            // Not when a later back edge returns to the copy: that write is
            // the loop's own re-read (`while up do .. end` re-runs GETUPVAL),
            // and a copy would freeze the loop test.
            let jump_reads = std::env::var_os("LUAU_NO_MOVE_ARM_JUMP_READ").is_none()
                && !back_edge_returns_to(code, i, pc);
            return jumps.iter().any(|&t| {
                t > i
                    && t < code.len()
                    && (super::reg_read_before_write(code, t, code.len(), dst)
                        || (jump_reads
                            && super::jump_tests_reg_before_write(code, t, code.len(), dst))
                        // p9_w22: `reg_read_before_write` ignores CALL/NAMECALL
                        // argument windows, so `x:Set(copy)` at the join is
                        // invisible to it. For a copy of an upvalue the proto
                        // never stores back, any read at the join makes the
                        // arm's write a write to a private variable.
                        || (or_shape && reg_live_after(code, t, dst, 0, 0)))
            });
        }
        i += if op.has_aux() { 2 } else { 1 };
    }
    false
}

/// Does `[start, end)` end in `f(.., g(..))`: a multret CALL (C = 0) whose
/// results feed the vararg CALL (B = 0) right after it, that being the last
/// instruction of the segment?
fn seg_ends_in_multret_feed(code: &[u32], start: usize, end: usize) -> bool {
    if end > code.len() {
        return false;
    }
    // The last two real instructions (v12 can follow a CALL with a NOP word).
    let mut tail = code[start..end]
        .iter()
        .rev()
        .filter(|&&i| LuauOpcode::from_u8(insn_op(i)) != LuauOpcode::Nop);
    let (Some(&outer), Some(&inner)) = (tail.next(), tail.next()) else {
        return false;
    };
    let is_call = |i: u32| LuauOpcode::from_u8(insn_op(i)) == LuauOpcode::Call;
    is_call(inner)
        && is_call(outer)
        && insn_c(inner) == 0
        && insn_b(outer) == 0
        && insn_a(outer) < insn_a(inner)
}

fn stmts_as_temp_locals(seg: &[Stat]) -> Option<Vec<Stat>> {
    seg.iter()
        .map(|st| match st {
            Stat::Local { .. } => Some(st.clone()),
            Stat::Assign { targets, values }
                if targets.len() == 1
                    && values.len() == 1
                    && matches!(targets[0], Expr::Name(_)) =>
            {
                let Expr::Name(n) = &targets[0] else {
                    return None;
                };
                Some(Stat::Local {
                    names: vec![n.clone()],
                    values: values.clone(),
                })
            }
            _ => None,
        })
        .collect()
}

/// `(A and B) or C` (plus inner guards) rebuilt as one value. The opening
/// jump's fall-through condition is `first_cond`: `a` for `JUMPIFNOT a`,
/// `x ~= nil` for `JUMPXEQKNIL x` (`x ~= nil and x:IsA(..) and x or nil`).
/// Returns the pc after the construct when it was folded; on refusal the
/// registers and locals are restored and nothing is emitted.
/// Lift a straight value span that may hold self-contained value diamonds
/// (`p and " * " or "*"` inside `c and (a .. (p and " * " or "*") .. b) or a`).
/// Each diamond becomes `p and A or B` in its result register; that is only
/// the same value when `A` is truthy, so any other `A` refuses (false).
#[allow(clippy::too_many_arguments)]
fn lift_value_span_with_diamonds(
    ctx: &mut DecompileContext,
    proto: &Proto,
    proto_index: usize,
    depth: usize,
    start: usize,
    end: usize,
    regs: &mut Vec<RegVal>,
    locals: &mut LocalTracker,
    seg: &mut Vec<Stat>,
    in_loop: bool,
) -> bool {
    let code = &proto.code;
    let mut cur = start;
    let mut w = start;
    while w < end {
        let op = LuauOpcode::from_u8(insn_op(code[w]));
        let diamond = matches!(op, LuauOpcode::JumpIf | LuauOpcode::JumpIfNot)
            .then(|| crate::analysis::bool_idiom::value_diamond_end(code, w, end))
            .flatten();
        let Some(after) = diamond else {
            w += if op.has_aux() { 2 } else { 1 };
            continue;
        };
        lift_instruction_range(
            ctx,
            proto,
            proto_index,
            depth,
            cur,
            w,
            regs,
            locals,
            seg,
            in_loop,
        );
        let cond = super::extract_branch_condition(ctx, proto, w, regs);
        let f = (w as i64 + insn_d(code[w]) as i64 + 1) as usize;
        let Some(dest) = crate::analysis::bool_idiom::last_value_dest(code, f, after) else {
            return false;
        };
        let base = regs.clone();
        let mut arm_values: Vec<Expr> = Vec::new();
        for &(lo, hi) in &[(w + 1, f - 1), (f, after)] {
            *regs = base.clone();
            let mut arm = Vec::new();
            lift_instruction_range(
                ctx,
                proto,
                proto_index,
                depth,
                lo,
                hi,
                regs,
                locals,
                &mut arm,
                in_loop,
            );
            if !arm.is_empty() {
                return false;
            }
            arm_values.push(reg_expr(regs, dest));
        }
        let else_value = arm_values.pop().expect("two arms");
        let then_value = arm_values.pop().expect("two arms");
        let then_truthy = match &then_value {
            Expr::String(_) | Expr::Number(_) => true,
            Expr::Bool(b) => *b,
            _ => false,
        };
        if !then_truthy {
            return false;
        }
        regs[dest] = RegVal::Expr(Expr::BinOp {
            left: Box::new(Expr::BinOp {
                left: Box::new(cond),
                op: BinOp::And,
                right: Box::new(then_value),
            }),
            op: BinOp::Or,
            right: Box::new(else_value),
        });
        w = after;
        cur = after;
    }
    lift_instruction_range(
        ctx,
        proto,
        proto_index,
        depth,
        cur,
        end,
        regs,
        locals,
        seg,
        in_loop,
    );
    true
}

#[allow(clippy::too_many_arguments)]
fn try_lift_and_or_value(
    ctx: &mut DecompileContext,
    proto: &Proto,
    proto_index: usize,
    depth: usize,
    pc: usize,
    end: usize,
    regs: &mut Vec<RegVal>,
    locals: &mut LocalTracker,
    stmts: &mut Vec<Stat>,
    in_loop: bool,
    first_cond: Expr,
) -> Option<usize> {
    let code = &proto.code;
    let recognised = recognize_and_or_value(code, pc, end)
        .map(|av| (av, Vec::new()))
        .or_else(|| recognize_guarded_and_or_value(code, pc, end));
    if let Some((av, guards)) = recognised {
        let snap = regs.clone();
        let locals_snap = locals.clone();
        let mut cond = first_cond;
        let mut operands: Vec<Expr> = Vec::new();
        let mut ok = true;
        // Inner guards (`w and w ~= "" and ..`): each one's
        // fall-through condition joins the `and` chain. Value code between
        // guards must stay parked, or be single-use temps that fold into the
        // guard (`x:IsA("BasePart")` tested by `JUMPIFNOT`).
        let op0 = LuauOpcode::from_u8(insn_op(code[pc]));
        let mut guard_seg = pc + if op0.has_aux() { 2 } else { 1 };
        for &g in &guards {
            let mut seg = Vec::new();
            lift_instruction_range(
                ctx,
                proto,
                proto_index,
                depth + 1,
                guard_seg,
                g,
                regs,
                locals,
                &mut seg,
                in_loop,
            );
            let fall = super::extract_branch_condition(ctx, proto, g, regs);
            let fall = if seg.is_empty() {
                Some(fall)
            } else {
                stmts_as_temp_locals(&seg)
                    .and_then(|pre| super::prelude_fold::fold_prelude_temps(&pre, fall))
            };
            let Some(fall) = fall else {
                ok = false;
                break;
            };
            cond = Expr::BinOp {
                left: Box::new(cond),
                op: BinOp::And,
                right: Box::new(fall),
            };
            let gop = LuauOpcode::from_u8(insn_op(code[g]));
            guard_seg = g + if gop.has_aux() { 2 } else { 1 };
        }
        for &(seg_start, seg_end) in &[av.body, av.fallback] {
            if !ok {
                break;
            }
            let mut seg = Vec::new();
            if (seg_start, seg_end) == av.body {
                if !lift_value_span_with_diamonds(
                    ctx,
                    proto,
                    proto_index,
                    depth + 1,
                    seg_start,
                    seg_end,
                    regs,
                    locals,
                    &mut seg,
                    in_loop,
                ) {
                    ok = false;
                    break;
                }
            } else {
                lift_instruction_range(
                    ctx,
                    proto,
                    proto_index,
                    depth + 1,
                    seg_start,
                    seg_end,
                    regs,
                    locals,
                    &mut seg,
                    in_loop,
                );
            }
            let multret_tail = std::env::var_os("LUAU_NO_MULTRET_TAIL_FOLD").is_none()
                && seg_ends_in_multret_feed(code, seg_start, seg_end);
            let value = if seg.is_empty() {
                Some(reg_expr(regs, av.dest))
            } else {
                stmts_as_temp_locals(&seg).and_then(|pre| {
                    if multret_tail {
                        super::prelude_fold::fold_prelude_temps_multret_tail(
                            &pre,
                            reg_expr(regs, av.dest),
                        )
                    } else {
                        super::prelude_fold::fold_prelude_temps(&pre, reg_expr(regs, av.dest))
                    }
                })
            };
            let Some(value) = value else {
                if std::env::var_os("LUAU_CHAIN_TRACE").is_some() {
                    eprintln!(
                        "ANDOR-REJECT pc={pc} seg={seg_start}..{seg_end} stmts={seg:?} reg={:?}",
                        regs.get(av.dest)
                    );
                }
                ok = false;
                break;
            };
            operands.push(value);
        }
        if ok && operands.len() == 2 {
            let fallback = operands.pop().expect("two operands");
            let body_value = operands.pop().expect("two operands");
            let raw = Expr::BinOp {
                left: Box::new(Expr::BinOp {
                    left: Box::new(cond),
                    op: BinOp::And,
                    right: Box::new(body_value),
                }),
                op: BinOp::Or,
                right: Box::new(fallback),
            };
            let simplified = simplify_expr(&raw);
            if super::prelude_fold::call_count(&simplified) >= super::prelude_fold::call_count(&raw)
            {
                locals.forget_declared_since(&locals_snap, av.dest);
                // p7_w16: `dest` ALREADY aliased an upvalue before this value
                // (the skip edge of `if HitboxEnabled then .. end` leaves the
                // GETUPVAL in the register) and this proto never SETUPVALs it:
                // the value is a new local, not a write of the upvalue
                // (svc_119_01182 emitBurst `GetAttribute40 = arg2 and
                // arg2.Parent or ..` clobbered the captured HitboxEnabled).
                if crate::analysis::bool_idiom::w16_sub_enabled("LUAU_NO_W16_ANDOR_ALIAS_FRESH")
                    && std::env::var_os("LUAU_NO_ANDOR_ALIAS_DROP").is_none()
                {
                    // The alias flag may already be gone (cleared while the
                    // arm that skipped it was lifted), so also match the
                    // register's NAME against this proto's read-only upvalues.
                    let by_flag = locals_snap
                        .alias_upval_of(av.dest)
                        .filter(|_| alias_would_be_written(code, &locals_snap, av.dest))
                        .map(|(_, n, _)| n);
                    let by_name = match snap.get(av.dest) {
                        Some(RegVal::Expr(Expr::Name(n))) => (0..proto.num_upvalues)
                            .find(|&u| {
                                ctx.upval_name(proto, proto_index, u) == *n
                                    && super::setupval_count(proto, u) == 0
                            })
                            .map(|_| n.clone()),
                        _ => None,
                    };
                    if let Some(upval_name) = by_flag.or(by_name) {
                        locals.forget_binding(av.dest);
                        let fresh = ctx.gen_scoped_name(&upval_name);
                        let (_, name) = locals.classify_write(av.dest, &fresh);
                        stmts.push(Stat::Local {
                            names: vec![name.clone()],
                            values: vec![simplified],
                        });
                        regs[av.dest] = RegVal::Expr(Expr::Name(name));
                        return Some(av.end_pc);
                    }
                }
                // `t = p and p:IsA(..) and p or nil` re-assigning a live local
                // (`if not t then t = .. end`, BloxFruits ZiplineRider): the
                // body/fallback lifts rebound the register, and the store then
                // minted a fresh `Torso3` while later reads kept `Torso`. Emitted
                // as a plain assignment: `store_complex`'s name-hint rule renames
                // a write whose hint differs (`FindFirstChild("Torso")`).
                if let Some(RegVal::Expr(Expr::Name(n))) = snap.get(av.dest) {
                    let n = n.clone();
                    if !expr_references_name(&simplified, &n)
                        && locals.restore_declared_from(&locals_snap, av.dest, &n)
                    {
                        stmts.push(Stat::Assign {
                            targets: vec![Expr::Name(n.clone())],
                            values: vec![simplified],
                        });
                        regs[av.dest] = RegVal::Expr(Expr::Name(n));
                        return Some(av.end_pc);
                    }
                }
                // An operand loaded by GETUPVAL (`DEV and A or B`, B an upvalue)
                // leaves `dest` aliasing that upvalue; storing into the alias
                // wrote the upvalue (`B = DEV and A or B`, ReactFiberHooks
                // renderWithHooks), a write the bytecode never makes. The alias
                // was minted by the operand lift, so the value becomes a new local
                // under a reserved fresh name (the upvalue's own name would
                // shadow it for every later read), as the chain path does.
                if std::env::var_os("LUAU_NO_ANDOR_ALIAS_DROP").is_none()
                    && locals_snap.alias_upval_of(av.dest).is_none()
                {
                    if let Some((_, upval_name, _)) = locals.alias_upval_of(av.dest) {
                        locals.forget_binding(av.dest);
                        let fresh = ctx.gen_scoped_name(&upval_name);
                        let (_, name) = locals.classify_write(av.dest, &fresh);
                        stmts.push(Stat::Local {
                            names: vec![name.clone()],
                            values: vec![simplified],
                        });
                        regs[av.dest] = RegVal::Expr(Expr::Name(name));
                        return Some(av.end_pc);
                    }
                }
                store_complex(ctx, proto, regs, locals, stmts, av.dest, pc, simplified);
                return Some(av.end_pc);
            }
        }
        regs.clear();
        regs.extend_from_slice(&snap);
        *locals = locals_snap;
    }
    None
}

/// Lift a range of instructions [start, end) into statements
#[allow(clippy::too_many_arguments)]
pub(super) fn lift_instruction_range(
    ctx: &mut DecompileContext,
    proto: &Proto,
    proto_index: usize,
    depth: usize,
    start: usize,
    end: usize,
    regs: &mut Vec<RegVal>,
    locals: &mut LocalTracker,
    stmts: &mut Vec<Stat>,
    in_loop: bool,
) {
    let before = stmts.len();
    lift_instruction_range_inner(
        ctx, proto, proto_index, depth, start, end, regs, locals, stmts, in_loop,
    );
    super::prefix_dup::note_lift(proto, start, end, before, stmts);
}

#[allow(clippy::too_many_arguments)]
fn lift_instruction_range_inner(
    ctx: &mut DecompileContext,
    proto: &Proto,
    proto_index: usize,
    depth: usize,
    start: usize,
    end: usize,
    regs: &mut Vec<RegVal>,
    locals: &mut LocalTracker,
    stmts: &mut Vec<Stat>,
    in_loop: bool,
) {
    let pass_id = crate::decompiler::lifter::next_pass_id();
    if std::env::var("LUAU_LIFTPATH").is_ok() {
        eprintln!(
            "LIFTPATH	pass={pass_id}	{}	flat	{}..{}",
            proto.debug_name.as_deref().unwrap_or("?"),
            start,
            end
        );
    }
    // Prevent exponential nesting from recursive inline-if lifting
    if depth > 50 {
        stmts.push(Stat::Comment(format!(
            "-- max nesting depth reached at [{}-{})",
            start, end
        )));
        return;
    }

    let code = &proto.code;
    let mut pc = start;
    // Track pending FastCall builtin ID so the next CALL can use it
    let mut pending_fastcall: Option<(u8, usize)> = None; // (builtin_id, target_reg)
                                                          // A CALL with nresults==0 produces a VARIABLE number of results, but it is
                                                          // materialized as a plain `local` (so the expression is not duplicated at
                                                          // every use site), which loses its multret-ness. Remember where that
                                                          // statement went so an immediately following RETURN can fold it back in.
                                                          // (result_reg, index into `stmts`)
                                                          //
                                                          // Deliberately narrow: the slot is cleared at the start of EVERY
                                                          // instruction, so it only ever survives into the instruction directly
                                                          // after the CALL. That is the shape the compiler emits for
                                                          // `return a, f(...)`, and it makes it impossible to attach an unrelated
                                                          // call to a RETURN across a branch or label — a silent semantic
                                                          // corruption that would be very hard to spot.
    let mut pending_multret: Option<(usize, usize)> = None;
    // p3f_w1: register A of a multret `GETVARARGS A 0` executed by the
    // PREVIOUS instruction. Its consumer (CALL B=0 / RETURN B=0 / SETLIST C=0)
    // reads R(start)..R(A) and nothing above: the varargs are always the LAST
    // value of the range. Without this the consumers scanned upward and
    // swallowed stale registers (`{ n = 1, ... }` -> `{ n = 1, [1] = ...,
    // [2] = 1 }`, the `1` being the stale LOADN of `n`). Same narrow lifetime
    // as `pending_multret`: it survives only into the next real instruction.
    let mut pending_vararg_top: Option<usize> = None;
    // Registers this range explicitly wrote with LOADNIL. `RegVal::Expr(Expr::Nil)`
    // alone cannot distinguish a real `f(x, nil)` argument from a stale nil left
    // over in an adjacent register, so the trailing-nil leak guard below used to
    // discard genuine nil arguments (`tostring(nil)` became `tostring()`).
    let mut explicit_nil_regs: std::collections::HashSet<usize> = std::collections::HashSet::new();
    // Phase C1: per-instruction budget accounting. Records how many Stats
    // this dispatch loop appended since the previous tick, and stops early
    // once the proto-wide cap has been hit.
    let mut last_len = stmts.len();
    let mut watch_prev: Option<String> = None;
    // `[start, pc)` write mask for the two parked-read flushes, built once and
    // extended as `pc` advances (was a full rescan per effect: quadratic).
    let mut written_cache = RegsWrittenCache::new(start);
    while pc < end && pc < code.len() {
        // Charge the budget for whatever got appended during the previous
        // instruction. `note_stmts_pushed` stamps the sentinel comment and
        // trims the block the moment we cross [`MAX_STMTS_PER_PROTO`].
        let delta = stmts.len().saturating_sub(last_len);
        if delta > 0 {
            note_stmts_pushed(stmts, delta);
        }
        if stmt_budget_tripped() {
            return;
        }
        last_len = stmts.len();
        // Consume (and thereby clear) any multret CALL recorded by the
        // PREVIOUS instruction. Only the Return arm looks at this.
        // Register watch: LUAU_REG_WATCH=<n> reports every change to regs[n]
        // with the pc that produced it. Placed at the loop boundary so it sees
        // writes from EVERY handler rather than one site.
        if let Ok(w) = std::env::var("LUAU_REG_WATCH") {
            if let Ok(w) = w.parse::<usize>() {
                if w < regs.len() {
                    let now = format!("{:?}", regs[w]);
                    if Some(&now) != watch_prev.as_ref() {
                        // Proto identity is REQUIRED here: pc numbering restarts
                        // per proto, and correlating a WATCH line with a PC dump
                        // from a different proto is exactly how rotation 47
                        // concluded a table died where it had not.
                        eprintln!(
                            "WATCH pass={} proto={}@{} reg={} before_pc={} value={}",
                            pass_id,
                            proto.debug_name.as_deref().unwrap_or("?"),
                            proto.line_defined,
                            w,
                            pc,
                            &now[..now.len().min(80)]
                        );
                        watch_prev = Some(now);
                    }
                }
            }
        }
        let multret_from_prev = pending_multret.take();
        // A default load the if-lift already folded into `c and X or V`.
        if let Some(&w) = ctx.default_merged_values.get(&(proto_index, pc)) {
            pc += w;
            continue;
        }
        let insn = code[pc];
        let op = LuauOpcode::from_u8(insn_op(insn));
        let a = insn_a(insn) as usize;
        let b = insn_b(insn) as usize;
        let c = insn_c(insn) as usize;
        // v12 can pad with NOP words; a NOP does not end the multret window.
        let vararg_top_from_prev = if op == LuauOpcode::Nop {
            pending_vararg_top
        } else {
            pending_vararg_top.take()
        };
        let d = insn_d(insn);
        crate::decompiler::walk_cover::note(
            proto.debug_name.as_deref().unwrap_or("?"),
            proto.line_defined,
            pc,
        );
        // LUAU_PC_WINDOW=lo-hi dumps the opcode stream for one pc range, so a
        // value loss localised by LUAU_REG_WATCH can be attributed to the
        // instruction (and therefore the region) that caused it.
        if let Ok(win) = std::env::var("LUAU_PC_WINDOW") {
            if let Some((lo, hi)) = win.split_once('-') {
                if let (Ok(lo), Ok(hi)) = (lo.parse::<usize>(), hi.parse::<usize>()) {
                    if pc >= lo && pc <= hi {
                        eprintln!(
                            "PC proto={}@{} {:>4} {:?} a={} b={} c={}",
                            proto.debug_name.as_deref().unwrap_or("?"),
                            proto.line_defined,
                            pc,
                            op,
                            a,
                            b,
                            c
                        );
                    }
                }
            }
        }
        let e = insn_e(insn);
        // Upstream v9+ userdata accessors are GETTABLEKS / SETTABLEKS / NAMECALL
        // with a 16-bit AUX constant index. `remap_chunk` already rewrites them;
        // this keeps a chunk that reached the lifter without that remap on the
        // same handlers instead of a second, divergent copy of them.
        let (op, aux_mask) = match op {
            LuauOpcode::GetUdataKS => (LuauOpcode::GetTableKS, 0xFFFFu32),
            LuauOpcode::SetUdataKS => (LuauOpcode::SetTableKS, 0xFFFF),
            LuauOpcode::NameCallUdata => (LuauOpcode::NameCall, 0xFFFF),
            other => (other, u32::MAX),
        };
        let aux = if op.has_aux() && pc + 1 < code.len() {
            Some(code[pc + 1] & aux_mask)
        } else {
            None
        };
        if !env_flag_cached(&NO_FLUSH_READS, "LUAU_NO_FLUSH_READS") {
            flush_parked_reads_before_effect(
                ctx,
                proto,
                proto_index,
                op,
                a,
                b,
                c,
                pc,
                start,
                regs,
                locals,
                stmts,
                &mut written_cache,
            );
        }
        if !env_flag_cached(&NO_STALE_NAME_FLUSH, "LUAU_NO_STALE_NAME_FLUSH") {
            flush_parked_reads_of_overwritten_local(
                ctx,
                proto,
                proto_index,
                op,
                a,
                pc,
                start,
                regs,
                locals,
                stmts,
                &mut written_cache,
            );
        }

        // An instruction that gives an UPVALUE-ALIAS register a value of its
        // own, with no SETUPVAL storing it back, must not reuse the upvalue's
        // name as the write target (the output would assign to an upvalue the
        // bytecode never stores). Armed per instruction; see `alias_retire`.
        locals.clear_alias_retire();
        locals.arm_tail_pin(pc);
        if std::env::var("LUAU_V55_TRACE").is_ok()
            && matches!(locals.current_name(a), Some(n) if n == "v54" || n == "v55")
        {
            eprintln!("V55 pc={} a={} op={:?} cur={:?} alias_upval={:?} start={} end={} in_loop={}",
                pc, a, op, locals.current_name(a), locals.alias_upval_of(a),
                start, end, in_loop);
        }
        if op != LuauOpcode::GetUpval && !matches!(op, LuauOpcode::LoadB) && op_writes_a(op) {
            if let Some((upval, alias, loaded_at)) = locals.alias_upval_of(a) {
                // Retire only when the write cannot be observed past the join
                // of the range being lifted: a fresh local declared inside an
                // arm or a loop body is scoped to it, so a value the register
                // carries OUT of the range (read after `end`) or INTO the next
                // iteration (alias loaded before this loop body) would be lost.
                // A conditional branch that ENDS the range (a guard link's
                // test) consumes the new value as the `if` condition, at the
                // level where the fresh local is declared, so its read is not
                // an escape; reads in either successor still are.
                let live_end = match code.get(end).map(|&w| LuauOpcode::from_u8(insn_op(w))) {
                    Some(bop)
                        if start != 0
                            && end > pc
                            && is_control_flow_op(bop)
                            && !matches!(
                                bop,
                                LuauOpcode::Jump | LuauOpcode::JumpBack | LuauOpcode::JumpX
                            ) =>
                    {
                        end + if bop.has_aux() { 2 } else { 1 }
                    }
                    _ => end,
                };
                let confined = (start == 0
                    || !reg_live_after(
                        code,
                        pc + if op.has_aux() { 2 } else { 1 },
                        a,
                        start,
                        live_end,
                    ))
                    && (!in_loop || loaded_at >= start)
                    && alias_reaches(code, loaded_at, pc)
                    && !consumer_writes_param(code, pc, a, proto.num_params as usize);
                if std::env::var("LUAU_V55_TRACE").is_ok()
                    && (alias == "v54" || alias == "v55")
                {
                    eprintln!("GUARD pc={} a={} op={:?} confined={} live_after={} in_loop={} loaded_at={} start={} end={} alias_reaches={} consumer_param={} stored_back={}",
                        pc, a, op, confined,
                        !(start == 0 || !reg_live_after(code, pc + if op.has_aux() { 2 } else { 1 }, a, start, live_end)),
                        in_loop, loaded_at, start, end,
                        alias_reaches(code, loaded_at, pc),
                        consumer_writes_param(code, pc, a, proto.num_params as usize),
                        upval_stored_back(code, pc, a, upval));
                }
                // A write to the upvalue anywhere in the proto (even past
                // the first Return, in a later arm) makes this load a view
                // of the real upvalue, not a confined local copy: retiring
                // the alias would mint a fresh name for the then-arm read
                // while the else-arm write kept the upvalue's own name.
                if confined && !upval_stored_back(code, pc, a, upval)
                    && super::setupval_count(proto, upval as u8) == 0
                {
                    let fresh = ctx.name_distinct_from(proto, a as u8, pc, &alias);
                    let proto_key = proto as *const _ as usize;
                    locals.begin_alias_retire(proto_key, a, alias, fresh);
                }
            }
        }

        // Ensure register vector is large enough for any operand we might access
        let max_reg = a.max(b).max(c) + 1;
        if max_reg > regs.len() {
            regs.resize(max_reg + 8, RegVal::Unknown);
        }

        if ctx.preloaded_exit_loads.contains(&(proto_index, pc)) {
            pc += 1;
            continue;
        }
        match op {
            LuauOpcode::Nop | LuauOpcode::Break | LuauOpcode::Coverage
            | LuauOpcode::NativeCall | LuauOpcode::CloseUpvals
            | LuauOpcode::PrepVarargs | LuauOpcode::Capture
            // remap_chunk rewrites FASTPCALL to FASTCALL, so this is unreachable in
            // practice; listed so the match stays exhaustive.
            | LuauOpcode::FastPCall
            // The userdata forms are aliased to their table forms above, and
            // `remap_chunk` rewrites CMPPROTO to a JUMP onto the generic path, so
            // neither reaches this match after a normal decode. FINCONSTRUCT
            // (v100) is a fastcall-shaped mirror of the CALL that follows it and
            // is skipped like one. Listed so the match stays exhaustive.
            | LuauOpcode::GetUdataKS | LuauOpcode::SetUdataKS
            | LuauOpcode::NameCallUdata | LuauOpcode::CmpProto
            | LuauOpcode::FinConstruct => {}

            LuauOpcode::LoadNil => {
                // A pinned register's nil write is as much a write as any
                // other: emit `<bound> = nil` (and do NOT mark the register
                // as an explicit-nil park — it still holds its binding).
                if ctx.default_merged_loads.contains(&(proto_index, pc)) {
                    // The if-lift already declared the merged value (`c and X or nil`).
                } else if pinned_write_consumed(ctx, code, regs, locals, stmts, a, pc, Expr::Nil) {
                    // consumed
                } else {
                    // Just store nil in register for inlining — don't emit `local vN = nil`.
                    // Downstream code that uses this register will inline the nil.
                    // This matches LOADK's store_complex behavior (nil is "simple").
                    regs[a] = RegVal::Expr(Expr::Nil);
                    explicit_nil_regs.insert(a);
                }
            }
            LuauOpcode::LoadB => {
                if c != 0 {
                    // Boolean chain: branch skips over the next LOADB so both
                    // paths assign the same register.  Must emit a statement
                    // (local / assign) so the two assignments are visible.
                    emit_local_or_assign(ctx, proto, regs, locals, stmts, a, pc, Expr::Bool(b != 0));
                    pc += c;
                } else {
                    // Standalone boolean load -- keep in register for inlining
                    // (e.g. `foo(true)` instead of `local v5 = true; foo(v5)`).
                    store_complex(ctx, proto, regs, locals, stmts, a, pc, Expr::Bool(b != 0));
                }
            }
            LuauOpcode::LoadN => {
                // Integer literal -- keep in register for inlining
                // (e.g. `foo(100)` instead of `local v5 = 100; foo(v5)`).
                store_complex(ctx, proto, regs, locals, stmts, a, pc, Expr::Number(d as f64));
            }
            LuauOpcode::LoadK => {
                let d_unsigned = d as u16 as usize;
                let expr = if let Some(k) = proto.constants.get(d_unsigned) {
                    constant_to_expr(k, &ctx.chunk.strings, &proto.constants)
                } else {
                    // Constant index out of range — try chunk.strings as fallback
                    // (handles cases where D is actually a string table reference)
                    get_const_expr(proto, &ctx.chunk.strings, d_unsigned as u32)
                };
                // Use store_complex so simple constants (strings, numbers, bools)
                // stay in the register for inlining at the use site, rather than
                // emitting an unnecessary `local vN = "..."` statement. This prevents
                // the "string-as-object" pattern where LOADK's string gets materialized
                // as a named variable and then used as a table object by GETTABLEKS/
                // SETTABLEKS/NAMECALL.
                let loads_nil_const = matches!(proto.constants.get(d_unsigned), Some(Constant::Nil));
                store_complex(ctx, proto, regs, locals, stmts, a, pc, expr);
                // p11_w27: a nil constant loaded by LOADK is as deliberate as a
                // LOADNIL (`table.insert(t, nil)`). Without the marker the call
                // collector reads the register as a stale leak and trims the
                // trailing nil argument.
                if loads_nil_const
                    && p11_w27_nil_const_arg_enabled()
                    && matches!(regs.get(a), Some(RegVal::Expr(Expr::Nil)))
                {
                    explicit_nil_regs.insert(a);
                }
            }
            LuauOpcode::LoadKX => {
                if let Some(kidx) = aux {
                    // Special-case Closure constants: lift the child proto body
                    // so we get `function(...) ... end` instead of `<closure>`.
                    let expr = if let Some(Constant::Closure(child_const_idx)) =
                        proto.constants.get(kidx as usize)
                    {
                        // LBC_CONSTANT_CLOSURE stores a DIRECT chunk.protos index (not a
                        // child_protos local index like DupClosure's D operand).
                        let global_idx = *child_const_idx as usize;
                        if let Some(child) = ctx.chunk.protos.get(global_idx) {
                            let is_recursive = ctx.proto_stack.contains(&global_idx);
                            if is_recursive {
                                Expr::Function {
                                    params: vec![],
                                    is_vararg: child.is_vararg,
                                    body: vec![Stat::Comment("-- recursive closure".to_string())],
                                }
                            } else {
                                // B0.64: child-proto param names must come from
                                // the child's hint cache, not the parent's.
                                // But analyze_register_usage (which populates
                                // that cache) runs INSIDE lift_proto_inner, so
                                // we have to lift body first, THEN compute
                                // params while current_proto_index is the
                                // child's. lift_proto_inner restores
                                // current_proto_index before returning, so we
                                // swap again for param extraction.
                                // B0.135c: lift_proto_inner owns the proto_stack
                                // push/pop (B0.134b). No need to push here — doing
                                // so would duplicate the stack entry (cosmetic only,
                                // contains() unaffected, but misleading in diagnostics).
                                let body = lift_proto_inner(ctx, child, global_idx, depth + 1);
                                let saved = ctx.current_proto_index;
                                ctx.current_proto_index = Some(global_idx);
                                let params: Vec<String> = (0..child.num_params)
                                    .map(|i| ctx.reg_name(child, i, 0))
                                    .collect();
                                ctx.current_proto_index = saved;
                                Expr::Function { params, is_vararg: child.is_vararg, body }
                            }
                        } else if let Some(k) = proto.constants.get(kidx as usize) {
                            // Closure index out-of-range in chunk.protos — fall
                            // back to the constant as-is (bounds-checked).
                            constant_to_expr(k, &ctx.chunk.strings, &proto.constants)
                        } else {
                            // Malformed bytecode — emit nil sentinel.
                            Expr::Nil
                        }
                    } else if let Some(k) = proto.constants.get(kidx as usize) {
                        constant_to_expr(k, &ctx.chunk.strings, &proto.constants)
                    } else {
                        // Constant index out of range — try chunk.strings as fallback
                        get_const_expr(proto, &ctx.chunk.strings, kidx)
                    };
                    store_complex(ctx, proto, regs, locals, stmts, a, pc, expr);
                }
            }
            LuauOpcode::Move => {
                // Copy the expression from source register.
                // If the source is a named reference, just propagate it.
                // If the source is a complex unnamed expression, give the
                // destination a name to prevent future duplication.
                // Table literals are kept pending so SETTABLEKS can fill them in-place.
                let src_expr = reg_expr(regs, b);
                // A loop-carried register that `premateralize_loop_carried`
                // bound to a real local keeps its identity: copy-propagating
                // over it drops the assignment entirely and silently rebinds the
                // name. `acc = bit32.bxor(...)` compiles to `CALL R4` +
                // `MOVE R0 R4`, and swallowing that MOVE left `acc` never
                // updated while `acc`'s later reads resolved to the loop-body
                // temp.
                //
                // A pending TABLE source is emitted too (`bound = {..}`), and the
                // source register is re-pointed at `bound` so both registers keep
                // ONE identity (a later SETTABLEKS through either register emits
                // `bound.k = v`, never fills a throwaway clone). Excluding tables
                // here parked the literal in the pinned slot, both arms of the
                // diamond reached the join holding structurally different
                // pending tables, and `merge_regs` reset the slot to Unknown --
                // dropping the table AND every field written into it. Measured
                // on PS99 `Library_Universal_Charms` (and 17 sibling
                // `Library_Universal_*` modules sharing the template): each arm
                // is `DUPTABLE R3 ; SETTABLEKS R3."GetPower" R4 ; MOVE R1 R3`
                // into the nil-seeded, pinned merge slot R1, and the post-join
                // `table.freeze(R1)` read an unbound `v1`. Only a literal that
                // is still UNCONSUMED qualifies (`pending_table_unconsumed`):
                // re-emitting one that was already stored or passed somewhere
                // would mint a second object; that case keeps the old park.
                // And, as in `pinned_write_consumed`, the register must hold
                // its OWN tracked binding: PS99 `CustomPet` initSerialFX pinned
                // R14 under an inner seed `sel14` while the tracker still bound
                // R14 to the outer `rainbowDecals3`; writing the table into the
                // inner shadow lost the outer variable entirely (it const-folded
                // to nil at every later read). Finally, if this MOVE or any
                // sibling arm MOVE into the same merge register sits in the
                // body of an OR-guarded `if`, the whole merge keeps the park
                // (`table_move_blocked`): only the statement-free phi path
                // recovers that guard, and a partial recovery would hide the
                // arm that is still lost.
                // p3f_w1: a table built from a multret `...` (`t = {...}`) is
                // never re-derivable at a join, so parking it only loses the
                // write: its one read inlines a fresh `({...})` and the
                // variable keeps its OLD value for every later read. Measured
                // on ldv2 05def462ee8ab5a2 (VM handler 185, pc 1095: `NEWTABLE
                // R25; GETVARARGS R26 all; SETLIST; MOVE R6 R25`, R6 = the VM
                // state var read again by a later handler). Such a MOVE keeps
                // its assignment even when the OR-guard merge is blocked.
                let vararg_table = matches!(&src_expr, Expr::Table { fields }
                    if fields.iter().any(|f| matches!(f, TableField::Sequential(Expr::Varargs))));
                let table_ok = match &src_expr {
                    Expr::Table { .. } => {
                        pending_table_unconsumed(code, pc, b)
                            && (vararg_table || !table_move_blocked(code, pc, a))
                            && matches!(
                                regs.get(a),
                                Some(RegVal::Expr(Expr::Name(n)))
                                    if locals.current_name(a) == Some(n.as_str())
                            )
                    }
                    _ => true,
                };
                if std::env::var("LUAU_MOVE_TRACE").is_ok() {
                    eprintln!("MOVE pc={} a={} b={} pinned={} table_ok={} unconsumed={} blocked={} cur={:?} dst={:?} src={:?}", pc, a, b, ctx.is_pinned_reg(a as u8, pc), table_ok, pending_table_unconsumed(code, pc, b), table_move_blocked(code, pc, a), locals.current_name(a),regs.get(a).map(|v| format!("{:?}", v).chars().take(60).collect::<String>()), format!("{:?}", src_expr).chars().take(60).collect::<String>());
                }
                let pinned_dest = match regs.get(a) {
                    Some(RegVal::Expr(Expr::Name(n)))
                        if ctx.is_pinned_reg(a as u8, pc)
                            && table_ok
                            && !matches!(&src_expr, Expr::Name(s) if *s == *n) =>
                    {
                        Some(n.clone())
                    }
                    _ => None,
                };
                if let Some(bound) = pinned_dest {
                    let src_is_table = matches!(&src_expr, Expr::Table { .. });
                    if src_is_table && std::env::var("LUAU_TABLEPIN_TRACE").is_ok() {
                        eprintln!(
                            "TABLEPIN\t{}\tpc={}\tdst=R{}\tsrc=R{}\tbound={}\tcurrent={:?}",
                            proto.debug_name.as_deref().unwrap_or("?"),
                            pc,
                            a,
                            b,
                            bound,
                            locals.current_name(a)
                        );
                    }
                    stmts.push(Stat::Assign {
                        targets: vec![Expr::Name(bound.clone())],
                        values: vec![src_expr],
                    });
                    regs[a] = RegVal::Expr(Expr::Name(bound.clone()));
                    if src_is_table && b != a && b < regs.len() {
                        regs[b] = RegVal::Expr(Expr::Name(bound));
                    }
                    pc += 1;
                    continue;
                }
                // A copy of an overlapped-diamond shadow (`MOVE R4 R5` after the
                // `a and <arith> or c` join) must be a real local when R5 is
                // rewritten while R4 is still read: the rewrite is emitted as an
                // assignment to the shared name and would change the alias.
                if let Expr::Name(n) = &src_expr {
                    if b != a
                        && (super::is_overlap_seed(proto, n) || super::is_cond_join(proto, pc))
                        && super::move_alias_goes_stale(code, pc, a, b)
                    {
                        // A FRESH name: the register's own earlier binding may still
                        // be read by pending expressions (`v42 + 0.46832`).
                        let fresh = ctx.gen_scoped_name(&format!("sel{}", a));
                        let copy_name = locals.reseed_shadow(a, &fresh);
                        stmts.push(Stat::Local { names: vec![copy_name.clone()], values: vec![src_expr] });
                        regs[a] = RegVal::Expr(Expr::Name(copy_name));
                        pc += 1;
                        continue;
                    }
                }
                // `local y = x; if c then y = x / d end; use(y)`: the copy is its
                // own variable when its register is next written inside a
                // conditional arm and read at that arm's join. As an alias the
                // arm write had no binding (a dead `local x2 = x / d`) and the
                // join read `x` (DQR Ui_trading formatGoldNumber).
                if let Expr::Name(n) = &src_expr {
                    if b != a
                        && std::env::var_os("LUAU_NO_MOVE_ARM_COPY").is_none()
                        && locals.current_name(b) == Some(n.as_str())
                        && move_copy_rewritten_in_arm(code, pc, a, b, false)
                    {
                        // The source is dead after the copy: the copy IS the
                        // variable from here on, so it keeps the source's name.
                        if !reg_read_before_overwrite(code, pc + 1, b) {
                            locals.record_name(a, n);
                            regs[a] = RegVal::Expr(src_expr);
                            pc += 1;
                            continue;
                        }
                        let fresh = ctx.gen_scoped_name(n);
                        let copy_name = locals.reseed_shadow(a, &fresh);
                        stmts.push(Stat::Local { names: vec![copy_name.clone()], values: vec![src_expr] });
                        regs[a] = RegVal::Expr(Expr::Name(copy_name));
                        pc += 1;
                        continue;
                    }
                }
                match &src_expr {
                    Expr::Name(_) | Expr::Nil | Expr::Bool(_) | Expr::Number(_)
                    | Expr::String(_) | Expr::Varargs | Expr::Table { .. } => {
                        regs[a] = RegVal::Expr(src_expr);
                    }
                    _ => {
                        // Complex expression being moved — emit a local so it gets a name
                        store_complex(ctx, proto, regs, locals, stmts, a, pc, src_expr);
                    }
                }
            }

            LuauOpcode::GetGlobal => {
                // GETGLOBAL A C [AUX]: K[AUX] is the global name (VM_KV(aux));
                // C is a hash slot, so D = C<<8 is NOT an index. See
                // resolve_global_name for the rule and its evidence.
                // When all resolution fails, the instruction is likely a misaligned
                // data word — absorb silently instead of emitting garbage.
                if let Some(name) = resolve_global_name(proto, &ctx.chunk.strings, d, aux) {
                    // A global read into a pinned register is a write like any
                    // other — emit it, or the join annihilates it.
                    if !pinned_write_consumed(ctx, code, regs, locals, stmts, a, pc, Expr::Name(name.clone())) {
                        regs[a] = RegVal::Expr(Expr::Name(name));
                    }
                } else {
                    record_last_value(a, &regs[a]);
                    regs[a] = RegVal::Unknown;
                    crate::decompiler::mint_trace::note_unknown("UNK_GETGLOBAL_UNRESOLVED", a);
                }
            }
            LuauOpcode::SetGlobal => {
                // SETGLOBAL A D [AUX]: same encoding as GETGLOBAL.
                if let Some(name) = resolve_global_name(proto, &ctx.chunk.strings, d, aux) {
                    // B0.127: sanitize stdlib-name strings in assignment value.
                    emit_assign(stmts, Expr::Name(name), sanitize_leaked_global_string(reg_expr(regs, a)));
                }
                // If all resolution fails, suppress the assignment entirely --
                // the instruction is likely misaligned AUX data, not a real SETGLOBAL.
            }

            LuauOpcode::GetUpval => {
                let name = ctx.upval_name(proto, proto_index, b as u8);
                if std::env::var("LUAU_GETUPVAL_TRACE").is_ok() {
                    eprintln!("GETUPVAL	{}	pc={}	a={}	pinned={}	retire={}	cur={:?}	reg={:?}",
                        super::current_dce_proto(), pc, a, ctx.is_pinned_reg(a as u8, pc),
                        locals.alias_retire_pending(a), locals.current_name(a),
                        regs.get(a).map(|r| format!("{:?}", r)));
                }
                // A pinned destination register (premateralized branch seed,
                // loop-carried accumulator, or open ref-capture span) must
                // have this write EMITTED: the alias park below never reaches
                // the AST, and inside an arm span the join annihilates it —
                // the RingPulse shape (six GETUPVAL-only arm writes, all
                // lost, six permanently-nil post-join reads).
                if pinned_write_consumed(ctx, code, regs, locals, stmts, a, pc, Expr::Name(name.clone())) {
                    pc += 1;
                    continue;
                }
                // The store is UNCONDITIONAL. It was guarded from Phase B0.52
                // until the compile gate proved the guard wrong (7/628
                // failures, 6 sharing one signature).
                //
                // The guard skipped the store when R[a] was a declared,
                // non-empty local that was not itself an upvalue alias,
                // reasoning that a misdecoded GETUPVAL must not clobber a
                // B0.51-seeded module-table binding. But registers are
                // function-scoped and reuse is routine: a REAL GetUpval into a
                // previously-declared scratch register is everyday bytecode,
                // and skipping the store leaves the register's STALE expression
                // to be read by whatever consumes it next. RootCamera proto 16:
                //
                //     14: SETUPVAL R0 U2      ; isPortrait = X < Y
                //     15: GETUPVAL R0 U3      ; R0 = callback   ← was dropped
                //     16: GETUPVAL R1 U2      ; R1 = isPortrait ← was dropped
                //     17: CALL     R0 args=1  ; callback(isPortrait)
                //
                // lifted as `(X < Y)(X)` — a statement beginning with `(`,
                // which the Luau compiler rejects outright ("ambiguous
                // syntax"). Same signature in five more corpus files, with
                // bases like `(new74 + new74)`, `("Sticker")` and `(0)` on
                // calls and namecalls. When the stale value happened to be a
                // plain name the result still compiled and was silently wrong —
                // the worse outcome.
                //
                // The guard's own history already pointed here: the
                // `holds_upval_alias` disjunct (scratch registers reading two
                // upvalues in a row) and the `reg_is_empty` disjunct (measured:
                // 606 of 1807 hoisted-never-assigned names) each widened the
                // store because the drop was found doing damage. Storing
                // unconditionally completes that arc. If a misdecoded GetUpval
                // ever does clobber a live module-table binding, the damage is
                // a VISIBLE wrong name at the table's use sites — strictly
                // better than an invisible stale expression at the call site.
                // The register is about to be modified in place inside a
                // conditional arm or loop body with no SETUPVAL: it is a
                // private COPY of the upvalue, not an alias. Declare the copy
                // here so the in-place write targets it, never the upvalue.
                // Likewise when the upvalue is overwritten (SETUPVAL from
                // another register) while this register still holds the old
                // value and is read afterwards: it is a snapshot.
                // Also a copy that an arm overwrites and the join reads
                // (`local n = anim; if not k then n = "idle" end`, BloxFruits
                // Animate stepAnimate): as an alias the arm's write was lost.
                let arm_rewritten = std::env::var_os("LUAU_NO_UPVAL_ARM_COPY").is_none()
                    && { let __nv = proto_never_setupvals(code, b);
                    move_copy_rewritten_in_arm(
                        code,
                        pc,
                        a,
                        NO_SOURCE_REG,
                        !env_flag_cached(&NO_UPVAL_ORARM_COPY, "LUAU_NO_UPVAL_ORARM_COPY")
                            && __nv,
                    ) };
                if copy_modified_in_arm_or_loop(code, pc, a, b)
                    || arm_rewritten
                    || (std::env::var("LUAU_NO_UPVAL_SNAPSHOT").is_err()
                        && copy_read_after_setupval(code, pc, a, b))
                    // p9_w21: captured BY VALUE before any rewrite: the closure
                    // keeps this value even after the upvalue moves on
                    // (`local token = gen; task.spawn(function() if token ~=
                    // gen ...`). As an alias the child compared `gen ~= gen`.
                    || (super::capture_snapshot::enabled()
                        && super::capture_snapshot::val_captured_before_rewrite(code, pc, a))
                {
                    // Reserve the copy's name so no later register is given it.
                    let fresh = ctx.gen_scoped_name(&name);
                    let proto_key = proto as *const _ as usize;
                    locals.begin_alias_retire(proto_key, a, name.clone(), fresh.clone());
                    let (_, copy_name) = locals.classify_write(a, &fresh);
                    regs[a] = RegVal::Expr(Expr::Name(copy_name.clone()));
                    stmts.push(Stat::Local {
                        names: vec![copy_name],
                        values: vec![Expr::Name(name.clone())],
                    });
                    pc += 1;
                    continue;
                }
                regs[a] = RegVal::Expr(Expr::Name(name.clone()));
                // The register is now an ALIAS of an existing binding (the
                // upvalue), not a fresh slot. Without recording that, the
                // read-modify-write `GETUPVAL / ADDK / SETUPVAL` lowered its
                // middle step through `needs_local` and emitted
                // `local hits = hits + 1` — a shadow that made the following
                // `hits = hits` a self-assign, which dead-store elimination
                // deleted, silently dropping the upvalue write entirely.
                locals.pre_declare(a);
                locals.record_alias_name(a, &name);
                locals.record_alias_upval(a, b, pc);
            }
            LuauOpcode::SetUpval => {
                // Phase C2 pass #1 — SETUPVAL upval backscan.
                //
                // `SETUPVAL U(b) = R(a)` strongly implies the upvalue at slot
                // `b` is semantically the value held by R(a).  If R(a) carries
                // a meaningful `Expr::Name(n)` (from GETIMPORT / GETGLOBAL /
                // MOVE-propagation / GETTABLEKS / NAMECALL etc.) AND the
                // current proto has no name recorded for slot `b` yet, adopt
                // `n` as the inferred upvalue name.  This mirrors Medal's
                // pre-populate-from-debug-info trick but drives it from
                // SETUPVAL evidence, which survives strip.
                //
                // Collisions: the FIRST name wins — later stores are more
                // likely to be mutations than initializations.  The test
                // `c2_setupval_first_name_wins_on_collision` locks this.
                //
                // Propagation to child closures: `upval_parent_links` maps
                // `child_idx -> Vec<(child_slot, parent_idx, parent_slot)>`.
                // When we name slot `b` of the current proto, any child that
                // captured (parent_idx==proto_index, parent_slot==b) inherits
                // the name on its own slot if it was still empty.  We reuse
                // the existing two-phase plumbing — do NOT invent new links.
                let upval_idx = b;
                if upval_idx < proto.num_upvalues as usize {
                    if let RegVal::Expr(Expr::Name(ref candidate)) = regs[a] {
                        // p4_w5: `tbl` / `tblN` is the name the lifter mints for
                        // a bound table constructor, not evidence of what the
                        // upvalue is. Adopting it renames the upvalue to the
                        // local, turning `eventLog = tbl` into `tbl = tbl`,
                        // which is dropped as a self-assignment.
                        let is_generic_placeholder_name = is_generic_placeholder(candidate)
                            || super::is_minted_table_name(candidate);
                        if !candidate.is_empty()
                            && is_valid_luau_identifier(candidate)
                            && !is_stdlib_shadow_name(candidate)
                            && !is_generic_placeholder_name
                        {
                            // 1. Record on the current proto if the slot is
                            //    still empty (first-wins on collision).
                            let num_upvals = proto.num_upvalues as usize;
                            let entry = ctx
                                .inferred_upvalue_names
                                .entry(proto_index)
                                .or_insert_with(|| vec![String::new(); num_upvals]);
                            if entry.len() < num_upvals {
                                entry.resize(num_upvals, String::new());
                            }
                            if entry[upval_idx].is_empty() {
                                entry[upval_idx] = candidate.clone();

                                // 2. Propagate to any child closure whose
                                //    upval_parent_links record a capture of
                                //    (proto_index, upval_idx).
                                //
                                //    Two-step read/write to avoid holding a
                                //    mutable borrow of `ctx.upval_parent_links`
                                //    while we mutate `inferred_upvalue_names`.
                                let updates: Vec<(usize, usize)> = ctx
                                    .upval_parent_links
                                    .iter()
                                    .flat_map(|(child_idx, links)| {
                                        let child_idx = *child_idx;
                                        links.iter().filter_map(move |(cs, pi, pu)| {
                                            if *pi == proto_index && *pu as usize == upval_idx {
                                                Some((child_idx, *cs))
                                            } else {
                                                None
                                            }
                                        })
                                    })
                                    .collect();
                                let name_to_set = candidate.clone();
                                for (child_idx, child_slot) in updates {
                                    if let Some(child_names) =
                                        ctx.inferred_upvalue_names.get_mut(&child_idx)
                                    {
                                        if let Some(slot) = child_names.get_mut(child_slot) {
                                            if slot.is_empty() || slot.starts_with("upval_") {
                                                *slot = name_to_set.clone();
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }
                }

                let name = ctx.upval_name(proto, proto_index, b as u8);
                ctx.stored_upvalue_names.entry(proto_index).or_default().insert(name.clone());
                // B0.127: sanitize stdlib-name strings in assignment value.
                emit_assign(stmts, Expr::Name(name), sanitize_leaked_global_string(reg_expr(regs, a)));
            }

            LuauOpcode::GetImport => {
                // GETIMPORT A D [AUX]
                // AUX and K[D] both contain packed import path: count<<30 | id0<<20 | id1<<10 | id2
                // The 10-bit IDs (id0, id1, id2) are 0-based indices into proto.constants,
                // where each referenced constant should be a Constant::String. The Luau
                // compiler adds each path component as a String constant to k[], then packs
                // those k[] indices into the Import u32. The VM resolves them via k[id].
                // K[D] is an Import constant in proto.constants whose u32 value has the same format.
                let import_val = aux.unwrap_or_else(|| {
                    let d_unsigned = d as u16 as usize;
                    match proto.constants.get(d_unsigned) {
                        Some(Constant::Import(v)) => *v,
                        _ => 0,
                    }
                });

                // Also try K[D] as Import constant for the packed value
                let import_val2 = {
                    let d_unsigned = d as u16 as usize;
                    match proto.constants.get(d_unsigned) {
                        Some(Constant::Import(v)) => Some(*v),
                        _ => None,
                    }
                };

                // Resolve packed import IDs to string names.
                // IDs are 0-based indices into proto.constants (the proto's constant
                // table), where each referenced constant should be a Constant::String.
                // This matches the Luau VM which resolves via k[id].
                let resolve_import = |val: u32| -> Vec<String> {
                    let ids = decode_import(val);
                    let expected_count = ids.len();
                    let parts: Vec<String> = ids.iter()
                        .filter_map(|&id| {
                            // Primary: proto.constants (the authoritative source per Luau VM k[id])
                            if let Some(Constant::String(s)) = proto.constants.get(id as usize) {
                                return Some(s.clone());
                            }
                            // Fallback: chunk.strings in case of unusual encoding
                            if let Some(s) = ctx.chunk.strings.get(id as usize) {
                                return Some(s.clone());
                            }
                            None
                        })
                        .collect();
                    // Only return if we resolved ALL expected parts (no partial results)
                    if parts.len() == expected_count { parts } else { vec![] }
                };

                let mut parts = resolve_import(import_val);

                // If primary resolution failed, try the K[D] Import constant value
                if parts.is_empty() {
                    if let Some(val2) = import_val2 {
                        if val2 != import_val {
                            parts = resolve_import(val2);
                        }
                    }
                }

                // If full resolution failed, try partial -- resolve what we can
                if parts.is_empty() {
                    let try_vals = [import_val].into_iter()
                        .chain(import_val2.filter(|v2| *v2 != import_val));
                    for val in try_vals {
                        let ids = decode_import(val);
                        let partial: Vec<String> = ids.iter()
                            .filter_map(|&id| {
                                // Primary: proto.constants (Luau VM k[id])
                                if let Some(Constant::String(s)) = proto.constants.get(id as usize) {
                                    return Some(s.clone());
                                }
                                // Fallback: chunk.strings
                                if let Some(s) = ctx.chunk.strings.get(id as usize) {
                                    return Some(s.clone());
                                }
                                None
                            })
                            .collect();
                        if partial.len() > parts.len() {
                            parts = partial;
                        }
                    }
                }

                // If still empty, try treating K[D] directly as the result
                if parts.is_empty() {
                    let d_unsigned = d as u16 as usize;
                    if let Some(k) = proto.constants.get(d_unsigned) {
                        match k {
                            Constant::String(s) if is_valid_luau_identifier(s) => parts = vec![s.clone()],
                            Constant::Import(v) => {
                                // Resolve through proto.constants (primary, Luau VM k[id])
                                let ids = decode_import(*v);
                                for &id in &ids {
                                    if let Some(Constant::String(s)) = proto.constants.get(id as usize) {
                                        parts.push(s.clone());
                                    } else if let Some(s) = ctx.chunk.strings.get(id as usize) {
                                        parts.push(s.clone());
                                    }
                                }
                            }
                            _ => {}
                        }
                    }
                }

                // Guard: if any resolved part is not a valid identifier, the
                // import resolution produced data strings, not global/field names.
                // Fall through to get_const_expr which emits Expr::String (quoted).
                let all_valid_ids = !parts.is_empty()
                    && parts.iter().all(|p| crate::decompiler::is_import_path_identifier(p));

                let expr = if all_valid_ids && parts.len() == 1 {
                    Expr::Name(parts[0].clone())
                } else if all_valid_ids && parts.len() >= 2 {
                    let mut expr = Expr::Name(parts[0].clone());
                    for part in &parts[1..] {
                        expr = Expr::Field {
                            object: Box::new(expr),
                            field: part.clone(),
                        };
                    }
                    expr
                } else {
                    // Last resort: resolve K[D] as a general constant expression.
                    get_const_expr(proto, &ctx.chunk.strings, d as u16 as u32)
                };
                store_complex(ctx, proto, regs, locals, stmts, a, pc, expr);
            }

            LuauOpcode::GetTable => {
                let expr = Expr::Index {
                    object: Box::new(table_expr(regs, b)),
                    key: Box::new(reg_expr(regs, c)),
                };
                store_complex(ctx, proto, regs, locals, stmts, a, pc, expr);
            }
            LuauOpcode::SetTable => {
                // SETTABLE A B C: R(B)[R(C)] = R(A)  — A=value, B=table, C=key
                // Phase C5: if table is still pending AND the key is a Number/
                // String constant, append inline. Dynamic keys close the pending
                // literal via the fallback path (a statement assign).
                let key_expr = reg_expr(regs, c);
                let val = sanitize_leaked_global_string(reg_expr(regs, a));
                let is_pending_table = matches!(&regs[b], RegVal::Expr(Expr::Table { .. }));
                let key_is_const = matches!(&key_expr, Expr::Number(_) | Expr::String(_));
                if is_pending_table && key_is_const {
                    // Mutated in place: cloning the whole pending field list per
                    // store was O(n^2) on big data tables (0f2030dd2d83e61e, p3c3).
                    if let RegVal::Expr(Expr::Table { fields }) = &mut regs[b] {
                        let new_fields = fields;
                        // Named-field shortcut when key is a valid identifier string.
                        match &key_expr {
                            Expr::String(s) if super::table_reconstruction::is_valid_luau_identifier(s) => {
                                let mut replaced = false;
                                for f in new_fields.iter_mut() {
                                    if let TableField::Named(n, _) = f {
                                        if n == s {
                                            *f = TableField::Named(s.clone(), val.clone());
                                            replaced = true;
                                            break;
                                        }
                                    }
                                }
                                if !replaced {
                                    new_fields.push(TableField::Named(s.clone(), val));
                                }
                            }
                            Expr::Number(n) => {
                                let seq_count = new_fields.iter()
                                    .filter(|f| matches!(f, TableField::Sequential(_)))
                                    .count();
                                if (seq_count + 1) as f64 == *n && *n > 0.0 && n.fract() == 0.0 {
                                    new_fields.push(TableField::Sequential(val));
                                } else {
                                    new_fields.push(TableField::Indexed(Expr::Number(*n), val));
                                }
                            }
                            _ => {
                                new_fields.push(TableField::Indexed(key_expr.clone(), val));
                            }
                        }
                    }
                } else {
                    // Phase B0.51: materialize R(B) as a local if never written.
                    ensure_table_reg_declared(ctx, proto, regs, locals, stmts, b, pc);
                    ensure_lvalue_base_materialized(ctx, proto, regs, locals, stmts, b, pc);
                    let target = Expr::Index { object: Box::new(table_expr(regs, b)), key: Box::new(key_expr) };
                    if !is_self_referential_field_assign(&target, &val) {
                        emit_assign(stmts, target, val);
                    }
                }
            }
            LuauOpcode::GetTableKS => {
                // AUX word holds a 0-based index into proto.constants for the field name
                let field = aux.map(|ax| get_table_string_from_aux(proto, &ctx.chunk.strings, ax))
                    .unwrap_or_else(|| format!("field_{}", c));
                // B0.122: materialize Table/Call/MethodCall base before field read.
                // Without this, `local x = ({}).CFrame` is emitted when register b
                // holds a Table expression — nonsensical and unreadable.
                ensure_lvalue_base_materialized(ctx, proto, regs, locals, stmts, b, pc);
                let expr = Expr::Field {
                    object: Box::new(table_expr(regs, b)),
                    field,
                };
                store_complex(ctx, proto, regs, locals, stmts, a, pc, expr);
            }
            LuauOpcode::SetTableKS => {
                // SETTABLEKS A B AUX: R(B)[K(AUX)] = R(A)  — A=value, B=table, AUX=string key
                let field = aux.map(|ax| get_table_string_from_aux(proto, &ctx.chunk.strings, ax))
                    .unwrap_or_else(|| format!("field_{}", c));
                // B0.127: sanitize stdlib-name strings in assignment value.
                let val = sanitize_leaked_global_string(reg_expr(regs, a));
                if std::env::var_os("LUAU_CALL_TRACE").is_some() && matches!(field.as_str(), "Name" | "Position" | "Parent") {
                    eprintln!("SETTABLEKS pc={pc} field={field} b={b} a={a} val={val:?} regs_a={:?}", regs.get(a));
                }

                // Phase B0.51: if R(B) was never written (typical of
                // module-style patterns where NEWTABLE is unmapped), emit
                // `local vB = {}` first so subsequent `vB.field = val`
                // assigns have a declared target that B0.47/B0.48 can absorb.
                ensure_table_reg_declared(ctx, proto, regs, locals, stmts, b, pc);

                if std::env::var_os("LUAU_CALL_TRACE").is_some() && (110..=134).contains(&pc) {
                    eprintln!("SETTABLEKS pc={pc} field={field} b={b} a={a} regs_b={:?} regs_a={:?}", regs.get(b), regs.get(a));
                }
                // Check if the table is still "pending" (hasn't been emitted as a statement yet).
                // A table is pending if the register contains a Table literal directly (not a Name ref).
                let is_pending_table = matches!(&regs[b], RegVal::Expr(Expr::Table { .. }));

                if is_pending_table {
                    // Table hasn't been emitted yet — we can add the field inline
                    // In place (see SETTABLE): no per-store clone of the field list.
                    if let RegVal::Expr(Expr::Table { fields }) = &mut regs[b] {
                        let new_fields = fields;
                        let mut found = false;
                        for f in new_fields.iter_mut() {
                            if let TableField::Named(name, _) = f {
                                if name == &field {
                                    *f = TableField::Named(field.clone(), val.clone());
                                    found = true;
                                    break;
                                }
                            }
                        }
                        if !found {
                            new_fields.push(TableField::Named(field.clone(), val.clone()));
                        }
                    }
                } else {
                    // Table already emitted as a local/assign — emit field assignment.
                    // B0.117: if the table base is a complex expression (MethodCall, Call,
                    // Function, etc.), materialize it as a local first so the assignment
                    // target is a valid Luau lvalue.
                    ensure_lvalue_base_materialized(ctx, proto, regs, locals, stmts, b, pc);
                    // Suppress self-referential assignments like `pairs.GetService = pairs`
                    // which arise when a NAMECALL is misidentified as SETTABLEKS.
                    let target = Expr::Field { object: Box::new(table_expr(regs, b)), field };
                    // C10e: drop `x.MethodName = y` where MethodName is a
                    // known Roblox Instance method — always a decompiler
                    // artifact (you can't mutate inherited methods).
                    // Self-referential filter: its premise (NAMECALL misread
                    // as SETTABLEKS) needs a guessed opmap. On an exact decode
                    // the store is in the bytecode, but a textual match with
                    // A != B is still just two registers sharing one minted
                    // name, so only the literal `R(B).k = R(B)` (A == B) is
                    // exempt from the filter there.
                    let is_closure_val = matches!(val, Expr::Function { .. });
                    let is_self_ref = !is_closure_val
                        && !(a == b && !is_inferred_opmap_decode())
                        && is_self_referential_field_assign(&target, &val);
                    if !is_self_ref
                        && (is_closure_val || !is_roblox_method_lvalue_artifact(&target))
                    {
                        emit_assign(stmts, target, val);
                    }
                }
            }
            LuauOpcode::GetTableN => {
                // B0.122: materialize complex base before index read.
                ensure_lvalue_base_materialized(ctx, proto, regs, locals, stmts, b, pc);
                let expr = Expr::Index {
                    object: Box::new(table_expr(regs, b)),
                    key: Box::new(Expr::Number((c + 1) as f64)),
                };
                store_complex(ctx, proto, regs, locals, stmts, a, pc, expr);
            }
            LuauOpcode::SetTableN => {
                // SETTABLEN A B C: R(B)[C+1] = R(A)  — A=value, B=table, C=index-1
                // Phase C5: if the table is still pending (regs[b] holds an
                // Expr::Table literal), append the entry inline so
                //     t[1] = a ; t[2] = b ; return t
                // collapses into `return { a, b }` without leaking v\d+ temps.
                // Falls through to the B0.51 path for already-materialized tables.
                let val = sanitize_leaked_global_string(reg_expr(regs, a));
                let idx1 = (c + 1) as f64;
                let is_pending_table = matches!(&regs[b], RegVal::Expr(Expr::Table { .. }));
                if is_pending_table {
                    // In place (see SETTABLE): no per-store clone of the field list.
                    if let RegVal::Expr(Expr::Table { fields }) = &mut regs[b] {
                        let new_fields = fields;
                        // Sequential-part append when key is the next contiguous
                        // 1-based index (counting only Sequential entries already
                        // present). Otherwise emit as Indexed.
                        let seq_count = new_fields.iter()
                            .filter(|f| matches!(f, TableField::Sequential(_)))
                            .count();
                        if (seq_count + 1) as f64 == idx1 {
                            new_fields.push(TableField::Sequential(val));
                        } else {
                            new_fields.push(TableField::Indexed(Expr::Number(idx1), val));
                        }
                    }
                } else {
                    // Phase B0.51: materialize R(B) as a local table if never written.
                    ensure_table_reg_declared(ctx, proto, regs, locals, stmts, b, pc);
                    ensure_lvalue_base_materialized(ctx, proto, regs, locals, stmts, b, pc);
                    let target = Expr::Index { object: Box::new(table_expr(regs, b)), key: Box::new(Expr::Number(idx1)) };
                    if !is_self_referential_field_assign(&target, &val) {
                        emit_assign(stmts, target, val);
                    }
                }
            }

            // ── Arithmetic ──
            // All arithmetic/logic ops use store_complex() to prevent expression
            // duplication cascades (e.g., `game % "game"` garbage in output).
            //
            // B0.71: When A==B==C for Sub/Div/Mod/IDiv, the instruction is
            // provably not real arithmetic (x%x=0, x/x=1, x-x=0 — the Luau
            // compiler would use LOADN instead). These are misidentified
            // Roblox passthrough/type-annotation opcodes. Treat as register
            // propagation (no-op when A==B, copy when A≠B in theory, but
            // A==B==C by definition here).
            LuauOpcode::Add => {
                if a == b && b == c && !lift_self_arith(regs, a) {
                    // B0.73: self-add passthrough guard — Roblox repurposed ADD A,A,A
                    // as type-annotation passthrough (6 corpus hits, all nonsensical).
                    // Phase C4: if the register holds a non-numeric value
                    // (Function or Nil), emit a Comment so the corruption is
                    // visible in the output.
                    maybe_emit_self_arith_guard(regs, stmts, a, insn, "ADD");
                } else {
                    let e = self_or_binop(regs, a, b, c, BinOp::Add); store_complex(ctx, proto, regs, locals, stmts, a, pc, e);
                }
            }
            LuauOpcode::Sub => {
                if a == b && b == c && !lift_self_arith(regs, a) {
                    // B0.71: self-sub passthrough guard
                    maybe_emit_self_arith_guard(regs, stmts, a, insn, "SUB");
                } else {
                    let e = self_or_binop(regs, a, b, c, BinOp::Sub); store_complex(ctx, proto, regs, locals, stmts, a, pc, e);
                }
            }
            LuauOpcode::Mul => {
                if a == b && b == c && !lift_self_arith(regs, a) {
                    // B0.73: self-mul passthrough guard — corpus evidence:
                    //  StatsUtil.lua (12×): callback closures with `v0 * v0` body, no return
                    //  Season.lua (6×): `math.clamp(table * table, ...)` — nonsensical
                    //  PetRender.lua: `v10 * v10 * (v10 * v10)` in GroupIndex context
                    //  Enchanter.lua: `math.rad(CFrame * CFrame)` — nonsensical
                    maybe_emit_self_arith_guard(regs, stmts, a, insn, "MUL");
                } else {
                    let e = self_or_binop(regs, a, b, c, BinOp::Mul); store_complex(ctx, proto, regs, locals, stmts, a, pc, e);
                }
            }
            LuauOpcode::Div => {
                if a == b && b == c && !lift_self_arith(regs, a) {
                    // B0.71: self-div passthrough guard
                    maybe_emit_self_arith_guard(regs, stmts, a, insn, "DIV");
                } else {
                    let e = self_or_binop(regs, a, b, c, BinOp::Div); store_complex(ctx, proto, regs, locals, stmts, a, pc, e);
                }
            }
            LuauOpcode::Mod => {
                if a == b && b == c && !lift_self_arith(regs, a) {
                    // B0.71: self-mod passthrough guard
                    maybe_emit_self_arith_guard(regs, stmts, a, insn, "MOD");
                } else {
                    let e = self_or_binop(regs, a, b, c, BinOp::Mod); store_complex(ctx, proto, regs, locals, stmts, a, pc, e);
                }
            }
            LuauOpcode::Pow => {
                if a == b && b == c && !lift_self_arith(regs, a) {
                    // B0.73: self-pow passthrough guard — corpus evidence:
                    //  arrow.lua: v18 = v18 ^ v18 — self-assignment passthrough
                    //  QuestHUDTask.lua: for i = v6, v3^v3, v5 — nonsensical loop bound
                    //  SiteEventsBoard.lua: v0^v0 & "table" — pow AND string
                    maybe_emit_self_arith_guard(regs, stmts, a, insn, "POW");
                } else {
                    let e = self_or_binop(regs, a, b, c, BinOp::Pow); store_complex(ctx, proto, regs, locals, stmts, a, pc, e);
                }
            }
            LuauOpcode::IDiv => {
                if a == b && b == c && !lift_self_arith(regs, a) {
                    // B0.71: self-idiv passthrough guard
                    maybe_emit_self_arith_guard(regs, stmts, a, insn, "IDIV");
                } else {
                    let e = self_or_binop(regs, a, b, c, BinOp::IDiv); store_complex(ctx, proto, regs, locals, stmts, a, pc, e);
                }
            }

            LuauOpcode::AddK => { let e = mk_binop_k(proto, &ctx.chunk.strings, regs, b, c as u32, BinOp::Add); store_complex(ctx, proto, regs, locals, stmts, a, pc, e); }
            LuauOpcode::SubK => { let e = mk_binop_k(proto, &ctx.chunk.strings, regs, b, c as u32, BinOp::Sub); store_complex(ctx, proto, regs, locals, stmts, a, pc, e); }
            LuauOpcode::MulK => { let e = mk_binop_k(proto, &ctx.chunk.strings, regs, b, c as u32, BinOp::Mul); store_complex(ctx, proto, regs, locals, stmts, a, pc, e); }
            LuauOpcode::DivK => { let e = mk_binop_k(proto, &ctx.chunk.strings, regs, b, c as u32, BinOp::Div); store_complex(ctx, proto, regs, locals, stmts, a, pc, e); }
            LuauOpcode::ModK => { let e = mk_binop_k(proto, &ctx.chunk.strings, regs, b, c as u32, BinOp::Mod); store_complex(ctx, proto, regs, locals, stmts, a, pc, e); }
            LuauOpcode::PowK => { let e = mk_binop_k(proto, &ctx.chunk.strings, regs, b, c as u32, BinOp::Pow); store_complex(ctx, proto, regs, locals, stmts, a, pc, e); }
            LuauOpcode::IDivK => { let e = mk_binop_k(proto, &ctx.chunk.strings, regs, b, c as u32, BinOp::IDiv); store_complex(ctx, proto, regs, locals, stmts, a, pc, e); }

            LuauOpcode::SubRK => {
                // SUBRK A B C: R(A) = K(B) - R(C)  (reversed operand: constant on left)
                let k = get_const_expr(proto, &ctx.chunk.strings, b as u32);
                let e = if !matches!(k, Expr::Number(_)) {
                    k // non-numeric constant = dead code, just use the constant
                } else {
                    Expr::BinOp { left: Box::new(k), op: BinOp::Sub, right: Box::new(reg_expr(regs, c)) }
                };
                store_complex(ctx, proto, regs, locals, stmts, a, pc, e);
            }
            LuauOpcode::DivRK => {
                // DIVRK A B C: R(A) = K(B) / R(C)  (reversed operand: constant on left)
                let k = get_const_expr(proto, &ctx.chunk.strings, b as u32);
                let e = if !matches!(k, Expr::Number(_)) {
                    k // non-numeric constant = dead code, just use the constant
                } else {
                    Expr::BinOp { left: Box::new(k), op: BinOp::Div, right: Box::new(reg_expr(regs, c)) }
                };
                store_complex(ctx, proto, regs, locals, stmts, a, pc, e);
            }

            // B0.73: AND/OR passthrough when B==C (x and x = x, x or x = x).
            // Handles both A==B==C (all same) and A!=B, B==C (idempotent).
            // 27 corpus B==C patterns: Bubble.lua ReplicatedStorage chains, etc.
            LuauOpcode::And => {
                if b == c {
                    let val = regs.get(b).cloned().unwrap_or(RegVal::Unknown);
                    if a < regs.len() { regs[a] = val; }
                } else {
                    let e = mk_binop(regs, b, c, BinOp::And); store_complex(ctx, proto, regs, locals, stmts, a, pc, e);
                }
            }
            LuauOpcode::Or => {
                if b == c {
                    let val = regs.get(b).cloned().unwrap_or(RegVal::Unknown);
                    if a < regs.len() { regs[a] = val; }
                } else {
                    let e = mk_binop(regs, b, c, BinOp::Or); store_complex(ctx, proto, regs, locals, stmts, a, pc, e);
                }
            }
            LuauOpcode::AndK => { let e = mk_binop_k(proto, &ctx.chunk.strings, regs, b, c as u32, BinOp::And); store_complex(ctx, proto, regs, locals, stmts, a, pc, e); }
            LuauOpcode::OrK => { let e = mk_binop_k(proto, &ctx.chunk.strings, regs, b, c as u32, BinOp::Or); store_complex(ctx, proto, regs, locals, stmts, a, pc, e); }

            LuauOpcode::Concat => {
                if a == b && b == c {
                    // B0.73: single-register concat (range B..C = one register) = passthrough.
                } else {
                    // B0.68: build the chained concat through `mk_concat`, which
                    // guards each step against operand types that Luau's `..`
                    // operator cannot consume (Bool, Nil, Function, Table,
                    // Varargs, stdlib-shadow Name). When a guard fires, the
                    // salvage collapses to the valid side, preventing garbage
                    // like `((v1 .. false) .. v3) .. false` from reaching the
                    // emitter.
                    let mut expr = reg_expr(regs, b);
                    for r in (b + 1)..=c {
                        expr = mk_concat(expr, reg_expr(regs, r));
                    }
                    store_complex(ctx, proto, regs, locals, stmts, a, pc, expr);
                }
            }

            LuauOpcode::Not => {
                // B0.70: Roblox repurposed standard NOT (50) as a passthrough
                // (type-annotation propagation, like RbxExt93/94/98).
                // Real logical NOT uses RBX_EXT_96.
                // Evidence: 13,425 spurious `not vN` in corpus — `Stat("Coins", not "Coins")`,
                // `NumberRange.new(not v2, not v9)`, etc. — all contexts requiring values, not booleans.
                //
                // Phase C4: guard against impossible-NOT — `not <function>` is
                // a strong signal of bad opmap detection. Emit a Comment when
                // the source register holds a Function literal.
                if ctx.unary.not == crate::parser::opmap_db::UnarySem::Operator {
                    // This build really does use NOT as the `not` operator -
                    // either canonical Luau, or a client whose own compiler was
                    // observed emitting this opcode for `not x`.
                    let e = Expr::UnOp {
                        op: UnOp::Not,
                        operand: Box::new(reg_expr(regs, b as usize)),
                    };
                    store_complex(ctx, proto, regs, locals, stmts, a, pc, e);
                } else {
                    if let Some(RegVal::Expr(Expr::Function { .. })) = regs.get(b as usize) {
                        stmts.push(Stat::Comment(format!(
                            "-- lifter error: NOT on Function  raw_opcode=0x{:08x}",
                            insn
                        )));
                    }
                    // A passthrough into a pinned register is a write like a
                    // MOVE: emit it, or the join drops it (v9 ChinaPolicyService
                    // `elseif v.Name == "DisableGroupCheck" then Value2 = v.Value`
                    // lost its whole arm once the parked `v.Name` was cleared).
                    let src_expr = reg_expr(regs, b as usize);
                    let consumed = std::env::var_os("LUAU_NO_PASSTHRU_PIN").is_none()
                        && matches!(regs.get(b as usize), Some(RegVal::Expr(_)))
                        && pinned_write_consumed(ctx, code, regs, locals, stmts, a, pc, src_expr);
                    if !consumed {
                        let val = regs.get(b as usize).cloned().unwrap_or(RegVal::Unknown);
                        if a < regs.len() {
                            regs[a] = val;
                        }
                    }
                }
            }
            LuauOpcode::Minus => {
                // B0.73: Roblox repurposed standard MINUS as passthrough
                // (same pattern as NOT/BNOT). Evidence (150 corpus hits):
                //   `v8.Parent = -v0` — assigning negation as parent
                //   `table.sort(-v0, Level7)` — sorting negated value
                //   `(-v0):Destroy()` — calling Destroy on negated value
                //   `(-v0)(clone2.Button, Blue)` — calling negation as function
                //   `warn.Zone = -v0` — nonsensical zone assignment
                // Previously B0.67 had partial passthrough for non-numeric types;
                // now ALL cases are passthrough since no RBX_EXT for real MINUS exists.
                //
                // Phase C4: guard against `-<bool>`, `-<string>`, `-<function>`.
                // Luau coerces strings to numbers in some arithmetic contexts
                // but never bool/function; either way it's a bad-opmap signal.
                if ctx.unary.minus == crate::parser::opmap_db::UnarySem::Operator {
                    // This build really does use MINUS as unary `-`.
                    let e = Expr::UnOp {
                        op: UnOp::Negate,
                        operand: Box::new(reg_expr(regs, b as usize)),
                    };
                    store_complex(ctx, proto, regs, locals, stmts, a, pc, e);
                } else {
                    let bad_kind: Option<&'static str> = match regs.get(b as usize) {
                        Some(RegVal::Expr(Expr::Bool(_))) => Some("Bool"),
                        Some(RegVal::Expr(Expr::String(_))) => Some("String"),
                        Some(RegVal::Expr(Expr::Function { .. })) => Some("Function"),
                        _ => None,
                    };
                    if let Some(k) = bad_kind {
                        stmts.push(Stat::Comment(format!(
                            "-- lifter error: MINUS on {}  raw_opcode=0x{:08x}",
                            k, insn
                        )));
                    }
                    // A passthrough into a pinned register is a write like a
                    // MOVE: emit it, or the join drops it (v9 ChinaPolicyService
                    // `elseif v.Name == "DisableGroupCheck" then Value2 = v.Value`
                    // lost its whole arm once the parked `v.Name` was cleared).
                    let src_expr = reg_expr(regs, b as usize);
                    let consumed = std::env::var_os("LUAU_NO_PASSTHRU_PIN").is_none()
                        && matches!(regs.get(b as usize), Some(RegVal::Expr(_)))
                        && pinned_write_consumed(ctx, code, regs, locals, stmts, a, pc, src_expr);
                    if !consumed {
                        let val = regs.get(b as usize).cloned().unwrap_or(RegVal::Unknown);
                        if a < regs.len() {
                            regs[a] = val;
                        }
                    }
                }
            }
            LuauOpcode::Length => {
                // Canonical Luau uses LENGTH as the real `#` operator, so build
                // a genuine UnOp there. So does any client whose own compiler
                // was OBSERVED emitting this opcode for `#x` (see
                // `parser::opmap_db::UnarySemantics`). The Roblox passthrough
                // below remains the default: `ctx.unary` starts all-passthrough,
                // so an inferred decode never reaches this branch.
                //
                // B0.73: Roblox repurposed standard LENGTH as passthrough
                // (same pattern as NOT/BNOT/MINUS). Evidence (380 corpus hits):
                //   `Color3.fromRGB(Image2, Item6, #v15)` — length as color channel
                //   `CFrame.new(#v23, #v23, #v23, ...)` — length as CFrame components
                //   `(#v14)(v14, v15)` — calling length result as function
                //   `ShrineUtil = #v44` — assigning length to module name
                //   `v0.ThrottleFloat = throttle >> #v8` — shift by length
                // No RBX_EXT slot for real LENGTH identified.
                //
                // Phase C4: guard against `#<bool>`, `#<number>`, `#<function>` —
                // all three are runtime errors in Luau and strong signals of a
                // misidentified LENGTH opcode.
                if ctx.unary.length == crate::parser::opmap_db::UnarySem::Operator {
                    // This build really does use LENGTH as the `#` operator.
                    let e = Expr::UnOp {
                        op: UnOp::Length,
                        operand: Box::new(reg_expr(regs, b as usize)),
                    };
                    store_complex(ctx, proto, regs, locals, stmts, a, pc, e);
                } else {
                    let bad_kind: Option<&'static str> = match regs.get(b as usize) {
                        Some(RegVal::Expr(Expr::Bool(_))) => Some("Bool"),
                        Some(RegVal::Expr(Expr::Number(_))) => Some("Number"),
                        Some(RegVal::Expr(Expr::Function { .. })) => Some("Function"),
                        _ => None,
                    };
                    if let Some(k) = bad_kind {
                        stmts.push(Stat::Comment(format!(
                            "-- lifter error: LENGTH on {}  raw_opcode=0x{:08x}",
                            k, insn
                        )));
                    }
                    // A passthrough into a pinned register is a write like a
                    // MOVE: emit it, or the join drops it (v9 ChinaPolicyService
                    // `elseif v.Name == "DisableGroupCheck" then Value2 = v.Value`
                    // lost its whole arm once the parked `v.Name` was cleared).
                    let src_expr = reg_expr(regs, b as usize);
                    let consumed = std::env::var_os("LUAU_NO_PASSTHRU_PIN").is_none()
                        && matches!(regs.get(b as usize), Some(RegVal::Expr(_)))
                        && pinned_write_consumed(ctx, code, regs, locals, stmts, a, pc, src_expr);
                    if !consumed {
                        let val = regs.get(b as usize).cloned().unwrap_or(RegVal::Unknown);
                        if a < regs.len() {
                            regs[a] = val;
                        }
                    }
                }
            }

            LuauOpcode::NewTable => {
                // Module-table pattern: a NEWTABLE at the very start of a proto
                // is almost always `local M = {}` followed by dozens of field
                // assignments (often interleaved with NEWCLOSURE statements).
                // We can't reconstruct `{a = ..., b = ...}` inline because the
                // closures between SETTABLEKS ops require their own statements,
                // so we materialize the table eagerly. This lets subsequent
                // SETTABLEKS ops emit proper `M.foo = ...` assignments instead
                // of silently cloning a pending Table literal that never gets
                // consumed.
                //
                // For non-proto-start NEWTABLE (locally scoped tables, loop
                // bodies, expression positions), keep the pending-table
                // behavior so that short `{a=1, b=2}` literals can inline.
                // Also materialise when the table is filled or read on the far
                // side of a branch: a parked literal is cloned at every read, so
                // `local t = {} ; for i = 1, n do t[i] = x end` would mutate a
                // throwaway copy and leave the later `#t` reading an undeclared
                // name. See `table_needs_binding`.
                let is_proto_start = pc <= 1 || table_needs_binding(code, pc, a);
                if is_proto_start {
                    // Phase B0.49: classify_write for shadow-on-rename.
                    let new_name = ctx.reg_name(proto, a as u8, pc);
                    let empty = Expr::Table { fields: vec![] };
                    let (kind, name) = locals.classify_write(a, &new_name);
                    match kind {
                        WriteKind::FirstDecl | WriteKind::Shadow => {
                            stmts.push(Stat::Local {
                                names: vec![name.clone()],
                                values: vec![empty],
                            });
                        }
                        WriteKind::Reassign => {
                            stmts.push(Stat::Assign {
                                targets: vec![Expr::Name(name.clone())],
                                values: vec![empty],
                            });
                        }
                    }
                    regs[a] = RegVal::Expr(Expr::Name(name));
                } else {
                    // Honour a pinned destination, exactly as DupTable now does
                    // (df419e1). NewTable was the last direct-park writer that
                    // ignored the pin -- LoadNil, GetGlobal, GetUpval, DupTable
                    // and Call all honour it -- so a table built in a branch
                    // reached the merge as a pending expression, matched
                    // nothing, and went out with merge_regs' terminal reset
                    // along with every SETTABLEKS that had mutated it in place.
                    let empty = Expr::Table { fields: vec![] };
                    if !pinned_write_consumed(ctx, code, regs, locals, stmts, a, pc, empty.clone()) {
                        regs[a] = RegVal::Expr(empty);
                    }
                }
            }
            LuauOpcode::DupTable => {
                // DupTable uses a Table constant that contains key indices
                // This is used for tables with known string keys: {a = ..., b = ...}
                let d_unsigned = d as u16 as usize;
                let expr = if let Some(const_val) = proto.constants.get(d_unsigned) {
                    // Use constant_to_expr which now properly handles Table constants
                    constant_to_expr(const_val, &ctx.chunk.strings, &proto.constants)
                } else {
                    Expr::Table { fields: vec![] }
                };
                // Mirror NewTable: when the cloned template is filled or read on
                // the far side of a branch, a parked pending table is cloned at
                // every read, so a cross-branch SETTABLEKS mutates a throwaway
                // copy and is discarded at the merge (`floor25 extends Amount6`
                // in lv_0129). Materialise eagerly in that case so the field
                // write becomes a real `t.Amount = ...` Stat that survives; keep
                // the pending-literal inline path otherwise so short
                // `return {a=1, b=2}` tables still inline. See table_needs_binding.
                if pc <= 1 || table_needs_binding(code, pc, a) {
                    let new_name = ctx.reg_name(proto, a as u8, pc);
                    let (kind, name) = locals.classify_write(a, &new_name);
                    match kind {
                        WriteKind::FirstDecl | WriteKind::Shadow => {
                            stmts.push(Stat::Local {
                                names: vec![name.clone()],
                                values: vec![expr],
                            });
                        }
                        WriteKind::Reassign => {
                            stmts.push(Stat::Assign {
                                targets: vec![Expr::Name(name.clone())],
                                values: vec![expr],
                            });
                        }
                    }
                    regs[a] = RegVal::Expr(Expr::Name(name));
                } else if !pinned_write_consumed(ctx, code, regs, locals, stmts, a, pc, expr.clone()) {
                    // Honour a pinned destination, as LoadNil / GetUpval / GetGlobal
                    // all do. Parking unconditionally ignores a pin that was set
                    // before the branch, so both arms reach the merge holding
                    // structurally different pending tables, neither is a Name, and
                    // `merge_regs` takes its terminal reset -- discarding the table
                    // and every SETTABLEKS that mutated it in place.
                    regs[a] = RegVal::Expr(expr);
                }
            }
            LuauOpcode::SetList => {
                // SETLIST A B C AUX: bulk-set sequential table entries in R(A)
                // A = table register
                // B = first value register
                // C = nvalues + 1 (raw C == 0 is the multret sentinel; the VM
                //     does `int c = LUAU_INSN_C(insn) - 1` with -1 == LUA_MULTRET)
                // AUX = table index offset (1-based start index, usually 1)
                // Source values are in registers B through B+count-1
                //
                // The `- 1` is load-bearing: reading C as the count directly
                // appends one phantom element read from an uninitialized
                // register, so `print({"a","b","c"})` decompiled to
                // `print({"a","b","c",v5})`. Split the multret sentinel out
                // explicitly rather than reusing `count == 0`, so a legitimate
                // zero-element SETLIST (raw C == 1) is not misread as multret.
                let is_multret = c == 0;
                let count = c.saturating_sub(1);
                // Ensure register vector covers the source range
                let needed = b + count.max(1);
                if needed > regs.len() {
                    regs.resize(needed + 8, RegVal::Unknown);
                }
                if is_multret {
                    // C=0: vararg/multret - the preceding CALL or GETVARARGS set
                    // a variable number of results starting at register B.
                    // Scan forward from B collecting known values until we hit Unknown.
                    let mut values = Vec::new();
                    let mut last_reg: Option<usize> = None;
                    let mut limit = proto.max_stack_size as usize;
                    // A multret GETVARARGS right before ends the range
                    // exactly at its register (see `pending_vararg_top`).
                    if let Some(top) = vararg_top_from_prev.filter(|&t| t >= b) {
                        limit = limit.min(top + 1);
                    }
                    for i in b..limit.min(regs.len()).min(b + 256) {
                        match regs.get(i) {
                            Some(RegVal::Expr(e)) if !matches!(e, Expr::Nil) => {
                                values.push(e.clone());
                                last_reg = Some(i);
                            }
                            Some(RegVal::Unknown) => break,
                            _ => break,
                        }
                    }
                    // A multret CALL immediately before a multret SETLIST was
                    // materialized as `local t = f()` and collected above as the
                    // plain name `t` — that truncates the call to ONE result.
                    // Restore the call expression as the final field so its
                    // results expand into the table tail, exactly as the RETURN
                    // B=0 arm does. Gated identically: the temp must be the last
                    // statement, hold a single name/value, and be unreferenced.
                    if let (Some((m, idx)), false) = (multret_from_prev, values.is_empty()) {
                        if last_reg == Some(m) && idx + 1 == stmts.len() {
                            let folded = match &stmts[idx] {
                                Stat::Local { names, values: lv }
                                    if names.len() == 1 && lv.len() == 1 =>
                                {
                                    let name = names[0].clone();
                                    let matches_tail =
                                        matches!(values.last(), Some(Expr::Name(n)) if *n == name);
                                    if !matches_tail
                                        || stmts[..idx].iter().any(|s| stmt_reads_name(s, &name))
                                    {
                                        None
                                    } else {
                                        Some(lv[0].clone())
                                    }
                                }
                                _ => None,
                            };
                            if let Some(call_expr) = folded {
                                stmts.remove(idx);
                                let last = values.len() - 1;
                                values[last] = call_expr;
                            }
                        }
                    }
                    if let RegVal::Expr(Expr::Table { fields }) = &mut regs[a] {
                        // In place (see SETTABLE): no per-SETLIST clone.
                        for val in values {
                            fields.push(TableField::Sequential(val));
                        }
                    } else {
                        store_setlist_values(regs, stmts, a, aux, values, true);
                    }
                } else {
                    // Fixed count: collect exactly `count` values from B..B+count-1
                    let values: Vec<Expr> = (0..count.min(256)).map(|i| reg_expr(regs, b + i)).collect();
                    if let RegVal::Expr(Expr::Table { fields }) = &mut regs[a] {
                        // In place (see SETTABLE): no per-SETLIST clone.
                        for val in values {
                            fields.push(TableField::Sequential(val));
                        }
                    } else {
                        store_setlist_values(regs, stmts, a, aux, values, false);
                    }
                }
            }

            LuauOpcode::NewClosure | LuauOpcode::DupClosure => {
                // In standard Luau, D is an index into proto.child_protos which maps to
                // a global chunk proto index.  Roblox strips child_protos from all protos
                // (they are always empty), so we fall back to treating D as a direct
                // global chunk.protos index.
                let d_unsigned = d as u16 as usize;
                let proto_idx = if op == LuauOpcode::NewClosure {
                    // Standard path: child_protos[D] → global proto index.
                    proto.child_protos.get(d_unsigned).copied()
                        // B0.133: child-relative offset heuristic.
                        // When child_protos is empty (Roblox), D is a child-
                        // relative index. In standard Luau compiler layout,
                        // children of proto N start at N+1 (depth-first order).
                        // Try parent_idx + 1 + D first, rejecting any proto
                        // already on the decompilation stack.
                        .or_else(|| {
                            if proto.child_protos.is_empty() {
                                let parent_idx = ctx.proto_stack.last().copied().unwrap_or(0);
                                let candidate = parent_idx + 1 + d_unsigned;
                                if candidate < ctx.chunk.protos.len()
                                    && !ctx.proto_stack.contains(&candidate)
                                {
                                    return Some(candidate as u32);
                                }
                            }
                            None
                        })
                        // Roblox fallback: D IS the global chunk proto index directly.
                        .or_else(|| {
                            if d_unsigned < ctx.chunk.protos.len() {
                                Some(d_unsigned as u32)
                            } else {
                                None
                            }
                        })
                        // B0.132b: Roblox NEWCLOSURE high-byte fallback.
                        // Some Roblox bytecode versions pack extra data in the
                        // high byte of D, with the real proto index in the low
                        // byte. Observed: D=0x0201→proto 1, D=0x0402→proto 2.
                        // The low byte is a CHILD-RELATIVE index, not a global
                        // index. We approximate the global index as
                        // current_parent + 1 + low_byte (works for non-nested
                        // layouts). Skip if it would hit a proto already on the
                        // decompilation stack (false recursion).
                        .or_else(|| {
                            let low = d_unsigned & 0xFF;
                            if low == d_unsigned { return None; }
                            // Try child-relative offset from current proto
                            let parent_idx = ctx.proto_stack.last().copied().unwrap_or(0);
                            let candidate = parent_idx + 1 + low;
                            if candidate < ctx.chunk.protos.len()
                                && !ctx.proto_stack.contains(&candidate)
                            {
                                return Some(candidate as u32);
                            }
                            // Direct low-byte as global index (only if not recursive)
                            if low < ctx.chunk.protos.len()
                                && !ctx.proto_stack.contains(&low)
                            {
                                return Some(low as u32);
                            }
                            None
                        })
                } else {
                    // DupClosure: D indexes the constants table to a Constant::Closure.
                    // Per Luau's loader, LBC_CONSTANT_CLOSURE holds a GLOBAL chunk
                    // proto index (`protos[fid]`), NOT a child-list position — so the
                    // global lookup must be tried FIRST.  Resolving through
                    // `child_protos` first silently binds the wrong proto whenever the
                    // parent's child list is not the identity map, which happens as
                    // soon as an earlier sibling function itself contains a nested
                    // function.  Roblox protos have an empty child_protos, so they were
                    // already taking the global path; this only changes the populated,
                    // non-identity case.
                    let from_const = match proto.constants.get(d_unsigned) {
                        Some(Constant::Closure(child_idx)) => {
                            let global_idx = *child_idx as usize;
                            if global_idx < ctx.chunk.protos.len() {
                                Some(*child_idx)
                            } else {
                                proto.child_protos.get(global_idx).copied()
                            }
                        }
                        _ => None,
                    };
                    // Final fallback: D as direct child_protos index, then as global index.
                    from_const
                        .or_else(|| proto.child_protos.get(d_unsigned).copied())
                        // B0.133: child-relative offset for DupClosure too.
                        .or_else(|| {
                            if proto.child_protos.is_empty() {
                                let parent_idx = ctx.proto_stack.last().copied().unwrap_or(0);
                                let candidate = parent_idx + 1 + d_unsigned;
                                if candidate < ctx.chunk.protos.len()
                                    && !ctx.proto_stack.contains(&candidate)
                                {
                                    return Some(candidate as u32);
                                }
                            }
                            None
                        })
                        .or_else(|| {
                            if d_unsigned < ctx.chunk.protos.len() {
                                Some(d_unsigned as u32)
                            } else {
                                None
                            }
                        })
                        // B0.132b: same high-byte fallback for DupClosure.
                        .or_else(|| {
                            let low = d_unsigned & 0xFF;
                            if low == d_unsigned { return None; }
                            let parent_idx = ctx.proto_stack.last().copied().unwrap_or(0);
                            let candidate = parent_idx + 1 + low;
                            if candidate < ctx.chunk.protos.len()
                                && !ctx.proto_stack.contains(&candidate)
                            {
                                return Some(candidate as u32);
                            }
                            if low < ctx.chunk.protos.len()
                                && !ctx.proto_stack.contains(&low)
                            {
                                return Some(low as u32);
                            }
                            None
                        })
                };

                // A populated `child_protos` (v10+ containers) is the authority on
                // what this proto can instantiate. When D is outside it (NEWCLOSURE)
                // or does not name a closure constant (DUPCLOSURE), the word is not
                // a closure instruction - an opmap misreading - and the Roblox-era
                // fallbacks above would lift an arbitrary proto in its place.
                let proto_idx = if proto.child_protos.is_empty() {
                    proto_idx
                } else if op == LuauOpcode::NewClosure {
                    proto_idx.filter(|_| d_unsigned < proto.child_protos.len())
                } else {
                    proto_idx.filter(|_| {
                        matches!(proto.constants.get(d_unsigned), Some(Constant::Closure(_)))
                    })
                };

                // Recursion guard: prevent decompiling a proto that's already on our stack
                let child_idx_usize = proto_idx.map(|idx| idx as usize);
                let is_recursive = child_idx_usize.map_or(false, |idx| ctx.proto_stack.contains(&idx));

                if is_recursive {
                    // B0.134 / B0.135 / B0.135b: silently skip ALL is_recursive
                    // NEWCLOSURE/DupClosure cases. Luau's compiler never emits a
                    // NEWCLOSURE whose target is an ancestor proto — recursion
                    // is implemented via GETUPVAL + CALL, and children are
                    // serialized before parents (children cannot exist before
                    // the proto that contains them). Therefore every path that
                    // resolves D to a proto already on ctx.proto_stack is an
                    // opmap misidentification (or corrupt bytecode).
                    //
                    // Prior phases emitted a diagnostic comment, but B0.132-B0.134
                    // heuristics surfaced 77 such cases on the real corpus, of
                    // which 67 were the self-reference pattern (proto=X, D=X,
                    // parent=X). Since all cases are invalid regardless of sub-
                    // pattern, we silently skip: register keeps its prior value,
                    // no statement emitted. We do NOT attempt CAPTURE-skip since
                    // without a real child proto we don't know num_upvalues,
                    // and `A <= 2` is too broad (would eat RETURN/NAMECALL).
                } else if let Some(child) = proto_idx.and_then(|idx| ctx.chunk.protos.get(idx as usize)) {
                    // B0.64: we must compute params AFTER lift_proto_inner
                    // populates the child's proto_naming hint cache via
                    // analyze_register_usage. Param computation is deferred
                    // to after the body lift below; initialize empty here.
                    let child_global_idx = proto_idx.unwrap() as usize;
                    let mut params: Vec<String> = Vec::new();

                    // Collect CAPTURE instructions and infer upvalue names for the child proto.
                    // CAPTURE format: A = capture type, B = index
                    //   A=0 (LCL_VAL): capture by value from parent register B
                    //   A=1 (LCL_REF): capture by reference from parent register B
                    //   A=2 (LCL_UPVAL): re-capture parent's upvalue index B
                    //
                    // CAPTURE instructions always immediately follow NEWCLOSURE in standard
                    // Luau bytecode. However, remap_chunk's AUX validation cascade can
                    // skip CAPTURE instructions (treating them as AUX data of a previous
                    // instruction), leaving them un-remapped. To handle this, we also
                    // recognize CAPTUREs by their structural pattern: A ≤ 2.
                    let mut cap_pc = pc + if op.has_aux() { 2 } else { 1 };
                    let mut inferred_upval_names: Vec<String> = Vec::new();
                    // (parent register, child upvalue slot) for every REF
                    // capture, so after the child lift we can stale-out a
                    // register the closure writes (see below).
                    let mut ref_captures: Vec<(usize, usize)> = Vec::new();
                    let expected_upvals = child.num_upvalues as usize;
                    // NOTE: CAPTUREs always immediately follow NEWCLOSURE/DUPCLOSURE
                    // in Luau bytecode, regardless of control-flow region boundaries.
                    // We must NOT bound this loop by `end` — if NEWCLOSURE sits at a
                    // region edge, CAPTUREs will be in the next region but still belong
                    // to this instruction sequence.
                    while cap_pc < code.len() && inferred_upval_names.len() < expected_upvals {
                        let cap_insn = code[cap_pc];
                        let cap_op = LuauOpcode::from_u8(insn_op(cap_insn));
                        let cap_a = insn_a(cap_insn);

                        // Check for CAPTURE: either properly remapped (opcode == Capture)
                        // or structurally matching with multiple constraints.
                        //
                        // Per the Luau bytecode spec, exactly `num_upvalues` CAPTURE
                        // instructions follow every NEWCLOSURE/DUPCLOSURE. The shuffled
                        // CAPTURE byte can collide with ANY other opcode in remap_chunk,
                        // so we cannot restrict the fallback to Nop/Unknown.
                        //
                        // Structural constraints for un-remapped CAPTUREs:
                        //   - A (capture type) must be 0, 1, or 2
                        //   - C field must be 0 (Luau compiler always emits CAPTURE
                        //     with LUAU_INSN_ABC(LOP_CAPTURE, type, id, 0))
                        //   - B (index) must be plausible: for types 0/1 (register
                        //     capture), B < max_stack_size; for type 2 (upval re-capture),
                        //     B < parent's num_upvalues
                        let cap_c = insn_c(cap_insn);
                        let cap_b = insn_b(cap_insn);
                        let b_plausible = match cap_a {
                            0 | 1 => cap_b < proto.max_stack_size,
                            2 => cap_b < proto.num_upvalues || proto.num_upvalues == 0,
                            _ => false,
                        };
                        let is_capture = cap_op == LuauOpcode::Capture
                            || (cap_a <= 2 && cap_c == 0 && b_plausible
                                && inferred_upval_names.len() < expected_upvals);

                        if is_capture {
                            let cap_type = cap_a;
                            let cap_idx = cap_b;
                            let name = match cap_type {
                                // LCL_VAL or LCL_REF: captures local register B from parent
                                0 | 1 => {
                                    // Try current register state first (has best name info).
                                    // Priority: Name > extract from complex expr > debug info > v{N}
                                    match regs.get(cap_idx as usize) {
                                        Some(RegVal::Expr(Expr::Name(n))) => n.clone(),
                                        // A loop variable is by construction a real,
                                        // correctly-named binding. Without this arm it
                                        // fell through to the raw-bytecode backscan,
                                        // which walks backwards past the loop header and
                                        // returns whatever LOADK last wrote that register
                                        // (e.g. the strings staged for the iterated table).
                                        Some(RegVal::LoopVar(n)) => n.clone(),
                                        Some(RegVal::Expr(expr)) => {
                                            // Extract a name from complex expressions:
                                            // Field access (e.g., game.Foo) -> use the field name
                                            // MethodCall (e.g., x:GetService("Y")) -> use "Y" or method name
                                            // Call -> try to extract a meaningful identifier
                                            match expr {
                                                Expr::Field { field, .. } => field.clone(),
                                                Expr::MethodCall { method, args, .. } => {
                                                    // For :GetService("X") or :WaitForChild("X"), use X
                                                    if !args.is_empty() {
                                                        if let Expr::String(s) = &args[0] {
                                                            s.clone()
                                                        } else {
                                                            method.clone()
                                                        }
                                                    } else {
                                                        method.clone()
                                                    }
                                                }
                                                Expr::Call { func, args, .. } => {
                                                    // For require(script.X) patterns, try X
                                                    if let Expr::Name(f) = func.as_ref() {
                                                        if f == "require" && !args.is_empty() {
                                                            if let Expr::Field { field, .. } = &args[0] {
                                                                field.clone()
                                                            } else {
                                                                ctx.reg_name(proto, cap_idx, cap_pc)
                                                            }
                                                        } else {
                                                            ctx.reg_name(proto, cap_idx, cap_pc)
                                                        }
                                                    } else {
                                                        ctx.reg_name(proto, cap_idx, cap_pc)
                                                    }
                                                }
                                                _ => ctx.reg_name(proto, cap_idx, cap_pc),
                                            }
                                        }
                                        _ => {
                                            // B0.131c: register is Unknown — backscan
                                            // the raw bytecode for the last instruction
                                            // that wrote to cap_idx and extract a name.
                                            let mut backscanned = None;
                                            for back in 1..=10usize {
                                                if pc < back { break; }
                                                let prev_pc = pc - back;
                                                let prev_insn = code[prev_pc];
                                                let prev_op = LuauOpcode::from_u8(insn_op(prev_insn));
                                                let prev_a = insn_a(prev_insn) as usize;
                                                if prev_a != cap_idx as usize { continue; }
                                                match prev_op {
                                                    LuauOpcode::GetImport => {
                                                        // GETIMPORT A D [AUX]
                                                        let aux_val = code.get(prev_pc + 1).copied().unwrap_or(0);
                                                        let ids = decode_import(aux_val);
                                                        // Use last segment of import path
                                                        if let Some(&last_id) = ids.last() {
                                                            if let Some(Constant::String(s)) = proto.constants.get(last_id as usize) {
                                                                if !s.is_empty() {
                                                                    backscanned = Some(s.clone());
                                                                }
                                                            }
                                                        }
                                                        break;
                                                    }
                                                    LuauOpcode::GetGlobal => {
                                                        let d_field = insn_d(prev_insn);
                                                        let aux_word = code.get(prev_pc + 1).copied();
                                                        if let Some(name) = resolve_global_name(proto, &ctx.chunk.strings, d_field, aux_word) {
                                                            backscanned = Some(name);
                                                        }
                                                        break;
                                                    }
                                                    LuauOpcode::GetTableKS => {
                                                        let aux = code.get(prev_pc + 1).copied().unwrap_or(0);
                                                        let field = get_table_string_from_aux(proto, &ctx.chunk.strings, aux);
                                                        if !field.starts_with("field_") {
                                                            backscanned = Some(field);
                                                        }
                                                        break;
                                                    }
                                                    LuauOpcode::LoadK => {
                                                        let d_field = insn_d(prev_insn);
                                                        let kidx = d_field as u16 as usize;
                                                        if let Some(Constant::String(s)) = proto.constants.get(kidx) {
                                                            backscanned = Some(s.clone());
                                                        }
                                                        break;
                                                    }
                                                    _ => {
                                                        // This instruction writes to cap_idx
                                                        // but we don't know how to extract a name
                                                        break;
                                                    }
                                                }
                                            }
                                            backscanned.unwrap_or_else(|| ctx.reg_name(proto, cap_idx, cap_pc))
                                        },
                                    }
                                }
                                // LCL_UPVAL: re-captures parent's upvalue at index B
                                2 => {
                                    let parent_name = ctx.upval_name(proto, proto_index, cap_idx);
                                    // If the parent's upvalue is still unresolved (upval_N),
                                    // don't cascade the placeholder — return empty so the
                                    // child's usage-based inference can fill it in later.
                                    // Also record the link for two-phase resolution: after
                                    // rename_upvals resolves the parent, we re-propagate.
                                    if parent_name.starts_with("upval_") {
                                        if let Some(child_idx) = child_idx_usize {
                                            ctx.upval_parent_links
                                                .entry(child_idx)
                                                .or_default()
                                                .push((inferred_upval_names.len(), proto_index, cap_idx));
                                        }
                                        String::new()
                                    } else {
                                        parent_name
                                    }
                                }
                                _ => String::new(),
                            };

                            // A REF capture (type 1) whose source register is a
                            // PARAMETER shares that parameter's CELL for the life
                            // of the closure. A parameter register never
                            // re-declares (`classify_write` returns Reassign for
                            // reg < num_params), so its cell identity is the
                            // parameter — but the value tracker can move ahead of
                            // it: `arg = arg or game` overwrites `regs[arg]` with
                            // the global `game`, and the `Some(Expr::Name(n))` arm
                            // above then names the upvalue after that global. A
                            // global/stdlib name can NEVER be the correct name for
                            // a ref-captured local cell, so in that case — and only
                            // that case, to leave every already-correct heuristic
                            // name untouched — bind to the parameter name instead.
                            let name = if cap_type == 1
                                && cap_op == LuauOpcode::Capture
                                && (cap_idx as usize) < proto.num_params as usize
                                && is_stdlib_shadow_name(&name)
                            {
                                ctx.reg_name(proto, cap_idx, 0)
                            } else {
                                name
                            };

                            // A register captured by CAPTURE VAL/REF is by
                            // definition a named, addressable location — but
                            // `store_complex` parks "inlinable" values in `regs`
                            // without emitting a statement, so `local n = 0`
                            // never reaches the parent. The child then correctly
                            // emits `n += 1` against an upvalue that was never
                            // declared, i.e. a nil global:
                            //   "attempt to perform arithmetic (add) on nil".
                            // Force the captured register to become a real local
                            // before the child proto is lifted.
                            //
                            // Two guards. (1) Only when the slot holds a concrete
                            // value — never `Unknown`, or we would emit a
                            // declaration with nothing to declare. (2) Only when
                            // this really is a CAPTURE, never when the structural
                            // fallback above merely guessed one: on shuffled
                            // Roblox bytecode a misfire currently costs a wrong
                            // upvalue name, and must not be escalated into an
                            // injected statement.
                            // Self-recursive closure: this CAPTURE grabs the
                            // very register the closure is about to be stored
                            // in (`local function fact` capturing `fact`).
                            //
                            // `reg_name` memoizes on the (reg, pc) PAIR and
                            // `unique_name` bumps its counter on every miss, so
                            // naming the register here at `cap_pc` and again at
                            // the declaration site below at `pc` allocated TWO
                            // names: the body called `fact` while the statement
                            // declared `fact3` — a call to a nil global. Look
                            // the name up at the declaration site's pc so the
                            // later call hits the memo and exactly one name is
                            // ever allocated.
                            let name = if matches!(cap_type, 0 | 1) && cap_idx as usize == a {
                                ctx.reg_name(proto, a as u8, pc)
                            } else {
                                name
                            };

                            let name = if matches!(cap_type, 0 | 1)
                                && cap_idx as usize != a
                                && cap_op == LuauOpcode::Capture
                            {
                                let pending = match regs.get(cap_idx as usize) {
                                    Some(RegVal::Expr(e)) if !matches!(e, Expr::Name(_)) => {
                                        Some(e.clone())
                                    }
                                    _ => None,
                                };
                                match pending {
                                    Some(value) => {
                                        emit_local_or_assign(
                                            ctx, proto, regs, locals, stmts,
                                            cap_idx as usize, cap_pc, value,
                                        );
                                        // Re-read the name that was actually
                                        // bound: `classify_write` may shadow or
                                        // rename, and a divergence here would
                                        // just swap one nil global for another.
                                        match regs.get(cap_idx as usize) {
                                            Some(RegVal::Expr(Expr::Name(n))) => n.clone(),
                                            _ => name,
                                        }
                                    }
                                    None => name,
                                }
                            } else {
                                name
                            };

                            // A register captured by REFERENCE stays the SAME
                            // variable for every write between this CAPTURE and
                            // the CLOSEUPVALS that releases it — the allocator
                            // cannot rebind the slot while the upvalue is open.
                            // The one site that knew this
                            // (`reg_is_open_ref_capture`, guarding closure
                            // stores) left every OTHER write path free to split
                            // the binding: JellyBeanToss's `MOVE R12 R16`
                            // copy-propagated the `RenderStepped:Connect(...)`
                            // result straight past the declared `local result3`
                            // that the child closure Disconnects, leaving the
                            // child reading a never-assigned name (census class
                            // declared_never_assigned, mechanism 1b).
                            //
                            // Pin the register to its bound name for exactly
                            // that span, riding the same machinery
                            // `premateralize_loop_carried` uses for loop-carried
                            // accumulators. The invariant is identical: the
                            // register's value is observable through another
                            // route (here the closure's upvalue), so every
                            // write must be EMITTED as an assignment to one
                            // stable name — never parked in the register file,
                            // never shadow-declared under a fresh name. The pin
                            // pre-seeds `reg_name` across the span, so the CALL
                            // / store_complex / classify_write paths all
                            // resolve to the pinned name and classify their
                            // writes as Reassign; the MOVE handler's
                            // `pinned_dest` arm materializes copy-propagated
                            // stores outright.
                            //
                            // Gates: a REAL remapped CAPTURE only (a structural
                            // guess must not pin); REF kind only (a VAL capture
                            // copies, so a later write to the register is the
                            // allocator reusing a dead slot for a NEW variable,
                            // which a pin would wrongly redirect into the old
                            // one); and the register must currently hold its
                            // bound local (`regs` name == tracker name) — a
                            // register that never got a binding here is the
                            // census's 1a family, not this one.
                            if cap_type == 1 {
                                ref_captures.push((cap_idx as usize, inferred_upval_names.len()));
                            }
                            if cap_op == LuauOpcode::Capture && cap_type == 1 {
                                if let Some(RegVal::Expr(Expr::Name(n))) =
                                    regs.get(cap_idx as usize)
                                {
                                    if locals.current_name(cap_idx as usize)
                                        == Some(n.as_str())
                                    {
                                        let close =
                                            ref_capture_close_pc(code, cap_pc, cap_idx as usize);
                                        ctx.pin_reg_name(cap_idx, n, cap_pc + 1, close);
                                    }
                                }
                            }

                            // Record a trusted global-ref capture: the name is a
                            // stdlib/Roblox global (`is_stdlib_shadow_name` — the
                            // three Roblox instance globals, or any other stdlib
                            // name such as `pcall`/`error`/`task`/`coroutine`) AND
                            // the capture genuinely produces that exact global,
                            // never a usage-based guess. `upval_name` uses this to
                            // let the name through the stdlib-shadow guard — safe
                            // because the captured value IS that global.
                            //
                            // Originally scoped to game/workspace/script only;
                            // widened to any stdlib name because the identical
                            // loss (CAPTURE -> `upval_N` / a wrong usage-guessed
                            // placeholder like `func`/`lib`) reproduces for
                            // `local error = error`-style captures of ordinary
                            // stdlib globals, not just the three Roblox globals.
                            if cap_op == LuauOpcode::Capture && is_stdlib_shadow_name(name.as_str())
                            {
                                let trusted = match cap_type {
                                    // LCL_VAL / LCL_REF: `cap_idx` is a register
                                    // in THIS proto. Trust only when it currently,
                                    // literally holds the Name we are about to
                                    // register — the same double-check the
                                    // game/workspace/script precedent used.
                                    0 | 1 => matches!(
                                        regs.get(cap_idx as usize),
                                        Some(RegVal::Expr(Expr::Name(n))) if n == &name
                                    ),
                                    // LCL_UPVAL: re-captures the PARENT's own
                                    // upvalue at slot `cap_idx`. `cap_idx` is an
                                    // upvalue INDEX here, never a register, so it
                                    // must never be probed through `regs` (that
                                    // would test an unrelated register that just
                                    // happens to share the same small index).
                                    // Trust propagates iff the parent's own slot
                                    // is already trusted.
                                    2 => ctx
                                        .capture_global_upvals
                                        .get(&proto_index)
                                        .is_some_and(|s| s.contains(&cap_idx)),
                                    _ => false,
                                };
                                if trusted {
                                    ctx.capture_global_upvals
                                        .entry(child_global_idx)
                                        .or_default()
                                        .insert(inferred_upval_names.len() as u8);
                                }
                            }
                            inferred_upval_names.push(name);
                            cap_pc += 1;
                        } else {
                            break;
                        }
                    }

                    // Pad to expected length so the merge logic in lift_proto_inner
                    // recognizes unfilled slots as gaps for fallback inference
                    // (infer_main_proto_upval_names / infer_upval_names_from_setupval).
                    if inferred_upval_names.len() < expected_upvals {
                        inferred_upval_names.resize(expected_upvals, String::new());
                    }

                    // Store inferred upvalue names for the child proto so that
                    // GETUPVAL/SETUPVAL inside the child can use real names
                    if !inferred_upval_names.is_empty() {
                        if let Some(child_idx) = child_idx_usize {
                            ctx.inferred_upvalue_names.insert(child_idx, inferred_upval_names);
                        }
                    }

                    // B0.135c: lift_proto_inner owns the proto_stack push/pop (B0.134b).
                    let body = lift_proto_inner(ctx, child, child_idx_usize.unwrap_or(0), depth + 1);

                    // A REF capture the closure WRITES makes the parent
                    // register's current value stale: later reads must not
                    // reuse it. Without this, a register LOADNIL'd before a
                    // callback that assigns it (e.g. a corners callback
                    // writing a bounds register) kept `Nil`, so a following
                    // `not` of it folded to `true` and simplify_stmts dropped
                    // the whole else arm. Name/LoopVar bindings keep their
                    // (correct) name; only concrete stale values are dropped.
                    for (cap_idx, slot) in ref_captures {
                        if cap_idx < regs.len()
                            && !proto_never_setupvals(&child.code, slot)
                            && !matches!(
                                regs[cap_idx],
                                RegVal::Expr(Expr::Name(_)) | RegVal::LoopVar(_)
                            )
                        {
                            regs[cap_idx] = RegVal::Unknown;
                        }
                    }

                    // B0.64 (continued): now that the child's proto_naming is
                    // populated by lift_proto_inner, we can compute params
                    // against its hint cache. Swap current_proto_index to the
                    // child briefly for the reg_name lookups.
                    {
                        let saved = ctx.current_proto_index;
                        ctx.current_proto_index = Some(child_global_idx);
                        for i in 0..child.num_params {
                            params.push(ctx.reg_name(child, i, 0));
                        }
                        ctx.current_proto_index = saved;
                    }

                    let func_expr = Expr::Function {
                        params,
                        is_vararg: child.is_vararg,
                        body,
                    };

                    // Emit a local declaration for the closure so it gets a name.
                    //
                    // Phase B0.49: use `classify_write` instead of bare
                    // `needs_local`.  When R(A) was previously declared with a
                    // different semantic name (e.g., a prior NEWCLOSURE on the
                    // same register but with a different debug_name), emit a
                    // shadowing `local` so the subsequent code references the
                    // new name as a local — NOT a global.  Fixes the
                    // `reverse_k_arith = function()...end` bug in
                    // `ModuleScript.lua` where two NEWCLOSUREs to R1 with
                    // distinct debug_names used to produce a global write.
                    // Storing into a register that an earlier closure captured by
                    // reference, and which still holds that binding: this is an
                    // assignment to the existing variable, not a new declaration.
                    // Re-deriving the name here would allocate a fresh `isOdd3`
                    // and strand the captured `isOdd` at nil.
                    let carried_ref_binding = match regs.get(a) {
                        Some(RegVal::Expr(Expr::Name(n)))
                            if locals.current_name(a) == Some(n.as_str())
                                && reg_is_open_ref_capture(code, pc, a) =>
                        {
                            Some(n.clone())
                        }
                        _ => None,
                    };
                    if let Some(existing) = carried_ref_binding {
                        stmts.push(Stat::Assign {
                            targets: vec![Expr::Name(existing.clone())],
                            values: vec![func_expr],
                        });
                        regs[a] = RegVal::Expr(Expr::Name(existing));
                        pc = cap_pc;
                        continue;
                    }

                    // p7_w17: `DUPCLOSURE/NEWCLOSURE R(a); SETGLOBAL R(a), "name"` defines
                    // a GLOBAL function. When another proto reads that name with
                    // GETGLOBAL, a `local function name` at the definition site
                    // leaves every caller emitted before it reading a global that
                    // is never set (nil call). Keep it a global assignment.
                    if let Some((gname, next_pc)) =
                        setglobal_function_target(ctx, proto, proto_index, code, cap_pc, a, locals)
                    {
                        stmts.push(Stat::Assign {
                            targets: vec![Expr::Name(gname.clone())],
                            values: vec![func_expr],
                        });
                        regs[a] = RegVal::Expr(Expr::Name(gname));
                        pc = next_pc;
                        continue;
                    }

                    let mut new_name = ctx.reg_name(proto, a as u8, pc);
                    // B0.129: if the name resolved to "self", it's carried from
                    // a previous NAMECALL that stored the receiver object in this
                    // register. "self" is never a valid name for a function
                    // closure — replace with a generic register name. This fixes
                    // the `self = function()` pattern (349 instances).
                    if new_name == "self" {
                        new_name = format!("fn{}", a);
                    }
                    let (kind, name) = locals.classify_write(a, &new_name);
                    match kind {
                        WriteKind::FirstDecl | WriteKind::Shadow => {
                            stmts.push(Stat::Local {
                                names: vec![name.clone()],
                                values: vec![func_expr],
                            });
                        }
                        WriteKind::Reassign => {
                            stmts.push(Stat::Assign {
                                targets: vec![Expr::Name(name.clone())],
                                values: vec![func_expr],
                            });
                        }
                    }
                    regs[a] = RegVal::Expr(Expr::Name(name));

                    pc = cap_pc;
                    continue;
                } else {
                    // Proto lookup failed — emit a placeholder closure.
                    // Do NOT skip subsequent instructions: without knowing how many
                    // upvalues the child proto expects, the `a <= 2` heuristic is
                    // too broad and will eat real instructions like NameCall(a=1)
                    // or Return(a=0), producing empty output.  Mapped CAPTURE
                    // instructions are already no-ops in the dispatch loop; unmapped
                    // ones go through the Unknown handler (marks reg Unknown) which
                    // is far better than silently consuming a RETURN.
                    // C10f: emit compact empty-function placeholder. The multi-
                    // line `-- closure D=... (proto lookup failed ...)` comment
                    // was 2+ lines per site × thousands of sites = major noise.
                    // The header block of each .lua file already reports
                    // unresolved counts; per-site diagnostic is redundant.
                    regs[a] = RegVal::Expr(Expr::Function {
                        params: vec![],
                        is_vararg: false,
                        body: vec![],
                    });
                    // Fall through to normal pc += 1 at end of loop (no skip, no continue).
                }
            }

            LuauOpcode::NameCall => {
                // NameCall A B AUX: A+1 = B (self), A = B:method from proto.constants
                // AUX is a 0-based index into proto.constants. The CALL instruction follows.
                let method = aux.map(|ax| get_method_string_from_aux(proto, &ctx.chunk.strings, ax))
                    .unwrap_or_else(|| format!("method_{}", pc));
                // A pending table literal in the receiver register is handed out
                // as a fresh CLONE at every read, so `obj:bump(5)`, `obj:bump(7)`
                // and `obj.total` each built their own private copy and the two
                // mutations landed on different objects. Materialize R(B) itself
                // — not just the R(A+1) self slot below — so every later consumer
                // shares one identity.
                //
                // Gated on `Expr::Table` only: `ensure_lvalue_base_materialized`
                // also materializes Call/MethodCall, which would break the
                // deliberate `a == b` method-chain pass-through below.
                if matches!(regs.get(b), Some(RegVal::Expr(Expr::Table { .. }))) {
                    ensure_lvalue_base_materialized(ctx, proto, regs, locals, stmts, b, pc);
                }
                let obj = method_receiver_expr(regs, b);
                // If the object is a complex expression (call, field chain, etc.),
                // emit a local first so it doesn't get duplicated inside the
                // MethodCall expression and at every later use site.
                // EXCEPTION: MethodCall/Call expressions that are part of a method
                // chain (kept inline by the CALL handler) pass through directly
                // so they nest naturally: obj:M1():M2():M3().
                let obj_named = match &obj {
                    Expr::Name(_) | Expr::Nil | Expr::Bool(_) | Expr::Number(_) => obj,
                    // Method chain: the previous CALL kept its result inline in
                    // this register specifically so we can nest it here.
                    Expr::MethodCall { .. } | Expr::Call { .. } if a == b => obj,
                    _ => {
                        // Phase B0.49: classify_write for shadow-on-rename.
                        let new_oname = ctx.reg_name(proto, (a + 1) as u8, pc);
                        let (kind, oname) = locals.classify_write(a + 1, &new_oname);
                        match kind {
                            WriteKind::FirstDecl | WriteKind::Shadow => {
                                stmts.push(Stat::Local {
                                    names: vec![oname.clone()],
                                    values: vec![obj],
                                });
                            }
                            WriteKind::Reassign => {
                                stmts.push(Stat::Assign {
                                    targets: vec![Expr::Name(oname.clone())],
                                    values: vec![obj],
                                });
                            }
                        }
                        Expr::Name(oname)
                    }
                };
                // The operand guard at the top of this function covers A, B and
                // C, not A+1. A valid NAMECALL has A+1 <= 254, so this grows
                // the register file only where the index was out of bounds and
                // the lift used to panic (A = 255 in malformed bytecode).
                if a + 1 >= regs.len() {
                    regs.resize(a + 2, RegVal::Unknown);
                }
                regs[a + 1] = RegVal::Expr(obj_named.clone());
                regs[a] = RegVal::Expr(Expr::MethodCall {
                    object: Box::new(obj_named),
                    method,
                    args: vec![],
                });
            }

            LuauOpcode::Call | LuauOpcode::CallFb => {
                // CALLFB is normalised to CALL in remap_chunk, but handle it
                // here too so the match stays exhaustive and correct either way.
                // If the function register contains a Table literal (from
                // DUPTABLE/NEWTABLE + SETTABLEKS), emit it as a local first.
                // Otherwise we'd produce invalid Luau like `{...}(args)`.
                let func = match reg_expr(regs, a) {
                    Expr::Table { .. } => {
                        let tbl_expr = reg_expr(regs, a);
                        // Phase B0.49: classify_write for shadow-on-rename.
                        let new_name = ctx.reg_name(proto, a as u8, pc);
                        let (kind, name) = locals.classify_write(a, &new_name);
                        match kind {
                            WriteKind::FirstDecl | WriteKind::Shadow => {
                                stmts.push(Stat::Local {
                                    names: vec![name.clone()],
                                    values: vec![tbl_expr],
                                });
                            }
                            WriteKind::Reassign => {
                                stmts.push(Stat::Assign {
                                    targets: vec![Expr::Name(name.clone())],
                                    values: vec![tbl_expr],
                                });
                            }
                        }
                        regs[a] = RegVal::Expr(Expr::Name(name.clone()));
                        Expr::Name(name)
                    }
                    // Nil in the function register means LOADNIL was used to
                    // initialize it before the real function was loaded in a
                    // different control flow path. Use a placeholder name.
                    Expr::Nil => {
                        Expr::Name(ctx.reg_name(proto, a as u8, pc))
                    }
                    // String/Bool/Number literals in function position are never valid
                    // Luau calls. This typically happens when NAMECALL's AUX string
                    // ends up in the function register, or from cross-region register
                    // state leaking a constant into the call position.
                    Expr::String(s) => {
                        // If it looks like a method name, it might be a NAMECALL
                        // artifact — use the string as part of the name
                        let name = if s.chars().all(|c| c.is_alphanumeric() || c == '_') && !s.is_empty() {
                            s
                        } else {
                            ctx.reg_name(proto, a as u8, pc)
                        };
                        Expr::Name(name)
                    }
                    Expr::Bool(_) | Expr::Number(_) => {
                        Expr::Name(ctx.reg_name(proto, a as u8, pc))
                    }
                    other => other,
                };
                // Phase B0.114b: detect require() calls — Table arguments passed
                // to require are always decompilation artifacts (require takes a
                // ModuleScript, never a table). Materialize them as locals later.
                let is_require_call = matches!(&func, Expr::Name(n) if n == "require");

                let is_vararg_call = b == 0;
                let nargs = if b == 0 { 0 } else { b - 1 };
                // C encoding: 0 = varargs, 1 = 0 results, 2+ = (C-1) results
                //
                // A corrupted or misdetected opcode yields a garbage C, and
                // believing it makes the lifter capture dozens of registers
                // that were never results. This used to be rejected with a flat
                // `> 10`, on the reasoning that "Luau functions almost never
                // return >10 values" - but `CFrame:GetComponents()` returns
                // exactly 12, and it is everywhere in Roblox code. The clamp
                // could not tell that from garbage, so it called the whole call
                // a statement, and the register clear below then wiped all 12
                // results to Unknown. `893_Utils_Matrix3D` returned
                // `{v4, v5, v6, 1, ...}` reading twelve names nothing assigns.
                //
                // The bytecode bounds this exactly, so guessing is unnecessary:
                // the results occupy R(A)..R(A+n-1) and the proto declares how
                // many registers it has. A count that does not fit the frame is
                // genuinely impossible; one that fits is a real call, whatever
                // its size. Rejection still clamps to 1 (statement, 0 captures)
                // rather than 0 (vararg), because vararg mode triggers
                // aggressive register scanning that over-collects stale
                // arguments from previous calls.
                let raw_nresults = c;
                if std::env::var_os("LUAU_CALL_TRACE").is_some() && (110..=134).contains(&pc) {
                    eprintln!("CALL pc={pc} a={a} b={b} c={c} func={func:?}");
                }
                let captured = raw_nresults.saturating_sub(1) as usize;
                let fits_frame = a + captured <= proto.max_stack_size as usize;
                let nresults = if raw_nresults != 0 && !fits_frame { 1 } else { raw_nresults };

                // For method calls (from NAMECALL), skip the implicit self argument at A+1
                let is_method = matches!(&func, Expr::MethodCall { .. });
                let arg_start = if is_method { 2 } else { 1 };
                let mut args = Vec::new();
                if is_vararg_call {
                    // B=0 means args go from A+1 (or A+2 for method) up to the top of the
                    // stack from the previous instruction. Collect non-nil registers until
                    // we hit an Unknown, Nil, or the end of the register file.
                    // Be conservative: stop at the first gap (Unknown or Nil) to avoid
                    // picking up stale values from previous calls that happen to remain
                    // in adjacent registers.
                    let start = a + arg_start;
                    let mut max_args = (proto.max_stack_size as usize).min(regs.len()).saturating_sub(start);
                    // A multret GETVARARGS right before ends the args exactly
                    // at its register (see `pending_vararg_top`): anything
                    // above is a stale value, not an argument.
                    if let Some(top) = vararg_top_from_prev.filter(|&t| t >= start) {
                        max_args = max_args.min(top + 1 - start);
                    }
                    // `max_args` is already the frame bound, so the extra
                    // `.min(10)` was a second guess on top of an exact limit.
                    for i in 0..max_args {
                        let r = start + i;
                        match regs.get(r) {
                            Some(RegVal::Expr(e)) if !matches!(e, Expr::Nil) => {
                                args.push(e.clone());
                            }
                            // An explicitly LOADNIL'd register is a real argument
                            // (`f(nil, x)`), not a leak — keep collecting.
                            Some(RegVal::Expr(Expr::Nil)) if explicit_nil_regs.contains(&r) => {
                                args.push(Expr::Nil);
                            }
                            // Unknown or a stale Nil marks the boundary of
                            // intentionally-set args. Stop here to prevent stale
                            // register values from leaking in.
                            _ => break,
                        }
                    }
                } else {
                    // Reject an IMPOSSIBLE argument count, not a large one.
                    //
                    // A corrupted or misdetected opcode yields a garbage B, and
                    // believing it collects dozens of registers that were never
                    // arguments. This used to be a flat `nargs.min(10)` on the
                    // reasoning that "Luau functions rarely have >10 args" - the
                    // same guess that, on the RESULT side, decompiled
                    // `CFrame:GetComponents()` (12 returns) as a bare statement
                    // and wiped every result register.
                    //
                    // The bytecode bounds this exactly: arguments occupy
                    // R(A+1)..R(A+nargs) and the proto declares its frame. A
                    // count that does not fit is genuinely impossible; one that
                    // fits is a real call whatever its size.
                    let fits_frame = a + nargs <= proto.max_stack_size as usize;
                    let capped_nargs = if fits_frame { nargs } else { nargs.min(10) };
                    for i in arg_start..=capped_nargs {
                        let reg = a + i;
                        let arg_expr = reg_expr(regs, reg);
                        // B0.54B: if the arg resolves to a generic `vN` fallback but
                        // analyze_register_usage installed a hint for this register
                        // at or before `pc`, promote the arg to the hint-derived
                        // name. This attacks the ~32% of residual generic names in
                        // method/function arg position (`obj:Method(v17, v18)`).
                        let is_generic = matches!(&arg_expr, Expr::Name(n)
                            if n.starts_with('v') && n.len() >= 2
                                && n[1..].chars().all(|c| c.is_ascii_digit()));
                        // Never rename a register that is already BOUND to a
                        // local: `reg_name` returns the most recent hint for the
                        // register across the whole proto, so a hint installed by
                        // a LATER instruction would win and `print(count)` became
                        // `print(w)` — a read of an undeclared global.
                        let is_bound_local = locals.declared.contains(&reg)
                            || matches!(&arg_expr, Expr::Name(n) if locals.is_bound_name(n));
                        let arg_expr = if is_generic && !is_bound_local && reg <= u8::MAX as usize {
                            let hinted = ctx.reg_name(proto, reg as u8, pc);
                            // Only promote when the synthesized name is TRULY
                            // semantic. Rejecting other generic families (fn\d+,
                            // call\d+, upval_\d+, arg\d+) avoids lateral swaps
                            // that don't improve readability.
                            if !hinted.is_empty()
                                && !is_generic_placeholder(&hinted)
                            {
                                Expr::Name(hinted)
                            } else {
                                arg_expr
                            }
                        } else {
                            arg_expr
                        };
                        args.push(arg_expr);
                    }
                    // Trim trailing nil args from non-vararg calls too —
                    // these are typically LOADNIL initialization artifacts
                    // from cross-region register state leaking.
                    // Only trim nils that this range did NOT explicitly LOADNIL —
                    // an explicit nil is a real argument the caller wrote.
                    while args.last().map_or(false, |v| matches!(v, Expr::Nil))
                        && !explicit_nil_regs.contains(&(a + arg_start + args.len() - 1))
                    {
                        args.pop();
                    }
                }

                // P13W37PROBE-BEGIN
                if std::env::var_os("LUAU_ARGS_PROBE").is_some() {
                    let implied: Option<usize> = if b != 0 {
                        Some(nargs + 1 - arg_start)
                    } else if pc > 0 {
                        let p = code[pc - 1];
                        let pop = LuauOpcode::from_u8(insn_op(p));
                        let pa = insn_a(p) as usize;
                        if (pop == LuauOpcode::Call && insn_c(p) == 0)
                            || (pop == LuauOpcode::GetVarargs && insn_b(p) == 0)
                        {
                            (pa + 1).checked_sub(a + arg_start)
                        } else {
                            None
                        }
                    } else {
                        None
                    };
                    if let Some(imp) = implied {
                        if args.len() < imp {
                            eprintln!(
                                "ARGPROBE proto={} pc={} b={} c={} implied={} got={}",
                                proto.debug_name.as_deref().unwrap_or("?"),
                                pc, b, c, imp, args.len()
                            );
                        }
                    }
                }
                // P13W37PROBE-END
                // Phase B0.114b: materialize Table arguments in require() calls.
                // require() takes a ModuleScript, never a table constructor.
                // Table args here come from pending NEWTABLE+SETTABLEKS that
                // should have been a GETIMPORT for the module path. Extracting
                // them as locals produces `local v = {...}; require(v)` which
                // is clearer than `require({...})`.
                //
                // Phase C8: before materializing, detect the single-Named-field
                // wrapper pattern `require({ K = X })` and unwrap directly to
                // `require(X)`. Observed across ClientScript*.lua (~40 instances)
                // and other framework-style files. Because `require(table)` is a
                // Roblox runtime error, any preserved wrapper is either a
                // decompiler artifact or broken code — unwrapping is safe.
                // Only unwraps when the inner value is a clean module-shaped
                // expression (Name / Field / Index / MethodCall / Call) to
                // avoid pulling out primitives or nested tables.
                if is_require_call {
                    for arg in args.iter_mut() {
                        if let Expr::Table { fields } = arg {
                            if fields.len() == 1 {
                                if let TableField::Named(_, inner) = &fields[0] {
                                    if matches!(inner,
                                        Expr::Name(_)
                                        | Expr::Field { .. }
                                        | Expr::Index { .. }
                                        | Expr::MethodCall { .. }
                                        | Expr::Call { .. })
                                    {
                                        *arg = inner.clone();
                                        continue;
                                    }
                                }
                            }
                        }
                        if matches!(arg, Expr::Table { fields } if !fields.is_empty()) {
                            let tbl_expr = arg.clone();
                            let tbl_name = format!("module_{}", pc);
                            stmts.push(Stat::Local {
                                names: vec![tbl_name.clone()],
                                values: vec![tbl_expr],
                            });
                            *arg = Expr::Name(tbl_name);
                        }
                    }
                }

                // B0.124: resolve Number arguments that are really constant indices.
                // When LOADN is used instead of LOADK (opmap LOADN/LOADK confusion),
                // the D field (constant index) is loaded as a raw integer instead of
                // resolving K[D]. For method calls to known string-arg methods
                // (GetService, FindFirstChild, WaitForChild, etc.), replace Number
                // args with the string constant at that index.
                let is_string_arg_method = matches!(&func,
                    Expr::MethodCall { method, .. } if matches!(method.as_str(),
                        "GetService" | "FindFirstChild" | "WaitForChild"
                        | "FindFirstChildOfClass" | "FindFirstChildWhichIsA"
                        | "IsA" | "GetAttribute" | "SetAttribute"
                    ));
                // Detector-era salvage only: on an exact opmap LOADN is exact and
                // the Number is the real argument (e.g. a WaitForChild timeout).
                if is_string_arg_method && is_inferred_opmap_decode() {
                    for arg in args.iter_mut() {
                        if let Expr::Number(n) = arg {
                            let idx = *n as u32;
                            if let Some(Constant::String(s)) = proto.constants.get(idx as usize) {
                                *arg = Expr::String(s.clone());
                            }
                        }
                    }
                }

                // B0.125: strip String/Bool/Table arguments from numeric-only builtins.
                // These functions always take numeric args; String/Bool/Table args come
                // from NAMECALL AUX leakage contaminating nearby registers.
                let is_numeric_only_call = matches!(&func,
                    Expr::Field { object, field, .. }
                        if (matches!(object.as_ref(), Expr::Name(n) if n == "bit32")
                            && matches!(field.as_str(),
                                "band" | "bor" | "bxor" | "bnot" | "btest"
                                | "lshift" | "rshift" | "arshift" | "lrotate" | "rrotate"
                                | "extract" | "replace" | "countlz" | "countrz" | "byteswap"
                            ))
                        || (matches!(object.as_ref(), Expr::Name(n) if n == "math")
                            && matches!(field.as_str(),
                                "abs" | "ceil" | "floor" | "sqrt" | "sin" | "cos" | "tan"
                                | "asin" | "acos" | "atan" | "atan2" | "exp" | "log"
                                | "max" | "min" | "pow" | "fmod" | "clamp" | "round"
                                | "noise" | "sign" | "random"
                            ))
                        // Color3/Vector3/CFrame constructors take only numbers
                        || (matches!(object.as_ref(), Expr::Name(n)
                                if n == "Color3" || n == "Vector3" || n == "CFrame"
                                    || n == "Vector2" || n == "UDim2" || n == "UDim")
                            && matches!(field.as_str(), "new" | "fromRGB" | "fromHSV"
                                | "fromScale" | "fromOffset" | "Angles" | "lookAt"))
                );
                if is_numeric_only_call {
                    for (i, arg) in args.iter_mut().enumerate() {
                        if matches!(arg, Expr::String(_) | Expr::Bool(_) | Expr::Table { .. }) {
                            let reg = a + if is_method { 2 } else { 1 } + i;
                            *arg = Expr::Name(ctx.reg_name(proto, reg as u8, pc));
                        }
                    }
                }

                // B0.125b: table.clear/insert/remove/sort/find first arg must be
                // table-like. String/Bool first args are NAMECALL leakage.
                let is_table_first_arg_fn = matches!(&func,
                    Expr::Field { object, field, .. }
                        if matches!(object.as_ref(), Expr::Name(n) if n == "table")
                        && matches!(field.as_str(),
                            "clear" | "insert" | "remove" | "sort" | "find"
                            | "move" | "concat" | "pack" | "clone" | "freeze"
                        ));
                if is_table_first_arg_fn && !args.is_empty() {
                    if matches!(&args[0], Expr::String(_) | Expr::Bool(_) | Expr::Number(_)) {
                        let reg = a + if is_method { 2 } else { 1 };
                        args[0] = Expr::Name(ctx.reg_name(proto, reg as u8, pc));
                    }
                }

                // B0.128: resolve Name arguments for string-arg methods.
                // When GetService/FindFirstChild/WaitForChild/etc. has a Name
                // argument (e.g., `game:GetService(v2)` instead of
                // `game:GetService("Players")`), the argument register was never
                // properly loaded — the LOADK that should have set it was
                // misidentified by opcode shuffling.
                //
                // Fix: scan backwards through raw instructions to find one whose
                // A field matches the argument register. Extract its D field as a
                // constant index and resolve it to a String if possible.
                // Detector-era salvage only: on an exact opmap a Name argument is a
                // live variable and the back-scan would swap it for a stale constant.
                if is_string_arg_method && is_inferred_opmap_decode() {
                    for (i, arg) in args.iter_mut().enumerate() {
                        let is_name_arg = matches!(arg, Expr::Name(n)
                            if !n.is_empty() && !matches!(n.as_str(), "game" | "workspace" | "script"));
                        if !is_name_arg { continue; }
                        let arg_reg = a + (if is_method { 2 } else { 1 }) + i;
                        // Scan up to 6 instructions backwards to find one targeting arg_reg
                        let mut resolved = false;
                        for back in 1..=6 {
                            if pc < back { break; }
                            let prev_pc = pc - back;
                            let prev_insn = code[prev_pc];
                            let prev_a = insn_a(prev_insn) as usize;
                            let prev_d = insn_d(prev_insn);
                            if prev_a == arg_reg {
                                // Ground truth (MobileUIController.lua:297,
                                // "Cooldown:SetAttribute('Percentage', Text2)"
                                // decoded as ...SetAttribute('Percentage',
                                // 'CooldownLabel')): the writer here was a real
                                // `MOVE R19 R15` (an ABC-format instruction,
                                // copying a live DIV-result local into the arg
                                // register), not a LOADK. MOVE has no constant
                                // index — its D-field reinterpretation is just
                                // the B/C register bytes read back as a number
                                // (here B=15 the source register, which by raw
                                // coincidence equals a VALID string constant
                                // slot, K15="CooldownLabel", the completely
                                // unrelated string this same proto loads a few
                                // lines earlier for `FindFirstChild`). Reading
                                // any instruction's D field as a constant index
                                // is only sound when that instruction actually
                                // is an AD-format LOADK: require the decoded
                                // opcode to match before trusting prev_d. A
                                // genuinely misidentified LOADK still decodes
                                // as LuauOpcode::LoadK once the opmap DB has
                                // resolved the byte (measured DB, not detector
                                // guessing), so real opcode-shuffling cases this
                                // heuristic exists for are unaffected; only a
                                // same-register write by an unrelated ABC op
                                // (MOVE/ADD/DIV/GETTABLE/...) is now rejected.
                                let prev_op = LuauOpcode::from_u8(insn_op(prev_insn));
                                if prev_op == LuauOpcode::LoadK {
                                    // This instruction targeted our argument register.
                                    // Try interpreting its D field as a constant index.
                                    let kidx = prev_d as u16 as usize;
                                    if let Some(Constant::String(s)) = proto.constants.get(kidx) {
                                        if is_valid_luau_identifier(s) {
                                            *arg = Expr::String(s.clone());
                                            resolved = true;
                                        }
                                    }
                                }
                                break;
                            }
                        }
                        // Fallback: if scan didn't find a match, try the AUX word
                        // of the NAMECALL instruction (pc-2 for 2-word NAMECALL).
                        // Sometimes the string arg index is adjacent.
                        if !resolved && pc >= 3 {
                            let aux_word = code[pc - 1];
                            if let Some(Constant::String(s)) = proto.constants.get(aux_word as usize) {
                                // Only use if it looks like a Roblox service/instance name
                                if is_valid_luau_identifier(s) && !s.starts_with("__") {
                                    // Don't override — this fallback is too speculative
                                }
                            }
                        }
                    }
                }

                // Remember how many argument registers were used so we can
                // clear them after the call to prevent stale value leakage.
                let _actual_arg_count = if is_vararg_call { args.len() } else { nargs };

                // If we have a pending fastcall, use the builtin name
                let call_expr = if let Some((bfn_id, _target)) = pending_fastcall.take() {
                    // Prefer the function already loaded into register A (from GETIMPORT/GETGLOBAL)
                    // over the hardcoded builtin_name() lookup. The register value is derived from
                    // actual bytecode constants and is always correct; builtin IDs are Roblox-specific
                    // and may differ from standard Luau's ordering.
                    //
                    // Only fall back to the builtin name if register A holds something that isn't
                    // directly callable by name (nil, unknown, a table literal, etc.).
                    match func {
                        Expr::Name(_) | Expr::Field { .. } => {
                            // Register has a named function — use it directly.
                            Expr::Call { func: Box::new(func), args }
                        }
                        Expr::MethodCall { object, method, .. } => {
                            Expr::MethodCall { object, method, args }
                        }
                        _ => {
                            // Register holds something non-callable by name (nil, unknown, literal).
                            // Fall back to the builtin name if available.
                            let bname = builtin_name(bfn_id);
                            if bname != "none" && !bname.is_empty() {
                                Expr::Call { func: Box::new(Expr::Name(bname.to_string())), args }
                            } else {
                                Expr::Call { func: Box::new(func), args }
                            }
                        }
                    }
                } else {
                    match func {
                        Expr::MethodCall { object, method, .. } => {
                            Expr::MethodCall { object, method, args }
                        }
                        _ => Expr::Call { func: Box::new(func), args },
                    }
                };

                if std::env::var_os("LUAU_CALL_TRACE").is_some() && (110..=134).contains(&pc) {
                    eprintln!("CALL pc={pc} nresults={nresults} raw={raw_nresults} fits={fits_frame} pinned={} alias_pending={}", ctx.is_pinned_reg(a as u8, pc), locals.alias_retire_pending(a));
                }
                if nresults == 1 {
                    // nresults==1 means 0 return values captured → statement
                    stmts.push(Stat::ExprStat(call_expr));
                } else if nresults >= 2 {
                    // nresults==2+ means (n-1) return values captured
                    // Always emit a local for call results to prevent re-inlining
                    // the entire call expression at every use site
                    let mut new_name = ctx.reg_name(proto, a as u8, pc);
                    // Phase C6: require(path) → name result from path tail.
                    // Only override when the default name is a generic placeholder;
                    // real debug-info names always win.
                    if is_require_call && is_generic_placeholder(&new_name) {
                        if let Expr::Call { args: call_args, .. } = &call_expr {
                            if let Some(first) = call_args.first() {
                                if let Some(derived) = require_arg_to_name(first) {
                                    new_name = derived;
                                }
                            }
                        }
                    }
                    if nresults == 2 {
                        // Single return value -- check if the next instruction is
                        // NAMECALL targeting the same register (method chain).
                        // CALL has no AUX, so the next instruction is at pc+1.
                        // Pattern: CALL A _ 2 ; NAMECALL A A AUX
                        let next_is_namecall_chain = if pc + 1 < code.len() {
                            let next_insn = code[pc + 1];
                            let next_op = LuauOpcode::from_u8(insn_op(next_insn));
                            let next_a = insn_a(next_insn) as usize;
                            let next_b = insn_b(next_insn) as usize;
                            next_op == LuauOpcode::NameCall && next_b == a && next_a == a
                        } else {
                            false
                        };

                        if next_is_namecall_chain {
                            // Method chain: keep the call expression inline so
                            // the subsequent NAMECALL picks it up as the object,
                            // producing nested MethodCall expressions instead of
                            // intermediate local variables.
                            regs[a] = RegVal::Expr(call_expr);
                        } else if pinned_write_consumed(ctx, code, regs, locals, stmts, a, pc, call_expr.clone(),
                        ) {
                            // Round 4: a call result landing in a PINNED
                            // register is an arm/loop write like any other —
                            // it must be emitted as an assignment to the
                            // pinned identity, not classified into a fresh
                            // arm-local that the join annihilates
                            // (16_StickerPlacer: `R2 = tbl.GetLocalPlayer
                            // CanvasSet()` inside the else arm became `local
                            // GetLocalPlayerCanvasSet3 = ...` and the merge
                            // read minted `v2`).
                        } else {
                            // Phase B0.49: classify_write for shadow-on-rename.
                            let (kind, name) = locals.classify_write(a, &new_name);
                            if std::env::var_os("LUAU_CALL_TRACE").is_some() && (110..=134).contains(&pc) {
                                eprintln!("CALL pc={pc} classify kind={kind:?} name={name} new_name={new_name} regs_a={:?}", regs.get(a));
                            }
                            match kind {
                                WriteKind::FirstDecl | WriteKind::Shadow => {
                                    stmts.push(Stat::Local {
                                        names: vec![name.clone()],
                                        values: vec![call_expr],
                                    });
                                }
                                WriteKind::Reassign => {
                                    stmts.push(Stat::Assign {
                                        targets: vec![Expr::Name(name.clone())],
                                        values: vec![call_expr],
                                    });
                                }
                            }
                            // Raw C == 2 means the VM keeps exactly ONE result,
                            // i.e. the source wrote `(f())`. Record the temp so
                            // the inliner will not splice it into a slot where
                            // the call would re-expand to all its results.
                            if raw_nresults == 2 {
                                ctx.arity_pinned_temps.insert(name.clone());
                            }
                            regs[a] = RegVal::Expr(Expr::Name(name));
                        }
                    } else {
                        // Multiple return values
                        let mut names = vec![new_name.clone()];
                        for i in 1..(nresults - 1) {
                            if a + i >= regs.len() { break; }
                            names.push(ctx.reg_name(proto, (a + i) as u8, pc));
                        }
                        // Check if ANY result register needs a local.  Luau
                        // multi-assignment must be all-local or all-assign, so
                        // if any target is new we emit `local` for the group.
                        let any_new = (0..names.len()).any(|i| !locals.declared.contains(&(a + i)));
                        // p9_w22: every register is already declared BY NUMBER,
                        // but `names` are minted fresh (`Track2`, `result220`)
                        // and no scope binds them (the earlier declaration was
                        // a sibling arm's `local`). A bare `a, b = f()` is then
                        // hoisted to the top of the CHUNK by the free-var pass,
                        // so inside a closure it becomes a SETUPVAL the bytecode
                        // never had (svc_119_01764 `_resolveSource`).
                        let unbound_fresh = !any_new
                            && !env_flag_cached(&NO_MULTIRESULT_BIND, "LUAU_NO_MULTIRESULT_BIND")
                            && (0..names.len())
                                .any(|i| locals.current_name(a + i) != Some(names[i].as_str()));
                        let mut declare_group = any_new;
                        if unbound_fresh {
                            // A fresh `local` is scoped to the arm/loop body that
                            // lifts it: only safe when no result is observed past
                            // the range and no loop carries it to the next pass.
                            // `start == 0` is the proto's top-level range: a local
                            // declared there is visible to everything after it
                            // (the same convention the single-write alias retire
                            // uses above).
                            let scoped_ok = !in_loop
                                && (start == 0
                                    || (0..names.len()).all(|i| {
                                        !reg_live_after(code, pc + 1, a + i, start, end)
                                    }));
                            // A result observed past the range keeps the old
                            // emission: rebinding it to the register's previous
                            // name would clobber an unrelated (or still-read)
                            // local, and a `local` here would hide it from the
                            // code that reads it.
                            declare_group = scoped_ok;
                        }
                        if declare_group {
                            for i in 0..names.len() {
                                locals.pre_declare(a + i);
                                // Phase B0.49: keep current_names in sync so
                                // future single-reg writes can shadow when the
                                // semantic hint changes.
                                locals.record_name(a + i, &names[i]);
                            }
                            stmts.push(Stat::Local {
                                names: names.clone(),
                                values: vec![call_expr],
                            });
                        } else {
                            let targets: Vec<Expr> = names.iter().map(|n| Expr::Name(n.clone())).collect();
                            stmts.push(Stat::Assign {
                                targets,
                                values: vec![call_expr],
                            });
                        }
                        for (i, n) in names.into_iter().enumerate() {
                            if a + i < regs.len() {
                                regs[a + i] = RegVal::Expr(Expr::Name(n));
                            }
                        }
                    }
                } else {
                    // nresults==0 means variable results (multret) — may be consumed
                    // by RETURN, SETLIST, or another CALL.  Emit a local so the call
                    // expression is not duplicated at every use site.
                    // Phase B0.49: classify_write for shadow-on-rename.
                    let new_name = ctx.reg_name(proto, a as u8, pc);
                    let (kind, name) = locals.classify_write(a, &new_name);
                    match kind {
                        WriteKind::FirstDecl | WriteKind::Shadow => {
                            stmts.push(Stat::Local {
                                names: vec![name.clone()],
                                values: vec![call_expr],
                            });
                            // Only a `local` is foldable back into a RETURN:
                            // a Reassign writes a binding that may be read
                            // elsewhere, so it must stay put.
                            pending_multret = Some((a, stmts.len() - 1));
                        }
                        WriteKind::Reassign => {
                            stmts.push(Stat::Assign {
                                targets: vec![Expr::Name(name.clone())],
                                values: vec![call_expr],
                            });
                        }
                    }
                    regs[a] = RegVal::Expr(Expr::Name(name));
                }

                // Clear argument registers AND the entire stack above them after
                // the call completes. The VM resets stack top to (A + nresults)
                // after every CALL, so any register above that range is invalid.
                //
                // Without this, a subsequent vararg CALL that scans from (nextA+1)
                // upward will pick up stale values from:
                //   1. Argument registers of THIS call (e.g., "Gems", 3000)
                //   2. Stale values left in registers above this call's args from
                //      EARLIER calls (e.g., the self-register of a prior NAMECALL)
                //
                // Example bug:
                //   NAMECALL R6 "SetCost" ; R7 = self
                //   LOADK R8 "Gems" ; LOADN R9 3000
                //   CALL R6 args=3 results=1           -- arg_clear cleans R7..R9
                //   NAMECALL R6 "Build" ; R7 = old R6  -- R7 is re-set here
                //   CALL R6 args=1 results=multret     -- Build() runs
                //   NAMECALL R4 "AddPermanentItem"     -- R4 is overwritten
                //   CALL R4 args=vararg                -- scans R5..
                //                                       Without wide clearing,
                //                                       R6 (Build result) is kept
                //                                       but R7,R8,R9 still leak.
                //
                // The fix: after the Build() CALL completes, clear everything
                // ABOVE its result range. result_count=1 for multret (assume 1
                // return value by convention), so we clear regs[a+1..].
                let result_count = match nresults {
                    0 => 1,             // vararg results: assume 1 result by convention
                    1 => 0,             // statement: no captured results
                    n => n - 1,         // n-1 captured result registers starting at a
                };
                let result_end = a + result_count.max(1); // at least reg `a` itself is written (even as statement we hold the call expr there transiently)
                // For statement calls (nresults==1), reg `a` is NOT written back,
                // so clear from `a` onward.
                let clear_start = if nresults == 1 { a } else { result_end };
                // `nresults == 0` is MULTRET: the results run from `a` to the
                // top of stack and how many there are is decided by whatever
                // consumes them (SETLIST, a following CALL, RETURN). The arm
                // above assumes exactly one "by convention", so everything from
                // a+1 upward is wiped -- including real result registers when
                // the call returned more than one. A later read of one of those
                // then finds Unknown and mints a name nothing assigns.
                //
                // Clearing on an unknown count is a guess in the destructive
                // direction; leaving them alone is a guess in the recoverable
                // one. MEASURED, and it does not pay: skipping the clear for
                // MULTRET moved CoreGui from 1699/303 to 1700/305 -- one more
                // file clean, two more defects, i.e. noise -- while leaving
                // stale values in registers the VM considers dead. Kept as the
                // clear it was; the note stands so the next reader does not
                // re-run the experiment.
                // NOTE: preserving registers that hold a declared local was
                // measured (rotation 42) and REVERTED. It raised the score to
                // 1,125/22 and corrupted loop variables: keeping the binding
                // alive made later temporaries write THROUGH that local's name,
                // so 861_StickerPrinterAnimator emitted `i = StickerRoll...`,
                // `i = i.CFrame` over its own `for` variable.
                if std::env::var("LUAU_FRAME_TRACE").is_ok() {
                    let hi = locals.declared.iter().copied().max().unwrap_or(0);
                    let live_above: Vec<usize> = locals
                        .declared
                        .iter()
                        .copied()
                        .filter(|&r| r >= clear_start)
                        .collect();
                    if !live_above.is_empty() {
                        eprintln!(
                            "FRAME pc={} A={} clear_start={} maxstack={} highest_declared={} DECLARED_ABOVE={:?}",
                            pc, a, clear_start, proto.max_stack_size, hi, live_above
                        );
                    }
                }
                for r in clear_start..regs.len() {
                    // Capture the value this register holds right before the
                    // call clears it, so a later read (often inside a nested
                    // closure) recovers the real expression instead of minting
                    // a bare `vN`. Only recovered on an Unknown read, so a
                    // scratch register nothing reads stays cleared (rotation 42).
                    record_last_value(r, &regs[r]);
                    regs[r] = RegVal::Unknown;
                    // CORRECT by construction: a call leaves everything above
                    // its results genuinely holding nothing. Tagged so this can
                    // be counted APART from the give-up paths -- suppressing a
                    // declaration whose register was cleared here would replace
                    // a visible defect with a silent wrong value.
                    crate::decompiler::mint_trace::note_unknown("UNK_CALL_CLEAR", r);
                    explicit_nil_regs.remove(&r);
                }
            }

            LuauOpcode::Return => {
                let mut values = Vec::new();
                if b == 0 {
                    // B=0: return all values from R(A) to top of stack (multret).
                    // Used for `return f()`, `return ...`, and `return a, f()`.
                    //
                    // The last form is why this is not just `reg_expr(regs, a)`:
                    // the compiler puts the fixed values at R(A).. and the
                    // multret-producing CALL at the top, so returning only R(A)
                    // dropped every value above it AND left the call stranded as
                    // a dead `local result = select("#", ...)`.
                    let folded = match multret_from_prev {
                        Some((m, idx)) if m >= a && idx + 1 == stmts.len() => {
                            match &stmts[idx] {
                                Stat::Local { names, values: lv }
                                    if names.len() == 1 && lv.len() == 1 =>
                                {
                                    // The temp must not be referenced anywhere
                                    // else, or removing it would leave a
                                    // dangling name; and it must not be
                                    // duplicated, or a side-effecting call would
                                    // run twice.
                                    let name = names[0].clone();
                                    let referenced_elsewhere = stmts[..idx]
                                        .iter()
                                        .any(|s| stmt_reads_name(s, &name));
                                    if referenced_elsewhere {
                                        None
                                    } else {
                                        Some(lv[0].clone())
                                    }
                                }
                                _ => None,
                            }
                        }
                        _ => None,
                    };

                    if let Some(call_expr) = folded {
                        let (m, idx) = multret_from_prev.unwrap();
                        stmts.remove(idx);
                        // Fixed values sit at R(A)..R(m-1); the multret call is
                        // the final value so it expands at runtime.
                        for i in a..m {
                            values.push(sanitize_leaked_global_string(reg_expr(regs, i)));
                        }
                        values.push(call_expr);
                    } else if let Some(top) = vararg_top_from_prev.filter(|&t| t >= a) {
                        // `return a, b, ...`: a multret GETVARARGS right before
                        // ends the list exactly at its register (see
                        // `pending_vararg_top`), so read R(A)..R(top) - no
                        // guessing at the end of the run, no stale tail.
                        for i in a..=top {
                            values.push(sanitize_leaked_global_string(reg_expr(regs, i)));
                        }
                    } else {
                        // B0.127: sanitize stdlib-name string leakage in return values.
                        let expr = sanitize_leaked_global_string(reg_expr(regs, a));
                        if !matches!(&expr, Expr::Nil) {
                            values.push(expr);
                        }
                        // `return a, ...` puts the fixed values at R(A).. and the
                        // varargs on top; reading only R(A) silently truncated the
                        // tail. Extend only when the contiguous run above R(A) ends
                        // in `Expr::Varargs` — stale registers above the return base
                        // are common, so a general widening would inject garbage.
                        if !values.is_empty() {
                            let mut tail = Vec::new();
                            for r in (a + 1)..regs.len() {
                                match regs.get(r) {
                                    Some(RegVal::Expr(e)) => tail.push(e.clone()),
                                    _ => break,
                                }
                            }
                            if matches!(tail.last(), Some(Expr::Varargs)) {
                                for e in tail {
                                    values.push(sanitize_leaked_global_string(e));
                                }
                            }
                        }
                    }
                } else {
                    let raw_count = b - 1; // B=1 means 0 values, B=2 means 1
                    // B is exact bytecode: obfuscated VM handlers legitimately
                    // return 12-13 values. Only a window that leaves the proto
                    // frame is corruption; clamp that to 1 (not 0) so we don't
                    // silently drop everything.
                    let fits_frame = a + raw_count <= proto.max_stack_size as usize;
                    let count = if raw_count > 10 && !fits_frame { 1 } else { raw_count };
                    for i in 0..count {
                        // B0.127: sanitize stdlib-name string leakage in return values.
                        values.push(sanitize_leaked_global_string(reg_expr(regs, a + i)));
                    }
                }
                // Strip trailing redundant empty return. Luau always emits
                // RETURN 0 1 as the last instruction but real source omits it.
                //
                // Guard on the PROTO tail, not merely the lifted range end: a
                // bare early `return` inside a guard (`if x then return end`)
                // is lifted as its own sub-range and would otherwise satisfy
                // `pc + 1 >= end` — the range end cannot tell the function's
                // implicit final RETURN from a real early return that merely
                // sits at a sub-range boundary. `lv_0883 monitorSegments` drops
                // two in-loop `return` guards this way once the generic-for is
                // recovered and the guards become their own InlineIfThenInLoop
                // sub-ranges.
                let is_trailing_empty =
                    values.is_empty() && pc + 1 >= end && end >= proto.code.len();
                if !is_trailing_empty {
                    stmts.push(Stat::Return { values });
                }
                // A Return terminates its BLOCK, not necessarily the span.
                // Same fault as the unconditional-jump arm (rotation 88), third
                // variant. `277_DragManager::OnInputBegin`:
                //
                //     15: JUMPIFNOT R2 -> 17    `if pulling or dragging then`
                //     16: RETURN                    return end
                //     17: GETTABLEKS R2 R1."UserInputType"
                //
                // pc 17 is the JUMPIFNOT's own target, so it is reachable; but
                // breaking at 16 abandoned 17..48 and cost the function 30% of
                // its instructions (`LUAU_WALK_COVER`: walked 106 of 150).
                //
                // Resume only when something else in the proto jumps to the
                // next instruction, which is precisely when the tail is live.
                //
                // MEASURED (rotation 90) and NOT adopted - it is the right
                // mechanism with no demonstrable payoff:
                //
                //     clean 1,106 -> 1,106   defects 37 -> 37
                //     defect set byte-identical: nothing fixed, nothing broken
                //     OnInputBegin coverage 70% -> 82% (walked 106 -> 123)
                //     30 files changed; corpus total 284,717 -> 284,710 lines,
                //     so the extra instructions produced no statements and no
                //     duplication either
                //
                // r87 and r88 each closed a defect with clear recoveries. This
                // changes 30 files to move nothing the checker can see, so it
                // stays gated until there is a finding it actually fixes. The
                // coverage number is kept because the mechanism is right and
                // the next attempt on `calls_not_emitted` starts here.
                let next_pc = pc + if op.has_aux() { 2 } else { 1 };
                if std::env::var("LUAU_RET_RESUME").is_ok()
                    && next_pc < end
                    && pc_is_branch_target(code, next_pc)
                {
                    pc = next_pc;
                    continue;
                }
                break; // Return terminates the current block
            }

            // ── Jumps: these should mostly be handled by the structuring pass ──
            // But we handle simple patterns here as fallback
            LuauOpcode::Jump | LuauOpcode::JumpBack | LuauOpcode::JumpX => {
                let target = match op {
                    LuauOpcode::JumpX => (pc as i32 + e + 1) as usize,
                    _ => (pc as i32 + d as i32 + 1) as usize,
                };
                if target > pc && target <= end {
                    // Forward jump within our range → skip to target (else branch of previous if)
                    if std::env::var("LUAU_SPANBREAK").is_ok() {
                        eprintln!(
                            "SPANJUMP	{}@{}	pc={}	target={}	span={}..{}	exits={}",
                            proto.debug_name.as_deref().unwrap_or("?"),
                            proto.line_defined,
                            pc,
                            target,
                            start,
                            end,
                            target >= end
                        );
                    }
                    pc = target;
                    continue;
                } else if target > pc {
                    // Forward jump out of range
                    if in_loop && !oor_guard::take_consumed_jump(proto, pc) {
                        // A forward jump that stays INSIDE the loop skips the
                        // rest of the iteration; it is `continue`, not `break`.
                        if forward_target_is_continue(
                            code, pc, target, ctx.current_loop_end,
                            ctx.emitted_latches.last().copied(),
                        ) && !lands_on_loop_exit_pad(code, pc, target, ctx.current_loop_body.as_deref()) {
                            stmts.push(Stat::Continue);
                        } else {
                            stmts.push(Stat::Break);
                        }
                    }
                    // "Remaining instructions are dead code" is only true when
                    // the span was carved correctly. Measured false on
                    // `368_HoneycombTools::ConstructCell`: the span 22..99
                    // holds `57: JUMP -> 216`, and pc 58 is the OTHER side of a
                    // conditional above it - reachable, not dead. Breaking
                    // there abandoned 58..98, so `98: CALL R19` never ran and
                    // the `JUMPIFNOT R19` at 99 emitted a bare `v19`.
                    //
                    // Resume instead when something else in the proto jumps to
                    // the next instruction, which makes it reachable
                    // independently of the path just abandoned.
                    //
                    // MEASURED (rotation 88), ADOPTED:
                    //     clean 1,105 -> 1,106   defects 38 -> 37
                    //     fixes 368_HoneycombTools; NO new findings
                    //     7 files changed; EVERY delta non-negative -
                    //     calls gained in six, nothing lost anywhere
                    let next_pc = pc + if op.has_aux() { 2 } else { 1 };
                    if next_pc < end && pc_is_branch_target(code, next_pc) {
                        // The path through this JUMP skips everything the walk
                        // resumes into; no out-of-range guard there may fire
                        // on it (`oor_guard::on_foreign_path`).
                        if !in_loop {
                            oor_guard::note_dropped(proto, target);
                        }
                        pc = next_pc;
                        continue;
                    }
                    // Rotation 110: the span bounds at the moment the walk
                    // gives up on an out-of-range jump. This family has been
                    // diagnosed four times without ever printing the ONE number
                    // that says whose span is too short.
                    if std::env::var("LUAU_SPANBREAK").is_ok() {
                        eprintln!(
                            "SPANBREAK	{}@{}	pc={}	target={}	span={}..{}	next={}	is_target={}",
                            proto.debug_name.as_deref().unwrap_or("?"),
                            proto.line_defined,
                            pc,
                            target,
                            start,
                            end,
                            next_pc,
                            pc_is_branch_target(code, next_pc)
                        );
                    }
                    // Unconditional jump — remaining instructions are dead code
                    break;
                } else if target == pc && std::env::var_os("LUAU_NO_SELF_JUMP_LOOP").is_none() {
                    // p7_w18: a jump to ITSELF (`JUMPBACK -1`) is the
                    // one-instruction loop `while true do end`. Neither arm
                    // above matched, so it emitted nothing and the guard that
                    // led to it (`if k == key then <hang> end`, the deobf-tools
                    // `7d` gmatch trap) was dropped with an empty body.
                    if std::env::var_os("LUAU_SELFJUMP_TRACE").is_some() {
                        eprintln!("SELFJUMP pc={pc} range={start}..{end}");
                    }
                    stmts.push(Stat::While {
                        condition: Expr::Bool(true),
                        body: Vec::new(),
                    });
                    // Nothing after a self-jump is reachable from this path.
                    break;
                } else if target < pc {
                    // Backward jump → continue (only valid inside a loop body)
                    if in_loop {
                        stmts.push(Stat::Continue);
                    }
                    // The code after a back edge is the loop's exit path
                    // when some branch targets it; resume there so the
                    // instructions between the latch and the next region
                    // (e.g. a numeric-for setup) still lift. Mirror of the
                    // forward-jump resume above. Without this the span
                    // `55..75` in `from_keypoints` broke at the latch and
                    // PCs 71-74 (`LOADN R7 2; LENGTH R8 #R4; SUBK R5 R8 - 1;
                    // LOADN R6 1`) never stored, so the for-loop absorbed
                    // stale registers and printed `for i = v7, pull_from4, v6`.
                    if !in_loop {
                        let next_pc = pc + if op.has_aux() { 2 } else { 1 };
                        if next_pc < end && pc_is_branch_target(code, next_pc) {
                            pc = next_pc;
                            continue;
                        }
                    }
                    // Unconditional backward jump — remaining instructions are dead code
                    break;
                }
            }

            LuauOpcode::JumpIf | LuauOpcode::JumpIfNot => {
                // MULTI-TERM SHORT-CIRCUIT GUARD.
                //
                // `if not (a and b and c and d) then .. end` compiles to a RUN
                // of conditional jumps converging on two pcs - the guard body
                // and the construct's exit. Lifted one jump at a time, each
                // term becomes its own tiny `if` and NO SINGLE `if` OWNS THE
                // BODY, so the body lands at the outer level. When that body
                // ends in `return`, `eliminate_dead_code` then correctly cuts
                // everything after it. `rc_0047 IndexController` proto #9 loses
                // 30 of its 52 calls exactly this way:
                //
                //     136: JUMPIFNOT R13 -> 140   fires when !R13, jumps to BODY
                //     137: JUMPIFNOT R14 -> 140
                //     138: JUMPIFNOT R15 -> 140
                //     139: JUMPIF    R16 -> 145   fires when R16, jumps to EXIT
                //     140..144: warn(..) ; RETURN
                //
                // The body runs on `!R13 or !R14 or !R15 or !R16`. The rule:
                // OR the FIRE conditions of every jump targeting the body, then
                // OR the NEGATED fire condition of the final jump, which is the
                // one that skips the body.
                // `(A and B) or C` with A tested in a register other than the
                // result: the first jump lands inside the `or` chain's last
                // operand. Rebuild the value instead of splitting it into
                // `if A then r = B end; r = C`, which clobbers B.
                if op == LuauOpcode::JumpIfNot {
                    let first_cond = reg_expr(regs, a);
                    if let Some(next) = try_lift_and_or_value(
                        ctx, proto, proto_index, depth, pc, end, regs, locals, stmts, in_loop,
                        first_cond,
                    ) {
                        pc = next;
                        continue;
                    }
                }
                if let Some((chain_cond, body, exit_pc)) =
                    compose_guard_chain(code, regs, pc, end)
                {
                    let snap = regs.clone();
                    let mut then_stmts = Vec::new();
                    lift_instruction_range(
                        ctx, proto, proto_index, depth + 1, body, exit_pc,
                        regs, locals, &mut then_stmts, in_loop,
                    );
                    regs.clear();
                    regs.extend_from_slice(&snap);
                    if !then_stmts.is_empty() {
                        stmts.push(Stat::If {
                            condition: chain_cond,
                            then_body: then_stmts,
                            elseif_clauses: Vec::new(),
                            else_body: None,
                        });
                        pc = exit_pc;
                        continue;
                    }
                }
                if std::env::var("LUAU_PC_TRACE").is_ok() && crate::decompiler::lifter::current_dce_proto().starts_with("copyAccessory@") {
                    eprintln!("PCTRACE pc={} op={:?} a={} d={} reg={:?}", pc, op, a, d, regs.get(a));
                }
                if std::env::var("LUAU_PC_TRACE").is_ok() && crate::decompiler::lifter::current_dce_proto().starts_with("copyAccessory@") {
                    eprintln!("PCTRACE2 pc={} op={:?} a={} d={} reg={:?}", pc, op, a, d, regs.get(a));
                }
                let cond = reg_expr(regs, a);
                let mut target = (pc as i32 + d as i32 + 1) as usize;
                // S1 EXIT ALIAS (non-loop): a target past `end` that is where
                // this range exits to is a jump to the range end.
                if let Some(al) = oor_guard::range_exit_alias(code, proto, pc, start, end, target, in_loop && !target_stays_in_loop(ctx, target)) {
                    target = al;
                }
                // The RAW jump target, before `extended_arm_end` may push it out
                // to a later construct end. The type-guard fold only applies when
                // this jump directly skips to the else; a jump that lands INSIDE
                // the then-arm (its target was extended) is an `a or b` short-
                // circuit whose first operand jumps to the body, not an `and`.
                let raw_target = target;

                // THE ARM ENDS WHERE THE CONSTRUCT ENDS, NOT AT THE FIRST TARGET
                // SEEN. A branch inside the arm targeting past it is the
                // construct's own continuation, and stranding it degrades to a
                // bare `break`/`continue` - or, outside a loop, to nothing at
                // all. See `extended_arm_end` for the gate and the two files
                // that forced its exact shape.
                let declined_ext;
                {
                    let arm_start = pc + 1 + if op.has_aux() { 1 } else { 0 };
                    (target, declined_ext) = arm_end_unless_or_chain(code, arm_start, target, end);
                }

                // `local x = <cond>` compiles to a branch over a LOADB pair.
                // Store the predicate as a value instead of lowering it to
                // control flow (which loses one half of the pair).
                // Rotation 127: the last suspect. r126 cleared premateralization,
                // leaving this handler as the only thing between a correct R3 at
                // the top of pc 17 and a Nil one at the arm lift.
                if std::env::var("LUAU_IDIOM_TRACE").is_ok() {
                    if let Some(id) = recognize_bool_idiom(code, pc) {
                        eprintln!("IDIOM	{}	pc={}	dest={}	taken={}	end_pc={}",
                            crate::decompiler::lifter::current_dce_proto(),
                            pc, id.dest, id.taken_value, id.end_pc);
                    }
                }
                if let Some(idiom) = recognize_bool_idiom(code, pc) {
                    let taken = if op == LuauOpcode::JumpIf {
                        cond
                    } else {
                        Expr::UnOp { op: UnOp::Not, operand: Box::new(cond) }
                    };
                    let value = if idiom.taken_value {
                        taken
                    } else {
                        Expr::UnOp { op: UnOp::Not, operand: Box::new(taken) }
                    };
                    let value = simplify_expr(&value);
                    store_complex(ctx, proto, regs, locals, stmts, idiom.dest, pc, value);
                    pc = idiom.end_pc;
                    continue;
                }

                // `a or b or c` / `a and b and c` merge their operands in one
                // register. Rebuild the expression rather than lowering it to
                // control flow, which loses every operand but the first.
                // A chain whose JOIN lies past this range and is a terminal
                // RETURN block is left to the S2 terminal-return guard below,
                // which emits the exact `if A then return A end`. See
                // `oor_guard::chain_yields_to_terminal_return`.
                let chain = recognize_or_and_chain(code, pc).filter(|c| {
                    !oor_guard::chain_yields_to_terminal_return(ctx, proto, regs, c.end_pc, end, target, a, in_loop)
                });
                if let Some(chain) = chain {
                    // p7_w16: a STALE upvalue alias on the chain's register. The
                    // alias flag is cleared only by a NAMED write, so a register
                    // that held `GETUPVAL U2` and was then overwritten by a
                    // copy-propagated `MOVE` (or clobbered by a CALL) still reads
                    // as an alias here. Every gate below then rejected the chain
                    // and `local skin = sa and sa:GetAttribute(..)` lost its join:
                    // the call became a bare statement and later reads of the
                    // register rendered `sa` (live_after_pet_rig rig-2, pc 59/70).
                    // The old binding is provably dead (the register was
                    // rewritten after the GETUPVAL), so drop it.
                    // Both must hold: a write between the GETUPVAL and here, AND
                    // the register no longer renders as the alias name.
                    if crate::analysis::bool_idiom::w16_sub_enabled("LUAU_NO_W16_STALE_ALIAS") {
                        if let Some((_, alias, loaded_at)) = locals.alias_upval_of(chain.dest) {
                            let still_names_alias = matches!(
                                regs.get(chain.dest),
                                Some(RegVal::Expr(Expr::Name(n))) if *n == alias
                            );
                            if !still_names_alias
                                && !super::reg_unwritten_between(code, chain.dest, loaded_at, pc)
                            {
                                locals.forget_binding(chain.dest);
                            }
                        }
                    }
                    // SPECULATIVE. The segment lifts below write into the SHARED
                    // register file, and when the chain is rejected (`ok = false`)
                    // control falls through to the inline-if path with those
                    // writes still in place.
                    //
                    // Measured on `54_Controls::?@74` (rotations 124-129, all
                    // pass-stamped): R3 holds `Name("SteeringVelocity3")` at the
                    // top of pc 17, a speculative lift of 18..22 runs, and the
                    // enclosing pass then builds its arm with R3 = `Expr(Nil)` -
                    // the value LOADNIL left at pc 10, because the speculative
                    // pass never executed pcs 13..16. `method_receiver_expr`
                    // then correctly refuses a nil receiver and mints `v3`, so
                    // the output calls a method on nothing.
                    //
                    // Snapshot and restore on the reject path only; the accept
                    // path deliberately keeps its writes.
                    let chain_snapshot = regs.clone();
                    // The segment lifts also DECLARE locals; a rejected chain that only
                    // became visible through the CALLFB/prelude work must not leave them
                    // behind, or the real lift assigns to names that are never declared
                    // (AdoptMe FireHydrantPerformance `step`). Chains the old recogniser
                    // already speculated on keep the old behaviour.
                    let locals_snapshot = locals.clone();
                    let mut acc = reg_expr(regs, chain.dest);
                    let mut ok = true;
                    let mut seg_folded: Vec<bool> = Vec::new();
                    for &(seg_start, seg_end) in &chain.segments {
                        let mut seg_stmts = Vec::new();
                        lift_instruction_range(
                            ctx, proto, proto_index, depth + 1,
                            seg_start, seg_end,
                            regs, locals, &mut seg_stmts, in_loop,
                        );
                        let operand = match seg_stmts.len() {
                            // Pure value computation — read it straight back.
                            0 => reg_expr(regs, chain.dest),
                            // The operand was materialized as a temp; fold the
                            // temp away so the short-circuit stays an expression.
                            1 => match &seg_stmts[0] {
                                Stat::Local { names, values }
                                    if names.len() == 1 && values.len() == 1
                                        && matches!(regs.get(chain.dest),
                                            Some(RegVal::Expr(Expr::Name(n))) if *n == names[0]) =>
                                {
                                    values[0].clone()
                                }
                                // One temp read once by a nested chain's value
                                // (`g or (U:IsAprilFools() and not h)`: the call is
                                // bound, the inner `and` parks `U2 and not h`).
                                // Inline it when that cannot reorder effects;
                                // rejecting kept only `if not g then local U2 = ..
                                // end return g` (RIVALS DuelLibrary).
                                Stat::Local { names, values }
                                    if names.len() == 1 && values.len() == 1
                                        && std::env::var_os("LUAU_NO_CHAIN_ONE_TEMP").is_none() =>
                                {
                                    match super::prelude_fold::fold_prelude_temps(
                                        &seg_stmts,
                                        reg_expr(regs, chain.dest),
                                    ) {
                                        Some(e) => {
                                            seg_folded.push(true);
                                            e
                                        }
                                        None => { ok = false; break; }
                                    }
                                }
                                _ => { ok = false; break; }
                            },
                            // A prelude of single-use temps (`local T = F.x;
                            // local R = T:Get()`): inline them back when that
                            // cannot reorder calls. Otherwise reject the chain.
                            // A segment with a branch of its own is not a prelude: the
                            // branch's far arm lies outside the lifted range and is
                            // silently dropped (DungeonQuestReborn characterSwapUI
                            // `or (Name == "label" and ...)`).
                            _ if segment_has_branch(code, seg_start, seg_end) => {
                                ok = false;
                                break;
                            }
                            _ => match super::prelude_fold::fold_prelude_temps(
                                &seg_stmts,
                                reg_expr(regs, chain.dest),
                            ) {
                                Some(e) => {
                                    seg_folded.push(true);
                                    e
                                }
                                None => { ok = false; break; }
                            },
                        };
                        acc = Expr::BinOp {
                            left: Box::new(acc),
                            op: if chain.is_or { BinOp::Or } else { BinOp::And },
                            right: Box::new(operand),
                        };
                    }
                    // A chain that only became visible through Fix A (CALLFB NOP) or Fix B
                    // (prelude fold) must not store into an UPVALUE ALIAS the bytecode
                    // never writes back: the last operand parks the upvalue's name in
                    // `dest`, and `store_complex` would reuse it as the write target
                    // (`Workspace = self.Parent or ... or Workspace`). Keep the old
                    // behaviour (reject) rather than fabricate an upvalue write.
                    if ok && chain_is_newly_visible(code, &chain, &seg_folded)
                        && alias_would_be_written(code, locals, chain.dest)
                    {
                        ok = false;
                    }
                    // Same shape when the bytecode DOES write the upvalue back
                    // (`if not v then v = f() end`): the chain would be stored under a
                    // fresh name that is never declared (`Move2 = v6 or ...`).
                    // A chain that only became foldable through the prelude work must be
                    // the sole way into its own span: an outside jump landing inside is
                    // the `x and f() or g()` ternary, whose first operand is not the
                    // register's value (AdoptMe profileViewSaveServer).
                    if ok && chain_is_newly_visible(code, &chain, &seg_folded)
                        && crate::analysis::bool_idiom::span_has_external_entry(code, pc, chain.end_pc)
                    {
                        ok = false;
                    }
                    if ok && chain_is_newly_visible(code, &chain, &seg_folded)
                        && locals_snapshot.alias_upval_of(chain.dest).is_some()
                    {
                        ok = false;
                    }
                    // Simplification must not discard an operand's call
                    // (`nil and x:GetAttribute(..)` -> `nil`): a newly visible chain
                    // that would lose a call keeps the old shape (BloxFruits
                    // AuraVisuals `enable`).
                    let simplified = simplify_expr(&acc);
                    if ok && chain_is_newly_visible(code, &chain, &seg_folded)
                        && super::prelude_fold::call_count(&simplified)
                            < super::prelude_fold::call_count(&acc)
                    {
                        ok = false;
                    }
                    // Folding a calling operand into an expression removes the branch
                    // that used to force earlier lazily-parked reads into locals; they
                    // would then be inlined past the call (AdoptMe StorageCatalogHeader:
                    // `value4.createElement` and `self.layout_order` read after five
                    // calls). Keep the branch (old shape) in that case.
                    let crossing = if ok && chain_is_newly_visible(code, &chain, &seg_folded) {
                        pending_reads_crossing_call(code, &chain_snapshot, &chain)
                    } else {
                        Vec::new()
                    };
                    if !crossing.is_empty() {
                        ok = false;
                    }
                    if ok {
                        let acc = simplified;
                        let stmts_before = stmts.len();
                        // An operand loaded by GETUPVAL leaves `dest` aliasing the
                        // upvalue; storing the chain into that alias wrote the
                        // upvalue (`up = d.Tween or up` for `local t = d.Tween or
                        // up`), a write the bytecode never makes when this proto
                        // has no SETUPVAL of it. The chain's value is a new local.
                        // The new local takes a reserved fresh name: reusing the
                        // upvalue's name would shadow it for every later read.
                        if let Some((_, upval_name, _)) = locals
                            .alias_upval_of(chain.dest)
                            .filter(|_| alias_would_be_written(code, locals, chain.dest))
                        {
                            locals.forget_binding(chain.dest);
                            let fresh = ctx.gen_scoped_name(&upval_name);
                            let (_, name) = locals.classify_write(chain.dest, &fresh);
                            stmts.push(Stat::Local { names: vec![name.clone()], values: vec![acc] });
                            regs[chain.dest] = RegVal::Expr(Expr::Name(name));
                        } else {
                            store_complex(ctx, proto, regs, locals, stmts, chain.dest, pc, acc);
                        }
                        // The same span lifted twice in one run declares the result twice
                        // (BloxFruits QuestPro, RideAPet PetRenderer): drop an exact repeat
                        // of the statements just before.
                        if chain_is_newly_visible(code, &chain, &seg_folded) {
                            let added = stmts.len() - stmts_before;
                            if added > 0
                                && stmts_before >= added
                                && format!("{:?}", &stmts[stmts_before - added..stmts_before])
                                    == format!("{:?}", &stmts[stmts_before..])
                            {
                                stmts.truncate(stmts_before);
                            }
                        }
                        // A newly visible chain must not be stored as a bare assignment to
                        // a name that was never declared: it would be hoisted to module
                        // scope later (BloxFruits CannonController `Cannon`).
                        let undeclared_write = chain_is_newly_visible(code, &chain, &seg_folded)
                            && stmts[stmts_before..].iter().any(|st| matches!(
                                st,
                                Stat::Assign { targets, .. }
                                    if matches!(targets.as_slice(), [Expr::Name(n)]
                                        if !locals_snapshot.is_bound_name(n))
                            ));
                        if undeclared_write {
                            if std::env::var_os("LUAU_CHAIN_TRACE").is_some() {
                                eprintln!(
                                    "CHAIN-UNDECLARED pc={} dest={} stmts={:?}",
                                    pc, chain.dest, &stmts[stmts_before..]
                                );
                            }
                            stmts.truncate(stmts_before);
                            *locals = locals_snapshot.clone();
                            ok = false;
                        } else {
                            // The branch this chain replaced always named its result. A
                            // result parked lazily in the register would be re-evaluated
                            // (reads, even calls) at every later use, so name it here;
                            // single-use names are inlined back by the later passes.
                            if chain_is_newly_visible(code, &chain, &seg_folded)
                                && stmts.len() == stmts_before
                            {
                                if let Some(RegVal::Expr(value)) = regs.get(chain.dest).cloned() {
                                    if super::prelude_fold::reads_or_calls(&value) {
                                        let fresh = ctx.reg_name(proto, chain.dest as u8, pc);
                                        let (kind, name) = locals.classify_write(chain.dest, &fresh);
                                        // Only a genuine new declaration; a reassignment
                                        // keeps the parked value (old behaviour).
                                        if kind != WriteKind::Reassign {
                                            stmts.push(Stat::Local {
                                                names: vec![name.clone()],
                                                values: vec![value],
                                            });
                                            regs[chain.dest] = RegVal::Expr(Expr::Name(name));
                                        }
                                    }
                                }
                            }
                            if seg_folded.iter().any(|&f| f)
                                && chain_is_newly_visible(code, &chain, &seg_folded)
                            {
                                locals.forget_declared_since(&locals_snapshot, chain.dest);
                            }
                            pc = chain.end_pc;
                            continue;
                        }
                    }
                    if std::env::var("LUAU_CHAIN_TRACE").is_ok() {
                        eprintln!(
                            "CHAIN-REJECT pc={} dest={} newly={} folded={:?} crossing={:?} acc={:?}",
                            pc, chain.dest, chain_is_newly_visible(code, &chain, &seg_folded),
                            seg_folded, crossing, acc
                        );
                        for r in &crossing {
                            eprintln!("CHAIN-REJECT   r{}={:?}", r, chain_snapshot.get(*r));
                        }
                    }
                    // Rejected: undo the speculation.
                    //
                    // MEASURED (rotation 130), ADOPTED:
                    //     clean 1,128 -> 1,130   defects 14 -> 12
                    //     FIXES 54_Controls (the diagnosed reproducer) and
                    //           958_Drakkarmon. NO new findings.
                    //     121 files changed; calls lost 0, loops lost 0;
                    //     total emitted calls 38,459 -> 38,461.
                    //     Two files show one fewer `if` and BOTH are recoveries:
                    //     `388_Sticker` collapses a flattened short-circuit into
                    //     `x and (self.Amount or 1) <= #x` (the discarded value
                    //     is now assigned), and `464_LocalFlyingEntity` gains a
                    //     17-line table constructor.
                    regs.clear();
                    regs.extend_from_slice(&chain_snapshot);
                    // (`ends_in_nop`: the old recogniser never saw such a chain, so it
                    // never speculated on it either.)
                    if chain.segments.iter().any(|&(s, e)| ends_in_nop(code, s, e)) {
                        *locals = locals_snapshot;
                    } else if let Some(RegVal::Expr(Expr::Name(n))) = chain_snapshot.get(chain.dest) {
                        // The rejected operand lift may have rebound the chain's own
                        // register (`t = t or <p and p:IsA(..) and p or nil>`,
                        // BloxFruits ZiplineRider): the real lift then wrote a fresh
                        // `local Torso3` in the arm while every later read kept `Torso`.
                        let n = n.clone();
                        locals.restore_declared_from(&locals_snapshot, chain.dest, &n);
                    }
                    // The branch region used to name live pending tables before it
                    // split; the flat path does not, so a table holding a field read
                    // would be built after the calls that follow it. Name it here.
                    for r in crossing {
                        let RegVal::Expr(value @ Expr::Table { .. }) = regs[r].clone() else {
                            continue;
                        };
                        let fresh = ctx.reg_name(proto, r as u8, pc);
                        let (kind, name) = locals.classify_write(r, &fresh);
                        match kind {
                            WriteKind::FirstDecl | WriteKind::Shadow => {
                                stmts.push(Stat::Local {
                                    names: vec![name.clone()],
                                    values: vec![value],
                                });
                            }
                            WriteKind::Reassign => {
                                stmts.push(Stat::Assign {
                                    targets: vec![Expr::Name(name.clone())],
                                    values: vec![value],
                                });
                            }
                        }
                        regs[r] = RegVal::Expr(Expr::Name(name));
                    }
                }

                // A jump that reaches the END of the enclosing loop leaves it,
                // even when it is still inside the current lift range. Treating
                // it as an inline if produced a guard with no else, so a failing
                // guard just fell through and the loop never terminated.
                let exits_loop = ctx.current_loop_end.map_or(false, |le| target >= le);
                if target > pc && target <= end && !exits_loop {
                    // Forward jump within our range → inline if-then block
                    // The condition SKIPS to target, so the "then" body is the code between
                    // JumpIfNot condition means: if NOT cond, skip to target
                    // So the "then" body runs when cond IS true (JumpIfNot) or NOT true (JumpIf)
                    let mut condition = if op == LuauOpcode::JumpIfNot {
                        cond // JumpIfNot: skip when false, so then-body runs when true
                    } else {
                        Expr::UnOp { op: UnOp::Not, operand: Box::new(cond) } // JumpIf: skip when true
                    };
                    let base_condition = condition.clone();
                    let mut jump_next = pc + 1 + if op.has_aux() { 1 } else { 0 };

                    // `if A or B then`: this jump fires INTO the body and the
                    // "arm" before `target` is B's link. See `or_link_shape`.
                    // Tried at the RAW target even when `extended_arm_end` moved
                    // `target`: a link whose escaping jump leaves the arm, with
                    // the swallowed block ending in the range-end join, is
                    // `if not A or not B then <x> else <y> end` laid out with
                    // the pass path last (`x and x:IsA(T)` inlined; PetSim99
                    // DragDelete getTitleText, BloxFruits Fireflies). The
                    // extension read it as `if A then .. end` and lost the
                    // second term and the whole else.
                    {
                        let fire = super::negate_condition(&condition);
                        if let Some((or_cond, exit)) = fold_or_link_condition(
                            ctx, proto, proto_index, depth, regs, locals, in_loop,
                            &fire, jump_next, raw_target, end,
                        ) {
                            condition = or_cond;
                            jump_next = raw_target;
                            target = exit;
                        } else if let Some(ext) = declined_ext {
                            target = ext;
                        }
                    }

                    // If/else diamond: see the JumpXEqK* arm below.
                    let (then_end, else_range) =
                        detect_else_skip(code, jump_next, target, end, Some((proto, pc, in_loop)));

                    // `r = c and f(..) or nil`: the arm defines a register that
                    // carries a new value across the join. See
                    // `lift_nil_tail_call_select`.
                    if else_range.is_none() {
                        if let Some(np) = lift_nil_tail_call_select(
                            ctx, proto, proto_index, depth, regs, locals, stmts, in_loop,
                            pc, jump_next, target, &condition,
                        ) {
                            pc = np;
                            continue;
                        }
                    }

                    // Name any parked literal this branch overwrites and later
                    // code reads, BEFORE snapshotting — otherwise the restore
                    // below annihilates the branch's result and the join
                    // silently reads the stale pre-branch literal. Mirrors the
                    // JumpIfEq-family arm. Split arms (round 4) so a register
                    // with NO pre-branch binding written by BOTH arms gets a
                    // seeded identity instead of a minted `vN` at the join —
                    // 162_Badges proto 10, whose diamond sits INSIDE the outer
                    // `if arg2.Badges` arm and lifts through this inline path.
                    let construct_end = else_range.map_or(target, |(_, ee)| ee);
                    // Rotation 126: the two-suspect window from r125. Name before and
                    // Nil after implicates premateralization; Nil already before puts
                    // the write in the pc-17 condition handling.
                    if let Ok(w) = std::env::var("LUAU_ARM_ENTRY") {
                        if let Ok(w) = w.parse::<usize>() {
                            eprintln!("PREMAT	BEFORE	pass={}	{}	pc={}	reg={}	value={:?}",
                                pass_id,
                            crate::decompiler::lifter::current_dce_proto(), pc, w, regs.get(w));
                        }
                    }
                    premateralize_branch_escapes_split(
                        ctx, proto, regs, locals, stmts,
                        // AFTER-RANGE IS THE PROTO, NOT THIS LIFT WINDOW.
                        //
                        // `end` is the end of the range currently being lifted -
                        // an arm, a run - so a register read AFTER that window
                        // was invisible here and the seed was rejected as
                        // "not used after merge" even though the read plainly
                        // exists. That rejection is 7 of the 13 `vN`
                        // declared-never-assigned defects on the union corpus
                        // (lv_0883 v5, lv_0934 v3, rc_0037 v19, rc_0046 v11,
                        // rc_0065 v3 and v9, rc_0100 v15) - the gate declined to
                        // seed a register the semantic checker can see being
                        // read. The usage question is about the whole proto.
                        (jump_next, then_end), else_range, construct_end, proto.code.len(), pc,
                    );

                    if let Ok(w) = std::env::var("LUAU_ARM_ENTRY") {
                        if let Ok(w) = w.parse::<usize>() {
                            eprintln!("PREMAT	AFTER	pass={}	{}	pc={}	reg={}	value={:?}",
                                pass_id,
                            crate::decompiler::lifter::current_dce_proto(), pc, w, regs.get(w));
                        }
                    }
                    // Lift the guarded block with isolated register state so
                    // assignments inside the then-body don't corrupt the
                    // fall-through path's register view.
                    let regs_snapshot = regs.clone();

                    let mut then_stmts = Vec::new();
                    // Rotation 125: the arm's register state at ENTRY.
                    // r122 instrumented what an arm's writes do on the way OUT;
                    // `54_Controls` shows a receiver arriving as `Nil` on the way
                    // IN, and that has never been printed.
                    if let Ok(w) = std::env::var("LUAU_ARM_ENTRY") {
                        if let Ok(w) = w.parse::<usize>() {
                            eprintln!(
                                "ARMENTRY\tpass={}\t{}\tarm={}..{}\treg={}\tvalue={:?}",
                                pass_id,
                                crate::decompiler::lifter::current_dce_proto(),
                                jump_next,
                                then_end,
                                w,
                                regs.get(w)
                            );
                        }
                    }

                    // SHORT-CIRCUIT TYPE-GUARD FOLD: see `fold_type_guard_chain`.
                    let arm_start = fold_type_guard_chain(
                        ctx, proto, proto_index, depth, regs, locals, in_loop,
                        jump_next, then_end, else_range, raw_target, construct_end,
                        &mut condition, &base_condition, &regs_snapshot, &mut then_stmts,
                    );

                    lift_instruction_range(ctx, proto, proto_index, depth + 1, arm_start, then_end, regs, locals, &mut then_stmts, in_loop);
                    bind_arm_merge_seeds(ctx, regs, locals, &mut then_stmts, &regs_snapshot, jump_next, construct_end);

                    let else_body = if let Some((es, ee)) = else_range {
                        *regs = regs_snapshot.clone();
                        let mut else_stmts = Vec::new();
                        lift_instruction_range(ctx, proto, proto_index, depth + 1, es, ee, regs, locals, &mut else_stmts, in_loop);
                        bind_arm_merge_seeds(ctx, regs, locals, &mut else_stmts, &regs_snapshot, jump_next, construct_end);
                        if std::env::var("LUAU_ARM_TRACE").is_ok() {
                            eprintln!("ARMIFBUILT {} cs={} ce={} else_last={:?}", crate::decompiler::lifter::current_dce_proto(), jump_next, construct_end, else_stmts.last());
                        }
                        Some(else_stmts)
                    } else {
                        None
                    };

                    restore_regs_keeping_dead_defs(regs, &regs_snapshot, pc, &proto.code, construct_end);
                    if std::env::var("LUAU_IFPUSHED").is_ok() {
                        eprintln!(
                            "IFPUSHED-C\t{}\tpc={}\telse_last={:?}",
                            crate::decompiler::lifter::current_dce_proto(),
                            pc,
                            else_body.as_ref().and_then(|e| e.last())
                        );
                    }
                    stmts.push(Stat::If {
                        condition,
                        then_body: then_stmts,
                        elseif_clauses: vec![],
                        else_body,
                    });
                    // Skip past the instructions we just lifted
                    pc = else_range.map_or(target, |(_, ee)| ee);
                    continue;
                } else if target > pc {
                    // Forward jump beyond our range (or out of the loop)
                    if std::env::var("LUAU_OOR_TRACE").is_ok() {
                        eprintln!(
                            "OOR proto={} pc={} op={:?} target={} end={} in_loop={} loop_end={:?}",
                            crate::decompiler::lifter::current_dce_proto(), pc, op, target, end, in_loop, ctx.current_loop_end
                        );
                    }
                    // S2 TERMINAL-RETURN GUARD (non-loop): a jump to a terminal
                    // RETURN block is exactly `if <fire> then return .. end`.
                    // See `oor_guard::terminal_return_at`.
                    if !in_loop {
                        if let Some(plan) = oor_guard::oor_terminal_return(ctx, proto, regs, pc, target, end, &[a], true) {
                            let bound = oor_guard::plan_operand(&plan).map(|r| {
                                let v = reg_expr(regs, r);
                                emit_local_or_assign(ctx, proto, regs, locals, stmts, r, pc, v);
                                reg_expr(regs, r)
                            });
                            let cond = reg_expr(regs, a);
                            let fire = if op == LuauOpcode::JumpIf {
                                cond
                            } else {
                                Expr::UnOp { op: UnOp::Not, operand: Box::new(cond) }
                            };
                            if let Some(ret) = oor_guard::build_return(plan, bound.as_ref()) {
                                stmts.push(Stat::If {
                                    condition: fire,
                                    then_body: vec![ret],
                                    elseif_clauses: vec![],
                                    else_body: None,
                                });
                            }
                        }
                    }
                    if in_loop {
                        let condition = if op == LuauOpcode::JumpIf {
                            cond
                        } else {
                            Expr::UnOp { op: UnOp::Not, operand: Box::new(cond) }
                        };
                        if let Some(is_continue) = lone_exit_jump_after(
                            code, pc + 1, target, ctx.current_loop_end,
                            ctx.emitted_latches.last().copied(),
                        ) {
                            stmts.push(Stat::If {
                                condition: super::negate_condition(&condition),
                                then_body: vec![if is_continue { Stat::Continue } else { Stat::Break }],
                                elseif_clauses: vec![],
                                else_body: None,
                            });
                            oor_guard::note_consumed_jump(proto, target - 1);
                            if is_continue && fallthrough_leaves_loop(ctx.current_loop_body.as_deref(), code, target) {
                                stmts.push(Stat::Break);
                            }
                            pc = target;
                            continue;
                        }
                        push_oor_loop_guard(
                            stmts, condition, code, pc + 1, end, target,
                            ctx.current_loop_end, ctx.current_loop_body.as_deref(),
                            ctx.emitted_latches.last().copied(),
                        );
                    }
                    // In non-loop context, out-of-range forward jumps are skipped
                } else {
                    // Backward conditional jump → if ... then continue (only in loops)
                    let condition = if op == LuauOpcode::JumpIf {
                        cond
                    } else {
                        Expr::UnOp { op: UnOp::Not, operand: Box::new(cond) }
                    };
                    if in_loop {
                        stmts.push(Stat::If {
                            condition,
                            then_body: vec![Stat::Continue],
                            elseif_clauses: vec![],
                            else_body: None,
                        });
                    }
                }
            }

            LuauOpcode::JumpIfEq | LuauOpcode::JumpIfNotEq
            | LuauOpcode::JumpIfLE | LuauOpcode::JumpIfNotLE
            | LuauOpcode::JumpIfLT | LuauOpcode::JumpIfNotLT => {
                let left = reg_expr(regs, a);
                let aux_reg = (aux.unwrap_or(0) & 0xFF) as usize;
                let right = reg_expr(regs, aux_reg);
                // The jump skips when condition IS true, so the "then" body is the negated case
                let cmp = match op {
                    LuauOpcode::JumpIfEq => BinOp::Eq,
                    LuauOpcode::JumpIfNotEq => BinOp::NotEq,
                    LuauOpcode::JumpIfLE => BinOp::LE,
                    LuauOpcode::JumpIfNotLE => BinOp::GT,
                    LuauOpcode::JumpIfLT => BinOp::LT,
                    LuauOpcode::JumpIfNotLT => BinOp::GE,
                    _ => BinOp::Eq,
                };
                let neg_cmp = match cmp {
                    BinOp::Eq => BinOp::NotEq,
                    BinOp::NotEq => BinOp::Eq,
                    BinOp::LT => BinOp::GE,
                    BinOp::GE => BinOp::LT,
                    BinOp::LE => BinOp::GT,
                    BinOp::GT => BinOp::LE,
                    other => other,
                };
                let condition = Expr::BinOp { left: Box::new(left.clone()), op: cmp, right: Box::new(right.clone()) };
                let mut target = (pc as i32 + d as i32 + 1) as usize;
                // S1 EXIT ALIAS (non-loop): see the JumpIf arm.
                if let Some(al) = oor_guard::range_exit_alias(code, proto, pc, start, end, target, in_loop && !target_stays_in_loop(ctx, target)) {
                    target = al;
                }

                // `local x = a < b` compiles to a branch over a LOADB pair —
                // store the comparison as a value, not as control flow.
                // Rotation 127: the last suspect. r126 cleared premateralization,
                // leaving this handler as the only thing between a correct R3 at
                // the top of pc 17 and a Nil one at the arm lift.
                if std::env::var("LUAU_IDIOM_TRACE").is_ok() {
                    if let Some(id) = recognize_bool_idiom(code, pc) {
                        eprintln!("IDIOM	{}	pc={}	dest={}	taken={}	end_pc={}",
                            crate::decompiler::lifter::current_dce_proto(),
                            pc, id.dest, id.taken_value, id.end_pc);
                    }
                }
                if let Some(idiom) = recognize_bool_idiom(code, pc) {
                    let value = if idiom.taken_value {
                        condition
                    } else {
                        Expr::BinOp { left: Box::new(left), op: neg_cmp, right: Box::new(right) }
                    };
                    store_complex(ctx, proto, regs, locals, stmts, idiom.dest, pc, value);
                    pc = idiom.end_pc;
                    continue;
                }
                // `dots = dots < 3 and dots + 1 or 0`: see `try_lift_and_or_value`.
                if crate::analysis::bool_idiom::cmp_andor_enabled() {
                    let fall = Expr::BinOp {
                        left: Box::new(left.clone()),
                        op: neg_cmp,
                        right: Box::new(right.clone()),
                    };
                    if let Some(next) = try_lift_and_or_value(
                        ctx, proto, proto_index, depth, pc, end, regs, locals, stmts, in_loop, fall,
                    ) {
                        pc = next;
                        continue;
                    }
                }

                // See the JumpIf arm: a jump reaching the end of the enclosing
                // loop exits it, even when still inside the current lift range.
                let exits_loop = ctx.current_loop_end.map_or(false, |le| target >= le);
                if target > pc && target <= end && !exits_loop {
                    // Forward jump within range → inline if-then block
                    // Isolate register state so then-body doesn't corrupt fall-through.
                    let mut guard_cond = Expr::BinOp { left: Box::new(left), op: neg_cmp, right: Box::new(right) };
                    let base_guard = guard_cond.clone();
                    let raw_target = target;
                    let mut jump_next = pc + 2; // comparison jumps have AUX word

                    // `if A or B then`: this jump fires INTO the body and the
                    // "arm" before `target` is B's link. See `or_link_shape`.
                    if let Some((or_cond, exit)) = fold_or_link_condition(
                        ctx, proto, proto_index, depth, regs, locals, in_loop,
                        &condition, jump_next, target, end,
                    ) {
                        guard_cond = or_cond;
                        jump_next = target;
                        target = exit;
                    }

                    // In-loop guard over a lone `JUMP` to the latch: `if <fall>
                    // then continue|break end`, then lift the body from `target`.
                    // Without this `detect_else_skip` below reads the same jump
                    // as an else-skip (empty then-arm, body as else) and the
                    // empty-then prune inverts it to `if <taken> then <body>
                    // end` — semantically equal, but the guard spelling is the
                    // source shape (`if max < 60 then continue end`).
                    if in_loop {
                        if let Some(is_continue) = lone_exit_jump_after(
                            code, jump_next, target, ctx.current_loop_end,
                            ctx.emitted_latches.last().copied(),
                        ) {
                            stmts.push(Stat::If {
                                condition: guard_cond,
                                then_body: vec![if is_continue { Stat::Continue } else { Stat::Break }],
                                elseif_clauses: vec![],
                                else_body: None,
                            });
                            oor_guard::note_consumed_jump(proto, target - 1);
                            if is_continue && fallthrough_leaves_loop(ctx.current_loop_body.as_deref(), code, target) {
                                stmts.push(Stat::Break);
                            }
                            pc = target;
                            continue;
                        }
                    }

                    // If/else diamond: see the JumpXEqK* arm below. Without this
                    // the compiler's else-skip JUMP falls through to the
                    // out-of-range handler and becomes a spurious `break`.
                    let (then_end, else_range) =
                        detect_else_skip(code, jump_next, target, end, Some((proto, pc, in_loop)));
                    let (then_end, else_range) = match (else_range, cond_else_skip_join(code, jump_next, target, end)) {
                        (None, Some(join)) => {
                            super::note_cond_join(proto, pc, join);
                            (join, Some((target, join)))
                        }
                        other => (then_end, other.0),
                    };

                    // `r = c and f(..) or nil`: the arm defines a register that
                    // carries a new value across the join. See
                    // `lift_nil_tail_call_select`.
                    if else_range.is_none() {
                        if let Some(np) = lift_nil_tail_call_select(
                            ctx, proto, proto_index, depth, regs, locals, stmts, in_loop,
                            pc, jump_next, target, &guard_cond,
                        ) {
                            pc = np;
                            continue;
                        }
                    }

                    // Name any parked literal this branch overwrites and later
                    // code reads, BEFORE snapshotting — otherwise the restore
                    // below annihilates the branch's result and the join silently
                    // reads the stale pre-branch literal. Split arms (round 4):
                    // see the JumpIf arm.
                    let construct_end = else_range.map_or(target, |(_, ee)| ee);
                    // Rotation 126: the two-suspect window from r125. Name before and
                    // Nil after implicates premateralization; Nil already before puts
                    // the write in the pc-17 condition handling.
                    if let Ok(w) = std::env::var("LUAU_ARM_ENTRY") {
                        if let Ok(w) = w.parse::<usize>() {
                            eprintln!("PREMAT	BEFORE	pass={}	{}	pc={}	reg={}	value={:?}",
                                pass_id,
                            crate::decompiler::lifter::current_dce_proto(), pc, w, regs.get(w));
                        }
                    }
                    premateralize_branch_escapes_split(
                        ctx, proto, regs, locals, stmts,
                        // AFTER-RANGE IS THE PROTO, NOT THIS LIFT WINDOW.
                        //
                        // `end` is the end of the range currently being lifted -
                        // an arm, a run - so a register read AFTER that window
                        // was invisible here and the seed was rejected as
                        // "not used after merge" even though the read plainly
                        // exists. That rejection is 7 of the 13 `vN`
                        // declared-never-assigned defects on the union corpus
                        // (lv_0883 v5, lv_0934 v3, rc_0037 v19, rc_0046 v11,
                        // rc_0065 v3 and v9, rc_0100 v15) - the gate declined to
                        // seed a register the semantic checker can see being
                        // read. The usage question is about the whole proto.
                        (jump_next, then_end), else_range, construct_end, proto.code.len(), pc,
                    );

                    // Isolate register state so then-body doesn't corrupt fall-through.
                    let regs_snapshot = regs.clone();

                    let mut then_stmts = Vec::new();
                    // Rotation 125: the arm's register state at ENTRY.
                    // r122 instrumented what an arm's writes do on the way OUT;
                    // `54_Controls` shows a receiver arriving as `Nil` on the way
                    // IN, and that has never been printed.
                    if let Ok(w) = std::env::var("LUAU_ARM_ENTRY") {
                        if let Ok(w) = w.parse::<usize>() {
                            eprintln!(
                                "ARMENTRY	pass={}	{}	arm={}..{}	reg={}	value={:?}",
                                pass_id,
                                crate::decompiler::lifter::current_dce_proto(),
                                jump_next,
                                then_end,
                                w,
                                regs.get(w)
                            );
                        }
                    }
                    // SHORT-CIRCUIT TYPE-GUARD FOLD (compare-headed `a == b and c`):
                    // the inner link jumps to the else, one past the arm, and was
                    // otherwise stranded as an out-of-range `break` in loops.
                    // Kill-switch `LUAU_NO_CMP_TG`.
                    let arm_start = if std::env::var_os("LUAU_NO_CMP_TG").is_none() {
                        fold_type_guard_chain(
                            ctx, proto, proto_index, depth, regs, locals, in_loop,
                            jump_next, then_end, else_range, raw_target, construct_end,
                            &mut guard_cond, &base_guard, &regs_snapshot, &mut then_stmts,
                        )
                    } else {
                        jump_next
                    };
                    lift_instruction_range(ctx, proto, proto_index, depth + 1, arm_start, then_end, regs, locals, &mut then_stmts, in_loop);
                    bind_arm_merge_seeds(ctx, regs, locals, &mut then_stmts, &regs_snapshot, jump_next, construct_end);

                    let else_body = if let Some((es, ee)) = else_range {
                        *regs = regs_snapshot.clone();
                        let mut else_stmts = Vec::new();
                        lift_instruction_range(ctx, proto, proto_index, depth + 1, es, ee, regs, locals, &mut else_stmts, in_loop);
                        let n_before = else_stmts.len();
                        bind_arm_merge_seeds(ctx, regs, locals, &mut else_stmts, &regs_snapshot, jump_next, construct_end);
                        if std::env::var("LUAU_GETUPVAL_TRACE").is_ok() {
                            eprintln!("CMPELSE	{}	pc={}	else={}..{}	stmts={}->{}", super::current_dce_proto(), pc, es, ee, n_before, else_stmts.len());
                        }
                        if std::env::var("LUAU_ARM_TRACE").is_ok() {
                            eprintln!("ARMIFBUILT {} cs={} ce={} else_last={:?}", crate::decompiler::lifter::current_dce_proto(), jump_next, construct_end, else_stmts.last());
                        }
                        Some(else_stmts)
                    } else {
                        None
                    };

                    restore_regs_keeping_dead_defs(regs, &regs_snapshot, pc, &proto.code, construct_end);
                    if std::env::var("LUAU_IFPUSHED").is_ok() {
                        eprintln!(
                            "IFPUSHED-GC\t{}\tpc={}\telse_last={:?}",
                            crate::decompiler::lifter::current_dce_proto(),
                            pc,
                            else_body.as_ref().and_then(|e| e.last())
                        );
                    }
                    stmts.push(Stat::If {
                        condition: guard_cond,
                        then_body: then_stmts,
                        elseif_clauses: vec![],
                        else_body,
                    });
                    pc = else_range.map_or(target, |(_, ee)| ee);
                    continue;
                } else if target <= pc {
                    if in_loop {
                        stmts.push(Stat::If {
                            condition,
                            then_body: vec![Stat::Continue],
                            elseif_clauses: vec![],
                            else_body: None,
                        });
                    }
                } else {
                    if std::env::var("LUAU_OOR_TRACE").is_ok() {
                        eprintln!(
                            "OOR-XEQK proto={} pc={} op={:?} target={} end={} in_loop={} loop_end={:?}",
                            crate::decompiler::lifter::current_dce_proto(), pc, op, target, end, in_loop, ctx.current_loop_end
                        );
                    }
                    // S2 TERMINAL-RETURN GUARD (non-loop): see the JumpIf arm.
                    if !in_loop {
                        if let Some(plan) = oor_guard::oor_terminal_return(ctx, proto, regs, pc, target, end, &[a, aux_reg], false) {
                            if let Some(ret) = oor_guard::build_return(plan, None) {
                                stmts.push(Stat::If {
                                    condition: condition.clone(),
                                    then_body: vec![ret],
                                    elseif_clauses: vec![],
                                    else_body: None,
                                });
                            }
                        }
                    }
                    if in_loop {
                        if let Some(is_continue) = lone_exit_jump_after(
                            code, pc + if op.has_aux() { 2 } else { 1 }, target, ctx.current_loop_end,
                            ctx.emitted_latches.last().copied(),
                        ) {
                            // `if <fall-through> then continue|break end`: the
                            // conditional skips a lone `JUMP` to the loop latch
                            // or exit, so the guard is the negated condition.
                            stmts.push(Stat::If {
                                condition: super::negate_condition(&condition),
                                then_body: vec![if is_continue { Stat::Continue } else { Stat::Break }],
                                elseif_clauses: vec![],
                                else_body: None,
                            });
                            oor_guard::note_consumed_jump(proto, target - 1);
                            if is_continue && fallthrough_leaves_loop(ctx.current_loop_body.as_deref(), code, target) {
                                stmts.push(Stat::Break);
                            }
                            pc = target;
                            continue;
                        }
                        push_oor_loop_guard(
                            stmts, condition, code, pc + if op.has_aux() { 2 } else { 1 }, end, target,
                            ctx.current_loop_end, ctx.current_loop_body.as_deref(),
                            ctx.emitted_latches.last().copied(),
                        );
                    }
                }
            }

            LuauOpcode::JumpXEqKNil | LuauOpcode::JumpXEqKB
            | LuauOpcode::JumpXEqKN | LuauOpcode::JumpXEqKS => {
                let left = reg_expr(regs, a);
                let aux_val = aux.unwrap_or(0);
                let negated = aux_val & 0x80000000 != 0;

                let right = match op {
                    LuauOpcode::JumpXEqKNil => Expr::Nil,
                    LuauOpcode::JumpXEqKB => Expr::Bool((aux_val & 1) != 0),
                    _ => {
                        let kidx = aux_val & 0x00FFFFFF;
                        get_const_expr(proto, &ctx.chunk.strings, kidx)
                    }
                };

                let cmp = if negated { BinOp::NotEq } else { BinOp::Eq };
                let neg_cmp = if negated { BinOp::Eq } else { BinOp::NotEq };
                let condition = Expr::BinOp { left: Box::new(left.clone()), op: cmp, right: Box::new(right.clone()) };
                let mut target = (pc as i32 + d as i32 + 1) as usize;
                // S1 EXIT ALIAS (non-loop): see the JumpIf arm.
                if let Some(al) = oor_guard::range_exit_alias(code, proto, pc, start, end, target, in_loop && !target_stays_in_loop(ctx, target)) {
                    target = al;
                }
                let raw_target = target;
                // A branch inside this arm targeting past it is the construct's
                // own continuation; cutting here strands it into a bare
                // `continue`. See `extended_arm_end`.
                let declined_ext;
                {
                    let arm_start = pc + 1 + if op.has_aux() { 1 } else { 0 };
                    (target, declined_ext) = arm_end_unless_or_chain(code, arm_start, target, end);
                    if std::env::var("LUAU_OR_LINK_TRACE").is_ok() {
                        eprintln!("XEQK	{}	pc={}	raw={}	target={}	declined={:?}	start={}	end={}	shape={:?}",
                            super::current_dce_proto(), pc, raw_target, target, declined_ext, start, end,
                            or_link_shape(code, arm_start, raw_target, end).map(|x| x.1));
                    }
                }

                // `local x = a < b` compiles to a branch over a LOADB pair —
                // store the comparison as a value, not as control flow.
                // Rotation 127: the last suspect. r126 cleared premateralization,
                // leaving this handler as the only thing between a correct R3 at
                // the top of pc 17 and a Nil one at the arm lift.
                if std::env::var("LUAU_IDIOM_TRACE").is_ok() {
                    if let Some(id) = recognize_bool_idiom(code, pc) {
                        eprintln!("IDIOM	{}	pc={}	dest={}	taken={}	end_pc={}",
                            crate::decompiler::lifter::current_dce_proto(),
                            pc, id.dest, id.taken_value, id.end_pc);
                    }
                }
                if let Some(idiom) = recognize_bool_idiom(code, pc) {
                    let value = if idiom.taken_value {
                        condition
                    } else {
                        Expr::BinOp { left: Box::new(left), op: neg_cmp, right: Box::new(right) }
                    };
                    store_complex(ctx, proto, regs, locals, stmts, idiom.dest, pc, value);
                    pc = idiom.end_pc;
                    continue;
                }
                // `x ~= nil and x:IsA(..) and x or nil`: see `try_lift_and_or_value`.
                {
                    let fall = Expr::BinOp {
                        left: Box::new(left.clone()),
                        op: neg_cmp,
                        right: Box::new(right.clone()),
                    };
                    if let Some(next) = try_lift_and_or_value(
                        ctx, proto, proto_index, depth, pc, end, regs, locals, stmts, in_loop, fall,
                    ) {
                        pc = next;
                        continue;
                    }
                }

                // See the JumpIf arm: a jump reaching the end of the enclosing
                // loop exits it, even when still inside the current lift range.
                let exits_loop = ctx.current_loop_end.map_or(false, |le| target >= le);
                if target > pc && target <= end && !exits_loop {
                    // Forward jump within range → inline if-then block
                    let mut guard_cond = Expr::BinOp { left: Box::new(left), op: neg_cmp, right: Box::new(right) };
                    let base_guard = guard_cond.clone();
                    let mut jump_next = pc + 2; // these have AUX word

                    // `if A or B then`: see `or_link_shape`. Only for the raw
                    // target (not one `extended_arm_end` moved).
                    if target == raw_target {
                        if let Some((or_cond, exit)) = fold_or_link_condition(
                            ctx, proto, proto_index, depth, regs, locals, in_loop,
                            &condition, jump_next, target, end,
                        ) {
                            guard_cond = or_cond;
                            jump_next = target;
                            target = exit;
                        } else if let Some(ext) = declined_ext {
                            target = ext;
                        }
                    }

                    // If/else diamond: when the then-range's LAST instruction is
                    // an unconditional forward JUMP past `target`, that jump is
                    // the else-skip and `[target, jump_target)` is the else body.
                    // Without this the jump falls through to the out-of-range
                    // handler and becomes a spurious `break` inside loops, and
                    // the else body is lifted as if it were unconditional.
                    let (then_end, else_range) =
                        detect_else_skip(code, jump_next, target, end, Some((proto, pc, in_loop)));

                    // `r = c and f(..) or nil`: the arm defines a register that
                    // carries a new value across the join. See
                    // `lift_nil_tail_call_select`.
                    if else_range.is_none() {
                        if let Some(np) = lift_nil_tail_call_select(
                            ctx, proto, proto_index, depth, regs, locals, stmts, in_loop,
                            pc, jump_next, target, &guard_cond,
                        ) {
                            pc = np;
                            continue;
                        }
                    }

                    // Name any parked literal this branch overwrites and later
                    // code reads, BEFORE snapshotting — otherwise the restore
                    // below annihilates the branch's result and the join
                    // silently reads the stale pre-branch literal. Mirrors the
                    // JumpIfEq-family arm. Split arms (round 4): see the
                    // JumpIf arm.
                    let construct_end = else_range.map_or(target, |(_, ee)| ee);
                    // Rotation 126: the two-suspect window from r125. Name before and
                    // Nil after implicates premateralization; Nil already before puts
                    // the write in the pc-17 condition handling.
                    if let Ok(w) = std::env::var("LUAU_ARM_ENTRY") {
                        if let Ok(w) = w.parse::<usize>() {
                            eprintln!("PREMAT	BEFORE	pass={}	{}	pc={}	reg={}	value={:?}",
                                pass_id,
                            crate::decompiler::lifter::current_dce_proto(), pc, w, regs.get(w));
                        }
                    }
                    premateralize_branch_escapes_split(
                        ctx, proto, regs, locals, stmts,
                        // AFTER-RANGE IS THE PROTO, NOT THIS LIFT WINDOW.
                        //
                        // `end` is the end of the range currently being lifted -
                        // an arm, a run - so a register read AFTER that window
                        // was invisible here and the seed was rejected as
                        // "not used after merge" even though the read plainly
                        // exists. That rejection is 7 of the 13 `vN`
                        // declared-never-assigned defects on the union corpus
                        // (lv_0883 v5, lv_0934 v3, rc_0037 v19, rc_0046 v11,
                        // rc_0065 v3 and v9, rc_0100 v15) - the gate declined to
                        // seed a register the semantic checker can see being
                        // read. The usage question is about the whole proto.
                        (jump_next, then_end), else_range, construct_end, proto.code.len(), pc,
                    );

                    // Isolate register state so then-body doesn't corrupt fall-through.
                    let regs_snapshot = regs.clone();

                    let mut then_stmts = Vec::new();
                    // Rotation 125: the arm's register state at ENTRY.
                    // r122 instrumented what an arm's writes do on the way OUT;
                    // `54_Controls` shows a receiver arriving as `Nil` on the way
                    // IN, and that has never been printed.
                    if let Ok(w) = std::env::var("LUAU_ARM_ENTRY") {
                        if let Ok(w) = w.parse::<usize>() {
                            eprintln!(
                                "ARMENTRY	pass={}	{}	arm={}..{}	reg={}	value={:?}",
                                pass_id,
                                crate::decompiler::lifter::current_dce_proto(),
                                jump_next,
                                then_end,
                                w,
                                regs.get(w)
                            );
                        }
                    }
                    // SHORT-CIRCUIT TYPE-GUARD FOLD: see `fold_type_guard_chain`.
                    let arm_start = fold_type_guard_chain(
                        ctx, proto, proto_index, depth, regs, locals, in_loop,
                        jump_next, then_end, else_range, raw_target, construct_end,
                        &mut guard_cond, &base_guard, &regs_snapshot, &mut then_stmts,
                    );
                    lift_instruction_range(ctx, proto, proto_index, depth + 1, arm_start, then_end, regs, locals, &mut then_stmts, in_loop);
                    bind_arm_merge_seeds(ctx, regs, locals, &mut then_stmts, &regs_snapshot, jump_next, construct_end);

                    let else_body = if let Some((es, ee)) = else_range {
                        *regs = regs_snapshot.clone();
                        let mut else_stmts = Vec::new();
                        lift_instruction_range(ctx, proto, proto_index, depth + 1, es, ee, regs, locals, &mut else_stmts, in_loop);
                        bind_arm_merge_seeds(ctx, regs, locals, &mut else_stmts, &regs_snapshot, jump_next, construct_end);
                        if std::env::var("LUAU_ARM_TRACE").is_ok() {
                            eprintln!("ARMIFBUILT {} cs={} ce={} else_last={:?}", crate::decompiler::lifter::current_dce_proto(), jump_next, construct_end, else_stmts.last());
                        }
                        Some(else_stmts)
                    } else {
                        None
                    };

                    restore_regs_keeping_dead_defs(regs, &regs_snapshot, pc, &proto.code, construct_end);
                    if std::env::var("LUAU_IFPUSHED").is_ok() {
                        eprintln!(
                            "IFPUSHED-GC\t{}\tpc={}\telse_last={:?}",
                            crate::decompiler::lifter::current_dce_proto(),
                            pc,
                            else_body.as_ref().and_then(|e| e.last())
                        );
                    }
                    stmts.push(Stat::If {
                        condition: guard_cond,
                        then_body: then_stmts,
                        elseif_clauses: vec![],
                        else_body,
                    });
                    pc = else_range.map_or(target, |(_, ee)| ee);
                    continue;
                } else if target <= pc {
                    if in_loop {
                        stmts.push(Stat::If {
                            condition,
                            then_body: vec![Stat::Continue],
                            elseif_clauses: vec![],
                            else_body: None,
                        });
                    }
                } else {
                    if std::env::var("LUAU_OOR_TRACE").is_ok() {
                        eprintln!(
                            "OOR-XEQK proto={} pc={} op={:?} target={} end={} in_loop={} loop_end={:?}",
                            crate::decompiler::lifter::current_dce_proto(), pc, op, target, end, in_loop, ctx.current_loop_end
                        );
                    }
                    // S2 TERMINAL-RETURN GUARD (non-loop): see the JumpIf arm.
                    if !in_loop {
                        if let Some(plan) = oor_guard::oor_terminal_return(ctx, proto, regs, pc, target, end, &[a], false) {
                            if let Some(ret) = oor_guard::build_return(plan, None) {
                                stmts.push(Stat::If {
                                    condition: condition.clone(),
                                    then_body: vec![ret],
                                    elseif_clauses: vec![],
                                    else_body: None,
                                });
                            }
                        }
                    }
                    if in_loop {
                        if let Some(is_continue) = lone_exit_jump_after(
                            code, pc + if op.has_aux() { 2 } else { 1 }, target, ctx.current_loop_end,
                            ctx.emitted_latches.last().copied(),
                        ) {
                            // `if <fall-through> then continue|break end`: the
                            // conditional skips a lone `JUMP` to the loop latch
                            // or exit, so the guard is the negated condition.
                            stmts.push(Stat::If {
                                condition: super::negate_condition(&condition),
                                then_body: vec![if is_continue { Stat::Continue } else { Stat::Break }],
                                elseif_clauses: vec![],
                                else_body: None,
                            });
                            oor_guard::note_consumed_jump(proto, target - 1);
                            if is_continue && fallthrough_leaves_loop(ctx.current_loop_body.as_deref(), code, target) {
                                stmts.push(Stat::Break);
                            }
                            pc = target;
                            continue;
                        }
                        push_oor_loop_guard(
                            stmts, condition, code, pc + if op.has_aux() { 2 } else { 1 }, end, target,
                            ctx.current_loop_end, ctx.current_loop_body.as_deref(),
                            ctx.emitted_latches.last().copied(),
                        );
                    }
                }
            }

            // A structured for-region handed in for this flat span is lifted
            // as a loop and its whole extent skipped.
            LuauOpcode::ForNPrep | LuauOpcode::ForGPrep
            | LuauOpcode::ForGPrepINext | LuauOpcode::ForGPrepNext
                if flat_for_region_at(ctx, pc, end).is_some() =>
            {
                let Some(region) = flat_for_region_at(ctx, pc, end) else { break };
                let loop_pc = match &region {
                    super::Region::NumericFor { loop_pc, .. }
                    | super::Region::GenericFor { loop_pc, .. } => *loop_pc,
                    _ => break,
                };
                let loop_op = LuauOpcode::from_u8(insn_op(code[loop_pc]));
                let next_pc = loop_pc + if loop_op.has_aux() { 2 } else { 1 };
                let cfg = crate::analysis::cfg::ControlFlowGraph::build(proto);
                // The region lift owns the loop context; the flat span's
                // regions must not leak into the loop body's own flat lifts.
                let saved = std::mem::take(&mut ctx.flat_for_regions);
                super::lift_region(
                    ctx, proto, proto_index, &cfg, &region, regs, locals, depth + 1, stmts,
                );
                ctx.flat_for_regions = saved;
                pc = next_pc;
                continue;
            }

            // A generic-for the structurer never turned into a region (it sits
            // inside an if-arm the structurer keeps as block ids) reached the
            // no-op arm below: its iterator CALL stayed a bare multi-assign and
            // the body read unbound loop variables. Structure the pair on the
            // spot and lift it as a loop, the same way a handed-in region is.
            LuauOpcode::ForGPrep | LuauOpcode::ForGPrepINext | LuauOpcode::ForGPrepNext
                if unclaimed_generic_for_region(proto, pc, end).is_some() =>
            {
                let Some(region) = unclaimed_generic_for_region(proto, pc, end) else { break };
                let super::Region::GenericFor { loop_pc, .. } = &region else { break };
                let loop_op = LuauOpcode::from_u8(insn_op(code[*loop_pc]));
                let next_pc = *loop_pc + if loop_op.has_aux() { 2 } else { 1 };
                let cfg = crate::analysis::cfg::ControlFlowGraph::build(proto);
                let saved = std::mem::take(&mut ctx.flat_for_regions);
                super::lift_region(
                    ctx, proto, proto_index, &cfg, &region, regs, locals, depth + 1, stmts,
                );
                ctx.flat_for_regions = saved;
                // The loop variables go out of scope with the loop. A later
                // write into one of their registers (a closure built there)
                // must declare afresh, not assign to the dead loop name.
                let loop_a = insn_a(code[pc]) as usize;
                let aux = if *loop_pc + 1 < code.len() { code[*loop_pc + 1] & 0x7FFF_FFFF } else { 2 };
                let nvars = if loop_op == LuauOpcode::Deprecated61 { 2 } else { (aux as usize).clamp(2, 5) };
                for reg in loop_a + 3..loop_a + 3 + nvars {
                    locals.forget_binding(reg);
                }
                pc = next_pc;
                continue;
            }

            // A numeric for the structurer never turned into a region (it sits
            // inside an if-arm kept as block ids) fell to the no-op arm below:
            // its body was lifted flat, once, with the loop variable unbound.
            // Structure it on the spot, like the generic-for case above.
            LuauOpcode::ForNPrep
                if std::env::var_os("LUAU_NO_UNCLAIMED_NUMFOR").is_none()
                    && unclaimed_numeric_for_region(proto, pc, end).is_some() =>
            {
                let Some(region) = unclaimed_numeric_for_region(proto, pc, end) else { break };
                let super::Region::NumericFor { loop_pc, .. } = &region else { break };
                let next_pc = *loop_pc + 1;
                let cfg = crate::analysis::cfg::ControlFlowGraph::build(proto);
                let saved = std::mem::take(&mut ctx.flat_for_regions);
                super::lift_region(
                    ctx, proto, proto_index, &cfg, &region, regs, locals, depth + 1, stmts,
                );
                ctx.flat_for_regions = saved;
                let loop_a = insn_a(code[pc]) as usize;
                locals.forget_binding(loop_a + 2);
                pc = next_pc;
                continue;
            }

            // For-loop ops are handled at the region level
            LuauOpcode::ForNPrep | LuauOpcode::ForNLoop
            | LuauOpcode::ForGPrep | LuauOpcode::ForGLoop
            | LuauOpcode::ForGPrepINext | LuauOpcode::ForGPrepNext
            | LuauOpcode::Deprecated61 => {}

            // Fastcalls: record the builtin ID so the next CALL uses it
            LuauOpcode::FastCall => {
                pending_fastcall = Some((a as u8, c));
            }
            LuauOpcode::FastCall1 => {
                pending_fastcall = Some((a as u8, c));
            }
            LuauOpcode::FastCall2 => {
                // AUX: second arg register
                pending_fastcall = Some((a as u8, c));
            }
            LuauOpcode::FastCall2K => {
                // AUX: constant index for second arg
                pending_fastcall = Some((a as u8, c));
            }
            LuauOpcode::FastCall3 => {
                // AUX: arg2 + arg3 packed (arg2 in low byte, arg3 in next byte)
                pending_fastcall = Some((a as u8, c));
            }

            LuauOpcode::GetVarargs => {
                // GETVARARGS A B: store B-1 vararg values into R(A)..R(A+B-2)
                // B=0 means store all varargs starting at A
                //
                // LEGALITY GUARD — a non-vararg proto cannot have varargs.
                //
                // `proto.is_vararg` is read from the bytecode header
                // (parser/mod.rs:239), so it is authoritative: it comes from the
                // file rather than from opcode inference. If a proto whose flag
                // is false appears to execute GETVARARGS, the DECODE is wrong —
                // most often a byte assigned by bijection completion rather than
                // pinned by a detector.
                //
                // Emitting `...` anyway turns a recoverable mis-decode into
                // source that cannot compile at all:
                //
                //     local function HasCapacity()            -- params=0, not vararg
                //         local service = game:GetService(...)
                //     SyntaxError: Cannot use '...' outside of a vararg function
                //
                // Measured on a 628-chunk corpus: 53 chunks emitted illegal `...`,
                // SpiritBearInit alone 570 times, and that single class was 40 of
                // the 66 files that failed to compile.
                //
                // Marking the register Unknown keeps the mis-decode visible to the
                // semantic checks instead of laundering it into valid-looking
                // syntax. That is deliberate: a defect the tooling can see beats
                // one it cannot.
                if !proto.is_vararg {
                    record_last_value(a, &regs[a]);
                    regs[a] = RegVal::Unknown;
                    crate::decompiler::mint_trace::note_unknown("UNK_VARARG_ILLEGAL", a);
                    pc += 1;
                    continue;
                }
                let count = if b == 0 { 1 } else { b.saturating_sub(1).max(1) };
                if count == 1 {
                    regs[a] = RegVal::Expr(one_or_all_varargs(b));
                    if b == 0 {
                        pending_vararg_top = Some(a);
                    }
                } else {
                    // Multi-value varargs: emit `local v0, v1, v2 = ...`
                    // Name EVERY register the instruction writes, bounded by
                    // the frame, not by a flat `.min(10)` guess. See
                    // `vararg_unpack_width` for the evidence.
                    let mut names = Vec::new();
                    for i in 0..vararg_unpack_width(a, count, proto.max_stack_size) {
                        if a + i >= regs.len() { break; }
                        names.push(ctx.reg_name(proto, (a + i) as u8, pc));
                    }
                    // Check if ANY vararg register needs a local declaration
                    let any_new = (0..names.len()).any(|i| !locals.declared.contains(&(a + i)));
                    if any_new {
                        for i in 0..names.len() {
                            locals.pre_declare(a + i);
                            // Phase B0.49: keep current_names in sync so future
                            // single-reg writes to these regs can shadow on
                            // semantic-rename.
                            locals.record_name(a + i, &names[i]);
                        }
                        stmts.push(Stat::Local {
                            names: names.clone(),
                            values: vec![Expr::Varargs],
                        });
                    } else {
                        let targets: Vec<Expr> = names.iter().map(|n| Expr::Name(n.clone())).collect();
                        stmts.push(Stat::Assign { targets, values: vec![Expr::Varargs] });
                    }
                    for (i, n) in names.into_iter().enumerate() {
                        if a + i < regs.len() {
                            regs[a + i] = RegVal::Expr(Expr::Name(n));
                        }
                    }
                }
            }

            // ── Roblox native bitwise operators (canonical 84-91) ──
            // B0.73: self-same passthrough guards for bitwise ops.
            // SHL: 11 corpus hits (Cart_Escape Rotation, PathDisplay, HatchEgg) — all nonsensical.
            // SHR: 18 corpus hits (HatchEgg CFrame/SetVolume, DreamerBlessing) — all nonsensical.
            // BAND/BOR/BXOR: 3/1/0 hits but apply same Roblox passthrough pattern.
            // B0.73: BAND/BOR passthrough when B==C (x & x = x, x | x = x).
            LuauOpcode::Band => {
                if b == c {
                    let val = regs.get(b).cloned().unwrap_or(RegVal::Unknown);
                    if a < regs.len() { regs[a] = val; }
                } else {
                    let e = mk_binop(regs, b, c, BinOp::BAnd); store_complex(ctx, proto, regs, locals, stmts, a, pc, e);
                }
            }
            LuauOpcode::Bor => {
                if b == c {
                    let val = regs.get(b).cloned().unwrap_or(RegVal::Unknown);
                    if a < regs.len() { regs[a] = val; }
                } else {
                    let e = mk_binop(regs, b, c, BinOp::BOr); store_complex(ctx, proto, regs, locals, stmts, a, pc, e);
                }
            }
            LuauOpcode::Bxor => { if a == b && b == c {} else { let e = mk_binop(regs, b, c, BinOp::BXor); store_complex(ctx, proto, regs, locals, stmts, a, pc, e); } }
            // B0.75: SHL/SHR promoted to passthrough like BNOT.
            // Evidence: 601 vN<<vN self-ops + `v1 << v0:GetAttribute(v2)`,
            // `service2 << service2`, `v7 << "task"` — 100% misidentified.
            // Real SHL/SHR never appears in Roblox game bytecode.
            // B==C: MOVE passthrough (same as BAND/BOR).
            // B!=C: passthrough left operand (B) to suppress garbage.
            LuauOpcode::Shl => {
                let val = regs.get(b).cloned().unwrap_or(RegVal::Unknown);
                if a < regs.len() { regs[a] = val; }
            }
            LuauOpcode::Shr => {
                let val = regs.get(b).cloned().unwrap_or(RegVal::Unknown);
                if a < regs.len() { regs[a] = val; }
            }
            LuauOpcode::Bnot => {
                // B0.73: Roblox repurposed standard BNOT as passthrough
                // (same pattern as NOT/B0.70). Evidence (213 corpus hits):
                //   `~v0 > NUM_SECRETS_REQUIRED` — bnot before comparison
                //   `(~v0 - 2).left` — bnot then field access
                //   `(~v1)(v5, true)` — calling bnot result as function
                //   `-(~v0)` — double negation chain
                //   `return ~v1` — returning passthrough
                // No RBX_EXT slot for real BNOT identified — bitwise NOT
                // appears absent from this Roblox game's bytecode.
                let val = regs.get(b as usize).cloned().unwrap_or(RegVal::Unknown);
                if a < regs.len() {
                    regs[a] = val;
                }
            }
            LuauOpcode::Bandk => { let e = mk_binop_k(proto, &ctx.chunk.strings, regs, b, c as u32, BinOp::BAnd); store_complex(ctx, proto, regs, locals, stmts, a, pc, e); }
            LuauOpcode::Bork  => { let e = mk_binop_k(proto, &ctx.chunk.strings, regs, b, c as u32, BinOp::BOr);  store_complex(ctx, proto, regs, locals, stmts, a, pc, e); }

            // Roblox-specific extensions beyond canonical 91 — exact semantics unknown.
            // Emit as placeholder calls so output is at least syntactically valid.

            LuauOpcode::RbxExt93 | LuauOpcode::RbxExt94 | LuauOpcode::RbxExt98 => {
                // RBX_EXT_93/94/98: transparent passthrough / type annotation.
                // B0.69 evidence:
                //  93 — output register frequently immediately overwritten; module
                //       exit `return __rbx93(v0)` is semantically `return v0`.
                //  94 — corpus-wide pattern: always A=B=0, sandwiched between
                //       unrelated BANDK+LOADK pairs in Runes.lua (56 hits).
                //  98 — same A=B=0 pattern between BAND+DUPTABLE (25 hits).
                // Treatment: propagate B's register value to A, emit no code.
                let val = regs.get(b as usize).cloned().unwrap_or(RegVal::Unknown);
                if a < regs.len() {
                    regs[a] = val;
                }
            }

            // B0.63: RBX_EXT_96 decoded as Luau `not` (UnOp::Not) based on
            // ground-truth A/B. Source: `local notx = not x` → bytecode emits
            // RBX_EXT_96 with shape (A=dest, B=src). Previously emitted as
            // `__rbx_unary96(x)` placeholder.
            LuauOpcode::RbxExt96 => {
                // B0.67: route through mk_unop. `Not` accepts any operand.
                // Phase C4: guard against `not <function>` — in Luau `not f`
                // on a function value is always `false`, a compiler would
                // never emit this, so it signals opmap corruption.
                if let Some(RegVal::Expr(Expr::Function { .. })) = regs.get(b as usize) {
                    stmts.push(Stat::Comment(format!(
                        "-- lifter error: NOT on Function (RbxExt96)  raw_opcode=0x{:08x}",
                        insn
                    )));
                }
                let e = mk_unop(regs, b as usize, UnOp::Not);
                store_complex(ctx, proto, regs, locals, stmts, a, pc, e);
            }

            // B0.69: RBX_EXT_97 decoded as duplicate GETVARARGS.
            // Evidence: Signal.lua Fire(self, ...) disassembly shows
            //   PREPVARARGS nfixed=1 → RBX_EXT_97 A=3 B=0 C=0 → NAMECALL → CALL vararg
            // A=target register, B=count+1 (0=all), exactly matching standard GETVARARGS.
            // Proto is vararg=true and there is no standard GETVARARGS in the instruction stream.
            LuauOpcode::RbxExt97 => {
                // Same legality guard as GETVARARGS — see that handler for the
                // full reasoning. Note the comment directly above ASSERTS "Proto
                // is vararg=true" as part of the evidence for this decode, but
                // nothing ever checked it. When the assumption does not hold, the
                // decode is wrong and `...` here cannot compile.
                if !proto.is_vararg {
                    record_last_value(a, &regs[a]);
                    regs[a] = RegVal::Unknown;
                    crate::decompiler::mint_trace::note_unknown("UNK_RBXEXT97_ILLEGAL", a);
                    pc += 1;
                    continue;
                }
                // Reuse exact logic from LuauOpcode::GetVarargs handler.
                let count = if b == 0 { 1 } else { b.saturating_sub(1).max(1) };
                if count == 1 {
                    regs[a] = RegVal::Expr(one_or_all_varargs(b));
                    if b == 0 {
                        pending_vararg_top = Some(a);
                    }
                } else {
                    let mut names = Vec::new();
                    for i in 0..vararg_unpack_width(a, count, proto.max_stack_size) {
                        if a + i >= regs.len() { break; }
                        names.push(ctx.reg_name(proto, (a + i) as u8, pc));
                    }
                    let any_new = (0..names.len()).any(|i| !locals.declared.contains(&(a + i)));
                    if any_new {
                        for i in 0..names.len() {
                            locals.pre_declare(a + i);
                            locals.record_name(a + i, &names[i]);
                        }
                        stmts.push(Stat::Local {
                            names: names.clone(),
                            values: vec![Expr::Varargs],
                        });
                    }
                    for i in 0..names.len() {
                        regs[a + i] = RegVal::Expr(Expr::Name(names[i].clone()));
                    }
                }
            }

            LuauOpcode::RbxExt92 => {
                // B0.73: RBX_EXT_92 decoded as passthrough (type annotation).
                // Evidence (7 corpus hits):
                //   VehicleCamera.lua:   self = __rbx_unary92(self) → passthrough
                //   arrow.lua:           __rbx_unary92(#self.rects) → wraps length
                //   EventBoard.lua (×2): __rbx_unary92("game") → wraps string
                //   Egg_Darts/Hyper_Darts: __rbx_unary92(v0) → wraps register
                // All occurrences wrap a single value and return it unchanged.
                let val = regs.get(b as usize).cloned().unwrap_or(RegVal::Unknown);
                if a < regs.len() {
                    regs[a] = val;
                }
            }

            // B0.63: RBX_EXT_99 decoded as Luau `and` (BinOp::And) based on
            // ground-truth A/B. Source: `local landy = x and y` → RBX_EXT_99.
            LuauOpcode::RbxExt99 => {
                if b == c {
                    let val = regs.get(b).cloned().unwrap_or(RegVal::Unknown);
                    if a < regs.len() { regs[a] = val; }
                } else {
                    // B0.126: use mk_binop for And/Or string leakage guard.
                    let e = mk_binop(regs, b, c, BinOp::And);
                    store_complex(ctx, proto, regs, locals, stmts, a, pc, e);
                }
            }

            // B0.63: RBX_EXT_95 decoded as Luau `or` (BinOp::Or) based on
            // ground-truth A/B. Source: `local lory = x or y` → RBX_EXT_95.
            LuauOpcode::RbxExt95 => {
                if b == c {
                    let val = regs.get(b).cloned().unwrap_or(RegVal::Unknown);
                    if a < regs.len() { regs[a] = val; }
                } else {
                    // B0.126: use mk_binop for And/Or string leakage guard.
                    let e = mk_binop(regs, b, c, BinOp::Or);
                    store_complex(ctx, proto, regs, locals, stmts, a, pc, e);
                }
            }

            // B0.69: RBX_EXT_102 decoded as duplicate ORK (R(A) = R(B) or K(C)).
            // Evidence: getPaddingObject.lua (stack=4, C=8 > stack → constant index,
            // K8=0) produces `padding.top or 0`. RoundFloatingPoint.lua (stack=9,
            // C=14 > stack, K14=0) produces `tonumber(...) or 0`. Both confirmed
            // via in-game bytecode disassembly.
            LuauOpcode::RbxExt102 => {
                let e = mk_binop_k(proto, &ctx.chunk.strings, regs, b, c as u32, BinOp::Or);
                store_complex(ctx, proto, regs, locals, stmts, a, pc, e);
            }

            // B0.69b: RBX_EXT_103 decoded as duplicate IDIV (R(A) = R(B) // R(C)).
            // Evidence: PresentRain.lua time formatting —
            //   string.format("%02i:%02i:%02i", __rbx_binary103(result, v8), ...)
            //   where result=seconds, v8=3600 → hours = seconds // 3600.
            // DailyPerkUtil.lua weekday calculation —
            //   __rbx_binary103(timestamp, secondsPerDay) → day number.
            // SpecialEventUtil.lua —
            //   __rbx_binary103(adjusted_time, period) → period index.
            LuauOpcode::RbxExt103 => {
                if a == b && b == c {
                    // B0.71: self-idiv passthrough guard (same as standard IDiv)
                } else {
                    let e = mk_binop(regs, b, c, BinOp::IDiv);
                    store_complex(ctx, proto, regs, locals, stmts, a, pc, e);
                }
            }

            // B0.69b: RBX_EXT_104 decoded as duplicate MOD (R(A) = R(B) % R(C)).
            // Evidence: GlobalIncentive.lua —
            //   timestamp % secondsInHour → seconds within current hour.
            // VirtualGrid.lua —
            //   v0 % v1; if v0 == 0 then — divisibility check for grid layout.
            // QuestHUDTask.lua —
            //   result % totalTasks / totalTasks → normalized progress fraction.
            // Spinner.lua —
            //   self.Offset % period → animation offset wrapping.
            LuauOpcode::RbxExt104 => {
                if a == b && b == c {
                    // B0.71: self-mod passthrough guard (same as standard Mod)
                } else {
                    let e = mk_binop(regs, b, c, BinOp::Mod);
                    store_complex(ctx, proto, regs, locals, stmts, a, pc, e);
                }
            }

            // B0.73: RBX_EXT_100 decoded as duplicate POW (R(A) = R(B) ^ R(C)).
            // Evidence:
            //   GetRepeatableTasks.lua: __rbx_binary100(Seed2, v0.Difficulty.Exponent)
            //     — field named "Exponent" → Seed ^ Exponent.
            //   ExperienceUtil.lua: __rbx_binary100(v3, arg3.Power)
            //     — field named "Power" → base ^ power.
            //   GetValueOnCurve.lua: __rbx_binary100(arg1, arg4)
            //     — curve evaluation commonly uses exponentiation.
            //   CameraUtils.lua: __rbx_binary100(v3, arg2) — camera math.
            LuauOpcode::RbxExt100 => {
                let e = mk_binop(regs, b, c, BinOp::Pow);
                store_complex(ctx, proto, regs, locals, stmts, a, pc, e);
            }

            // B0.73: RBX_EXT_101 decoded as duplicate AND (R(A) = R(B) and R(C)).
            // Evidence:
            //   BaseCamera.lua: __rbx_binary101(Head, new2):IsA("BasePart")
            //     — Head and new2, chained with method → returns Instance if both truthy.
            //   ItemShop.lua: __rbx_binary101(true, true) → true and true = true.
            //   TradingTerminal.lua: __rbx_binary101(v4, true) → v4 and true.
            //   RichText.lua: __rbx_binary101(match1, match2) → first and second match.
            //   Specials.lua: __rbx_binary101(self:GetAttribute(v6), arg3) → attr and arg3.
            LuauOpcode::RbxExt101 => {
                if b == c {
                    let val = regs.get(b).cloned().unwrap_or(RegVal::Unknown);
                    if a < regs.len() { regs[a] = val; }
                } else {
                    let e = Expr::BinOp {
                        left: Box::new(reg_expr(regs, b)),
                        op: BinOp::And,
                        right: Box::new(reg_expr(regs, c)),
                    };
                    store_complex(ctx, proto, regs, locals, stmts, a, pc, e);
                }
            }

            // B0.73: RBX_EXT_105 decoded as duplicate MOD (R(A) = R(B) % R(C)).
            // Evidence:
            //   PresentRainUtil.lua: return __rbx_binary105(now2, SPAWN_EVERY)
            //     — time remaining until next spawn = now % interval.
            //   NewYearsUtil.lua: return __rbx_binary105(now3, BallDropInterval2)
            //     — time within current interval = now % interval.
            //   Leaderboards_CLIENT.lua: __rbx_binary105(UnixTimestamp - offset, Interval)
            //     — time modulo period.
            //   RuneUtil.lua: math.min(v13, __rbx_binary105(result, result2)) — mod result clamped.
            LuauOpcode::RbxExt105 => {
                let e = mk_binop(regs, b, c, BinOp::Mod);
                store_complex(ctx, proto, regs, locals, stmts, a, pc, e);
            }

            // ── Luau class opcodes (bytecode v10 / experimental v100) ──
            // Upstream marks these "subject to change" and there is no settled
            // source form to lift them to, so each one is surfaced as an explicit
            // `__luau_*` placeholder call that keeps every operand visible. That
            // is honest output: nothing is dropped and nothing is invented.
            LuauOpcode::NewClass => {
                // A: target; B: superclass register (0xFF = none); C bit 0: open;
                // AUX: constant index of the class shape.
                let mut args = vec![Expr::Number(aux.unwrap_or(0) as f64)];
                if b != 0xFF {
                    args.push(reg_expr(regs, b));
                }
                let e = Expr::Call {
                    func: Box::new(Expr::Name("__luau_newclass".to_string())),
                    args,
                };
                store_complex(ctx, proto, regs, locals, stmts, a, pc, e);
            }
            LuauOpcode::NewClassMember => {
                // A: class register; B bit 0: 0 public / 1 private; C: value
                // register; AUX: member-name constant (public) or private
                // method index in the low 8 bits.
                let ax = aux.unwrap_or(0);
                let member = if b & 1 == 0 {
                    Expr::String(get_table_string_from_aux(proto, &ctx.chunk.strings, ax))
                } else {
                    Expr::Number((ax & 0xFF) as f64)
                };
                let func = if b & 1 == 0 {
                    "__luau_newclassmember"
                } else {
                    "__luau_newprivatemember"
                };
                stmts.push(Stat::ExprStat(Expr::Call {
                    func: Box::new(Expr::Name(func.to_string())),
                    args: vec![reg_expr(regs, a), member, reg_expr(regs, c)],
                }));
            }
            LuauOpcode::Construct => {
                // A: target; B: register likely holding a class; AUX: feedback slot.
                let e = Expr::Call {
                    func: Box::new(Expr::Name("__luau_construct".to_string())),
                    args: vec![reg_expr(regs, b)],
                };
                store_complex(ctx, proto, regs, locals, stmts, a, pc, e);
            }
            LuauOpcode::GetPrivateField => {
                // A: target; B: instance / class register; AUX low 8 bits: offset.
                let e = Expr::Call {
                    func: Box::new(Expr::Name("__luau_getprivatefield".to_string())),
                    args: vec![
                        reg_expr(regs, b),
                        Expr::Number((aux.unwrap_or(0) & 0xFF) as f64),
                    ],
                };
                store_complex(ctx, proto, regs, locals, stmts, a, pc, e);
            }
            LuauOpcode::SetPrivateField => {
                // A: source; B: instance register; AUX low 8 bits: offset.
                stmts.push(Stat::ExprStat(Expr::Call {
                    func: Box::new(Expr::Name("__luau_setprivatefield".to_string())),
                    args: vec![
                        reg_expr(regs, b),
                        Expr::Number((aux.unwrap_or(0) & 0xFF) as f64),
                        reg_expr(regs, a),
                    ],
                }));
            }

            LuauOpcode::Unknown => {
                // Unknown opcode — mark register A as unknown without polluting
                // output with noisy variable names. Use RegVal::Unknown so downstream
                // consumers get "nil" rather than "_unk_XX_PC" garbage.
                if a < regs.len() {
                    record_last_value(a, &regs[a]);
                    regs[a] = RegVal::Unknown;
                    crate::decompiler::mint_trace::note_unknown("UNK_OPCODE_UNKNOWN", a);
                }

                // Heuristic: skip likely AUX words following this unknown opcode.
                // Many Luau opcodes use AUX words. Signals we use:
                //  - next word looks like a constant index (small value into proto.constants)
                //  - next word looks like a packed import ID (count<<30 | ids)
                //  - next word is a small value plausible as table-size / var-count AUX
                //  - next word matches a comparison AUX shape (low byte < maxstack, rest zero)
                //
                // Prior versions had an aggressive "next word is also Unknown → definitely
                // AUX" branch which consumed adjacent unary ops (consecutive unmapped
                // MINUS/LENGTH/NOT in e.g. ground_truth_module.lua's `logical` function
                // got eaten in pairs). We now refuse to skip when the next word's ABC
                // decoding looks like a real unary instruction (C=0, A<ms, B<ms, A≠B).
                if pc + 1 < code.len() {
                    let next_word = code[pc + 1];

                    // Shape signals (evaluated regardless of next_op mapping).
                    let looks_like_const_idx = (next_word as usize) < proto.constants.len()
                        && matches!(proto.constants.get(next_word as usize),
                            Some(Constant::String(_)) | Some(Constant::Number(_)) | Some(Constant::Import(_)));
                    let looks_like_import = {
                        let count = next_word >> 30;
                        count >= 1 && count <= 3
                            && ((next_word >> 20) & 0x3FF) < proto.constants.len() as u32
                    };
                    let looks_like_small_aux = next_word <= 256;
                    let looks_like_cmp_aux = {
                        let reg = (next_word & 0xFF) as u8;
                        reg < proto.max_stack_size && (next_word >> 8) == 0
                    };

                    // The next word's ABC decode — if it matches a plausible instruction
                    // shape (especially unary), treat it as a real instruction, not AUX.
                    let n_a = ((next_word >> 8) & 0xFF) as u8;
                    let n_b = ((next_word >> 16) & 0xFF) as u8;
                    let n_c = ((next_word >> 24) & 0xFF) as u8;
                    let next_looks_like_unary = n_c == 0
                        && (n_a as u16) < proto.max_stack_size as u16
                        && (n_b as u16) < proto.max_stack_size as u16
                        && n_a != n_b;

                    // Also require the instruction AFTER the suspected AUX to be valid
                    // (or we're at end-of-code). This avoids cascading PC desync.
                    let next_next_valid = if pc + 2 < code.len() {
                        let nn_op = LuauOpcode::from_u8(insn_op(code[pc + 2]));
                        !matches!(nn_op, LuauOpcode::Unknown)
                    } else {
                        looks_like_const_idx || looks_like_import
                    };

                    let should_skip = !next_looks_like_unary
                        && next_next_valid
                        && (looks_like_const_idx || looks_like_import
                            || looks_like_small_aux || looks_like_cmp_aux);

                    if should_skip {
                        pc += 1; // Skip the AUX word
                    }
                }
            }
        }

        pc += 1;
        if op.has_aux() {
            pc += 1;
        }
    }
    // Final-tick accounting: catch any statements pushed during the last
    // instruction that we otherwise would not charge against the budget.
    let delta = stmts.len().saturating_sub(last_len);
    if delta > 0 {
        note_stmts_pushed(stmts, delta);
    }
}

/// Does `op` write its destination register A? (Stores, jumps, returns and
/// SETUPVAL do not; they only read A.)
fn op_writes_a(op: LuauOpcode) -> bool {
    matches!(
        op,
        LuauOpcode::LoadNil
            | LuauOpcode::LoadB
            | LuauOpcode::LoadN
            | LuauOpcode::LoadK
            | LuauOpcode::Move
            | LuauOpcode::GetGlobal
            | LuauOpcode::GetImport
            | LuauOpcode::GetTable
            | LuauOpcode::GetTableKS
            | LuauOpcode::GetTableN
            | LuauOpcode::NewClosure
            | LuauOpcode::NameCall
            | LuauOpcode::Call
            | LuauOpcode::Add
            | LuauOpcode::Sub
            | LuauOpcode::Mul
            | LuauOpcode::Div
            | LuauOpcode::Mod
            | LuauOpcode::Pow
            | LuauOpcode::AddK
            | LuauOpcode::SubK
            | LuauOpcode::MulK
            | LuauOpcode::DivK
            | LuauOpcode::ModK
            | LuauOpcode::PowK
            | LuauOpcode::And
            | LuauOpcode::Or
            | LuauOpcode::AndK
            | LuauOpcode::OrK
            | LuauOpcode::Concat
            | LuauOpcode::Not
            | LuauOpcode::Minus
            | LuauOpcode::Length
            | LuauOpcode::NewTable
            | LuauOpcode::DupTable
    )
}

/// Does `op` (which writes A) also read A as an input operand? CALL reads its
/// own function register; the loads and constructors never read A.
fn write_reads_self(op: LuauOpcode, reg: usize, b: usize, c: usize) -> bool {
    let c_is_reg = matches!(
        op,
        LuauOpcode::Add
            | LuauOpcode::Sub
            | LuauOpcode::Mul
            | LuauOpcode::Div
            | LuauOpcode::Mod
            | LuauOpcode::Pow
            | LuauOpcode::And
            | LuauOpcode::Or
            | LuauOpcode::GetTable
            | LuauOpcode::Concat
    );
    match op {
        LuauOpcode::Call => true,
        LuauOpcode::LoadNil
        | LuauOpcode::LoadB
        | LuauOpcode::LoadN
        | LuauOpcode::LoadK
        | LuauOpcode::GetGlobal
        | LuauOpcode::GetImport
        | LuauOpcode::NewClosure
        | LuauOpcode::NewTable
        | LuauOpcode::DupTable => false,
        _ => b == reg || (c_is_reg && c == reg),
    }
}

/// Arithmetic ops that compute `A = B op x` (compound-assignable on A == B).
fn is_arith_op(op: LuauOpcode) -> bool {
    matches!(
        op,
        LuauOpcode::Add
            | LuauOpcode::Sub
            | LuauOpcode::Mul
            | LuauOpcode::Div
            | LuauOpcode::Mod
            | LuauOpcode::Pow
            | LuauOpcode::AddK
            | LuauOpcode::SubK
            | LuauOpcode::MulK
            | LuauOpcode::DivK
            | LuauOpcode::ModK
            | LuauOpcode::PowK
    )
}

/// `GETUPVAL R U` at `pc`: is R a private ACCUMULATOR copy of the upvalue?
///
/// True when every later write to R in the proto is an in-place arithmetic
/// step (`R = R op x`), the first of them sits inside a conditional arm or a
/// loop that does not re-run the load, its result is read afterwards, and no
/// SETUPVAL ever stores the copy back. Treating R as an alias would emit the
/// step against the upvalue's name (`Cooldown /= speed`), a write the bytecode
/// never performs. The straight-line case is already handled by the per-write
/// retire; this covers the arm/loop-carried case it cannot, because a fresh
/// local declared inside the arm would be scoped to it. Any other kind of write
/// to R (a MOVE, a call result, a ternary arm) disqualifies it, so merges that
/// the lifter already models keep their shape.
fn copy_modified_in_arm_or_loop(code: &[u32], pc: usize, reg: usize, upval: usize) -> bool {
    if in_else_region_of_reg_write(code, pc, reg) {
        return false;
    }
    let first = LuauOpcode::from_u8(insn_op(code[pc]));
    let mut i = pc + if first.has_aux() { 2 } else { 1 };
    // Furthest target of any conditional forward jump seen so far.
    let mut skip_until: i64 = -1;
    let mut first_step: Option<(usize, usize)> = None;
    let mut conditional = false;
    while i < code.len() {
        let insn = code[i];
        let op = LuauOpcode::from_u8(insn_op(insn));
        let (a, b, c) = (
            insn_a(insn) as usize,
            insn_b(insn) as usize,
            insn_c(insn) as usize,
        );
        let step = if op.has_aux() { 2 } else { 1 };
        if op == LuauOpcode::SetUpval && b == upval {
            return false;
        }
        if a == reg && (op == LuauOpcode::GetUpval || op_writes_a(op)) {
            if !is_arith_op(op) || !write_reads_self(op, reg, b, c) {
                return false;
            }
            if first_step.is_none() {
                first_step = Some((i, step));
                conditional = skip_until > i as i64 || loop_carries(code, pc, i);
            }
        }
        if is_control_flow_op(op)
            && !matches!(
                op,
                LuauOpcode::Jump | LuauOpcode::JumpBack | LuauOpcode::JumpX
            )
        {
            skip_until = skip_until.max(i as i64 + insn_d(insn) as i64 + 1);
        }
        i += step;
    }
    let Some((w, step)) = first_step else {
        return false;
    };
    conditional
        && alias_reaches(code, pc, w)
        && !upval_stored_back(code, w, reg, upval)
        && reg_live_after(code, w + step, reg, 0, 0)
}

/// After `GETUPVAL R(reg) U(upval)` at `pc`, does a `SETUPVAL` of the same
/// slot from ANOTHER register run while `reg` still holds the loaded value,
/// with `reg` read after that store? Then `reg` is a SNAPSHOT of the old
/// value, not an alias: printed under the upvalue's name, every read after the
/// store would see the NEW value (StealAnEgg MutationConsumableFeedback
/// openScene pc 0-5: `GETUPVAL R4 U0; LOADNIL R5; SETUPVAL R5 U0; GETTABLEKS
/// R5 R4."Trove"` lifted as `v29 = nil; v29.Trove`, which indexes nil).
///
/// The scan is linear and stops at a loop edge, a RETURN, or a rewrite of
/// `reg`; its only effect is declaring `local copy = up`, which is exactly
/// what the register holds, so a conservative miss keeps the old output.
fn copy_read_after_setupval(code: &[u32], pc: usize, reg: usize, upval: usize) -> bool {
    if in_else_region_of_reg_write(code, pc, reg) {
        return false;
    }
    let mut i = pc + 1;
    while i < code.len() {
        let insn = code[i];
        let op = LuauOpcode::from_u8(insn_op(insn));
        let (a, b) = (insn_a(insn) as usize, insn_b(insn) as usize);
        if matches!(
            op,
            LuauOpcode::Return | LuauOpcode::JumpBack | LuauOpcode::ForNLoop | LuauOpcode::ForGLoop
        ) {
            return false;
        }
        if op == LuauOpcode::SetUpval && b == upval {
            return a != reg && reg_live_after(code, i + 1, reg, 0, 0);
        }
        if a == reg && (op == LuauOpcode::GetUpval || op_writes_a(op)) {
            return false;
        }
        i += if op.has_aux() { 2 } else { 1 };
    }
    false
}

/// Is `pc` inside the skipped region of a forward unconditional JUMP that
/// follows an earlier write of `reg`? That is the else arm of an if/else whose
/// then arm also defines `reg`: the load is one side of a merge and its local
/// would be scoped to the arm, so it must keep the merge machinery's handling.
fn in_else_region_of_reg_write(code: &[u32], pc: usize, reg: usize) -> bool {
    let mut first_write: Option<usize> = None;
    let mut i = 0;
    while i < pc && i < code.len() {
        let insn = code[i];
        let op = LuauOpcode::from_u8(insn_op(insn));
        if insn_a(insn) as usize == reg && (op == LuauOpcode::GetUpval || op_writes_a(op)) {
            first_write.get_or_insert(i);
        }
        let target = match op {
            LuauOpcode::Jump => i as i64 + insn_d(insn) as i64 + 1,
            LuauOpcode::JumpX => i as i64 + insn_e(insn) as i64 + 1,
            _ => 0,
        };
        if target > pc as i64 && first_write.is_some_and(|w| w < i) {
            return true;
        }
        i += if op.has_aux() { 2 } else { 1 };
    }
    false
}

/// Is there a backward jump after `w` that returns to a point after `load`
/// (a loop that re-runs `w` without re-running the load)?
fn loop_carries(code: &[u32], load: usize, w: usize) -> bool {
    let mut i = w + 1;
    while i < code.len() {
        let insn = code[i];
        let op = LuauOpcode::from_u8(insn_op(insn));
        let target = match op {
            LuauOpcode::JumpBack | LuauOpcode::ForNLoop | LuauOpcode::ForGLoop => {
                i as i64 + insn_d(insn) as i64 + 1
            }
            LuauOpcode::JumpX => i as i64 + insn_e(insn) as i64 + 1,
            _ => i64::MAX,
        };
        if target > load as i64 && target <= w as i64 {
            return true;
        }
        i += if op.has_aux() { 2 } else { 1 };
    }
    false
}

/// Is the value that the instruction at `pc` leaves in `reg` (an alias of
/// upvalue `upval`) later stored to that upvalue by a SETUPVAL, with only
/// read-modify-write steps of `reg` in between?
///
/// `GETUPVAL R U; ADDK R R 1; SETUPVAL R U` is a counter update and keeps its
/// `hits = hits + 1` shape. Any other write of `reg` first (or a RETURN) means
/// the value is a scratch result: there is no store to the upvalue.
/// Was this chain admitted only by the CALLFB-NOP rule or the prelude fold?
/// (Those are the shapes the old code rejected; everything else keeps its
/// pre-existing handling untouched.)
fn chain_is_newly_visible(code: &[u32], chain: &OrAndChain, seg_folded: &[bool]) -> bool {
    !seg_folded.is_empty()
        || chain
            .segments
            .iter()
            .any(|&(start, end)| ends_in_nop(code, start, end))
}

/// Registers other than the chain's `dest` that hold a parked read or call which
/// code after the chain still uses, when a chain operand makes a call.
fn pending_reads_crossing_call(code: &[u32], before: &[RegVal], chain: &OrAndChain) -> Vec<usize> {
    let calls = chain.segments.iter().any(|&(s, e)| {
        let mut w = s;
        while w < e.min(code.len()) {
            let op = LuauOpcode::from_u8(insn_op(code[w]));
            if matches!(op, LuauOpcode::Call) {
                return true;
            }
            w += if op.has_aux() { 2 } else { 1 };
        }
        false
    });
    if !calls {
        return Vec::new();
    }
    let written: Vec<usize> = chain
        .segments
        .iter()
        .flat_map(|&(s, e)| super::collect_body_writes(code, s, e))
        .collect();
    before
        .iter()
        .enumerate()
        .filter(|&(r, v)| {
            r != chain.dest
                && !written.contains(&r)
                && matches!(v, RegVal::Expr(e) if super::prelude_fold::reads_or_calls(e))
                && reg_maybe_named_after(code, chain.end_pc, r)
                && !redefined_before_any_read(code, chain.end_pc, r)
        })
        .map(|(r, _)| r)
        .collect()
}

/// `reg_used_in_range` from `from` to the end of the proto, minus the operand
/// fields that are never registers: the B/C bytes of a D/E operand (jump
/// offsets, constant and import indices) and the index byte of GETUPVAL /
/// GETGLOBAL / LOADB. `JUMPIF R16 -> +4` stores 4 in its B byte and made a dead
/// `R4` count as read (BloxFruits AuraVisuals `enable`). Still an
/// over-approximation everywhere else: the safe direction for the crossing rule.
fn reg_maybe_named_after(code: &[u32], from: usize, reg: usize) -> bool {
    if std::env::var("LUAU_NO_CROSSING_REDEF").is_ok() {
        return super::reg_used_in_range(code, from, code.len(), reg);
    }
    let mut i = from;
    while i < code.len() {
        let op = LuauOpcode::from_u8(insn_op(code[i]));
        let a_only = matches!(
            op,
            LuauOpcode::LoadNil
                | LuauOpcode::LoadB
                | LuauOpcode::LoadN
                | LuauOpcode::LoadK
                | LuauOpcode::LoadKX
                | LuauOpcode::GetImport
                | LuauOpcode::GetGlobal
                | LuauOpcode::GetUpval
                | LuauOpcode::DupTable
                | LuauOpcode::NewClosure
                | LuauOpcode::DupClosure
                | LuauOpcode::Jump
                | LuauOpcode::JumpBack
                | LuauOpcode::JumpIf
                | LuauOpcode::JumpIfNot
        );
        let hit = if a_only {
            insn_a(code[i]) as usize == reg
        } else {
            super::reg_used_in_range(code, i, i + 1, reg)
        };
        if hit {
            return true;
        }
        i += if op.has_aux() { 2 } else { 1 };
    }
    false
}

/// Is `reg` overwritten by a pure definition on the straight-line path that
/// starts at `from`, before anything reads it and before any branch? Then the
/// value it held at `from` can never be observed, so a parked read in it cannot
/// be reordered past a call. `reg_used_in_range` counts the call-setup
/// `GETUPVAL R11` right after `x and x:GetAttribute("FadeTo")` as a USE, which
/// rejected the chain and lost its value (BloxFruits AuraVisuals `enable`).
fn redefined_before_any_read(code: &[u32], from: usize, reg: usize) -> bool {
    if std::env::var("LUAU_NO_CROSSING_REDEF").is_ok() {
        return false;
    }
    let mut i = from;
    while i < code.len() {
        let insn = code[i];
        let op = LuauOpcode::from_u8(insn_op(insn));
        let (a, b, c) = (
            insn_a(insn) as usize,
            insn_b(insn) as usize,
            insn_c(insn) as usize,
        );
        match op {
            LuauOpcode::LoadNil
            | LuauOpcode::LoadN
            | LuauOpcode::LoadK
            | LuauOpcode::LoadKX
            | LuauOpcode::GetImport
            | LuauOpcode::GetGlobal
            | LuauOpcode::GetUpval
            | LuauOpcode::NewTable
            | LuauOpcode::DupTable
            | LuauOpcode::NewClosure
            | LuauOpcode::DupClosure => {
                if a == reg {
                    return true;
                }
            }
            LuauOpcode::Move => {
                if b == reg {
                    return false;
                }
                if a == reg {
                    return true;
                }
            }
            _ => {
                let _ = (a, b, c);
                return false;
            }
        }
        i += if op.has_aux() { 2 } else { 1 };
    }
    false
}

/// Does `[start, end)` hold a conditional jump that leaves it (AUX-aligned scan)?
fn segment_has_branch(code: &[u32], start: usize, end: usize) -> bool {
    let mut w = start;
    while w < end.min(code.len()) {
        let op = LuauOpcode::from_u8(insn_op(code[w]));
        if crate::analysis::bool_idiom::is_conditional_jump(op)
            && w as i64 + insn_d(code[w]) as i64 + 1 > end as i64
        {
            return true;
        }
        w += if op.has_aux() { 2 } else { 1 };
    }
    false
}

/// Is the last instruction (AUX-aligned) of `[start, end)` a NOP?
fn ends_in_nop(code: &[u32], start: usize, end: usize) -> bool {
    let mut last = None;
    let mut w = start;
    while w < end.min(code.len()) {
        last = Some(w);
        w += if LuauOpcode::from_u8(insn_op(code[w])).has_aux() {
            2
        } else {
            1
        };
    }
    last.is_some_and(|w| LuauOpcode::from_u8(insn_op(code[w])) == LuauOpcode::Nop)
}

/// Does `dest` still carry a read-only alias of an upvalue that no SETUPVAL in
/// this proto ever writes? Storing the chain into it would assign to that
/// upvalue by name.
fn alias_would_be_written(code: &[u32], locals: &LocalTracker, dest: usize) -> bool {
    let Some((upval, _alias, _loaded_at)) = locals.alias_upval_of(dest) else {
        return false;
    };
    let mut i = 0;
    while i < code.len() {
        let insn = code[i];
        let op = LuauOpcode::from_u8(insn_op(insn));
        if op == LuauOpcode::SetUpval && insn_b(insn) as usize == upval {
            return false;
        }
        i += if op.has_aux() { 2 } else { 1 };
    }
    true
}

pub(super) fn upval_stored_back(code: &[u32], pc: usize, reg: usize, upval: usize) -> bool {
    let first = LuauOpcode::from_u8(insn_op(code[pc]));
    let mut i = pc + if first.has_aux() { 2 } else { 1 };
    while i < code.len() {
        let insn = code[i];
        let op = LuauOpcode::from_u8(insn_op(insn));
        let (a, b, c) = (
            insn_a(insn) as usize,
            insn_b(insn) as usize,
            insn_c(insn) as usize,
        );
        let step = if op.has_aux() { 2 } else { 1 };
        if op == LuauOpcode::SetUpval && a == reg && b == upval {
            return true;
        }
        if op == LuauOpcode::Return {
            return false;
        }
        if a == reg && op_writes_a(op) {
            let c_is_reg = matches!(
                op,
                LuauOpcode::Add
                    | LuauOpcode::Sub
                    | LuauOpcode::Mul
                    | LuauOpcode::Div
                    | LuauOpcode::Mod
                    | LuauOpcode::Pow
                    | LuauOpcode::And
                    | LuauOpcode::Or
                    | LuauOpcode::GetTable
                    | LuauOpcode::Concat
            );
            let reads_self = match op {
                LuauOpcode::Call => true,
                LuauOpcode::LoadNil
                | LuauOpcode::LoadB
                | LuauOpcode::LoadN
                | LuauOpcode::LoadK
                | LuauOpcode::GetGlobal
                | LuauOpcode::GetImport
                | LuauOpcode::NewClosure
                | LuauOpcode::NewTable
                | LuauOpcode::DupTable => false,
                _ => b == reg || (c_is_reg && c == reg),
            };
            if !reads_self {
                return false;
            }
        }
        i += step;
    }
    false
}

/// Is `reg` dead once the conditional branch at `branch_pc` has consumed it, on
/// BOTH of the branch's edges?
///
/// This is what lets a link's preamble (`local n = x:IsA("T")`) fold into the
/// link's own condition: nothing reads the parked value afterwards, so dropping
/// the `local` cannot leave a dangling name.
pub(super) fn reg_dead_after_branch(code: &[u32], branch_pc: usize, reg: usize) -> bool {
    if branch_pc >= code.len() {
        return false;
    }
    let bop = LuauOpcode::from_u8(insn_op(code[branch_pc]));
    let after = branch_pc + if bop.has_aux() { 2 } else { 1 };
    let target = branch_pc as i64 + insn_d(code[branch_pc]) as i64 + 1;
    !reg_live_after_ex(code, after, reg, 0, 0, true)
        && (target < 0
            || target as usize >= code.len()
            || !reg_live_after_ex(code, target as usize, reg, 0, 0, true))
}

/// Is `reg` never read at or after `from` (before something overwrites it)?
/// Does `e` read a field or index of a table that code can change: one rooted
/// at a local, a parameter, an upvalue or `...`? Global and import chains
/// (`game.Players`) are left parked, as before.
fn reads_mutable_memory(e: &Expr, is_local: &dyn Fn(&str) -> bool) -> bool {
    fn root_is_local(e: &Expr, is_local: &dyn Fn(&str) -> bool) -> bool {
        match e {
            Expr::Name(n) => is_local(n),
            Expr::Varargs => true,
            Expr::Paren(inner) => root_is_local(inner, is_local),
            Expr::Field { object, .. } | Expr::Index { object, .. } => {
                root_is_local(object, is_local)
            }
            _ => false,
        }
    }
    match e {
        Expr::Field { object, .. } => {
            root_is_local(object, is_local) || reads_mutable_memory(object, is_local)
        }
        Expr::Index { object, key } => {
            root_is_local(object, is_local)
                || reads_mutable_memory(object, is_local)
                || reads_mutable_memory(key, is_local)
        }
        Expr::BinOp { left, right, .. } => {
            reads_mutable_memory(left, is_local) || reads_mutable_memory(right, is_local)
        }
        Expr::UnOp { operand, .. } => reads_mutable_memory(operand, is_local),
        Expr::Paren(inner) => reads_mutable_memory(inner, is_local),
        _ => false,
    }
}

/// Before an instruction that can change a table (CALL, a table store, a
/// global or upvalue store), bind every parked field/index read that is still
/// read afterwards. Left parked it was emitted at its later use, AFTER the
/// effect: `local c = t.x; t.x = 5; print(c)` printed 5 (`print(v0.x)`), and
/// `local c = base.Color; local g = x:Find()` read `Color` after the call.
#[allow(clippy::too_many_arguments)]
static BRANCH_FLUSH: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
static FLUSH_STMT_CALLS_ONLY: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
static COND_CALL_SKIP_ALL: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
static NO_FLUSH_READS: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
static NO_STALE_NAME_FLUSH: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
static NO_MULTIRESULT_BIND: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
static NO_UPVAL_ORARM_COPY: std::sync::OnceLock<bool> = std::sync::OnceLock::new();

/// `std::env::var_os(name).is_some()`, read once per process. Only for
/// diagnostic flags that nothing sets at run time: `flush_parked_reads_before_effect`
/// runs per instruction and the uncached lookups were ~20% of a 30 s decompile
/// (0f2030dd2d83e61e, p3c3).
fn env_flag_cached(cell: &std::sync::OnceLock<bool>, name: &str) -> bool {
    *cell.get_or_init(|| std::env::var_os(name).is_some())
}

static NO_SETGLOBAL_FN: std::sync::OnceLock<bool> = std::sync::OnceLock::new();

const LUAU_KEYWORDS: &[&str] = &[
    "and", "break", "continue", "do", "else", "elseif", "end", "false", "for", "function", "if",
    "in", "local", "nil", "not", "or", "repeat", "return", "then", "true", "until", "while",
];

/// Global name -> protos (by chunk index) that read it with `GETGLOBAL`.
/// Cached on the context: one linear scan of the chunk per decompile.
fn global_readers(
    ctx: &mut DecompileContext,
) -> std::sync::Arc<std::collections::HashMap<String, Vec<usize>>> {
    if let Some(m) = &ctx.global_readers {
        return m.clone();
    }
    let mut map: std::collections::HashMap<String, Vec<usize>> = std::collections::HashMap::new();
    for (idx, p) in ctx.chunk.protos.iter().enumerate() {
        let mut w = 0;
        while w < p.code.len() {
            let insn = p.code[w];
            let op = LuauOpcode::from_u8(insn_op(insn));
            if op == LuauOpcode::GetGlobal {
                let aux = p.code.get(w + 1).copied();
                if let Some(name) =
                    resolve_global_name(p, &ctx.chunk.strings, insn_d(insn), aux)
                {
                    let v = map.entry(name).or_default();
                    if v.last() != Some(&idx) {
                        v.push(idx);
                    }
                }
            }
            w += 1 + op.has_aux() as usize;
        }
    }
    let m = std::sync::Arc::new(map);
    ctx.global_readers = Some(m.clone());
    m
}

/// p7_w17: if the closure just built in R(`a`) is stored by the instruction at
/// `at` (`SETGLOBAL R(a), "name"`) AND some other proto reads `name` with
/// `GETGLOBAL`, return `(name, pc after the SETGLOBAL)`: the closure must be
/// emitted as a global assignment so earlier-emitted callers resolve it.
/// `LUAU_NO_SETGLOBAL_FN=1` restores the old `local function` output.
fn setglobal_function_target(
    ctx: &mut DecompileContext,
    proto: &Proto,
    proto_index: usize,
    code: &[u32],
    at: usize,
    a: usize,
    locals: &LocalTracker,
) -> Option<(String, usize)> {
    if env_flag_cached(&NO_SETGLOBAL_FN, "LUAU_NO_SETGLOBAL_FN") {
        return None;
    }
    let insn = *code.get(at)?;
    if LuauOpcode::from_u8(insn_op(insn)) != LuauOpcode::SetGlobal || insn_a(insn) as usize != a {
        return None;
    }
    let name = resolve_global_name(proto, &ctx.chunk.strings, insn_d(insn), code.get(at + 1).copied())?;
    if !is_valid_luau_identifier(&name)
        || LUAU_KEYWORDS.contains(&name.as_str())
        || is_stdlib_shadow_name(&name)
        || locals.is_bound_name(&name)
    {
        return None;
    }
    let readers = global_readers(ctx);
    // Any reader counts, including this proto: a same-proto GETGLOBAL before
    // the definition reads the global, and a `local` here would shadow it.
    // (The old `p != proto_index` gate localised shop's UpdatePriceFrame,
    // whose only readers sit in the defining proto's own loop.)
    if readers.get(&name)?.is_empty() {
        return None;
    }
    Some((name, at + 2))
}

fn flush_parked_reads_before_effect(
    ctx: &mut DecompileContext,
    proto: &Proto,
    proto_index: usize,
    op: LuauOpcode,
    a: usize,
    b: usize,
    c: usize,
    pc: usize,
    range_start: usize,
    regs: &mut [RegVal],
    locals: &mut LocalTracker,
    stmts: &mut Vec<Stat>,
    wcache: &mut RegsWrittenCache,
) {
    // Registers the instruction itself consumes are read at the effect, which
    // is where they belong. A CALL clobbers its whole frame from `a` up.
    let code = &proto.code;
    let is_branch = crate::analysis::bool_idiom::is_conditional_jump(op);
    if is_branch
        && !(branch_arm_has_effect(code, pc) && env_flag_cached(&BRANCH_FLUSH, "LUAU_BRANCH_FLUSH"))
    {
        return;
    }
    // A call whose result is tested by the very next jump is part of a
    // condition (`if not p or not p:IsA("Model") then`): binding there splits
    // the compound guard into two `if`s.
    // Only a statement call (no results kept) is flushed by default: a call
    // whose value is used sits inside an expression or a condition, and
    // binding there split `typeof(t[k]) ~= "table" or ...` guards and
    // duplicated reads (1 Nov 2026, 13 unit regressions).
    if op == LuauOpcode::Call
        && c != 1
        && env_flag_cached(&FLUSH_STMT_CALLS_ONLY, "LUAU_FLUSH_STMT_CALLS_ONLY")
    {
        return;
    }
    // `cond_call`: the call's result is tested by the next jump. Only the
    // registers the condition chain already read stay parked then; a value
    // nothing has read yet is waiting for a later use and is still bound
    // (t2: `local c = base.Color; if x:Find() then` kept the read after Find).
    let mut cond_call = false;
    if op == LuauOpcode::Call {
        let mut nx = pc + 1;
        while code
            .get(nx)
            .is_some_and(|&w| LuauOpcode::from_u8(insn_op(w)) == LuauOpcode::Nop)
        {
            nx += 1;
        }
        // Also through one copy: `CALL R4; MOVE R2 R4; JUMPIF R2` is the head
        // of an `x or (..) or nil` value chain (DQR CharacterSwap setTextColor).
        let mut tested = a;
        if let Some(&w) = code.get(nx) {
            if LuauOpcode::from_u8(insn_op(w)) == LuauOpcode::Move && insn_b(w) as usize == a {
                tested = insn_a(w) as usize;
                nx += 1;
            }
        }
        if let Some(&w) = code.get(nx) {
            let nop = LuauOpcode::from_u8(insn_op(w));
            if crate::analysis::bool_idiom::is_conditional_jump(nop) && insn_a(w) as usize == tested
            {
                if env_flag_cached(&COND_CALL_SKIP_ALL, "LUAU_COND_CALL_SKIP_ALL") {
                    return;
                }
                cond_call = true;
            }
        }
    }
    let limit = match op {
        LuauOpcode::Call => a.min(regs.len()),
        LuauOpcode::SetTableKS
        | LuauOpcode::SetTable
        | LuauOpcode::SetTableN
        | LuauOpcode::SetGlobal
        | LuauOpcode::SetUpval => regs.len(),
        _ if is_branch => regs.len(),
        _ => return,
    };
    let consumed = |r: usize| match op {
        LuauOpcode::Call => r >= a,
        LuauOpcode::SetTable => r == a || r == b || r == c,
        LuauOpcode::SetTableKS | LuauOpcode::SetTableN => r == a || r == b,
        // The jump reads its operands but the arm's effect still runs before
        // any later read, so a branch exempts nothing.
        _ if is_branch => false,
        _ => r == a,
    };
    let next = pc + if op.has_aux() { 2 } else { 1 };
    let mut upvals: Option<std::collections::HashSet<String>> = None;
    // p12_w30: `SETUPVAL U(b)` changes the upvalue itself, so a parked value
    // that READS it by name (`dt = t - last`, `GETUPVAL R2 U0; SUB R1 R0 R2;
    // SETUPVAL R0 U0`) is a snapshot that must be bound now. Left parked it was
    // printed after `last = t` and every use read `t - t` (StealAnEgg
    // MutationConsumableFeedback runScene). Only the stored upvalue's own name
    // counts. Switch: LUAU_NO_P12_SETUPVAL_SNAPSHOT.
    let stored_upval = (op == LuauOpcode::SetUpval
        && b < proto.num_upvalues as usize
        && std::env::var_os("LUAU_NO_P12_SETUPVAL_SNAPSHOT").is_none())
    .then(|| ctx.upval_name(proto, proto_index, b as u8));
    // Two registers holding the same parked read at the same point (a MOVE
    // copy) are one snapshot: the second aliases the first's name instead of
    // reading the table again under a second local.
    let mut bound: Vec<(String, String)> = Vec::new();
    // Only values parked inside this range can be bound here: a local
    // declared in a nested arm is out of scope for the reads after the arm,
    // so binding an outer value there just prints a dead `local` (1 Nov 2026,
    // SafeHumanoid `local Parent = self.Parent` inside the error guard).
    debug_assert_eq!(wcache.from, range_start);
    let written_here = wcache.written(code, pc, regs.len());
    for r in 0..limit {
        if !written_here[r] && std::env::var_os("LUAU_FLUSH_OUTER").is_none() {
            continue;
        }
        if consumed(r) {
            continue;
        }
        if cond_call && reg_read_in(code, range_start, pc, r) {
            continue;
        }
        // Decide on a borrow and clone only a value that is really bound. A
        // pending table constructor sits in its register across every
        // SETTABLE that fills it, and cloning it here on each of those (then
        // dropping it as not `mutable`) was quadratic in the table's size:
        // a 1,618-entry `tbl.Errors = {...}` took 800 s (2753915549 svc_121).
        let er = match regs.get(r) {
            Some(RegVal::Expr(e)) if !matches!(e, Expr::Name(_)) => e,
            _ => continue,
        };
        let is_local =
            |n: &str| -> bool { (0..regs.len()).any(|x| locals.current_name(x) == Some(n)) };
        let mutable = reads_mutable_memory(er, &is_local) || {
            let ups = upvals.get_or_insert_with(|| super::upvalue_names(ctx, proto, proto_index));
            reads_mutable_memory(er, &|n: &str| ups.contains(n))
        } || stored_upval
            .as_deref()
            .is_some_and(|u| super::expr_references_name(er, u));
        if std::env::var_os("LUAU_FLUSH_TRACE").is_some() {
            eprintln!(
                "FLUSH pc={pc} op={op:?} r={r} mutable={mutable} dead={} e={er:?}",
                reg_dead_from(code, next, r)
            );
        }
        if !mutable || reg_dead_from(code, next, r) || is_loop_control_reg_at(code, r, pc) {
            continue;
        }
        let e = er.clone();
        if let Some((_, n)) = bound.iter().find(|(be, _)| *be == format!("{e:?}")) {
            regs[r] = RegVal::Expr(Expr::Name(n.clone()));
            continue;
        }
        let e_key = format!("{e:?}");
        let new_name = ctx.reg_name(proto, r as u8, pc);
        // A parked value written into an upvalue-alias register (the
        // GETUPVAL copy was overwritten before any SETUPVAL stored it
        // back) is the copy's own value, not the upvalue's: binding it
        // under the upvalue's name reassigns the captured variable.
        // reg_name returns the debug local name, which for these
        // registers is the same string as the upvalue, so arm the alias
        // retire here and let classify_write shadow to a fresh name.
        if std::env::var_os("LUAU_V55_TRACE").is_some() {
            eprintln!(
                "FLUSHPICK pc={pc} r={r} e={e:?} alias={:?} stored_back={}",
                locals.alias_upval_of(r),
                locals
                    .alias_upval_of(r)
                    .map(|(u, _, _)| upval_stored_back(code, pc, r, u))
                    .unwrap_or(false)
            );
        }
        if let Some((u, alias, _)) = locals.alias_upval_of(r) {
            if !matches!(&e, Expr::Name(n) if n == &alias) && !upval_stored_back(code, pc, r, u) {
                let fresh = ctx.name_distinct_from(proto, r as u8, pc, &alias);
                locals.begin_alias_retire(proto as *const _ as usize, r, alias, fresh);
            }
        }
        let (kind, name) = locals.classify_write(r, &new_name);
        match kind {
            WriteKind::FirstDecl | WriteKind::Shadow => {
                stmts.push(Stat::Local {
                    names: vec![name.clone()],
                    values: vec![e],
                });
            }
            WriteKind::Reassign => {
                stmts.push(Stat::Assign {
                    targets: vec![Expr::Name(name.clone())],
                    values: vec![e],
                });
            }
        }
        bound.push((e_key, name.clone()));
        regs[r] = RegVal::Expr(Expr::Name(name));
    }
}

/// Does some instruction in `[from, to)` read register `r`?
fn reg_read_in(code: &[u32], from: usize, to: usize, r: usize) -> bool {
    let mut w = from;
    while w < to && w < code.len() {
        if insn_reads_reg(code, w, r) {
            return true;
        }
        w += if LuauOpcode::from_u8(insn_op(code[w])).has_aux() {
            2
        } else {
            1
        };
    }
    false
}

/// Incremental form of [`regs_written_in`] for one `lift_instruction_range`
/// call, whose `from` (the range start) never changes while `pc` mostly moves
/// forward.
///
/// Both parked-read flushes asked `regs_written_in(code, start, pc, n)` before
/// EVERY effect instruction (CALL, table/global/upvalue store), rescanning the
/// whole `[start, pc)` prefix each time. On a long straight-line region that is
/// quadratic: a 1 MB chunk (2753915549 00316) spent >20 minutes there.
///
/// The cache keeps the same aux-aware walk from `from` and only extends it, so
/// the answer is the one `regs_written_in` gives: `mask[r]` is true iff some
/// walk position `< to` writes `r`. A query below the furthest position already
/// folded in cannot be answered by extension and restarts the walk.
pub(super) struct RegsWrittenCache {
    from: usize,
    /// Next walk position to fold in.
    next: usize,
    /// Highest walk position already folded in (None before the first).
    last: Option<usize>,
    mask: Vec<bool>,
}

impl RegsWrittenCache {
    pub(super) fn new(from: usize) -> Self {
        Self {
            from,
            next: from,
            last: None,
            mask: Vec::new(),
        }
    }

    /// `regs_written_in(code, self.from, to, n)[r]` for every `r < n`.
    fn written(&mut self, code: &[u32], to: usize, n: usize) -> &[bool] {
        if self.last.is_some_and(|l| l >= to) {
            self.next = self.from;
            self.last = None;
            self.mask.iter_mut().for_each(|m| *m = false);
        }
        if self.mask.len() < n {
            self.mask.resize(n, false);
        }
        let mut w = self.next;
        while w < to && w < code.len() {
            for r in insn_writes_regs(code, w) {
                if r >= self.mask.len() {
                    self.mask.resize(r + 1, false);
                }
                self.mask[r] = true;
            }
            self.last = Some(w);
            w += if LuauOpcode::from_u8(insn_op(code[w])).has_aux() {
                2
            } else {
                1
            };
        }
        self.next = w;
        &self.mask[..n]
    }
}

/// Which registers some instruction in `[from, to)` writes. A value parked
/// before `from` belongs to an enclosing scope: binding it inside this range
/// declares a local the code after the range cannot see.
#[cfg_attr(not(test), allow(dead_code))]
fn regs_written_in(code: &[u32], from: usize, to: usize, n: usize) -> Vec<bool> {
    let mut out = vec![false; n];
    let mut w = from;
    while w < to && w < code.len() {
        for r in insn_writes_regs(code, w) {
            if r < n {
                out[r] = true;
            }
        }
        w += if LuauOpcode::from_u8(insn_op(code[w])).has_aux() {
            2
        } else {
            1
        };
    }
    out
}

/// Is `r` a loop-control register of some numeric or generic `for` in this
/// proto (`A..A+2` of a FORNPREP/FORNLOOP/FORGPREP*/FORGLOOP)? Those hold the
/// iterator state, which the loop instruction reads every round: binding one
/// to a named local inside the body printed `local s = self.panes` and broke
/// the loop header (1 Nov 2026, condition_prefix test).
fn is_loop_control_reg(code: &[u32], r: usize) -> bool {
    let mut w = 0;
    while w < code.len() {
        let op = LuauOpcode::from_u8(insn_op(code[w]));
        if matches!(
            op,
            LuauOpcode::ForNPrep
                | LuauOpcode::ForNLoop
                | LuauOpcode::ForGPrep
                | LuauOpcode::ForGPrepINext
                | LuauOpcode::ForGPrepNext
                | LuauOpcode::ForGLoop
        ) {
            let a = insn_a(code[w]) as usize;
            if (a..a + 3).contains(&r) {
                return true;
            }
        }
        w += if op.has_aux() { 2 } else { 1 };
    }
    false
}

/// p9_w24: position-aware [`is_loop_control_reg`] for the flush before an
/// effect at `pc`. `r` is loop state only for a `for` whose prep-to-end span
/// holds `pc`, or that is still ahead with nothing writing `r` before its
/// prep. The whole-proto scan vetoed R19 at pc 1184 of PS99 1166
/// `updateBreakable` because a later, unrelated `FORGPREP_INEXT R17` owns
/// R17..R19: the parked `lastHealth - health` stayed lazy past its store.
/// `LUAU_NO_P9_W24_LOOPCTL_POS=1` restores the whole-proto scan.
fn is_loop_control_reg_at(code: &[u32], r: usize, pc: usize) -> bool {
    if std::env::var_os("LUAU_NO_P9_W24_LOOPCTL_POS").is_some() {
        return is_loop_control_reg(code, r);
    }
    let mut w = 0;
    while w < code.len() {
        let op = LuauOpcode::from_u8(insn_op(code[w]));
        if matches!(
            op,
            LuauOpcode::ForNPrep
                | LuauOpcode::ForGPrep
                | LuauOpcode::ForGPrepINext
                | LuauOpcode::ForGPrepNext
        ) && (insn_a(code[w]) as usize..insn_a(code[w]) as usize + 3).contains(&r)
        {
            let end = (w as i64 + insn_d(code[w]) as i64 + 1).max(w as i64) as usize + 2;
            if pc >= w {
                if pc <= end {
                    return true;
                }
            } else if !reg_written_in(code, pc + 1, w, r) {
                return true;
            }
        }
        w += if op.has_aux() { 2 } else { 1 };
    }
    false
}

/// Does some instruction in `[from, to)` write register `r`?
fn reg_written_in(code: &[u32], from: usize, to: usize, r: usize) -> bool {
    let mut w = from;
    while w < to && w < code.len() {
        if insn_writes_regs(code, w).contains(&r) {
            return true;
        }
        w += if LuauOpcode::from_u8(insn_op(code[w])).has_aux() {
            2
        } else {
            1
        };
    }
    false
}

/// Does the forward arm a conditional jump at `pc` skips (plus an else arm
/// reached by a JUMP at its end) hold a call or a store? A value parked
/// before such an arm and read after it must be bound BEFORE the branch:
/// bound inside the arm it became an arm-local the read after the `if` never
/// saw (`local max5 = now < self.LandAt` in the arm, re-read after it; SAE
/// PowerUpSystem buildItem, 1 Nov 2026).
fn branch_arm_has_effect(code: &[u32], pc: usize) -> bool {
    let op = LuauOpcode::from_u8(insn_op(code[pc]));
    let next = pc + if op.has_aux() { 2 } else { 1 };
    let target = pc as i64 + insn_d(code[pc]) as i64 + 1;
    if target <= next as i64 || target as usize > code.len() {
        return false;
    }
    let mut end = target as usize;
    if end > next {
        let last = end - 1;
        let lop = LuauOpcode::from_u8(insn_op(code[last]));
        if lop == LuauOpcode::Jump {
            let t2 = last as i64 + insn_d(code[last]) as i64 + 1;
            if t2 > end as i64 && (t2 as usize) <= code.len() {
                end = t2 as usize;
            }
        }
    }
    let mut w = next;
    while w < end {
        let o = LuauOpcode::from_u8(insn_op(code[w]));
        if matches!(
            o,
            LuauOpcode::Call
                | LuauOpcode::SetTable
                | LuauOpcode::SetTableKS
                | LuauOpcode::SetTableN
                | LuauOpcode::SetGlobal
                | LuauOpcode::SetUpval
        ) {
            return true;
        }
        w += if o.has_aux() { 2 } else { 1 };
    }
    false
}

/// Before an instruction overwrites a register that holds a named local `n`,
/// bind every OTHER live parked value that reads `n`. Left parked it was
/// emitted at its later use, after the write, and so read the NEW value:
/// `IDIVK R2 R3 60; MOVE R3 R2; JUMPXEQKN R2 1` printed
/// `max = max // 60; .. max // 60 == 1` (divides twice; StealAnEgg
/// TreadmillUtil formatDurationProductLabel, 1 Nov 2026).
#[allow(clippy::too_many_arguments)]
fn flush_parked_reads_of_overwritten_local(
    ctx: &mut DecompileContext,
    proto: &Proto,
    proto_index: usize,
    op: LuauOpcode,
    a: usize,
    pc: usize,
    range_start: usize,
    regs: &mut [RegVal],
    locals: &mut LocalTracker,
    stmts: &mut Vec<Stat>,
    wcache: &mut RegsWrittenCache,
) {
    if !(crate::analysis::bool_idiom::writes_reg_a(op) || op == LuauOpcode::Call) {
        return;
    }
    let Some(n) = locals.current_name(a).map(str::to_string) else {
        return;
    };
    if !matches!(regs.get(a), Some(RegVal::Expr(Expr::Name(m))) if *m == n) {
        return;
    }
    // A temp holding an upvalue (GETUPVAL R2 U0 -> `tbl`) is not the
    // upvalue: overwriting the temp leaves `tbl` untouched, so reads of it
    // are not stale (1 Nov 2026, channelFor `local v1 = tbl[arg1]` twice).
    if super::upvalue_names(ctx, proto, proto_index).contains(&n) {
        return;
    }
    // The register must be the local's own home: a temp that holds a copy of
    // `Offset2` (another register still bound to the same name) or was never
    // declared is not the local, and overwriting it leaves the local intact
    // (1 Nov 2026, dispatch_tail `Transparency = Color.Transparency` in the
    // wrong arm).
    if !(locals.declared.contains(&a) || locals.is_param(a))
        || (0..regs.len()).any(|x| x != a && locals.current_name(x) == Some(n.as_str()))
    {
        return;
    }
    // Only an update that reads the old value (`max = max // 60`) is printed
    // as a reassignment of the same name. A fresh value in a reused register
    // (`table.clone` into Preferred's slot) gets a name of its own, so the
    // old name keeps its value and nothing is stale (1 Nov 2026, BloxFruits
    // Modification: 18 pending tables split into field stores).
    let new_value_reads_old = (0..regs.len()).any(|r| {
        insn_reads_reg(&proto.code, pc, r)
            && (r == a || matches!(regs.get(r), Some(RegVal::Expr(e)) if super::expr_references_name(e, &n)))
    });
    // classify_write always reassigns a parameter and a generic `vN` name
    // (Spr luvToRgb: `v54 = v67 / ...` while R4 still held `v54` as Y).
    let will_reassign =
        locals.is_param(a) || !super::naming::is_semantic_local_name(&n) || new_value_reads_old;
    if !will_reassign && std::env::var_os("LUAU_STALE_ANY_WRITE").is_none() {
        return;
    }
    let code = &proto.code;
    let next = pc + if op.has_aux() { 2 } else { 1 };
    debug_assert_eq!(wcache.from, range_start);
    let written_here = wcache.written(code, pc, regs.len());
    for r in 0..regs.len() {
        if r == a || (op == LuauOpcode::Call && r > a) || !written_here[r] {
            continue;
        }
        let er = match regs.get(r) {
            // A bare copy of the overwritten local (`MOVE R4 R5` -> `v54`) is
            // the most direct stale read of all (Spr luvToRgb: Y and X both
            // printed as `v54`).
            Some(RegVal::Expr(e)) if !matches!(e, Expr::Name(m) if *m != n) => e,
            _ => continue,
        };
        // Borrowed until it is known to be bound (see the same note in
        // `flush_parked_reads_before_effect`).
        if !super::expr_references_name(er, &n)
            || reg_dead_from(code, next, r)
            || is_loop_control_reg(code, r)
        {
            continue;
        }
        let e = er.clone();
        if std::env::var_os("LUAU_FLUSH_TRACE").is_some() {
            eprintln!("STALEFLUSH pc={pc} op={op:?} a={a} n={n} r={r} e={e:?}");
        }
        let new_name = ctx.reg_name(proto, r as u8, pc);
        let (kind, name) = locals.classify_write(r, &new_name);
        match kind {
            WriteKind::FirstDecl | WriteKind::Shadow => {
                stmts.push(Stat::Local {
                    names: vec![name.clone()],
                    values: vec![e],
                });
            }
            WriteKind::Reassign => {
                stmts.push(Stat::Assign {
                    targets: vec![Expr::Name(name.clone())],
                    values: vec![e],
                });
            }
        }
        regs[r] = RegVal::Expr(Expr::Name(name));
    }
}

pub(super) fn reg_dead_from(code: &[u32], from: usize, reg: usize) -> bool {
    !reg_live_after_ex(code, from, reg, 0, 0, true)
}

/// Is `reg` unread from `from` to the END of the function, by position as well
/// as by flow? A flow walk alone misses reads that only another edge into the
/// code below reaches (an arm jumping past a merge block that just returns).
pub(super) fn reg_unread_from_to_end(code: &[u32], from: usize, reg: usize) -> bool {
    let mut pc = from;
    while pc < code.len() {
        if !reg_dead_from(code, pc, reg) {
            return false;
        }
        let op = LuauOpcode::from_u8(insn_op(code[pc]));
        pc += if op.has_aux() { 2 } else { 1 };
    }
    true
}

/// Is `reg` possibly read at or after `from` before something overwrites it?
///
/// Walks the control-flow graph from `from` (both successors of every
/// conditional branch), deliberately conservative: any mention of `reg` that is
/// not a plain whole-register definition counts as a read (a CALL/RETURN window
/// counts), so the answer errs towards "live". Used to keep a fresh local that
/// would be scoped to an arm or loop body from replacing a value that is
/// consumed after it.
fn reg_live_after(code: &[u32], from: usize, reg: usize, start: usize, end: usize) -> bool {
    reg_live_after_ex(code, from, reg, start, end, false)
}

/// `reg_live_after` with an optional operand-exact mode: when `exact` is set the
/// FASTCALL builtin id (A) and the GETTABLEKS/NAMECALL slot hint (C) are not
/// counted as register reads, and FASTCALL1/2/3 read only their real operands.
fn reg_live_after_ex(
    code: &[u32],
    from: usize,
    reg: usize,
    start: usize,
    end: usize,
    exact: bool,
) -> bool {
    let mut visited = vec![false; code.len()];
    let mut work = vec![from];
    while let Some(start) = work.pop() {
        let mut i = start;
        while i < code.len() && !visited[i] {
            visited[i] = true;
            let insn = code[i];
            let op = LuauOpcode::from_u8(insn_op(insn));
            let step = if op.has_aux() { 2 } else { 1 };
            let (a, b, c) = (
                insn_a(insn) as usize,
                insn_b(insn) as usize,
                insn_c(insn) as usize,
            );
            let pure_def_by_a = matches!(
                op,
                LuauOpcode::LoadNil
                    | LuauOpcode::LoadB
                    | LuauOpcode::LoadN
                    | LuauOpcode::LoadK
                    | LuauOpcode::GetUpval
                    | LuauOpcode::GetGlobal
                    | LuauOpcode::GetImport
                    | LuauOpcode::NewClosure
                    | LuauOpcode::NewTable
                    | LuauOpcode::DupTable
            );
            if a == reg && pure_def_by_a {
                break;
            }
            if op_writes_a(op) && a == reg && b != reg && c != reg && op != LuauOpcode::Call {
                break;
            }
            // NAMECALL also defines A+1 (the self copy) from B.
            if exact && op == LuauOpcode::NameCall && a + 1 == reg && b != reg {
                break;
            }
            let in_range = i >= start && i < end;
            match op {
                LuauOpcode::FastCall
                | LuauOpcode::FastCall1
                | LuauOpcode::FastCall2
                | LuauOpcode::FastCall2K
                | LuauOpcode::FastCall3
                    if exact =>
                {
                    let aux = code.get(i + 1).copied().unwrap_or(0) as usize;
                    let reads = match op {
                        LuauOpcode::FastCall => false,
                        LuauOpcode::FastCall1 | LuauOpcode::FastCall2K => b == reg,
                        LuauOpcode::FastCall2 => b == reg || (aux & 0xff) == reg,
                        _ => b == reg || (aux & 0xff) == reg || ((aux >> 8) & 0xff) == reg,
                    };
                    if !in_range && reads {
                        return true;
                    }
                }
                LuauOpcode::SetTableKS if exact => {
                    // C is the slot hint, not a register.
                    if !in_range && (a == reg || b == reg) {
                        return true;
                    }
                }
                LuauOpcode::GetTableKS | LuauOpcode::NameCall if exact => {
                    if !in_range && b == reg {
                        return true;
                    }
                }
                // B/C of these are an upvalue index or an immediate, never a
                // register: counting them as reads made a dead scratch register
                // look live whenever it shared a number with an upvalue slot.
                LuauOpcode::GetUpval
                | LuauOpcode::LoadN
                | LuauOpcode::LoadK
                | LuauOpcode::LoadB
                | LuauOpcode::LoadNil
                | LuauOpcode::GetImport
                    if exact => {}
                // p11_w27: NEWCLOSURE's B is a child-proto index and DUPCLOSURE's
                // D a constant index; neither names a register. `NEWCLOSURE R12
                // P6` made R6 look live after an arm, which vetoed the dead-park
                // clear and left a dead `local inputs5` aliasing every arm write
                // (PS99 svc_17_00180 openQuickPanel: `inputs5("TextLabel")`, the
                // Instance.new result dropped).
                LuauOpcode::NewClosure | LuauOpcode::DupClosure
                    if exact && p11_w27_closure_liveness_enabled() => {}
                // SETLIST reads the table (A) and the value window B..B+C-2
                // (C == 0: up to the stack top); CONCAT reads B..=C.
                LuauOpcode::SetList if exact => {
                    if !in_range && (a == reg || (reg >= b && (c == 0 || reg + 1 < b + c))) {
                        return true;
                    }
                }
                // Loop prep/step ops read the three consecutive control registers.
                LuauOpcode::ForNPrep
                | LuauOpcode::ForNLoop
                | LuauOpcode::ForGPrep
                | LuauOpcode::ForGPrepINext
                | LuauOpcode::ForGPrepNext
                | LuauOpcode::ForGLoop
                    if exact =>
                {
                    // A..A+2 (limit/step/index, or generator/state/control).
                    // A+3 is not read: for FORGLOOP it is the first loop
                    // variable it WRITES. Counting it kept a dead body temp
                    // live (`local status = arg1[i].status`, 1 Nov 2026).
                    let top = if std::env::var_os("LUAU_OLD_LOOP_LIVENESS").is_some() {
                        a + 3
                    } else {
                        a + 2
                    };
                    if !in_range && reg >= a && reg <= top {
                        return true;
                    }
                }
                LuauOpcode::Concat if exact => {
                    if !in_range && (reg >= b && reg <= c) {
                        return true;
                    }
                }
                LuauOpcode::SetUpval if exact => {
                    if !in_range && a == reg {
                        return true;
                    }
                }
                LuauOpcode::Call => {
                    // Reads the function (A) and its arguments A+1..A+B-1; B == 0
                    // means every register above A up to the stack top.
                    if !in_range && reg >= a && (b == 0 || reg < a + b) {
                        return true;
                    }
                }
                LuauOpcode::Return => {
                    // Returns A..A+B-2; B == 0 means up to the stack top.
                    if !in_range && reg >= a && (b == 0 || (b >= 2 && reg < a + b - 1)) {
                        return true;
                    }
                }
                _ => {
                    if !in_range && (a == reg || b == reg || c == reg) {
                        return true;
                    }
                    // The compare-and-jump family keeps its second operand
                    // register in the AUX word.
                    if exact
                        && !in_range
                        && matches!(
                            op,
                            LuauOpcode::JumpIfEq
                                | LuauOpcode::JumpIfLE
                                | LuauOpcode::JumpIfLT
                                | LuauOpcode::JumpIfNotEq
                                | LuauOpcode::JumpIfNotLE
                                | LuauOpcode::JumpIfNotLT
                        )
                        && (code.get(i + 1).copied().unwrap_or(0) as usize & 0xff) == reg
                    {
                        return true;
                    }
                }
            }
            if op == LuauOpcode::Return {
                break;
            }
            if is_control_flow_op(op) {
                let target = match op {
                    LuauOpcode::JumpX => i as i64 + insn_e(insn) as i64 + 1,
                    _ => i as i64 + insn_d(insn) as i64 + 1,
                };
                if target >= 0 && (target as usize) < code.len() {
                    work.push(target as usize);
                }
                if matches!(
                    op,
                    LuauOpcode::Jump | LuauOpcode::JumpBack | LuauOpcode::JumpX
                ) {
                    break;
                }
            }
            i += step;
        }
    }
    false
}

/// True when the GETUPVAL at `loaded_at` is on the straight-line path to `pc`:
/// no forward unconditional JUMP between them skips over `pc`. A JUMP that
/// does means `pc` sits in a sibling arm that the load never ran in.
fn alias_reaches(code: &[u32], loaded_at: usize, pc: usize) -> bool {
    let mut i = loaded_at;
    while i < pc && i < code.len() {
        let op = LuauOpcode::from_u8(insn_op(code[i]));
        let target = match op {
            LuauOpcode::Jump => i as i64 + insn_d(code[i]) as i64 + 1,
            LuauOpcode::JumpX => i as i64 + insn_e(code[i]) as i64 + 1,
            _ => 0,
        };
        if target > pc as i64 {
            return false;
        }
        i += if op.has_aux() { 2 } else { 1 };
    }
    true
}

/// True when the first instruction after `pc` that reads `reg` writes a
/// PARAMETER register (other than `reg`). Branch-arm writes to parameters are
/// a known-fragile lifter path (the consumer's write can be lost at the join),
/// so a retired temporary feeding one would surface as a discarded arm local.
fn consumer_writes_param(code: &[u32], pc: usize, reg: usize, num_params: usize) -> bool {
    let first = LuauOpcode::from_u8(insn_op(code[pc]));
    let mut i = pc + if first.has_aux() { 2 } else { 1 };
    while i < code.len() {
        let insn = code[i];
        let op = LuauOpcode::from_u8(insn_op(insn));
        let (a, b, c) = (
            insn_a(insn) as usize,
            insn_b(insn) as usize,
            insn_c(insn) as usize,
        );
        let c_is_reg = matches!(
            op,
            LuauOpcode::Add
                | LuauOpcode::Sub
                | LuauOpcode::Mul
                | LuauOpcode::Div
                | LuauOpcode::Mod
                | LuauOpcode::Pow
                | LuauOpcode::And
                | LuauOpcode::Or
                | LuauOpcode::GetTable
                | LuauOpcode::Concat
        );
        let reads = op_writes_a(op) && (b == reg || (c_is_reg && c == reg));
        if reads {
            return a != reg && a < num_params;
        }
        if op_writes_a(op) && a == reg {
            return false;
        }
        i += if op.has_aux() { 2 } else { 1 };
    }
    false
}

/// A generic-for whose FORGPREP sits at `pc` and whose whole extent (back edge
/// and its AUX word) lies inside the flat span ending at `end`, structured on
/// the spot. Only reached when no handed-in region claimed the pair.
fn unclaimed_generic_for_region(
    proto: &crate::parser::types::Proto,
    pc: usize,
    end: usize,
) -> Option<crate::analysis::structuring::Region> {
    use crate::analysis::structuring::{structure_numeric_for_body, Region};
    let code = &proto.code;
    let target = pc as i64 + insn_d(*code.get(pc)?) as i64 + 1;
    if target <= pc as i64 {
        return None;
    }
    let loop_pc = target as usize;
    let loop_op = LuauOpcode::from_u8(insn_op(*code.get(loop_pc)?));
    let is_inext_loop = loop_op == LuauOpcode::Deprecated61;
    if loop_op != LuauOpcode::ForGLoop && !is_inext_loop {
        return None;
    }
    if loop_pc + if is_inext_loop { 1 } else { 2 } > end {
        return None;
    }
    let cfg = crate::analysis::cfg::ControlFlowGraph::build(proto);
    let headers: std::collections::BTreeSet<usize> =
        cfg.find_loops().iter().map(|l| l.header).collect();
    let body = structure_numeric_for_body(code, pc + 1, loop_pc, &cfg, &headers);
    Some(Region::GenericFor {
        prep_pc: pc,
        loop_pc,
        body_start: pc + 1,
        body_end: loop_pc,
        body,
    })
}

/// A numeric for whose FORNPREP sits at `pc` and whose FORNLOOP lies inside
/// the flat span ending at `end`, structured on the spot. Only reached when no
/// handed-in region claimed the pair.
fn unclaimed_numeric_for_region(
    proto: &crate::parser::types::Proto,
    pc: usize,
    end: usize,
) -> Option<crate::analysis::structuring::Region> {
    use crate::analysis::structuring::{structure_numeric_for_body, Region};
    let code = &proto.code;
    let loop_pc = crate::analysis::structuring::fornprep_loop_pc(code, pc)?;
    if loop_pc + 1 > end {
        return None;
    }
    let cfg = crate::analysis::cfg::ControlFlowGraph::build(proto);
    let headers: std::collections::BTreeSet<usize> =
        cfg.find_loops().iter().map(|l| l.header).collect();
    let body = structure_numeric_for_body(code, pc + 1, loop_pc, &cfg, &headers);
    Some(Region::NumericFor {
        prep_pc: pc,
        loop_pc,
        body_start: pc + 1,
        body_end: loop_pc,
        body,
    })
}

/// The structured for-region whose prep sits at `pc` and whose back edge lies
/// inside the flat span ending at `end`, if the caller registered one.
fn flat_for_region_at(
    ctx: &DecompileContext,
    pc: usize,
    end: usize,
) -> Option<crate::analysis::structuring::Region> {
    use crate::analysis::structuring::Region;
    ctx.flat_for_regions
        .iter()
        .find(|r| match r {
            Region::NumericFor {
                prep_pc, loop_pc, ..
            }
            | Region::GenericFor {
                prep_pc, loop_pc, ..
            } => *prep_pc == pc && *loop_pc < end,
            _ => false,
        })
        .cloned()
}
