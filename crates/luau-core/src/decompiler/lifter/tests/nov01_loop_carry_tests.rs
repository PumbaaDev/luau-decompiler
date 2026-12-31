// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 PumbaaDev - https://github.com/PumbaaDev/luau-decompiler

//! Loop-carried values and `or` guards (1 Nov 2026, Cmdr BeginInput family).
//! Fixtures are compiled with luau-compile v6 `-O2` from the source quoted on
//! each test.

const ORGUARD_VALUE: &[u8] = include_bytes!("fixtures/orguard_value_write_loop_and_top.luac");
const PARAM_ACC_CALL: &[u8] = include_bytes!("fixtures/param_accumulator_call_in_loop.luac");
const PARAM_ACC_FORMS: &[u8] = include_bytes!("fixtures/param_accumulator_generic_for_while.luac");
const FOLDED_FORNPREP: &[u8] =
    include_bytes!("fixtures/folded_fornprep_loop_in_returning_arm.luac");

fn dec(b: &[u8]) -> String {
    crate::decompile(b).expect("fixture decompiles")
}

/// Squash whitespace so the asserts read as Luau.
fn flat(s: &str) -> String {
    s.split_whitespace().collect::<Vec<_>>().join(" ")
}

/// ```lua
/// local function g(s, last)
///   if s:find(" ") or s == "" then s = ("%q"):format(s) end
///   return ("%s %s"):format(last, s)
/// end
/// ```
/// The or-guard matcher declines a body that carries a value to the join, and
/// the general fallback took link 2 as the then-arm: the guard vanished and
/// the format ran unconditionally.
#[test]
fn or_guard_whose_body_rewrites_a_param_keeps_its_guard() {
    let out = dec(ORGUARD_VALUE);
    let f = flat(&out);
    assert!(
        f.contains(r#"if self:find(" ") or self == "" then local formatted3 = ("%q"):format(self) self = formatted3 end return ("%s %s"):format(arg2, self)"#),
        "top-level or-guard lost:\n{out}"
    );
}

/// ```lua
/// for i = 1, #args do
///   local s = args[i].Prefix .. table.concat(args[i].Raw, ",")
///   if s:find(" ") or s == "" then s = ("%q"):format(s) end
///   last = ("%s %s"):format(last, s)
///   if args[i] == arg then break end
/// end
/// return last
/// ```
/// In a loop body the flat walker read link 2's jump past the arm as `break`.
#[test]
fn or_guard_in_loop_body_is_an_if_not_a_break() {
    let out = dec(ORGUARD_VALUE);
    let f = flat(&out);
    assert!(
        // Names shifted by one (1 Nov 2026): `args[i]` (R6, read once at pc 4)
        // is now bound before the table.concat CALL at pc 12, because it is
        // read again at the loop's last compare. Same guard, same arm.
        f.contains(r#"if Prefix3 or Prefix2 == "" then local formatted = ("%q"):format(Prefix2) Prefix2 = formatted end"#),
        "in-loop or-guard lost:\n{out}"
    );
    assert!(
        !f.contains(r#"if Prefix ~= "" then break"#),
        "or link read as break:\n{out}"
    );
}

/// ```lua
/// for i = 1, #args do last = ("%s %s"):format(last, args[i]) end
/// return last
/// ```
/// A parameter already holds its name, so it was never pinned as loop-carried
/// and `MOVE R1 R5` only aliased it: the loop dropped the update and the
/// return read the body's `local formatted` out of scope.
#[test]
fn param_accumulator_built_from_a_call_is_reassigned_in_the_loop() {
    let out = dec(PARAM_ACC_CALL);
    let f = flat(&out);
    assert!(
        f.contains(r#"for i = 1, #arg1 do local formatted = ("%s %s"):format(arg2, arg1[i]) arg2 = formatted end return arg2"#),
        "numeric-for param accumulator lost:\n{out}"
    );
    assert!(
        !f.contains("return formatted"),
        "return reads an out-of-scope local:\n{out}"
    );
}

/// ```lua
/// for _, v in ipairs(t) do last = tostring(last, v) end
/// return last
/// -- and: local acc = t.x; for _, v in pairs(t) do acc = acc:merge(v) end
/// ```
#[test]
fn param_and_local_accumulators_survive_generic_for() {
    let out = dec(PARAM_ACC_FORMS);
    let f = flat(&out);
    assert!(
        f.contains("for k, v in ipairs(arg1) do local result4 = tostring(arg2, v) arg2 = result4 end return arg2"),
        "generic-for param accumulator lost:\n{out}"
    );
    assert!(
        f.contains("for k, v in pairs(self) do local merge = x:merge(v) x = merge end return x"),
        "generic-for local accumulator lost:\n{out}"
    );
}

/// ```lua
/// local text
/// if cmd then
///   text = cmd.Alias
///   for i = 1, #args do ... if a == arg then break end end
/// else
///   text = sel[2]
/// end
/// return text
/// ```
/// The compiler threads FORNPREP's skip past the jump that ends the arm (here
/// since turned into a RETURN copy), so `prep + D` no longer names the
/// FORNLOOP and the loop was flattened into one iteration with `args[1]`.
#[test]
fn numeric_for_with_a_jump_folded_skip_is_still_a_loop() {
    let out = dec(FOLDED_FORNPREP);
    let f = flat(&out);
    assert!(f.contains("for i = 1, #arg2 do"), "loop flattened:\n{out}");
    assert!(!f.contains("arg2[1]"), "first iteration peeled:\n{out}");
    assert!(
        f.contains("if arg2[i] == arg3 then break end end return Alias else Alias = arg4[2] end"),
        "break or arms lost:\n{out}"
    );
}

const ALIAS_LOOP_VAR: &[u8] = include_bytes!("fixtures/alias_copy_seed_loop_var.luac");
const ALIAS_PARAM_LOOP: &[u8] = include_bytes!("fixtures/alias_copy_seed_param_in_loop.luac");
const ALIAS_OR_LOOP: &[u8] = include_bytes!("fixtures/alias_copy_seed_or_compound_in_loop.luac");
const ICE_SKATING: &[u8] = include_bytes!("fixtures/nov01_iceskating_update_enter_exit.luac");
const SKYJUMP: &[u8] = include_bytes!("fixtures/combine7r_skyjump.luac");

/// ```lua
/// for i = 1, #t do
///   local o = i
///   if t[i].status == "A" then o = i + 1000 end
///   r.LayoutOrder = o
/// end
/// ```
/// `MOVE R6 R4` only aliased R6 to the live loop variable, so the arm write
/// became an arm-local and the store read `i` (bug since the Sep controls).
#[test]
fn copy_of_the_loop_variable_overwritten_in_an_if_keeps_its_own_local() {
    let f = flat(&dec(ALIAS_LOOP_VAR));
    assert!(
        f.contains(r#"local LayoutOrder = i if arg1[i].status == "A" then LayoutOrder = i + 1000 end arg2.LayoutOrder = LayoutOrder"#),
        "loop-var copy lost:\n{f}"
    );
}

/// Same with a parameter copied inside the loop (`local o = k`).
#[test]
fn copy_of_a_param_inside_a_loop_overwritten_in_an_if_keeps_its_own_local() {
    let f = flat(&dec(ALIAS_PARAM_LOOP));
    assert!(
        f.contains(r#"local LayoutOrder = arg3 if arg1[i].s == "A" then LayoutOrder = arg3 + 1000 end arg2.LayoutOrder = LayoutOrder"#),
        "param copy lost:\n{f}"
    );
}

/// The `or` form (`if s == "A" or s == "B" then o = i + 1000 end`), which goes
/// through the compound-if path with an empty else.
#[test]
fn copy_overwritten_under_an_or_guard_in_a_loop_keeps_its_own_local() {
    let f = flat(&dec(ALIAS_OR_LOOP));
    assert!(
        f.contains(r#"local LayoutOrder = i if arg1[i].status == "A" or arg1[i].status == "B" then LayoutOrder = i + 1000 end arg2.LayoutOrder = LayoutOrder"#),
        "or-guarded copy lost:\n{f}"
    );
}

/// AdoptMe IceSkatingClient `update_enter_exit`: a ternary inside plain
/// one-armed `if`s (arms that fall into their targets) must still be cut out
/// as a value join. Keeping it flat because an outer test was "open past" it
/// dropped ~90 lines, including the enter/exit dispatch.
#[test]
fn ternary_inside_fall_through_ifs_keeps_the_enter_exit_dispatch() {
    let out = dec(ICE_SKATING);
    assert!(
        out.contains("enter_ice_skates(arg1)"),
        "enter dispatch lost:\n{out}"
    );
    assert!(
        out.contains("tbl2.exited_at = entered_at"),
        "exit bookkeeping lost:\n{out}"
    );
}

/// Skyjump: the `Shiftlock` if/else around a ternary 30 instructions into the
/// arm stays an if/else (the arm's own test still counts there), while the
/// short `v18 and "R" or "L"` at an arm head no longer keeps the elseif chain
/// flat.
#[test]
fn skyjump_keeps_the_shiftlock_if_else_and_the_animation_chain() {
    let out = dec(SKYJUMP);
    assert!(
        // p5_w10: `local Shiftlock = Global.Shiftlock; if Shiftlock then` folds
        out.contains("if Shiftlock then") || out.contains("if Global.Shiftlock then"),
        "Shiftlock if/else lost:\n{out}"
    );
    assert!(
        !out.contains("if not Shiftlock then\n"),
        "Shiftlock read as a break guard:\n{out}"
    );
    assert!(
        out.contains("import5 = \"KitsuneSkyJump\""),
        "Kitsune arm lost:\n{out}"
    );
    assert!(
        out.contains("import5 = \"DBSkyJump\""),
        "DB arm lost:\n{out}"
    );
}

const DEAD_PARK: &[u8] = include_bytes!("fixtures/premat_dead_park_or_chain_ternary.luac");
const CALL_PREFIX: &[u8] = include_bytes!("fixtures/split_call_prefix_loop_arm.luac");
const RETURN_ARM_IFELSE: &[u8] = include_bytes!("fixtures/return_arm_if_else_guards.luac");

/// ```lua
/// if a == nil or b == nil or b.id ~= a.id then
///   self:x(false)
///   self:_toggle(b and b.sender ~= LP and b.recipient ~= LP)
///   if b then self:y() end
/// end
/// self:z(b)
/// ```
/// The last link parks `b.id` in a register every arm and the continuation
/// overwrite before reading. Materialising it put `local id = arg3.id` above
/// the nil guard: a crash when `b` is nil (AdoptMe TradeApp).
#[test]
fn dead_parked_link_value_is_not_hoisted_above_its_guard() {
    let out = dec(DEAD_PARK);
    let f = flat(&out);
    assert!(
        !f.contains("local id = arg3.id"),
        "field read hoisted above its nil guard:\n{out}"
    );
    assert!(
        f.contains("if arg2 == nil or arg3 == nil or arg3.id ~= arg2.id then self:x(false)"),
        "or-guard lost:\n{out}"
    );
}

/// Same guard with a `for` in the arm: the run structurer's old split lifted
/// the `_toggle` call's block twice (AdoptMe TradeApp `_toggle_spectate`).
#[test]
fn condition_prefix_holding_a_call_is_lifted_once() {
    let out = dec(CALL_PREFIX);
    assert_eq!(
        out.matches("self:_toggle(").count(),
        1,
        "call duplicated:\n{out}"
    );
    assert!(
        flat(&out)
            .contains("for recipient, LocalPlayer3 in self.panes do LocalPlayer3:reset() end"),
        "loop lost:\n{out}"
    );
}

/// ```lua
/// if arg1 == arg5 then <guards>; item = inv:add_item(..)
/// else <guards incl. `if eq == nil or inv == nil then return end`>; item = inv:add_item(v3) end
/// if item then eq:equip(item) end
/// ```
/// Guards inside the else arm were cut out of the open if/else: the else arm's
/// guards ran a second time after the `end` (a duplicated call), or with that
/// refused, the then-arm's exit jump was dropped and the else arm ran after it
/// (AdoptMe IceCream2025 Furniture server_use).
#[test]
fn if_else_with_returning_arms_keeps_its_else() {
    let out = dec(RETURN_ARM_IFELSE);
    let f = flat(&out);
    assert!(
        f.contains("pay = food else local Parent3 = Parent(\"P2P\")"),
        "else arm lost:\n{out}"
    );
    assert!(
        f.contains("if get_store7 == nil or get_store4 == nil then return end"),
        "or-return guard mangled:\n{out}"
    );
    assert_eq!(
        out.matches(".dialog(").count(),
        1,
        "dialog call duplicated:\n{out}"
    );
    assert!(
        f.contains("pay = pay3 end if pay then get_store7:equip(pay) end"),
        "merge tail lost:\n{out}"
    );
}

const CONCAT_VARARGS: &[u8] = include_bytes!("fixtures/concat_varargs_else_arm.luac");

/// ```lua
/// local a = ...
/// local out = ""
/// if typeof(a) == "table" then
///   if a.Style ~= nil or a.style ~= nil then
///     local s = "(" for k, v in pairs(a) do s ..= tostring(k) end out ..= s
///   end
/// else out ..= a end
/// print(out)
/// ```
/// `a` lives in R0 as `...` (`GETVARARGS R0 1`, one value). The concat guard
/// dropped a `...` operand, so the else arm became `out = out` and printed as
/// `else end`.
#[test]
fn concat_with_a_single_vararg_value_keeps_the_operand() {
    let out = dec(CONCAT_VARARGS);
    let f = flat(&out);
    // The else arm's `CONCAT R1 R2..R3` (pc 39) writes R1 (the accumulator
    // `result`), so the faithful store-back is `result = style` after the
    // concat (B0.121/ARMREBOUND store-back); the `...` operand is kept too.
    assert!(
        f.contains("else style ..= (...) result = style end print(style)"),
        "else arm concat or store-back lost:\n{out}"
    );
}
