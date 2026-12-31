// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 PumbaaDev - https://github.com/PumbaaDev/luau-decompiler

//! Three REAL game scripts from the v12 oracle (reference decompiler's reconstruction of
//! each is the ground truth quoted in the comments). Each one exercises a
//! distinct way an out-of-range conditional jump used to be lost or mangled:
//!
//! * `strCommas`: `#s % 3 == 0 and X or Y` - the jump to the terminal `RETURN`
//!   was dropped, so the function always returned `Y` (S2 terminal-return).
//! * `Heartbeat` loop (b928db02): `not a or b ~= c` whose first link targets the
//!   `RETURN` gap; joining the span dropped the loop body's `Run()` call.
//! * `UpdateButtonVisuals` closure: a `return` guard inside a `while` body sits
//!   in a pc gap of the loop's block list, so its jump left the lifted run and
//!   became `if USE_COOLDOWN then continue end` (swapped, wrong keyword).

const STRCOMMAS: &[u8] = include_bytes!("fixtures/oor_real_strcommas.luac");
const GAPINTO: &[u8] = include_bytes!("fixtures/oor_real_gap_into.luac");
const LOOPGUARD: &[u8] = include_bytes!("fixtures/oor_real_loopguard.luac");

fn norm(s: &str) -> String {
    s.lines()
        .map(|l| l.trim_end())
        .collect::<Vec<_>>()
        .join("\n")
}

fn decompiled(bytes: &[u8]) -> String {
    let owned = bytes.to_vec();
    std::thread::Builder::new()
        .stack_size(16 * 1024 * 1024)
        .spawn(move || norm(&crate::decompile(&owned).expect("fixture decompiles")))
        .expect("spawn 16 MiB test thread")
        .join()
        .expect("decompile thread panicked")
}

fn assert_has(out: &str, want: &str) {
    let want = norm(want);
    assert!(
        out.contains(&want),
        "missing:\n{want}\n--- in output ---\n{out}"
    );
}

#[test]
fn str_commas_keeps_the_and_or_guard_return() {
    // reference decompiler: return #p1 % 3 == 0 and <X> or <Y>
    // Since 16 Dec 2026 the output IS the reference decompiler form (the S2 if-guard
    // `if c then local sub = X if sub then return sub end end return Y` it
    // replaced was equivalent but not the source), so pin the exact line: both
    // the X and the Y path survive and the terminal RETURN stays conditional.
    let out = decompiled(STRCOMMAS);
    assert_has(
        &out,
        "local function strCommas(self)
    return #self % 3 == 0 and self:reverse():gsub(\"(%d%d%d)\", \"%1,\"):reverse():sub(2) or self:reverse():gsub(\"(%d%d%d)\", \"%1,\"):reverse()
end",
    );
}

#[test]
fn while_body_return_guard_is_a_return_not_a_continue() {
    // reference decompiler: while u2 do task.wait(1); if not u2 then return end; ... end
    let out = decompiled(LOOPGUARD);
    assert_has(
        &out,
        "            while USE_COOLDOWN do
                task.wait(1)
                if not USE_COOLDOWN then
                    return
                end",
    );
}

#[test]
fn loop_body_keeps_its_call_when_a_chain_targets_the_return_gap() {
    let out = decompiled(GAPINTO);
    assert!(
        out.contains("tbl.Run()"),
        "loop body call dropped:
{out}"
    );
}

const VALUE_CHAIN: &[u8] = include_bytes!("fixtures/oor_real_value_chain.luac");

#[test]
fn and_chain_value_register_is_not_aliased_to_the_range_end() {
    // IceSkating: `local trail = a and a:FindFirstChild("FL1") and ...` leaves the
    // chain's value in one register; the inner JUMPIFNOT targets the join past
    // the then-arm's end-skip JUMP. Treating that as a jump to the range end
    // dropped the value, so the local was declared and never assigned.
    let out = decompiled(VALUE_CHAIN);
    let from = out.find("local Trail2\n").expect("Trail2 declared");
    let to = from + out[from..].find("local Trail5").expect("Trail5 declared");
    let region = &out[from..to];
    assert!(
        region.contains("Trail2 ="),
        "Trail2 never assigned:\n{region}"
    );
}

const ARM_VALUE: &[u8] = include_bytes!("fixtures/oor_real_arm_value.luac");

#[test]
fn arm_value_read_after_an_outside_join_is_not_bound_to_a_throwaway_local() {
    // CogsPerRound.Description: `if Op == "Add" then if Value < 0 then Op ..= "-" else
    // Op ..= "+" end elseif ..`. The inner arms jump straight to the OUTER end, past
    // the lifted range, where `Op ..= " Cogs Per Round"` reads Op. Re-aiming that
    // jump at the range end bound the arms' writes to a fresh `sel3` that nothing
    // read, so the Add path never set Op.
    let out = decompiled(ARM_VALUE);
    assert!(
        !out.contains("= sel3"),
        "arm result bound to a throwaway local:\n{out}"
    );
    // Name-agnostic (the scratch copy of Op may be called Op2 or Value2).
    // `Value` itself is R2 = GETTABLEKS self.Value, never written again. The
    // `local Value` the old controls printed came from treating FASTCALL1's A
    // operand (builtin id 2 = LBF_MATH_ABS, not a register) as a write of R2;
    // without that fake write R2 is a parked field read and inlines as
    // `self.Value`, the same as R5 `self.FromUpgrade` already does here.
    // Either spelling is the bytecode's value (1 Nov 2026).
    assert!(
        out.contains("Op = (")
            && (out.contains(" .. \"-\") .. math.abs(Value)")
                || out.contains(" .. \"-\") .. math.abs(self.Value)")),
        "Add arm no longer writes Op:\n{out}"
    );
}

#[test]
fn inner_if_else_whose_arms_jump_to_the_outer_join_keeps_its_else() {
    // CogsPerRound.Description pc 8 `JUMPIFNOTLT Value 0 -> 19`; the then-arm
    // ends `18 JUMP -> 32` and the else arm `23 JUMP -> 32`, both the OUTER
    // join. Op (R3, `LOADK ""` at pc 2) is a declared variable, so the else
    // alias is safe; refusing it as a value chain ran BOTH arms in sequence.
    let out = decompiled(ARM_VALUE);
    let flat: String = out.split_whitespace().collect::<Vec<_>>().join(" ");
    assert!(
        flat.contains("math.abs(self.Value) else Op = (Op .. \"+\")")
            || flat.contains("math.abs(Value) else Op = (Op .. \"+\")"),
        "inner else lost:
{out}"
    );
}
const LOOP_GAP_ORPHAN: &[u8] = include_bytes!("fixtures/oor_real_loop_gap_orphan.luac");

#[test]
fn loop_gap_join_does_not_write_an_orphan_name_that_becomes_a_global() {
    // Brookhaven CountdownTimer: joining a loop body across its early-exit gap
    // wrote `Position = 0` (and friends) inside a task.spawn closure with no
    // `local` in that body. A sibling function declares `local Position`, so the
    // chunk-level hoist refuses and every one of those writes became a GLOBAL
    // write. The hazard fallback must keep the gap-join-free lift here.
    let out = decompiled(LOOP_GAP_ORPHAN);
    for line in out.lines().map(str::trim) {
        assert!(
            line != "Position = 0",
            "orphan write that becomes a global:\n{out}"
        );
    }
}

const BILLBOARD_SLIDER: &[u8] = include_bytes!("fixtures/v14_props_billboard_slider.luac");
const ITEMS_CONTAINER: &[u8] = include_bytes!("fixtures/v14_items_container.luac");

#[test]
fn literal_initialised_locals_do_not_make_an_arm_guard_a_value_chain() {
    // Brookhaven PropsBillboardSlider: R2/R3 are declared by LOADB/LOADN before
    // three arms that each end in `JUMP -> join`. The inner `JUMPIFNOTLT` guards
    // target that join. They were refused as a "value chain" (R2/R3 are read at
    // the join) and the guarded bodies then ran unconditionally.
    let out = decompiled(BILLBOARD_SLIDER);
    assert!(
        out.contains("if 0.05 < math.abs(self.Position.X) then"),
        "X-arm guard lost:\n{out}"
    );
    assert!(
        out.contains("if 0.05 < math.abs(self.Position.Y) then"),
        "Y-arm guard lost:\n{out}"
    );
}

#[test]
fn self_referencing_closures_are_not_folded_into_the_module_constructor() {
    // PetSimulator99 Items/Container: 33 closures capture the module table and
    // `new` stores `__index = tbl`. Folding them into `return { ... }` left
    // `tbl` undefined; the table must stay a named local.
    let out = decompiled(ITEMS_CONTAINER);
    assert!(
        out.contains("local tbl = {}"),
        "module table not kept:\n{out}"
    );
    assert!(
        out.contains("function tbl.new("),
        "constructor not a field function:\n{out}"
    );
    assert!(
        out.contains("return tbl"),
        "module does not return its table:\n{out}"
    );
    assert!(
        !out.contains("return {\n"),
        "closures folded into return {{}}:\n{out}"
    );
}
#[test]
fn else_arm_or_chain_keeps_its_second_link() {
    // Brookhaven PropsBillboardSlider proto@190, the last arm:
    //     59: JUMPIFLT    0.05 < |X| -> 70      first link: fire -> body
    //     61..67: |Y| = math.abs(pos.Y)
    //     68: JUMPIFNOTLT 0.05 >= |Y| -> 93     second link: skip the body
    //     70..92: if |X| > |Y| then .. else .. end; R2 = true
    // i.e. `if 0.05 < |X| or 0.05 < |Y| then .. end`. The first link was lifted
    // as an inline `if` whose then-arm [61, 70) held the second link, whose
    // target 93 lies past that arm, so it was dropped: the arm became
    // `if 0.05 >= |X| then <|Y| computed and discarded> end` and the body ran
    // unconditionally (Thumbstick1 always true, the slider always moved).
    let out = decompiled(BILLBOARD_SLIDER);
    assert!(
        out.contains(" or 0.05 < math.abs("),
        "second `or` link lost:\n{out}"
    );
    assert!(
        !out.contains("if 0.05 >= Y then"),
        "first link lifted as a bare guard:\n{out}"
    );
}

const CAMERA_SCRIPT: &[u8] = include_bytes!("fixtures/v9_camera_script_or_and_else.luac");

#[test]
fn or_chain_whose_body_ands_into_the_else_arm_is_not_folded() {
    // v9 lv_0907 CameraScript OnCameraMovementModeChange:
    //     84: JUMPIFEQ    cameraType == Custom -> 88    first link: fire -> body
    //     86..87: JUMPIF  U6 -> 119                     second link: skip the body
    //     92: JUMPIFNOTEQ arg1 ~= Classic.Name -> 119   in the body: AND into the else arm
    //    118: JUMP -> 131                               else-skip; 119.. is the else arm
    // i.e. `if (Custom or not U6) and arg1 == Classic.Name then .. else ..`.
    // Folded as `if Custom or not U6 then <body> else ..` the pc 92 test has no
    // place to go and vanished: any Custom camera took the Classic branch.
    let out = decompiled(CAMERA_SCRIPT);
    assert!(
        out.contains("if arg1 == Enum.ComputerCameraMovementMode.Classic.Name then"),
        "the arg1 == Classic.Name conjunct was lost:\n{out}"
    );
}

const ELSEIF_OR_TABLE: &[u8] = include_bytes!("fixtures/elseif_or_link_table_move.luac");

#[test]
fn elseif_or_chain_keeps_both_links_and_its_table_write() {
    // Repro of BloxFruits DialoguesList_Library boat lists (v6 compiler):
    //     22: JUMPXEQKS s == "Marine"     -> 26   first link: fire -> body
    //     24: JUMPXEQKS s ~= "Marine2"    -> 51   second link: skip the body
    //     26..42: boats = {..}  (MOVE R1 R2 at pc 42)
    //     50: JUMP -> 55                         the outer join, past [22, 51)
    // The arm range ends at 51 = exit, so the or-link fold was declined, and
    // `table_move_blocked` parked the MOVE because the arm was OR-guarded:
    // output was `if s ~= "Marine" then if s == "Marine2" ..` with every
    // `boats = {..}` write lost.
    let out = decompiled(ELSEIF_OR_TABLE);
    assert!(
        out.contains("== \"Marine\" or ") && out.contains(" == \"Marine2\" then"),
        "second `or` link lost:\n{out}"
    );
    assert!(
        out.contains("{\"Sloop\", \"$150\"}"),
        "Marine table lost:\n{out}"
    );
    assert!(
        out.contains("{\"Sloop\", \"$300\"}"),
        "Pirate table lost:\n{out}"
    );
    assert!(
        !out.contains("table.remove({"),
        "remove applied to a throwaway table:\n{out}"
    );
}

const PUSH_ROW: &[u8] = include_bytes!("fixtures/v9_bee_type_stats_push_row.luac");

#[test]
fn parameter_writes_do_not_trip_the_orphan_hazard_fallback() {
    // v9 lv_0737 BeeTypeStatsBox pushRowDef(arg1, arg2, arg3):
    //      6: JUMPIF R2 -> 32                 if not arg3 then
    //     13: JUMPIFNOTLT 175 >= len -> 31    if 175 < len then
    //     15..23: arg3 = a + b;  24..29: if Offset*8 < arg3 then arg3 = Offset*8
    //     31: arg3 = Offset                   else arm
    // The orphan counter treated `arg3 = ..` as a write to an undeclared name,
    // so the hazard fallback picked the older lift, which printed the clamp
    // unconditionally and lost the sum.
    let out = decompiled(PUSH_ROW);
    let flat: String = out.split_whitespace().collect::<Vec<_>>().join(" ");
    assert!(
        flat.contains("arg3 = Offset2 + Offset3 if Offset * 8 < arg3 then arg3 = Offset * 8 end else arg3 = Offset end"),
        "pushRowDef body wrong:\n{out}"
    );
}

const CHINA_POLICY: &[u8] = include_bytes!("fixtures/v9_china_policy_passthrough_elseif.luac");

#[test]
fn passthrough_into_a_pinned_local_keeps_its_elseif_arm() {
    // v9 lv_0461 ChinaPolicyService main proto, inside `for k, v in pairs(..)`:
    //     50: JUMPXEQKS R16 not == "Forced" -> 55
    //     52: GETTABLEKS R9 R15."Value"; 54: JUMP -> 62
    //     55: GETTABLEKS R16 R15."Name"
    //     57: JUMPXEQKS R16 not == "DisableGroupCheck" -> 62
    //     59: GETTABLEKS R16 R15."Value"; 61: NOT R10 R16  (v9: passthrough)
    // The passthrough only re-pointed R10 at `v.Value`, so the write to the
    // pinned local `Value2` (R10) never became a statement and the whole
    // elseif arm vanished.
    let out = decompiled(CHINA_POLICY);
    let flat: String = out.split_whitespace().collect::<Vec<_>>().join(" ");
    assert!(
        flat.contains("elseif v.Name == \"DisableGroupCheck\" then Value2 = v.Value end"),
        "DisableGroupCheck arm lost:\n{out}"
    );
}

const SHARED_RET_TAIL: &[u8] = include_bytes!("fixtures/or_guard_shared_return_tail.luac");

#[test]
fn or_guard_body_reaching_the_shared_return_tail_keeps_links_and_guard() {
    // v6 compile of
    //     local n = 0
    //     if s == "A" then n = 1 elseif s == "B" or s == "C" then
    //         n = 2; if s == "C" then print(n) end
    //     elseif s == "D" then n = 3 end
    //     return n
    // The builder folds every JUMP -> RETURN, so the body's inner test
    // `10: JUMPXEQKS s ~= "C" -> 20` lands on the SHARED `20: RETURN R1`.
    // That made the or-guard body look open: the "B" link was dropped, the
    // inner guard was dropped (s == "B" printed) and s == "X" returned 2.
    let out = decompiled(SHARED_RET_TAIL);
    let flat: String = out.split_whitespace().collect::<Vec<_>>().join(" ");
    assert!(
        flat.contains("if arg1 == \"B\" or arg1 == \"C\" then"),
        "B link lost:\n{out}"
    );
    assert!(
        flat.contains("if arg1 ~= \"C\" then return 2 end print(2)"),
        "inner guard lost:\n{out}"
    );
    assert!(
        flat.contains("return arg1 == \"D\" and 3 or 0"),
        "fallthrough value wrong:\n{out}"
    );
}

const LOOP_BREAK_BLOCK: &[u8] = include_bytes!("fixtures/loop_break_block_found_assign.luac");

#[test]
fn loop_break_block_keeps_its_assignment_and_break() {
    // v6 compile of a BloxFruits JuiceBar getMyNPC model:
    //     while not cancelled do if team then ... if b and b:GetAttribute(..) then
    //         if b:GetAttribute("BaristaId") == nil then warn("no id")
    //         elseif a.id == id then found = b break end ... end
    // The `found = b; break` block lies inside the loop's pc span but outside
    // its natural-loop body (it only exits). Left out, the loop body lifted as
    // a chain of `continue`s that never terminated and `found` was lost.
    let out = decompiled(LOOP_BREAK_BLOCK);
    let flat: String = out.split_whitespace().collect::<Vec<_>>().join(" ");
    assert!(
        flat.contains("elseif self.id == attribute then v0 = Barista break end"),
        "break block lost:\n{out}"
    );
    assert!(
        flat.contains("print(\"slow\", self.id)"),
        "slow warning lost:\n{out}"
    );
}

const LOOP_OR_AND_CHAIN: &[u8] = include_bytes!("fixtures/loop_or_and_chain_condition.luac");

#[test]
fn or_chain_with_an_and_tail_keeps_the_first_link_path() {
    // v6 compile of
    //     if not q or (require(game.G).GetQueue and require(game.G).GetQueue(b)) then
    //         <id checks> end
    // inside a loop. The `GetQueue` link jumps to the body's skip, not to the
    // body, so the plain or-chain fold refused it and the id checks were
    // nested under `if q then`: with q false they never ran (JuiceBar).
    let out = decompiled(LOOP_OR_AND_CHAIN);
    let flat: String = out.split_whitespace().collect::<Vec<_>>().join(" ");
    assert!(
        flat.contains(
            "if not arg3 or require(game.G).GetQueue and require(game.G).GetQueue(Barista) then"
        ),
        "or/and condition lost:\n{out}"
    );
    assert!(
        flat.contains("v0 = Barista break"),
        "break assignment lost:\n{out}"
    );
}

const WHILE_BREAK_FIRST_ARM: &[u8] = include_bytes!("fixtures/while_true_break_first_arm.luac");

#[test]
fn while_loop_from_a_break_first_arm_keeps_the_condition_polarity() {
    // v6 compile of
    //     while true do local v = t[i]
    //         if v == nil then break elseif v > 10 then n += v else print(v) end
    //         i += 1 end
    // The header's branch jumps INTO the body, so the fall-through condition
    // is the exit test and must be negated. It printed `while v3 == nil`,
    // which never runs the body (kill switch LUAU_NO_WHILE_JUMP_INTO_BODY).
    let out = decompiled(WHILE_BREAK_FIRST_ARM);
    let flat: String = out.split_whitespace().collect::<Vec<_>>().join(" ");
    assert!(
        flat.contains("while v3 ~= nil do"),
        "loop condition inverted:\n{out}"
    );
    assert!(
        !flat.contains("while v3 == nil"),
        "loop condition inverted:\n{out}"
    );
}

const WHILE_THREADED_ELSE: &[u8] = include_bytes!("fixtures/while_true_threaded_inner_else.luac");

#[test]
fn while_true_inner_else_whose_then_arm_jumps_to_the_outer_join() {
    // v6 compile of
    //     while true do local v = t[i]
    //         if v < 40 then if v == 31 then n += 1 else n -= 1 end
    //         else if v == 41 then return n else n *= 2 end end
    //         i += 1 end
    // The inner then-arm's `JUMP` goes straight to the latch (`i += 1`), past
    // the inner range. It was minted as `continue`, skipping `i += 1`: the
    // loop never advanced (kill switches LUAU_NO_THREADED_ELSE,
    // LUAU_NO_WT_LATCH_JOIN).
    let out = decompiled(WHILE_THREADED_ELSE);
    let flat: String = out.split_whitespace().collect::<Vec<_>>().join(" ");
    assert!(
        flat.contains("if arg1[v1] == 31 then v2 = v2 + 1 else v2 = v2 - 1 end"),
        "inner else lost:\n{out}"
    );
    assert!(
        !flat.contains("continue"),
        "then-arm minted as continue:\n{out}"
    );
    assert!(flat.contains("v1 += 1 end"), "latch lost:\n{out}");
}
