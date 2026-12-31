// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 PumbaaDev - https://github.com/PumbaaDev/luau-decompiler

//! Values that must survive an `if` join (1 Nov 2026). Fixtures are compiled
//! with luau-compile v6 `-O2` from the source quoted on each test.

const REFCAP_GUARD: &[u8] = include_bytes!("fixtures/refcap_guard_after_pcall_write.luac");
const ELSEIF_LADDER: &[u8] = include_bytes!("fixtures/elseif_ladder_writes_live_local.luac");
const GETPART_OR: &[u8] = include_bytes!("fixtures/inlined_getpart_or_fallback.luac");

fn dec(b: &[u8]) -> String {
    crate::decompile(b).expect("fixture decompiles")
}

/// Squash whitespace so the asserts read as Luau.
fn flat(s: &str) -> String {
    s.split_whitespace().collect::<Vec<_>>().join(" ")
}

/// ```lua
/// local mesh = nil
/// if tbl[id] then pcall(function() mesh = ctor(id, tbl[id]) end) end
/// if not mesh then for i = 1, 10 do ... end end
/// if mesh then ... else warn("fail") return end
/// ```
/// `mesh` is captured BY REFERENCE, so the pcall can write it. Restoring its
/// pre-branch `nil` at the join folded `if not mesh` to `if not nil`: the guard
/// vanished and `local mesh` was hoisted to the chunk (Brookhaven
/// DebugVisualization LoadMeshPrefab, -21 calls).
#[test]
fn ref_captured_local_keeps_its_guard_after_the_join() {
    let out = dec(REFCAP_GUARD);
    let f = flat(&out);
    assert!(
        f.contains("local v0 = nil"),
        "local declaration lost:\n{out}"
    );
    assert!(
        f.contains("if not v0 then for"),
        "the `if not mesh` guard lost:\n{out}"
    );
    assert!(
        !out.starts_with("local v0") && !out.contains("\nlocal v0\n"),
        "hoisted to chunk:\n{out}"
    );
}

/// ```lua
/// local off = 0
/// if a and b then off = 0 elseif a then off = m / 2 elseif b then off = -m / 2 end
/// local y = CFrame.new(0, 0, off)
/// ```
/// The `elseif b` arm jumps straight to the join, so the old `off` reaches it:
/// the arms must write `off`, never a fresh local (Brookhaven
/// DebugVisualization: the arms wrote a dead `sel7`, `CFrame.new` read the 0).
#[test]
fn elseif_ladder_writes_the_live_local() {
    let out = dec(ELSEIF_LADDER);
    let f = flat(&out);
    assert!(
        f.contains(
            "local Size2 = 0 if arg2 and arg3 then Size2 = 0 elseif arg2 then Size2 = arg4 / 2 elseif arg3 then Size2 = -arg4 / 2 end local cf = CFrame.new(0, 0, Size2)"
        ),
        "{out}"
    );
    assert!(
        !f.contains("local sel"),
        "fresh select local minted:\n{out}"
    );
}

/// ```lua
/// local t = getPart(c, "UpperTorso") or getPart(c, "Torso")   -- getPart inlined
/// if not t then return nil end
/// ```
/// Inlined `getPart` is `p and p:IsA("BasePart") and p or nil`. Split at the
/// fallback `LOADNIL`, `t` was a constant nil and the function always returned
/// nil (BloxFruits ZiplineRider getShoulderAttachment, -54 calls).
#[test]
fn inlined_getpart_or_fallback_keeps_both_values() {
    let out = dec(GETPART_OR);
    let f = flat(&out);
    assert!(
        f.contains("local Torso = UpperTorso and UpperTorso:IsA(\"BasePart\") and UpperTorso or nil if not Torso then"),
        "{out}"
    );
    assert!(
        f.contains(
            "Torso = Torso2 and Torso2:IsA(\"BasePart\") and Torso2 or nil end if Torso then"
        ),
        "{out}"
    );
    assert!(
        !f.contains("Torso2 = nil"),
        "fallback nil overwrote the value:\n{out}"
    );
}

const GUARD_BYPASS: &[u8] = include_bytes!("fixtures/guard_bypass_writes_live_local.luac");
const UPVALUE_LADDER: &[u8] = include_bytes!("fixtures/upvalue_ladder_seeds_from_entry.luac");

/// ```lua
/// local c = nil
/// if name == "Beli" then ... c = x.Beli.Value continue end
/// if isC then if v.Type == "Fish" then ... c = n end else c = etc[name] or 0 end
/// print(c, rr)
/// ```
/// The `Fish` test jumps straight to the join with `c` still nil, so both arms
/// must write the live `c`. A fresh seed refused there left the then-arm write
/// lost, the else arm in an arm-local and the merge reading an unbound `vN`
/// (BloxFruits CraftUtil `Count = v20`).
#[test]
fn guard_bypass_writes_the_live_local() {
    let out = dec(GUARD_BYPASS);
    let f = flat(&out);
    assert!(
        f.contains("Type = Type2 end else Type = v1[k] or 0 end print(Type, result5)"),
        "{out}"
    );
    assert!(
        !f.contains("local Type3"),
        "else arm wrote an arm-local:\n{out}"
    );
}

/// Same fixture: `JUMPXEQKS v.Type not== "Fish"` jumps straight to the outer
/// merge, past a loop. The guard must wrap the loop and the write, never be
/// dropped (BloxFruits CraftUtil pc 244; the arm was cut into flat / loop /
/// flat pieces and the flat piece could not wrap the rest).
#[test]
fn exit_guard_around_a_loop_is_kept() {
    let out = dec(GUARD_BYPASS);
    let f = flat(&out);
    assert!(
        f.contains("if v.Type == \"Fish\" then Type2 = 0 for k2, v2 in v1 do"),
        "guard lost:\n{out}"
    );
}

/// ```lua
/// local a = base   -- base is an upvalue
/// if t == "Default" then a = base ... elseif t == "Cold" then a = .. elseif t == "Dark" then a = .. end
/// print(a, b, c)
/// ```
/// No arm matches -> `a` keeps `base`. The seed must start from that value and
/// the arms must never write the upvalue itself (BloxFruits WaterCFrame: the
/// arms wrote the outer `Color2`, and the nested ladder minted dead `sel`s).
#[test]
fn upvalue_ladder_seeds_from_the_entry_value() {
    let out = dec(UPVALUE_LADDER);
    let f = flat(&out);
    assert!(
        f.contains("local sel1 = v0 local sel2 = v0 if arg1 == \"Default\" then"),
        "{out}"
    );
    assert!(
        f.contains("elseif arg1 == \"Cold\" then"),
        "Cold arm nested:\n{out}"
    );
    assert!(
        f.contains("color = new4"),
        "Cold arm third value lost:\n{out}"
    );
    assert!(f.contains("print(sel1, sel2, color)"), "{out}");
    assert!(
        !out.lines().any(|l| l.trim_start().starts_with("v0 = ")),
        "arm wrote the upvalue:\n{out}"
    );
}

const AND_NEXT_NIL: &[u8] = include_bytes!("fixtures/and_guard_next_nil_reset.luac");
const ONE_ARM_CLOSURE: &[u8] = include_bytes!("fixtures/one_arm_closure_writes_live_local.luac");
const EXIT_OR_LINK: &[u8] = include_bytes!("fixtures/exit_guard_or_link_accumulator.luac");
const NUMFOR_ACC: &[u8] = include_bytes!("fixtures/numeric_for_accumulator_in_arms.luac");

/// ```lua
/// local p = g.PositionsFor(t)
/// if p and next(p) == nil then p = nil end
/// print(p)
/// ```
/// The `JUMPXEQKNIL R4` inside the operand leaves to the join on another
/// register, so this is control flow, not `p = p and <operand>`: folded, the
/// `p and` guard vanished and `next(nil)` was called (RideAPet satchel).
#[test]
fn and_guard_before_next_nil_reset_is_kept() {
    let out = dec(AND_NEXT_NIL);
    let f = flat(&out);
    assert!(
        f.contains("if PositionsFor then local result = next(PositionsFor) if result == nil then PositionsFor = nil end end print(PositionsFor)"),
        "{out}"
    );
}

/// ```lua
/// local g, t, cmp = ...
/// local p = g.PositionsFor(t)
/// if p then cmp = function(a, b) return p[a] < p[b] end end
/// table.sort(t, cmp)
/// ```
/// With no else arm the skip edge carries the live `cmp` to the sort, so the
/// arm writes `cmp`, never `local function fn2` (RideAPet satchel).
#[test]
fn one_arm_closure_writes_the_live_local() {
    let out = dec(ONE_ARM_CLOSURE);
    let f = flat(&out);
    assert!(
        f.contains("if PositionsFor then fn = function(arg1, arg2)"),
        "{out}"
    );
    assert!(f.contains("table.sort(v1, fn)"), "{out}");
    assert!(
        !f.contains("local function"),
        "closure moved into a fresh local:\n{out}"
    );
}

/// ```lua
/// local out = ""
/// for i = 1, #a do
///   if typeof(a[i]) == "table" then
///     if a[i].Style ~= nil or a[i].style ~= nil then
///       local s = "(" for k, v in pairs(a[i]) do s ..= tostring(k) end out ..= s
///     end
///   else out ..= a[i] end
/// end
/// print(out)
/// ```
/// The exit guard keeps BOTH links (the `.Style` link jumps into the body;
/// Slayers2 textplus lost it), and the accumulator stays the outer local.
#[test]
fn exit_guard_keeps_its_or_link_and_the_accumulator() {
    let out = dec(EXIT_OR_LINK);
    let f = flat(&out);
    // Each link re-reads `a[i]` in the bytecode (pc 14 and pc 19 both
    // `GETTABLE R6 R0[R4]`), so `(...)[i].style` is the faithful second link.
    // The old expectation `result3.style` came with a dead hoisted
    // `local style2 = result3.style` that the dead-park rule (1 Nov 2026)
    // now drops; the field read must not come back.
    assert!(
        f.contains("if (...)[i].Style ~= nil or (...)[i].style ~= nil then"),
        "OR link lost:\n{out}"
    );
    assert!(
        !f.contains("= result3.style"),
        "dead field read hoisted:\n{out}"
    );
    assert!(
        f.contains("local style = \"\" for i = 1"),
        "accumulator not declared before the loop:\n{out}"
    );
    // Both arms write R1 (the accumulator) via the store-back (pc writes the
    // concat result back), so the faithful flat form carries `result = style2`
    // in the then arm and `result = style` in the else arm (B0.121/ARMREBOUND).
    // The inner `for`/`if` close with `end` before `result = style2`.
    assert!(
        f.contains("style ..= style2 end result = style2 else style ..= (...)[i] result = style end end print(style)"),
        "{out}"
    );
}

/// ```lua
/// local out = ""
/// for i = 1, #a do
///   if typeof(a[i]) == "table" then if a[i].Style ~= nil then out ..= "s" end
///   else out ..= a[i] end
/// end
/// print(out)
/// ```
/// `out` is carried around a NUMERIC for: a fresh `local sel1 = Style` in the
/// body reset it every iteration and left `print(sel1)` out of scope (the
/// loop-escape check only knew FORGLOOP).
#[test]
fn numeric_for_accumulator_is_not_reseeded_per_iteration() {
    let out = dec(NUMFOR_ACC);
    let f = flat(&out);
    assert!(!f.contains("local sel"), "fresh in-loop seed:\n{out}");
    assert!(
        f.contains("Style ..= \"s\" else Style ..= (...)[i] end end print(Style)"),
        "{out}"
    );
}

const LOOP_OR_GFOR: &[u8] = include_bytes!("fixtures/loop_or_if_else_generic_for.luac");
const LOOP_OR_NFOR: &[u8] = include_bytes!("fixtures/loop_or_if_else_numeric_for.luac");
const LOOP_AND_GFOR: &[u8] = include_bytes!("fixtures/loop_and_if_else_generic_for.luac");

/// ```lua
/// for k, v in pairs(t) do
///   if k == "Style" or k == "style" then s ..= v
///   else s ..= string.format(",%s = %s", k, v) end
///   print(k)
/// end
/// ```
/// Loop bodies were lifted flat and the second link's jump past the then-arm
/// read as `continue`: the else arm (`string.format`) vanished and the then
/// arm ran for every key (Slayers2 textplus Style).
#[test]
fn compound_or_if_else_in_generic_for_keeps_both_arms() {
    let out = dec(LOOP_OR_GFOR);
    let f = flat(&out);
    assert!(
        f.contains("if k == \"Style\" or k == \"style\" then v1 ..= v else v1 ..= string.format(\",%s = %s\", k, v) end print(k) end"),
        "{out}"
    );
    assert!(!f.contains("continue"), "{out}");
}

/// Same shape in a numeric for: the miss became `break`.
#[test]
fn compound_or_if_else_in_numeric_for_does_not_break() {
    let out = dec(LOOP_OR_NFOR);
    let f = flat(&out);
    assert!(
        f.contains("if (...)[i] == \"a\" or (...)[i] == \"b\" then print(1) else print(2) end end"),
        "{out}"
    );
    assert!(!f.contains("break"), "{out}");
}

/// AND chain: `if k == "a" and v == "b" then print(1) else print(2) end`.
#[test]
fn compound_and_if_else_in_generic_for_keeps_the_else() {
    let out = dec(LOOP_AND_GFOR);
    let f = flat(&out);
    assert!(
        f.contains("if k == \"a\" and v == \"b\" then print(1) else print(2) end end"),
        "{out}"
    );
    assert!(!f.contains("continue"), "{out}");
}

const NESTED_ONE_ARM: &[u8] = include_bytes!("fixtures/nested_one_arm_writes_outer_local.luac");

/// AdoptMe CustomPetRig shape: `bone = root:FindFirstChild(..); if not bone
/// then .. bone = Instance.new("Bone") .. end; bone.Name = "x"` inside a loop.
/// The arm write used to land in a fresh `local bone` and the read after the
/// `if` indexed the nil `child`.
#[test]
fn nested_one_arm_write_reaches_the_outer_local() {
    let out = dec(NESTED_ONE_ARM);
    let f = flat(&out);
    assert!(
        f.contains("local child = v1:FindFirstChild(v.Name, true) if not child then"),
        "{out}"
    );
    assert!(
        f.contains("child = bone child.Parent = Parent end child.Name = \"x\""),
        "{out}"
    );
}

const ANDOR_UPVAL: &[u8] = include_bytes!("fixtures/andor_upvalue_fallback_no_write.luac");

/// ```lua
/// local D, A, B = {}, {}, {}
/// local DEV = _G.dev
/// local again = false
/// _G.s = function() again = true end
/// local function render()
///     if again then D.current = DEV and A or B end
///     D.current = 5
/// end
/// ```
/// The fallback `B` is loaded by GETUPVAL into the and-or's register, so the
/// register aliased the upvalue and the value was stored INTO it:
/// `tbl3 = dev and tbl2 or tbl3`. `render` has no SETUPVAL of B (AdoptMe
/// ReactFiberHooks renderWithHooks, `ReactCurrentDispatcher.current`).
#[test]
fn and_or_with_upvalue_fallback_does_not_write_the_upvalue() {
    let out = dec(ANDOR_UPVAL);
    let f = flat(&out);
    assert!(
        f.contains("tbl.current = dev and tbl2 or tbl3"),
        "value lost:\n{out}"
    );
    assert!(
        !f.contains("tbl3 = dev"),
        "fabricated upvalue write:\n{out}"
    );
}

const ANDOR_MULTRET: &[u8] = include_bytes!("fixtures/andor_multret_fallback_in_loop.luac");

/// ```lua
/// for i, v in ipairs(list) do
///     local x = t:Clone()
///     x.Name = v
///     x.UIGradient.Color = AC:HasAnimal(v) and ColorSequence.new(R[v].Color)
///         or ColorSequence.new(Color3.new(0.2, 0.3, 0.4))
///     x.Parent = t
/// end
/// ```
/// The fallback ends in `f(g(..))` (multret CALL into a vararg CALL). Its temp
/// `local new = Color3.new(..)` would not fold, the value was refused, and the
/// body's `JUMPIF` to the store turned into `if .. then continue end`: every
/// item got the grey colour (SAB RebirthController).
#[test]
fn and_or_with_nested_multret_fallback_is_one_value() {
    let out = dec(ANDOR_MULTRET);
    let f = flat(&out);
    assert!(
        f.contains(
            "and ColorSequence.new(R[v].Color) or ColorSequence.new(Color3.new(0.2, 0.3, 0.4))"
        ),
        "and/or value not rebuilt:\n{out}"
    );
    assert!(
        !f.contains("continue"),
        "value turned into a continue:\n{out}"
    );
}

const COPY_IF_ARM: &[u8] = include_bytes!("fixtures/copy_rewritten_in_if_arm.luac");
const COPY_LOOP_ARM: &[u8] = include_bytes!("fixtures/copy_rewritten_in_loop_arm.luac");

/// ```lua
/// local x = math.abs(n)
/// local y = x
/// if e.v <= x then y = x / e.v end
/// return string.format("%.1f", y)
/// ```
/// `MOVE y x` was lifted as an alias of `x`: the arm's write went to a dead
/// `local abs2 = abs / ..` and the format read `abs`, the unscaled value.
#[test]
fn copy_rewritten_in_an_if_arm_is_its_own_local() {
    let out = dec(COPY_IF_ARM);
    let f = flat(&out);
    assert!(f.contains("local abs2 = abs"), "copy not declared:\n{out}");
    assert!(
        f.contains("then abs2 = abs / arg2.v end"),
        "arm write lost:\n{out}"
    );
    assert!(
        f.contains("string.format(\"%.1f\", abs2)"),
        "join reads the wrong value:\n{out}"
    );
}

/// ```lua
/// local x = math.abs(n); local suf = ""; local y = x
/// for _, e in ipairs(T) do
///     if e.v <= x then suf = e.s; y = x / e.v; break end
/// end
/// return string.format("%.1f", y) .. suf
/// ```
/// The same copy inside a loop arm whose value escapes the loop (DQR
/// Ui_trading formatGoldNumber): the arm write must assign the outer copy.
#[test]
fn copy_rewritten_in_a_loop_arm_reaches_the_read_after_the_loop() {
    let out = dec(COPY_LOOP_ARM);
    let f = flat(&out);
    assert!(f.contains("local abs2 = abs"), "copy not declared:\n{out}");
    assert!(
        f.contains("s = v.s abs2 = abs / v.v break"),
        "arm write lost:\n{out}"
    );
    assert!(
        f.contains("string.format(\"%.1f\", abs2) .. s"),
        "post-loop read wrong:\n{out}"
    );
}

const COPY_AFTER_LOOPS: &[u8] =
    include_bytes!("fixtures/copy_rewritten_after_loops_is_returned.luac");
const ONEARM_TERNARY_GUARD: &[u8] =
    include_bytes!("fixtures/onearm_guard_opening_with_ternary.luac");

/// ```lua
/// if self.on then
///     local newcf = cf
///     local parts = {}
///     for _, p in ipairs(self.parts) do parts[#parts + 1] = p end
///     local amt = self:Get(parts)
///     if amt > 0 then newcf = cf + cf.lookVector * amt; self.last = amt end
///     return newcf, focus
/// end
/// ```
/// A loop sits between the copy and the arm that rewrites it (DQR
/// Poppercam_Classic Update). The copy used to be aliased, the arm wrote a
/// scoped local and the function returned the unscaled `cf`.
#[test]
fn copy_rewritten_after_a_loop_is_the_value_returned() {
    let out = dec(COPY_AFTER_LOOPS);
    let f = flat(&out);
    assert!(
        f.contains("arg32 = arg3 + arg3.lookVector * last"),
        "arm write lost:\n{out}"
    );
    assert!(
        f.contains("return arg32, arg4"),
        "return reads the unscaled value:\n{out}"
    );
    assert!(!f.contains("local on2"), "arm wrote a scoped local:\n{out}");
}

/// ```lua
/// local tl = sg and sg:FindFirstChildWhichIsA("TextLabel")
/// if tl then tl.Text = active and "ACTIVE" or "OFF" end
/// ```
/// inside an outer `if`. The ternary's value join opened the arm, the run was
/// cut there and the `if tl` test was dropped (SAB TraitIncubator).
#[test]
fn one_armed_guard_opening_with_a_ternary_keeps_its_test() {
    let out = dec(ONEARM_TERNARY_GUARD);
    let f = flat(&out);
    assert!(f.contains("if TextLabel then"), "guard dropped:\n{out}");
    assert!(
        f.contains("TextLabel.Text = arg5 and \"ACTIVE\" or \"OFF\" end"),
        "guarded write not inside the if:\n{out}"
    );
}

const NESTED_TERNARY_GUARDS: &[u8] =
    include_bytes!("fixtures/nested_guards_opening_with_ternaries.luac");

/// ```lua
/// if screen then
///     screen.Color = active and 1 or 2
///     local st = screen:FindFirstChild("StatusText", true)
///     local sg = st and st:FindFirstChildWhichIsA("SurfaceGui")
///     local tl = sg and sg:FindFirstChildWhichIsA("TextLabel")
///     if tl then tl.Text = active and "ACTIVE" or "OFF" end
/// end
/// ```
/// Both `if`s open with a value join and share one target. The branch-arm
/// splice cut at each join and dropped both tests (SAB TraitIncubator
/// updateVisuals); the shared target is not one `and` test because stores run
/// between the two jumps.
#[test]
fn nested_guards_opening_with_ternaries_keep_both_tests() {
    let out = dec(NESTED_TERNARY_GUARDS);
    let f = flat(&out);
    assert!(f.contains("if arg2 then"), "outer guard dropped:\n{out}");
    assert!(
        f.contains("if TextLabel then"),
        "inner guard dropped:\n{out}"
    );
    assert!(
        f.contains("TextLabel.Text = Text end end"),
        "inner write not nested:\n{out}"
    );
}

const ANDOR_INNER_TERNARY: &[u8] = include_bytes!("fixtures/andor_body_with_inner_ternary.luac");

/// ```lua
/// if pos.Magnitude > 1e-6 then
///     return rot and (s .. (cfg.Pretty and " * " or "*") .. t) or s
/// end
/// ```
/// The `rot and` jump lands on the `or` fallback and the body holds its own
/// ternary. Split at the inner join, the `rot` test was dropped (Stringify
/// `CFrame`); lifted whole, the ternary's value was lost (`v9` read as nil).
#[test]
fn and_or_body_holding_a_ternary_keeps_both_tests() {
    let out = dec(ANDOR_INNER_TERNARY);
    let f = flat(&out);
    assert!(
        f.contains(
            r#"arg4 and (formatted .. (arg3.Pretty and " * " or "*")) .. formatted2 or formatted"#
        ),
        "and/or with inner ternary mislifted:\n{out}"
    );
    assert!(!f.contains("v9"), "inner ternary value lost:\n{out}");
}

const UPVAL_COPY_OVERRIDE: &[u8] =
    include_bytes!("fixtures/upvalue_copy_overridden_in_guarded_arm.luac");

/// ```lua
/// if kit ~= lastKit then
///     if anim:find("idle") then
///         local a = anim            -- GETUPVAL: a copy of the upvalue
///         if not kit then a = "idle" end
///         playAnimation(a, 0.1, hum)
///     elseif anim:find("walk") or anim:find("run") then
///         onRunning(...)
///     end
/// end
/// ```
/// Spliced at the override's join, the `find("idle")` test and the elseif
/// were dropped and `a = "idle"` was written to the upvalue `anim` itself;
/// left flat, the override was lost (BloxFruits Animate stepAnimate).
#[test]
fn upvalue_copy_overridden_in_guarded_arm_stays_a_local() {
    let out = dec(UPVAL_COPY_OVERRIDE);
    let f = flat(&out);
    // The override tests `isDark`, whatever local holds
    // `... == "darkblade"`. This line first read `if not EquippedWeapon`,
    // which encoded the separate lost-`darkblade` bug (isDark collapsed into
    // eq); fixed by the move-copy jump-read rule. The local's number shifts
    // with unrelated naming, so it is read from the declaration.
    let is_dark = f
        .split(" local ")
        .find(|d| d.contains(r#":GetAttribute("WeaponName") == "darkblade""#))
        .and_then(|d| d.split(" = ").next())
        .unwrap_or("<missing>")
        .to_string();
    let want = format!(
        r#"if v1:find("idle") then local v13 = v1 if not {is_dark} then v13 = "idle" end playAnimation(v13, 0.1, v2)"#
    );
    assert!(
        f.contains(&want),
        "first override mislifted (isDark = {is_dark}):\n{out}"
    );
    assert!(
        f.contains(r#"if v1:find("walk") or v1:find("run") then"#),
        "elseif guard dropped:\n{out}"
    );
    assert!(
        !f.contains(r#"v1 = "idle""#),
        "override written to the upvalue:\n{out}"
    );
}

const OR_LINK_NAMECALL_SELF: &[u8] =
    include_bytes!("fixtures/or_link_operand_reused_as_namecall_self.luac");

/// The second `elseif anim:find("walk") or anim:find("run") then` is followed
/// by `model:GetAttribute(..)`, whose NAMECALL self slot is the register that
/// held `"run"`. The liveness walk missed that write, called the operand
/// carried, refused the or-chain and lifted `if not walk then local r = run
/// end; onRunning(..)` with the guard gone (BloxFruits Animate stepAnimate).
#[test]
fn or_link_operand_reused_as_namecall_self_keeps_the_chain() {
    let out = dec(OR_LINK_NAMECALL_SELF);
    let n = out
        .matches(r#"if v1:find("walk") or v1:find("run") then"#)
        .count();
    assert_eq!(n, 2, "an or-chain guard was dropped:\n{out}");
    assert!(
        !out.contains(r#"local v18 = v1:find("run")"#),
        "chain split:\n{out}"
    );
}

const CMP_AND_IN_LOOP: &[u8] = include_bytes!("fixtures/cmp_and_chain_in_loop_with_elseif.luac");

/// ```lua
/// for i = 1, #self.list do
///   local c = self.list[i]
///   local state = c:GetState()
///   if state == S.Inactive and c.DeleteOnInactive then
///     self.rem[#self.rem + 1] = i
///   elseif state ~= S.Inactive then
///     c:Update(dt)
///   end
/// end
/// ```
/// The `and` link after a compare jumps to the elseif test, one past the arm.
/// The compare handler never folded it, so it was stranded as an out-of-range
/// jump and became `if not c.DeleteOnInactive then break end` (BloxFruits
/// CameraShake Update).
#[test]
fn compare_headed_and_chain_in_loop_keeps_its_elseif() {
    let out = dec(CMP_AND_IN_LOOP);
    let f = flat(&out);
    assert!(!f.contains("break"), "fabricated break:\n{out}");
    assert!(
        f.contains("== S.Inactive and"),
        "and-chain not folded:\n{out}"
    );
    assert!(f.contains("elseif"), "elseif lost:\n{out}");
}

const AND_CMP_VALUE_READ_BY_BRANCH: &[u8] =
    include_bytes!("fixtures/and_compare_value_read_by_next_branch.luac");

/// ```lua
/// local eq = model:FindFirstChild("E")
/// local isDark = eq and eq:GetAttribute("W") == "darkblade"
/// if isDark ~= last then print(1) end
/// ```
/// The only reader of `isDark` is the `JUMPIFEQ` right after the join. The
/// carry scan counted that jump's A as a WRITE, called the arm's value
/// uncarried and dropped it: `if E then attribute = E:GetAttribute("W") end;
/// if E ~= last` (BloxFruits Animate `darkblade`).
#[test]
fn and_compare_value_read_only_by_next_branch_is_kept() {
    let out = dec(AND_CMP_VALUE_READ_BY_BRANCH);
    let f = flat(&out);
    assert!(
        f.contains(r#":GetAttribute("W") == "darkblade""#),
        "compare lost:\n{out}"
    );
    assert!(
        !f.contains("attribute ="),
        "value leaked to a global:\n{out}"
    );
    assert!(
        !f.contains("if E ~= v1"),
        "branch tests the wrong value:\n{out}"
    );
}
