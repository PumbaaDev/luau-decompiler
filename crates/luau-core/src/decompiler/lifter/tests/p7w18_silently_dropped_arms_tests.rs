// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 PumbaaDev - https://github.com/PumbaaDev/luau-decompiler

//! p7_w18: silently dropped arm / body (family C of the p6 verifier list).
//!
//! Every test decompiles a REAL script end to end (`crate::decompile`) and
//! asserts a statement that the bytecode executes is present in the output.

const SHOP_9324: &[u8] = include_bytes!("fixtures/p7w18_ps99_9324_exclusive_shop.luac");

fn shop() -> String {
    crate::decompile(SHOP_9324).expect("fixture decompiles")
}

/// PS99 9324_Exclusive_Shop proto 309 (`task.spawn` loop in the shop's CAT
/// hover handler):
///
/// ```text
/// if tween then wait
/// elseif d < 55 and active == true then  tween = Tween(.., {0.4,"Expo","Out"}) ...
/// elseif 70 < d and active == false then tween = Tween(CAT, {Position = home}, {0.5,"Expo","Out"}) ...
/// ```
///
/// `active` (R5) is `LOADB true` and is flipped by the `Completed` closures
/// through a BY-REFERENCE capture, so it is not a constant: the lifter folded
/// `active == false` to `false` and dropped the whole second arm.
#[test]
fn shop_9324_hover_second_tween_arm_is_kept() {
    let out = shop();
    assert!(
        out.contains("{0.5, \"Expo\", \"Out\"}"),
        "the `70 < d and active == false` arm (Tween with {{0.5, \"Expo\", \"Out\"}}) was dropped"
    );
}

const DEOBF_7D: &[u8] = include_bytes!("fixtures/p7w18_deobf_7d.luac");

/// deobf-tools `7d` main proto (Lua 5.1 bytecode transcoded to the Luau v6
/// model), pc 105-113:
///
/// ```text
/// for k in slots.fn():gmatch(slots.new2) do      -- FORGPREP R13
///     JUMPIFEQ R16 == R7 -> FORGLOOP             -- if k == slots.new3 then
///     JUMPBACK -1                                --   (jump to itself) while true do end
/// end
/// ```
///
/// The anti-tamper trap hangs the script when the key matches. The body was
/// emitted EMPTY (`for ... do end`): the `JUMPBACK` whose target is its own pc
/// is a one-instruction infinite loop and was dropped with its guard.
#[test]
fn deobf_7d_gmatch_body_keeps_its_self_jump_trap() {
    let out = crate::decompile(DEOBF_7D).expect("fixture decompiles");
    let start = out
        .find("for k2 in slots.fn():gmatch(slots.new2) do")
        .expect("second gmatch loop present");
    let tail = &out[start..];
    let end = tail
        .find("slots.getfenv_5 = 3278375024")
        .expect("statement after the loop present");
    let body = &tail[..end];
    assert!(
        body.contains("while true do"),
        "the gmatch loop body lost its `JUMPBACK -1` (infinite loop) arm:\n{body}"
    );
    assert!(
        body.contains("if "),
        "the gmatch loop body lost its `k == slots.new3` guard:\n{body}"
    );
}

const BREAKABLE_1166: &[u8] =
    include_bytes!("fixtures/p7w18_ps99_1166_breakable_frontend.luac");

const PET_5489: &[u8] = include_bytes!("fixtures/p7w18_ps99_5489_custom_pet.luac");

/// PS99 5489_CustomPet `ApplyRainbowParticles` (proto 52, pc 77-206):
///
/// ```text
/// if not next(parallax) or (mesh and mesh:IsA("MeshPart")) or id:lower():find("matry") then
///     for _, face in ipairs({Top, Bottom, ...}) do <clone Rainbow Pet face> end   -- then arm
/// else
///     local decal = Assets.Other:FindFirstChild("Rainbow Pet"):GetChildren()[1]:Clone() ... -- else arm
/// end
/// ```
///
/// The or-chain's links were emitted as bare statements
/// (`self.id:lower():find("matry")` with its result discarded), the then arm
/// ran unconditionally and the else arm (pc 166-206, three calls) vanished.
#[test]
fn pet_5489_rainbow_or_chain_keeps_its_condition_and_else_arm() {
    let out = crate::decompile(PET_5489).expect("fixture decompiles");
    let site = out
        .find(":lower():find(\"matry\")")
        .expect("first matry test present");
    let line_start = out[..site].rfind('\n').map_or(0, |i| i + 1);
    let line_end = out[site..].find('\n').map_or(out.len(), |i| site + i);
    let line = out[line_start..line_end].trim();
    assert!(
        line != "self.id:lower():find(\"matry\")",
        "the `find(\"matry\")` link of the or-chain is a discarded bare call: `{line}`"
    );
    let window_end = (site + 3500).min(out.len());
    let window = &out[site..window_end];
    assert!(
        window.matches("FindFirstChild(\"Rainbow Pet\")").count() >= 2,
        "the else arm (single Rainbow Pet decal clone) was dropped:\n{window}"
    );
}

/// Scratch helper (ignored): `LUAU_P7W18_DUMP=<dir> cargo test ... dump -- --ignored`.
#[test]
#[ignore]
fn p7w18_dump_outputs() {
    let Ok(dir) = std::env::var("LUAU_P7W18_DUMP") else {
        return;
    };
    for (name, bytes) in [("9324", SHOP_9324), ("5489", PET_5489), ("7d", DEOBF_7D), ("1166", BREAKABLE_1166)] {
        if let Ok(s) = crate::decompile(bytes) {
            let _ = std::fs::write(format!("{dir}/{name}.lua"), s);
        }
    }
}


/// PS99 1166_BreakableFrontend `updateBreakable` (pc 1246-1263, and the twin at
/// pc 1103-1120 in `createDamageIndicator`):
///
/// ```text
/// local inst = InstancingCmds.Get()
/// if not inst or not inst.config.DisableHealthScaling then
///     dps = Balancing.HealthDisplay(zone, dps, world)
/// end
/// ```
///
/// The chain's link (`inst.config.DisableHealthScaling`, computed into the same
/// register that held `inst`) was emitted as two bare assignments, and the
/// `HealthDisplay` call ran unconditionally.
#[test]
fn breakable_1166_health_display_stays_behind_its_disable_health_scaling_guard() {
    let out = crate::decompile(BREAKABLE_1166).expect("fixture decompiles");
    let lines: Vec<&str> = out.lines().collect();
    let sites: Vec<usize> = (0..lines.len())
        .filter(|&i| lines[i].contains("Balancing.HealthDisplay("))
        .collect();
    assert!(sites.len() >= 3, "HealthDisplay sites vanished: {}", sites.len());
    let mut unguarded = Vec::new();
    for &i in &sites {
        let guarded = (i.saturating_sub(2)..i).any(|j| {
            lines[j].contains("DisableHealthScaling") && lines[j].trim_start().starts_with("if ")
        });
        // the stand-alone call sites (breakable HUD, not the damage guards)
        // have no DisableHealthScaling at all; only judge the two guarded ones
        let is_guard_site = (i.saturating_sub(8)..i)
            .any(|j| lines[j].contains("DisableHealthScaling"));
        if is_guard_site && !guarded {
            unguarded.push(lines[i].trim().to_string());
        }
    }
    assert!(
        unguarded.is_empty(),
        "HealthDisplay ran outside its `DisableHealthScaling` guard: {unguarded:?}"
    );
    assert!(
        !out.lines()
            .any(|l| l.trim() == "Rate2 = Rate2.config.DisableHealthScaling"),
        "the guard link is a bare assignment again"
    );
}
