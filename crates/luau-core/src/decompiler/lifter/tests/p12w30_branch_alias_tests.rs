// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 PumbaaDev - https://github.com/PumbaaDev/luau-decompiler

//! p12_w30: three shapes from the p6 re-audit (ldv2_andor), each pinned on the
//! real script and verified against its bytecode.
//!
//! * egg_opening (PS99 Egg_Opening_Frontend PlayEggAnimation, pc1642-1909):
//!   `LOADB R81 false` .. `CAPTURE ref 81` (inside a for-loop arm) ..
//!   `JUMPIF R81 -> 1909; RenderStepped:Wait(); JUMPBACK`. R81 still held a
//!   stale name from an earlier scope, so the by-ref literal was parked, the
//!   loop header read the constant and `while not false` printed as
//!   `while true`, hanging the normal hatch path.
//! * upval_snapshot (StealAnEgg MutationConsumableFeedback runScene callback,
//!   pc0-2): `GETUPVAL R2 U0; SUB R1 R0 - R2; SETUPVAL R0 U0`. The parked
//!   `dt = t - last` was inlined after `last = t`, so every use read 0.
//! * sakura (Sakura incubator buildTree, pc107-146): `LOADNIL R5; SETUPVAL R5
//!   U11; JUMPIFNOT R0` then the arm uses R5 only as a call scratch register.
//!   R5 was pinned across the arm, so `Instance.new` was assigned as a value,
//!   the constructor result was dropped and `.Name = "ChargeGlow"` was lost.

const EGG_OPENING: &[u8] = include_bytes!("fixtures/combine7r_egg_opening.luac");
const MUTATION_FEEDBACK: &[u8] = include_bytes!("fixtures/upval_snapshot_mutation_feedback.luac");
const SAKURA: &[u8] = include_bytes!("fixtures/andchain_callfb_sakura_incubator.luac");

fn decompiled(bytes: &[u8]) -> String {
    crate::decompile(bytes).expect("fixture decompiles")
}

fn ident_after<'a>(s: &'a str, prefix: &str) -> Option<&'a str> {
    let rest = s.strip_prefix(prefix)?;
    let end = rest
        .find(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
        .unwrap_or(rest.len());
    (end > 0).then(|| &rest[..end])
}

#[test]
fn egg_opening_wait_loop_keeps_its_ref_captured_flag() {
    let out = decompiled(EGG_OPENING);
    let lines: Vec<&str> = out.lines().map(str::trim).collect();
    let mut checked = 0;
    for (i, l) in lines.iter().enumerate() {
        // Both `Audio.Play(<sound>, script, 1, 0.3)` sites are followed by the
        // wait-until-hidden loop.
        if !(l.starts_with("Audio.Play(") && l.ends_with(", script, 1, 0.3)")) {
            continue;
        }
        let next = lines[i + 1];
        assert_ne!(
            next, "while true do",
            "wait loop after line {i} lost its condition:\n{}",
            lines[i.saturating_sub(12)..(i + 4).min(lines.len())].join("\n")
        );
        let flag = ident_after(next, "while not ")
            .unwrap_or_else(|| panic!("expected `while not <flag> do`, got `{next}`"));
        assert!(
            lines.iter().any(|x| *x == format!("local {flag} = false")),
            "flag `{flag}` has no `local {flag} = false` declaration"
        );
        assert!(
            lines.iter().any(|x| *x == format!("{flag} = true")),
            "flag `{flag}` is never set by the closure"
        );
        checked += 1;
    }
    assert_eq!(checked, 2, "expected both Audio.Play wait loops");
}

#[test]
fn upvalue_snapshot_is_bound_before_the_upvalue_is_overwritten() {
    let out = decompiled(MUTATION_FEEDBACK);
    let lines: Vec<&str> = out.lines().map(str::trim).collect();
    // The runScene callback opens `local <dt> = arg1 - <last>` then
    // `<last> = arg1`.
    let (i, dt, last) = lines
        .iter()
        .enumerate()
        .find_map(|(i, l)| {
            let dt = ident_after(l, "local ")?;
            let rest = l.strip_prefix(&format!("local {dt} = arg1 - "))?;
            let last = ident_after(rest, "")?;
            (rest == last && lines.get(i + 1) == Some(&format!("{last} = arg1").as_str()))
                .then_some((i, dt, last))
        })
        .unwrap_or_else(|| {
            let at = lines.iter().position(|l| l.ends_with(" = arg1")).unwrap_or(0);
            panic!(
                "no `local dt = arg1 - last` before `last = arg1`:\n{}",
                lines[at.saturating_sub(4)..(at + 6).min(lines.len())].join("\n")
            )
        });
    let stale = format!("(arg1 - {last})");
    assert!(
        !lines[i..].iter().any(|l| l.contains(&stale)),
        "`{stale}` still read after `{last} = arg1` (always 0)"
    );
    assert!(
        lines[i + 2..].iter().filter(|l| l.contains(dt)).count() >= 3,
        "snapshot `{dt}` is not used by the callback"
    );
}

#[test]
fn sakura_charge_glow_attachment_keeps_its_constructor_result() {
    let out = decompiled(SAKURA);
    let lines: Vec<&str> = out.lines().map(str::trim).collect();
    let at = lines
        .iter()
        .position(|l| l.contains("Instance.new(\"Attachment\")") && lines.iter().any(|_| true))
        .expect("an Attachment is built");
    // The arm: `att = Instance.new("Attachment"); att.Name = "ChargeGlow"`.
    let glow = lines
        .iter()
        .position(|l| l.ends_with(".Name = \"ChargeGlow\""))
        .unwrap_or_else(|| panic!("`.Name = \"ChargeGlow\"` lost:\n{}", out));
    let att = lines[glow].strip_suffix(".Name = \"ChargeGlow\"").unwrap();
    let decl = lines[..glow]
        .iter()
        .rposition(|l| {
            *l == format!("local {att} = Instance.new(\"Attachment\")")
                || *l == format!("{att} = Instance.new(\"Attachment\")")
        })
        .unwrap_or_else(|| {
            panic!(
                "`{att}` is not the Attachment:\n{}",
                lines[glow.saturating_sub(6)..glow + 1].join("\n")
            )
        });
    assert!(decl >= at);
    // The constructor is never held as a bare function value or called as a
    // statement with its result thrown away.
    assert!(
        !lines.iter().any(|l| l.ends_with("= Instance.new") || l.ends_with("= Vector3.new")),
        "constructor held as a value"
    );
    assert!(
        !lines.iter().any(|l| l.ends_with("(\"Attachment\")") && !l.contains('=')),
        "Attachment constructor called as a bare statement"
    );
    // The light is parented to the attachment and stored in the upvalue.
    let tail = lines[glow..(glow + 14).min(lines.len())].join("\n");
    assert!(tail.contains("Instance.new(\"PointLight\")"), "{tail}");
    assert!(tail.contains(&format!(".Parent = {att}")), "{tail}");
}
