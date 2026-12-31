// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 PumbaaDev - https://github.com/PumbaaDev/luau-decompiler

//! Compound `if` conditions with an `else`, and `x ~= nil and x:IsA(..) and x
//! or nil` values (1 Nov 2026). Fixtures are compiled with luau-compile v6
//! from the source quoted on each test. Every one was wrong in the control
//! build `b6079b2`: both arms ran unconditionally, the else was nested inside
//! the first link, a loop got a fake `continue`, or the value was dropped.

const AND_ELSE: &[u8] = include_bytes!("fixtures/compound_if_and_else.luac");
const OR3_NIL_ELSE: &[u8] = include_bytes!("fixtures/compound_if_or3_nil_else.luac");
const NOTOR_ELSE: &[u8] = include_bytes!("fixtures/compound_if_notor_else.luac");
const LOOP_OR3_ELSE: &[u8] = include_bytes!("fixtures/compound_if_loop_or3_else.luac");
const LOOP_THREADED: &[u8] = include_bytes!("fixtures/compound_if_loop_or3_threaded_merge.luac");
const ISA_CALL_ARG: &[u8] = include_bytes!("fixtures/compound_if_isa_value_call_arg.luac");
const ISA_LOCAL: &[u8] = include_bytes!("fixtures/compound_if_isa_value_local.luac");

fn dec(b: &[u8]) -> String {
    crate::decompile(b).expect("fixture decompiles")
}

/// Squash whitespace so the asserts read as Luau.
fn flat(s: &str) -> String {
    s.split_whitespace().collect::<Vec<_>>().join(" ")
}

/// `if a and b then f(false) else f(true) end g()`
#[test]
fn and_condition_keeps_its_else() {
    let out = flat(&dec(AND_ELSE));
    assert!(
        out.contains("if arg1 and arg2 then arg3(false) else arg3(true) end arg4()"),
        "{out}"
    );
}

/// `if a == nil or b == nil or c == nil then f(false) else f(true) end g()`
#[test]
fn three_link_or_keeps_its_else() {
    let out = flat(&dec(OR3_NIL_ELSE));
    assert!(
        out.contains(
            "if arg1 == nil or arg2 == nil or arg3 == nil then arg4(false) else arg4(true) end arg5()"
        ),
        "{out}"
    );
}

/// `if not a or not b then f(false) else f(true) end g()`
#[test]
fn negated_or_links_keep_their_else() {
    let out = flat(&dec(NOTOR_ELSE));
    assert!(
        out.contains("if not arg1 or not arg2 then arg3(false) else arg3(true) end arg4()"),
        "{out}"
    );
}

/// In a loop: `if k.P == nil or k.Parent == nil or c == nil then f(v, false)
/// else f(v, true) end` under `if b then`, then `g(v)`. No `continue`.
///
/// The arms currently read `local P = k.P` .. `P = v3; P(v, false)`: the
/// compare operand's register is reused for the call, and naming it is noise
/// but the same behaviour (checked by hand, 1 Nov 2026; the control build
/// prints the same names). A rule that dropped that name added 14 defect rows
/// on the games corpus, so this asserts the structure, not the naming.
#[test]
fn loop_or_chain_keeps_its_else_and_no_continue() {
    let out = flat(&dec(LOOP_OR3_ELSE));
    assert!(
        out.contains("if k.P == nil or k.Parent == nil or v2 == nil then"),
        "{out}"
    );
    assert!(out.contains("(v, false) else"), "{out}");
    assert!(out.contains("(v, true) end end v4(v)"), "{out}");
    assert!(!out.contains("continue"), "{out}");
}

/// In a loop, the then-arm holds `if v.R then v.B.E = true end` whose false
/// edge the compiler threads straight to the merge. It must stay a nested
/// `if`, not `if not v.R then continue end` (which would skip `g(v)`).
///
/// The nested `if` currently reads `local R = v.R; if v.R then R = v.B; R.E =
/// true end`: same behaviour as `v.B.E = true` (checked by hand, 1 Nov 2026),
/// see the note on the test above.
#[test]
fn threaded_merge_edge_in_loop_arm_is_not_continue() {
    let out = flat(&dec(LOOP_THREADED));
    assert!(
        out.contains("if k.P == nil or k.Parent == nil or v2 == nil then v.R = false"),
        "{out}"
    );
    assert!(out.contains("if v.R then"), "{out}");
    assert!(
        out.contains(".E = true end else v.R = k.P.X - v2.X end end v3(v)"),
        "{out}"
    );
    assert!(!out.contains("continue"), "{out}");
}

/// `print(x ~= nil and x:IsA("BasePart") and x or nil)` with `x = ...`
#[test]
fn isa_and_or_nil_value_stays_the_call_argument() {
    let out = flat(&dec(ISA_CALL_ARG));
    assert!(
        out.contains("print(... ~= nil and (...):IsA(\"BasePart\") and ... or nil)"),
        "{out}"
    );
}

/// `local hrp = root ~= nil and root:IsA("BasePart") and root or nil`, read twice.
#[test]
fn isa_and_or_nil_value_is_one_local_read_twice() {
    let out = flat(&dec(ISA_LOCAL));
    assert!(
        out.contains(
            "local HumanoidRootPart2 = HumanoidRootPart ~= nil and HumanoidRootPart:IsA(\"BasePart\") and HumanoidRootPart or nil print(HumanoidRootPart2) print(HumanoidRootPart2)"
        ),
        "{out}"
    );
}
