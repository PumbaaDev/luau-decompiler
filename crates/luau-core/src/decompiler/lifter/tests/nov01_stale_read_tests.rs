// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 PumbaaDev - https://github.com/PumbaaDev/luau-decompiler

//! Parked field reads must not float past a call or a store that can change
//! them (1 Nov 2026). Fixtures are compiled with luau-compile v6 `-O2` from
//! the source quoted on each test; every expected order was checked against
//! the bytecode.

const BEFORE_CALL: &[u8] = include_bytes!("fixtures/stale_read_before_call.luac");
const BEFORE_STORE: &[u8] = include_bytes!("fixtures/stale_read_before_store.luac");
const BEFORE_TESTED_CALL: &[u8] = include_bytes!("fixtures/stale_read_before_tested_call.luac");
const MINUTES_HOURS: &[u8] = include_bytes!("fixtures/minutes_hours_ladder.luac");
const PARAM_TERNARY_WHILE: &[u8] = include_bytes!("fixtures/param_ternary_in_while.luac");

fn dec(b: &[u8]) -> String {
    crate::decompile(b).expect("fixture decompiles")
}

fn flat(s: &str) -> String {
    s.split_whitespace().collect::<Vec<_>>().join(" ")
}

/// Index of the first line containing `needle`, or a panic naming it.
fn line_of(out: &str, needle: &str) -> usize {
    out.lines()
        .position(|l| l.contains(needle))
        .unwrap_or_else(|| panic!("missing `{needle}`:\n{out}"))
}

/// ```lua
/// local t, f = ...
/// local c = t.x
/// f()
/// print(c)
/// ```
#[test]
fn field_read_is_bound_before_a_statement_call() {
    let out = dec(BEFORE_CALL);
    assert!(
        line_of(&out, "= v0.x") < line_of(&out, "v1()"),
        "read moved past the call:\n{out}"
    );
    assert!(
        !out.contains("print(v0.x)"),
        "read inlined after the call:\n{out}"
    );
}

/// ```lua
/// local t, u = ...
/// local c = t.x
/// t.x = 5
/// print(c)
/// local d = t[u]
/// u.y = 1
/// print(d)
/// ```
#[test]
fn field_and_index_reads_are_bound_before_a_store() {
    let out = dec(BEFORE_STORE);
    assert!(
        line_of(&out, "= v0.x") < line_of(&out, "v0.x = 5"),
        "t.x read after the store:\n{out}"
    );
    assert!(
        line_of(&out, "= v0[v1]") < line_of(&out, "v1.y = 1"),
        "t[u] read after the store:\n{out}"
    );
    assert!(
        !out.contains("print(v0.x)") && !out.contains("print(v0[v1])"),
        "inlined:\n{out}"
    );
}

/// ```lua
/// local x, base, list = ...
/// local c = base.Color
/// local g = x:Find()
/// if g then ... end
/// ```
/// The CALL's result is tested by the next jump, which exempted the whole
/// flush and moved `base.Color` after `Find()` (bytecode: pc2 GETTABLEKS
/// before pc4 NAMECALL).
#[test]
fn field_read_is_bound_before_a_call_whose_result_is_tested() {
    let out = dec(BEFORE_TESTED_CALL);
    assert!(
        line_of(&out, "= v1.Color") < line_of(&out, "v0:Find()"),
        "Color read after Find:\n{out}"
    );
}

/// ```lua
/// local minutes = math.max(math.floor(total), 0) // 60
/// local value = minutes
/// local unit = minutes == 1 and "Minute" or "Minutes"
/// if minutes >= 60 and minutes % 60 == 0 then
///   value = minutes // 60
///   unit = value == 1 and "Hour" or "Hours"
/// end
/// ```
#[test]
fn ladder_rewrites_its_copy_and_unit_inside_the_guard() {
    let f = flat(&dec(MINUTES_HOURS));
    assert!(
        f.contains(r#"== 1 and "Minute" or "Minutes""#),
        "minute unit lost:\n{f}"
    );
    assert!(
        f.contains(r#"== 1 and "Hour" or "Hours""#),
        "hour unit lost:\n{f}"
    );
    assert!(f.contains("% 60 == 0"), "the %60 guard lost:\n{f}");
}

/// ```lua
/// local dots, x = ...
/// while x do
///   dots = dots < 3 and dots + 1 or 0
///   print(dots)
/// end
/// ```
#[test]
fn param_ternary_in_a_loop_is_written_back() {
    let f = flat(&dec(PARAM_TERNARY_WHILE));
    assert!(
        f.contains("while v1 do v0 = v0 < 3 and v0 + 1 or 0 print(v0) end"),
        "write-back lost:\n{f}"
    );
}
