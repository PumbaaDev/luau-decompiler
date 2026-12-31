// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 PumbaaDev - https://github.com/PumbaaDev/luau-decompiler

//! p9 w23, family H: loop re-reads lost / branch inverted in loops.
//!
//! Fixtures are real captured scripts (`luau-compile` was not available):
//! * `p9w23_pet_rig.luac`: proto 17 (`[L434]`, the closure spawned by
//!   `WaitForPartsThenApply`) is
//!   `while os.clock() < deadline do
//!        if not m.Parent then break end
//!        if m.PrimaryPart or m:FindFirstChildWhichIsA("BasePart", true) then
//!            tbl9[m] = nil; Apply(...); return
//!        end
//!        task.wait(0.1)
//!    end
//!    tbl9[m] = nil`
//!   The found-body ends in RETURN, so it is a hole between body blocks; the
//!   latch (`task.wait`) does work of its own. The while-do path lifted the
//!   blocks one at a time: the hole was printed after the loop (apply on
//!   TIMEOUT, a second `tbl9[m] = nil`) and the skip over it became a
//!   `continue` that jumped over `task.wait` and the clock update (a hang).
//! * `p9w23_tile_finish.luac`: proto 13 `Finish` polls
//!   `while not self.RevealedAll and time() - t0 < 4 do task.wait(0.1) end`.

const RIG: &[u8] = include_bytes!("fixtures/p9w23_pet_rig.luac");
const TILE: &[u8] = include_bytes!("fixtures/p9w23_tile_finish.luac");

fn rig_out() -> String {
    crate::decompile(RIG).expect("rig fixture decompiles")
}

/// The lines of `out` from the line containing `start` up to (excluding) the
/// next line that starts at column 0 after it.
fn top_level_item<'a>(out: &'a str, start: &str) -> Vec<&'a str> {
    let lines: Vec<&str> = out.lines().collect();
    let i = lines
        .iter()
        .position(|l| l.contains(start))
        .unwrap_or_else(|| panic!("`{start}` not in output:\n{out}"));
    let mut v = vec![lines[i]];
    for l in &lines[i + 1..] {
        if !l.is_empty() && !l.starts_with(' ') && !l.starts_with("end") {
            break;
        }
        v.push(l);
        if *l == "end" {
            break;
        }
    }
    v
}

fn indent(l: &str) -> usize {
    l.len() - l.trim_start().len()
}

#[test]
fn rig_poll_loop_has_no_continue_and_keeps_its_wait() {
    let out = rig_out();
    let f = top_level_item(&out, "local function WaitForPartsThenApply");
    let text = f.join("\n");
    assert!(
        !f.iter().any(|l| l.trim() == "continue"),
        "the poll loop must not `continue` over task.wait:\n{text}"
    );
    assert!(text.contains("task.wait(0.1)"), "{text}");
}

#[test]
fn rig_apply_runs_inside_the_loop_not_after_it() {
    let out = rig_out();
    let f = top_level_item(&out, "local function WaitForPartsThenApply");
    let text = f.join("\n");
    let w = f
        .iter()
        .position(|l| l.trim_start().starts_with("while "))
        .unwrap_or_else(|| panic!("no while loop:\n{text}"));
    let w_ind = indent(f[w]);
    let apply = f
        .iter()
        .position(|l| l.contains("ApplyMutationAura("))
        .unwrap_or_else(|| panic!("no apply call:\n{text}"));
    assert!(
        apply > w && indent(f[apply]) > w_ind,
        "ApplyMutationAura must run inside the loop body (part found), not after it:\n{text}"
    );
}

#[test]
fn rig_no_adjacent_duplicate_nil_store() {
    let out = rig_out();
    let lines: Vec<&str> = out.lines().map(str::trim).collect();
    let dup = lines
        .windows(2)
        .any(|w| w[0] == w[1] && w[0].ends_with("= nil") && w[0].contains('['));
    assert!(!dup, "adjacent duplicate table nil-store in:\n{out}");
    // Both real stores (found arm and timeout path) must still be there.
    let f = top_level_item(&out, "local function WaitForPartsThenApply");
    let n = f.iter().filter(|l| l.contains("tbl9[arg1] = nil")).count();
    assert_eq!(n, 2, "bytecode has two SETTABLE..nil stores:\n{}", f.join("\n"));
}

#[test]
fn tile_finish_poll_rereads_the_field_each_pass() {
    let out = crate::decompile(TILE).expect("tile fixture decompiles");
    let lines: Vec<&str> = out.lines().collect();
    // The poll loop is the `while` whose body calls `task.wait(0.1)`.
    let mut found = false;
    for (i, l) in lines.iter().enumerate() {
        if !l.trim_start().starts_with("while ") {
            continue;
        }
        let ind = indent(l);
        let body: Vec<&str> = lines[i + 1..]
            .iter()
            .copied()
            .take_while(|b| !(indent(b) == ind && b.trim() == "end"))
            .collect();
        if !body.iter().any(|b| b.contains("(0.1)")) {
            continue;
        }
        found = true;
        assert!(
            body.iter().any(|b| b.trim().ends_with("= self.RevealedAll")),
            "poll loop never re-reads self.RevealedAll (runs once):\n{out}"
        );
        assert!(
            !body.iter().any(|b| b.trim() == "continue"),
            "a `continue` would skip the re-read:\n{out}"
        );
    }
    assert!(found, "no poll loop found:\n{out}");
}
