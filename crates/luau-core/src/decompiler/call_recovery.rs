// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 PumbaaDev - https://github.com/PumbaaDev/luau-decompiler

//! Counts, per chunk, how many protos emitted FEWER calls than their bytecode
//! contains.
//!
//! ── WHY THIS EXISTS ─────────────────────────────────────────────────────
//! A dropped function body leaves no undefined name, no bad call and no
//! discarded value, so every existing semantic check scores it CLEAN. Measured
//! on the 1,143-file corpus: 8 protos emit ZERO calls where the bytecode has
//! three or more (`99_BeequipTypes::_CheckReqs` loses 20,
//! `277_DragManager::OnInputBegin` loses 15), and 27 more emit under half.
//! Twenty-nine files, none of them reported by anything.
//!
//! The comparison needs no ground truth, no model and no judgement: the
//! bytecode states how many calls a function makes and the AST states how many
//! were emitted. A function that makes twenty calls and emits none is broken by
//! inspection.
//!
//! ── COUNTING RULE, AND THE MISTAKE IT ENCODES ───────────────────────────
//! Only `LuauOpcode::Call` counts on the bytecode side. `obj:Method()` compiles
//! to NAMECALL FOLLOWED BY CALL - two instructions for one call expression -
//! and counting both inflates every method call by one, which manufactured a
//! ten-file "dropped call" result that was entirely a miscount. Every call,
//! plain or method, terminates in exactly one CALL.
//!
//! Closure bodies are excluded on the AST side because `Expr::Function` is a
//! separate proto, counted on its own.

use std::cell::RefCell;

thread_local! {
    /// (protos short of their call count, total calls missing)
    static DEFICIT: RefCell<(usize, usize)> = const { RefCell::new((0, 0)) };
    /// Proto indices already counted for this chunk.
    ///
    /// A proto can be lifted MORE THAN ONCE - `lv_0905_LocalCubs` lifts proto
    /// #0 three times, and each pass recorded the same deficit, so the header
    /// read "3 proto(s) emitted 30 fewer call(s)" for ONE function losing 10.
    /// That is a counting error, not three defects: it inflated both the proto
    /// count and the call count threefold and made a single-function problem
    /// look like a file-wide collapse. Counting each proto index once states
    /// what is actually true. The repeated lift is a separate matter and is
    /// left alone here - this module measures, it does not schedule.
    static COUNTED: RefCell<std::collections::HashSet<usize>> =
        RefCell::new(std::collections::HashSet::new());
    /// Every proto index the lifter entered for this chunk (see
    /// [`dropped_protos`]).
    static LIFTED: RefCell<std::collections::HashSet<usize>> =
        RefCell::new(std::collections::HashSet::new());
}

/// Reset at the start of a chunk. Without this the counts accumulate across
/// files in a batch run and every file after the first reports the corpus.
pub fn reset() {
    DEFICIT.with(|d| *d.borrow_mut() = (0, 0));
    COUNTED.with(|c| c.borrow_mut().clear());
    LIFTED.with(|l| l.borrow_mut().clear());
}

/// Called once per proto lift (every lift, including re-lifts).
pub fn note_lifted(proto_index: usize) {
    LIFTED.with(|l| {
        l.borrow_mut().insert(proto_index);
    });
}

/// Kill switch for the whole-function-dropped gate (header line, recovered
/// bodies, semantic finding): `LUAU_NO_DROPPED_PROTO`.
pub fn dropped_gate_enabled() -> bool {
    std::env::var_os("LUAU_NO_DROPPED_PROTO").is_none()
}

/// WHOLE FUNCTIONS THE OUTPUT NEVER CONTAINS (p6 family L).
///
/// The call-recovery count above only sees protos the lifter ENTERED. A
/// proto whose NEWCLOSURE/DUPCLOSURE sits in a block the lifter discarded is
/// never entered, so it emits nothing and nothing counts it: svc_120_00174's
/// VM dispatcher `sb` (proto 79) lifted its `s <= 25` arm as `continue`, and
/// that arm held `NEWCLOSURE P0` = proto 78 `__index` (186 CALLs). The header
/// said "4 protos emitted 65 fewer calls" and never mentioned the 186.
///
/// Reachability walks the serialized per-proto child lists from `<main>`
/// (independent of the opcode map). A reachable proto that was never lifted
/// is a dropped function. Chunks whose child lists are all empty (stripped
/// containers) cannot be walked and report nothing rather than guess; an
/// out-of-range child index is malformed data and also reports nothing.
/// Returns the dropped proto indices in ascending order.
pub fn dropped_protos(chunk: &crate::parser::types::Chunk) -> Vec<usize> {
    let n = chunk.protos.len();
    let main = chunk.main_proto as usize;
    if main >= n || chunk.protos.iter().all(|p| p.child_protos.is_empty()) {
        return Vec::new();
    }
    let mut seen = vec![false; n];
    let mut stack = vec![main];
    seen[main] = true;
    while let Some(p) = stack.pop() {
        for &c in &chunk.protos[p].child_protos {
            let c = c as usize;
            if c >= n {
                return Vec::new();
            }
            if !seen[c] {
                seen[c] = true;
                stack.push(c);
            }
        }
    }
    LIFTED.with(|l| {
        let l = l.borrow();
        (0..n)
            .filter(|&i| seen[i] && i != main && !l.contains(&i))
            .collect()
    })
}

/// The bytecode CALL count of one proto (dead-guard rule not applied: this is
/// for the dropped-function header, where the whole body is missing).
pub fn bytecode_call_count(proto: &crate::parser::types::Proto) -> usize {
    use crate::parser::opcodes::LuauOpcode;
    let mut n = 0usize;
    let mut i = 0usize;
    while i < proto.code.len() {
        let op = LuauOpcode::from_u8((proto.code[i] & 0xFF) as u8);
        if op == LuauOpcode::Call {
            n += 1;
        }
        i += if op.has_aux() { 2 } else { 1 };
    }
    n
}

/// THRESHOLDED ON PURPOSE, to what has been verified by inspection.
///
/// Any-deficit reporting flags 95 files; the shape actually demonstrated -
/// a body that emits none or under half of its calls - is 29. The gap is
/// small shortfalls in large functions, e.g. `23_Invisicam::Update@395`
/// emitting 20 of 21, which is far likelier a counting edge (dead code, a
/// fused builtin, an unreachable path) than a dropped body, and has NOT been
/// shown to be a defect.
///
/// Reporting those as defects would assert 95 on the strength of evidence for
/// 29. They are UNADJUDICATED, not dismissed: raise this threshold and they
/// reappear.
/// `who` names the proto. It is not used for counting; it exists because the
/// header reports HOW MANY protos came up short and never WHICH, and every
/// rotation that tried to identify one by pairing counts across a print
/// supplied the identifier by assumption and got it wrong. Set
/// `LUAU_CALL_SHORT` and the proto names itself.
pub fn record(proto_index: usize, who: &str, bytecode_calls: usize, emitted_calls: usize) {
    // Un-thresholded view for receipts: every lift of every proto, so a
    // shortfall under the gutted/halved threshold is visible too.
    if std::env::var_os("LUAU_CALL_ALL").is_some() {
        eprintln!(
            "CALL-ALL  {}  bytecode={} emitted={}",
            who, bytecode_calls, emitted_calls
        );
    }
    if emitted_calls >= bytecode_calls {
        return;
    }
    let gutted = emitted_calls == 0 && bytecode_calls >= 3;
    let halved = bytecode_calls >= 4 && emitted_calls * 2 < bytecode_calls;
    if !(gutted || halved) {
        return;
    }
    if std::env::var("LUAU_CALL_SHORT").is_ok() {
        eprintln!(
            "CALL-SHORT  {}  bytecode={} emitted={} missing={}",
            who,
            bytecode_calls,
            emitted_calls,
            bytecode_calls - emitted_calls
        );
    }
    // One proto, one count - however many times it was lifted.
    if !COUNTED.with(|c| c.borrow_mut().insert(proto_index)) {
        return;
    }
    DEFICIT.with(|d| {
        let mut d = d.borrow_mut();
        d.0 += 1;
        d.1 += bytecode_calls - emitted_calls;
    });
}

/// `(protos_short, calls_missing)` for the chunk lifted so far.
pub fn snapshot() -> (usize, usize) {
    DEFICIT.with(|d| *d.borrow())
}

/// Header line naming the dropped functions, or `None` when there are none.
/// `semantic_check::check_dropped_functions` reads the first number back.
/// Lists at most six protos; the count and the call total cover all of them.
pub fn dropped_header_line(
    chunk: &crate::parser::types::Chunk,
    dropped: &[usize],
) -> Option<String> {
    if dropped.is_empty() {
        return None;
    }
    let calls: usize = dropped
        .iter()
        .map(|&p| bytecode_call_count(&chunk.protos[p]))
        .sum();
    let mut names: Vec<String> = dropped
        .iter()
        .take(6)
        .map(|&p| {
            let pr = &chunk.protos[p];
            format!(
                "#{} {}@{} ({} calls)",
                p,
                pr.debug_name.as_deref().unwrap_or("?"),
                pr.line_defined,
                bytecode_call_count(pr)
            )
        })
        .collect();
    if dropped.len() > 6 {
        names.push(format!("+{} more", dropped.len() - 6));
    }
    Some(format!(
        "-- dropped functions: {} proto(s) never emitted, {} call(s) in total: {}\n",
        dropped.len(),
        calls,
        names.join(", ")
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::parser::types::{Chunk, Proto};

    fn proto(children: &[u32], calls: usize, name: &str) -> Proto {
        // CALL is opcode 21 in canonical numbering; A=0 B=1 C=1.
        let call = crate::parser::opcodes::LuauOpcode::Call as u32 | (1 << 16) | (1 << 24);
        Proto {
            max_stack_size: 2,
            num_params: 0,
            num_upvalues: 0,
            is_vararg: false,
            flags: 0,
            typeinfo: None,
            code: vec![call; calls],
            constants: Vec::new(),
            child_protos: children.to_vec(),
            line_defined: 7,
            debug_name: Some(name.to_string()),
            line_info: None,
            debug_info: None,
        }
    }

    /// main(3) -> {1, 2}, 1 -> {0}. Lifted: 3 and 1 only, so 2 (a sibling whose
    /// creating code was lost) and 0 (a child of a lifted proto) are dropped.
    fn chunk() -> Chunk {
        Chunk {
            version: 6,
            types_version: 0,
            strings: Vec::new(),
            protos: vec![
                proto(&[], 4, "inner"),
                proto(&[0], 1, "mid"),
                proto(&[], 186, "__index"),
                proto(&[1, 2], 2, "main"),
            ],
            main_proto: 3,
        }
    }

    #[test]
    fn reachable_protos_never_lifted_are_reported() {
        reset();
        note_lifted(3);
        note_lifted(1);
        assert_eq!(dropped_protos(&chunk()), vec![0, 2]);
    }

    #[test]
    fn nothing_is_reported_when_every_proto_was_lifted() {
        reset();
        for p in 0..4 {
            note_lifted(p);
        }
        assert!(dropped_protos(&chunk()).is_empty());
    }

    #[test]
    fn stripped_child_lists_report_nothing() {
        // Roblox-era containers with empty child lists cannot be walked.
        let mut c = chunk();
        for p in &mut c.protos {
            p.child_protos.clear();
        }
        reset();
        note_lifted(3);
        assert!(dropped_protos(&c).is_empty());
    }

    #[test]
    fn reset_forgets_the_previous_chunk() {
        reset();
        for p in 0..4 {
            note_lifted(p);
        }
        reset();
        note_lifted(3);
        assert_eq!(dropped_protos(&chunk()), vec![0, 1, 2]);
    }

    #[test]
    fn header_line_names_the_dropped_protos_and_their_calls() {
        let line = dropped_header_line(&chunk(), &[2]).expect("a line");
        assert_eq!(
            line,
            "-- dropped functions: 1 proto(s) never emitted, 186 call(s) in total: \
             #2 __index@7 (186 calls)\n"
        );
        assert!(dropped_header_line(&chunk(), &[]).is_none());
    }
}
