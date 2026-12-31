// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 PumbaaDev - https://github.com/PumbaaDev/luau-decompiler

use std::collections::{BTreeMap, BTreeSet, HashMap, VecDeque};

use crate::limits;
use crate::parser::opcodes::LuauOpcode;
use crate::parser::types::*;

/// A basic block in the control flow graph
#[derive(Debug, Clone)]
pub struct BasicBlock {
    pub id: usize,
    /// Instruction range [start, end) in the proto's code array
    pub start: usize,
    pub end: usize,
    pub successors: Vec<usize>,
    pub predecessors: Vec<usize>,
    /// PC of this block's last real instruction, found by the forward,
    /// instruction-aligned walk in [`ControlFlowGraph::build`].
    ///
    /// This is the block's branch instruction when the block ends in one. It is
    /// stored rather than recomputed because the same value cannot be derived
    /// by stepping backward from `end`: see the comment at the walk itself.
    /// `None` only for a block whose walk produced nothing (empty or malformed
    /// range), never for a block that ends in a branch.
    pub branch_pc: Option<usize>,
}

/// Complete control flow graph for a function
#[derive(Debug)]
pub struct ControlFlowGraph {
    pub blocks: BTreeMap<usize, BasicBlock>,
    pub entry: usize,
    pub pc_to_block: HashMap<usize, usize>,
}

impl ControlFlowGraph {
    /// Build a CFG from a proto's instruction stream
    pub fn build(proto: &Proto) -> Self {
        let code = &proto.code;
        if code.is_empty() {
            return Self {
                blocks: BTreeMap::new(),
                entry: 0,
                pc_to_block: HashMap::new(),
            };
        }

        // Step 1: Find block leaders
        //
        // LUAU_LEADER_TRACE reports every leader with the pc and opcode that
        // created it. A boundary between two consecutive MOVEs in straight-line
        // code is not something the emitted Lua can explain, so this is the
        // only place that can say why one exists.
        let leader_trace = std::env::var("LUAU_LEADER_TRACE").is_ok();
        let mut leaders = BTreeSet::new();
        leaders.insert(0);

        let mut pc = 0usize;
        while pc < code.len() {
            let insn = code[pc];
            let op = LuauOpcode::from_u8(insn_op(insn));
            let d = insn_d(insn);
            let e = insn_e(insn);
            let next_pc = if op.has_aux() { pc + 2 } else { pc + 1 };

            match op {
                LuauOpcode::Jump | LuauOpcode::JumpBack => {
                    let target = (pc as i32 + d as i32 + 1) as usize;
                    if target < code.len() {
                        leaders.insert(target);
                    }
                    if next_pc < code.len() {
                        leaders.insert(next_pc);
                    }
                }
                LuauOpcode::JumpX => {
                    let target = (pc as i32 + e + 1) as usize;
                    if target < code.len() {
                        leaders.insert(target);
                    }
                    if next_pc < code.len() {
                        leaders.insert(next_pc);
                    }
                }
                LuauOpcode::JumpIf
                | LuauOpcode::JumpIfNot
                | LuauOpcode::JumpIfEq
                | LuauOpcode::JumpIfLE
                | LuauOpcode::JumpIfLT
                | LuauOpcode::JumpIfNotEq
                | LuauOpcode::JumpIfNotLE
                | LuauOpcode::JumpIfNotLT
                | LuauOpcode::JumpXEqKNil
                | LuauOpcode::JumpXEqKB
                | LuauOpcode::JumpXEqKN
                | LuauOpcode::JumpXEqKS
                | LuauOpcode::ForNLoop
                | LuauOpcode::ForGLoop
                | LuauOpcode::Deprecated61 => {
                    // The compare-to-boolean idiom (`local x = a < b`) is a value
                    // computation, not control flow. Splitting it into blocks
                    // makes its two LOADB halves un-pairable downstream, so the
                    // comparison degenerates into a constant. Keep it whole; the
                    // lifter recognises the same exact shape and stores the
                    // comparison straight into the destination register.
                    //
                    // The same holds for an `and`/`or` chain - but only while
                    // the chain really is the sole way into its own span. When
                    // an *outside* jump lands in the middle of it, the span is
                    // shared with real control flow: suppressing the split
                    // deletes the leader that edge needs, the edge is dropped
                    // as dangling, and the block it pointed at becomes
                    // unreachable. Keep the boundaries in that case and let the
                    // value-join structuring handle the shape.
                    let keep_whole =
                        crate::analysis::bool_idiom::recognize_bool_idiom(code, pc).is_some()
                            || crate::analysis::bool_idiom::recognize_or_and_chain(code, pc)
                                .map_or(false, |c| {
                                    !crate::analysis::bool_idiom::span_has_external_entry(
                                        code, pc, c.end_pc,
                                    )
                                });
                    if std::env::var("LUAU_ORAND_TRACE").is_ok() && keep_whole {
                        eprintln!(
                            "ORAND_WHOLE proto={}@{} pc={} opcode={:?} kept_whole (target={} next={})",
                            proto.debug_name.as_deref().unwrap_or("?"),
                            proto.line_defined,
                            pc,
                            op,
                            (pc as i32 + d as i32 + 1),
                            next_pc
                        );
                    }
                    if keep_whole {
                        pc = next_pc;
                        continue;
                    }
                    // `x ~= nil and x:IsA(..) and x or nil` opened by a
                    // compare-to-constant jump: one value, lifted flat by the
                    // JumpXEqK arm. Split, its guards become an `if` whose
                    // merge sits on the fallback and the value is lost.
                    // `p and p:IsA(..) and p or nil` (an inlined `getPart`,
                    // BloxFruits ZiplineRider getShoulderAttachment) opens with
                    // JUMPIFNOT: split, the fallback LOADNIL ran after the arm
                    // and every later `if not t` read a constant nil.
                    if matches!(
                        op,
                        LuauOpcode::JumpIfNot
                            | LuauOpcode::JumpXEqKNil
                            | LuauOpcode::JumpXEqKB
                            | LuauOpcode::JumpXEqKN
                            | LuauOpcode::JumpXEqKS
                    ) || (crate::analysis::bool_idiom::is_compare_jump(op)
                        && crate::analysis::bool_idiom::cmp_andor_enabled())
                    {
                        if let Some((av, _)) =
                            crate::analysis::bool_idiom::recognize_guarded_and_or_value(
                                code,
                                pc,
                                code.len(),
                            )
                        {
                            pc = av.end_pc;
                            continue;
                        }
                        // The unguarded `s and s.Value or Color3.new()` too
                        // (BloxFruits AuraVisuals `enable`): split, the arm's
                        // `JUMPIF R6 -> join` left the region as an unlifted
                        // out-of-range jump and the fallback overwrote the value.
                        // `x ~= nil and x:FindFirstChild(..) or nil` (Ouwland
                        // NPC water-return, 146 copies) opens with JUMPXEQKNIL:
                        // split, the arm became `if x ~= nil then local t = ..
                        // end` and the join register was never assigned.
                        if (op == LuauOpcode::JumpIfNot
                            || crate::analysis::bool_idiom::is_compare_jump(op)
                            || (crate::analysis::bool_idiom::is_xeqk_jump(op)
                                && std::env::var_os("LUAU_NO_XEQK_ANDOR_WHOLE").is_none()))
                            && std::env::var("LUAU_NO_PLAIN_ANDOR_WHOLE").is_err()
                        {
                            if let Some(av) = crate::analysis::bool_idiom::recognize_and_or_value(
                                code,
                                pc,
                                code.len(),
                            ) {
                                pc = av.end_pc;
                                continue;
                            }
                        }
                    }
                    let mut target = (pc as i32 + d as i32 + 1) as usize;
                    // A d==0 conditional jump lands on its own fall-through, so
                    // the guard's two arms collapse onto one block and the body
                    // after it is orphaned. When that fall-through is a bare
                    // RETURN the compiler meant the instruction after it (the
                    // body) as the other arm: target pc+2, fall through to
                    // the RETURN at pc+1.
                    if d == 0
                        && !op.has_aux()
                        && next_pc < code.len()
                        && LuauOpcode::from_u8(insn_op(code[next_pc])) == LuauOpcode::Return
                    {
                        target = next_pc + 1;
                    }
                    if target < code.len() {
                        leaders.insert(target);
                    }
                    if next_pc < code.len() {
                        leaders.insert(next_pc);
                    }
                }
                // For-prep opcodes must start their own block so the structuring
                // pass can identify them via try_match_for_loop (which checks the
                // first instruction of each block).
                LuauOpcode::ForNPrep
                | LuauOpcode::ForGPrep
                | LuauOpcode::ForGPrepINext
                | LuauOpcode::ForGPrepNext => {
                    leaders.insert(pc); // prep itself is a leader
                    let target = (pc as i32 + d as i32 + 1) as usize;
                    if target < code.len() {
                        leaders.insert(target);
                    }
                    if next_pc < code.len() {
                        leaders.insert(next_pc);
                    }
                }
                LuauOpcode::Return => {
                    if next_pc < code.len() {
                        leaders.insert(next_pc);
                    }
                }
                _ => {}
            }
            pc = next_pc;
        }

        if leader_trace {
            let ls: Vec<usize> = leaders.iter().copied().collect();
            let _ = &ls;
            eprintln!(
                "LEADERS proto={}@{} {:?}",
                proto.debug_name.as_deref().unwrap_or("?"),
                proto.line_defined,
                ls
            );
        }
        // Step 2: Create blocks
        let leader_vec: Vec<usize> = leaders.iter().copied().collect();
        let mut blocks = BTreeMap::new();
        let mut pc_to_block = HashMap::new();

        for (i, &start) in leader_vec.iter().enumerate() {
            let end = if i + 1 < leader_vec.len() {
                leader_vec[i + 1]
            } else {
                code.len()
            };
            let block = BasicBlock {
                id: start,
                start,
                end,
                successors: Vec::new(),
                predecessors: Vec::new(),
                branch_pc: None,
            };
            for p in start..end {
                pc_to_block.insert(p, start);
            }
            blocks.insert(start, block);
        }

        // Step 3: Connect edges
        for &start in &leader_vec {
            // Bounds-checked lookup - `start` is always in `blocks` for
            // well-formed input (leader_vec seeds blocks), but prefer
            // graceful skip on malformed state.
            let block_end = match blocks.get(&start) {
                Some(b) => b.end,
                None => continue,
            };
            if block_end == 0 {
                continue;
            }

            // Find the last real instruction by walking the block FORWARD,
            // instruction-aligned. Stepping backwards and asking whether the
            // second-to-last word "has an AUX" is not decidable: that word may
            // itself be an AUX, and an AUX holding e.g. a constant index 7
            // decodes as GETGLOBAL, which does carry an AUX. A block ending
            // `GETTABLEKS <aux> JUMPIF` was therefore judged to end at the AUX,
            // so the conditional jump was never seen and the block lost its
            // branch edge entirely.
            let mut last_pc = start;
            let mut w = start;
            while w < block_end {
                last_pc = w;
                w += if LuauOpcode::from_u8(insn_op(code[w])).has_aux() {
                    2
                } else {
                    1
                };
            }

            // Publish it. The lifter used to re-derive this by stepping backward
            // from `end`, which is the exact mistake the comment above describes,
            // so it read an AUX payload as a comparison instruction and then
            // consumed the real branch word as that phantom instruction's
            // operand. Computing it once, forward, and storing it removes the
            // second, wrong derivation entirely.
            if let Some(b) = blocks.get_mut(&start) {
                b.branch_pc = Some(last_pc);
            }

            // Bounds-checked - malformed `block_end` could exceed code length.
            let insn = match code.get(last_pc) {
                Some(&i) => i,
                None => continue,
            };
            let op = LuauOpcode::from_u8(insn_op(insn));
            let d = insn_d(insn);
            let e = insn_e(insn);

            let mut successors = Vec::new();
            match op {
                LuauOpcode::Jump | LuauOpcode::JumpBack => {
                    let target = (last_pc as i32 + d as i32 + 1) as usize;
                    successors.push(target);
                }
                LuauOpcode::JumpX => {
                    let target = (last_pc as i32 + e + 1) as usize;
                    successors.push(target);
                }
                LuauOpcode::JumpIf
                | LuauOpcode::JumpIfNot
                | LuauOpcode::JumpIfEq
                | LuauOpcode::JumpIfLE
                | LuauOpcode::JumpIfLT
                | LuauOpcode::JumpIfNotEq
                | LuauOpcode::JumpIfNotLE
                | LuauOpcode::JumpIfNotLT
                | LuauOpcode::JumpXEqKNil
                | LuauOpcode::JumpXEqKB
                | LuauOpcode::JumpXEqKN
                | LuauOpcode::JumpXEqKS => {
                    if block_end < code.len() {
                        successors.push(block_end); // fallthrough
                    }
                    let mut target = (last_pc as i32 + d as i32 + 1) as usize;
                    // Same d==0 guard shape as the leader pass: fall through
                    // to the bare RETURN, branch to the body after it.
                    if d == 0
                        && !op.has_aux()
                        && block_end < code.len()
                        && LuauOpcode::from_u8(insn_op(code[block_end])) == LuauOpcode::Return
                    {
                        target = block_end + 1;
                    }
                    successors.push(target); // branch
                }
                LuauOpcode::ForNPrep
                | LuauOpcode::ForGPrep
                | LuauOpcode::ForGPrepINext
                | LuauOpcode::ForGPrepNext => {
                    if block_end < code.len() {
                        successors.push(block_end); // into loop
                    }
                    let target = (last_pc as i32 + d as i32 + 1) as usize;
                    successors.push(target); // skip loop
                }
                LuauOpcode::ForNLoop | LuauOpcode::ForGLoop | LuauOpcode::Deprecated61 => {
                    let target = (last_pc as i32 + d as i32 + 1) as usize;
                    successors.push(target); // loop back
                    if block_end < code.len() {
                        successors.push(block_end); // exit
                    }
                }
                LuauOpcode::Return => {} // no successors
                _ => {
                    if block_end < code.len() {
                        successors.push(block_end);
                    }
                }
            }

            let valid: Vec<usize> = successors
                .into_iter()
                .filter(|s| blocks.contains_key(s))
                .collect();
            // Bounds-checked: `start` comes from `leader_vec` which seeds
            // `blocks`; a missing entry here indicates malformed CFG state
            // (e.g. a block was removed mid-build). Skip rather than panic.
            if let Some(b) = blocks.get_mut(&start) {
                b.successors = valid.clone();
            } else {
                continue;
            }
            for &succ in &valid {
                // `valid` was filtered via `blocks.contains_key`, so a missing
                // entry would only happen under concurrent mutation, which
                // cannot occur (this is a single-threaded builder). Still,
                // prefer a graceful fallback over `.unwrap()` for robustness.
                if let Some(b) = blocks.get_mut(&succ) {
                    b.predecessors.push(start);
                }
            }
        }

        Self {
            blocks,
            entry: 0,
            pc_to_block,
        }
    }

    /// Immediate dominator of every reachable block.
    ///
    /// Bounded: at most one pass per block, and every step ticks the work
    /// budget. When either bound is hit the map is partial and the decode is
    /// marked degraded.
    pub fn compute_dominators(&self) -> HashMap<usize, usize> {
        let mut idom: HashMap<usize, usize> = HashMap::new();
        idom.insert(self.entry, self.entry);
        let rpo = self.reverse_postorder();
        let rpo_index: HashMap<usize, usize> =
            rpo.iter().enumerate().map(|(i, &id)| (id, i)).collect();

        // The iteration settles within (loop nesting + 3) passes, which is
        // never more than the block count plus three.
        let max_passes = rpo.len().saturating_add(3);
        let mut changed = true;
        let mut passes = 0usize;
        while changed {
            if passes == max_passes {
                crate::toggles::note_degraded();
                break;
            }
            passes += 1;
            changed = false;
            for &b in &rpo {
                if b == self.entry {
                    continue;
                }
                if limits::budget_tick().is_err() {
                    crate::toggles::note_degraded();
                    return idom;
                }
                let Some(block) = self.blocks.get(&b) else {
                    continue;
                };
                let mut new_idom: Option<usize> = None;
                for &p in &block.predecessors {
                    if !idom.contains_key(&p) {
                        continue;
                    }
                    new_idom = Some(match new_idom {
                        None => p,
                        Some(cur) => self.intersect(&idom, &rpo_index, cur, p),
                    });
                }
                if let Some(new) = new_idom {
                    if idom.get(&b) != Some(&new) {
                        idom.insert(b, new);
                        changed = true;
                    }
                }
            }
        }
        idom
    }

    /// Nearest common dominator of `a` and `b`. Each step climbs the tree, so
    /// two full climbs bound the walk; past that (or with the budget gone) the
    /// entry block, which dominates everything, is the answer.
    fn intersect(
        &self,
        idom: &HashMap<usize, usize>,
        rpo_index: &HashMap<usize, usize>,
        mut a: usize,
        mut b: usize,
    ) -> usize {
        let index = |n: usize| rpo_index.get(&n).copied().unwrap_or(usize::MAX);
        let mut steps = rpo_index.len().saturating_mul(2).saturating_add(2);
        while a != b {
            if steps == 0 || limits::budget_tick().is_err() {
                return self.entry;
            }
            steps -= 1;
            if index(a) > index(b) {
                a = *idom.get(&a).unwrap_or(&a);
            } else {
                b = *idom.get(&b).unwrap_or(&b);
            }
        }
        a
    }

    /// Reverse post-order of the blocks reachable from the entry. Iterative, so
    /// a chain of any length needs heap, not stack.
    pub fn reverse_postorder(&self) -> Vec<usize> {
        let mut visited = BTreeSet::from([self.entry]);
        let mut order = Vec::new();
        // (block, index of its next successor): the recursion made explicit.
        let mut stack = vec![(self.entry, 0usize)];
        while let Some(top) = stack.last_mut() {
            let (node, next) = *top;
            match self.blocks.get(&node).and_then(|b| b.successors.get(next)) {
                Some(&succ) => {
                    top.1 += 1;
                    if visited.insert(succ) {
                        stack.push((succ, 0));
                    }
                }
                None => {
                    stack.pop();
                    order.push(node);
                }
            }
        }
        order.reverse();
        order
    }

    pub fn find_loops(&self) -> Vec<NaturalLoop> {
        let idom = self.compute_dominators();
        let mut loops = Vec::new();
        for (&block_id, block) in &self.blocks {
            for &succ in &block.successors {
                if self.dominates(&idom, succ, block_id) {
                    let body = self.collect_loop_body(succ, block_id);
                    loops.push(NaturalLoop {
                        header: succ,
                        back_edge_source: block_id,
                        body,
                    });
                }
            }
        }
        loops
    }

    fn dominates(&self, idom: &HashMap<usize, usize>, a: usize, mut b: usize) -> bool {
        loop {
            if b == a {
                return true;
            }
            // Loop finding is edges times depth: it spends the same budget.
            if limits::budget_tick().is_err() {
                return false;
            }
            match idom.get(&b) {
                Some(&dom) if dom != b => b = dom,
                _ => return false,
            }
        }
    }

    fn collect_loop_body(&self, header: usize, back_edge_src: usize) -> BTreeSet<usize> {
        let mut body = BTreeSet::new();
        body.insert(header);
        if header == back_edge_src {
            return body;
        }
        body.insert(back_edge_src);
        let mut worklist = VecDeque::new();
        worklist.push_back(back_edge_src);
        while let Some(node) = worklist.pop_front() {
            if limits::budget_tick().is_err() {
                crate::toggles::note_degraded();
                break;
            }
            if let Some(block) = self.blocks.get(&node) {
                for &pred in &block.predecessors {
                    if body.insert(pred) {
                        worklist.push_back(pred);
                    }
                }
            }
        }
        body
    }

    /// Find the immediate post-dominator / merge point for a conditional branch.
    /// This is the first block reachable from BOTH successors.
    pub fn find_merge_point(&self, true_target: usize, false_target: usize) -> Option<usize> {
        // BFS from both targets, find first overlap
        let mut visited_true = BTreeSet::new();
        let mut visited_false = BTreeSet::new();
        let mut queue_true = VecDeque::new();
        let mut queue_false = VecDeque::new();

        visited_true.insert(true_target);
        visited_false.insert(false_target);
        queue_true.push_back(true_target);
        queue_false.push_back(false_target);

        // Check if one is directly the other
        if true_target == false_target {
            return Some(true_target);
        }

        // Rotation 134: why does this find no overlap? `LUAU_MERGEPT_TRACE=<blk>`
        // prints the successor sets for one conditional. r133 showed
        // `merge=None` for a two-arm branch whose register IS read afterwards,
        // so a join exists that this search does not reach.
        let mp_trace = std::env::var("LUAU_MERGEPT_TRACE")
            .ok()
            .and_then(|v| v.parse::<usize>().ok());
        if mp_trace.is_some() {
            let succ = |b: usize| -> Vec<usize> {
                self.blocks
                    .get(&b)
                    .map(|x| x.successors.clone())
                    .unwrap_or_default()
            };
            eprintln!(
                "MERGEPT	true={} succ={:?}	false={} succ={:?}",
                true_target,
                succ(true_target),
                false_target,
                succ(false_target)
            );
        }

        // Alternating BFS
        for _ in 0..self.blocks.len() * 2 {
            if let Some(node) = queue_true.pop_front() {
                if visited_false.contains(&node) {
                    return Some(node);
                }
                if let Some(block) = self.blocks.get(&node) {
                    for &succ in &block.successors {
                        if visited_true.insert(succ) {
                            queue_true.push_back(succ);
                        }
                    }
                }
            }
            if let Some(node) = queue_false.pop_front() {
                if visited_true.contains(&node) {
                    return Some(node);
                }
                if let Some(block) = self.blocks.get(&node) {
                    for &succ in &block.successors {
                        if visited_false.insert(succ) {
                            queue_false.push_back(succ);
                        }
                    }
                }
            }
        }
        None
    }
}

#[derive(Debug, Clone)]
pub struct NaturalLoop {
    pub header: usize,
    pub back_edge_source: usize,
    pub body: BTreeSet<usize>,
}

#[cfg(test)]
mod tests {
    use super::*;

    fn chain(len: usize) -> ControlFlowGraph {
        let blocks = (0..len)
            .map(|id| {
                let block = BasicBlock {
                    id,
                    start: id,
                    end: id + 1,
                    successors: if id + 1 < len { vec![id + 1] } else { Vec::new() },
                    predecessors: if id > 0 { vec![id - 1] } else { Vec::new() },
                    branch_pc: None,
                };
                (id, block)
            })
            .collect();
        ControlFlowGraph {
            blocks,
            entry: 0,
            pc_to_block: HashMap::new(),
        }
    }

    #[test]
    fn a_very_long_chain_needs_no_stack() {
        let cfg = chain(200_000);
        let order = cfg.reverse_postorder();
        assert_eq!(order.len(), 200_000);
        assert_eq!((order[0], order[199_999]), (0, 199_999));
        assert_eq!(cfg.compute_dominators()[&199_999], 199_998);
    }

    #[test]
    fn reverse_postorder_follows_successor_order() {
        // 0 -> [1, 2], 1 -> [3], 2 -> [3]: the first successor is explored
        // first, so it lands last of the two arms.
        let mut cfg = chain(4);
        cfg.blocks.get_mut(&0).unwrap().successors = vec![1, 2];
        cfg.blocks.get_mut(&1).unwrap().successors = vec![3];
        assert_eq!(cfg.reverse_postorder(), vec![0, 2, 1, 3]);
    }

    #[test]
    fn a_tripped_budget_ends_the_dominator_walk() {
        let cfg = chain(5000);
        let idom =
            limits::with_budget(limits::DecompileBudget::new(1), || cfg.compute_dominators());
        assert!(idom.len() < 5000);
    }
}
