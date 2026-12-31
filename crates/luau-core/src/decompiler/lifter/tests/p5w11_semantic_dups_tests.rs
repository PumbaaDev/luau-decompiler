// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 PumbaaDev - https://github.com/PumbaaDev/luau-decompiler

//! Phase 5 W11 - semantic duplicates in `ouwland svc_119_01182`
//! (136406881576517_20261103_015510). Each test is a hand-assembled copy of
//! the bytecode shape (op numbers are canonical Luau), read off the real
//! disassembly:
//!
//!   (a) proto 57:  `local t0 = os.clock(); while os.clock() - t0 < limit do`
//!       was emitted `local x = os.clock() - os.clock()` (the loop-invariant
//!       `t0` call was inlined into the loop header, and the header re-lift at
//!       the bottom of the body lost the SUB).
//!   (b) proto 48:  `if 0 < x` where BOTH arms jump to the same `return`
//!       was emitted `if 0 then return arg2 * x end`. In Luau `0` is TRUTHY,
//!       so that branch is always taken: the constant test must fold to its
//!       body (dropping the branch, as the brief first suggested, would lose
//!       the return). Two hand-assembled copies of that shape decompiled
//!       correctly on their own, so the red test for (b) is the real-file
//!       fixture below plus the AST-level fold tests.
//!   (c) proto 49:  `R0 = U1; R0 = R0.WorldCFrame; R0 = R0.LookVector` was
//!       emitted `Unit26 = WorldCFrame.LookVector` (receiver `End4` lost).

use crate::decompiler::{decompile_proto, DecompileContext};
use crate::parser::types::{Chunk, Constant, Proto};

const OP_LOADN: u8 = 4;
const OP_GETUPVAL: u8 = 9;
const OP_GETIMPORT: u8 = 12;
const OP_GETTABLEKS: u8 = 15;
const OP_CALL: u8 = 21;
const OP_RETURN: u8 = 22;
const OP_JUMP: u8 = 23;
const OP_JUMPBACK: u8 = 24;
const OP_JUMPIFNOT: u8 = 26;
const OP_JUMPIFNOTLT: u8 = 32;
const OP_SUB: u8 = 34;

fn ad(op: u8, a: u8, d: i16) -> u32 {
    (op as u32) | ((a as u32) << 8) | ((d as u16 as u32) << 16)
}
fn abc(op: u8, a: u8, b: u8, c: u8) -> u32 {
    (op as u32) | ((a as u32) << 8) | ((b as u32) << 16) | ((c as u32) << 24)
}
fn import2(a: u32, b: u32) -> u32 {
    (2u32 << 30) | ((a & 0x3FF) << 20) | ((b & 0x3FF) << 10)
}

fn decompile(
    code: Vec<u32>,
    constants: Vec<Constant>,
    strings: Vec<&str>,
    num_params: u8,
    num_upvalues: u8,
) -> String {
    let proto = Proto {
        max_stack_size: 16,
        num_params,
        num_upvalues,
        is_vararg: false,
        flags: 0,
        typeinfo: None,
        code,
        constants,
        child_protos: Vec::new(),
        line_defined: 1,
        debug_name: Some("p5w11".to_string()),
        line_info: None,
        debug_info: None,
    };
    let chunk = Chunk {
        version: 6,
        types_version: 0,
        strings: strings.into_iter().map(String::from).collect(),
        protos: vec![proto],
        main_proto: 0,
    };
    let mut ctx = DecompileContext::new(&chunk);
    decompile_proto(&mut ctx, &chunk.protos[0], 0, 0)
}

// (a) --------------------------------------------------------------------
//   0 GETIMPORT R1 os.clock      (aux 1)
//   2 CALL R1 0 -> 1
//   3 GETIMPORT R3 os.clock      (aux 4)   <- loop head (JUMPBACK target)
//   5 CALL R3 0 -> 1
//   6 SUB R2 R3 R1
//   7 LOADN R3 10
//   8 JUMPIFNOTLT R2 >= R3 -> 14 (aux 9)
//  10 GETIMPORT R2 print         (aux 11)
//  12 CALL R2 0 -> 0
//  13 JUMPBACK -> 3
//  14 RETURN
fn clock_loop() -> String {
    let clock = import2(0, 1);
    let print = import2(2, 2);
    let code = vec![
        ad(OP_GETIMPORT, 1, 0),
        clock,
        abc(OP_CALL, 1, 1, 2),
        ad(OP_GETIMPORT, 3, 0),
        clock,
        abc(OP_CALL, 3, 1, 2),
        abc(OP_SUB, 2, 3, 1),
        ad(OP_LOADN, 3, 10),
        ad(OP_JUMPIFNOTLT, 2, 5),
        3,
        ad(OP_GETIMPORT, 2, 1),
        print,
        abc(OP_CALL, 2, 1, 1),
        ad(OP_JUMPBACK, 0, -11),
        abc(OP_RETURN, 0, 1, 0),
    ];
    let constants = vec![
        Constant::Import(clock),
        Constant::Import(print),
    ];
    decompile(code, constants, vec!["os", "clock", "print"], 0, 0)
}

/// Body of the first `while NAME < 10 do` loop, and the NAME.
fn loop_cond_and_body(out: &str) -> (String, String) {
    let lines: Vec<&str> = out.lines().collect();
    for (i, l) in lines.iter().enumerate() {
        let t = l.trim();
        if let Some(rest) = t.strip_prefix("while ") {
            if let Some(cond) = rest.strip_suffix(" do") {
                let name = cond.split_whitespace().next().unwrap_or("").to_string();
                let indent = l.len() - l.trim_start().len();
                let mut body = String::new();
                for b in &lines[i + 1..] {
                    if b.len() - b.trim_start().len() == indent && b.trim() == "end" {
                        break;
                    }
                    body.push_str(b);
                    body.push('\n');
                }
                return (name, body);
            }
        }
    }
    panic!("no while loop in:\n{out}");
}

#[test]
fn p5w11_loop_invariant_call_result_is_bound_once_not_inlined_into_the_header() {
    let out = clock_loop();
    assert!(
        !out.contains("os.clock() - os.clock()"),
        "start time inlined into the loop header:\n{out}"
    );
}

#[test]
fn p5w11_loop_header_retest_reassigns_the_condition_local_at_the_tail() {
    // The condition local (`clock < 10`) is recomputed by the header on every
    // iteration. If the tail re-lift drops that SUB the loop can never exit.
    let out = clock_loop();
    let (name, body) = loop_cond_and_body(&out);
    let reassigns = body
        .lines()
        .any(|l| l.trim().starts_with(&format!("{name} = ")) && l.contains(" - "));
    assert!(
        reassigns,
        "`{name}` is tested by the loop but never recomputed in its body:\n{out}"
    );
}

// (c) --------------------------------------------------------------------
//   0 GETUPVAL R1 U0
//   1 JUMPIFNOT R1 -> 10
//   2 GETUPVAL R1 U1
//   3 JUMPIFNOT R1 -> 10
//   4 GETUPVAL R0 U1
//   5 GETTABLEKS R0 R0 "WorldCFrame"   (aux)
//   7 GETTABLEKS R0 R0 "LookVector"    (aux)
//   9 JUMP -> 11
//  10 LOADN R0 5
//  11 RETURN R0
#[test]
fn p5w11_two_step_field_chain_off_an_upvalue_keeps_its_receiver() {
    let code = vec![
        ad(OP_GETUPVAL, 1, 0),
        ad(OP_JUMPIFNOT, 1, 8),
        ad(OP_GETUPVAL, 1, 1),
        ad(OP_JUMPIFNOT, 1, 6),
        ad(OP_GETUPVAL, 0, 1),
        abc(OP_GETTABLEKS, 0, 0, 0),
        0,
        abc(OP_GETTABLEKS, 0, 0, 0),
        1,
        ad(OP_JUMP, 0, 1),
        ad(OP_LOADN, 0, 5),
        abc(OP_RETURN, 0, 2, 0),
    ];
    let constants = vec![
        Constant::String("WorldCFrame".into()),
        Constant::String("LookVector".into()),
    ];
    let out = decompile(code, constants, vec!["WorldCFrame", "LookVector"], 0, 2);
    for l in out.lines() {
        let t = l.trim();
        assert!(
            !t.ends_with("= WorldCFrame.LookVector"),
            "receiver of `.WorldCFrame` lost: `{t}`\n{out}"
        );
    }
    assert!(
        out.contains(".WorldCFrame.LookVector") || out.contains(".WorldCFrame\n"),
        "WorldCFrame must hang off its receiver:\n{out}"
    );
}

// (end-to-end) -----------------------------------------------------------
const OUWLAND: &[u8] = include_bytes!("fixtures/p5w11_ouwland_svc_119_01182.luac");

fn ouwland() -> String {
    crate::decompile(OUWLAND).expect("fixture decompiles")
}

#[test]
fn p5w11_ouwland_has_no_double_clock_read() {
    let out = ouwland();
    assert!(
        !out.contains("os.clock() - os.clock()"),
        "duplicated os.clock() pair is back"
    );
}

#[test]
fn p5w11_ouwland_has_no_constant_if_zero() {
    let out = ouwland();
    assert!(!out.contains("if 0 then"), "`if 0 then` is back");
}

#[test]
fn p5w11_ouwland_world_cframe_keeps_its_receiver() {
    let out = ouwland();
    for l in out.lines() {
        let t = l.trim();
        assert!(
            !t.ends_with("= WorldCFrame.LookVector"),
            "WorldCFrame lost its receiver: `{t}`"
        );
    }
}

// (d) alias chain --------------------------------------------------------
mod pure_read_chain {
    use crate::ast::{Expr, Stat};
    use crate::decompiler::lifter::post_passes::fold_pure_read_chains;

    fn name(n: &str) -> Expr {
        Expr::Name(n.to_string())
    }
    fn field(o: Expr, f: &str) -> Expr {
        Expr::Field {
            object: Box::new(o),
            field: f.to_string(),
        }
    }
    fn call(f: Expr, args: Vec<Expr>) -> Expr {
        Expr::Call {
            func: Box::new(f),
            args,
        }
    }
    fn assign(n: &str, v: Expr) -> Stat {
        Stat::Assign {
            targets: vec![name(n)],
            values: vec![v],
        }
    }
    /// `Stat` has no `PartialEq`; compare the Debug form.
    fn same(got: &[Stat], want: &[Stat]) {
        assert_eq!(format!("{got:?}"), format!("{want:?}"));
    }
    fn local(n: &str, v: Expr) -> Stat {
        Stat::Local {
            names: vec![n.to_string()],
            values: vec![v],
        }
    }

    /// `X = U; X = X.OriginCFrame; X = X(self2)` is one statement.
    #[test]
    fn assign_chain_off_a_pure_read_folds_to_one_statement() {
        let mut s = vec![
            assign("X", name("U")),
            assign("X", field(name("X"), "OriginCFrame")),
            assign("X", call(name("X"), vec![name("self2")])),
        ];
        fold_pure_read_chains(&mut s, None);
        same(
            &s,
            &[assign(
                "X",
                call(field(name("U"), "OriginCFrame"), vec![name("self2")]),
            )],
        );
    }

    #[test]
    fn local_then_field_read_folds_into_the_declaration() {
        let mut s = vec![
            local("X", field(name("U"), "a")),
            assign("X", field(name("X"), "b")),
        ];
        fold_pure_read_chains(&mut s, None);
        same(&s, &[local("X", field(field(name("U"), "a"), "b"))]);
    }

    /// Negative: a register some closure reads cannot lose its intermediate
    /// store (the callee can observe `X` while `X(..)` runs).
    #[test]
    fn closure_captured_register_is_left_alone() {
        let closure = Expr::Function {
            params: vec![],
            is_vararg: false,
            body: vec![Stat::Return {
                values: vec![name("X")],
            }],
        };
        let before = vec![
            assign("X", name("U")),
            assign("X", call(name("X"), vec![closure])),
        ];
        let mut s = before.clone();
        fold_pure_read_chains(&mut s, None);
        same(&s, &before);
    }

    /// Negative: a call in the first value stays (its effect must happen once,
    /// and `collapse_method_chains` owns that shape).
    #[test]
    fn effectful_first_value_is_left_alone() {
        let before = vec![
            assign("X", call(name("f"), vec![])),
            assign("X", field(name("X"), "a")),
        ];
        let mut s = before.clone();
        fold_pure_read_chains(&mut s, None);
        same(&s, &before);
    }

    /// Negative: X read twice (or inside an argument) cannot be substituted.
    #[test]
    fn second_read_of_the_register_blocks_the_fold() {
        let before = vec![
            assign("X", name("U")),
            assign("X", call(field(name("X"), "f"), vec![name("X")])),
        ];
        let mut s = before.clone();
        fold_pure_read_chains(&mut s, None);
        same(&s, &before);
    }
}

// (b) AST-level fold ----------------------------------------------------
mod const_if {
    use crate::ast::{Expr, Stat};
    use crate::decompiler::lifter::simplify_stmts;

    fn name(n: &str) -> Expr {
        Expr::Name(n.to_string())
    }
    fn ret(e: Expr) -> Stat {
        Stat::Return { values: vec![e] }
    }
    fn call_stat(n: &str) -> Stat {
        Stat::ExprStat(Expr::Call {
            func: Box::new(name(n)),
            args: vec![],
        })
    }
    fn if_then(cond: Expr, body: Vec<Stat>, else_body: Option<Vec<Stat>>) -> Stat {
        Stat::If {
            condition: cond,
            then_body: body,
            elseif_clauses: vec![],
            else_body,
        }
    }
    fn dbg(s: &[Stat]) -> String {
        format!("{s:?}")
    }

    /// `0` is truthy in Luau: the body runs, so only the test goes.
    #[test]
    fn truthy_number_test_unwraps_to_its_body() {
        let mut s = vec![if_then(Expr::Number(0.0), vec![ret(name("x"))], None)];
        simplify_stmts(&mut s);
        assert_eq!(dbg(&s), dbg(&[ret(name("x"))]));
    }

    /// Code after the `if` is kept; the bare `return` is fenced in `do .. end`.
    #[test]
    fn return_body_followed_by_code_is_fenced_not_truncated() {
        let mut s = vec![
            if_then(Expr::String("s".into()), vec![ret(name("x"))], None),
            call_stat("after"),
        ];
        simplify_stmts(&mut s);
        assert_eq!(
            dbg(&s),
            dbg(&[
                Stat::DoBlock {
                    body: vec![ret(name("x"))]
                },
                call_stat("after"),
            ])
        );
    }

    /// Negative: an `else` arm means we do not touch the `if`.
    #[test]
    fn constant_test_with_an_else_arm_is_left_alone() {
        let before = vec![if_then(
            Expr::Number(0.0),
            vec![call_stat("a")],
            Some(vec![call_stat("b")]),
        )];
        let mut s = before.clone();
        simplify_stmts(&mut s);
        assert_eq!(dbg(&s), dbg(&before));
    }

    /// Negative: `if nil then` would delete its body; never folded.
    #[test]
    fn nil_test_is_left_alone() {
        let before = vec![if_then(Expr::Nil, vec![call_stat("a")], None)];
        let mut s = before.clone();
        simplify_stmts(&mut s);
        assert_eq!(dbg(&s), dbg(&before));
    }
}
