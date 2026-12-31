// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 PumbaaDev - https://github.com/PumbaaDev/luau-decompiler

//! Phase 4 W6 - readability polish: require locals named after the module
//! path tail and single-use callee aliases collapsed.
//!
//! Shapes lifted from `9324_Exclusive_Shop` (PS99 ChristmasRNG scrape):
//!
//!     local value = require(game.ReplicatedStorage.Library.Shared)
//!     local IsOpen = value24.IsOpen
//!     local IsOpen2 = IsOpen("ExclusiveShop")
//!
//! wanted:
//!
//!     local Shared = require(game.ReplicatedStorage.Library.Shared)
//!     local IsOpen = Tab.IsOpen("ExclusiveShop")   -- no alias local

use crate::decompiler::{decompile_proto, DecompileContext};
use crate::parser::types::{Chunk, Constant, Proto};

const OP_GETIMPORT: u8 = 12;
const OP_GETTABLEKS: u8 = 15;
const OP_LOADK: u8 = 5;
const OP_CALL: u8 = 21;
const OP_RETURN: u8 = 22;

fn insn_ad(op: u8, a: u8, d: i16) -> u32 {
    let du = d as u16 as u32;
    (op as u32) | ((a as u32) << 8) | (du << 16)
}
fn insn_abc(op: u8, a: u8, b: u8, c: u8) -> u32 {
    (op as u32) | ((a as u32) << 8) | ((b as u32) << 16) | ((c as u32) << 24)
}
fn pack_import(ids: &[u32]) -> u32 {
    let count = (ids.len() as u32) & 0x3;
    let mut v = count << 30;
    if !ids.is_empty() {
        v |= (ids[0] & 0x3FF) << 20;
    }
    if ids.len() >= 2 {
        v |= (ids[1] & 0x3FF) << 10;
    }
    if ids.len() >= 3 {
        v |= ids[2] & 0x3FF;
    }
    v
}

fn decompile_single(code: Vec<u32>, constants: Vec<Constant>, strings: Vec<String>) -> String {
    let proto = Proto {
        max_stack_size: 16,
        num_params: 0,
        num_upvalues: 0,
        is_vararg: false,
        flags: 0,
        typeinfo: None,
        code,
        constants,
        child_protos: Vec::new(),
        line_defined: 1,
        debug_name: Some("p4w6".to_string()),
        line_info: None,
        debug_info: None,
    };
    let chunk = Chunk {
        version: 6,
        types_version: 0,
        strings,
        protos: vec![proto],
        main_proto: 0,
    };
    let mut ctx = DecompileContext::new(&chunk);
    decompile_proto(&mut ctx, &chunk.protos[0], 0, 0)
}

// ---- namer shape: require(game.A.B.Tail) built by GETIMPORT + GETTABLEKS ----
#[test]
fn p4w6_require_game_field_chain_is_named_after_last_segment() {
    //   0: GETIMPORT R0 = require
    //   2: GETIMPORT R1 = game
    //   4: GETTABLEKS R1 = R1.ReplicatedStorage
    //   6: GETTABLEKS R1 = R1.Library
    //   8: GETTABLEKS R1 = R1.Shared
    //  10: CALL R0 args=1 results=1
    //  11: RETURN R0
    let require_import = pack_import(&[1]);
    let game_import = pack_import(&[2]);
    let code = vec![
        insn_ad(OP_GETIMPORT, 0, 0),
        require_import,
        insn_ad(OP_GETIMPORT, 1, 1),
        game_import,
        insn_abc(OP_GETTABLEKS, 1, 1, 0),
        3,
        insn_abc(OP_GETTABLEKS, 1, 1, 0),
        4,
        insn_abc(OP_GETTABLEKS, 1, 1, 0),
        5,
        insn_abc(OP_CALL, 0, 2, 2),
        insn_abc(OP_RETURN, 0, 2, 0),
    ];
    let constants = vec![
        Constant::Import(require_import),
        Constant::String("require".into()),
        Constant::String("game".into()),
        Constant::String("ReplicatedStorage".into()),
        Constant::String("Library".into()),
        Constant::String("Shared".into()),
    ];
    let strings = vec![
        "require".into(),
        "game".into(),
        "ReplicatedStorage".into(),
        "Library".into(),
        "Shared".into(),
    ];
    let out = decompile_single(code, constants, strings);
    // The chain temps (`Library`, `Shared`, ...) may still be live locals at
    // this stage, so the binding can carry a numeric suffix; what must hold is
    // that the result is named after the module, not `value`.
    assert!(
        out.contains("= require(") && !out.contains("local value"),
        "require(game.X.Y.Shared) must be named after `Shared`, not `valueN`:\n{}",
        out
    );
    assert!(
        // p5_w10: the single-use path temps fold into the call, so the module
        // path is spelled inside `require(..)`; the result keeps its name.
        out.contains("local Shared")
            && (out.contains("require(Shared)")
                || out.contains("require(game.ReplicatedStorage.Library.Shared)")),
        "result must be a `Shared*` local, got:\n{}",
        out
    );
}

// ---- namer shape: newest FindFirstChild literal beats a back-filled hint ----
#[test]
fn p4w6_findfirstchild_local_named_after_child_not_stale_usage_hint() {
    const OP_LOADB: u8 = 3;
    const OP_SETTABLEKS: u8 = 16;
    const OP_NAMECALL: u8 = 20;
    //   0: LOADB R4 true            ; earlier life of R4
    //   1: SETTABLEKS R3."Visible" R4   (back-fills Named("Visible") at pc 0)
    //   3: LOADK R6 "Quantity"
    //   4: NAMECALL R4 R5:"FindFirstChild"
    //   6: CALL R4 args=2 results=1
    //   7: RETURN R4
    let code = vec![
        insn_abc(OP_LOADB, 4, 1, 0),
        insn_abc(OP_SETTABLEKS, 4, 3, 0),
        0,
        insn_ad(OP_LOADK, 6, 1),
        insn_abc(OP_NAMECALL, 4, 5, 0),
        2,
        insn_abc(OP_CALL, 4, 3, 2),
        insn_abc(OP_RETURN, 4, 2, 0),
    ];
    let constants = vec![
        Constant::String("Visible".into()),
        Constant::String("Quantity".into()),
        Constant::String("FindFirstChild".into()),
    ];
    let strings = vec!["Visible".into(), "Quantity".into(), "FindFirstChild".into()];
    let out = decompile_single(code, constants, strings);
    assert!(
        out.contains("local Quantity"),
        "FindFirstChild(\"Quantity\") result must be named `Quantity`, got:\n{}",
        out
    );
    assert!(
        !out.contains("local Visible"),
        "stale `Visible` usage hint must not name the child:\n{}",
        out
    );
}



// ---- collapser shapes (AST level, through the real post passes) ----
mod collapse {
    use crate::ast::{Expr, Stat};
    use crate::decompiler::lifter::post_passes::{inline_pure_literals, inline_single_use_temps};

    fn name(n: &str) -> Expr {
        Expr::Name(n.to_string())
    }
    fn field(obj: Expr, f: &str) -> Expr {
        Expr::Field {
            object: Box::new(obj),
            field: f.to_string(),
        }
    }
    fn call(func: Expr, args: Vec<Expr>) -> Expr {
        Expr::Call {
            func: Box::new(func),
            args,
        }
    }
    fn local(n: &str, v: Expr) -> Stat {
        Stat::Local {
            names: vec![n.to_string()],
            values: vec![v],
        }
    }
    fn if_then_return(cond: Expr) -> Stat {
        Stat::If {
            condition: cond,
            then_body: vec![Stat::Return { values: vec![] }],
            elseif_clauses: vec![],
            else_body: None,
        }
    }

    /// `local IsOpen = Tab.IsOpen; local IsOpen2 = IsOpen("x"); if IsOpen2 then ..`
    /// must collapse to `if Tab.IsOpen("x") then ..`.
    #[test]
    fn single_use_callee_alias_and_its_result_collapse_into_one_call() {
        let mut stmts = vec![
            local("IsOpen", field(name("Tab"), "IsOpen")),
            local(
                "IsOpen2",
                call(name("IsOpen"), vec![Expr::String("ExclusiveShop".into())]),
            ),
            if_then_return(name("IsOpen2")),
        ];
        inline_single_use_temps(&mut stmts);
        assert_eq!(stmts.len(), 1, "both aliases must fold away: {stmts:?}");
        let Stat::If { condition, .. } = &stmts[0] else {
            panic!("if expected: {stmts:?}")
        };
        let Expr::Call { func, args } = condition else {
            panic!("call condition expected: {condition:?}")
        };
        assert!(matches!(func.as_ref(), Expr::Field { object, field }
            if field == "IsOpen" && matches!(object.as_ref(), Expr::Name(n) if n == "Tab")));
        assert!(matches!(args.as_slice(), [Expr::String(s)] if s == "ExclusiveShop"));
    }

    /// Capitalized module/service locals keep their declaration, and a callee
    /// alias read twice is not single-use.
    #[test]
    fn module_locals_and_multi_use_aliases_are_kept() {
        let mut stmts = vec![
            local(
                "Players",
                Expr::MethodCall {
                    object: Box::new(name("game")),
                    method: "GetService".into(),
                    args: vec![Expr::String("Players".into())],
                },
            ),
            Stat::ExprStat(call(field(name("Players"), "Foo"), vec![])),
            local("Fire", field(name("Net"), "Fire")),
            Stat::ExprStat(call(name("Fire"), vec![Expr::Number(1.0)])),
            Stat::ExprStat(call(name("Fire"), vec![Expr::Number(2.0)])),
        ];
        inline_single_use_temps(&mut stmts);
        assert_eq!(stmts.len(), 5, "nothing may fold: {stmts:?}");
    }

    /// `local Raffle2 = "x%*"; local Text = Raffle2:format(n)` ->
    /// `local Text = ("x%*"):format(n)`.
    #[test]
    fn capitalized_string_literal_read_once_as_method_receiver_is_inlined() {
        let mut stmts = vec![
            local("Raffle2", Expr::String("x%*".into())),
            local(
                "Text",
                Expr::MethodCall {
                    object: Box::new(name("Raffle2")),
                    method: "format".into(),
                    args: vec![name("n")],
                },
            ),
        ];
        inline_pure_literals(&mut stmts);
        assert_eq!(stmts.len(), 1, "literal local must fold: {stmts:?}");
        let Stat::Local { values, .. } = &stmts[0] else {
            panic!("local expected")
        };
        assert!(matches!(&values[0], Expr::MethodCall { object, method, .. }
            if method == "format" && matches!(object.as_ref(), Expr::String(s) if s == "x%*")));
    }

    /// A call result a closure also captures must keep its binding: inlining
    /// the call into the `if` would make the closure call it again.
    #[test]
    fn call_result_captured_by_a_closure_is_not_inlined() {
        let closure = Expr::Function {
            params: vec![],
            is_vararg: false,
            body: vec![Stat::Return {
                values: vec![name("PositionsFor")],
            }],
        };
        let mut stmts = vec![
            local(
                "PositionsFor",
                call(field(name("g"), "PositionsFor"), vec![name("t")]),
            ),
            Stat::If {
                condition: name("PositionsFor"),
                then_body: vec![Stat::Assign {
                    targets: vec![name("cmp")],
                    values: vec![closure],
                }],
                elseif_clauses: vec![],
                else_body: None,
            },
        ];
        inline_single_use_temps(&mut stmts);
        assert_eq!(stmts.len(), 2, "the binding must survive: {stmts:?}");
    }
}

#[test]
fn p4w6_and_chain_findfirstchild_locals_are_named_after_the_child() {
    const OP_MOVE: u8 = 6;
    const OP_NOP: u8 = 0;
    const OP_JUMPIF: u8 = 25;
    const OP_JUMPIFNOT: u8 = 26;
    const OP_NAMECALL: u8 = 20;
    let code = vec![
        insn_abc(OP_MOVE, 2, 0, 0),            // 0
        insn_ad(OP_JUMPIFNOT, 2, 5),           // 1 -> 7
        insn_ad(OP_LOADK, 4, 0),               // 2 "Prize"
        insn_abc(OP_NAMECALL, 2, 3, 0), 1,     // 3 (aux K1 FindFirstChild)
        insn_abc(OP_CALL, 2, 3, 2),            // 5
        insn_abc(OP_NOP, 0, 0, 0),             // 6
        insn_abc(OP_MOVE, 3, 2, 0),            // 7
        insn_ad(OP_JUMPIFNOT, 3, 5),           // 8 -> 14
        insn_ad(OP_LOADK, 5, 2),               // 9 "Raffle"
        insn_abc(OP_NAMECALL, 3, 4, 0), 1,     // 10
        insn_abc(OP_CALL, 3, 3, 2),            // 12
        insn_abc(OP_NOP, 0, 0, 0),             // 13
        insn_ad(OP_JUMPIF, 3, 1),              // 14 -> 16
        insn_abc(OP_RETURN, 0, 1, 0),          // 15
        insn_abc(OP_MOVE, 2, 1, 0),            // 16
        insn_ad(OP_JUMPIFNOT, 2, 2),           // 17 -> 20
        insn_abc(OP_GETTABLEKS, 2, 1, 0), 3,   // 18 "RaffleTickets"
        insn_abc(OP_RETURN, 2, 3, 0),          // 20
    ];
    let constants = vec![
        Constant::String("Prize".into()),
        Constant::String("FindFirstChild".into()),
        Constant::String("Raffle".into()),
        Constant::String("RaffleTickets".into()),
    ];
    let strings = vec!["Prize".into(), "FindFirstChild".into(), "Raffle".into(), "RaffleTickets".into()];
    let out = decompile_single(code, constants, strings);
    assert!(
        out.contains("local Prize = ") && out.contains("local Raffle = "),
        "`a and a:FindFirstChild(\"Prize\")` must bind `Prize` (then `Raffle`), got:\n{out}"
    );
    assert!(
        !out.contains("local RaffleTickets"),
        "stale later-life hint must not name the chain:\n{out}"
    );
}
