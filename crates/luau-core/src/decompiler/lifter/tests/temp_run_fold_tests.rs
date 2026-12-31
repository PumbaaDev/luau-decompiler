// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 PumbaaDev - https://github.com/PumbaaDev/luau-decompiler

//! p3e (2753915549 00316): an animation data module whose single table
//! constructor holds thousands of `CFrame.new(..)` calls. The lifter emits
//! every call as `local vK = CFrame.new(..)` and the constructor last, so
//! `inline_single_use_temps` met N temps each read once by one giant
//! statement. Its loop could inline only the temp adjacent to the reader,
//! then rescanned everything: N passes x N candidates x |reader| (00316,
//! N = 6858, never finished in 900 s). The run fold must do it in one go,
//! with exactly the tree the general loop builds.

use super::super::inline_single_use_temps;
use crate::ast::{Expr, Stat, TableField};

fn cframe_new(k: usize) -> Expr {
    Expr::Call {
        func: Box::new(Expr::Field {
            object: Box::new(Expr::Name("CFrame".to_string())),
            field: "new".to_string(),
        }),
        args: vec![Expr::Number(0.0), Expr::Number(k as f64), Expr::Number(1.0)],
    }
}

/// `{ "Keyframe", k, { { "body", <slot>, 0, {} } } }` — 00316's keyframe row.
fn keyframe(k: usize, slot: Expr) -> Expr {
    let pose = Expr::Table {
        fields: vec![
            TableField::Sequential(Expr::String("body".to_string())),
            TableField::Sequential(slot),
            TableField::Sequential(Expr::Number(0.0)),
            TableField::Sequential(Expr::Table { fields: vec![] }),
        ],
    };
    Expr::Table {
        fields: vec![
            TableField::Sequential(Expr::String("Keyframe".to_string())),
            TableField::Sequential(Expr::Number(k as f64)),
            TableField::Sequential(Expr::Table {
                fields: vec![TableField::Sequential(pose)],
            }),
        ],
    }
}

/// `return { Appear = { Priority = Enum.AnimationPriority.Action, Children = {rows} } }`
fn animation(rows: Vec<Expr>) -> Stat {
    let prio = Expr::Field {
        object: Box::new(Expr::Field {
            object: Box::new(Expr::Name("Enum".to_string())),
            field: "AnimationPriority".to_string(),
        }),
        field: "Action".to_string(),
    };
    Stat::Return {
        values: vec![Expr::Table {
            fields: vec![TableField::Named(
                "Appear".to_string(),
                Expr::Table {
                    fields: vec![
                        TableField::Named("Priority".to_string(), prio),
                        TableField::Named(
                            "Children".to_string(),
                            Expr::Table {
                                fields: rows.into_iter().map(TableField::Sequential).collect(),
                            },
                        ),
                    ],
                },
            )],
        }],
    }
}

/// The lifted shape: N call temps, then the constructor reading each once.
fn lifted(n: usize) -> Vec<Stat> {
    let mut stmts: Vec<Stat> = (0..n)
        .map(|k| Stat::Local {
            names: vec![format!("v{}", k + 1)],
            values: vec![cframe_new(k)],
        })
        .collect();
    stmts.push(animation(
        (0..n).map(|k| keyframe(k, Expr::Name(format!("v{}", k + 1)))).collect(),
    ));
    stmts
}

/// What the general loop's cascade builds: every call back in its slot.
fn folded(n: usize) -> Vec<Stat> {
    vec![animation((0..n).map(|k| keyframe(k, cframe_new(k))).collect())]
}

#[test]
fn call_temp_run_folds_into_giant_constructor_in_linear_time() {
    // Small: the exact tree, in source order.
    let mut small = lifted(5);
    inline_single_use_temps(&mut small);
    assert_eq!(format!("{:?}", small), format!("{:?}", folded(5)));

    // A temp read twice is not single-use: the fold stops there, and the
    // general loop keeps it (only the adjacent v3 is inlined).
    let mut twice = lifted(3);
    if let Some(Stat::Return { values }) = twice.last_mut() {
        values.push(Expr::Name("v1".to_string()));
    }
    inline_single_use_temps(&mut twice);
    assert_eq!(twice.len(), 2, "v1 (read twice) must stay declared");
    assert!(matches!(&twice[0], Stat::Local { names, .. } if names[0] == "v1"));

    // 00316 scale: 6858 temps. The old loop never finished (> 900 s).
    let n = 6858;
    let mut big = lifted(n);
    let t = std::time::Instant::now();
    inline_single_use_temps(&mut big);
    let dt = t.elapsed();
    assert_eq!(format!("{:?}", big), format!("{:?}", folded(n)));
    assert!(dt.as_secs_f64() < 5.0, "run fold took {:?} for {} temps", dt, n);
}

/// The real 00316 shape: the lifter names each call temp after the
/// constructor field, so every value is `newK = CFrame.new(0, k, 1)` and the
/// base `new` is ALSO the callee field inside the value. Guard 6 used to
/// reject the whole run on that (`expr_has_string(value, "new")` is true), so
/// the fold no-opped and the O(N^2) general sweep paid for every temp. With
/// the base_is_callee exemption (the general loop already grants it at
/// `post_passes.rs`), a uniform constructor run folds in the linear path.
#[test]
fn uniform_ctor_run_with_base_named_temps_folds_in_linear_time() {
    let n = 6858;
    let mut stmts: Vec<Stat> = (0..n)
        .map(|k| Stat::Local {
            names: vec![format!("new{}", k + 1)],
            values: vec![cframe_new(k)],
        })
        .collect();
    stmts.push(animation(
        (0..n)
            .map(|k| keyframe(k, Expr::Name(format!("new{}", k + 1))))
            .collect(),
    ));

    let t = std::time::Instant::now();
    inline_single_use_temps(&mut stmts);
    let dt = t.elapsed();

    assert_eq!(
        format!("{:?}", stmts),
        format!("{:?}", folded(n)),
        "uniform newK constructor run must inline into the giant constructor"
    );
    assert!(dt.as_secs_f64() < 5.0, "run fold took {:?} for {} temps", dt, n);
}
