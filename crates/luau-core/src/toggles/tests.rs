// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 PumbaaDev - https://github.com/PumbaaDev/luau-decompiler

use super::*;
use crate::ast::{Expr, InterpPart, Stat, TableField};
use crate::decompiler::emit::emit_block;
use crate::{decompile, decompile_with_options, DecompileOptions};

fn name(n: &str) -> Expr {
    Expr::Name(n.to_string())
}

fn text(s: &str) -> Expr {
    Expr::String(s.to_string())
}

fn local(n: &str, value: Expr) -> Stat {
    Stat::Local {
        names: vec![n.to_string()],
        values: vec![value],
    }
}

fn method(object: Expr, method: &str, args: Vec<Expr>) -> Expr {
    Expr::MethodCall {
        object: Box::new(object),
        method: method.to_string(),
        args,
    }
}

fn call(func: Expr, args: Vec<Expr>) -> Stat {
    Stat::ExprStat(Expr::Call {
        func: Box::new(func),
        args,
    })
}

fn ret(value: Expr) -> Stat {
    Stat::Return {
        values: vec![value],
    }
}

fn emit(stmts: &[Stat]) -> String {
    let mut out = String::new();
    emit_block(&mut out, stmts, 0);
    out
}

fn parses(source: &str) -> bool {
    full_moon::parse_fallible(source, full_moon::LuaVersion::luau())
        .errors()
        .is_empty()
}

fn interpolated(mut stmts: Vec<Stat>, mode: StringInterpMode) -> String {
    interp::recover(&mut stmts, mode);
    emit(&stmts)
}

fn format_of(format: &str, args: Vec<Expr>) -> String {
    interpolated(
        vec![ret(method(text(format), "format", args))],
        StringInterpMode::Format,
    )
}

#[test]
fn toggle_values_parse_from_their_names() {
    assert_eq!("auto".parse::<TypesEnv>().unwrap(), TypesEnv::Auto);
    assert_eq!("roblox".parse::<TypesEnv>().unwrap(), TypesEnv::Roblox);
    assert_eq!("generic".parse::<TypesEnv>().unwrap(), TypesEnv::Generic);
    assert_eq!(
        "format".parse::<StringInterpMode>().unwrap(),
        StringInterpMode::Format
    );
    assert_eq!(
        "concat".parse::<StringInterpMode>().unwrap(),
        StringInterpMode::Concat
    );
    assert_eq!("oracle".parse::<NamingMode>().unwrap(), NamingMode::Oracle);
    assert_eq!("default".parse::<NamingMode>().unwrap(), NamingMode::Default);
    assert!("Roblox".parse::<TypesEnv>().is_err());
    assert!("".parse::<StringInterpMode>().is_err());
    assert!("x".parse::<NamingMode>().is_err());
}

#[test]
fn interp_escapes_backtick_brace_backslash_and_newline() {
    let out = format_of("a`b{c}d\\e\nf %* 100%%", vec![name("x")]);
    assert_eq!(out, "return `a\\`b\\{c}d\\\\e\\nf {x} 100%`\n");
    assert!(parses(&out), "{out}");
}

#[test]
fn interp_parenthesizes_a_receiver() {
    let chain = method(method(text("<%*>"), "format", vec![name("x")]), "upper", vec![]);
    let out = interpolated(vec![ret(chain)], StringInterpMode::Format);
    assert_eq!(out, "return (`<{x}>`):upper()\n");
    assert!(parses(&out), "{out}");
}

#[test]
fn interp_guards_a_table_literal_hole() {
    let out = format_of("%*", vec![Expr::Table { fields: vec![] }]);
    assert!(out.starts_with("return `{ {"), "{out}");
    assert!(!out.contains("{{"), "{out}");
    assert!(parses(&out), "{out}");
}

#[test]
fn interp_leaves_uncertain_chains_alone() {
    let spread = Expr::Call {
        func: Box::new(name("f")),
        args: vec![],
    };
    for out in [
        format_of("%* %*", vec![name("a")]),
        format_of("%d %*", vec![name("a")]),
        format_of("%*", vec![spread]),
        format_of("plain", vec![]),
    ] {
        assert!(out.contains(":format("), "{out}");
    }
}

#[test]
fn interp_handles_string_format_unless_string_is_replaced() {
    let chain = || {
        ret(Expr::Call {
            func: Box::new(Expr::Field {
                object: Box::new(name("string")),
                field: "format".to_string(),
            }),
            args: vec![text("n=%*"), name("n")],
        })
    };
    let out = interpolated(vec![chain()], StringInterpMode::Format);
    assert_eq!(out, "return `n={n}`\n");
    let shadowed = interpolated(
        vec![local("string", name("mine")), chain()],
        StringInterpMode::Format,
    );
    assert!(shadowed.contains("string.format("), "{shadowed}");
}

#[test]
fn interp_concat_needs_the_concat_mode() {
    let joined = || {
        ret(Expr::BinOp {
            left: Box::new(text("n=")),
            op: crate::ast::BinOp::Concat,
            right: Box::new(Expr::Call {
                func: Box::new(name("tostring")),
                args: vec![name("n")],
            }),
        })
    };
    let format = interpolated(vec![joined()], StringInterpMode::Format);
    assert!(format.contains(".. tostring(n)"), "{format}");
    let concat = interpolated(vec![joined()], StringInterpMode::Concat);
    assert_eq!(concat, "return `n={n}`\n");
}

#[test]
fn oracle_names_follow_the_value() {
    let service = method(name("game"), "GetService", vec![text("Players")]);
    let module = Expr::Call {
        func: Box::new(name("require")),
        args: vec![Expr::Field {
            object: Box::new(name("script")),
            field: "Config".to_string(),
        }],
    };
    let part = Expr::Call {
        func: Box::new(Expr::Field {
            object: Box::new(name("Instance")),
            field: "new".to_string(),
        }),
        args: vec![text("Part")],
    };
    let mut stmts = vec![
        local("v1", service),
        local("v2", module),
        local("v3", part),
        local("v4", method(name("v3"), "WaitForChild", vec![text("Handle")])),
        Stat::GenericFor {
            vars: vec!["v5".to_string(), "v6".to_string()],
            iterators: vec![Expr::Call {
                func: Box::new(name("pairs")),
                args: vec![name("v2")],
            }],
            body: vec![call(name("print"), vec![name("v1"), name("v4"), name("v6")])],
        },
    ];
    let before = stmts.clone();
    let renamed = naming::apply_oracle(&mut stmts).expect("verifies");
    assert!(renamed >= 5, "renamed {renamed}");
    assert!(crate::verify_lexical_resolution(&before, &stmts).is_ok());
    let out = emit(&stmts);
    for expected in [
        "local Players = ",
        "local Config = require(",
        "local Part = ",
        "local Handle = Part:WaitForChild(",
        "for k, v in pairs(Config)",
        "print(Players, Handle, v)",
    ] {
        assert!(out.contains(expected), "missing {expected}:\n{out}");
    }
}

#[test]
fn oracle_never_captures_a_global_or_an_outer_local() {
    let service = |s: &str| method(name("game"), "GetService", vec![text(s)]);
    // `Lighting` is already read as a global, so the local must not take it.
    let mut stmts = vec![
        local("v1", service("Lighting")),
        call(name("print"), vec![name("Lighting"), name("v1")]),
    ];
    naming::apply_oracle(&mut stmts).expect("verifies");
    let out = emit(&stmts);
    assert!(out.contains("print(Lighting, Lighting2)"), "{out}");
}

#[test]
fn verifier_rejects_a_capture() {
    let before = vec![
        local("a", text("outer")),
        local("b", text("inner")),
        call(name("print"), vec![name("a"), name("b")]),
    ];
    let after = vec![
        local("a", text("outer")),
        local("a", text("inner")),
        call(name("print"), vec![name("a"), name("a")]),
    ];
    assert!(crate::verify_lexical_resolution(&before, &after).is_err());
    assert!(crate::verify_lexical_resolution(&before, &before).is_ok());
}

#[test]
fn types_annotate_only_certain_locals() {
    let chunk = Chunk {
        version: 6,
        types_version: 1,
        strings: Vec::new(),
        protos: Vec::new(),
        main_proto: 0,
    };
    let mut stmts = vec![
        local("a", Expr::Number(1.0)),
        local("b", text("x")),
        local("c", name("unknown_global")),
        local("d", Expr::Table { fields: vec![TableField::Sequential(Expr::Number(1.0))] }),
        local("e", Expr::Nil),
        Stat::Assign {
            targets: vec![name("e")],
            values: vec![name("a")],
        },
        local("f", Expr::Number(1.0)),
        Stat::Assign {
            targets: vec![name("f")],
            values: vec![name("c")],
        },
        local("g", method(name("game"), "GetService", vec![text("Players")])),
        local("h", method(name("g"), "FindFirstChild", vec![text("x")])),
    ];
    types::annotate(&mut stmts, &chunk, TypesEnv::Auto);
    let out = emit(&stmts);
    for expected in [
        "local a: number = 1",
        "local b: string = \"x\"",
        "local c = unknown_global",
        "local d = {",
        "local e: number? = nil",
        "local f = 1",
        "local g: Players = ",
        "local h: Instance? = ",
    ] {
        assert!(out.contains(expected), "missing {expected}:\n{out}");
    }
    assert!(parses(&out), "{out}");
}

#[test]
fn generic_environment_has_no_roblox_types() {
    let chunk = Chunk {
        version: 6,
        types_version: 1,
        strings: Vec::new(),
        protos: Vec::new(),
        main_proto: 0,
    };
    let mut stmts = vec![local("g", method(name("game"), "GetService", vec![text("Players")]))];
    types::annotate(&mut stmts, &chunk, TypesEnv::Generic);
    assert!(emit(&stmts).starts_with("local g = "), "{}", emit(&stmts));
}

#[test]
fn interp_node_survives_the_naming_walk() {
    let mut stmts = vec![
        local("v1", method(name("game"), "GetService", vec![text("Players")])),
        ret(Expr::Interp(vec![
            InterpPart::Lit("p=".to_string()),
            InterpPart::Value(Box::new(name("v1"))),
        ])),
    ];
    naming::apply_oracle(&mut stmts).expect("verifies");
    assert!(emit(&stmts).contains("`p={Players}`"), "{}", emit(&stmts));
}

#[cfg(feature = "corpus")]
mod corpus {
    use super::*;

    fn fixtures() -> Vec<(String, Vec<u8>)> {
        let dir = concat!(env!("CARGO_MANIFEST_DIR"), "/src/decompiler/lifter/tests/fixtures");
        let mut paths: Vec<_> = std::fs::read_dir(dir)
            .expect("fixture directory")
            .map(|e| e.expect("fixture entry").path())
            .filter(|p| p.extension().is_some_and(|e| e == "luac"))
            .collect();
        paths.sort();
        paths
            .into_iter()
            .map(|p| {
                let bytes = std::fs::read(&p).expect("fixture bytes");
                (p.file_name().unwrap().to_string_lossy().into_owned(), bytes)
            })
            .collect()
    }

    fn all_on() -> DecompileOptions<'static> {
        DecompileOptions {
            types: true,
            string_interp: Some(StringInterpMode::Concat),
            naming: NamingMode::Oracle,
            ..DecompileOptions::default()
        }
    }

    fn with_large_stack(f: impl FnOnce() + Send + 'static) {
        std::thread::Builder::new()
            .stack_size(16 * 1024 * 1024)
            .spawn(f)
            .expect("spawn 16 MiB test thread")
            .join()
            .expect("corpus test thread panicked");
    }

    /// Every fixture with every toggle on: the naming verifier panics in test
    /// builds on any regression, and output that parsed before still parses.
    #[test]
    fn every_fixture_survives_every_toggle() {
        with_large_stack(|| {
            let (mut ran, mut annotated, mut changed) = (0usize, 0usize, 0usize);
            let mut broken = Vec::new();
            for (file, bytes) in fixtures() {
                let Ok(plain) = decompile(&bytes) else {
                    continue;
                };
                let toggled = decompile_with_options(&bytes, &all_on())
                    .unwrap_or_else(|e| panic!("{file}: {e:#}"));
                ran += 1;
                changed += usize::from(toggled != plain);
                annotated += usize::from(toggled.contains(": number") || toggled.contains(": string"));
                if parses(&plain) && !parses(&toggled) {
                    broken.push(file.clone());
                }
                // Toggles must not leak into the next decode on this thread.
                assert_eq!(decompile(&bytes).expect("still decodes"), plain, "{file}");
            }
            assert!(broken.is_empty(), "toggles broke parsing: {broken:?}");
            assert!(ran >= 100, "only {ran} fixtures decompiled");
            assert!(annotated > 0 && changed > 0, "{annotated} annotated, {changed} changed of {ran}");
        });
    }

    #[test]
    fn default_options_match_decompile_exactly() {
        with_large_stack(|| {
            for (file, bytes) in fixtures().into_iter().take(40) {
                let Ok(plain) = decompile(&bytes) else {
                    continue;
                };
                let explicit = DecompileOptions {
                    types: false,
                    types_env: TypesEnv::Roblox,
                    string_interp: None,
                    naming: NamingMode::Default,
                    ..DecompileOptions::default()
                };
                let out = decompile_with_options(&bytes, &explicit).expect("decompiles");
                assert_eq!(out, plain, "{file}");
            }
        });
    }

    /// The first fixture the given options visibly annotate.
    fn annotated_fixture() -> (Vec<u8>, String, String) {
        let typed = DecompileOptions {
            types: true,
            ..DecompileOptions::default()
        };
        fixtures()
            .into_iter()
            .find_map(|(_, bytes)| {
                let plain = decompile(&bytes).ok()?;
                let out = decompile_with_options(&bytes, &typed).ok()?;
                (out != plain && parses(&plain)).then_some((bytes, plain, out))
            })
            .expect("some fixture gets an annotation")
    }

    #[test]
    fn types_add_annotations_that_parse() {
        with_large_stack(|| {
            let (bytes, plain, typed) = annotated_fixture();
            assert!(parses(&typed), "{typed}");
            assert!(typed.contains(": "), "{typed}");
            assert_eq!(decompile(&bytes).unwrap(), plain);
        });
    }

    fn first_with_blocks(min: usize) -> (Vec<u8>, serde_json::Value) {
        fixtures()
            .into_iter()
            .find_map(|(_, bytes)| {
                let json = crate::cfg_json(&bytes, 0, 0).ok()?;
                let value: serde_json::Value = serde_json::from_str(&json).expect("cfg is JSON");
                (value["blocks"].as_array()?.len() >= min).then_some((bytes, value))
            })
            .expect("a fixture with a branching main proto")
    }

    #[test]
    fn cfg_json_has_the_abi_shape() {
        let (_, value) = first_with_blocks(3);
        assert_eq!(value["ok"], true);
        assert_eq!(value["proto"], 0);
        for block in value["blocks"].as_array().unwrap() {
            for key in [
                "id",
                "instructions",
                "is_entry",
                "is_loop_header",
                "loop_depth",
                "source_line",
                "source_lines",
                "depth",
            ] {
                assert!(!block[key].is_null(), "missing {key}: {block}");
            }
            assert_eq!(block["source_lines"].as_array().unwrap().len(), 2);
            for i in block["instructions"].as_array().unwrap() {
                assert!(i["pc"].is_u64() && i["text"].is_string(), "{i}");
            }
        }
        let edges = value["edges"].as_array().unwrap();
        assert!(!edges.is_empty());
        for edge in edges {
            let kind = edge["kind"].as_str().unwrap();
            assert!(["true", "false", "back", "unconditional"].contains(&kind));
            assert!(edge["from"].is_u64() && edge["to"].is_u64());
        }
    }

    #[test]
    fn cfg_edge_kinds_cover_branches_and_loops() {
        let mut seen = std::collections::BTreeSet::new();
        for (_, bytes) in fixtures() {
            let Ok(json) = crate::cfg_json(&bytes, 0, 0) else {
                continue;
            };
            let value: serde_json::Value = serde_json::from_str(&json).unwrap();
            for edge in value["edges"].as_array().unwrap() {
                seen.insert(edge["kind"].as_str().unwrap().to_string());
            }
        }
        assert_eq!(seen.len(), 4, "{seen:?}");
    }

    #[test]
    fn cfg_dot_and_mermaid_render_and_cap() {
        let (bytes, _) = first_with_blocks(3);
        let dot = crate::cfg_dot(&bytes, 0, 0).unwrap();
        assert!(dot.starts_with("digraph cfg {") && dot.trim_end().ends_with('}'));
        assert!(dot.contains(" -> ") && dot.contains("[label=\""));
        let mermaid = crate::cfg_mermaid(&bytes, 0, 0).unwrap();
        assert!(mermaid.starts_with("flowchart TD\n") && mermaid.contains("-->|"));
        let capped: serde_json::Value =
            serde_json::from_str(&crate::cfg_json(&bytes, 0, 2).unwrap()).unwrap();
        assert_eq!(capped["blocks"].as_array().unwrap().len(), 2);
        let ids: Vec<_> = capped["blocks"]
            .as_array()
            .unwrap()
            .iter()
            .map(|b| b["id"].clone())
            .collect();
        for edge in capped["edges"].as_array().unwrap() {
            assert!(ids.contains(&edge["from"]) && ids.contains(&edge["to"]));
        }
    }

    #[test]
    fn cfg_rejects_a_proto_out_of_range() {
        let (bytes, _) = first_with_blocks(1);
        for render in [crate::cfg_json, crate::cfg_dot, crate::cfg_mermaid] {
            let err = render(&bytes, 1_000_000, 0).unwrap_err();
            assert!(err.to_string().contains("out of range"), "{err}");
        }
    }

    /// Overwrite bytes of every string table entry with hostile characters,
    /// keeping all lengths (and therefore the container) intact.
    fn with_hostile_strings(bytes: &[u8]) -> Vec<u8> {
        fn varint(b: &[u8], at: &mut usize) -> usize {
            let (mut value, mut shift) = (0usize, 0);
            loop {
                let byte = b[*at];
                *at += 1;
                value |= usize::from(byte & 0x7f) << shift;
                shift += 7;
                if byte & 0x80 == 0 {
                    return value;
                }
            }
        }
        let mut out = bytes.to_vec();
        let mut at = if bytes[0] >= 4 { 2 } else { 1 };
        for _ in 0..varint(bytes, &mut at) {
            let len = varint(bytes, &mut at);
            for (i, byte) in out[at..at + len].iter_mut().enumerate().take(5) {
                *byte = [1, b'"', b'\\', b'\n', b'|'][i];
            }
            at += len;
        }
        out
    }

    #[test]
    fn cfg_output_stays_parseable_with_hostile_constants() {
        let (bytes, value) = fixtures()
            .into_iter()
            .find_map(|(_, bytes)| {
                let hostile = with_hostile_strings(&bytes);
                let json = crate::cfg_json(&hostile, 0, 0).ok()?;
                let value: serde_json::Value = serde_json::from_str(&json).expect("cfg is JSON");
                json.contains("\\\\").then_some((hostile, value))
            })
            .expect("a fixture whose main proto prints a string constant");
        for block in value["blocks"].as_array().unwrap() {
            for i in block["instructions"].as_array().unwrap() {
                assert!(!i["text"].as_str().unwrap().chars().any(char::is_control));
            }
        }
        for line in crate::cfg_dot(&bytes, 0, 0).unwrap().lines() {
            let unescaped = line.replace("\\\\", "").replace("\\\"", "");
            assert_eq!(unescaped.matches('"').count() % 2, 0, "{line}");
        }
        for line in crate::cfg_mermaid(&bytes, 0, 0).unwrap().lines() {
            assert!(line.matches('"').count() % 2 == 0, "{line}");
        }
    }

    #[test]
    fn detail_reports_the_decode() {
        let (bytes, _) = first_with_blocks(3);
        let opts = DecompileOptions::default();
        let detail = crate::decompile_detail(&bytes, &opts).unwrap();
        assert_eq!(detail.source, decompile(&bytes).unwrap());
        assert_eq!(detail.disasm, crate::disassemble(&bytes, true).unwrap());
        assert_eq!(detail.input_bytes, bytes.len());
        assert_eq!(detail.luau_version, bytes[0]);
        assert!(detail.protos >= 1);
        assert_eq!(detail.degraded_protos, 0, "{:?}", detail.warnings);
    }
}
