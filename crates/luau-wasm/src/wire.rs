// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 PumbaaDev - https://github.com/PumbaaDev/luau-decompiler

//! Options parsing and result documents, matching `web/src/wasm/abi.ts`.

use luau_core::limits::{self, DecodeLimits};
use luau_core::{DecompileOptions, NamingMode, StringInterpMode, TypesEnv};
use serde_json::{json, Map, Value};

/// Largest options object accepted, checked before it is parsed.
const MAX_OPTS_BYTES: usize = 64 * 1024;

/// Most basic blocks a CFG export renders.
const MAX_CFG_BLOCKS: usize = 1000;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Graph {
    Json,
    Dot,
    Mermaid,
}

/// `DecompileResult` as JSON text.
pub(crate) fn decompile(bytecode: &[u8], opts_json: &[u8]) -> String {
    respond(decompile_value(bytecode, opts_json))
}

/// `CfgResult` as JSON text for `Json`. `Dot` and `Mermaid` carry only `proto`
/// and a text field of the same name, so the graph is built once per call.
pub(crate) fn cfg(bytecode: &[u8], proto: u32, max_blocks: u32, graph: Graph) -> String {
    respond(cfg_value(
        bytecode,
        proto as usize,
        block_cap(max_blocks),
        graph,
    ))
}

/// The core reads 0 as "no cap", which a host must not be able to ask for.
fn block_cap(requested: u32) -> usize {
    match requested as usize {
        0 => MAX_CFG_BLOCKS,
        n => n.min(MAX_CFG_BLOCKS),
    }
}

fn respond(result: Result<Value, String>) -> String {
    result
        .unwrap_or_else(|error| json!({ "ok": false, "error": error }))
        .to_string()
}

/// Run `job` under `caps`, refusing oversized input before any decoding.
fn capped<T>(
    bytecode: &[u8],
    caps: DecodeLimits,
    job: impl FnOnce() -> Result<T, String>,
) -> Result<T, String> {
    limits::with_limits(caps, || {
        limits::check_input_limits(bytecode).map_err(|e| e.to_string())?;
        job()
    })
}

fn decompile_value(bytecode: &[u8], opts_json: &[u8]) -> Result<Value, String> {
    let options = parse_options(opts_json)?;
    capped(bytecode, options.limits, || {
        let detail =
            luau_core::decompile_detail(bytecode, &options).map_err(|e| format!("{e:#}"))?;
        Ok(json!({
            "ok": true,
            "source": detail.source,
            "disasm": detail.disasm,
            "warnings": detail.warnings,
            "luau_version": detail.luau_version,
            "protos": detail.protos,
            "input_bytes": detail.input_bytes,
            "elapsed_ms": detail.elapsed_ms,
            "degraded_protos": detail.degraded_protos,
        }))
    })
}

fn cfg_value(
    bytecode: &[u8],
    proto: usize,
    max_blocks: usize,
    graph: Graph,
) -> Result<Value, String> {
    capped(bytecode, DecodeLimits::adversarial(), || match graph {
        Graph::Json => graph_document(bytecode, proto, max_blocks),
        Graph::Dot => text_document(
            "dot",
            proto,
            luau_core::cfg_dot(bytecode, proto, max_blocks).map_err(|e| format!("{e:#}"))?,
        ),
        Graph::Mermaid => text_document(
            "mermaid",
            proto,
            luau_core::cfg_mermaid(bytecode, proto, max_blocks).map_err(|e| format!("{e:#}"))?,
        ),
    })
}

fn graph_document(bytecode: &[u8], proto: usize, max_blocks: usize) -> Result<Value, String> {
    let text = luau_core::cfg_json(bytecode, proto, max_blocks).map_err(|e| format!("{e:#}"))?;
    let mut fields: Map<String, Value> = serde_json::from_str(&text)
        .map_err(|e| format!("cfg_json did not return a JSON object: {e}"))?;
    if fields.get("ok") == Some(&Value::Bool(false)) {
        return Ok(Value::Object(fields));
    }
    fields.insert("ok".to_owned(), Value::Bool(true));
    fields.entry("proto").or_insert_with(|| proto.into());
    Ok(Value::Object(fields))
}

fn text_document(key: &str, proto: usize, rendered: String) -> Result<Value, String> {
    let mut fields = Map::new();
    fields.insert("ok".to_owned(), Value::Bool(true));
    fields.insert("proto".to_owned(), proto.into());
    fields.insert(key.to_owned(), Value::String(rendered));
    Ok(Value::Object(fields))
}

/// Read a `DecompileOpts` object. Absent fields keep their defaults, unknown
/// fields are ignored, and a known field with a bad value is an error.
/// `cfg_max_blocks` is not read here: the CFG exports take it as an argument.
fn parse_options(opts_json: &[u8]) -> Result<DecompileOptions<'static>, String> {
    if opts_json.len() > MAX_OPTS_BYTES {
        return Err(format!(
            "options object is too large: {} bytes (limit {MAX_OPTS_BYTES})",
            opts_json.len()
        ));
    }
    let fields: Map<String, Value> =
        serde_json::from_slice(opts_json).map_err(|e| format!("invalid options object: {e}"))?;
    let mut options = DecompileOptions {
        limits: DecodeLimits::adversarial(),
        ..DecompileOptions::default()
    };
    for (name, value) in &fields {
        let invalid = || format!("invalid value for option '{name}': {value}");
        match name.as_str() {
            "types" => options.types = value.as_bool().ok_or_else(invalid)?,
            "types_env" => {
                options.types_env = match value.as_str() {
                    Some("auto") => TypesEnv::Auto,
                    Some("roblox") => TypesEnv::Roblox,
                    Some("generic") => TypesEnv::Generic,
                    _ => return Err(invalid()),
                }
            }
            "string_interp" => {
                options.string_interp = match (value, value.as_str()) {
                    (Value::Null, _) => None,
                    (_, Some("format")) => Some(StringInterpMode::Format),
                    (_, Some("concat")) => Some(StringInterpMode::Concat),
                    _ => return Err(invalid()),
                }
            }
            "naming" => {
                options.naming = match value.as_str() {
                    Some("default") => NamingMode::Default,
                    Some("oracle") => NamingMode::Oracle,
                    _ => return Err(invalid()),
                }
            }
            "max_output_bytes" => {
                let bytes = value.as_u64().ok_or_else(invalid)?;
                options.limits.max_output_bytes = usize::try_from(bytes)
                    .unwrap_or(usize::MAX)
                    .min(DecodeLimits::adversarial().max_output_bytes);
            }
            _ => {}
        }
    }
    Ok(options)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn error_of(json: &str) -> String {
        let value: Value = serde_json::from_str(json).expect("wire output is JSON");
        assert_eq!(value["ok"], Value::Bool(false), "{json}");
        value["error"].as_str().expect("error text").to_owned()
    }

    #[test]
    fn parses_the_full_options_object() {
        let options = parse_options(
            br#"{"types":true,"types_env":"roblox","string_interp":"concat",
                 "naming":"oracle","cfg_max_blocks":10,"max_output_bytes":64}"#,
        )
        .expect("valid options");
        assert!(options.types);
        assert!(matches!(options.types_env, TypesEnv::Roblox));
        assert!(matches!(
            options.string_interp,
            Some(StringInterpMode::Concat)
        ));
        assert!(matches!(options.naming, NamingMode::Oracle));
        assert_eq!(options.limits.max_output_bytes, 64);
    }

    #[test]
    fn rejects_bad_options() {
        assert!(error_of(&decompile(&[6], b"not json")).contains("options"));
        assert!(error_of(&decompile(&[6], br#"{"naming":"x"}"#)).contains("naming"));
    }

    const SAMPLE: &[u8] = include_bytes!(
        "../../luau-core/src/decompiler/lifter/tests/fixtures/stale_read_before_call.luac"
    );

    #[test]
    fn oversized_options_are_refused_before_parsing() {
        let mut json = b"{}".to_vec();
        json.resize(64 * 1024, b' ');
        assert!(parse_options(&json).is_ok());
        json.push(b' ');
        assert!(error_of(&decompile(&[6], &json)).contains("options object is too large"));
    }

    #[test]
    fn max_output_bytes_cannot_exceed_the_adversarial_cap() {
        let options =
            parse_options(br#"{"max_output_bytes":18446744073709551615}"#).expect("valid options");
        assert_eq!(
            options.limits.max_output_bytes,
            DecodeLimits::adversarial().max_output_bytes
        );
    }

    #[test]
    fn cfg_block_cap_is_never_unbounded() {
        assert_eq!(block_cap(0), 1000);
        assert_eq!(block_cap(1), 1);
        assert_eq!(block_cap(1000), 1000);
        assert_eq!(block_cap(1001), 1000);
        assert_eq!(block_cap(u32::MAX), 1000);
    }

    #[test]
    fn graph_wires_render_from_a_single_build() {
        let parsed = |graph| -> Value {
            serde_json::from_str(&cfg(SAMPLE, 0, 0, graph)).expect("wire output is JSON")
        };
        let json = parsed(Graph::Json);
        assert_eq!(json["ok"], Value::Bool(true), "{json}");
        assert!(!json["blocks"].as_array().expect("blocks").is_empty());
        for (graph, key, prefix) in [
            (Graph::Dot, "dot", "digraph cfg {"),
            (Graph::Mermaid, "mermaid", "flowchart TD"),
        ] {
            let value = parsed(graph);
            assert_eq!(value["ok"], Value::Bool(true), "{value}");
            assert_eq!(value["proto"], 0);
            assert!(value[key].as_str().expect("text").starts_with(prefix));
            assert!(value.get("blocks").is_none(), "graph was built twice");
        }
    }

    #[test]
    fn oversized_input_is_an_error_on_every_wire() {
        let bytes = vec![0; DecodeLimits::adversarial().max_input_bytes + 1];
        assert!(error_of(&decompile(&bytes, b"{}")).contains("max_input_bytes"));
        for graph in [Graph::Json, Graph::Dot, Graph::Mermaid] {
            assert!(error_of(&cfg(&bytes, 0, 10, graph)).contains("max_input_bytes"));
        }
    }
}
