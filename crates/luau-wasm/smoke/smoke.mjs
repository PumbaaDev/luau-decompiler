// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 PumbaaDev - https://github.com/PumbaaDev/luau-decompiler
//
// Drives the built module through the web app's own loader helpers.
//   node crates/luau-wasm/smoke/smoke.mjs [path/to/input.luac]
import assert from 'node:assert/strict';
import { readFile, stat } from 'node:fs/promises';
import { fileURLToPath } from 'node:url';
import { buildImports, callWire, MAX_INPUT_BYTES } from '../../../web/src/wasm/loader.ts';

const here = (path) => fileURLToPath(new URL(path, import.meta.url));
const wasmPath = process.env.LUAU_WASM ?? here('../target/wasm32-unknown-unknown/wasm-release/luau_wasm.wasm');
const sample = process.argv[2] ?? here('../../luau-core/src/decompiler/lifter/tests/fixtures/stale_read_before_call.luac');

const module = await WebAssembly.compile(await readFile(wasmPath));
console.log('wasm bytes:', (await stat(wasmPath)).size);
console.log('imports:', WebAssembly.Module.imports(module).map((i) => `${i.module}.${i.name}`).join(' ') || 'none');

let wasm = null;
let panic = '';
const imports = buildImports(module, (text) => (panic = text), () => wasm?.memory ?? null);
wasm = (await WebAssembly.instantiate(module, imports)).exports;

const EXPORTS = ['memory', 'alloc', 'free', 'decompile_wire', 'cfg_json_wire', 'cfg_dot_wire', 'cfg_mermaid_wire', 'luau_wasm_version'];
for (const name of EXPORTS) assert.ok(name in wasm, `missing export ${name}`);
// The stack comes first in linear memory, so this shows build.rs applied.
assert.ok(wasm.__heap_base.value >= 4 * 1024 * 1024, `stack is only ${wasm.__heap_base.value} bytes`);
console.log('heap base:', wasm.__heap_base.value);

const call = (name, args) => {
  try {
    return callWire(wasm, name, args);
  } catch (error) {
    if (panic) console.error('wasm panic:', panic);
    throw error;
  }
};
const opts = new TextEncoder().encode(
  JSON.stringify({ types: false, types_env: 'auto', string_interp: null, naming: 'default', cfg_max_blocks: 1500, max_output_bytes: 8 * 1024 * 1024 }),
);
const bytes = new Uint8Array(await readFile(sample));

const version = call('luau_wasm_version', []);
console.log('version:', version);
assert.match(version, /^\d+\.\d+\.\d+/);

const result = JSON.parse(call('decompile_wire', [bytes, opts]));
console.log('decompile keys:', Object.keys(result).join(','), result.ok ? '' : result.error);
assert.equal(result.ok, true);
assert.ok(result.source.length > 0, 'source is empty');
assert.equal(result.input_bytes, bytes.length);
for (const key of ['luau_version', 'protos', 'elapsed_ms', 'degraded_protos']) assert.equal(typeof result[key], 'number', key);
assert.ok(Array.isArray(result.warnings) && result.warnings.every((w) => typeof w === 'string'));
assert.equal(typeof result.disasm, 'string');

for (const [name, field] of [['cfg_json_wire', null], ['cfg_dot_wire', 'dot'], ['cfg_mermaid_wire', 'mermaid']]) {
  const graph = JSON.parse(call(name, [bytes, 0, 1500]));
  console.log(`${name} keys:`, Object.keys(graph).join(','), graph.ok ? '' : graph.error);
  assert.equal(graph.ok, true);
  assert.equal(graph.proto, 0);
  if (field) {
    assert.ok(graph[field].length > 0, `${field} is empty`);
  } else {
    assert.ok(graph.blocks.length > 0 && Array.isArray(graph.edges));
    for (const key of ['id', 'instructions', 'is_entry', 'is_loop_header', 'loop_depth', 'source_line', 'source_lines', 'depth']) {
      assert.ok(key in graph.blocks[0], `block is missing ${key}`);
    }
  }
}

// Bad input must be an answer, never a trap.
const garbage = new TextEncoder().encode('this is not bytecode');
const oversized = new Uint8Array(MAX_INPUT_BYTES + 1).fill(6);
for (const [label, input] of [['empty', new Uint8Array(0)], ['garbage', garbage], ['truncated', bytes.slice(0, 9)], ['oversized', oversized]]) {
  const decompiled = JSON.parse(call('decompile_wire', [input, opts]));
  const graph = JSON.parse(call('cfg_json_wire', [input, 0, 1500]));
  console.log(`${label}: decompile ok=${decompiled.ok} cfg ok=${graph.ok}`);
  // A truncated chunk may decode partially; everything else must be refused.
  if (label !== 'truncated') assert.ok(!decompiled.ok && !graph.ok && decompiled.error && graph.error, label);
}
console.log('SMOKE PASS');
