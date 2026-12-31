// Checks the marshalling and input helpers against fake wasm exports.
// Node strips the TypeScript types on import.
import assert from 'node:assert/strict';
import { test } from 'node:test';
import { buildImports, callWire, inputSizeError, MAX_INPUT_BYTES, splitPacked } from '../src/wasm/loader.ts';
import { decodePasted } from '../src/ui/decode.ts';
import { findProtoLine, parseProtos, rootIds } from '../src/ui/protos.ts';
import { Superseded, WatchdogWorker } from '../src/wasm/watchdog.ts';

function fakeWasm(reply) {
  const memory = new WebAssembly.Memory({ initial: 1 });
  const live = new Map();
  const calls = [];
  let next = 8;
  const alloc = (len) => {
    memory.grow(1); // every alloc detaches earlier views
    const ptr = next;
    next += len;
    live.set(ptr, len);
    return ptr;
  };
  const free = (ptr, len) => {
    assert.equal(live.get(ptr), len, `free(${ptr}, ${len}) does not match an allocation`);
    live.delete(ptr);
  };
  const echo_wire = (...args) => {
    calls.push(args);
    const out = new TextEncoder().encode(reply);
    const ptr = alloc(out.length);
    new Uint8Array(memory.buffer, ptr, out.length).set(out);
    return (BigInt(ptr) << 32n) | BigInt(out.length);
  };
  return { exports: { memory, alloc, free, echo_wire }, live, calls };
}

test('splitPacked handles a result that is negative as a signed i64', () => {
  assert.deepEqual(splitPacked(BigInt.asIntN(64, (0x80000000n << 32n) | 5n)), { ptr: 0x80000000, len: 5 });
});

test('callWire copies inputs, decodes UTF-8 and frees every buffer', () => {
  const wasm = fakeWasm('{"ok":true,"s":"héllo"}');
  const text = callWire(wasm.exports, 'echo_wire', [new Uint8Array([1, 2, 3]), 7, 9]);
  assert.equal(text, '{"ok":true,"s":"héllo"}');
  assert.deepEqual(wasm.calls[0], [8, 3, 7, 9]);
  assert.equal(wasm.live.size, 0);
});

test('callWire reports a missing export', () => {
  assert.throws(() => callWire(fakeWasm('').exports, 'nope_wire', []), /missing/);
});

test('buildImports decodes a panic hook message', () => {
  // (module (import "env" "host_panic" (func (param i32 i32))))
  const module = new WebAssembly.Module(new Uint8Array([
    0, 97, 115, 109, 1, 0, 0, 0, 1, 6, 1, 96, 2, 127, 127, 0,
    2, 18, 1, 3, 101, 110, 118, 10, 104, 111, 115, 116, 95, 112, 97, 110, 105, 99, 0, 0,
  ]));
  const memory = new WebAssembly.Memory({ initial: 1 });
  new Uint8Array(memory.buffer).set(new TextEncoder().encode('boom'), 16);
  let seen = '';
  buildImports(module, (m) => (seen = m), () => memory).env.host_panic(16, 4);
  assert.equal(seen, 'boom');
});

test('2 MiB limit', () => {
  assert.equal(inputSizeError(MAX_INPUT_BYTES), null);
  assert.equal(inputSizeError(MAX_INPUT_BYTES + 1).ok, false);
  assert.equal(inputSizeError(0).ok, false);
});

test('paste decoding: hex and base64 forms', () => {
  const expected = [6, 3, 5, 112];
  for (const text of ['06030570', '06 03 05 70', '0x06, 0x03, 0x05, 0x70', '0x6 0x3 0x5 0x70', '0x06030570', 'BgMFcA==', 'BgMF\ncA']) {
    assert.deepEqual([...decodePasted(text, 'auto')], expected, text);
  }
  assert.throws(() => decodePasted('abc', 'hex'), /hex/);
  assert.throws(() => decodePasted('!!!!', 'auto'), /base64/);
  assert.throws(() => decodePasted('  ', 'auto'), /nothing/);
  assert.throws(() => decodePasted('00'.repeat(MAX_INPUT_BYTES + 1), 'hex'), /2 MiB/);
});

test('proto tree from a disassembly listing', () => {
  const listing = [
    '; === Proto 0 "inner"  ===', '; params=1 stack=3 upvalues=1 vararg=false line=2',
    '; === Proto 1 "outer"  ===', '; params=1 stack=2 upvalues=0 vararg=false line=1', '; child protos: [0]',
    '; === Proto 2 "<main>" (main) ===', '; params=0 stack=4 upvalues=0 vararg=true line=1', '; child protos: [1]',
  ].join('\n');
  const protos = parseProtos(listing, 3);
  assert.deepEqual(protos.map((p) => [p.id, p.name, p.isMain, p.line, p.children]), [
    [0, 'inner', false, 2, []], [1, 'outer', false, 1, [0]], [2, '', true, 1, [1]],
  ]);
  assert.deepEqual(rootIds(protos), [2]);
  assert.equal(findProtoLine('local function outer(a)\n    local function inner(b)\n', protos[0]), 2);
  assert.equal(parseProtos('unknown format', 2).length, 2);
});

/** Stands in for a Worker: replies unless the payload asks it to hang. */
function watchdogHarness(timeoutMs) {
  const spawned = [];
  const spawn = () => {
    const worker = {
      terminated: false,
      sent: [],
      terminate() { this.terminated = true; },
      postMessage(m) {
        this.sent.push(m);
        if (m.payload !== 'hang') setTimeout(() => this.onmessage({ data: { id: m.id, value: m.payload } }), 1);
      },
    };
    spawned.push(worker);
    return worker;
  };
  const protocol = { encode: (id, payload) => ({ id, payload }), decode: (m) => m };
  return { spawned, dog: new WatchdogWorker(spawn, protocol, timeoutMs, () => {}) };
}

test('watchdog terminates a hung worker, respawns, and keeps serving', async () => {
  const { spawned, dog } = watchdogHarness(30);
  const hung = dog.request('hang');
  const next = dog.request('after');
  await assert.rejects(hung, /watchdog/);
  assert.equal(await next, 'after');
  assert.equal(spawned.length, 2);
  assert.equal(spawned[0].terminated, true);
  assert.equal(spawned[1].terminated, false);
});

test('a newer queued request with the same key supersedes the older one', async () => {
  const { dog } = watchdogHarness(500);
  const first = dog.request('a', 'k');
  const second = dog.request('b', 'k');
  const third = dog.request('c', 'k');
  await assert.rejects(second, Superseded);
  assert.equal(await first, 'a');
  assert.equal(await third, 'c');
});
