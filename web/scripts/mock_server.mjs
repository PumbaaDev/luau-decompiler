// Dev aid: serve dist/ with a generated stand-in wasm module, so the UI,
// workers and CSP can be exercised before crates/luau-wasm exists. The mock
// returns canned results (real CLI output for one sample and a hand-written
// CFG) and ignores its input. Nothing is written to disk.
//   npm run build && node scripts/mock_server.mjs
import { execFileSync } from 'node:child_process';
import { createServer } from 'node:http';
import { readFile } from 'node:fs/promises';
import { extname, join, normalize, sep } from 'node:path';
import { fileURLToPath } from 'node:url';

const root = fileURLToPath(new URL('../', import.meta.url));
const dist = join(root, 'dist');
const cli = join(root, '..', 'target', 'release', 'luau-decompiler.exe');
const sample = join(root, 'public', 'samples', '05_complex_cfg.luac');
const run = (command) => execFileSync(cli, [command, sample], { encoding: 'utf8' });

const block = (id, line, last, text, extra = {}) => ({
  id, is_entry: false, is_loop_header: false, loop_depth: 0, source_line: line, source_lines: [line, last], depth: 0,
  instructions: text.map((t, i) => ({ pc: id * 4 + i, text: t })), ...extra,
});
const replies = {
  decompile: { ok: true, source: run('decompile'), disasm: run('disassemble'), warnings: ['mock wasm: canned output'], luau_version: 6, protos: 2, input_bytes: 656, elapsed_ms: 1.5, degraded_protos: 0 },
  cfg: {
    ok: true, proto: 1,
    blocks: [
      block(0, 3, 5, ['NEWTABLE R2', 'LOADN R4 0'], { is_entry: true }),
      block(1, 7, 7, ['JUMPIFNOTLT R4 R1 L4 <img src=x>'], { is_loop_header: true, loop_depth: 1 }),
      block(2, 8, 12, ['ADDK R4 R4 K0', 'JUMPXEQKNIL R5 L4']),
      block(3, 14, 18, ['LOADK R2 K2']),
      block(4, 30, 34, ['RETURN R3 2']),
    ],
    edges: [
      { from: 0, to: 1, kind: 'unconditional' }, { from: 1, to: 2, kind: 'true' }, { from: 1, to: 4, kind: 'false' },
      { from: 2, to: 3, kind: 'true' }, { from: 2, to: 4, kind: 'false' }, { from: 3, to: 1, kind: 'back' },
    ],
  },
};

const leb = (value) => {
  const out = [];
  let v = BigInt(value);
  for (;;) {
    const byte = Number(v & 0x7fn);
    v >>= 7n;
    if ((v === 0n && !(byte & 0x40)) || (v === -1n && byte & 0x40)) return [...out, byte];
    out.push(byte | 0x80);
  }
};
const vec = (items) => [...leb(items.length), ...items.flat()];
const str = (s) => vec([...Buffer.from(s)].map((b) => [b]));
const section = (id, body) => [id, ...leb(body.length), ...body];

/** alloc bumps a pointer (reset per call), free does nothing, *_wire return constants. */
function mockWasm() {
  const texts = [replies.decompile, replies.cfg].map((r) => Buffer.from(JSON.stringify(r)));
  const at = [16, 16 + texts[0].length];
  const heap = (at[1] + texts[1].length + 16) & ~15;
  const packed = (i) => (BigInt(at[i]) << 32n) | BigInt(texts[i].length);
  const I32 = 0x7f, I64 = 0x7e;
  const fnType = (params, results) => [0x60, ...vec(params.map((p) => [p])), ...vec(results.map((r) => [r]))];
  const types = [fnType([I32], [I32]), fnType([I32, I32], []), fnType([], [I32]), fnType([I32, I32, I32, I32], [I64])];
  const code = (body) => {
    const full = [0, ...body, 0x0b];
    return [...leb(full.length), ...full];
  };
  // alloc(len): ptr = next; next = ptr + len; return ptr
  const alloc = code([0x23, 0, 0x23, 0, 0x20, 0, 0x6a, 0x24, 0]);
  const wire = (i) => code([0x41, ...leb(heap), 0x24, 0, 0x42, ...leb(packed(i))]);
  const names = ['alloc', 'free', 'luau_wasm_version', 'decompile_wire', 'cfg_json_wire', 'cfg_dot_wire'];
  const exports = [...names.map((n, i) => [...str(n), 0, i]), [...str('memory'), 2, 0]];
  return Buffer.from([
    0, 97, 115, 109, 1, 0, 0, 0,
    ...section(1, vec(types)),
    ...section(3, vec([[0], [1], [2], [3], [3], [3]])),
    ...section(5, vec([[0, ...leb(64)]])),
    ...section(6, vec([[I32, 1, 0x41, ...leb(heap), 0x0b]])),
    ...section(7, vec(exports)),
    ...section(10, vec([alloc, code([]), code([0x41, 1]), wire(0), wire(1), wire(1)])),
    ...section(11, vec(texts.map((t, i) => [0, 0x41, ...leb(at[i]), 0x0b, ...leb(t.length), ...t]))),
  ]);
}

const wasm = mockWasm();
await WebAssembly.compile(wasm); // fail fast if the encoder is wrong
const types = { '.html': 'text/html', '.js': 'text/javascript', '.css': 'text/css', '.svg': 'image/svg+xml', '.wasm': 'application/wasm' };
const port = Number(process.env.PORT ?? 4178);

// Served as a header too, taken from the page so the two cannot drift.
const html = await readFile(join(root, 'index.html'), 'utf8');
const csp = html.match(/http-equiv="Content-Security-Policy" content="([^"]+)"/)?.[1];
if (!csp) throw new Error('index.html has no Content-Security-Policy meta tag');
const headers = (type) => ({ 'content-type': type, 'content-security-policy': csp, 'x-content-type-options': 'nosniff' });

createServer(async (request, response) => {
  if (request.method !== 'GET' && request.method !== 'HEAD') {
    response.writeHead(405, { ...headers('text/plain'), allow: 'GET, HEAD' }).end('method not allowed');
    return;
  }
  let path;
  try {
    path = new URL(request.url, 'http://localhost').pathname;
  } catch {
    response.writeHead(400, headers('text/plain')).end('bad request');
    return;
  }
  if (path === '/assets/luau_wasm.wasm') {
    response.writeHead(200, headers(types['.wasm'])).end(wasm);
    return;
  }
  const file = normalize(join(dist, path === '/' ? 'index.html' : path));
  try {
    if (!file.startsWith(dist + sep)) throw new Error('outside dist');
    const body = await readFile(file);
    response.writeHead(200, headers(types[extname(file)] ?? 'application/octet-stream')).end(body);
  } catch {
    response.writeHead(404, headers('text/plain')).end('not found');
  }
}).listen(port, '127.0.0.1', () => console.log(`mock playground on http://127.0.0.1:${port}/`));
