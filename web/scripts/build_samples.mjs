// Compile samples_src/*.luau into public/samples/*.luac with the bundled
// upstream luau-compile. --fflags=false pins the output to bytecode v6; -t1 keeps
// type info for the types option.
// Sample 06 is then rewritten to a v3 container (no types version, userdata
// table, proto flags or type info), because no current compiler emits v3.
import { execFileSync } from 'node:child_process';
import { readdirSync, writeFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';

const root = new URL('../', import.meta.url);
const compiler = fileURLToPath(new URL('../tools/luau/luau-compile.exe', root));

function toV3(input) {
  let at = 0;
  const out = [3];
  const byte = () => {
    if (at >= input.length) throw new Error('truncated bytecode');
    return input[at++];
  };
  const keep = (n = 1) => { while (n--) out.push(byte()); };
  const skip = (n) => { while (n--) byte(); };
  const varint = (copy = true) => {
    let value = 0, shift = 0, b;
    do {
      b = byte();
      if (copy) out.push(b);
      value += (b & 127) * 2 ** shift;
      shift += 7;
    } while (b & 128);
    return value;
  };

  if (byte() !== 6) throw new Error('expected v6 input');
  const typesVersion = byte();
  for (let n = varint(); n > 0; n--) keep(varint()); // string table
  if (typesVersion === 3) while (byte() !== 0) varint(false);

  const protos = varint();
  for (let p = 0; p < protos; p++) {
    keep(4); // maxstack, params, upvalues, vararg
    skip(1); // flags
    skip(varint(false)); // type info
    const sizecode = varint();
    keep(sizecode * 4);
    for (let n = varint(); n > 0; n--) {
      const tag = byte();
      out.push(tag);
      if (tag === 1) keep(1);
      else if (tag === 2) keep(8);
      else if (tag === 3 || tag === 6) varint();
      else if (tag === 4) keep(4);
      else if (tag === 5) for (let k = varint(); k > 0; k--) varint();
      else if (tag !== 0) throw new Error(`constant tag ${tag} does not exist in v3`);
    }
    for (let n = varint(); n > 0; n--) varint(); // child protos
    varint(); // line defined
    varint(); // debug name
    keep(1);
    if (out[out.length - 1]) {
      keep(1);
      const gap = out[out.length - 1];
      keep(sizecode + (((sizecode - 1) >> gap) + 1) * 4);
    }
    keep(1);
    if (out[out.length - 1]) {
      for (let n = varint(); n > 0; n--) { varint(); varint(); varint(); keep(1); }
      for (let n = varint(); n > 0; n--) varint();
    }
  }
  varint(); // main proto
  if (at !== input.length) throw new Error(`${input.length - at} unparsed bytes`);
  return Buffer.from(out);
}

for (const file of readdirSync(new URL('samples_src/', root)).filter((f) => f.endsWith('.luau')).sort()) {
  const source = fileURLToPath(new URL(`samples_src/${file}`, root));
  let bytes = execFileSync(compiler, ['--binary', '-g2', '-O1', '-t1', '--fflags=false', source]);
  if (file.startsWith('06_')) bytes = toV3(bytes);
  writeFileSync(new URL(`public/samples/${file.replace(/luau$/, 'luac')}`, root), bytes);
  console.log(`${file.padEnd(34)} v${bytes[0]}  ${bytes.length} bytes`);
}
