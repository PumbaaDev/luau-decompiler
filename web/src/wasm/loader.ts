// Module compile (once, main thread) plus the string marshalling helpers used
// inside the decompiler worker. Only type imports: Node can run this file
// directly in the ABI test.
import type { Failure } from './abi';

export const MAX_INPUT_BYTES = 2 * 1024 * 1024;

export function inputSizeError(length: number): Failure | null {
  if (length === 0) return { ok: false, error: 'input is empty' };
  if (length <= MAX_INPUT_BYTES) return null;
  return { ok: false, error: `input is ${length} bytes; the limit is ${MAX_INPUT_BYTES} bytes (2 MiB)` };
}

let cached: Promise<WebAssembly.Module> | null = null;

export function compileWasmOnce(): Promise<WebAssembly.Module> {
  if (!cached) {
    cached = compile();
    // A failed load is not cached, so the next run retries.
    cached.catch(() => {
      cached = null;
    });
  }
  return cached;
}

async function compile(): Promise<WebAssembly.Module> {
  try {
    return await WebAssembly.compileStreaming(fetch('./assets/luau_wasm.wasm'));
  } catch (error) {
    const detail = error instanceof Error ? error.message : String(error);
    throw new Error(
      `could not load ./assets/luau_wasm.wasm (${detail}). Build crates/luau-wasm and copy the output to web/public/assets/.`,
    );
  }
}

export interface WireExports {
  memory: WebAssembly.Memory;
  alloc(length: number): number;
  free(pointer: number, length: number): void;
  [name: string]: unknown;
}

/** Split the packed i64 result: high 32 bits pointer, low 32 bits length. */
export function splitPacked(packed: bigint | number): { ptr: number; len: number } {
  const value = BigInt.asUintN(64, BigInt(packed));
  return { ptr: Number(value >> 32n), len: Number(value & 0xffffffffn) };
}

/**
 * Call a *_wire export. Byte arrays are copied into wasm memory and passed as
 * (pointer, length); numbers pass through. Returns the UTF-8 result. Buffers
 * are freed on success only: after a trap the caller discards the instance.
 */
export function callWire(wasm: WireExports, name: string, args: (Uint8Array | number)[]): string {
  const fn = wasm[name];
  if (typeof fn !== 'function') throw new Error(`wasm export ${name} is missing`);
  const owned: [number, number][] = [];
  const flat: number[] = [];
  for (const arg of args) {
    if (typeof arg === 'number') {
      flat.push(arg);
      continue;
    }
    const ptr = wasm.alloc(arg.length) >>> 0;
    if (ptr === 0) throw new Error(`wasm alloc(${arg.length}) failed`);
    // Take the view after alloc: memory growth detaches older buffers.
    new Uint8Array(wasm.memory.buffer, ptr, arg.length).set(arg);
    owned.push([ptr, arg.length]);
    flat.push(ptr, arg.length);
  }
  const { ptr, len } = splitPacked((fn as (...a: number[]) => bigint)(...flat));
  if (ptr === 0 || len === 0 || ptr + len > wasm.memory.buffer.byteLength) {
    throw new Error(`wasm export ${name} returned an invalid buffer`);
  }
  const text = new TextDecoder().decode(new Uint8Array(wasm.memory.buffer, ptr, len));
  wasm.free(ptr, len);
  for (const [p, l] of owned) wasm.free(p, l);
  return text;
}

/**
 * The ABI contract lists no imports. Stub whatever the module asks for so it
 * still links: panic/log hooks taking (ptr, len) are decoded, clocks answer
 * with performance.now(), everything else returns 0.
 */
export function buildImports(
  module: WebAssembly.Module,
  onMessage: (text: string) => void,
  memory: () => WebAssembly.Memory | null,
): WebAssembly.Imports {
  const imports: Record<string, Record<string, (...a: number[]) => number>> = {};
  for (const entry of WebAssembly.Module.imports(module)) {
    if (entry.kind !== 'function') {
      throw new Error(`unsupported wasm import ${entry.module}.${entry.name} (${entry.kind})`);
    }
    const namespace = (imports[entry.module] ??= {});
    namespace[entry.name] = (...args: number[]) => {
      if (/now|time/i.test(entry.name)) return performance.now();
      const mem = memory();
      if (mem && args.length >= 2 && /panic|abort|log|error/i.test(entry.name)) {
        onMessage(new TextDecoder().decode(new Uint8Array(mem.buffer, args[0]! >>> 0, args[1]! >>> 0)));
      }
      return 0;
    };
  }
  return imports;
}
