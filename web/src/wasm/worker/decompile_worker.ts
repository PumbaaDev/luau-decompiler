/// Owns the wasm instance. All decompile and CFG calls run here, off the main thread.
import type { Job, WorkerIn, WorkerOut } from '../abi';
import { buildImports, callWire, type WireExports } from '../loader';

const scope = self as unknown as {
  postMessage(message: WorkerOut): void;
  onmessage: ((event: MessageEvent<WorkerIn>) => void) | null;
};

let module: WebAssembly.Module | null = null;
let wasm: WireExports | null = null;
let panic = '';

async function instantiate(): Promise<WireExports> {
  if (!module) throw new Error('wasm module was not delivered to the worker');
  let exports: WireExports | null = null;
  const imports = buildImports(module, (text) => (panic = text), () => exports?.memory ?? null);
  const instance = await WebAssembly.instantiate(module, imports);
  exports = instance.exports as unknown as WireExports;
  return exports;
}

function invoke(x: WireExports, job: Job): unknown {
  if (job.kind === 'decompile') {
    const opts = new TextEncoder().encode(JSON.stringify(job.opts));
    return JSON.parse(callWire(x, 'decompile_wire', [job.bytes, opts]));
  }
  const name = { cfg: 'cfg_json_wire', dot: 'cfg_dot_wire', mermaid: 'cfg_mermaid_wire' }[job.kind];
  return JSON.parse(callWire(x, name, [job.bytes, job.proto, job.maxBlocks]));
}

scope.onmessage = async (event) => {
  const message = event.data;
  if (message.type === 'init') {
    module = message.module;
    wasm = null;
    return;
  }
  panic = '';
  try {
    wasm ??= await instantiate();
    scope.postMessage({ type: 'done', id: message.id, result: invoke(wasm, message.job) });
  } catch (error) {
    wasm = null; // a trapped instance is poisoned; build a fresh one next time
    const text = error instanceof Error ? error.message : String(error);
    const trap = error instanceof WebAssembly.RuntimeError ? 'wasm trap: ' : '';
    scope.postMessage({ type: 'fail', id: message.id, error: panic ? `wasm panic: ${panic}` : trap + text });
  }
};
