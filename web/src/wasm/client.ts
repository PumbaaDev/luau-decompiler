// The single controller: compiles the module once, hands it to each spawned
// worker, and owns both watchdogs.
import type { CfgResult, DecompileOpts, DecompileResult, DotResult, Job, WorkerIn, WorkerOut } from './abi';
import { compileWasmOnce, inputSizeError } from './loader';
import { Superseded, WatchdogWorker } from './watchdog';

export { Superseded };

let wasmModule: WebAssembly.Module | null = null;

const decompiler = new WatchdogWorker<Job>(
  () => new Worker(new URL('./worker/decompile_worker.ts', import.meta.url), { type: 'module' }),
  {
    encode: (id, job): WorkerIn => ({ type: 'run', id, job }),
    decode: (message) => {
      const m = message as WorkerOut;
      return m.type === 'done' ? { id: m.id, value: m.result } : { id: m.id, error: m.error };
    },
  },
  8000,
  (worker) => {
    if (wasmModule) worker.postMessage({ type: 'init', module: wasmModule } satisfies WorkerIn);
  },
);

type ElkMessage = { cmd: 'layout'; graph: unknown; layoutOptions: object; options: object };

const elk = new WatchdogWorker<ElkMessage>(
  () => new Worker(new URL('./worker/elk_worker.ts', import.meta.url), { type: 'module' }),
  {
    encode: (id, message) => ({ ...message, id }),
    decode: (message) => {
      const m = message as { id: number; data?: unknown; error?: { message?: string } };
      return m.error ? { id: m.id, error: `layout failed: ${m.error.message ?? 'unknown error'}` } : { id: m.id, value: m.data };
    },
  },
  10000,
  // id 0 is never used by a request, so this reply is ignored.
  (worker) => worker.postMessage({ cmd: 'register', algorithms: ['layered'], id: 0 }),
);

async function run(job: Job, key: string): Promise<unknown> {
  const tooBig = inputSizeError(job.bytes.length);
  if (tooBig) return tooBig;
  wasmModule ??= await compileWasmOnce();
  return decompiler.request(job, key);
}

export const runDecompile = (bytes: Uint8Array, opts: DecompileOpts) =>
  run({ kind: 'decompile', bytes, opts }, 'decompile') as Promise<DecompileResult>;

export const runCfg = (bytes: Uint8Array, proto: number, maxBlocks: number) =>
  run({ kind: 'cfg', bytes, proto, maxBlocks }, 'cfg') as Promise<CfgResult>;

export const runDot = (bytes: Uint8Array, proto: number, maxBlocks: number) =>
  run({ kind: 'dot', bytes, proto, maxBlocks }, 'dot') as Promise<DotResult>;

export const layoutGraph = <T>(graph: T) =>
  elk.request({ cmd: 'layout', graph, layoutOptions: {}, options: {} }, 'layout') as Promise<T>;
