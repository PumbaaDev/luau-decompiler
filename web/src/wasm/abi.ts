// Types for the raw WASM ABI exposed by crates/luau-wasm.

export type TypesEnv = 'auto' | 'roblox' | 'generic';
export type StringInterp = 'format' | 'concat' | null;
export type Naming = 'default' | 'oracle';

export interface DecompileOpts {
  types: boolean;
  types_env: TypesEnv;
  string_interp: StringInterp;
  naming: Naming;
  cfg_max_blocks: number;
  max_output_bytes: number;
}

export interface Failure {
  ok: false;
  error: string;
}

export interface DecompileOk {
  ok: true;
  source: string;
  disasm: string;
  warnings: string[];
  luau_version: number;
  protos: number;
  input_bytes: number;
  elapsed_ms: number;
  degraded_protos: number;
}

export type DecompileResult = DecompileOk | Failure;

export type EdgeKind = 'true' | 'false' | 'back' | 'unconditional';

export interface CfgBlock {
  id: number;
  instructions: { pc: number; text: string }[];
  is_entry: boolean;
  is_loop_header: boolean;
  loop_depth: number;
  source_line: number;
  source_lines: [number, number];
  depth: number;
}

export interface CfgEdge {
  from: number;
  to: number;
  kind: EdgeKind;
}

export interface CfgOk {
  ok: true;
  proto: number;
  blocks: CfgBlock[];
  edges: CfgEdge[];
}

export type CfgResult = CfgOk | Failure;

/** cfg_dot_wire: accept either the cfg shape or a ready-made text field. */
export type DotResult = (Partial<CfgOk> & { ok: true; dot?: string }) | Failure;

export type Job =
  | { kind: 'decompile'; bytes: Uint8Array; opts: DecompileOpts }
  | { kind: 'cfg' | 'dot' | 'mermaid'; bytes: Uint8Array; proto: number; maxBlocks: number };

export type WorkerIn =
  | { type: 'init'; module: WebAssembly.Module }
  | { type: 'run'; id: number; job: Job };

export type WorkerOut =
  | { type: 'done'; id: number; result: unknown }
  | { type: 'fail'; id: number; error: string };
