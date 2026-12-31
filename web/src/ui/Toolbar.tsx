import type { DecompileOpts, Naming, TypesEnv } from '../wasm/abi';

export const SAMPLES = [
  '01_typed_generics',
  '02_interp_compound',
  '03_loop_continue',
  '04_closures_upvalues',
  '05_complex_cfg',
  '06_legacy_v3_bytecode',
];

interface Props {
  opts: DecompileOpts;
  onOpts: (opts: DecompileOpts) => void;
  onOpen: () => void;
  onPaste: () => void;
  onSample: (name: string) => void;
}

export function Toolbar({ opts, onOpts, onOpen, onPaste, onSample }: Props) {
  const set = (patch: Partial<DecompileOpts>) => onOpts({ ...opts, ...patch });
  const value = (e: Event) => (e.currentTarget as HTMLInputElement | HTMLSelectElement).value;
  return (
    <header class="toolbar">
      <strong>Luau Decompiler</strong>
      <button onClick={onOpen} title="Ctrl/Cmd+O">Open</button>
      <button onClick={onPaste}>Paste hex/base64</button>
      <label>
        Sample
        <select value="" onChange={(e) => { onSample(value(e)); (e.currentTarget as HTMLSelectElement).value = ''; }}>
          <option value="">choose...</option>
          {SAMPLES.map((name) => <option key={name} value={name}>{name}</option>)}
        </select>
      </label>
      <span class="spacer" />
      <label>
        <input type="checkbox" checked={opts.types} onChange={(e) => set({ types: (e.currentTarget as HTMLInputElement).checked })} />
        types
      </label>
      <label>
        env
        <select value={opts.types_env} disabled={!opts.types} onChange={(e) => set({ types_env: value(e) as TypesEnv })}>
          <option value="auto">auto</option>
          <option value="roblox">roblox</option>
          <option value="generic">generic</option>
        </select>
      </label>
      <label>
        interp
        <select
          value={opts.string_interp ?? ''}
          onChange={(e) => set({ string_interp: (value(e) || null) as DecompileOpts['string_interp'] })}
        >
          <option value="">default</option>
          <option value="format">format</option>
          <option value="concat">concat</option>
        </select>
      </label>
      <label>
        naming
        <select value={opts.naming} onChange={(e) => set({ naming: value(e) as Naming })}>
          <option value="default">default</option>
          <option value="oracle">oracle</option>
        </select>
      </label>
      <label>
        CFG max blocks
        <input
          type="number"
          min={1}
          max={2000}
          value={opts.cfg_max_blocks}
          onInput={(e) => {
            const n = Math.floor(Number(value(e)));
            if (n >= 1 && n <= 2000) set({ cfg_max_blocks: n });
          }}
        />
      </label>
    </header>
  );
}
