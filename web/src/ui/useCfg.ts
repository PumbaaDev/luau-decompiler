// Loads, lays out and draws the CFG of the selected proto while a CFG is visible.
import { useEffect, useRef, useState } from 'preact/hooks';
import type { MutableRef } from 'preact/hooks';
import { buildElkGraph, capGraph } from '../cfg/render';
import { CfgView } from '../cfg/view';
import { layoutGraph, runCfg, Superseded } from '../wasm/client';
import type { CfgBlock, CfgOk } from '../wasm/abi';

export interface CfgState {
  host: MutableRef<HTMLDivElement | null>;
  view: MutableRef<CfgView | null>;
  graph: MutableRef<CfgOk | null>;
  lines: MutableRef<Map<number, number[]>>;
  message: string;
  capped: boolean;
}

// Line numbers come from the input file, so the index is bounded both ways.
const MAX_LINES_PER_BLOCK = 200;
const MAX_INDEX_ENTRIES = 50_000;

function indexLines(cfg: CfgOk): Map<number, number[]> {
  const map = new Map<number, number[]>();
  let total = 0;
  for (const block of cfg.blocks) {
    const [from, to] = block.source_lines;
    if (from < 1) continue;
    const last = Math.min(Math.max(to, from), from + MAX_LINES_PER_BLOCK - 1);
    for (let n = from; n <= last; n++) {
      if (total >= MAX_INDEX_ENTRIES) return map;
      total++;
      const ids = map.get(n);
      if (ids) ids.push(block.id);
      else map.set(n, [block.id]);
    }
  }
  return map;
}

export function useCfg(
  bytes: Uint8Array | null,
  proto: number | null,
  maxBlocks: number,
  visible: boolean,
  onBlockClick: (block: CfgBlock) => void,
): CfgState {
  const host = useRef<HTMLDivElement>(null);
  const view = useRef<CfgView | null>(null);
  const graph = useRef<CfgOk | null>(null);
  const lines = useRef(new Map<number, number[]>());
  const click = useRef(onBlockClick);
  click.current = onBlockClick;
  const loaded = useRef<{ bytes: Uint8Array; proto: number; max: number } | null>(null);
  const [message, setMessage] = useState('');
  const [capped, setCapped] = useState(false);

  useEffect(() => {
    view.current = new CfgView(host.current!, (block) => {
      view.current?.highlight([block.id], false);
      click.current(block);
    });
    return () => view.current?.destroy();
  }, []);

  const reset = () => {
    graph.current = null;
    lines.current = new Map();
    loaded.current = null;
    view.current?.clear();
    setCapped(false);
  };

  useEffect(() => {
    if (!bytes || proto === null) {
      reset();
      setMessage('Load bytecode to see its control flow graph.');
      return;
    }
    const key = loaded.current;
    if (key && key.bytes === bytes && key.proto === proto && key.max === maxBlocks) return;
    // Drop the old graph even while hidden, so export and line links never use it.
    reset();
    if (!visible) return;
    let stale = false;
    setMessage('Building graph...');
    const timer = setTimeout(async () => {
      try {
        const result = await runCfg(bytes, proto, maxBlocks);
        if (stale) return;
        if (!result.ok) {
          const tooLarge = /block|cap|too (many|large)/i.test(result.error);
          setCapped(tooLarge);
          setMessage(result.error);
          return;
        }
        const cfg = capGraph(result, maxBlocks);
        const layout = await layoutGraph(buildElkGraph(cfg));
        if (stale) return;
        graph.current = cfg;
        lines.current = indexLines(cfg);
        loaded.current = { bytes, proto, max: maxBlocks };
        view.current?.setGraph(cfg, layout);
        setCapped(result.blocks.length >= maxBlocks);
        setMessage(cfg.blocks.length ? '' : 'This function has no blocks.');
      } catch (error) {
        if (!stale && !(error instanceof Superseded)) setMessage(error instanceof Error ? error.message : String(error));
      }
    }, 100);
    return () => {
      stale = true;
      clearTimeout(timer);
    };
  }, [bytes, proto, maxBlocks, visible]);

  return { host, view, graph, lines, message, capped };
}
