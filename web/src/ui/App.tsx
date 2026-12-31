import { useCallback, useEffect, useMemo, useRef, useState } from 'preact/hooks';
import { capGraph, toDot } from '../cfg/render';
import { runDecompile, runDot, Superseded } from '../wasm/client';
import { inputSizeError } from '../wasm/loader';
import type { CfgBlock, DecompileOk, DecompileOpts } from '../wasm/abi';
import { CodeEditor, type EditorHandle } from './CodeEditor';
import { disasmLanguage } from './codemirror_disasm';
import { luauLanguage } from './codemirror_luau';
import { copyText, downloadText, safeBaseName } from './exporters';
import { PasteModal } from './PasteModal';
import { ProtoTree } from './ProtoTree';
import { findProtoLine, parseProtos, type ProtoNode } from './protos';
import { StatusBar } from './StatusBar';
import { Toolbar } from './Toolbar';
import { useCfg } from './useCfg';
import { useFileDrop } from './useFileDrop';

type Tab = 'source' | 'disasm' | 'cfg' | 'split';
type Format = 'luau' | 'disasm' | 'dot' | 'svg';

const TABS: [Tab, string][] = [
  ['source', 'Decompiled Luau'],
  ['disasm', 'Disassembly'],
  ['cfg', 'Interactive CFG'],
  ['split', 'Split view'],
];

const FORMATS: Record<Format, { label: string; ext: string; mime: string }> = {
  luau: { label: '.luau', ext: '.luau', mime: 'text/plain' },
  disasm: { label: '.disasm.txt', ext: '.disasm.txt', mime: 'text/plain' },
  dot: { label: '.cfg.dot', ext: '.cfg.dot', mime: 'text/vnd.graphviz' },
  svg: { label: '.cfg.svg', ext: '.cfg.svg', mime: 'image/svg+xml' },
};

const VIEW_FORMAT: Record<Tab, Format> = { source: 'luau', disasm: 'disasm', cfg: 'svg', split: 'luau' };

const DEFAULT_OPTS: DecompileOpts = {
  types: true,
  types_env: 'auto',
  string_interp: null,
  naming: 'default',
  cfg_max_blocks: 200,
  max_output_bytes: 4 * 1024 * 1024,
};

const message = (error: unknown) => (error instanceof Error ? error.message : String(error));

export function App() {
  const [file, setFile] = useState<{ name: string; bytes: Uint8Array } | null>(null);
  const [opts, setOpts] = useState(DEFAULT_OPTS);
  const [result, setResult] = useState<DecompileOk | null>(null);
  const [error, setError] = useState('');
  const [busy, setBusy] = useState(false);
  const [tab, setTab] = useState<Tab>('source');
  const [format, setFormat] = useState<Format>('luau');
  const [proto, setProto] = useState<number | null>(null);
  const [note, setNote] = useState('local only: nothing leaves this page');
  const [pasting, setPasting] = useState(false);

  const sourceEditor = useRef<EditorHandle>(null);
  const disasmEditor = useRef<EditorHandle>(null);
  const picker = useRef<HTMLInputElement>(null);
  const sequence = useRef(0);
  const sourceLine = useRef(0);

  const protos = useMemo(() => (result ? parseProtos(result.disasm, result.protos) : []), [result]);

  const onBlockClick = useCallback((block: CfgBlock) => {
    const [from, to] = block.source_lines;
    if (from < 1) return;
    sourceLine.current = from;
    sourceEditor.current?.highlight(from, to);
  }, []);

  const cfgVisible = tab === 'cfg' || tab === 'split';
  const cfg = useCfg(result ? (file?.bytes ?? null) : null, proto, opts.cfg_max_blocks, cfgVisible, onBlockClick);

  const load = useCallback((name: string, bytes: Uint8Array) => {
    const problem = inputSizeError(bytes.length);
    if (problem) return setError(problem.error);
    setError('');
    setResult(null);
    setProto(null);
    setPasting(false);
    setFile({ name, bytes });
  }, []);

  const openFile = useCallback(
    async (picked: File) => {
      if (!/\.(luac|bin)$/i.test(picked.name)) return setError('only .luac and .bin files are accepted');
      // Check the size before reading anything into memory.
      const problem = inputSizeError(picked.size);
      if (problem) return setError(problem.error);
      try {
        load(picked.name, new Uint8Array(await picked.arrayBuffer()));
      } catch (e) {
        setError(message(e));
      }
    },
    [load],
  );

  const dragging = useFileDrop(openFile);

  const openSample = async (name: string) => {
    if (!name) return;
    try {
      const response = await fetch(`./samples/${name}.luac`);
      if (!response.ok) throw new Error(`sample ${name} not found (HTTP ${response.status})`);
      load(`${name}.luac`, new Uint8Array(await response.arrayBuffer()));
    } catch (e) {
      setError(message(e));
    }
  };

  // Re-run on the cached bytes whenever the file or an option changes.
  useEffect(() => {
    if (!file) return;
    const mine = ++sequence.current;
    const timer = setTimeout(async () => {
      setBusy(true);
      try {
        const out = await runDecompile(file.bytes, opts);
        if (mine !== sequence.current) return;
        if (out.ok) {
          setResult(out);
          setError('');
        } else {
          setResult(null);
          setError(out.error);
        }
      } catch (e) {
        if (mine !== sequence.current || e instanceof Superseded) return;
        setResult(null);
        setError(message(e));
      }
      setBusy(false);
    }, 100);
    return () => clearTimeout(timer);
  }, [file, opts]);

  // Default the CFG to the main proto.
  useEffect(() => {
    if (!protos.length || protos.some((p) => p.id === proto)) return;
    setProto((protos.find((p) => p.isMain) ?? protos[0]!).id);
  }, [protos, proto]);

  useEffect(() => {
    setFormat(VIEW_FORMAT[tab]);
    // Editors cannot scroll while hidden, so repeat the last jump once shown.
    if (tab === 'source' || tab === 'split') sourceEditor.current?.reveal(sourceLine.current);
  }, [tab]);

  const selectProto = (node: ProtoNode) => {
    setProto(node.id);
    if (!result) return;
    const line = findProtoLine(result.source, node);
    if (line !== null) {
      sourceLine.current = line;
      sourceEditor.current?.highlight(line, line);
    }
    const header = result.disasm.split('\n').findIndex((l) => new RegExp(`^; === Proto ${node.id}\\b`).test(l));
    if (header >= 0) disasmEditor.current?.highlight(header + 1, header + 1);
  };

  const onSourceLine = (line: number) => {
    const ids = cfg.lines.current.get(line);
    if (ids?.length) cfg.view.current?.highlight(ids, true);
  };

  const produce = async (kind: Format): Promise<string> => {
    if (!result || !file) throw new Error('nothing to export yet');
    if (kind === 'luau') return result.source;
    if (kind === 'disasm') return result.disasm;
    if (kind === 'svg') {
      const svg = cfg.view.current?.exportSvg();
      if (!svg) throw new Error('open the CFG view first');
      return svg;
    }
    if (proto === null) throw new Error('select a function first');
    const dot = await runDot(file.bytes, proto, opts.cfg_max_blocks);
    if (!dot.ok) throw new Error(dot.error);
    if (typeof dot.dot === 'string') return dot.dot;
    if (!dot.blocks || !dot.edges) throw new Error('cfg_dot_wire returned no graph');
    return toDot(capGraph({ ok: true, proto, blocks: dot.blocks, edges: dot.edges }, opts.cfg_max_blocks));
  };

  const exportAs = async (kind: Format, how: 'copy' | 'download') => {
    try {
      const text = await produce(kind);
      const { ext, mime } = FORMATS[kind];
      if (how === 'copy') await copyText(text);
      else downloadText(safeBaseName(file!.name) + ext, text, mime);
      setNote(`${how === 'copy' ? 'copied' : 'downloaded'} ${ext}`);
    } catch (e) {
      setNote(`export failed: ${message(e)}`);
    }
  };

  const onKey = useRef<(e: KeyboardEvent) => void>(() => {});
  onKey.current = (e) => {
    if (pasting) {
      if (e.key === 'Escape') setPasting(false);
      return;
    }
    const mod = e.ctrlKey || e.metaKey;
    const key = e.key.toLowerCase();
    if (mod && key === 'o') {
      e.preventDefault();
      picker.current?.click();
    } else if (mod && e.shiftKey && key === 'c') {
      e.preventDefault();
      void exportAs(VIEW_FORMAT[tab], 'copy');
    } else if (mod && !e.shiftKey && key === 'f') {
      if (e.defaultPrevented) return; // the focused editor already opened its panel
      e.preventDefault();
      if (tab === 'cfg') setTab('source');
      const editor = tab === 'disasm' ? disasmEditor : sourceEditor;
      setTimeout(() => editor.current?.openSearch(), 0);
    } else if (!mod && !e.altKey && /^[1-4]$/.test(e.key)) {
      if (e.target instanceof HTMLElement && e.target.matches('input, textarea, select')) return;
      setTab(TABS[Number(e.key) - 1]![0]);
    }
  };

  useEffect(() => {
    const listener = (e: KeyboardEvent) => onKey.current(e);
    window.addEventListener('keydown', listener);
    return () => window.removeEventListener('keydown', listener);
  }, []);

  return (
    <div class="app">
      <Toolbar
        opts={opts}
        onOpts={setOpts}
        onOpen={() => picker.current?.click()}
        onPaste={() => setPasting(true)}
        onSample={openSample}
      />
      <input
        ref={picker}
        type="file"
        accept=".luac,.bin"
        hidden
        onChange={(e) => {
          const input = e.currentTarget as HTMLInputElement;
          const picked = input.files?.[0];
          if (picked) void openFile(picked);
          input.value = '';
        }}
      />
      <div class="body">
        <ProtoTree protos={protos} selected={proto} onSelect={selectProto} />
        <div class="content">
          <div class="tabs">
            {TABS.map(([id, label], i) => (
              <button key={id} class={tab === id ? 'tab selected' : 'tab'} title={`key ${i + 1}`} onClick={() => setTab(id)}>
                {label}
              </button>
            ))}
            <span class="spacer" />
            <select aria-label="export format" value={format} onChange={(e) => setFormat((e.currentTarget as HTMLSelectElement).value as Format)}>
              {Object.entries(FORMATS).map(([id, f]) => <option key={id} value={id}>{f.label}</option>)}
            </select>
            <button disabled={!result} onClick={() => exportAs(format, 'copy')} title="Ctrl/Cmd+Shift+C copies the active view">Copy</button>
            <button disabled={!result} onClick={() => exportAs(format, 'download')}>Download</button>
          </div>
          {error ? <div class="banner error" role="alert">{error}</div> : null}
          {result?.warnings.length ? (
            <details class="banner warn">
              <summary>{result.warnings.length} warnings</summary>
              <ul>{result.warnings.map((w, i) => <li key={i}>{w}</li>)}</ul>
            </details>
          ) : null}
          <main class={`work tab-${tab}`}>
            <section class="pane pane-source">
              <CodeEditor label="Decompiled Luau" language={luauLanguage} handle={sourceEditor} onLine={onSourceLine}
                text={result?.source ?? '-- Open a .luac or .bin file, drop one here, paste hex/base64, or pick a sample.'} />
            </section>
            <section class="pane pane-disasm">
              <CodeEditor label="Disassembly" language={disasmLanguage} handle={disasmEditor} text={result?.disasm ?? ''} />
            </section>
            <section class="pane pane-cfg">
              <div class="cfg-bar">
                <button onClick={() => cfg.view.current?.fit()}>Fit</button>
                <button onClick={() => cfg.view.current?.reset()}>Reset</button>
                {cfg.capped ? (
                  <span class="warn">
                    Block limit reached ({opts.cfg_max_blocks}). Inspect smaller closures from the Functions list, or raise the limit.
                  </span>
                ) : null}
                <span class="muted">{cfg.message}</span>
              </div>
              <div class="cfg-host" ref={cfg.host} />
            </section>
          </main>
        </div>
      </div>
      <StatusBar name={file?.name ?? null} size={file?.bytes.length ?? 0} result={result} busy={busy} note={note} />
      {pasting ? <PasteModal onClose={() => setPasting(false)} onBytes={(bytes) => load('pasted.luac', bytes)} /> : null}
      {dragging ? <div class="overlay drop">Drop a .luac or .bin file</div> : null}
    </div>
  );
}
