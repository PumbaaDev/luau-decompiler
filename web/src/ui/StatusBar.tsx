import type { DecompileOk } from '../wasm/abi';

interface Props {
  name: string | null;
  size: number;
  result: DecompileOk | null;
  busy: boolean;
  note: string;
}

export function StatusBar({ name, size, result, busy, note }: Props) {
  return (
    <footer class="status" aria-live="polite">
      <span>{name ?? 'no file'}</span>
      {name ? <span>{size} B</span> : null}
      {result ? (
        <>
          <span>Luau v{result.luau_version}</span>
          <span>{result.protos} protos</span>
          <span>{result.elapsed_ms.toFixed(1)} ms</span>
          <span title={result.warnings.join('\n')}>{result.warnings.length} warnings</span>
          {result.degraded_protos ? <span class="warn">{result.degraded_protos} degraded</span> : null}
        </>
      ) : null}
      <span class="spacer" />
      <span>{busy ? 'working...' : note}</span>
    </footer>
  );
}
