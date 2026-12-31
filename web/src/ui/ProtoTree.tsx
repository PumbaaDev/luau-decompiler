import { useState } from 'preact/hooks';
import { protoLabel, rootIds, type ProtoNode } from './protos';

interface Props {
  protos: ProtoNode[];
  selected: number | null;
  onSelect: (proto: ProtoNode) => void;
}

export function ProtoTree({ protos, selected, onSelect }: Props) {
  const [closed, setClosed] = useState<ReadonlySet<number>>(new Set());
  const byId = new Map(protos.map((p) => [p.id, p]));
  const seen = new Set<number>();

  const toggle = (id: number) => {
    const next = new Set(closed);
    if (!next.delete(id)) next.add(id);
    setClosed(next);
  };

  const render = (id: number, depth: number) => {
    const proto = byId.get(id);
    // Guard against a malformed listing that repeats or cycles children.
    if (!proto || seen.has(id) || depth > 64) return null;
    seen.add(id);
    const hasKids = proto.children.length > 0;
    const open = !closed.has(id);
    return (
      <li key={id}>
        <div class="tree-row">
          <button class="twisty" disabled={!hasKids} onClick={() => toggle(id)} aria-label={open ? 'collapse' : 'expand'}>
            {hasKids ? (open ? '▾' : '▸') : '·'}
          </button>
          <button class={id === selected ? 'node selected' : 'node'} onClick={() => onSelect(proto)}>
            {protoLabel(proto)}
          </button>
        </div>
        {hasKids && open ? <ul>{proto.children.map((c) => render(c, depth + 1))}</ul> : null}
      </li>
    );
  };

  return (
    <nav class="sidebar" aria-label="Functions">
      <h2>Functions</h2>
      {protos.length ? <ul>{rootIds(protos).map((id) => render(id, 0))}</ul> : <p class="muted">No bytecode loaded.</p>}
    </nav>
  );
}
