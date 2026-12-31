// The ABI reports only a proto count, so the function tree is read from the
// disassembly headers.

export interface ProtoNode {
  id: number;
  name: string;
  isMain: boolean;
  line: number | null;
  children: number[];
}

export function parseProtos(disasm: string, count: number): ProtoNode[] {
  const found = new Map<number, ProtoNode>();
  let current: ProtoNode | null = null;
  for (const line of disasm.split('\n')) {
    const head = /^; === Proto (\d+)(?:\s+"(.*)")?\s*(\(main\))?\s*===/.exec(line);
    if (head) {
      const isMain = head[3] !== undefined;
      current = { id: Number(head[1]), name: isMain ? '' : (head[2] ?? ''), isMain, line: null, children: [] };
      found.set(current.id, current);
      continue;
    }
    if (!current || !line.startsWith(';')) continue;
    const defined = /^; params=.*\bline=(\d+)/.exec(line);
    if (defined) current.line = Number(defined[1]);
    const kids = /^; child protos: \[([\d,\s]*)\]/.exec(line);
    if (kids) current.children = kids[1]!.split(',').filter((s) => s.trim()).map(Number);
  }
  // Unknown listing format: still offer every proto as a flat list.
  if (found.size === 0) {
    return Array.from({ length: count }, (_, id) => ({ id, name: '', isMain: false, line: null, children: [] }));
  }
  return [...found.values()];
}

export function rootIds(protos: ProtoNode[]): number[] {
  const nested = new Set(protos.flatMap((p) => p.children));
  const roots = protos.filter((p) => p.isMain || !nested.has(p.id));
  return roots.sort((a, b) => Number(b.isMain) - Number(a.isMain) || a.id - b.id).map((p) => p.id);
}

export const protoLabel = (p: ProtoNode) => (p.isMain ? 'main chunk' : p.name || `anonymous #${p.id}`);

/** 1-based line of the function's definition in the decompiled source, if found. */
export function findProtoLine(source: string, proto: ProtoNode): number | null {
  if (proto.isMain) return 1;
  if (!/^[A-Za-z_]\w*$/.test(proto.name)) return null;
  const n = proto.name;
  const pattern = new RegExp(`\\bfunction\\s+(?:[\\w.]+[.:])?${n}\\s*[<(]|\\b${n}\\s*=\\s*function\\b`);
  const index = source.split('\n').findIndex((line) => pattern.test(line));
  return index < 0 ? null : index + 1;
}
