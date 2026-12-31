// SVG construction for control flow graphs. Every node is created with
// createElementNS and every string goes through textContent.
import type { CfgBlock, CfgEdge, CfgOk, EdgeKind } from '../wasm/abi';

const SVG_NS = 'http://www.w3.org/2000/svg';
const CHAR_W = 6.8;
const LINE_H = 15;
const HEADER_H = 24;
const PAD = 8;
const MAX_LINES = 40;
const MAX_CHARS = 90;

export const EDGE_COLOR: Record<EdgeKind, string> = {
  true: '#22c55e',
  false: '#ef4444',
  back: '#a855f7',
  unconditional: '#64748b',
};

export interface ElkPoint {
  x: number;
  y: number;
}

export interface ElkGraph {
  id: string;
  width?: number;
  height?: number;
  layoutOptions?: Record<string, string>;
  children?: { id: string; width: number; height: number; x?: number; y?: number }[];
  edges?: {
    id: string;
    sources: string[];
    targets: string[];
    sections?: { startPoint: ElkPoint; endPoint: ElkPoint; bendPoints?: ElkPoint[] }[];
  }[];
}

export function svgEl<K extends keyof SVGElementTagNameMap>(
  tag: K,
  attrs: Record<string, string | number> = {},
  text?: string,
): SVGElementTagNameMap[K] {
  const node = document.createElementNS(SVG_NS, tag) as SVGElementTagNameMap[K];
  for (const [name, value] of Object.entries(attrs)) node.setAttribute(name, String(value));
  if (text !== undefined) node.textContent = text;
  return node;
}

export function blockColor(block: CfgBlock): string {
  if (block.is_entry) return '#22c55e';
  if (block.is_loop_header) return '#f59e0b';
  return '#475569';
}

function blockLines(block: CfgBlock): string[] {
  const lines = block.instructions.slice(0, MAX_LINES).map((i) => {
    const line = `${String(i.pc).padStart(4)}  ${i.text}`;
    return line.length > MAX_CHARS ? `${line.slice(0, MAX_CHARS - 3)}...` : line;
  });
  if (block.instructions.length > MAX_LINES) lines.push(`... ${block.instructions.length - MAX_LINES} more`);
  return lines;
}

function headerText(block: CfgBlock): string {
  const [a, b] = block.source_lines;
  const where = a > 0 ? (b > a ? `  lines ${a}-${b}` : `  line ${a}`) : '';
  return `B${block.id}${block.is_entry ? '  entry' : ''}${where}`;
}

const badgeText = (block: CfgBlock) => (block.is_loop_header ? `LOOP L${block.loop_depth}` : '');

/** Size from character counts only, so layout needs no DOM reads. */
export function measureBlock(block: CfgBlock): { width: number; height: number } {
  const lines = blockLines(block);
  const header = headerText(block).length + badgeText(block).length + 3;
  const chars = Math.max(header, ...lines.map((l) => l.length));
  return { width: Math.ceil(chars * CHAR_W) + PAD * 2, height: HEADER_H + lines.length * LINE_H + PAD };
}

/** Drop blocks beyond the cap, edges that point at a missing block, and edges beyond four per block. */
export function capGraph(cfg: CfgOk, maxBlocks: number): CfgOk {
  const blocks = cfg.blocks.slice(0, maxBlocks);
  const ids = new Set(blocks.map((b) => b.id));
  const edges = cfg.edges.filter((e) => ids.has(e.from) && ids.has(e.to)).slice(0, maxBlocks * 4);
  return { ...cfg, blocks, edges };
}

export function buildElkGraph(cfg: CfgOk): ElkGraph {
  return {
    id: 'root',
    layoutOptions: {
      'elk.algorithm': 'layered',
      'elk.direction': 'DOWN',
      'elk.edgeRouting': 'ORTHOGONAL',
      'elk.spacing.nodeNode': '32',
      'elk.layered.spacing.nodeNodeBetweenLayers': '42',
    },
    children: cfg.blocks.map((b) => ({ id: `b${b.id}`, ...measureBlock(b) })),
    edges: cfg.edges.map((e, i) => ({ id: `e${i}`, sources: [`b${e.from}`], targets: [`b${e.to}`] })),
  };
}

function markers(): SVGDefsElement {
  const defs = svgEl('defs');
  for (const [kind, color] of Object.entries(EDGE_COLOR)) {
    const marker = svgEl('marker', {
      id: `cfg-arrow-${kind}`, viewBox: '0 0 10 10', refX: 9, refY: 5,
      markerWidth: 7, markerHeight: 7, orient: 'auto-start-reverse',
    });
    marker.append(svgEl('path', { d: 'M0 0L10 5L0 10z', fill: color }));
    defs.append(marker);
  }
  return defs;
}

function renderEdge(edge: CfgEdge, section: { startPoint: ElkPoint; endPoint: ElkPoint; bendPoints?: ElkPoint[] }): SVGPathElement {
  const points = [section.startPoint, ...(section.bendPoints ?? []), section.endPoint];
  const d = points.map((p, i) => `${i ? 'L' : 'M'}${p.x} ${p.y}`).join('');
  const kind: EdgeKind = Object.hasOwn(EDGE_COLOR, edge.kind) ? edge.kind : 'unconditional';
  const attrs: Record<string, string> = {
    d, fill: 'none', stroke: EDGE_COLOR[kind], 'stroke-width': '1.5', 'marker-end': `url(#cfg-arrow-${kind})`,
  };
  if (kind === 'back') attrs['stroke-dasharray'] = '6 4';
  return svgEl('path', attrs);
}

function renderBlock(block: CfgBlock, x: number, y: number, width: number, height: number): SVGGElement {
  const group = svgEl('g', { class: 'cfg-block', transform: `translate(${x} ${y})`, 'data-block': block.id });
  group.append(svgEl('rect', { class: 'cfg-ring', x: -4, y: -4, width: width + 8, height: height + 8, rx: 8, fill: 'none', stroke: 'none' }));
  group.append(svgEl('rect', { width, height, rx: 5, fill: '#111827', stroke: blockColor(block), 'stroke-width': block.is_entry || block.is_loop_header ? 2 : 1 }));
  group.append(svgEl('text', { x: PAD, y: 16, fill: '#e2e8f0', 'font-weight': 'bold' }, headerText(block)));
  const badge = badgeText(block);
  if (badge) group.append(svgEl('text', { x: width - PAD, y: 16, fill: '#f59e0b', 'text-anchor': 'end' }, badge));
  blockLines(block).forEach((line, i) => {
    const text = svgEl('text', { class: 'cfg-ins', x: PAD, y: HEADER_H + 11 + i * LINE_H, fill: '#cbd5e1' }, line);
    text.setAttribute('xml:space', 'preserve');
    text.style.whiteSpace = 'pre';
    group.append(text);
  });
  return group;
}

export function renderGraph(
  root: SVGGElement,
  cfg: CfgOk,
  layout: ElkGraph,
  onClick: (block: CfgBlock) => void,
): Map<number, SVGGElement> {
  const nodes = new Map<number, SVGGElement>();
  root.replaceChildren(markers());
  root.setAttribute('font-family', 'ui-monospace, Consolas, monospace');
  root.setAttribute('font-size', '11');
  layout.edges?.forEach((laid, i) => {
    const edge = cfg.edges[i];
    if (edge) for (const section of laid.sections ?? []) root.append(renderEdge(edge, section));
  });
  const placed = new Map((layout.children ?? []).map((c) => [c.id, c]));
  for (const block of cfg.blocks) {
    const at = placed.get(`b${block.id}`);
    if (!at) continue;
    const group = renderBlock(block, at.x ?? 0, at.y ?? 0, at.width, at.height);
    group.addEventListener('click', () => onClick(block));
    nodes.set(block.id, group);
    root.append(group);
  }
  return nodes;
}

/** Fallback when cfg_dot_wire returns the graph shape instead of DOT text. */
export function toDot(cfg: CfgOk): string {
  const quote = (s: string) => s.replace(/\\/g, '\\\\').replace(/"/g, '\\"').replace(/[\r\n]+/g, ' ');
  const nodes = cfg.blocks.map((b) => {
    const body = b.instructions.map((i) => `${i.pc}: ${quote(i.text)}\\l`).join('');
    return `  b${b.id} [color="${blockColor(b)}", label="B${b.id}\\l${body}"];`;
  });
  const edges = cfg.edges.map((e) => {
    const style = e.kind === 'back' ? ', style=dashed' : '';
    const color = Object.hasOwn(EDGE_COLOR, e.kind) ? EDGE_COLOR[e.kind] : EDGE_COLOR.unconditional;
    return `  b${e.from} -> b${e.to} [color="${color}"${style}];`;
  });
  return `digraph proto${cfg.proto} {\n  node [shape=box, fontname="monospace"];\n${[...nodes, ...edges].join('\n')}\n}\n`;
}
