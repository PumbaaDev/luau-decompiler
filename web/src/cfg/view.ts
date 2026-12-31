// Interactive CFG surface: one d3-zoom transform on the root group, a minimap,
// level of detail, and block highlighting.
import { select } from 'd3-selection';
import { zoom, zoomIdentity, zoomTransform, type ZoomTransform } from 'd3-zoom';
import type { CfgBlock, CfgOk } from '../wasm/abi';
import { blockColor, renderGraph, svgEl, type ElkGraph } from './render';

export class CfgView {
  private readonly svg = svgEl('svg', { class: 'cfg-svg' });
  private readonly root = svgEl('g');
  private readonly minimap = svgEl('svg', { class: 'cfg-minimap' });
  private readonly viewport = svgEl('rect', { fill: 'none', stroke: '#38bdf8', 'vector-effect': 'non-scaling-stroke' });
  private readonly behaviour = zoom<SVGSVGElement, unknown>()
    .scaleExtent([0.04, 4])
    .on('zoom', (event: { transform: ZoomTransform }) => this.apply(event.transform));
  private readonly observer: ResizeObserver;
  private readonly onBlockClick: (block: CfgBlock) => void;
  private nodes = new Map<number, SVGGElement>();
  private layout: ElkGraph | null = null;
  private pendingFit = false;

  constructor(host: HTMLElement, onBlockClick: (block: CfgBlock) => void) {
    this.onBlockClick = onBlockClick;
    this.svg.append(this.root);
    host.append(this.svg, this.minimap);
    select(this.svg).call(this.behaviour);
    // A hidden pane has no size; fit as soon as it gets one.
    this.observer = new ResizeObserver(() => {
      if (this.pendingFit) this.fit();
      else this.apply(zoomTransform(this.svg));
    });
    this.observer.observe(this.svg);
  }

  setGraph(cfg: CfgOk, layout: ElkGraph): void {
    this.layout = layout;
    this.nodes = renderGraph(this.root, cfg, layout, this.onBlockClick);
    this.minimap.replaceChildren();
    this.minimap.setAttribute('viewBox', `0 0 ${layout.width ?? 1} ${layout.height ?? 1}`);
    const byId = new Map((layout.children ?? []).map((c) => [c.id, c]));
    for (const block of cfg.blocks) {
      const c = byId.get(`b${block.id}`);
      if (c) this.minimap.append(svgEl('rect', { x: c.x ?? 0, y: c.y ?? 0, width: c.width, height: c.height, fill: blockColor(block) }));
    }
    this.minimap.append(this.viewport);
    this.fit();
  }

  clear(): void {
    this.layout = null;
    this.nodes.clear();
    this.root.replaceChildren();
    this.minimap.replaceChildren();
  }

  private apply(t: ZoomTransform): void {
    this.root.setAttribute('transform', t.toString());
    this.svg.classList.toggle('cfg-lod-low', t.k < 0.35);
    const { width, height } = this.svg.getBoundingClientRect();
    this.viewport.setAttribute('x', String(-t.x / t.k));
    this.viewport.setAttribute('y', String(-t.y / t.k));
    this.viewport.setAttribute('width', String(width / t.k));
    this.viewport.setAttribute('height', String(height / t.k));
  }

  private move(x: number, y: number, k: number): void {
    select(this.svg).call(this.behaviour.transform, zoomIdentity.translate(x, y).scale(k));
  }

  fit(): void {
    if (!this.layout) return;
    const { width, height } = this.svg.getBoundingClientRect();
    this.pendingFit = width === 0 || height === 0;
    if (this.pendingFit) return;
    const w = this.layout.width || 1;
    const h = this.layout.height || 1;
    const k = Math.max(0.04, Math.min(1.2, (width / w) * 0.94, (height / h) * 0.94));
    this.move((width - w * k) / 2, (height - h * k) / 2, k);
  }

  reset(): void {
    if (!this.layout) return;
    const { width } = this.svg.getBoundingClientRect();
    this.move((width - (this.layout.width ?? 0)) / 2, 12, 1);
  }

  /** Ring the given blocks and, if asked, centre the first one. */
  highlight(ids: number[], center: boolean): void {
    const active = new Set(ids);
    for (const [id, node] of this.nodes) node.classList.toggle('cfg-active', active.has(id));
    const first = this.layout?.children?.find((c) => c.id === `b${ids[0]}`);
    const { width, height } = this.svg.getBoundingClientRect();
    if (!center || !first || width === 0) return;
    const k = Math.max(0.7, zoomTransform(this.svg).k);
    this.pendingFit = false;
    this.move(width / 2 - (first.x! + first.width / 2) * k, height / 2 - (first.y! + first.height / 2) * k, k);
  }

  /** Standalone SVG of the whole graph, independent of the current zoom. */
  exportSvg(): string | null {
    if (!this.layout) return null;
    const w = Math.ceil((this.layout.width ?? 1) + 16);
    const h = Math.ceil((this.layout.height ?? 1) + 16);
    const copy = this.svg.cloneNode(true) as SVGSVGElement;
    copy.removeAttribute('class');
    copy.removeAttribute('style');
    copy.setAttribute('viewBox', `-8 -8 ${w} ${h}`);
    copy.setAttribute('width', String(w));
    copy.setAttribute('height', String(h));
    copy.querySelector('g')?.removeAttribute('transform');
    copy.prepend(svgEl('rect', { x: -8, y: -8, width: w, height: h, fill: '#0b1020' }));
    return new XMLSerializer().serializeToString(copy);
  }

  destroy(): void {
    this.observer.disconnect();
    this.svg.remove();
    this.minimap.remove();
  }
}
