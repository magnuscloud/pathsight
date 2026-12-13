import type { Preset, TopoEdge, TopoMap, TopoNode } from "./types";

export const NODE_W = 184;
export const NODE_H = 46;
const COL_GAP = 64;
const ROW_GAP = 14;
const TOP = 28;

export interface Box { x: number; y: number; w: number; h: number }
export interface Layout {
  width: number;
  height: number;
  boxes: Record<string, Box>;
  /** Column headings that have nodes, with their x. */
  heads: { name: string; x: number }[];
}

/**
 * Lays nodes out in their columns, left to right, skipping empty columns.
 * Shorter columns are centred on the tallest, so hubs sit between their
 * spokes and their links.
 */
export function layout(m: Pick<TopoMap, "columns" | "nodes">): Layout {
  const cols = new Map<number, TopoNode[]>();
  for (const n of m.nodes) {
    if (!cols.has(n.column)) cols.set(n.column, []);
    cols.get(n.column)!.push(n);
  }
  const used = [...cols.keys()].sort((a, b) => a - b);
  const rows = Math.max(1, ...used.map((c) => cols.get(c)!.length));
  const tall = rows * (NODE_H + ROW_GAP) - ROW_GAP;
  const boxes: Record<string, Box> = {};
  const heads: Layout["heads"] = [];
  used.forEach((c, i) => {
    const x = i * (NODE_W + COL_GAP);
    const list = cols.get(c)!;
    const h = list.length * (NODE_H + ROW_GAP) - ROW_GAP;
    const y0 = TOP + (tall - h) / 2;
    list.forEach((n, j) => {
      boxes[n.id] = { x, y: y0 + j * (NODE_H + ROW_GAP), w: NODE_W, h: NODE_H };
    });
    heads.push({ name: m.columns[c] ?? "", x });
  });
  const width = Math.max(1, used.length) * (NODE_W + COL_GAP) - COL_GAP + 60;
  return { width, height: TOP + tall + 12, boxes, heads };
}

/** The SVG path of an edge: a curve between columns, a loop beside one column. */
export function edgePath(a: Box, b: Box): string {
  if (Math.abs(a.x - b.x) < 1) {
    const x = a.x + a.w;
    const y1 = a.y + a.h / 2;
    const y2 = b.y + b.h / 2;
    const out = 22 + Math.abs(y2 - y1) / 6;
    return `M${x},${y1} C${x + out},${y1} ${x + out},${y2} ${x},${y2}`;
  }
  const [l, r] = a.x < b.x ? [a, b] : [b, a];
  const x1 = l.x + l.w;
  const y1 = l.y + l.h / 2;
  const x2 = r.x;
  const y2 = r.y + r.h / 2;
  const mid = (x2 - x1) / 2;
  return `M${x1},${y1} C${x1 + mid},${y1} ${x2 - mid},${y2} ${x2},${y2}`;
}

/** Cuts text to fit a box. */
export function fit(s: string | undefined, max: number): string {
  if (!s) return "";
  return s.length <= max ? s : s.slice(0, max - 1) + "…";
}

/** Which way, if any, a traced flow uses a node or edge. */
export function onRoute(m: TopoMap, id: string, what: "nodes" | "edges"): "" | "forward" | "return" | "both" {
  const o = m.overlay;
  if (!o) return "";
  const f = (o.forward[what] ?? []).includes(id);
  const r = (o.return[what] ?? []).includes(id);
  return f && r ? "both" : f ? "forward" : r ? "return" : "";
}

/** The edges that touch a node, with the node at the other end. */
export function neighbours(m: TopoMap, id: string): { edge: TopoEdge; other: TopoNode }[] {
  const byId = new Map(m.nodes.map((n) => [n.id, n]));
  return m.edges
    .filter((e) => e.from === id || e.to === id)
    .map((e) => ({ edge: e, other: byId.get(e.from === id ? e.to : e.from)! }))
    .filter((x) => x.other);
}

/** The query that asks for the map with a flow on it. */
export function mapQuery(p: Preset): string {
  const q = new URLSearchParams();
  const set = (k: string, v?: string) => v && q.set(k, v);
  set("label", p.label);
  set("from", p.from);
  set("fromVpc", p.fromVpc);
  set("fromSite", p.fromSite);
  set("to", p.to);
  set("toVpc", p.toVpc);
  set("toSite", p.toSite);
  return q.toString();
}

/** The Topology link that shows a flow on the map. */
export const mapLink = (p: Preset) => `/topology?${mapQuery(p)}`;
