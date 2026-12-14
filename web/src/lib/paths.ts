import type { Preset } from "./types";

/** One end of a trace as the form holds it: where it is and an address. */
export interface End {
  /** "vpc:<id>", "site:<name>" or "ip" (anywhere: the server works it out). */
  place: string;
  ip: string;
}

/** Turns a form end into the query parameters the trace endpoint takes. */
export function endParams(prefix: "from" | "to", end: End): [string, string][] {
  const out: [string, string][] = [];
  if (end.ip.trim()) out.push([prefix, end.ip.trim()]);
  if (end.place.startsWith("vpc:")) out.push([prefix + "Vpc", end.place.slice(4)]);
  if (end.place.startsWith("site:")) out.push([prefix + "Site", end.place.slice(5)]);
  return out;
}

/** The trace request for two ends. */
export function tracePath(from: End, to: End): string {
  const q = new URLSearchParams([...endParams("from", from), ...endParams("to", to)]);
  return `/api/v1/paths/trace?${q.toString()}`;
}

/** The form ends a preset (or a finding's trace link) stands for. */
export function presetEnds(p: Preset): { from: End; to: End } {
  const end = (ip: string, vpc?: string, site?: string): End => ({
    ip,
    place: vpc ? `vpc:${vpc}` : site ? `site:${site}` : "ip",
  });
  return { from: end(p.from, p.fromVpc, p.fromSite), to: end(p.to, p.toVpc, p.toSite) };
}

/** The Path Analyzer link that opens a preset. */
export function presetLink(p: Preset): string {
  const q = new URLSearchParams();
  const set = (k: string, v?: string) => v && q.set(k, v);
  set("from", p.from);
  set("fromVpc", p.fromVpc);
  set("fromSite", p.fromSite);
  set("to", p.to);
  set("toVpc", p.toVpc);
  set("toSite", p.toSite);
  return `/path-analyzer?${q.toString()}`;
}

/** Reads a preset back from the Path Analyzer's query string. */
export function presetFromQuery(q: URLSearchParams): Preset | undefined {
  const from = q.get("from") ?? "";
  const to = q.get("to") ?? "";
  if (!from && !q.get("fromVpc") && !q.get("fromSite")) return undefined;
  if (!to && !q.get("toVpc") && !q.get("toSite")) return undefined;
  const opt = (k: string) => q.get(k) ?? undefined;
  return { label: "", from, to, fromVpc: opt("fromVpc"), fromSite: opt("fromSite"), toVpc: opt("toVpc"), toSite: opt("toSite") };
}
