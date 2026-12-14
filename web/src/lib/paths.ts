import type { PathChoices, Preset, Target, TraceResult } from "./types";

/** One end of a trace as the form holds it: where it is and an address. */
export interface End {
  /**
   * "vpc:<id>" (any address in a VPC or VNet), "inst:<id>" (an instance or
   * VM: the server uses its address and VPC), "site:<name>", "target:<key>"
   * (a saved internet or on-prem target) or "ip" (anywhere: the server works
   * it out).
   */
  place: string;
  ip: string;
  /** The on-prem site of a target. */
  site?: string;
}

/** The protocol and port a trace is checked on; an empty port checks none. */
export interface PortSpec {
  proto: "tcp" | "udp" | "icmp";
  port: string;
}

export const noPort: PortSpec = { proto: "tcp", port: "" };

/** Turns a form end into the query parameters the trace endpoint takes. */
export function endParams(prefix: "from" | "to", end: End): [string, string][] {
  const out: [string, string][] = [];
  if (end.place.startsWith("inst:")) return [[prefix + "Instance", end.place.slice(5)]];
  if (end.ip.trim()) out.push([prefix, end.ip.trim()]);
  if (end.place.startsWith("vpc:")) out.push([prefix + "Vpc", end.place.slice(4)]);
  if (end.place.startsWith("site:")) out.push([prefix + "Site", end.place.slice(5)]);
  if (end.place.startsWith("target:") && end.site) out.push([prefix + "Site", end.site]);
  return out;
}

/** The query parameters for a port, if one was given. */
export function portParams(p?: PortSpec): [string, string][] {
  if (!p) return [];
  if (p.proto === "icmp") return [["proto", "icmp"]];
  if (!p.port.trim()) return [];
  return [["proto", p.proto], ["port", p.port.trim()]];
}

/** The trace request for two ends and an optional port. */
export function tracePath(from: End, to: End, port?: PortSpec): string {
  const q = new URLSearchParams([...endParams("from", from), ...endParams("to", to), ...portParams(port)]);
  return `/api/v1/paths/trace?${q.toString()}`;
}

/** A port check is asked for when a port (or icmp) is given. */
export const hasPort = (p: PortSpec) => p.proto === "icmp" || p.port.trim() !== "";

/** The form ends a preset (or a finding's trace link) stands for. */
export function presetEnds(p: Preset): { from: End; to: End; port: PortSpec } {
  const end = (ip: string, vpc?: string, site?: string, inst?: string): End => ({
    ip,
    place: inst ? `inst:${inst}` : vpc ? `vpc:${vpc}` : site ? `site:${site}` : "ip",
  });
  const proto = p.proto === "udp" || p.proto === "icmp" ? p.proto : "tcp";
  return {
    from: end(p.from, p.fromVpc, p.fromSite, p.fromInstance),
    to: end(p.to, p.toVpc, p.toSite, p.toInstance),
    port: { proto, port: p.port ? String(p.port) : "" },
  };
}

const presetKeys = ["from", "fromVpc", "fromSite", "fromInstance", "to", "toVpc", "toSite", "toInstance", "proto"] as const;

/** The Path Analyzer link that opens a preset. */
export function presetLink(p: Preset): string {
  const q = new URLSearchParams();
  for (const k of presetKeys) if (p[k]) q.set(k, p[k] as string);
  if (p.port) q.set("port", String(p.port));
  return `/path-analyzer?${q.toString()}`;
}

/** Reads a preset back from the Path Analyzer's query string. */
export function presetFromQuery(q: URLSearchParams): Preset | undefined {
  const opt = (k: string) => q.get(k) || undefined;
  const from = q.get("from") ?? "";
  const to = q.get("to") ?? "";
  if (!from && !opt("fromVpc") && !opt("fromSite") && !opt("fromInstance")) return undefined;
  if (!to && !opt("toVpc") && !opt("toSite") && !opt("toInstance")) return undefined;
  const port = Number(q.get("port"));
  return {
    label: "",
    from,
    to,
    fromVpc: opt("fromVpc"),
    fromSite: opt("fromSite"),
    fromInstance: opt("fromInstance"),
    toVpc: opt("toVpc"),
    toSite: opt("toSite"),
    toInstance: opt("toInstance"),
    proto: opt("proto"),
    port: Number.isInteger(port) && port > 0 ? port : undefined,
  };
}

/** The map flow for a traced result: the ends as the server resolved them. */
export function resultFlow(r: TraceResult): Preset {
  return {
    label: `${r.from.label} → ${r.to.label}`,
    from: r.from.ip,
    fromVpc: r.from.vpcId,
    fromSite: r.from.site,
    to: r.to.ip,
    toVpc: r.to.vpcId,
    toSite: r.to.site,
  };
}

// Targets the person adds are kept in this browser only.
export const TARGETS_KEY = "pathsight.pathTargets";

export const targetKey = (t: Target) => `${t.kind}|${t.site ?? ""}|${t.ip}|${t.proto ?? ""}|${t.port ?? ""}`;

const ipv4 = /^(25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)(\.(25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)){3}$/;

/** Checks a target the person typed; returns the problem, or "" when it is fine. */
export function targetProblem(t: Target, c: Pick<PathChoices, "sites">): string {
  if (!t.name.trim()) return "Give the target a name.";
  if (!ipv4.test(t.ip.trim())) return "Enter an IPv4 address, such as 203.0.113.10.";
  if (t.kind === "onprem" && !c.sites.some((s) => s.id === t.site)) return "Pick the on-prem site the address is at.";
  if (t.proto !== "icmp" && t.port !== undefined) {
    if (!Number.isInteger(t.port) || t.port < 1 || t.port > 65535) return "Use a port from 1 to 65535.";
  }
  return "";
}

/** Reads saved targets, dropping anything that isn't one. */
export function loadTargets(raw: string | null): Target[] {
  try {
    const v = JSON.parse(raw ?? "[]");
    if (!Array.isArray(v)) return [];
    return v.filter(
      (t): t is Target =>
        t && typeof t.name === "string" && typeof t.ip === "string" && (t.kind === "internet" || t.kind === "onprem"),
    );
  } catch {
    return [];
  }
}

/** The built-in targets followed by the person's own, without repeats. */
export function allTargets(builtIn: Target[], own: Target[]): (Target & { own?: boolean })[] {
  const seen = new Set(builtIn.map(targetKey));
  return [...builtIn, ...own.filter((t) => !seen.has(targetKey(t))).map((t) => ({ ...t, own: true }))];
}
