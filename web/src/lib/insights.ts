import type { FirewallRule, PortRange, RequestedStatus, RuleRow, TraceResult } from "./types";

/** "82%", or "–" when nothing was counted (the API sends -1). */
export function percentText(p: number): string {
  return p < 0 ? "–" : `${p}%`;
}

/** The colour of a healthy-paths figure: good, so-so, poor or none. */
export function cellTone(p: number): "good" | "fair" | "poor" | "none" {
  if (p < 0) return "none";
  if (p >= 90) return "good";
  if (p >= 60) return "fair";
  return "poor";
}

function ports(p?: PortRange[]): string {
  if (!p || p.length === 0) return "any";
  return p.map((r) => (r.from === r.to ? `${r.from}` : `${r.from}-${r.to}`)).join(",");
}

function list(v?: string[]): string {
  return !v || v.length === 0 ? "any" : v.join(", ");
}

/** One line for what a rule matches: "tcp 10.0.0.0/8 → 10.30.0.0/16:5432" or the names it allows. */
export function ruleMatch(r: FirewallRule): string {
  const proto = r.protocol && r.protocol !== "" ? r.protocol : "any";
  if (r.domains && r.domains.length > 0) return `${proto} ${list(r.sources)} → ${r.domains.join(", ")}${r.ports?.length ? ":" + ports(r.ports) : ""}`;
  return `${proto} ${list(r.sources)} → ${list(r.destinations)}:${ports(r.ports)}`;
}

export type RuleFilter = "all" | "shadowed" | "broad" | "drift" | "not-requested" | "unknown";

/** Whether a rule row belongs under a filter chip. */
export function ruleIn(r: RuleRow, f: RuleFilter): boolean {
  switch (f) {
    case "shadowed":
      return !!r.shadowedBy;
    case "broad":
      return !!r.broad;
    case "drift":
      return r.requested === "withdrawn";
    case "not-requested":
      return r.requested === "not-requested";
    case "unknown":
      return !!r.rule.unknown;
    default:
      return true;
  }
}

/** Matches a search box against a rule's group, name, addresses and names. */
export function ruleSearch(r: RuleRow, q: string): boolean {
  const s = q.trim().toLowerCase();
  if (!s) return true;
  const hay = [r.firewall, r.group, r.rule.name, r.rule.id, r.rule.action, ruleMatch(r.rule), r.rule.text].filter(Boolean).join(" ").toLowerCase();
  return hay.includes(s);
}

export const requestedLabel: Record<RequestedStatus, string> = {
  active: "active",
  "pending-sync": "pending sync",
  missing: "missing",
  "not-effective": "not effective",
  drift: "withdrawn, still active",
  removed: "removed",
  unknown: "unknown",
};

export const requestedTone: Record<RequestedStatus, string> = {
  active: "tone-ok",
  "pending-sync": "tone-info",
  missing: "tone-bad",
  "not-effective": "tone-bad",
  drift: "tone-warn",
  removed: "tone-muted",
  unknown: "unknown",
};

/** Text for an evidence download: the trace result as pretty JSON. */
export function evidenceFile(result: unknown): Blob {
  return new Blob([JSON.stringify(result, null, 2) + "\n"], { type: "application/json" });
}


/** The headline for a trace: what it comes to once routes and the port check are put together. */
export function headline(r: TraceResult): { text: string; tone: "ok" | "bad" | "unknown" } {
  const port = r.ports?.port;
  if (r.verdict === "not-reachable") return { text: "Not reachable", tone: "bad" };
  if (r.verdict === "unknown") return { text: "Unknown", tone: "unknown" };
  if (!r.ports) return { text: "Reachable (routes only)", tone: "ok" };
  switch (r.ports.result) {
    case "allowed":
      return { text: `Reachable on ${port}`, tone: "ok" };
    case "blocked":
      return { text: `Routes reach it, but ${port} is blocked`, tone: "bad" };
    default:
      return { text: `Routes reach it; ${port} could not be fully checked`, tone: "unknown" };
  }
}

/** The first thing along the flow that stops it, if anything does. */
export function firstBlock(r: TraceResult): { where: string; what: string; detail: string } | undefined {
  const hop = (dir: string, hops: TraceResult["forward"]["hops"]) => {
    const h = hops.find((x) => x.status === "blocked");
    return h ? { where: `${dir} · ${h.title}`, what: h.decidedBy, detail: h.note || h.where } : undefined;
  };
  const fwd = hop("Forward path", r.forward.hops);
  if (fwd) return fwd;
  if (r.verdict === "not-reachable" && r.forward.verdict !== "reached" && r.forward.reason) {
    return { where: "Forward path", what: r.forward.reason, detail: "" };
  }
  const k = r.ports?.checks.find((c) => c.result === "blocked");
  if (k) return { where: `${k.side === "path" ? "On the path" : k.side === "source" ? "At the source" : "At the destination"} · ${k.what}`, what: k.name, detail: k.detail };
  const back = hop("Return path", r.return.hops);
  if (back) return back;
  if (r.verdict === "not-reachable" && r.return.reason) return { where: "Return path", what: r.return.reason, detail: "" };
  return undefined;
}
