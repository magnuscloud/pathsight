import type { Diagnostics, Estate, SetupStatus, Summary, TopoMap, TopoRoute } from "./types";

// The API sends an empty list as null in some cases (for example a summary
// with no on-prem sites). Each page then calls .length or .map on null and the
// whole screen goes blank. These fill in the lists a page depends on, so a
// missing list is just an empty one.

const list = <T>(v: T[] | null | undefined): T[] => v ?? [];

export function fixSummary(s: Summary): Summary {
  return { ...s, regions: list(s.regions), hubs: list(s.hubs), onPrem: list(s.onPrem).map((o) => ({ ...o, cidrs: list(o.cidrs) })), accounts: list(s.accounts) };
}

export function fixEstate(e: Estate): Estate {
  return { ...e, accounts: list(e.accounts).map((a) => ({ ...a, regions: a.regions ?? [] })), skipped: list(e.skipped) };
}

export function fixDiagnostics(d: Diagnostics): Diagnostics {
  return { ...d, issues: list(d.issues), accountRows: list(d.accountRows), accountStatus: d.accountStatus ?? {} };
}

export function fixSetup(s: SetupStatus): SetupStatus {
  return { ...s, accounts: list(s.accounts).map((a) => ({ ...a, roles: list(a.roles) })) };
}

// The map has no edges (or no nodes) when a scan finds little to draw, and the
// server sends those as null.
const route = (r?: TopoRoute | null): TopoRoute => ({ verdict: r?.verdict ?? "", nodes: r?.nodes ?? [], edges: r?.edges ?? [] });

export function fixGraph(g: TopoMap): TopoMap {
  return {
    ...g,
    columns: list(g.columns),
    counts: g.counts ?? { accounts: 0, scanned: 0, networks: 0, hubs: 0, firewalls: 0, links: 0, down: 0, unknown: 0 },
    nodes: list(g.nodes),
    edges: list(g.edges),
    overlay: g.overlay ? { ...g.overlay, forward: route(g.overlay.forward), return: route(g.overlay.return) } : g.overlay,
  };
}
