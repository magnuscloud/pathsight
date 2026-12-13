import { describe, expect, it } from "vitest";
import { renderToStaticMarkup } from "react-dom/server";
import TopologyMap from "./TopologyMap";
import type { TopoMap } from "../lib/types";

const m: TopoMap = {
  columns: ["Networks", "Hubs", "Inspection and egress", "Gateways", "Hybrid links", "On-prem and internet"],
  nodes: [
    { id: "n0", label: "prod-app", sub: "10.20.0.0/16 · prod", kind: "network", provider: "aws", column: 0, status: "ok" },
    { id: "n1", label: "audit", sub: "account not scanned", kind: "unscanned", provider: "aws", column: 0, status: "unknown" },
    { id: "n2", label: "hub-tgw", kind: "hub", provider: "aws", column: 1, status: "ok" },
    { id: "n3", label: "dc-link-1", kind: "link", provider: "aws", column: 4, status: "down" },
    { id: "n4", label: "Data centre", kind: "site", column: 5, status: "ok" },
  ],
  edges: [
    { id: "e0", from: "n0", to: "n2", kind: "routed", label: "prod-app" },
    { id: "e1", from: "n2", to: "n3", kind: "down", label: "dc-transit · BGP down" },
    { id: "e2", from: "n3", to: "n4", kind: "routed" },
  ],
  counts: { accounts: 2, scanned: 1, networks: 1, hubs: 1, firewalls: 0, links: 1, down: 1, unknown: 0 },
  overlay: {
    label: "prod-app → Data centre", flow: "Cloud → on-prem", verdict: "reachable", summary: "", asymmetric: true,
    forward: { nodes: ["n0", "n2", "n3", "n4"], edges: ["e0", "e1", "e2"], verdict: "reached" },
    return: { nodes: ["n4", "n3"], edges: ["e2"], verdict: "reached" },
  },
};

describe("TopologyMap", () => {
  it("draws every box and line with its state and the traced flow", () => {
    const html = renderToStaticMarkup(<TopologyMap map={m} />);
    for (const n of m.nodes) expect(html).toContain(n.label);
    expect(html.match(/class="edge /g)?.length).toBe(3);
    expect(html).toContain("node unscanned unknown");
    expect(html).toContain("edge down on forward");
    expect(html).toContain("edge routed on both");
    expect(html).toContain("forward");
    expect(html).toContain("Hybrid links");
    expect(html).not.toContain("Inspection and egress"); // empty columns are skipped
  });
});
