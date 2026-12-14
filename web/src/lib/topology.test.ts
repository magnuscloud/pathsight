import { describe, expect, it } from "vitest";
import { edgePath, fit, layout, mapLink, neighbours, onRoute } from "./topology";
import type { TopoMap } from "./types";

const m: TopoMap = {
  columns: ["Networks", "Hubs", "Inspection and egress", "Gateways", "Hybrid links", "On-prem and internet"],
  nodes: [
    { id: "n0", label: "prod", kind: "network", column: 0, status: "ok" },
    { id: "n1", label: "data", kind: "network", column: 0, status: "ok" },
    { id: "n2", label: "tgw", kind: "hub", column: 1, status: "ok" },
    { id: "n3", label: "HQ", kind: "site", column: 5, status: "ok" },
  ],
  edges: [
    { id: "e0", from: "n0", to: "n2", kind: "routed" },
    { id: "e1", from: "n1", to: "n2", kind: "routed" },
    { id: "e2", from: "n0", to: "n1", kind: "routed" },
  ],
  counts: { accounts: 2, scanned: 2, networks: 2, hubs: 1, firewalls: 0, links: 0, down: 0, unknown: 0 },
  overlay: {
    label: "", flow: "", verdict: "reachable", summary: "", asymmetric: false,
    forward: { nodes: ["n0", "n2"], edges: ["e0"], verdict: "reached" },
    return: { nodes: ["n2", "n0"], edges: ["e0"], verdict: "reached" },
  },
};

describe("topology layout", () => {
  it("skips empty columns and centres short ones", () => {
    const l = layout(m);
    expect(l.heads.map((h) => h.name)).toEqual(["Networks", "Hubs", "On-prem and internet"]);
    expect(l.boxes.n2.x).toBeGreaterThan(l.boxes.n0.x);
    expect(l.boxes.n3.x).toBeGreaterThan(l.boxes.n2.x);
    // The hub sits halfway between the two networks.
    expect(l.boxes.n2.y).toBeCloseTo((l.boxes.n0.y + l.boxes.n1.y) / 2);
  });
  it("draws curves between columns and loops within one", () => {
    const l = layout(m);
    expect(edgePath(l.boxes.n2, l.boxes.n0)).toMatch(/^M\d/);
    const loop = edgePath(l.boxes.n0, l.boxes.n1);
    expect(loop.startsWith(`M${l.boxes.n0.x + l.boxes.n0.w},`)).toBe(true);
  });
  it("marks the traced flow", () => {
    expect(onRoute(m, "e0", "edges")).toBe("both");
    expect(onRoute(m, "e1", "edges")).toBe("");
    expect(onRoute(m, "n2", "nodes")).toBe("both");
  });
  it("lists neighbours and builds links", () => {
    expect(neighbours(m, "n0").map((x) => x.other.label).sort()).toEqual(["data", "tgw"]);
    expect(fit("abcdefgh", 5)).toBe("abcd…");
    expect(mapLink({ label: "a → b", from: "10.0.0.1", to: "8.8.8.8", fromVpc: "vpc-1" })).toBe(
      "/topology?label=a+%E2%86%92+b&from=10.0.0.1&fromVpc=vpc-1&to=8.8.8.8",
    );
  });
});
