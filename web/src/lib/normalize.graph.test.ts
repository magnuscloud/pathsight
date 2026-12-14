import { describe, expect, it } from "vitest";
import { fixGraph } from "./normalize";
import { layout } from "./topology";

describe("a map with null lists", () => {
  it("is filled in and can be laid out", () => {
    const g = fixGraph({ nodes: null, edges: null, overlay: { forward: { nodes: null, edges: null, verdict: "" }, return: { nodes: null, edges: null, verdict: "" } } } as unknown as Parameters<typeof fixGraph>[0]);
    expect(g.nodes).toEqual([]);
    expect(g.edges).toEqual([]);
    expect(g.overlay!.forward.edges).toEqual([]);
    expect(() => layout(g)).not.toThrow();
  });
});
