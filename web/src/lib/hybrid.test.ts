import { describe, expect, it } from "vitest";
import { stateClass, tierClass, tierLabel } from "./hybrid";
import type { Resilience } from "./types";

const r = (tier: Resilience["tier"], target?: string): Resilience => ({ provider: "aws", gateway: "g", name: "g", locations: [], links: 1, tier, target });

describe("hybrid labels", () => {
  it("names tiers with the AWS target where there is one", () => {
    expect(tierLabel(r("single", "95%"))).toBe("Single location · 95%");
    expect(tierLabel(r("single"))).toBe("Single location");
    expect(tierClass(r("maximum"))).toBe("ok");
    expect(tierClass(r("high"))).toBe("partial");
    expect(tierClass(r("none"))).toBe("failed");
  });
  it("marks BGP and tunnel states", () => {
    expect(stateClass("UP")).toBe("ok");
    expect(stateClass("partly down")).toBe("failed");
    expect(stateClass("unknown")).toBe("unknown");
  });
});
