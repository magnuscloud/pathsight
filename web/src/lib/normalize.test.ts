import { describe, expect, it } from "vitest";
import { fixEstate, fixSummary } from "./normalize";

describe("null lists from the API", () => {
  it("summary lists become empty lists", () => {
    const s = fixSummary({ regions: null, hubs: null, onPrem: null, accounts: null } as unknown as Parameters<typeof fixSummary>[0]);
    expect(s.regions).toEqual([]);
    expect(s.hubs).toEqual([]);
    expect(s.onPrem).toEqual([]);
    expect(s.accounts).toEqual([]);
  });
  it("estate accounts and skipped become empty lists, and an on-prem site without CIDRs too", () => {
    const e = fixEstate({ accounts: null, skipped: null } as unknown as Parameters<typeof fixEstate>[0]);
    expect(e.accounts).toEqual([]);
    expect(e.skipped).toEqual([]);
    const s = fixSummary({ onPrem: [{ name: "dc", cidrs: null, source: "bgp" }] } as unknown as Parameters<typeof fixSummary>[0]);
    expect(s.onPrem[0].cidrs).toEqual([]);
  });
});
