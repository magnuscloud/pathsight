import { describe, expect, it } from "vitest";
import { presetEnds, presetFromQuery, presetLink, tracePath } from "./paths";

describe("trace requests", () => {
  it("sends the VPC or site with the address", () => {
    expect(tracePath({ place: "vpc:/subscriptions/s/vnet-prod", ip: " 10.201.10.5 " }, { place: "site:Data centre", ip: "10.1.4.20" })).toBe(
      "/api/v1/paths/trace?from=10.201.10.5&fromVpc=%2Fsubscriptions%2Fs%2Fvnet-prod&to=10.1.4.20&toSite=Data+centre",
    );
    expect(tracePath({ place: "ip", ip: "10.20.0.10" }, { place: "ip", ip: "8.8.8.8" })).toBe("/api/v1/paths/trace?from=10.20.0.10&to=8.8.8.8");
  });

  it("round-trips a preset through a link", () => {
    const p = { label: "x", from: "10.20.0.10", fromVpc: "vpc-prod01", to: "10.0.4.20", toSite: "HQ" };
    const link = presetLink(p);
    const back = presetFromQuery(new URLSearchParams(link.split("?")[1]));
    expect(back).toMatchObject({ from: p.from, fromVpc: p.fromVpc, to: p.to, toSite: "HQ" });
    expect(presetEnds(back!)).toEqual({ from: { ip: "10.20.0.10", place: "vpc:vpc-prod01" }, to: { ip: "10.0.4.20", place: "site:HQ" } });
    expect(presetFromQuery(new URLSearchParams("from=1.2.3.4"))).toBeUndefined();
  });
});
