import { describe, expect, it } from "vitest";
import { allTargets, loadTargets, presetEnds, presetFromQuery, presetLink, resultFlow, targetKey, targetProblem, tracePath } from "./paths";
import type { TraceResult } from "./types";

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
    expect(presetEnds(back!)).toEqual({
      from: { ip: "10.20.0.10", place: "vpc:vpc-prod01" },
      to: { ip: "10.0.4.20", place: "site:HQ" },
      port: { proto: "tcp", port: "" },
    });
    expect(presetFromQuery(new URLSearchParams("from=1.2.3.4"))).toBeUndefined();
  });
});

describe("instances, targets and ports", () => {
  it("sends an instance by id, and a target with its site", () => {
    expect(tracePath({ place: "inst:i-0app", ip: "10.20.0.10" }, { place: "target:x", ip: "10.1.0.53", site: "Data centre" }, { proto: "udp", port: "53" })).toBe(
      "/api/v1/paths/trace?fromInstance=i-0app&to=10.1.0.53&toSite=Data+centre&proto=udp&port=53",
    );
    expect(tracePath({ place: "ip", ip: "8.8.8.8" }, { place: "inst:i-1", ip: "" }, { proto: "tcp", port: " " })).toBe(
      "/api/v1/paths/trace?from=8.8.8.8&toInstance=i-1",
    );
    expect(tracePath({ place: "ip", ip: "10.0.0.1" }, { place: "ip", ip: "10.0.0.2" }, { proto: "icmp", port: "443" })).toBe(
      "/api/v1/paths/trace?from=10.0.0.1&to=10.0.0.2&proto=icmp",
    );
  });

  it("round-trips an instance preset with a port", () => {
    const p = { label: "x", from: "", fromInstance: "i-0app", to: "", toInstance: "i-0db", proto: "tcp", port: 5432 };
    const back = presetFromQuery(new URLSearchParams(presetLink(p).split("?")[1]));
    expect(back).toMatchObject({ fromInstance: "i-0app", toInstance: "i-0db", proto: "tcp", port: 5432 });
    expect(presetEnds(back!)).toMatchObject({ from: { place: "inst:i-0app" }, to: { place: "inst:i-0db" }, port: { proto: "tcp", port: "5432" } });
  });

  it("checks targets the person types", () => {
    const c = { sites: [{ id: "HQ", name: "HQ", kind: "site" as const, cidrs: [], example: "10.0.0.10" }] };
    expect(targetProblem({ name: "API", kind: "internet", ip: "203.0.113.10", proto: "tcp", port: 443 }, c)).toBe("");
    expect(targetProblem({ name: "", kind: "internet", ip: "203.0.113.10" }, c)).toMatch(/name/);
    expect(targetProblem({ name: "x", kind: "internet", ip: "203.0.113" }, c)).toMatch(/IPv4/);
    expect(targetProblem({ name: "x", kind: "onprem", ip: "10.0.4.20", site: "Paris" }, c)).toMatch(/site/);
    expect(targetProblem({ name: "x", kind: "internet", ip: "1.1.1.1", proto: "tcp", port: 70000 }, c)).toMatch(/port/);
    expect(targetProblem({ name: "x", kind: "internet", ip: "1.1.1.1", proto: "icmp" }, c)).toBe("");
  });

  it("keeps saved targets apart from the built-in ones and ignores junk", () => {
    const builtIn = [{ name: "Public DNS", kind: "internet" as const, ip: "8.8.8.8", proto: "tcp", port: 443 }];
    const own = loadTargets(JSON.stringify([{ name: "Same", kind: "internet", ip: "8.8.8.8", proto: "tcp", port: 443 }, { name: "Mine", kind: "onprem", ip: "10.0.4.20", site: "HQ" }, { bad: 1 }]));
    expect(own).toHaveLength(2);
    const all = allTargets(builtIn, own);
    expect(all.map((t) => t.name)).toEqual(["Public DNS", "Mine"]);
    expect(all[1].own).toBe(true);
    expect(targetKey(all[1])).toBe("onprem|HQ|10.0.4.20||");
    expect(loadTargets("not json")).toEqual([]);
    expect(loadTargets(null)).toEqual([]);
  });

  it("maps a result from the ends the server resolved", () => {
    const r = {
      from: { kind: "cloud", ip: "10.20.0.10", vpcId: "vpc-prod01", instance: "i-0app", label: "prod · prod-app-1" },
      to: { kind: "onprem", ip: "10.1.0.53", site: "Data centre", label: "DC" },
    } as unknown as TraceResult;
    expect(resultFlow(r)).toMatchObject({ from: "10.20.0.10", fromVpc: "vpc-prod01", to: "10.1.0.53", toSite: "Data centre" });
  });
});
