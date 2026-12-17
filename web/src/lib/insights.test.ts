import { describe, expect, it } from "vitest";
import { cellTone, firstBlock, headline, percentText, ruleIn, ruleMatch, ruleSearch } from "./insights";
import type { RuleRow, TraceResult } from "./types";

const rule = (over: Partial<RuleRow> = {}): RuleRow => ({
  firewall: "fw-hub",
  firewallId: "fw-1",
  provider: "aws",
  group: "app-flows",
  position: 3,
  rule: { order: 3, id: "204", name: "app to db", action: "pass", protocol: "tcp", sources: ["10.20.0.0/16"], destinations: ["10.30.0.0/24"], ports: [{ from: 5432, to: 5432 }] },
  unused: "not available: needs flow logs, which PathSight does not read",
  ...over,
});

describe("overview figures", () => {
  it("shows no figure when nothing was counted", () => {
    expect(percentText(-1)).toBe("–");
    expect(percentText(82)).toBe("82%");
    expect([cellTone(-1), cellTone(95), cellTone(70), cellTone(10)]).toEqual(["none", "good", "fair", "poor"]);
  });
});

describe("firewall rules", () => {
  it("describes what a rule matches", () => {
    expect(ruleMatch(rule().rule)).toBe("tcp 10.20.0.0/16 → 10.30.0.0/24:5432");
    expect(ruleMatch({ order: 1, action: "pass", protocol: "tls", domains: [".example.org"] })).toBe("tls any → .example.org");
    expect(ruleMatch({ order: 1, action: "drop", ports: [{ from: 1000, to: 2000 }] })).toBe("any any → any:1000-2000");
  });

  it("filters and searches", () => {
    const shadowed = rule({ shadowedBy: "#2 in app-flows" });
    const broad = rule({ broad: "any source to 10.0.0.0/8" });
    const withdrawn = rule({ requested: "withdrawn" });
    expect(ruleIn(shadowed, "shadowed")).toBe(true);
    expect(ruleIn(broad, "shadowed")).toBe(false);
    expect(ruleIn(broad, "broad")).toBe(true);
    expect(ruleIn(withdrawn, "drift")).toBe(true);
    expect(ruleIn(rule(), "all")).toBe(true);
    expect(ruleSearch(rule(), "5432")).toBe(true);
    expect(ruleSearch(rule(), "APP-FLOWS")).toBe(true);
    expect(ruleSearch(rule(), "egress")).toBe(false);
  });
});

const trace = (over: Partial<TraceResult> = {}): TraceResult => ({
  from: { kind: "cloud", ip: "10.20.0.10", label: "prod-app" },
  to: { kind: "internet", ip: "203.0.113.10", label: "internet" },
  flow: "egress",
  forward: { hops: [{ title: "subnet", where: "rt-1", decidedBy: "0.0.0.0/0 → tgw", status: "ok" }], verdict: "reached" },
  return: { hops: [], verdict: "not-computed" },
  verdict: "reachable",
  summary: "",
  asymmetric: false,
  calculated: true,
  ...over,
});

describe("trace evidence", () => {
  it("puts routes and the port check together", () => {
    expect(headline(trace()).text).toBe("Reachable (routes only)");
    const blocked = trace({
      ports: {
        port: "tcp/22",
        result: "blocked",
        summary: "",
        checks: [
          { side: "source", what: "security group", name: "sg-app", direction: "outbound", result: "allowed", detail: "" },
          { side: "path", what: "Network Firewall", name: "fw-hub", direction: "forward", result: "blocked", detail: "no rule matched; drop" },
        ],
      },
    });
    expect(headline(blocked)).toEqual({ text: "Routes reach it, but tcp/22 is blocked", tone: "bad" });
    expect(firstBlock(blocked)).toMatchObject({ where: "On the path · Network Firewall", what: "fw-hub" });
  });

  it("names the blocked hop first", () => {
    const r = trace({
      verdict: "not-reachable",
      forward: { hops: [{ title: "route table", where: "rt-1", decidedBy: "10.0.0.0/8 blackhole", status: "blocked" }], verdict: "blocked" },
    });
    expect(headline(r).text).toBe("Not reachable");
    expect(firstBlock(r)).toMatchObject({ where: "Forward path · route table", what: "10.0.0.0/8 blackhole" });
    expect(firstBlock(trace())).toBeUndefined();
  });
});
