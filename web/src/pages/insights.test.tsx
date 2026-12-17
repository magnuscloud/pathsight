import { describe, expect, it } from "vitest";
import { renderToStaticMarkup } from "react-dom/server";
import { MemoryRouter } from "react-router-dom";
import { OverviewView } from "./Overview";
import { FirewallInsightsView } from "./FirewallInsights";
import { DNSDomainsView } from "./DNSDomains";
import type { DNSHealth, FirewallInsights, Overview } from "../lib/types";

const text = (el: React.ReactElement) => renderToStaticMarkup(<MemoryRouter>{el}</MemoryRouter>).replace(/<[^>]+>/g, " ").replace(/\s+/g, " ");

const overview: Overview = {
  tiles: { accountsScanned: 2, accountsTotal: 3, accountsFailed: 1, accountsPartial: 0, permissionGaps: 1, networks: 4, subnets: 9, regions: 1, transitHubs: 1, attachments: 4, routeProblems: 1, firewalls: 1, rulesRead: 12, ruleIssues: 2, zones: 3, dnsIssues: 1, dnsHigh: 1 },
  stages: [{ stage: "prod", label: "PROD" }, { stage: "nonprod", label: "INT" }],
  regions: ["eu-west-1"],
  posture: [{ stage: "prod", region: "eu-west-1", networks: 2, healthy: 3, total: 4, percent: 75, failing: [{ from: "prod-app", to: "HQ", verdict: "not-reachable", summary: "blackhole", trace: { label: "x", from: "10.20.0.10", fromVpc: "vpc-1", to: "10.0.0.10", toSite: "HQ" } }] }],
  healthy: { healthy: 3, total: 4, percent: 75 },
  definition: "Healthy paths is the share of paths that are reachable.",
  dependencies: { sites: 1, vpns: 1, circuits: 0, forwardRules: 1, egress: 1, peerings: 0, endpoints: 0, crossCloud: false },
  runs: [{ account: "111111111111", name: "net-hub", provider: "aws", stage: "no stage", status: "ok", resources: 10, skips: 0, denied: 0 }],
  topFindings: [],
  findingCounts: { high: 0, medium: 0, low: 0 },
  notAvailable: [],
};

describe("insight screens", () => {
  it("renders the overview with the stage labels and the definition", () => {
    const t = text(<OverviewView d={overview} />);
    expect(t).toContain("PROD");
    expect(t).toContain("INT");
    expect(t).toContain("75%");
    expect(t).toContain("Healthy paths is the share");
    expect(t).toContain("net-hub");
  });

  it("explains how to compare requested rules when none are set", () => {
    const d: FirewallInsights = {
      counts: { firewalls: 0, rulesRead: 0, groupsNotRead: 0, shadowed: 0, conflicts: 0, broad: 0, unparsed: 0, requested: 0, active: 0, pendingSync: 0, missing: 0, notEffective: 0, drift: 0 },
      firewalls: [],
      rules: [],
      notAvailable: ["Rule hit counts: not available: needs flow logs"],
    };
    const t = text(<FirewallInsightsView d={d} />);
    expect(t).toContain("No firewalls in this scan");
    expect(t).toContain("requested_rules");
    expect(t).toContain("needs flow logs");
  });

  it("lists zones and says when naming is not checked", () => {
    const d: DNSHealth = {
      counts: { privateZones: 1, publicZones: 0, missingHub: 1, overlaps: 0, empty: 0, unassociated: 0, offNaming: 0, legacy: 0, forwardedRules: 0, issues: 1 },
      zones: [{ id: "Z1", domain: "app.internal.example.com", provider: "aws", account: "1", accountName: "prod-app", private: true, records: 4, vpcs: ["prod-app"], hubLinked: false, status: "fail", problems: ["not linked to the hub"] }],
      issues: [{ kind: "missing-hub", severity: "high", domain: "app.internal.example.com", detail: "not linked", fix: "link it" }],
      hubVpcs: ["shared-services"],
      hubSource: "networks with an inbound Resolver endpoint",
      forwarded: [],
      notAvailable: [],
    };
    const t = text(<DNSDomainsView d={d} />);
    expect(t).toContain("Not linked to the hub");
    expect(t).toContain("missing");
    expect(t).toContain("so naming is not checked");
  });
});
