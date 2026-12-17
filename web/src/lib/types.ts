// Shapes returned by the PathSight API (see internal/model in the Go engine).

export interface Account {
  id: string;
  name: string;
  role: string;
  status?: "ok" | "partial" | "failed";
  source?: "live" | "cache";
  scannedAt?: string;
  skips?: number;
  lastError?: string;
  pinned?: boolean;
  stage?: string;
  stagePinned?: boolean;
  regions?: string[];
  scanned: boolean;
  reasons?: string[];
}

export interface OnPremSite {
  name: string;
  cidrs: string[];
  dnsServers?: string[];
  dnsDomains?: string[];
  source: string;
}

export interface Summary {
  name: string;
  demo: boolean;
  scannedAt: string;
  regions: string[];
  counts: Record<string, number>;
  hubs: string[];
  accounts: Account[];
  skipped: number;
  unscannedAccounts: number;
  onPrem: OnPremSite[];
}

export interface Skip {
  account: string;
  region?: string;
  service: string;
  call?: string;
  error: string;
  denied?: boolean;
}

export interface TGWAttachment {
  provider: string;
  account: string;
  region: string;
  id: string;
  name?: string;
  tgwId: string;
  type: string;
  resourceId: string;
  state: string;
  association?: string;
  propagations?: string[];
  azs?: string[];
  applianceMode?: boolean;
}

export interface Estate {
  schema: number;
  provider?: string;
  name: string;
  demo?: boolean;
  scannedAt: string;
  accounts: Account[];
  skipped?: Skip[];
  tgwAttachments?: TGWAttachment[];
}

export interface Info {
  redact?: boolean;
  name: string;
  /** The build: version plus commit, e.g. "0.1.0+9c2be7d". */
  version: string;
  commit?: string;
  readOnly: boolean;
  demo: boolean;
}

export interface Issue {
  code: string;
  kind: "denied" | "error";
  service: string;
  call: string;
  awsCode: string;
  message: string;
  count: number;
  accounts: string[];
  regions?: string[];
}

export interface Diagnostics {
  version: string;
  commit: string;
  scan: string;
  scannedAt: string;
  redacted: boolean;
  demo: boolean;
  accounts: number;
  unscanned: number;
  regions: number;
  counts: Record<string, number>;
  denied: number;
  errors: number;
  issues: Issue[];
  accountStatus: Record<string, number>;
  cachedAccounts: number;
  accountRows: { name: string; id: string; status: string; source: string; scannedAt?: string; skips: number; error?: string }[];
}

export interface SetupAccount {
  id: string;
  name: string;
  email?: string;
  roles: string[];
  role: string;
  selected: boolean;
  recommended?: string;
  readOnly: boolean;
  stage?: string;
  stagePinned?: boolean;
  regions?: string[];
  auth?: string;
  cache?: ScanCache;
}

export interface ScanCache {
  status: "ok" | "partial" | "failed";
  scannedAt: string;
  skips: number;
  error?: string;
  stale?: boolean;
  regionsChanged?: boolean; // the regions to scan are not the ones it was read with
}

export interface ScanJob {
  running: boolean;
  done: number;
  total: number;
  cached: number;
  account?: string;
  error?: string;
  scanId?: string;
}

export interface SetupStatus {
  sso: { startUrl: string; region: string };
  hint?: { startUrl: string; region: string };
  signIn: "none" | "valid" | "renewable" | "expired";
  expiresAt?: string;
  login: { active: boolean; userCode?: string; url?: string; expiresAt?: string; error?: string };
  accounts: SetupAccount[];
  selected: number;
  scan: ScanJob;
  allowlist?: boolean;
  regions: string[];
  regionsFrom: string;
}

export interface AzureChoice {
  id: string;
  name: string;
  tenantId: string;
  access: "read-only" | "can change" | "unknown";
  selected: boolean;
  stage?: string;
}

export interface AzureStatus {
  signedIn: boolean;
  user?: string;
  tenant?: string;
  login: { active: boolean; userCode?: string; url?: string; expiresAt?: string; error?: string };
  subscriptions: AzureChoice[];
  selected: number;
  error?: string;
  // Each subscription's last scan, by subscription ID.
  cache: Record<string, ScanCache>;
  scan: ScanJob;
}

// Hybrid Connectivity (GET /api/v1/hybrid, see internal/hybrid).
export interface HybridLocation { name: string; links: number }
export interface Resilience {
  provider: string;
  gateway: string;
  name: string;
  locations: HybridLocation[];
  links: number;
  tier: "none" | "single" | "high" | "maximum";
  target?: string;
  next?: string;
}
export interface HybridVIF { provider: string; id: string; name: string; type: string; link: string; vlan: number; bgp: string; gateway?: string; prefixes?: string[]; note?: string }
export interface Tunnel { outsideIp: string; status: string; acceptedRoutes?: number }
export interface HybridVPN { provider: string; id: string; name: string; gateway: string; peer: string; peerIp?: string; routing: string; state: string; tunnels: Tunnel[]; ranges?: string[] }
export interface HybridGateway { provider: string; id: string; name: string; kind: string; sku?: string; in?: string; bgp: boolean; activeActive: boolean; publicIps?: string[]; asn?: number }
export interface HybridHub { id: string; name: string; wan: string; region: string; prefix: string; vnets: number; vpns: number; circuits: number; routingIntent?: string[]; firewall?: string }
export interface HybridSite { name: string; cidrs: string[]; source: string; from: string }
export interface Hybrid {
  resilience: Resilience[];
  vifs: HybridVIF[];
  vpns: HybridVPN[];
  gateways: HybridGateway[];
  hubs: HybridHub[];
  sites: HybridSite[];
}

// DNS Explorer (GET /api/v1/dns/sources and /api/v1/dns/resolve, see internal/resolve).
export interface DNSSource { id: string; name: string; account: string; region: string; provider: string }
export interface DNSChoices { sources: DNSSource[]; examples: string[] }
export interface DNSStep { step: string; detail: string; result: string; tone?: "ok" | "match" | "warn" | "bad" | "muted" | "" }
export interface DNSAnswer {
  vpc: string;
  vpcName: string;
  provider: string;
  name: string;
  type: string;
  verdict: "answered" | "no-record" | "forwarded" | "custom-dns" | "public" | "no-dns" | "unknown";
  summary: string;
  decidedBy?: string;
  values?: string[];
  targets?: string[];
  steps: DNSStep[];
  gaps?: string[];
  calculated: boolean;
}

// Path Analyzer (GET /api/v1/paths/options and /api/v1/paths/trace, see internal/trace).
export interface Workload { id: string; name: string; ip: string; subnet?: string; state?: string }
export interface Place { id: string; name: string; kind: "vpc" | "vnet" | "site"; account?: string; region?: string; provider?: string; cidrs: string[]; example: string; instances?: Workload[] }
/** An internet or on-prem address to trace to, with the port usually checked on it. */
export interface Target { name: string; kind: "internet" | "onprem"; ip: string; site?: string; proto?: string; port?: number }
export interface Preset {
  label: string;
  from: string;
  fromVpc?: string;
  fromSite?: string;
  fromInstance?: string;
  to: string;
  toVpc?: string;
  toSite?: string;
  toInstance?: string;
  proto?: string;
  port?: number;
}
export interface PathChoices { clouds: Place[]; sites: Place[]; targets?: Target[]; presets: Preset[] }
export interface Endpoint { kind: "cloud" | "onprem" | "internet"; ip: string; vpcId?: string; subnetId?: string; instance?: string; site?: string; provider?: string; account?: string; label: string }
/** One filter a flow passes at one end (see internal/trace/ports.go). */
export interface PortFilterCheck {
  side: "source" | "path" | "destination";
  what: string;
  name: string;
  direction: string;
  result: "allowed" | "blocked" | "unknown" | "skipped";
  detail: string;
  provider?: string;
}
export interface PortCheck {
  port: string;
  result: "allowed" | "blocked" | "unknown" | "not-checked";
  summary: string;
  checks: PortFilterCheck[];
  notChecked?: string[];
  /** Each firewall on the path whose rules were read, evaluated in order. */
  firewalls?: FirewallEval[];
}
export interface Hop {
  title: string;
  where: string;
  decidedBy: string;
  firewall?: string;
  status: "ok" | "warn" | "blocked" | "unknown" | "assumed";
  note?: string;
  provider?: string;
  ref?: string;
}
export interface TracePath {
  hops: Hop[];
  verdict: "reached" | "blocked" | "unknown" | "loop" | "not-computed";
  reason?: string;
  firewalls?: string[];
  links?: string[];
  unknown?: string[];
}
export interface TraceResult {
  from: Endpoint;
  to: Endpoint;
  flow: string;
  forward: TracePath;
  return: TracePath;
  verdict: "reachable" | "not-reachable" | "unknown";
  summary: string;
  asymmetric: boolean;
  bypass?: string;
  notes?: string[];
  calculated: boolean;
  ports?: PortCheck;
}

// Findings (GET /api/v1/findings, see internal/findings).
export type Severity = "high" | "medium" | "low" | "unknown";
export interface Finding {
  id: string;
  rule: string;
  severity: Severity;
  title: string;
  summary: string;
  evidence?: string[];
  impact: string;
  fix: string;
  provider?: string;
  accounts?: string[];
  trace?: Preset;
}
export interface FindingCheck { rule: string; title: string; ran: boolean; reason?: string; found: number }
export interface FindingsReport { ruleset: string; counts: Record<Severity, number>; findings: Finding[]; checks: FindingCheck[] }

/** Topology map (GET /api/v1/topology/graph). */
export interface TopoDetail { label: string; value: string }
export interface TopoNode {
  id: string;
  label: string;
  sub?: string;
  kind: "network" | "unscanned" | "hidden" | "hub" | "firewall" | "egress" | "gateway" | "link" | "site" | "internet";
  provider?: string;
  column: number;
  status: "ok" | "warn" | "down" | "unknown";
  details?: TopoDetail[];
}
export interface TopoEdge {
  id: string;
  from: string;
  to: string;
  kind: "routed" | "firewall" | "down" | "unknown";
  label?: string;
  details?: TopoDetail[];
}
export interface TopoRoute { nodes: string[] | null; edges: string[] | null; verdict: string }
export interface TopoOverlay {
  label: string;
  flow: string;
  verdict: string;
  summary: string;
  asymmetric: boolean;
  bypass?: string;
  forward: TopoRoute;
  return: TopoRoute;
  notes?: string[];
}
export interface TopoMap {
  columns: string[];
  nodes: TopoNode[];
  edges: TopoEdge[];
  counts: { accounts: number; scanned: number; networks: number; hubs: number; firewalls: number; links: number; down: number; unknown: number };
  notes?: string[];
  overlay?: TopoOverlay;
}

/** A saved scan (GET /api/v1/scans). */
export interface SavedScan {
  id: string;
  name: string;
  scannedAt: string;
  accounts: number;
  skipped: number;
  demo?: boolean;
  bytes?: number;
  provider?: string;
}

/** The resilience report (GET /api/v1/report). */
export interface ReportLink { provider: string; name: string; tier: string; links: number; locations: string; next?: string }
export interface ResilienceReport {
  title: string;
  name: string;
  provider: string;
  scannedAt: string;
  demo?: boolean;
  ruleset: string;
  accounts: number;
  scanned: number;
  unscanned: string[];
  summary: string;
  counts: Record<Severity, number>;
  topology: TopoMap["counts"];
  hubs: string[];
  firewalls: string[];
  sites: string[];
  hybrid: ReportLink[];
  findings: Finding[];
  skippedChecks: FindingCheck[];
  markdown: string;
}

/** Two saved scans compared (GET /api/v1/report/compare). */
export interface ScanRef { id: string; name: string; scannedAt: string; accounts: number; scanned: number }
export interface ScanDiff {
  base: ScanRef;
  current: ScanRef;
  new: Finding[];
  resolved: Finding[];
  unchanged: number;
  nowScanned: string[];
  noLongerScanned: string[];
  networksAdded: string[];
  networksRemoved: string[];
  summary: string;
  note?: string;
}

// Firewall rules (internal/model/firewall.go, internal/fwrules).
export interface PortRange { from: number; to: number }
export interface FirewallRule {
  order: number;
  id?: string;
  name?: string;
  action: string;
  protocol?: string;
  sources?: string[];
  sourcePorts?: PortRange[];
  destinations?: string[];
  ports?: PortRange[];
  domains?: string[];
  collection?: string;
  layer?: string;
  text?: string;
  unknown?: string;
}
export interface FirewallStep { group: string; rule: FirewallRule; result: "no-match" | "match" | "maybe" | "alert"; detail: string }
export interface FirewallEval {
  firewall: string;
  provider?: string;
  flow: string;
  verdict: "allowed" | "blocked" | "unknown" | "not-read";
  decided?: FirewallStep;
  default?: string;
  summary: string;
  closest?: FirewallStep;
  steps: FirewallStep[];
  missing?: string[];
  order?: string;
}

// Overview (GET /api/v1/overview, see internal/insights/overview.go).
export interface Ratio { healthy: number; total: number; percent: number }
export interface FailingPath { from: string; to: string; verdict: string; summary: string; trace: Preset }
export interface PostureCell extends Ratio { stage: string; region: string; networks: number; failing?: FailingPath[] }
export interface OverviewTiles {
  accountsScanned: number; accountsTotal: number; accountsFailed: number; accountsPartial: number; permissionGaps: number;
  networks: number; subnets: number; regions: number; transitHubs: number; attachments: number; routeProblems: number;
  firewalls: number; rulesRead: number; ruleIssues: number; zones: number; dnsIssues: number; dnsHigh: number;
}
export interface RunRow {
  account: string; name: string; provider: string; role?: string; stage: string; status: string; source?: string;
  regions?: string[]; resources: number; scannedAt?: string; skips: number; denied: number; lastError?: string;
}
export interface Overview {
  tiles: OverviewTiles;
  stages: { stage: string; label: string }[];
  regions: string[];
  posture: PostureCell[];
  healthy: Ratio;
  definition: string;
  dependencies: { sites: number; vpns: number; circuits: number; forwardRules: number; egress: number; peerings: number; endpoints: number; crossCloud: boolean };
  runs: RunRow[];
  topFindings: Finding[];
  findingCounts: Record<string, number>;
  scannedAt?: string;
  notAvailable: string[];
}

// Firewall insights (GET /api/v1/firewall/insights, see internal/insights/firewall.go).
export interface FirewallGroup { name: string; kind: string; priority?: number; read: boolean; rules: number; unparsed?: number; updatedAt?: string }
export interface FirewallInfo {
  id: string; name: string; provider: string; account: string; accountName: string; region: string; policy: string;
  order: string; default: string; groups: FirewallGroup[]; variables?: Record<string, string[]>; updatedAt?: string; rulesRead: boolean;
}
export interface RuleRow {
  firewall: string; firewallId: string; provider: string; group: string; position: number; rule: FirewallRule;
  shadowedBy?: string; conflict?: boolean; broad?: string; requested?: string; unused: string;
}
export type RequestedStatus = "active" | "pending-sync" | "missing" | "not-effective" | "drift" | "removed" | "unknown";
export interface RequestedRow {
  destination: string; ips?: string[]; proto?: string; port?: number; source?: string; account?: string; stage?: string; region?: string;
  ruleGroup?: string; removed?: boolean; requestedAt?: string;
  firewall?: string; status: RequestedStatus; active?: string; effective: string; effectiveBy?: string; detail: string; flow?: string;
}
export interface FirewallInsights {
  counts: {
    firewalls: number; rulesRead: number; groupsNotRead: number; shadowed: number; conflicts: number; broad: number; unparsed: number;
    requested: number; active: number; pendingSync: number; missing: number; notEffective: number; drift: number;
  };
  firewalls: FirewallInfo[];
  rules: RuleRow[];
  requested?: { source: string; file?: string; readAt?: string; syncWindow?: string; error?: string; rows: RequestedRow[] };
  notAvailable: string[];
}

// DNS health (GET /api/v1/dns/health, see internal/insights/dns.go).
export interface ZoneRow {
  id: string; domain: string; provider: string; account: string; accountName: string; private: boolean; records: number;
  vpcs: string[]; hubLinked: boolean; status: "ok" | "warn" | "fail"; problems: string[];
}
export interface DNSIssue { kind: string; severity: Severity; domain: string; detail: string; fix: string }
export interface ForwardRow { domain: string; targets: string[]; vpcs: string[]; missing: string[]; provider: string }
export interface DNSHealth {
  counts: { privateZones: number; publicZones: number; missingHub: number; overlaps: number; empty: number; unassociated: number; offNaming: number; legacy: number; forwardedRules: number; issues: number };
  zones: ZoneRow[];
  issues: DNSIssue[];
  hubVpcs: string[];
  hubSource: string;
  forwarded: ForwardRow[];
  zoneSuffixes?: string[];
  legacySuffixes?: string[];
  notAvailable: string[];
}
