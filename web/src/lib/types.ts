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
  version: string;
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
