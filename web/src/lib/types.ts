// Shapes returned by the PathSight API (see internal/model in the Go engine).

export interface Account {
  id: string;
  name: string;
  role: string;
  pinned?: boolean;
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
  name: string;
  version: string;
  readOnly: boolean;
  demo: boolean;
}
