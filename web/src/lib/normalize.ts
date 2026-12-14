import type { Diagnostics, Estate, SetupStatus, Summary } from "./types";

// The API sends an empty list as null in some cases (for example a summary
// with no on-prem sites). Each page then calls .length or .map on null and the
// whole screen goes blank. These fill in the lists a page depends on, so a
// missing list is just an empty one.

const list = <T>(v: T[] | null | undefined): T[] => v ?? [];

export function fixSummary(s: Summary): Summary {
  return { ...s, regions: list(s.regions), hubs: list(s.hubs), onPrem: list(s.onPrem).map((o) => ({ ...o, cidrs: list(o.cidrs) })), accounts: list(s.accounts) };
}

export function fixEstate(e: Estate): Estate {
  return { ...e, accounts: list(e.accounts).map((a) => ({ ...a, regions: a.regions ?? [] })), skipped: list(e.skipped) };
}

export function fixDiagnostics(d: Diagnostics): Diagnostics {
  return { ...d, issues: list(d.issues), accountRows: list(d.accountRows), accountStatus: d.accountStatus ?? {} };
}

export function fixSetup(s: SetupStatus): SetupStatus {
  return { ...s, accounts: list(s.accounts).map((a) => ({ ...a, roles: list(a.roles) })) };
}
