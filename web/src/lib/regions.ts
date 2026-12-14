// The region setting on Connect AWS: which regions a scan reads.

import { plural } from "./format";

export interface RegionOption {
  name: string;
  scanned: number; // accounts whose last scan read it
  resources: number; // accounts with resources there
  denied: number; // accounts where every call there was refused and nothing was found
  policy?: boolean; // a refusal named an explicit deny or a service control policy
}

export interface RegionsView {
  options: RegionOption[];
  optionsFrom: "account" | "last scan" | "built-in list" | string;
  saved: string[];
  clientFile: string[];
  effective: string[];
  effectiveFrom: string;
  error?: string;
}

const list = <T,>(x: T[] | null | undefined): T[] => x ?? [];

export function fixRegions(v: RegionsView): RegionsView {
  return { ...v, options: list(v.options), saved: list(v.saved), clientFile: list(v.clientFile), effective: list(v.effective) };
}

// Blocked: every call was refused in at least one account and no account has anything there.
export const isBlocked = (o: RegionOption) => o.denied > 0 && o.resources === 0;

export function regionNote(o: RegionOption): string {
  if (isBlocked(o)) {
    return o.policy
      ? `blocked by organisation policy in ${plural(o.denied, "account")}`
      : `every call refused in ${plural(o.denied, "account")}`;
  }
  if (o.resources > 0) return `resources in ${plural(o.resources, "account")}`;
  if (o.scanned > 0) return "scanned, nothing found";
  return "not scanned yet";
}

export const withResources = (opts: RegionOption[]) => opts.filter((o) => o.resources > 0).map((o) => o.name);
export const notBlocked = (opts: RegionOption[]) => opts.filter((o) => !isBlocked(o)).map((o) => o.name);

// The first choice offered when switching to "only these regions": the saved
// choice, else regions with resources, else every region that is not blocked.
export function startingPick(v: RegionsView): string[] {
  if (v.saved.length > 0) return [...v.saved];
  const found = withResources(v.options);
  return found.length > 0 ? found : notBlocked(v.options);
}

export function sameRegions(a: string[], b: string[]): boolean {
  const x = [...a].sort(), y = [...b].sort();
  return x.length === y.length && x.every((r, i) => r === y[i]);
}
