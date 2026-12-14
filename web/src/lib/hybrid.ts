import type { Resilience } from "./types";

const tierNames: Record<Resilience["tier"], string> = {
  none: "No resilience",
  single: "Single location",
  high: "High",
  maximum: "Maximum",
};

/** "Single location · 95%" for AWS, "Single location" for Azure. */
export function tierLabel(r: Resilience): string {
  return tierNames[r.tier] + (r.target ? ` · ${r.target}` : "");
}

/** Status class for a tier badge. */
export function tierClass(r: Resilience): string {
  return r.tier === "maximum" ? "ok" : r.tier === "high" ? "partial" : "failed";
}

/** Status class for a BGP or tunnel state. */
export function stateClass(s: string): string {
  const v = s.toLowerCase();
  if (v === "up") return "ok";
  if (v === "down" || v === "partly down") return "failed";
  return "unknown";
}

export const providerLabel = (p: string) => (p === "azure" ? "Azure" : "AWS");
