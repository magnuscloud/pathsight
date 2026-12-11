const roleLabels: Record<string, string> = {
  hub: "Hub",
  spoke: "Spoke",
  "shared-services": "Shared services",
  egress: "Egress",
  inspection: "Inspection",
};

/** A readable label for an account role ("" means not detected). */
export function roleLabel(role: string): string {
  return roleLabels[role] ?? (role === "" ? "Not detected" : role);
}

/** "3 of 7" style counts for the setup banner. */
export function plural(n: number, one: string, many = one + "s"): string {
  return `${n} ${n === 1 ? one : many}`;
}

/** Whether a permission-set name looks read-only (mirrors the engine's recommendation). */
export function looksReadOnly(role: string): boolean {
  const r = role.toLowerCase().replace(/[-_ ]/g, "");
  if (["admin", "poweruser", "developer", "write", "full", "owner", "billing"].some((b) => r.includes(b))) return false;
  return ["readonly", "viewonly", "viewer", "audit", "read", "view"].some((k) => r.includes(k));
}

/** "3 h ago", "2 days ago": how long ago an ISO time was. */
export function ago(iso?: string, now: number = Date.now()): string {
  if (!iso) return "never";
  const s = Math.max(0, (now - new Date(iso).getTime()) / 1000);
  if (s < 90) return "just now";
  if (s < 3600) return `${Math.round(s / 60)} min ago`;
  if (s < 48 * 3600) return `${Math.round(s / 3600)} h ago`;
  return `${Math.round(s / 86400)} days ago`;
}

/** Whether the next scan has to read this account again (default rules). */
export function needsScan(cache?: { status: string; stale?: boolean }): boolean {
  return !cache || cache.status !== "ok" || !!cache.stale;
}
