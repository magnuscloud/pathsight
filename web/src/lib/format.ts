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
