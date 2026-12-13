import type { SavedScan } from "./types";

/**
 * The scans the default view is built from: the newest scan of each cloud
 * (the engine joins the newest AWS and newest Azure scans), or the demo.
 */
export function currentScans(scans: SavedScan[]): Set<string> {
  const demo = scans.find((s) => s.id === "demo");
  if (demo) return new Set([demo.id]);
  const newest = new Map<string, SavedScan>();
  for (const s of scans) {
    const p = s.provider || "aws";
    const n = newest.get(p);
    if (!n || s.scannedAt > n.scannedAt) newest.set(p, s);
  }
  return new Set([...newest.values()].map((s) => s.id));
}

/** The file name for a Markdown export, by scan date. */
export function reportFileName(scannedAt: string, redacted: boolean): string {
  const day = scannedAt.slice(0, 10) || "scan";
  return `pathsight-report-${day}${redacted ? "-redacted" : ""}.md`;
}

export const cloudName = (p?: string) => (p === "azure" ? "Azure" : p === "multi" ? "AWS and Azure" : "AWS");

export const tierLabel: Record<string, string> = {
  none: "No resilience (one link)",
  single: "Single location",
  high: "High resilience",
  maximum: "Maximum resilience",
};
