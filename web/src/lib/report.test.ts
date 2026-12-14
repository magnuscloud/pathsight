import { describe, expect, it } from "vitest";
import { currentScans, reportFileName } from "./report";

describe("report helpers", () => {
  it("picks the newest scan of each cloud, or the demo", () => {
    const scans = [
      { id: "a1", name: "", scannedAt: "2026-12-01T00:00:00Z", accounts: 1, skipped: 0, provider: "aws" },
      { id: "a2", name: "", scannedAt: "2026-12-08T00:00:00Z", accounts: 1, skipped: 0, provider: "aws" },
      { id: "z1", name: "", scannedAt: "2026-12-05T00:00:00Z", accounts: 1, skipped: 0, provider: "azure" },
      { id: "old", name: "", scannedAt: "2026-11-01T00:00:00Z", accounts: 1, skipped: 0 },
    ];
    expect([...currentScans(scans)].sort()).toEqual(["a2", "z1"]);
    expect([...currentScans([{ id: "demo", name: "", scannedAt: "", accounts: 0, skipped: 0 }, { id: "demo-earlier", name: "", scannedAt: "", accounts: 0, skipped: 0 }])]).toEqual(["demo"]);
  });
  it("names the export by date", () => {
    expect(reportFileName("2026-12-12T09:14:00Z", false)).toBe("pathsight-report-2026-12-12.md");
    expect(reportFileName("2026-12-12T09:14:00Z", true)).toBe("pathsight-report-2026-12-12-redacted.md");
  });
});
