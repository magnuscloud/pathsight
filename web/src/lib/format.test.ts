import { describe, expect, it } from "vitest";
import { plural, roleLabel } from "./format";

describe("format", () => {
  it("labels roles", () => {
    expect(roleLabel("hub")).toBe("Hub");
    expect(roleLabel("shared-services")).toBe("Shared services");
    expect(roleLabel("")).toBe("Not detected");
  });
  it("pluralises", () => {
    expect(plural(1, "account")).toBe("1 account");
    expect(plural(2, "account")).toBe("2 accounts");
    expect(plural(0, "policy", "policies")).toBe("0 policies");
  });
});

import { ago, looksReadOnly, needsScan } from "./format";
describe("looksReadOnly", () => {
  it("recommends read-only names and refuses write-capable ones", () => {
    for (const r of ["ReadOnlyAccess", "ViewOnlyAccess", "SecurityAudit", "NetworkViewer"]) expect(looksReadOnly(r)).toBe(true);
    for (const r of ["AdministratorAccess", "PowerUserAccess", "DeveloperAccess", ""]) expect(looksReadOnly(r)).toBe(false);
  });
});

describe("scan cache helpers", () => {
  it("only finished, current accounts are skipped", () => {
    expect(needsScan(undefined)).toBe(true);
    expect(needsScan({ status: "ok" })).toBe(false);
    expect(needsScan({ status: "ok", stale: true })).toBe(true);
    expect(needsScan({ status: "partial" })).toBe(true);
    expect(needsScan({ status: "failed" })).toBe(true);
  });
  it("says how old a scan is", () => {
    const now = Date.parse("2026-12-11T12:00:00Z");
    expect(ago("2026-12-11T11:59:30Z", now)).toBe("just now");
    expect(ago("2026-12-11T09:00:00Z", now)).toBe("3 h ago");
    expect(ago("2026-12-08T12:00:00Z", now)).toBe("3 days ago");
    expect(ago(undefined, now)).toBe("never");
  });
});
