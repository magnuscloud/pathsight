import { describe, expect, it } from "vitest";
import { accessOf, cloudOf } from "./DemoAccounts";
import type { Account } from "../lib/types";

const acct = (id: string, extra: Partial<Account> = {}): Account => ({ id, name: id, role: "spoke", scanned: true, ...extra });

describe("demo accounts", () => {
  it("tells AWS accounts from Azure subscriptions, redacted or not", () => {
    expect(cloudOf(acct("111111111111"), "multi")).toBe("aws");
    expect(cloudOf(acct("ACCT-03"), "multi")).toBe("aws");
    expect(cloudOf(acct("a1b2c3d4-0000-4000-8000-000000000001"), "multi")).toBe("azure");
    expect(cloudOf(acct("SUB-02"), "multi")).toBe("azure");
    expect(cloudOf(acct("SUB-02"), "aws")).toBe("aws");
  });
  it("shows a failed subscription as not readable", () => {
    expect(accessOf(acct("x", { status: "failed" })).label).toBe("no Reader access");
    expect(accessOf(acct("x", { status: "ok" })).label).toBe("Reader-level");
  });
});
