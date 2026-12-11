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
