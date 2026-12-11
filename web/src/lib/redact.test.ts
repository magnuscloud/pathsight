import { describe, expect, it } from "vitest";
import { withRedact } from "./redact";

describe("withRedact", () => {
  it("leaves the path alone when off", () => expect(withRedact("/api/v1/summary", false)).toBe("/api/v1/summary"));
  it("adds the flag", () => expect(withRedact("/api/v1/summary", true)).toBe("/api/v1/summary?redact=1"));
  it("appends to an existing query", () => expect(withRedact("/api/v1/estate?scan=x", true)).toBe("/api/v1/estate?scan=x&redact=1"));
});
