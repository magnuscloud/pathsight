import { describe, expect, it } from "vitest";
import { resolvePath } from "./DNSExplorer";

describe("resolvePath", () => {
  it("encodes the VPC id and trims the name", () => {
    expect(resolvePath("/subscriptions/x/vnet a", " app.corp.example.com ", "A")).toBe(
      "/api/v1/dns/resolve?vpc=%2Fsubscriptions%2Fx%2Fvnet%20a&name=app.corp.example.com&type=A",
    );
  });
});
