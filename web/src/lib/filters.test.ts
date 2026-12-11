import { describe, expect, it } from "vitest";
import { withFilters } from "./filters";

describe("withFilters", () => {
  it("leaves the path alone when nothing is chosen", () => {
    expect(withFilters("/api/v1/estate", { regions: [], stages: [] })).toBe("/api/v1/estate");
  });
  it("adds region and stage, and joins with & after a query", () => {
    expect(withFilters("/api/v1/estate", { regions: ["eu-west-1", "eu-central-1"], stages: ["prod"] })).toBe(
      "/api/v1/estate?region=eu-west-1%2Ceu-central-1&stage=prod",
    );
    expect(withFilters("/x?redact=1", { regions: [], stages: ["dev"] })).toBe("/x?redact=1&stage=dev");
  });
});
