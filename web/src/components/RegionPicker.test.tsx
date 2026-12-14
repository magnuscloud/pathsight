import { describe, expect, it } from "vitest";
import { renderToStaticMarkup } from "react-dom/server";
import RegionPicker from "./RegionPicker";
import { fixRegions, isBlocked, notBlocked, regionNote, sameRegions, startingPick, withResources, type RegionsView } from "../lib/regions";

const view: RegionsView = {
  options: [
    { name: "ap-northeast-1", scanned: 3, resources: 0, denied: 3, policy: true },
    { name: "eu-central-1", scanned: 3, resources: 0, denied: 0 },
    { name: "eu-west-1", scanned: 3, resources: 2, denied: 0 },
    { name: "us-east-2", scanned: 0, resources: 0, denied: 0 },
    { name: "us-west-1", scanned: 1, resources: 0, denied: 1 },
  ],
  optionsFrom: "account",
  saved: [],
  clientFile: [],
  effective: [],
  effectiveFrom: "all enabled regions",
};

const noop = () => {};

describe("region helpers", () => {
  it("marks regions where every call was refused and nothing was found as blocked", () => {
    expect(view.options.filter(isBlocked).map((o) => o.name)).toEqual(["ap-northeast-1", "us-west-1"]);
    expect(regionNote(view.options[0])).toBe("blocked by organisation policy in 3 accounts");
    expect(regionNote(view.options[4])).toBe("every call refused in 1 account");
    expect(regionNote(view.options[2])).toBe("resources in 2 accounts");
    expect(regionNote(view.options[1])).toBe("scanned, nothing found");
    expect(regionNote(view.options[3])).toBe("not scanned yet");
  });

  it("starts from the saved choice, else regions with resources, else everything not blocked", () => {
    expect(startingPick({ ...view, saved: ["eu-central-1"] })).toEqual(["eu-central-1"]);
    expect(startingPick(view)).toEqual(["eu-west-1"]);
    const empty = { ...view, options: view.options.map((o) => ({ ...o, resources: 0 })) };
    expect(withResources(empty.options)).toEqual([]);
    expect(startingPick(empty)).toEqual(["eu-central-1", "eu-west-1", "us-east-2"]);
    expect(notBlocked(view.options)).toEqual(["eu-central-1", "eu-west-1", "us-east-2"]);
  });

  it("fills in lists the server sent as null and compares sets", () => {
    const v = fixRegions({ ...view, options: null, saved: null, clientFile: null, effective: null } as unknown as RegionsView);
    expect(v.options).toEqual([]);
    expect(v.saved).toEqual([]);
    expect(sameRegions(["b", "a"], ["a", "b"])).toBe(true);
    expect(sameRegions(["a"], ["a", "b"])).toBe(false);
  });
});

describe("RegionPicker", () => {
  it("defaults to every enabled region when nothing is saved and names the blocked regions", () => {
    const html = renderToStaticMarkup(<RegionPicker view={view} busy={false} onSave={noop} onCancel={noop} />);
    expect(html).toContain("Every enabled region");
    expect(html).toMatch(/<input type="radio" name="region-mode" checked=""\/> Every enabled region/);
    expect(html).toContain("ap-northeast-1, us-west-1");
    expect(html).toContain("organisation policy (SCP)");
    expect(html).not.toContain("region-grid"); // the list shows once "Only these regions" is chosen
    expect(html).toContain("Regions enabled in your account.");
  });

  it("shows the saved choice ticked, with what the last scan found in each region", () => {
    const html = renderToStaticMarkup(<RegionPicker view={{ ...view, saved: ["eu-west-1", "eu-central-1"] }} busy={false} onSave={noop} onCancel={noop} />);
    expect(html).toContain("region-grid");
    expect(html).toMatch(/checked=""\/><span class="mono">eu-west-1<\/span>/);
    expect(html).toMatch(/checked=""\/><span class="mono">eu-central-1<\/span>/);
    expect(html).not.toMatch(/checked=""\/><span class="mono">ap-northeast-1<\/span>/);
    expect(html).toContain("blocked by organisation policy in 3 accounts");
    expect(html).toContain("Save regions");
  });

  it("says when the client file's regions win and why the list may be a fallback", () => {
    const html = renderToStaticMarkup(
      <RegionPicker view={{ ...view, clientFile: ["eu-west-1"], optionsFrom: "built-in list", error: "could not list the account's regions: AccessDenied" }} busy={false} onSave={noop} onCancel={noop} />,
    );
    expect(html).toContain("Your client file sets the regions (eu-west-1)");
    expect(html).toContain("built-in list");
    expect(html).toContain("AccessDenied");
  });
});
