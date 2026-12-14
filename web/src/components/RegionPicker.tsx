import { useState } from "react";
import { isBlocked, notBlocked, regionNote, startingPick, withResources, type RegionsView } from "../lib/regions";

const FROM: Record<string, string> = {
  account: "Regions enabled in your account.",
  "last scan": "Regions read by the last scan (the account could not be asked).",
  "built-in list": "A built-in list of AWS regions. Sign in and choose an account to see the regions enabled for you.",
};

// RegionPicker edits the saved region choice: every enabled region, or only the ticked ones.
export default function RegionPicker({
  view,
  busy,
  onSave,
  onCancel,
}: {
  view: RegionsView;
  busy: boolean;
  onSave: (regions: string[]) => void;
  onCancel: () => void;
}) {
  const [mode, setMode] = useState<"all" | "some">(view.saved.length > 0 ? "some" : "all");
  const [picked, setPicked] = useState<string[]>(() => startingPick(view));
  const blocked = view.options.filter(isBlocked);
  const toggle = (name: string, on: boolean) => setPicked((p) => (on ? [...p.filter((r) => r !== name), name] : p.filter((r) => r !== name)));

  return (
    <div className="notice regions">
      {view.clientFile.length > 0 && (
        <p className="notice warn">
          Your client file sets the regions ({view.clientFile.join(", ")}), and it wins over the choice made here. To use this choice, remove{" "}
          <code>regions</code> from the <code>pathsight:</code> block of the client file.
        </p>
      )}
      {blocked.length > 0 && (
        <p>
          The last scan was refused in every call in {blocked.map((o) => o.name).join(", ")}
          {blocked.some((o) => o.policy) ? ", which looks like an organisation policy (SCP) that blocks those regions" : ""}. Leave them out to keep
          them off the Skipped list.
        </p>
      )}
      <p className="row" role="radiogroup" aria-label="Regions to scan">
        <label><input type="radio" name="region-mode" checked={mode === "all"} onChange={() => setMode("all")} /> Every enabled region</label>
        <label><input type="radio" name="region-mode" checked={mode === "some"} onChange={() => setMode("some")} /> Only these regions</label>
      </p>
      {mode === "some" && (
        <>
          <p className="row">
            <button type="button" disabled={withResources(view.options).length === 0} onClick={() => setPicked(withResources(view.options))}>Regions with resources</button>
            <button type="button" disabled={blocked.length === 0} onClick={() => setPicked(notBlocked(view.options))}>All except blocked</button>
            <button type="button" onClick={() => setPicked(view.options.map((o) => o.name))}>All</button>
            <button type="button" onClick={() => setPicked([])}>None</button>
          </p>
          <div className="region-grid">
            {view.options.map((o) => (
              <label key={o.name} className={isBlocked(o) ? "blocked" : undefined}>
                <input type="checkbox" checked={picked.includes(o.name)} onChange={(e) => toggle(o.name, e.target.checked)} />
                <span className="mono">{o.name}</span>
                <span className={isBlocked(o) ? "bad small" : "muted small"}>{regionNote(o)}</span>
              </label>
            ))}
          </div>
        </>
      )}
      <p className="muted small">
        {FROM[view.optionsFrom] ?? ""}
        {view.error && ` ${view.error}`}
      </p>
      <p className="row">
        <button className="primary" disabled={busy || (mode === "some" && picked.length === 0)} onClick={() => onSave(mode === "all" ? [] : [...picked].sort())}>
          {mode === "some" && picked.length === 0 ? "Choose at least one region" : "Save regions"}
        </button>
        <button type="button" disabled={busy} onClick={onCancel}>Cancel</button>
      </p>
    </div>
  );
}
