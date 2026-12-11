import { useFilters } from "../lib/filters";
import { useApi } from "../lib/useApi";
import { useRedact } from "../lib/redact";

interface Facets {
  regions: { name: string; count: number }[];
  stages: { name: string; count: number }[];
}

function Chips({ label, items, chosen, onChange }: { label: string; items: { name: string; count: number }[]; chosen: string[]; onChange: (v: string[]) => void }) {
  if (items.length === 0) return null;
  const toggle = (n: string) => onChange(chosen.includes(n) ? chosen.filter((x) => x !== n) : [...chosen, n]);
  return (
    <span className="chips" role="group" aria-label={label}>
      <b>{label}</b>
      {items.map((i) => (
        <button key={i.name} type="button" className={"chip" + (chosen.includes(i.name) ? " on" : "")} aria-pressed={chosen.includes(i.name)} onClick={() => toggle(i.name)}>
          {i.name} <small>{i.count}</small>
        </button>
      ))}
    </span>
  );
}

/** Region and stage filter, shared by every screen that shows scanned data. */
export default function FilterBar() {
  const f = useFilters();
  const { url } = useRedact();
  const facets = useApi<Facets>(url("/api/v1/filters"));
  if (!facets.data) return null;
  return (
    <div className="filterbar">
      <Chips label="Stage" items={facets.data.stages ?? []} chosen={f.stages} onChange={f.setStages} />
      <Chips label="Region" items={facets.data.regions ?? []} chosen={f.regions} onChange={f.setRegions} />
      {f.active && <button type="button" onClick={f.clear}>Clear filters</button>}
      {f.active && <small className="muted">Shared network accounts and accounts that could not be scanned are always shown.</small>}
    </div>
  );
}
