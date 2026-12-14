import { useEffect, useState } from "react";
import { Link, useSearchParams } from "react-router-dom";
import FilterBar from "../components/FilterBar";
import { presetEnds, presetFromQuery, tracePath, type End } from "../lib/paths";
import { useRedact } from "../lib/redact";
import { mapLink } from "../lib/topology";
import type { Hop, PathChoices, Preset, TracePath, TraceResult } from "../lib/types";
import { useApi } from "../lib/useApi";

const verdictText: Record<TraceResult["verdict"], string> = {
  reachable: "reachable",
  "not-reachable": "not reachable",
  unknown: "unknown",
};

const statusTone: Record<Hop["status"], string> = {
  ok: "",
  warn: "tone-warn",
  blocked: "tone-bad",
  unknown: "unknown",
  assumed: "unknown",
};

function EndPicker({ label, value, onChange, choices }: { label: string; value: End; onChange: (e: End) => void; choices: PathChoices }) {
  const pick = (place: string) => {
    const p = place.startsWith("vpc:")
      ? choices.clouds.find((c) => `vpc:${c.id}` === place)
      : choices.sites.find((s) => `site:${s.id}` === place);
    onChange({ place, ip: p ? p.example : value.ip });
  };
  return (
    <fieldset className="end">
      <legend>{label}</legend>
      <select value={value.place} onChange={(ev) => pick(ev.target.value)} aria-label={`${label} network`}>
        <optgroup label="VPCs and VNets">
          {choices.clouds.map((c) => (
            <option key={c.id} value={`vpc:${c.id}`}>{c.name}{c.provider === "azure" ? " (Azure)" : ""}</option>
          ))}
        </optgroup>
        {choices.sites.length > 0 && (
          <optgroup label="On-prem">
            {choices.sites.map((s) => <option key={s.id} value={`site:${s.id}`}>on-prem {s.name}</option>)}
          </optgroup>
        )}
        <option value="ip">Any address (worked out from the IP)</option>
      </select>
      <input value={value.ip} onChange={(ev) => onChange({ ...value, ip: ev.target.value })} placeholder="10.20.1.15" aria-label={`${label} IP address`} />
    </fieldset>
  );
}

function PathTable({ title, path }: { title: string; path: TracePath }) {
  if (path.verdict === "not-computed") {
    return (
      <>
        <h2>{title}</h2>
        <p className="muted">{path.reason || "Not computed."}</p>
      </>
    );
  }
  return (
    <>
      <h2>
        {title}{" "}
        <span className={`status ${path.verdict === "reached" ? "tone-ok" : path.verdict === "unknown" ? "unknown" : "tone-bad"}`}>{path.verdict}</span>
      </h2>
      <table className="hops">
        <thead><tr><th>#</th><th>Hop</th><th>Where</th><th>Decided by</th><th>Firewall</th></tr></thead>
        <tbody>
          {path.hops.map((h, i) => (
            <tr key={i} className={h.status === "blocked" ? "bad" : ""}>
              <td>{i + 1}</td>
              <td>
                {h.title}
                {h.provider && <small className="muted"> · {h.provider === "azure" ? "Azure" : "AWS"}</small>}
              </td>
              <td>{h.where}</td>
              <td>
                {h.decidedBy}
                {h.note && <div className="muted small">{h.note}</div>}
              </td>
              <td>
                {h.firewall ?? "–"}
                {h.status !== "ok" && <> <span className={`status ${statusTone[h.status]}`}>{h.status.toUpperCase()}</span></>}
              </td>
            </tr>
          ))}
        </tbody>
      </table>
      {path.reason && path.verdict !== "reached" && <p className={path.verdict === "unknown" ? "notice" : "notice warn"}>{path.reason}</p>}
    </>
  );
}

export default function PathAnalyzer() {
  const { url, redact } = useRedact();
  const [query, setQuery] = useSearchParams();
  const choices = useApi<PathChoices>(url("/api/v1/paths/options"));
  const [from, setFrom] = useState<End>({ place: "ip", ip: "" });
  const [to, setTo] = useState<End>({ place: "ip", ip: "" });
  const [asked, setAsked] = useState<string>();

  // Start from a link (?from=…&to=…), or else from the first preset.
  useEffect(() => {
    const c = choices.data;
    if (!c) return;
    const linked = presetFromQuery(query);
    const start = linked ?? c.presets[0];
    if (!start) {
      if (c.clouds[0]) setFrom({ place: `vpc:${c.clouds[0].id}`, ip: c.clouds[0].example });
      return;
    }
    const ends = presetEnds(start);
    setFrom(ends.from);
    setTo(ends.to);
    if (linked) setAsked(tracePath(ends.from, ends.to));
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [choices.data]);

  const result = useApi<TraceResult>(asked ? url(asked) : "");
  if (choices.loading) return <p className="muted">Loading…</p>;
  if (choices.error || !choices.data) {
    return <section><h1>Path Analyzer</h1><p className="notice">{choices.error ?? "No scan loaded."}</p></section>;
  }
  const c = choices.data;
  const run = (f = from, t = to) => {
    if (!f.ip.trim() && f.place === "ip") return;
    setAsked(tracePath(f, t));
  };
  const usePreset = (p: Preset) => {
    const ends = presetEnds(p);
    setFrom(ends.from);
    setTo(ends.to);
    setQuery({}, { replace: true });
    run(ends.from, ends.to);
  };
  const r = asked ? result.data : undefined;
  const flow = asked ? presetFromQuery(new URLSearchParams(asked.split("?")[1] ?? "")) : undefined;

  return (
    <section className="paths">
      <h1>Path Analyzer</h1>
      <FilterBar />
      <form className="form" onSubmit={(ev) => { ev.preventDefault(); run(); }}>
        <EndPicker label="Source" value={from} onChange={setFrom} choices={c} />
        <EndPicker label="Destination" value={to} onChange={setTo} choices={c} />
        <button className="primary" type="submit">Trace</button>
      </form>
      {redact && <p className="muted small">Redact is on: addresses show as placeholders, such as NET-05+10 (the 10th address of the range NET-05). Placeholders can be traced like real addresses.</p>}
      {c.presets.length > 0 && (
        <p className="chips">
          <span className="muted">Try</span>
          {c.presets.map((p) => <button key={p.label} type="button" className="chip" onClick={() => usePreset(p)}>{p.label}</button>)}
        </p>
      )}

      {asked && result.loading && <p className="muted">Tracing…</p>}
      {asked && result.error && <p className="notice warn">{result.error}</p>}
      {r && (
        <>
          <div className={`notice verdict ${r.verdict}`}>
            <div><b>Flow:</b> {r.flow} · <b>{r.from.label}</b> → <b>{r.to.label}</b></div>
            <div>
              <b>Verdict: {verdictText[r.verdict]} (calculated)</b> · {r.summary}
              {r.asymmetric && <> <span className="status tone-warn">⚠ asymmetric</span></>}
              {r.bypass && <> <span className="status tone-bad">bypasses {r.bypass}</span></>}
            </div>
            <div className="muted small">
              Calculated from saved routes, not verified with live traffic. {flow && <Link to={mapLink({ ...flow, label: `${r.from.label} → ${r.to.label}` })}>Show on the map</Link>}
            </div>
          </div>
          <PathTable title="Forward path" path={r.forward} />
          <PathTable title="Return path" path={r.return} />
          {r.notes && r.notes.length > 0 && (
            <div className="notice warn">
              {r.notes.length === 1 ? r.notes[0] : <ul>{r.notes.map((n) => <li key={n}>{n}</li>)}</ul>}
            </div>
          )}
        </>
      )}
    </section>
  );
}
