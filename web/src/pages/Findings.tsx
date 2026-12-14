import { useState } from "react";
import { Link } from "react-router-dom";
import FilterBar from "../components/FilterBar";
import { presetLink } from "../lib/paths";
import { useRedact } from "../lib/redact";
import type { Finding, FindingsReport, Severity } from "../lib/types";
import { useApi } from "../lib/useApi";

const severities: Severity[] = ["high", "medium", "low", "unknown"];
const sevLabel: Record<Severity, string> = { high: "High", medium: "Medium", low: "Low", unknown: "Unknown" };

function FindingCard({ f }: { f: Finding }) {
  const connect = f.rule === "coverage" ? (f.provider === "azure" ? "/connect-azure" : "/connect") : "";
  return (
    <article className={`finding ${f.severity}`}>
      <h3>
        {f.id} · <span className={`sev ${f.severity}`}>{sevLabel[f.severity]}</span> · {f.title}
        {f.provider && <small className="muted"> · {f.provider === "azure" ? "Azure" : f.provider === "aws" ? "AWS" : f.provider}</small>}
      </h3>
      <p>{f.summary}</p>
      {f.evidence && f.evidence.length > 0 && (
        <>
          <b className="small">Evidence</b>
          <ul>{f.evidence.map((e) => <li key={e}>{e}</li>)}</ul>
        </>
      )}
      <p><b>Impact:</b> {f.impact}</p>
      <p><b>Fix:</b> {f.fix}</p>
      {(f.trace || connect) && (
        <p className="chips">
          {f.trace && <Link className="chip" to={presetLink(f.trace)}>Trace {f.trace.label} in Path Analyzer</Link>}
          {connect && <Link className="chip" to={connect}>Open {connect === "/connect" ? "Connect AWS" : "Connect Azure"}</Link>}
        </p>
      )}
    </article>
  );
}

export default function Findings() {
  const { url } = useRedact();
  const report = useApi<FindingsReport>(url("/api/v1/findings"));
  const [only, setOnly] = useState<Severity>();
  if (report.loading) return <p className="muted">Loading…</p>;
  if (report.error || !report.data) {
    return <section><h1>Findings</h1><p className="notice">{report.error ?? "No scan loaded."}</p></section>;
  }
  const r = report.data;
  const shown = only ? r.findings.filter((f) => f.severity === only) : r.findings;
  const skipped = r.checks.filter((c) => !c.ran);
  return (
    <section className="findings">
      <h1>Findings</h1>
      <FilterBar />
      <div className="counts" role="group" aria-label="Severity">
        {severities.map((s) => (
          <button key={s} type="button" className={only === s ? "on" : ""} onClick={() => setOnly(only === s ? undefined : s)}>
            <span className={`sev ${s}`}>{sevLabel[s]}</span> {r.counts[s] ?? 0}
          </button>
        ))}
      </div>
      <p className="muted small">
        Rules are versioned (ruleset {r.ruleset}). Skipped checks are never shown as passed. Every finding is calculated from the saved scan.
      </p>
      {shown.length === 0 && <p className="notice">{only ? `No ${sevLabel[only].toLowerCase()} findings.` : "No findings from the checks that ran."}</p>}
      {shown.map((f) => <FindingCard key={f.id} f={f} />)}

      <h2>Checks</h2>
      <table>
        <thead><tr><th>Check</th><th>Result</th><th>Findings</th></tr></thead>
        <tbody>
          {r.checks.map((c) => (
            <tr key={c.rule}>
              <td>{c.title}</td>
              <td>{c.ran ? <span className="status tone-ok">ran</span> : <><span className="status unknown">skipped</span> <span className="muted small">{c.reason}</span></>}</td>
              <td>{c.ran ? c.found : "–"}</td>
            </tr>
          ))}
        </tbody>
      </table>
      {skipped.length > 0 && <p className="muted small">{skipped.length} check(s) skipped: there was nothing in the scan for them to look at.</p>}
    </section>
  );
}
