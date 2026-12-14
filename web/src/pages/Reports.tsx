import { useState } from "react";
import { Link } from "react-router-dom";
import FilterBar from "../components/FilterBar";
import TopologyMap from "../components/TopologyMap";
import { ago, plural } from "../lib/format";
import { useRedact } from "../lib/redact";
import { cloudName, currentScans, reportFileName, tierLabel } from "../lib/report";
import type { Finding, ResilienceReport, SavedScan, ScanDiff, Severity, TopoMap } from "../lib/types";
import { useApi } from "../lib/useApi";
import { fixGraph } from "../lib/normalize";

const sevLabel: Record<Severity, string> = { high: "High", medium: "Medium", low: "Low", unknown: "Unknown" };

function download(name: string, text: string) {
  const url = URL.createObjectURL(new Blob([text], { type: "text/markdown;charset=utf-8" }));
  const a = document.createElement("a");
  a.href = url;
  a.download = name;
  a.click();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}

function FindingLine({ f }: { f: Finding }) {
  return (
    <li>
      <b>{f.id}</b> <span className={`sev ${f.severity}`}>{sevLabel[f.severity]}</span> {f.title}
      {f.provider && <span className="muted"> · {cloudName(f.provider)}</span>}
    </li>
  );
}

export default function Reports() {
  const { url, redact, setRedact } = useRedact();
  const report = useApi<ResilienceReport>(url("/api/v1/report"));
  const graph = useApi<TopoMap>(url("/api/v1/topology/graph"), fixGraph);
  const scans = useApi<SavedScan[]>("/api/v1/scans");
  const [base, setBase] = useState<string>();
  const diff = useApi<ScanDiff>(base ? url(`/api/v1/report/compare?base=${encodeURIComponent(base)}`) : "");

  if (report.loading) return <p className="muted">Loading…</p>;
  if (report.error || !report.data) {
    return (
      <section>
        <h1>Reports</h1>
        <p className="notice">{report.error ?? "No scan loaded."} <Link to="/connect">Connect AWS</Link> or <Link to="/connect-azure">Connect Azure</Link> to scan.</p>
      </section>
    );
  }
  const r = report.data;
  const list = [...(scans.data ?? [])].sort((a, b) => b.scannedAt.localeCompare(a.scannedAt));
  const current = currentScans(list);
  const hasHybrid = r.hybrid.length > 0;
  const n = hasHybrid ? 4 : 3;

  return (
    <section className="reports">
      <h1>Reports</h1>
      <div className="no-print">
        <FilterBar />
        <p className="toolbar">
          <button className="primary" type="button" onClick={() => download(reportFileName(r.scannedAt, redact), r.markdown)}>Export Markdown</button>
          <button type="button" onClick={() => window.print()}>Export PDF</button>
          {redact ? (
            <span className="muted">This copy is redacted: names, IDs and addresses show as placeholders. <a href="#" onClick={(e) => { e.preventDefault(); setRedact(false); }}>Show real values</a></span>
          ) : (
            <span className="muted">
              <a href="#" onClick={(e) => { e.preventDefault(); setRedact(true); }}>Make a redacted copy</a> to share outside the team.
            </span>
          )}
        </p>
        <p className="muted small">Built from the saved scan; no AWS or Azure calls. Export PDF opens the print dialog: choose Save as PDF.</p>
      </div>

      <article className="report-doc">
        <h2 className="doc-title">{r.title}</h2>
        <p className="muted">
          Scan {new Date(r.scannedAt).toLocaleString()} · {cloudName(r.provider)} · {r.scanned} of {plural(r.accounts, "account")} scanned · ruleset {r.ruleset} ·{" "}
          <b>CALCULATED</b>, not verified with live traffic
        </p>
        {r.demo && <p className="notice warn small">Demo data: made-up estate, no AWS or Azure calls were made.</p>}

        <h3>1. Summary</h3>
        <p>{r.summary}</p>
        {r.unscanned.length > 0 && <p className="muted">Not scanned: {r.unscanned.join(", ")}.</p>}
        <div className="cards">
          {(["high", "medium", "low", "unknown"] as Severity[]).map((s) => (
            <div className={`card sev-card ${s}`} key={s}><b>{r.counts[s] ?? 0}</b><span>{sevLabel[s]}</span></div>
          ))}
        </div>

        <h3>2. Topology</h3>
        <p>
          {plural(r.topology.networks, "network")}, {plural(r.topology.hubs, "hub")}, {plural(r.topology.firewalls, "firewall")} and {plural(r.topology.links, "hybrid link")}
          {(r.topology.down > 0 || r.topology.unknown > 0) && `; ${plural(r.topology.down, "connection")} down or broken, ${r.topology.unknown} unknown`}.
        </p>
        {graph.data && graph.data.nodes.length > 0 && <TopologyMap map={graph.data} />}
        <ul className="small">
          {r.hubs.length > 0 && <li>Hubs: {r.hubs.join("; ")}</li>}
          {r.firewalls.length > 0 && <li>Firewalls: {r.firewalls.join("; ")}</li>}
          {r.sites.length > 0 && <li>On-prem sites: {r.sites.join(", ")}</li>}
        </ul>

        {hasHybrid && (
          <>
            <h3>3. Hybrid connectivity</h3>
            <table>
              <thead><tr><th>Entry point</th><th>Cloud</th><th>Resilience</th><th>Links</th><th>Locations</th></tr></thead>
              <tbody>
                {r.hybrid.map((h) => (
                  <tr key={h.provider + h.name}>
                    <td>{h.name}</td><td>{cloudName(h.provider)}</td><td>{tierLabel[h.tier] ?? h.tier}</td><td>{h.links}</td><td>{h.locations}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </>
        )}

        <h3>{n}. Findings</h3>
        {r.findings.length === 0 && <p>No findings.</p>}
        {r.findings.map((f) => (
          <div className={`finding ${f.severity}`} key={f.id}>
            <h4>{f.id} · <span className={`sev ${f.severity}`}>{sevLabel[f.severity]}</span> · {f.title}</h4>
            <p>{f.summary}</p>
            {f.evidence && f.evidence.length > 0 && <ul className="small">{f.evidence.map((e) => <li key={e}>{e}</li>)}</ul>}
            <p><b>Impact:</b> {f.impact}</p>
            <p><b>Fix:</b> {f.fix}</p>
          </div>
        ))}

        {r.skippedChecks.length > 0 && (
          <>
            <h3>{n + 1}. Checks not run</h3>
            <ul>{r.skippedChecks.map((c) => <li key={c.rule}>{c.title}: <span className="muted">{c.reason}</span></li>)}</ul>
          </>
        )}
      </article>

      <div className="no-print">
        <h2>Saved scans</h2>
        {scans.error && <p className="notice warn">{scans.error}</p>}
        <table>
          <thead><tr><th>Scan</th><th>When</th><th>Cloud</th><th>Accounts</th><th></th></tr></thead>
          <tbody>
            {list.map((s) => (
              <tr key={s.id}>
                <td>{s.name || s.id}</td>
                <td>{new Date(s.scannedAt).toLocaleString()} <span className="muted">· {ago(s.scannedAt)}</span></td>
                <td>{cloudName(s.provider)}</td>
                <td>{s.accounts}{s.skipped > 0 && <span className="muted"> · {plural(s.skipped, "call")} not read</span>}</td>
                <td>
                  {current.has(s.id) ? (
                    <span className="muted">in this report</span>
                  ) : (
                    <button type="button" className={base === s.id ? "primary" : ""} onClick={() => setBase(base === s.id ? undefined : s.id)}>
                      {base === s.id ? "Comparing" : "Compare"}
                    </button>
                  )}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
        {list.length < 2 && <p className="muted">Each scan is saved. Once there are two, compare them here to see new and resolved findings.</p>}

        {base && diff.loading && <p className="muted">Comparing…</p>}
        {base && diff.error && <p className="notice warn">{diff.error}</p>}
        {base && diff.data && (
          <div className="notice compare">
            <div><b>Compared with {ago(diff.data.base.scannedAt)}</b> ({new Date(diff.data.base.scannedAt).toLocaleString()}): {diff.data.summary}</div>
            {diff.data.note && <div className="muted">{diff.data.note}</div>}
            {diff.data.new.length > 0 && (<><div className="small"><b>New findings</b></div><ul>{diff.data.new.map((f) => <FindingLine key={f.id} f={f} />)}</ul></>)}
            {diff.data.resolved.length > 0 && (<><div className="small"><b>Resolved</b> <span className="muted">(numbered as in the earlier scan)</span></div><ul>{diff.data.resolved.map((f) => <FindingLine key={f.id} f={f} />)}</ul></>)}
            {diff.data.nowScanned.length > 0 && <div><b>Now scanned:</b> {diff.data.nowScanned.join(", ")}</div>}
            {diff.data.noLongerScanned.length > 0 && <div><b>No longer scanned:</b> {diff.data.noLongerScanned.join(", ")}</div>}
            {diff.data.networksAdded.length > 0 && <div><b>Networks added:</b> {diff.data.networksAdded.join(", ")}</div>}
            {diff.data.networksRemoved.length > 0 && <div><b>Networks removed:</b> {diff.data.networksRemoved.join(", ")}</div>}
            <div className="muted small">{plural(diff.data.unchanged, "finding")} unchanged.</div>
          </div>
        )}
      </div>
    </section>
  );
}
