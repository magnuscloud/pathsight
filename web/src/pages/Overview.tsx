import { useState } from "react";
import { Link } from "react-router-dom";
import FilterBar from "../components/FilterBar";
import { ago } from "../lib/format";
import { cellTone, percentText } from "../lib/insights";
import { presetLink } from "../lib/paths";
import { useRedact } from "../lib/redact";
import type { Overview as OverviewData, PostureCell } from "../lib/types";
import { useApi } from "../lib/useApi";

function Tile({ label, value, sub, to, tone }: { label: string; value: string | number; sub?: string; to?: string; tone?: string }) {
  const body = (
    <>
      <span className="muted small">{label}</span>
      <b className={tone}>{value}</b>
      {sub && <span className="muted small">{sub}</span>}
    </>
  );
  return to ? <Link className="card tile" to={to}>{body}</Link> : <div className="card tile">{body}</div>;
}

function Cell({ c, on, pick }: { c?: PostureCell; on: boolean; pick: () => void }) {
  if (!c) return <td className="cell empty">–</td>;
  return (
    <td className={`cell ${cellTone(c.percent)}${on ? " on" : ""}`}>
      <button type="button" onClick={pick} title={`${c.healthy} of ${c.total} paths reachable`}>
        <b>{percentText(c.percent)}</b>
        <span className="small">{c.networks} network{c.networks === 1 ? "" : "s"} · {c.healthy}/{c.total}</span>
      </button>
    </td>
  );
}

export default function Overview() {
  const { url } = useRedact();
  const o = useApi<OverviewData>(url("/api/v1/overview"));
  if (o.loading) return <p className="muted">Loading…</p>;
  if (o.error || !o.data) {
    return <section><h1>Overview</h1><p className="notice">{o.error ?? "No scan loaded."}</p></section>;
  }
  return <OverviewView d={o.data} />;
}

export function OverviewView({ d }: { d: OverviewData }) {
  const [sel, setSel] = useState<string>();
  const t = d.tiles;
  const cell = (stage: string, region: string) => d.posture.find((c) => c.stage === stage && c.region === region);
  const chosen = d.posture.find((c) => `${c.stage}|${c.region}` === sel);
  const label = (stage: string) => d.stages.find((s) => s.stage === stage)?.label ?? stage;
  return (
    <section className="overview">
      <div className="titlebar">
        <h1>Overview</h1>
        <span className="muted small">Last read {ago(d.scannedAt)} · calculated from the saved scan, read-only</span>
      </div>
      <FilterBar />
      <div className="cards tiles">
        <Tile label="Accounts scanned" value={`${t.accountsScanned} / ${t.accountsTotal}`}
          sub={t.permissionGaps ? `${t.permissionGaps} with permission gaps` : "no permission gaps"} tone={t.accountsFailed ? "warn-text" : ""} to="/diagnostics" />
        <Tile label="Networks" value={t.networks} sub={`${t.subnets} subnets · ${t.regions} region${t.regions === 1 ? "" : "s"}`} to="/topology" />
        <Tile label="Transit" value={t.attachments} sub={`attachments on ${t.transitHubs} hubs · ${t.routeProblems} route findings`} tone={t.routeProblems ? "warn-text" : ""} to="/findings" />
        <Tile label="Firewall rules read" value={t.rulesRead} sub={`${t.firewalls} firewalls · ${t.ruleIssues} to review`} tone={t.ruleIssues ? "warn-text" : ""} to="/firewall" />
        <Tile label="DNS zones" value={t.zones} sub={`${t.dnsIssues} issues · ${t.dnsHigh} not reachable from the hub`} tone={t.dnsHigh ? "bad" : ""} to="/dns-domains" />
        <Tile label="Healthy paths" value={percentText(d.healthy.percent)} sub={`${d.healthy.healthy} of ${d.healthy.total} paths`} tone={cellTone(d.healthy.percent) + "-text"} />
      </div>

      <h2>Path posture by stage and region</h2>
      {d.posture.length === 0 ? (
        <p className="notice">No workload networks to trace in this scan.</p>
      ) : (
        <table className="posture">
          <thead>
            <tr><th>Region</th>{d.stages.map((s) => <th key={s.stage}>{s.label}</th>)}</tr>
          </thead>
          <tbody>
            {d.regions.map((r) => (
              <tr key={r}>
                <th scope="row">{r}</th>
                {d.stages.map((s) => {
                  const k = `${s.stage}|${r}`;
                  return <Cell key={k} c={cell(s.stage, r)} on={sel === k} pick={() => setSel(sel === k ? undefined : k)} />;
                })}
              </tr>
            ))}
          </tbody>
        </table>
      )}
      <p className="muted small definition">{d.definition}</p>
      {chosen && (
        <div className="notice">
          <b>{label(chosen.stage)} · {chosen.region}:</b> {chosen.healthy} of {chosen.total} paths reachable.
          {chosen.failing && chosen.failing.length > 0 ? (
            <ul>
              {chosen.failing.map((f, i) => (
                <li key={i}>
                  <b>{f.from} → {f.to}</b>: {f.summary} <Link to={presetLink(f.trace)}>Trace it</Link>
                </li>
              ))}
            </ul>
          ) : <div>Every traced path is reachable.</div>}
        </div>
      )}

      <div className="split">
        <div>
          <h2>Top findings</h2>
          {d.topFindings.length === 0 ? <p className="notice">No findings from the checks that ran.</p> : (
            <ul className="toplist">
              {d.topFindings.map((f) => (
                <li key={f.id} className={`finding ${f.severity}`}>
                  <span className={`sev ${f.severity}`}>{f.severity}</span> {f.title}
                  {f.trace && <> · <Link to={presetLink(f.trace)}>trace</Link></>}
                </li>
              ))}
            </ul>
          )}
          <p className="small"><Link to="/findings">All findings</Link> · {d.findingCounts.high ?? 0} high, {d.findingCounts.medium ?? 0} medium, {d.findingCounts.low ?? 0} low</p>
        </div>
        <div>
          <h2>Dependency snapshot</h2>
          <table className="kv">
            <tbody>
              <tr><th>On-prem sites</th><td>{d.dependencies.sites}</td></tr>
              <tr><th>VPN connections</th><td>{d.dependencies.vpns}</td></tr>
              <tr><th>Direct Connect and ExpressRoute</th><td>{d.dependencies.circuits}</td></tr>
              <tr><th>DNS forwarding rules</th><td>{d.dependencies.forwardRules}</td></tr>
              <tr><th>Internet egress points</th><td>{d.dependencies.egress}</td></tr>
              <tr><th>Peerings</th><td>{d.dependencies.peerings}</td></tr>
              <tr><th>AWS and Azure linked</th><td>{d.dependencies.crossCloud ? "yes" : "no"}</td></tr>
            </tbody>
          </table>
        </div>
      </div>

      <h2>Collection runs</h2>
      <table>
        <thead><tr><th>Account</th><th>Stage</th><th>Status</th><th>Read</th><th>Resources</th><th>Gaps</th></tr></thead>
        <tbody>
          {d.runs.map((r) => (
            <tr key={r.account}>
              <td>{r.name || r.account}<div className="muted small">{r.provider === "azure" ? "Azure" : r.provider === "aws" ? "AWS" : r.provider} · {r.account}</div></td>
              <td>{r.stage}</td>
              <td><span className={`status ${r.status}`}>{r.status}</span>{r.lastError && <div className="errline" title={r.lastError}>{r.lastError}</div>}</td>
              <td>{ago(r.scannedAt)}{r.source === "cache" && <div className="muted small">from cache</div>}</td>
              <td>{r.resources}</td>
              <td>{r.skips ? `${r.skips} not read${r.denied ? ` (${r.denied} denied)` : ""}` : "–"}</td>
            </tr>
          ))}
        </tbody>
      </table>
      {d.notAvailable.length > 0 && (
        <p className="muted small">{d.notAvailable.join(" ")}</p>
      )}
    </section>
  );
}
