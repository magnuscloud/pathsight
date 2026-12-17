import { useState } from "react";
import { Link } from "react-router-dom";
import FilterBar from "../components/FilterBar";
import { useRedact } from "../lib/redact";
import type { DNSHealth } from "../lib/types";
import { useApi } from "../lib/useApi";

const issueLabel: Record<string, string> = {
  "missing-hub": "Not linked to the hub",
  overlap: "Overlapping zones",
  "forward-overlap": "Zone and forwarding rule overlap",
  empty: "Empty zone",
  unassociated: "Not linked to any network",
  naming: "Outside the naming convention",
  legacy: "Still on a legacy domain",
  "rule-not-associated": "Forwarding rule not used everywhere",
};

export default function DNSDomains() {
  const { url } = useRedact();
  const dns = useApi<DNSHealth>(url("/api/v1/dns/health"));
  if (dns.loading) return <p className="muted">Loading…</p>;
  if (dns.error || !dns.data) {
    return <section><h1>DNS &amp; domains</h1><p className="notice">{dns.error ?? "No scan loaded."}</p></section>;
  }
  return <DNSDomainsView d={dns.data} />;
}

export function DNSDomainsView({ d }: { d: DNSHealth }) {
  const [q, setQ] = useState("");
  const c = d.counts;
  const zones = d.zones.filter((z) => !q.trim() || z.domain.toLowerCase().includes(q.trim().toLowerCase()));
  return (
    <section className="dnsdomains">
      <div className="titlebar">
        <h1>DNS &amp; domains</h1>
        <span className="muted small">Private zones, where they are linked and how names are forwarded. <Link to="/dns">Resolve a name</Link></span>
      </div>
      <FilterBar />
      <div className="cards tiles">
        <div className="card tile"><span className="muted small">Private zones</span><b>{c.privateZones}</b><span className="muted small">{c.publicZones} public</span></div>
        <div className="card tile"><span className="muted small">Not linked to the hub</span><b className={c.missingHub ? "bad" : ""}>{c.missingHub}</b><span className="muted small">on-prem cannot resolve them</span></div>
        <div className="card tile"><span className="muted small">Overlaps</span><b className={c.overlaps ? "warn-text" : ""}>{c.overlaps}</b><span className="muted small">zones that hide each other</span></div>
        <div className="card tile"><span className="muted small">Naming</span><b className={c.offNaming + c.legacy ? "warn-text" : ""}>{c.offNaming + c.legacy}</b><span className="muted small">{c.legacy} legacy · {c.offNaming} off-convention</span></div>
        <div className="card tile"><span className="muted small">Forwarded domains</span><b>{c.forwardedRules}</b><span className="muted small">{c.empty} empty · {c.unassociated} unlinked zones</span></div>
      </div>

      <h2>Issues</h2>
      {d.issues.length === 0 ? <p className="notice">No DNS issues found in this scan.</p> : d.issues.map((i, n) => (
        <article key={n} className={`finding ${i.severity}`}>
          <h3><span className={`sev ${i.severity}`}>{i.severity}</span> · {issueLabel[i.kind] ?? i.kind} · <span className="mono">{i.domain}</span></h3>
          <p>{i.detail}</p>
          <p><b>Fix:</b> {i.fix}</p>
        </article>
      ))}

      <h2>Zones</h2>
      <div className="row"><input value={q} onChange={(e) => setQ(e.target.value)} placeholder="Filter by domain" aria-label="Filter zones" /></div>
      <table>
        <thead><tr><th>Domain</th><th>Owner</th><th>Records</th><th>Linked networks</th><th>Hub</th><th>Status</th></tr></thead>
        <tbody>
          {zones.map((z) => (
            <tr key={z.id} className={z.status === "fail" ? "bad" : ""}>
              <td className="mono">{z.domain}<div className="muted small">{z.private ? "private" : "public"} · {z.provider === "azure" ? "Azure" : "AWS"}</div></td>
              <td>{z.accountName || z.account}</td>
              <td>{z.records}</td>
              <td>{z.vpcs.length ? z.vpcs.join(", ") : "–"}</td>
              <td>{z.private ? (z.hubLinked ? <span className="status tone-ok">linked</span> : <span className="status tone-bad">missing</span>) : "–"}</td>
              <td>
                <span className={`status ${z.status === "ok" ? "tone-ok" : z.status === "warn" ? "tone-warn" : "tone-bad"}`}>{z.status}</span>
                {z.problems.length > 0 && <div className="muted small">{z.problems.join("; ")}</div>}
              </td>
            </tr>
          ))}
        </tbody>
      </table>

      <h2>Forwarding to on-prem</h2>
      {d.forwarded.length === 0 ? <p className="muted">No forwarding rules in this scan.</p> : (
        <table>
          <thead><tr><th>Domain</th><th>Sent to</th><th>Used by</th><th>Not used by</th></tr></thead>
          <tbody>
            {d.forwarded.map((f) => (
              <tr key={`${f.provider}|${f.domain}`}>
                <td className="mono">{f.domain}</td>
                <td className="mono">{f.targets.join(", ")}</td>
                <td>{f.vpcs.length ? f.vpcs.join(", ") : "–"}</td>
                <td className={f.missing.length ? "warn-text" : ""}>{f.missing.length ? f.missing.join(", ") : "–"}</td>
              </tr>
            ))}
          </tbody>
        </table>
      )}

      <h2>Conventions checked</h2>
      <table className="kv">
        <tbody>
          <tr><th>Hub networks</th><td>{d.hubVpcs.length ? d.hubVpcs.join(", ") : "none found"}<div className="muted small">from {d.hubSource}</div></td></tr>
          <tr><th>Expected zone domains</th><td>{d.zoneSuffixes?.length ? d.zoneSuffixes.join(", ") : <span className="muted">not set (pathsight.profile.dns.zone_suffixes), so naming is not checked</span>}</td></tr>
          <tr><th>Legacy domains</th><td>{d.legacySuffixes?.length ? d.legacySuffixes.join(", ") : <span className="muted">not set (pathsight.profile.dns.legacy_suffixes)</span>}</td></tr>
        </tbody>
      </table>
      {d.notAvailable.length > 0 && <p className="muted small">{d.notAvailable.join(" ")}</p>}
    </section>
  );
}
