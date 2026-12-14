import { Link } from "react-router-dom";
import { ago, plural, roleLabel } from "../lib/format";
import type { Estate, Summary } from "../lib/types";
import { useApi } from "../lib/useApi";
import { fixEstate, fixSummary } from "../lib/normalize";
import { usePaged } from "../components/Paged";
import { useRedact } from "../lib/redact";
import FilterBar from "../components/FilterBar";

const rank = (s?: string) => (s === "failed" ? 0 : s === "partial" ? 1 : 2);

export default function Topology() {
  const { url } = useRedact();
  const summary = useApi<Summary>(url("/api/v1/summary"), fixSummary);
  const estate = useApi<Estate>(url("/api/v1/estate"), fixEstate);
  const accounts = usePaged(estate.data?.accounts ?? [], (a, q) => `${a.name} ${a.id} ${a.stage ?? ""}`.toLowerCase().includes(q));
  const skipped = usePaged(estate.data?.skipped ?? [], (k, q) => `${k.account} ${k.service} ${k.call ?? ""} ${k.error}`.toLowerCase().includes(q));

  if (summary.loading || estate.loading) return <p className="muted">Loading…</p>;
  if (summary.error || !summary.data || !estate.data) {
    return (
      <section>
        <h1>Topology</h1>
        <p className="notice">{summary.error ?? estate.error ?? "No scan loaded."} <Link to="/connect">Connect AWS</Link> to sign in and scan.</p>
      </section>
    );
  }
  const s = summary.data;
  const e = estate.data;
  const cards: [string, string][] = [
    ["accounts", "Accounts"], ["vpcs", "VPCs"], ["transitGateways", "Transit Gateways"], ["tgwAttachments", "TGW attachments"],
    ["dxConnections", "Direct Connect links"], ["firewalls", "Network Firewalls"], ["resolverRules", "Resolver rules"], ["hostedZones", "Hosted zones"],
  ];
  return (
    <section>
      <h1>Topology</h1>
      <FilterBar />
      <p className="muted">
        {s.name} · scanned {new Date(s.scannedAt).toLocaleString()} · {s.regions.join(", ") || "no regions yet"}
      </p>
      <div className="cards">
        {cards.map(([k, label]) => (
          <div className="card" key={k}>
            <b>{s.counts[k] ?? 0}</b>
            <span>{label}</span>
          </div>
        ))}
      </div>

      {(s.skipped > 0 || s.unscannedAccounts > 0) && (
        <p className="notice warn">
          {plural(s.skipped, "call")} could not be read
          {s.unscannedAccounts > 0 && ` and ${plural(s.unscannedAccounts, "account")} could not be scanned`}. Skipped checks are never shown as passed.
        </p>
      )}

      <h2>Accounts</h2>
      <table>
        <thead>
          <tr><th>Name</th><th>ID</th><th>Stage</th><th>Role</th><th>Scan result</th><th>Read</th></tr>
        </thead>
        <tbody>
          {[...accounts.rows].sort((x, y) => rank(x.status) - rank(y.status)).map((a) => (
            <tr key={a.id}>
              <td>{a.name}</td>
              <td className="mono">{a.id}</td>
              <td>{a.stage ?? "—"}{a.stagePinned && " (set)"}</td>
              <td>{roleLabel(a.role)}{a.pinned && " (set in client file)"}</td>
              <td>
                <span className={`status ${a.status ?? "ok"}`}>{(a.status ?? (a.scanned ? "ok" : "failed")).toUpperCase()}</span>
                {a.skips ? <span className="muted"> {plural(a.skips, "call")} not read</span> : null}
                {a.lastError && <div className="errline" title={a.lastError}>{a.lastError}</div>}
              </td>
              <td className="muted">{a.source === "cache" ? "from cache, " : ""}{ago(a.scannedAt)}</td>
            </tr>
          ))}
        </tbody>
      </table>
      {accounts.controls("accounts")}

      {s.onPrem.length > 0 && (
        <>
          <h2>On-prem boundaries</h2>
          <table>
            <thead><tr><th>Site</th><th>CIDRs</th><th>Source</th></tr></thead>
            <tbody>
              {s.onPrem.map((o) => (
                <tr key={o.name}><td>{o.name}</td><td className="mono">{o.cidrs.join(", ")}</td><td>{o.source}</td></tr>
              ))}
            </tbody>
          </table>
        </>
      )}

      {(e.skipped?.length ?? 0) > 0 && (
        <>
          <h2>Skipped</h2>
          <table>
            <thead><tr><th>Account</th><th>Service</th><th>Call</th><th>Reason</th></tr></thead>
            <tbody>
              {skipped.rows.map((k, i) => (
                <tr key={i}><td className="mono">{k.account}</td><td>{k.service}</td><td>{k.call}</td><td className="muted">{k.error}</td></tr>
              ))}
            </tbody>
          </table>
          {skipped.controls("skipped calls")}
        </>
      )}
    </section>
  );
}
