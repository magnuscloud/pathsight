import { ago, plural } from "../lib/format";
import { useRedact } from "../lib/redact";
import type { Diagnostics as Report } from "../lib/types";
import { useApi } from "../lib/useApi";
import { fixDiagnostics } from "../lib/normalize";
import FilterBar from "../components/FilterBar";

// Large type and few columns on purpose: this screen is meant to be read from
// a phone photo of a laptop screen. Quote the S1, S2... codes when reporting.
export default function Diagnostics() {
  const { url, redact } = useRedact();
  const r = useApi<Report>(url("/api/v1/diagnostics"), fixDiagnostics);
  if (r.loading) return <p className="muted">Loading…</p>;
  if (r.error || !r.data) return <section className="diag"><h1>Diagnostics</h1><p className="notice">{r.error ?? "No scan loaded."}</p></section>;
  const d = r.data;
  return (
    <section className="diag">
      <h1>Diagnostics</h1>
      <FilterBar />
      <p className="big">
        PathSight {d.version} ({d.commit}){d.demo && " · demo"} · {d.redacted ? "REDACTED" : "NOT redacted"}
      </p>
      {!redact && !d.redacted && <p className="notice warn">Turn on Redact (left) before photographing this screen.</p>}
      <p className="big">Scan: {d.scan}</p>
      <p className="big">{d.scannedAt}</p>
      <p className="big">
        {plural(d.accounts, "account")} ({d.unscanned} not scanned) · {plural(d.regions, "region")}
      </p>
      <p className="big">
        Read: {d.counts.vpcs} VPCs · {d.counts.transitGateways} TGWs · {d.counts.tgwAttachments} attachments · {d.counts.dxConnections} DX links ·{" "}
        {d.counts.firewalls} firewalls · {d.counts.hostedZones} zones
      </p>
      <p className="big">
        Skipped: <b className={d.denied > 0 ? "bad" : ""}>{d.denied} denied</b> · <b className={d.errors > 0 ? "bad" : ""}>{d.errors} errors</b>
      </p>
      <p className="big">
        Accounts: {d.accountStatus.ok ?? 0} ok · <b className={(d.accountStatus.partial ?? 0) > 0 ? "bad" : ""}>{d.accountStatus.partial ?? 0} partial</b> ·{" "}
        <b className={(d.accountStatus.failed ?? 0) > 0 ? "bad" : ""}>{d.accountStatus.failed ?? 0} failed</b> · {d.cachedAccounts} from cache
      </p>
      {d.accountRows.filter((a) => a.status !== "ok").map((a, i) => (
        <div className="issue" key={a.id}>
          <div className="big"><b>{a.status.toUpperCase()}</b> · {a.name} · {a.skips} not read · {ago(a.scannedAt)}</div>
          <div className="msg">{a.error}</div>
          <div className="muted mono">{a.id} #{i + 1}</div>
        </div>
      ))}
      {d.issues.length === 0 && <p className="big">Nothing was skipped.</p>}
      {d.issues.map((i) => (
        <div className="issue" key={i.code}>
          <div className="big">
            <b>{i.code}</b> · {i.kind.toUpperCase()} · {i.service}:{i.call} · ×{i.count}
          </div>
          <div className="big mono">{i.awsCode}</div>
          <div className="msg">{i.message}</div>
          <div className="muted">accounts: {i.accounts.join(", ")}{i.regions && i.regions.length > 0 && ` · ${i.regions.join(", ")}`}</div>
        </div>
      ))}
    </section>
  );
}
