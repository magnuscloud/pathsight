import { useCallback, useEffect, useState } from "react";
import { Link } from "react-router-dom";
import { get, post } from "../lib/api";
import { ago, needsScan, plural } from "../lib/format";
import { useRedact } from "../lib/redact";
import DemoAccounts from "../components/DemoAccounts";
import type { AzureStatus, Info, ScanCache } from "../lib/types";

const API = "/api/v1/setup/azure/";
const STAGES = ["prod", "uat", "test", "dev", "nonprod", "sandbox", "shared"];

function LastScan({ c }: { c?: ScanCache }) {
  if (!c) return <span className="muted">not scanned yet</span>;
  const label = { ok: "OK", partial: "PARTIAL", failed: "FAILED" }[c.status];
  return (
    <div>
      <span className={`status ${c.status}`}>{label}</span> <span className="muted">{ago(c.scannedAt)}</span>
      {c.skips > 0 && <div className="muted">{plural(c.skips, "call")} not read</div>}
      {c.error && c.status !== "ok" && <div className="errline" title={c.error}>{c.error}</div>}
    </div>
  );
}

// Sign in to Azure (device code, or borrow an existing `az login`), then pick
// the subscriptions to scan. PathSight only reads.
export default function ConnectAzure() {
  const { redact } = useRedact();
  const [info, setInfo] = useState<Info>();
  const [st, setSt] = useState<AzureStatus>();
  const [error, setError] = useState<string>();
  const [tenant, setTenant] = useState("");
  const [busy, setBusy] = useState(false);

  const load = useCallback(() => get<AzureStatus>(API + "status").then(setSt).catch((e: Error) => setError(e.message)), []);
  useEffect(() => {
    get<Info>("/api/v1/info").then(setInfo).catch(() => {});
    load();
  }, [load]);
  // Poll while a sign-in waits for approval or a scan runs.
  const waiting = st?.login.active || st?.scan?.running;
  useEffect(() => {
    if (!waiting) return;
    const t = setInterval(load, 2000);
    return () => clearInterval(t);
  }, [waiting, load]);

  const run = async (fn: () => Promise<AzureStatus>) => {
    setBusy(true);
    setError(undefined);
    try {
      setSt(await fn());
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e));
    } finally {
      setBusy(false);
    }
  };

  if (info?.demo) {
    return (
      <section>
        <h1>Connect Azure</h1>
        <p className="notice">This is a demo estate, so sign-in is switched off. Start PathSight without <code>--demo</code> to connect your own Azure subscriptions.</p>
        <DemoAccounts cloud="azure" />
      </section>
    );
  }
  if (!st) return <section><h1>Connect Azure</h1>{error ? <p className="notice warn">{error}</p> : <p className="muted">Loading…</p>}</section>;

  const mask = (i: number, name: string, id: string) => (redact ? { name: `Subscription ${i + 1}`, id: `SUB-${String(i + 1).padStart(2, "0")}` } : { name, id });
  const save = (id: string, selected: boolean, stage?: string) =>
    run(() => post<AzureStatus>(API + "subscriptions", { subscriptions: [{ id, selected, ...(stage !== undefined ? { stage } : {}) }] }));
  const scan = (body: object) => run(() => post<AzureStatus>(API + "scan", body));
  const cache = st.cache ?? {};
  const chosen = st.subscriptions.filter((s) => s.selected);
  const toScan = chosen.filter((s) => needsScan(cache[s.id]));
  const scanning = !!st.scan?.running;

  return (
    <section>
      <h1>Connect Azure</h1>
      <p className="muted">Sign in to Microsoft Entra ID, choose the subscriptions to scan. A Reader role is enough and safest. PathSight only reads.</p>
      {(error || st.error) && <p className="notice warn">{error ?? st.error}</p>}

      <h2>1. Sign in</h2>
      {st.signedIn ? (
        <p className="row">
          <span className="pill ok">signed in</span> <span>{redact ? "USER" : st.user}</span>
          <button disabled={busy} onClick={() => run(() => post<AzureStatus>(API + "refresh"))}>Refresh subscriptions</button>
          <button disabled={busy} onClick={() => run(() => post<AzureStatus>(API + "logout"))}>Sign out</button>
        </p>
      ) : (
        <>
          <p className="row">
            <button className="primary" disabled={busy || st.login.active} onClick={() => run(() => post<AzureStatus>(API + "login", { tenant }))}>Sign in with a device code</button>
            <button disabled={busy} onClick={() => run(() => post<AzureStatus>(API + "login/cli"))} title="Uses the token of an existing `az login` on this computer. Nothing is stored.">Use my existing az login</button>
          </p>
          <form className="form" onSubmit={(e) => e.preventDefault()}>
            <label>Tenant ID or domain (optional)<input value={tenant} onChange={(e) => setTenant(e.target.value)} placeholder="contoso.onmicrosoft.com" /></label>
          </form>
        </>
      )}
      {st.login.active && (
        <div className="notice">
          <p className="big">Open <b>{st.login.url}</b> and enter the code <b className="mono">{st.login.userCode}</b></p>
          <p className="muted">Waiting for approval… <button onClick={() => run(() => post<AzureStatus>(API + "login/cancel"))}>Cancel</button></p>
        </div>
      )}
      {st.login.error && <p className="notice warn">{st.login.error}</p>}

      {st.subscriptions.length > 0 && (
        <>
          <h2>2. Choose subscriptions</h2>
          <p className="muted">{plural(st.subscriptions.length, "subscription")} found, {st.selected} chosen. Read-only ones are ticked for you.</p>
          <table>
            <thead><tr><th></th><th>Subscription</th><th>Your access</th><th>Stage</th><th>Last scan</th><th></th></tr></thead>
            <tbody>
              {st.subscriptions.map((s, i) => {
                const m = mask(i, s.name, s.id);
                return (
                  <tr key={s.id}>
                    <td><input type="checkbox" aria-label={`Scan ${m.name}`} checked={s.selected} disabled={busy} onChange={(e) => save(s.id, e.target.checked)} /></td>
                    <td>{m.name}<div className="mono muted">{m.id}</div></td>
                    <td>
                      {s.access === "read-only" && <span className="status ok">Reader-level</span>}
                      {s.access === "can change" && <span className="bad" title="This role may allow changes. PathSight only reads, but a Reader role is safer.">may allow changes</span>}
                      {s.access === "unknown" && <span className="muted">could not check</span>}
                    </td>
                    <td>
                      <select aria-label={`Stage of ${m.name}`} value={s.stage || "auto"} disabled={busy} onChange={(e) => save(s.id, s.selected, e.target.value)}>
                        <option value="auto">auto</option>
                        {STAGES.map((x) => <option key={x} value={x}>{x}</option>)}
                      </select>
                    </td>
                    <td><LastScan c={cache[s.id]} /></td>
                    <td>{cache[s.id] && s.selected && <button disabled={busy || scanning} onClick={() => scan({ only: [s.id] })}>Rescan</button>}</td>
                  </tr>
                );
              })}
            </tbody>
          </table>

          <h2>3. Scan</h2>
          <p className="muted">
            Reads virtual networks, subnets, peerings, route tables and Azure Firewalls (only the names of their rule collection groups) with GET calls.
            Subscriptions that were read completely are kept and not scanned again; use Rescan to read one again.
          </p>
          <p className="row">
            <button className="primary" disabled={busy || toScan.length === 0 || scanning} onClick={() => scan({})}>
              {toScan.length === 0 ? "Nothing new to scan" : `Scan ${plural(toScan.length, "subscription")}`}
              {chosen.length > toScan.length && ` (${chosen.length - toScan.length} already done)`}
            </button>
            <button disabled={busy || chosen.length === 0 || scanning} onClick={() => scan({ force: true })}>Rescan all {chosen.length} selected</button>
          </p>
        </>
      )}
      {scanning && (
        <div className="notice">
          <p className="big">Scanning… {st.scan.done} of {st.scan.total || chosen.length} subscriptions done{st.scan.cached > 0 && ` (${st.scan.cached} reused from the last scan)`}</p>
          <progress value={st.scan.done} max={st.scan.total || chosen.length || 1} />{" "}
          <button onClick={() => run(() => post<AzureStatus>(API + "scan/cancel"))}>Cancel</button>
        </div>
      )}
      {!scanning && st.scan?.error && <p className="notice warn">Scan failed: {st.scan.error}</p>}
      {!scanning && st.scan?.scanId && !st.scan.error && (
        <p className="notice">Scan finished. <Link to="/topology">Open the topology</Link> or check <Link to="/diagnostics">Diagnostics</Link> for anything that could not be read.</p>
      )}
    </section>
  );
}
