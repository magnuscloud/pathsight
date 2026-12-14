import { useCallback, useEffect, useState } from "react";
import { Link } from "react-router-dom";
import { get, post } from "../lib/api";
import { ago, looksReadOnly, needsScan, plural } from "../lib/format";
import { useRedact } from "../lib/redact";
import DemoAccounts from "../components/DemoAccounts";
import { useFilters } from "../lib/filters";
import { fixSetup } from "../lib/normalize";
import FilterBar from "../components/FilterBar";
import RegionPicker from "../components/RegionPicker";
import { fixRegions, type RegionsView } from "../lib/regions";
import type { Info, SetupAccount, SetupStatus } from "../lib/types";

const SETUP = "/api/v1/setup/";

function ScanStatus({ a, roleChanged }: { a: SetupAccount; roleChanged: boolean }) {
  const regionsChanged = !!a.cache?.regionsChanged && !roleChanged;
  const c = a.cache;
  if (!c) return <span className="muted">not scanned yet</span>;
  const label = { ok: "OK", partial: "PARTIAL", failed: "FAILED" }[c.status];
  return (
    <div>
      <span className={`status ${c.status}`}>{label}</span> <span className="muted">{ago(c.scannedAt)}</span>
      {c.skips > 0 && <div className="muted">{plural(c.skips, "call")} not read</div>}
      {c.error && c.status !== "ok" && <div className="errline" title={c.error}>{c.error}</div>}
      {roleChanged && <div className="muted">role changed: will be scanned again</div>}
      {regionsChanged && <div className="muted">regions changed: will be scanned again</div>}
    </div>
  );
}

const STAGES = ["prod", "uat", "test", "dev", "nonprod", "sandbox", "shared"];

export default function Connect() {
  const { redact } = useRedact();
  const flt = useFilters();
  const [info, setInfo] = useState<Info>();
  const [st, setSt] = useState<SetupStatus>();
  const [error, setError] = useState<string>();
  const [startUrl, setStartUrl] = useState("");
  const [region, setRegion] = useState("");
  const [draft, setDraft] = useState<Record<string, { role: string; selected: boolean }>>({});
  const [filter, setFilter] = useState("");
  const [busy, setBusy] = useState(false);
  const [regions, setRegions] = useState<RegionsView>();
  const [regionsOpen, setRegionsOpen] = useState(false);
  const [regionsNote, setRegionsNote] = useState<string>();

  const apply = useCallback((raw: SetupStatus) => {
    const s = fixSetup(raw);
    setSt(s);
    setDraft((d) => {
      // Keep unsaved edits for accounts still listed; take the saved choice for the rest.
      const next: Record<string, { role: string; selected: boolean }> = {};
      for (const a of s.accounts) next[a.id] = d[a.id] ?? { role: a.role, selected: a.selected };
      return next;
    });
  }, []);

  const load = useCallback(() => get<SetupStatus>(SETUP + "status").then(apply).catch((e: Error) => setError(e.message)), [apply]);

  useEffect(() => {
    get<Info>("/api/v1/info").then(setInfo).catch(() => {});
    load();
  }, [load]);

  // First load: fill the form from the saved sign-in, or from a Wayfinder client file.
  useEffect(() => {
    if (!st) return;
    setStartUrl((v) => v || st.sso.startUrl || st.hint?.startUrl || "");
    setRegion((v) => v || st.sso.region || st.hint?.region || "");
  }, [st?.sso.startUrl, st?.hint?.startUrl]); // eslint-disable-line react-hooks/exhaustive-deps

  // Poll while a sign-in is waiting for approval or a scan is running.
  const waiting = st?.login.active || st?.scan.running;
  useEffect(() => {
    if (!waiting) return;
    const t = setInterval(load, 2000);
    return () => clearInterval(t);
  }, [waiting, load]);

  const run = async <T,>(fn: () => Promise<T>) => {
    setBusy(true);
    setError(undefined);
    try {
      return await fn();
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e));
    } finally {
      setBusy(false);
    }
  };

  if (info?.demo) {
    return (
      <section>
        <h1>Connect AWS</h1>
        <p className="notice">This is the demo estate, so sign-in is switched off. Start PathSight without <code>--demo</code> to connect your own AWS accounts.</p>
        <DemoAccounts cloud="aws" />
      </section>
    );
  }
  if (!st) return <section><h1>Connect AWS</h1>{error ? <p className="notice warn">{error}</p> : <p className="muted">Loading…</p>}</section>;

  const signedIn = st.signIn === "valid" || st.signIn === "renewable";
  const mask = (a: SetupAccount, i: number) => (redact ? { name: `Account ${i + 1}`, id: `ACCT-${String(i + 1).padStart(2, "0")}` } : { name: a.name, id: a.id });
  // Stage and region filters also narrow this list. Accounts with no cached scan have no regions yet, so a region filter keeps them.
  const visible = st.accounts.filter(
    (a) =>
      `${a.name} ${a.id}`.toLowerCase().includes(filter.toLowerCase()) &&
      (flt.stages.length === 0 || flt.stages.includes(a.stage || "unknown")) &&
      (flt.regions.length === 0 || !a.regions?.length || a.regions.some((r) => flt.regions.includes(r))),
  );
  const setStage = (a: SetupAccount, stage: string) => {
    const d = draft[a.id] ?? { role: a.role, selected: a.selected };
    return run(() => post<SetupStatus>(SETUP + "accounts", { accounts: [{ id: a.id, role: d.role || a.role, selected: d.selected, stage }] }).then(apply));
  };
  const chosen = st.accounts.filter((a) => draft[a.id]?.selected && draft[a.id]?.role);
  const dirty = st.accounts.some((a) => draft[a.id] && (draft[a.id].role !== a.role || draft[a.id].selected !== a.selected));
  const saveBody = { accounts: st.accounts.map((a) => ({ id: a.id, role: draft[a.id]?.role ?? a.role, selected: !!draft[a.id]?.selected })) };
  const save = () => run(() => post<SetupStatus>(SETUP + "accounts", saveBody).then(apply));
  const setAll = (pick: (a: SetupAccount) => boolean) =>
    setDraft((d) => Object.fromEntries(st.accounts.map((a) => [a.id, { role: d[a.id]?.role ?? a.role, selected: pick(a) && !!(d[a.id]?.role ?? a.role) }])));
  const toScan = chosen.filter((a) => needsScan(a.cache && { ...a.cache, stale: a.cache.stale || draft[a.id].role !== a.role }));
  const doScan = (body: object) =>
    run(async () => {
      if (dirty) await post<SetupStatus>(SETUP + "accounts", saveBody);
      apply(await post<SetupStatus>(SETUP + "scan", body));
    });
  const risky = chosen.filter((a) => !looksReadOnly(draft[a.id].role));
  const openRegions = () =>
    run(async () => {
      setRegionsNote(undefined);
      setRegions(fixRegions(await get<RegionsView>(SETUP + "regions")));
      setRegionsOpen(true);
    });
  const saveRegions = (list: string[]) =>
    run(async () => {
      const s = fixSetup(await post<SetupStatus>(SETUP + "regions", { regions: list }));
      apply(s);
      setRegionsOpen(false);
      const again = s.accounts.filter((a) => a.selected && a.cache?.regionsChanged).length;
      setRegionsNote(
        s.regionsFrom === "client file"
          ? "Saved, but your client file's regions still win."
          : again > 0
            ? `Saved. ${plural(again, "account")} will be scanned again with these regions.`
            : "Saved.",
      );
    });

  return (
    <section>
      <h1>Connect AWS</h1>
      <p className="muted">Sign in with AWS IAM Identity Center (SSO), choose the accounts to scan and a read-only role for each. PathSight only reads.</p>
      {error && <p className="notice warn">{error}</p>}

      <h2>1. Sign in</h2>
      {!signedIn || st.login.active ? (
        <form
          className="form"
          onSubmit={(e) => {
            e.preventDefault();
            run(() => post<SetupStatus>(SETUP + "login", { startUrl, region }).then((s) => { apply(s); if (s.login.url) window.open(s.login.url, "_blank", "noopener"); }));
          }}
        >
          <label>SSO start URL<input value={startUrl} onChange={(e) => setStartUrl(e.target.value)} placeholder="https://my-org.awsapps.com/start" required /></label>
          <label>Identity Center region<input value={region} onChange={(e) => setRegion(e.target.value)} placeholder="eu-west-1" required /></label>
          <button className="primary" disabled={busy || st.login.active}>Sign in with AWS SSO</button>
          {st.signIn === "expired" && <p className="notice warn">Your sign-in has expired. Sign in again.</p>}
        </form>
      ) : (
        <p>
          <span className="pill ok">signed in</span> {redact ? "your organisation" : st.sso.startUrl}{" "}
          <button disabled={busy} onClick={() => run(() => post<SetupStatus>(SETUP + "refresh").then(apply))}>Refresh accounts</button>{" "}
          <button disabled={busy} onClick={() => run(() => post<SetupStatus>(SETUP + "logout").then(apply))}>Sign out</button>
        </p>
      )}
      {st.login.active && (
        <div className="notice">
          <p className="big">Approve the sign-in in your browser. It must show this code:</p>
          <p className="code">{st.login.userCode}</p>
          <p>
            <a className="button" href={st.login.url} target="_blank" rel="noopener noreferrer">Open the AWS sign-in page</a>{" "}
            <button onClick={() => run(() => post<SetupStatus>(SETUP + "login/cancel").then(apply))}>Cancel</button>
          </p>
          <p className="muted">Waiting for approval…</p>
        </div>
      )}
      {st.login.error && <p className="notice warn">{st.login.error}</p>}

      {st.accounts.length > 0 && (
        <>
          <h2>2. Choose accounts and roles</h2>
          <h3>Regions</h3>
          <p className="row">
            <span>
              Scans read {st.regions.length > 0 ? st.regions.join(", ") : "every enabled region"} <span className="muted">({st.regionsFrom})</span>.
            </span>
            {!regionsOpen && <button disabled={busy || st.scan.running} onClick={openRegions}>Change regions</button>}
          </p>
          {regionsNote && !regionsOpen && <p className="muted">{regionsNote}</p>}
          {regionsOpen && regions && <RegionPicker view={regions} busy={busy} onSave={saveRegions} onCancel={() => setRegionsOpen(false)} />}
          {st.allowlist && <p className="muted">Only the accounts named in your client file are shown.</p>}
          <p className="muted">
            {plural(st.accounts.length, "account")} found. Roles are the permission sets you can use in each account. Accounts with a read-only role
            are ticked for you; others are left out until you choose.
          </p>
          <FilterBar />
          <p className="row">
            <input placeholder="Filter accounts…" value={filter} onChange={(e) => setFilter(e.target.value)} />
            <button onClick={() => setAll((a) => looksReadOnly(draft[a.id]?.role ?? a.role))}>Select read-only</button>
            <button onClick={() => setAll(() => true)}>Select all</button>
            <button onClick={() => setAll(() => false)}>Select none</button>
          </p>
          <table>
            <thead><tr><th></th><th>Account</th><th>Stage</th><th>Role</th><th>Last scan</th><th></th></tr></thead>
            <tbody>
              {visible.map((a) => {
                const i = st.accounts.indexOf(a);
                const d = draft[a.id] ?? { role: a.role, selected: a.selected };
                const m = mask(a, i);
                return (
                  <tr key={a.id}>
                    <td><input type="checkbox" aria-label={`Scan ${m.name}`} checked={d.selected && !!d.role} disabled={!d.role} onChange={(e) => setDraft({ ...draft, [a.id]: { ...d, selected: e.target.checked } })} /></td>
                    <td>{m.name}<div className="mono muted">{m.id}</div></td>
                    <td>
                      <select aria-label={`Stage of ${m.name}`} value={a.stagePinned ? a.stage : "auto"} disabled={busy} onChange={(e) => setStage(a, e.target.value)}>
                        <option value="auto">{a.stage && !a.stagePinned ? `${a.stage} (auto)` : "auto"}</option>
                        {STAGES.map((s) => <option key={s} value={s}>{s}</option>)}
                      </select>
                    </td>
                    <td>
                      {a.roles.length === 0 ? <span className="bad">no roles available</span> : (
                        <select value={d.role} onChange={(e) => setDraft({ ...draft, [a.id]: { role: e.target.value, selected: d.selected || looksReadOnly(e.target.value) } })}>
                          {!d.role && <option value="">Choose a role…</option>}
                          {a.roles.map((r) => <option key={r} value={r}>{r}{looksReadOnly(r) ? " · read-only" : ""}</option>)}
                        </select>
                      )}
                    </td>
                    <td><ScanStatus a={a} roleChanged={!!a.cache && d.role !== a.role} /></td>
                    <td>
                      {d.role && !looksReadOnly(d.role) && <div className="bad" title="This permission set may allow changes. PathSight only reads, but a read-only role is safer.">may allow changes</div>}
                      {a.cache && d.selected && <button disabled={busy || st.scan.running} onClick={() => doScan({ only: [a.id] })}>Rescan</button>}
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
          {risky.length > 0 && (
            <p className="notice warn">
              {plural(risky.length, "selected account")} use{risky.length === 1 ? "s" : ""} a role that does not look read-only. PathSight only makes read calls whatever the role, but prefer a read-only role if you have one.
            </p>
          )}

          <h2>3. Scan</h2>
          <p className="muted">
            Accounts that were read completely are kept and not scanned again, so a new scan covers only new, partly read and failed accounts, and the
            ones that keep having problems stand out. Use Rescan to read one account again.
          </p>
          <p>
            <button disabled={busy} onClick={save}>{dirty ? "Save selection" : "Selection saved"}</button>{" "}
            <button className="primary" disabled={busy || toScan.length === 0 || st.scan.running} onClick={() => doScan({})}>
              {toScan.length === 0 ? "Nothing new to scan" : `Scan ${plural(toScan.length, "account")}`}
              {chosen.length > toScan.length && ` (${chosen.length - toScan.length} already done)`}
            </button>{" "}
            <button disabled={busy || chosen.length === 0 || st.scan.running} onClick={() => doScan({ force: true })}>Rescan all {chosen.length} selected</button>
          </p>
        </>
      )}

      {st.scan.running && (
        <div className="notice">
          <p className="big">Scanning… {st.scan.done} of {st.scan.total || chosen.length} accounts done{st.scan.cached > 0 && ` (${st.scan.cached} reused from the last scan)`}</p>
          <progress value={st.scan.done} max={st.scan.total || chosen.length || 1} />{" "}
          <button onClick={() => run(() => post<SetupStatus>(SETUP + "scan/cancel").then(apply))}>Cancel</button>
        </div>
      )}
      {!st.scan.running && st.scan.error && <p className="notice warn">Scan failed: {st.scan.error}</p>}
      {!st.scan.running && st.scan.scanId && !st.scan.error && (
        <p className="notice">Scan finished. <Link to="/topology">Open the topology</Link> or check <Link to="/diagnostics">Diagnostics</Link> for anything that could not be read.</p>
      )}
    </section>
  );
}
