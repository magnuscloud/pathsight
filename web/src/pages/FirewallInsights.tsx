import { useState } from "react";
import FilterBar from "../components/FilterBar";
import { ago } from "../lib/format";
import { requestedLabel, requestedTone, ruleIn, ruleMatch, ruleSearch, type RuleFilter } from "../lib/insights";
import { useRedact } from "../lib/redact";
import type { FirewallInsights as Data, RuleRow } from "../lib/types";
import { useApi } from "../lib/useApi";

const filters: { key: RuleFilter; label: string }[] = [
  { key: "all", label: "All rules" },
  { key: "shadowed", label: "Shadowed" },
  { key: "broad", label: "Broad" },
  { key: "drift", label: "Withdrawn, still active" },
  { key: "not-requested", label: "Not in requests" },
  { key: "unknown", label: "Not evaluated" },
];

function Flags({ r }: { r: RuleRow }) {
  return (
    <>
      {r.shadowedBy && <div><span className="status tone-warn">shadowed</span> <span className="small">{r.shadowedBy}{r.conflict ? " (opposite action)" : ""}</span></div>}
      {r.broad && <div><span className="status tone-info">broad</span> <span className="small">{r.broad}</span></div>}
      {r.requested === "withdrawn" && <div><span className="status tone-warn">withdrawn</span> <span className="small">still in the firewall</span></div>}
      {r.requested === "not-requested" && <div><span className="status tone-muted">not requested</span></div>}
      {r.rule.unknown && <div><span className="status unknown">not evaluated</span> <span className="small">{r.rule.unknown}</span></div>}
    </>
  );
}

export default function FirewallInsights() {
  const { url } = useRedact();
  const fw = useApi<Data>(url("/api/v1/firewall/insights"));
  if (fw.loading) return <p className="muted">Loading…</p>;
  if (fw.error || !fw.data) {
    return <section><h1>Firewall insights</h1><p className="notice">{fw.error ?? "No scan loaded."}</p></section>;
  }
  return <FirewallInsightsView d={fw.data} />;
}

export function FirewallInsightsView({ d }: { d: Data }) {
  const [only, setOnly] = useState<RuleFilter>("all");
  const [q, setQ] = useState("");
  const [open, setOpen] = useState<string>();
  const c = d.counts;
  const rows = d.rules.filter((r) => ruleIn(r, only) && ruleSearch(r, q));
  const count = (f: RuleFilter) => d.rules.filter((r) => ruleIn(r, f)).length;
  return (
    <section className="firewall">
      <div className="titlebar">
        <h1>Firewall insights</h1>
        <span className="muted small">Rules read from the firewall policies, evaluated in the firewall's own order. Read-only.</span>
      </div>
      <FilterBar />
      <div className="cards tiles">
        <div className="card tile"><span className="muted small">Firewalls</span><b>{c.firewalls}</b><span className="muted small">{c.groupsNotRead ? `${c.groupsNotRead} rule groups not read` : "all rule groups read"}</span></div>
        <div className="card tile"><span className="muted small">Rules read</span><b>{c.rulesRead}</b><span className="muted small">{c.unparsed ? `${c.unparsed} not evaluated` : "all evaluated"}</span></div>
        <div className="card tile"><span className="muted small">Shadowed</span><b className={c.shadowed ? "warn-text" : ""}>{c.shadowed}</b><span className="muted small">{c.conflicts} with the opposite action</span></div>
        <div className="card tile"><span className="muted small">Broad rules</span><b className={c.broad ? "warn-text" : ""}>{c.broad}</b><span className="muted small">wide sources and destinations</span></div>
        {d.requested && (
          <>
            <div className="card tile"><span className="muted small">Requested and active</span><b>{c.active} / {c.requested}</b><span className="muted small">{c.pendingSync} waiting for the next sync</span></div>
            <div className="card tile"><span className="muted small">Missing · drift</span><b className={c.missing + c.drift + c.notEffective ? "bad" : ""}>{c.missing + c.notEffective} · {c.drift}</b><span className="muted small">drift: allowed with no current request</span></div>
          </>
        )}
      </div>

      <h2>Firewalls</h2>
      {d.firewalls.length === 0 && <p className="notice">No firewalls in this scan.</p>}
      {d.firewalls.map((f) => (
        <details key={f.id} className="fwcard" open={open === f.id} onToggle={(e) => (e.currentTarget.open ? setOpen(f.id) : undefined)}>
          <summary>
            <b>{f.name}</b> <span className="muted small">· {f.provider === "azure" ? "Azure Firewall" : "AWS Network Firewall"} · {f.accountName} · {f.region}</span>
            {!f.rulesRead && <> <span className="status unknown">rules not read</span></>}
          </summary>
          <p className="small">
            Policy <b>{f.policy || "–"}</b> · order: {f.order || "–"} · when nothing matches: {f.default || "–"}
            {f.updatedAt && <> · policy changed {ago(f.updatedAt)}</>}
          </p>
          <table>
            <thead><tr><th>Rule group</th><th>Kind</th><th>Priority</th><th>Rules</th><th>Read</th></tr></thead>
            <tbody>
              {f.groups.map((g) => (
                <tr key={g.name}>
                  <td>{g.name}</td>
                  <td>{g.kind}</td>
                  <td>{g.priority ?? "–"}</td>
                  <td>{g.rules}{g.unparsed ? <span className="muted small"> ({g.unparsed} not evaluated)</span> : null}</td>
                  <td>{g.read ? <span className="status tone-ok">read</span> : <span className="status unknown">not read</span>}</td>
                </tr>
              ))}
            </tbody>
          </table>
          {f.variables && Object.keys(f.variables).length > 0 && (
            <p className="small muted">Variables: {Object.entries(f.variables).map(([k, v]) => `${k} = ${v.join(", ")}`).join(" · ")}</p>
          )}
        </details>
      ))}

      <h2>Requested vs active</h2>
      {d.requested ? (
        <>
          <p className="muted small">
            Requests from {d.requested.source || "the requested-rules export"}
            {d.requested.readAt && <> · read {ago(d.requested.readAt)}</>}
            {d.requested.syncWindow && <> · applied {d.requested.syncWindow}, so newer requests show as pending sync</>}
          </p>
          {d.requested.error && <p className="notice warn">{d.requested.error}</p>}
          <table>
            <thead><tr><th>Request</th><th>Status</th><th>What the firewall does</th><th>Requested</th></tr></thead>
            <tbody>
              {d.requested.rows.map((r, i) => (
                <tr key={i} className={r.status === "missing" || r.status === "not-effective" ? "bad" : ""}>
                  <td>
                    {r.destination}{r.port ? `:${r.port}` : ""} <span className="muted small">{r.proto}</span>
                    <div className="muted small">{[r.source, r.stage, r.region, r.ruleGroup].filter(Boolean).join(" · ")}</div>
                  </td>
                  <td><span className={`status ${requestedTone[r.status]}`}>{requestedLabel[r.status]}</span></td>
                  <td>{r.detail}{r.effectiveBy && <div className="muted small">{r.effectiveBy}</div>}</td>
                  <td>{r.removed ? "withdrawn" : ago(r.requestedAt)}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </>
      ) : (
        <p className="notice">
          No requested-rules export is set, so only what is active is shown. To compare, point <code>requested_rules</code> in the client file's
          <code> pathsight.profile</code> block at an export of the rules your teams asked for.
        </p>
      )}

      <h2>Rules in evaluation order</h2>
      <div className="row">
        <div className="chips" role="group" aria-label="Rule filter">
          {filters.map((f) => (
            <button key={f.key} type="button" className={`chip${only === f.key ? " on" : ""}`} onClick={() => setOnly(f.key)}>
              {f.label} <small>{count(f.key)}</small>
            </button>
          ))}
        </div>
        <input value={q} onChange={(e) => setQ(e.target.value)} placeholder="Search rules, addresses, names" aria-label="Search rules" />
      </div>
      <table className="rules">
        <thead><tr><th>#</th><th>Firewall · group</th><th>Rule</th><th>Action</th><th>Matches</th><th>Review</th><th>Unused 30 days</th></tr></thead>
        <tbody>
          {rows.map((r) => (
            <tr key={`${r.firewallId}|${r.position}`}>
              <td>{r.position}</td>
              <td>{r.firewall}<div className="muted small">{r.group}</div></td>
              <td>{r.rule.name || r.rule.id || "–"}{r.rule.id && r.rule.name && <div className="muted small">sid {r.rule.id}</div>}</td>
              <td><span className={`status ${/pass|allow/i.test(r.rule.action) ? "tone-ok" : /drop|deny|reject/i.test(r.rule.action) ? "tone-bad" : ""}`}>{r.rule.action}</span></td>
              <td className="mono" title={r.rule.text}>{ruleMatch(r.rule)}</td>
              <td><Flags r={r} /></td>
              <td className="muted small">{r.unused.startsWith("not available") ? "needs flow logs" : r.unused}</td>
            </tr>
          ))}
        </tbody>
      </table>
      {rows.length === 0 && <p className="muted">No rules match.</p>}
      {d.notAvailable.length > 0 && (
        <div className="notice">
          <b>Not shown:</b>
          <ul>{d.notAvailable.map((n) => <li key={n}>{n}</li>)}</ul>
        </div>
      )}
    </section>
  );
}
