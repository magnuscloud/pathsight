import { Link, useSearchParams } from "react-router-dom";
import { ago, plural, roleLabel } from "../lib/format";
import { presetFromQuery, presetLink } from "../lib/paths";
import { mapQuery } from "../lib/topology";
import type { Estate, PathChoices, Summary, TopoMap } from "../lib/types";
import { useApi } from "../lib/useApi";
import { fixGraph } from "../lib/normalize";
import { fixEstate, fixSummary } from "../lib/normalize";
import { usePaged } from "../components/Paged";
import { useRedact } from "../lib/redact";
import FilterBar from "../components/FilterBar";
import TopologyMap from "../components/TopologyMap";

const rank = (s?: string) => (s === "failed" ? 0 : s === "partial" ? 1 : 2);

export default function Topology() {
  const { url } = useRedact();
  const summary = useApi<Summary>(url("/api/v1/summary"), fixSummary);
  const estate = useApi<Estate>(url("/api/v1/estate"), fixEstate);
  const accounts = usePaged(estate.data?.accounts ?? [], (a, q) => `${a.name} ${a.id} ${a.stage ?? ""}`.toLowerCase().includes(q));
  const skipped = usePaged(estate.data?.skipped ?? [], (k, q) => `${k.account} ${k.service} ${k.call ?? ""} ${k.error}`.toLowerCase().includes(q));
  const [query, setQuery] = useSearchParams();
  const flow = presetFromQuery(query);
  const flowQuery = flow ? mapQuery({ ...flow, label: query.get("label") ?? "" }) : "";
  const graph = useApi<TopoMap>(url("/api/v1/topology/graph" + (flowQuery ? `?${flowQuery}` : "")), fixGraph);
  const choices = useApi<PathChoices>(url("/api/v1/paths/options"));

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
      <MapSection
        graph={graph.data}
        error={graph.error}
        loading={graph.loading}
        choices={choices.data}
        flowQuery={flowQuery}
        pick={(q) => setQuery(new URLSearchParams(q), { replace: true })}
      />

      <h2>Inventory</h2>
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

const verdictWord: Record<string, string> = { reachable: "Reachable", "not-reachable": "Not reachable", unknown: "Unknown" };

function MapSection(props: {
  graph?: TopoMap;
  error?: string;
  loading: boolean;
  choices?: PathChoices;
  flowQuery: string;
  pick: (query: string) => void;
}) {
  const { graph: g, choices, flowQuery, pick } = props;
  const presets = choices?.presets ?? [];
  const at = presets.findIndex((p) => mapQuery(p) === flowQuery);
  const o = g?.overlay;
  const linked = flowQuery ? presetFromQuery(new URLSearchParams(flowQuery)) : undefined;
  const c = g?.counts;
  return (
    <>
      <h2>Map</h2>
      <div className="topo-bar">
        <label>
          Show a flow{" "}
          <select
            value={flowQuery ? (at >= 0 ? String(at) : "linked") : ""}
            onChange={(e) => pick(e.target.value === "" ? "" : e.target.value === "linked" ? flowQuery : mapQuery(presets[Number(e.target.value)]))}
          >
            <option value="">No flow</option>
            {flowQuery && at < 0 && <option value="linked">{new URLSearchParams(flowQuery).get("label") || "Flow from Path Analyzer"}</option>}
            {presets.map((p, i) => (
              <option key={i} value={String(i)}>{p.label}</option>
            ))}
          </select>
        </label>
        {linked && <Link className="button" to={presetLink(linked)}>Open in Path Analyzer</Link>}
      </div>
      {o && (
        <div className={`notice verdict ${o.verdict}`}>
          <div>
            <b>{verdictWord[o.verdict] ?? o.verdict}</b> {o.flow && <span className="muted">· {o.flow}</span>}
            {o.asymmetric && <> <span className="status tone-warn">⚠ asymmetric</span></>}
            {o.bypass && <> <span className="status tone-bad">bypasses {o.bypass}</span></>}
          </div>
          {o.summary && <div>{o.summary}</div>}
          {(o.notes ?? []).map((n, i) => <div key={i} className="muted">{n}</div>)}
          <div className="muted small">Calculated from saved routes, not verified with live traffic.</div>
        </div>
      )}
      {props.loading && !g && <p className="muted">Drawing the map…</p>}
      {props.error && <p className="notice warn">{props.error}</p>}
      {g && g.nodes.length > 0 && <TopologyMap map={g} />}
      {g && (g.notes ?? []).map((n, i) => <p key={i} className="muted">{n}</p>)}
      {c && (
        <p className="muted topo-counts">
          {c.scanned} of {plural(c.accounts, "account")} scanned · {plural(c.networks, "network")} · {plural(c.hubs, "hub")} ·{" "}
          {plural(c.firewalls, "firewall")} · {plural(c.links, "hybrid link")}
          {c.down > 0 && ` · ${plural(c.down, "line")} down`}
          {c.unknown > 0 && ` · ${c.unknown} unknown`}
        </p>
      )}
    </>
  );
}
