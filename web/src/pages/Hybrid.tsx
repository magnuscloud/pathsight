import { Link } from "react-router-dom";
import FilterBar from "../components/FilterBar";
import { providerLabel, stateClass, tierClass, tierLabel } from "../lib/hybrid";
import { useRedact } from "../lib/redact";
import type { Hybrid as View, Resilience } from "../lib/types";
import { useApi } from "../lib/useApi";

// Links drawn from the gateway to each location, plus a dashed "ghost" link to
// what the next tier needs.
function LinkMap({ r }: { r: Resilience }) {
  const locs = r.locations.slice(0, 3);
  const ghost = r.tier !== "maximum";
  const rows = locs.length + (ghost ? 1 : 0);
  const h = Math.max(150, rows * 70 + 30);
  const y = (i: number) => (rows === 1 ? h / 2 : 52 + i * ((h - 104) / (rows - 1)));
  return (
    <svg className="linkmap" viewBox={`0 0 420 ${h}`} role="img" aria-label={`${r.name}: ${r.links} links at ${r.locations.length} locations`}>
      <text x="210" y="16" textAnchor="middle" className="muted">{r.links} links, {r.locations.length} location{r.locations.length === 1 ? "" : "s"}</text>
      <rect x="10" y={h / 2 - 22} width="120" height="44" rx="8" className="node" />
      <text x="70" y={h / 2 - 3} textAnchor="middle">{providerLabel(r.provider)}</text>
      <text x="70" y={h / 2 + 13} textAnchor="middle" className="muted">{r.name.length > 16 ? r.name.slice(0, 15) + "…" : r.name}</text>
      {locs.map((l, i) => (
        <g key={l.name}>
          {Array.from({ length: Math.min(l.links, 4) }, (_, k) => (
            <line key={k} x1="130" y1={h / 2 - 6 + k * 4} x2="290" y2={y(i) - 6 + k * 4} className="link" />
          ))}
          <rect x="290" y={y(i) - 22} width="120" height="44" rx="8" className="node" />
          <text x="350" y={y(i) - 3} textAnchor="middle">{l.name.length > 16 ? l.name.slice(0, 15) + "…" : l.name}</text>
          <text x="350" y={y(i) + 13} textAnchor="middle" className="muted">{l.links} link{l.links === 1 ? "" : "s"}</text>
        </g>
      ))}
      {ghost && (
        <g>
          <line x1="130" y1={h / 2} x2="290" y2={y(locs.length)} className="ghost" />
          <rect x="290" y={y(locs.length) - 22} width="120" height="44" rx="8" className="node ghost" />
          <text x="350" y={y(locs.length) - 3} textAnchor="middle">{r.tier === "high" ? "2nd link" : "2nd location"}</text>
          <text x="350" y={y(locs.length) + 13} textAnchor="middle" className="muted">missing</text>
        </g>
      )}
    </svg>
  );
}

const status = (s: string) => <span className={`status ${stateClass(s)}`}>{s.toLowerCase()}</span>;

export default function Hybrid() {
  const { url } = useRedact();
  const v = useApi<View>(url("/api/v1/hybrid"));
  if (v.loading) return <p className="muted">Loading…</p>;
  if (v.error || !v.data) {
    return (
      <section>
        <h1>Hybrid Connectivity</h1>
        <p className="notice">{v.error ?? "No scan loaded."} <Link to="/connect">Connect AWS</Link> or <Link to="/connect-azure">Connect Azure</Link> to scan.</p>
      </section>
    );
  }
  const d = v.data;
  const empty = d.resilience.length + d.vifs.length + d.vpns.length + d.gateways.length + d.hubs.length === 0;
  return (
    <section className="hybrid">
      <h1>Hybrid Connectivity</h1>
      <FilterBar />
      {empty && <p className="notice">No Direct Connect, ExpressRoute or VPN in this view.</p>}

      {d.resilience.length > 0 && (
        <>
          <h2>Private link resilience</h2>
          <div className="split">
            <div>
              <table>
                <thead><tr><th>Gateway</th><th>Cloud</th><th>Locations</th><th>Links</th><th>Tier</th></tr></thead>
                <tbody>
                  {d.resilience.map((r) => (
                    <tr key={r.gateway}>
                      <td>{r.name}</td>
                      <td>{providerLabel(r.provider)}</td>
                      <td>{r.locations.length} ({r.locations.map((l) => l.name).join(", ")})</td>
                      <td>{r.locations.map((l) => l.links).join(" + ")}</td>
                      <td><span className={`status ${tierClass(r)}`}>{tierLabel(r)}</span></td>
                    </tr>
                  ))}
                </tbody>
              </table>
              {d.resilience.some((r) => r.next) && (
                <div className="notice warn">
                  {d.resilience.filter((r) => r.next).map((r) => (
                    <div key={r.gateway}><b>{r.name}:</b> to reach the next tier, {r.next}.</div>
                  ))}
                </div>
              )}
              <p className="muted">
                Tiers follow the AWS Direct Connect resiliency models and the ExpressRoute resiliency guidance (an ExpressRoute
                circuit is always two links at one peering location). Calculated from the scanned links, not a measured SLA.
              </p>
            </div>
            <div>
              {d.resilience.map((r) => <LinkMap key={r.gateway} r={r} />)}
              <p className="muted">Dashed ghost link: what the next tier needs.</p>
            </div>
          </div>
        </>
      )}

      {d.vifs.length > 0 && (
        <>
          <h2>Virtual interfaces, circuit peerings and BGP</h2>
          <table>
            <thead><tr><th>Name</th><th>Cloud</th><th>Type</th><th>Link</th><th>BGP</th><th>Allowed prefixes</th></tr></thead>
            <tbody>
              {d.vifs.map((x) => (
                <tr key={x.id}>
                  <td>{x.name || x.id}<div className="muted">VLAN {x.vlan}{x.gateway && ` · ${x.gateway}`}</div></td>
                  <td>{providerLabel(x.provider)}</td>
                  <td>{x.type}</td>
                  <td>{x.link}</td>
                  <td>{status(x.bgp)}{x.note && <div className="muted small">{x.note}</div>}</td>
                  <td className="mono">{x.prefixes?.length ? x.prefixes.join(", ") : "—"}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </>
      )}

      {d.vpns.length > 0 && (
        <>
          <h2>VPN connections</h2>
          <table>
            <thead><tr><th>Connection</th><th>Cloud</th><th>Gateway</th><th>Peer</th><th>Tunnels</th><th>Routing</th><th>On-prem ranges</th></tr></thead>
            <tbody>
              {d.vpns.map((x) => (
                <tr key={x.id}>
                  <td>{x.name || x.id}</td>
                  <td>{providerLabel(x.provider)}</td>
                  <td>{x.gateway}</td>
                  <td>{x.peer}{x.peerIp && <div className="mono muted">{x.peerIp}</div>}</td>
                  <td className="row">{x.tunnels.length ? x.tunnels.map((t, i) => <span key={i}>{status(t.status)}</span>) : status("unknown")}</td>
                  <td>{x.routing}</td>
                  <td className="mono">{x.ranges?.join(", ") || "—"}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </>
      )}

      {d.gateways.length > 0 && (
        <>
          <h2>Gateways</h2>
          <table>
            <thead><tr><th>Gateway</th><th>Cloud</th><th>Kind</th><th>In</th><th>SKU</th><th>BGP</th><th>Active-active</th><th>Public IPs</th></tr></thead>
            <tbody>
              {d.gateways.map((g) => (
                <tr key={g.id}>
                  <td>{g.name || g.id}</td>
                  <td>{providerLabel(g.provider)}</td>
                  <td>{g.kind === "expressroute" ? "ExpressRoute" : "VPN"}</td>
                  <td>{g.in || "—"}</td>
                  <td>{g.sku || "—"}</td>
                  <td>{g.bgp ? "yes" : "no"}</td>
                  <td>{g.activeActive ? "yes" : "no"}</td>
                  <td className="mono">{g.publicIps?.join(", ") || "—"}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </>
      )}

      {d.hubs.length > 0 && (
        <>
          <h2>Virtual WAN hubs</h2>
          <table>
            <thead><tr><th>Hub</th><th>Virtual WAN</th><th>Region</th><th>Address prefix</th><th>Connections</th><th>Routing intent</th></tr></thead>
            <tbody>
              {d.hubs.map((h) => (
                <tr key={h.id}>
                  <td>{h.name}</td>
                  <td>{h.wan}</td>
                  <td>{h.region}</td>
                  <td className="mono">{h.prefix}</td>
                  <td>{h.vnets} VNet · {h.vpns} VPN · {h.circuits} ExpressRoute</td>
                  <td>{h.routingIntent?.join(", ") || "none"}{h.firewall && <div className="muted">firewall {h.firewall}</div>}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </>
      )}

      {d.sites.length > 0 && (
        <>
          <h2>On-prem sites</h2>
          <table>
            <thead><tr><th>Site</th><th>CIDRs</th><th>Learned from</th></tr></thead>
            <tbody>
              {d.sites.map((s) => (
                <tr key={s.name}>
                  <td>{s.name}</td>
                  <td className="mono">{s.cidrs.join(", ")}</td>
                  <td>{s.from}</td>
                </tr>
              ))}
            </tbody>
          </table>
          <p className="muted">On-prem is a boundary: its routing is not scanned. Ranges come from the client file or from what the cloud side has configured.</p>
        </>
      )}
    </section>
  );
}
