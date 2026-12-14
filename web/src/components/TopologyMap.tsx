import { useState } from "react";
import { edgePath, fit, layout, neighbours, onRoute, NODE_H } from "../lib/topology";
import { fixGraph } from "../lib/normalize";
import type { TopoMap } from "../lib/types";

const providerTag = (p?: string) => (p === "azure" ? "Azure" : p === "aws" ? "AWS" : "");
const tone: Record<string, string> = { warn: "tone-warn", down: "tone-bad", unknown: "tone-muted", firewall: "tone-info" };
const statusWord: Record<string, string> = { ok: "", warn: "partly down", down: "down", unknown: "unknown" };

/** The hub-and-spoke map: click a box or a line for its details. */
export default function TopologyMap({ map: raw }: { map: TopoMap }) {
  const map = fixGraph(raw); // lists the server left null become empty
  const [picked, setPicked] = useState<{ kind: "node" | "edge"; id: string }>();
  const l = layout(map);
  const nodes = map.nodes ?? [];
  const allEdges = map.edges ?? [];
  const byId = new Map(nodes.map((n) => [n.id, n]));
  const overlay = !!map.overlay;
  const node = picked?.kind === "node" ? byId.get(picked.id) : undefined;
  const edge = picked?.kind === "edge" ? allEdges.find((e) => e.id === picked.id) : undefined;

  // Lines on the traced flow are drawn last, over the others.
  const edges = [...allEdges].sort((a, b) => (onRoute(map, a.id, "edges") ? 1 : 0) - (onRoute(map, b.id, "edges") ? 1 : 0));

  return (
    <div className="topo">
      <div className="topo-legend">
        <span><i className="ln routed" /> routed</span>
        <span><i className="ln firewall" /> via firewall</span>
        <span><i className="ln down" /> down or broken</span>
        <span><i className="ln unknown" /> unknown (not scanned or not readable)</span>
        {overlay && (
          <>
            <span><i className="ln forward" /> forward</span>
            <span><i className="ln return" /> return</span>
          </>
        )}
      </div>
      <div className="topo-wrap">
        <svg
          className={overlay ? "topo-map dim" : "topo-map"}
          width={l.width}
          height={l.height}
          viewBox={`0 0 ${l.width} ${l.height}`}
          role="img"
          aria-label="Topology map"
          onClick={() => setPicked(undefined)}
        >
          {l.heads.map((h) => (
            <text key={h.name} className="col-head" x={h.x} y={14}>{h.name}</text>
          ))}
          {edges.map((e) => {
            const a = l.boxes[e.from];
            const b = l.boxes[e.to];
            if (!a || !b) return null;
            const route = onRoute(map, e.id, "edges");
            const d = edgePath(a, b);
            const sel = picked?.kind === "edge" && picked.id === e.id;
            return (
              <g key={e.id} className={`edge ${e.kind} ${route ? "on " + route : ""} ${sel ? "sel" : ""}`}
                onClick={(ev) => { ev.stopPropagation(); setPicked({ kind: "edge", id: e.id }); }}>
                <path className="hit" d={d} />
                <path className="line" d={d} />
                {route === "both" && <path className="line return-over" d={d} />}
                <title>{[byId.get(e.from)?.label, byId.get(e.to)?.label].join(" — ") + (e.label ? ` · ${e.label}` : "")}</title>
              </g>
            );
          })}
          {nodes.map((n) => {
            const b = l.boxes[n.id];
            const route = onRoute(map, n.id, "nodes");
            const sel = picked?.kind === "node" && picked.id === n.id;
            const tag = providerTag(n.provider);
            return (
              <g key={n.id} className={`node ${n.kind} ${n.status} ${route ? "on" : ""} ${sel ? "sel" : ""}`}
                transform={`translate(${b.x},${b.y})`}
                onClick={(ev) => { ev.stopPropagation(); setPicked({ kind: "node", id: n.id }); }}>
                <rect width={b.w} height={b.h} rx={7} />
                <text className="label" x={9} y={18}>{fit(n.label, tag ? 20 : 25)}</text>
                {tag && <text className={`tag ${n.provider}`} x={b.w - 8} y={16} textAnchor="end">{tag}</text>}
                <text className="sub" x={9} y={NODE_H - 10}>{fit(n.sub, 28)}</text>
                {n.status !== "ok" && <circle className="dot" cx={b.w - 9} cy={b.h - 13} r={4} />}
                <title>{n.label + (n.sub ? `\n${n.sub}` : "") + (statusWord[n.status] ? `\n${statusWord[n.status]}` : "")}</title>
              </g>
            );
          })}
        </svg>
      </div>

      {node && (
        <div className="notice topo-detail">
          <b>{node.label}</b> <span className="muted">{node.sub}</span>
          {statusWord[node.status] && <> <span className={`status ${tone[node.status]}`}>{statusWord[node.status]}</span></>}
          <dl>
            {(node.details ?? []).map((d, i) => (
              <div key={i}><dt>{d.label}</dt><dd className={/ID|VPC|VNet|Interface|Attachment|Connection|Circuit|LAG|Link|Peering|Firewall|Association/.test(d.label) ? "mono" : ""}>{d.value}</dd></div>
            ))}
          </dl>
          {neighbours(map, node.id).length > 0 && (
            <>
              <div className="muted small">Joined to</div>
              <ul>
                {neighbours(map, node.id).map(({ edge: e, other }) => (
                  <li key={e.id}>
                    <a href="#" onClick={(ev) => { ev.preventDefault(); setPicked({ kind: "node", id: other.id }); }}>{other.label}</a>
                    {e.label && <span className="muted"> · {e.label}</span>}
                    {e.kind !== "routed" && <> <span className={`status ${tone[e.kind]}`}>{e.kind === "firewall" ? "via firewall" : e.kind}</span></>}
                  </li>
                ))}
              </ul>
            </>
          )}
        </div>
      )}
      {edge && (
        <div className="notice topo-detail">
          <b>{byId.get(edge.from)?.label} — {byId.get(edge.to)?.label}</b>
          {edge.label && <span className="muted"> · {edge.label}</span>}
          {edge.kind !== "routed" && <> <span className={`status ${tone[edge.kind]}`}>{edge.kind === "firewall" ? "via firewall" : edge.kind}</span></>}
          {edge.details && edge.details.length > 0 && (
            <dl>
              {edge.details.map((d, i) => (
                <div key={i}><dt>{d.label}</dt><dd>{d.value}</dd></div>
              ))}
            </dl>
          )}
        </div>
      )}
      {!picked && <p className="muted small">Click a box or a line for its details.</p>}
    </div>
  );
}
