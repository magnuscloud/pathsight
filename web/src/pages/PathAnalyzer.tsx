import { useEffect, useState } from "react";
import { Link, useSearchParams } from "react-router-dom";
import FilterBar from "../components/FilterBar";
import {
  TARGETS_KEY,
  allTargets,
  hasPort,
  loadTargets,
  noPort,
  presetEnds,
  presetFromQuery,
  resultFlow,
  targetKey,
  targetProblem,
  tracePath,
  type End,
  type PortSpec,
} from "../lib/paths";
import { ago } from "../lib/format";
import { evidenceFile, firstBlock, headline } from "../lib/insights";
import { useRedact } from "../lib/redact";
import { mapLink } from "../lib/topology";
import type { FirewallEval, Hop, PathChoices, PortCheck, PortFilterCheck, Preset, Summary, Target, TracePath, TraceResult } from "../lib/types";
import { useApi } from "../lib/useApi";

const statusTone: Record<Hop["status"], string> = {
  ok: "",
  warn: "tone-warn",
  blocked: "tone-bad",
  unknown: "unknown",
  assumed: "unknown",
};

type TargetRow = Target & { own?: boolean };

function EndPicker({ label, value, onChange, choices, targets, onTarget }: {
  label: string;
  value: End;
  onChange: (e: End) => void;
  choices: PathChoices;
  targets: TargetRow[];
  onTarget?: (t: Target) => void;
}) {
  const instances = new Map<string, { ip: string }>();
  for (const c of choices.clouds) for (const i of c.instances ?? []) instances.set(i.id, i);
  const pick = (place: string) => {
    if (place.startsWith("inst:")) {
      onChange({ place, ip: instances.get(place.slice(5))?.ip ?? "" });
      return;
    }
    if (place.startsWith("target:")) {
      const t = targets.find((x) => `target:${targetKey(x)}` === place);
      if (t) {
        onChange({ place, ip: t.ip, site: t.kind === "onprem" ? t.site : undefined });
        onTarget?.(t);
      }
      return;
    }
    const p = place.startsWith("vpc:")
      ? choices.clouds.find((c) => `vpc:${c.id}` === place)
      : choices.sites.find((s) => `site:${s.id}` === place);
    onChange({ place, ip: p ? p.example : value.ip });
  };
  const internet = targets.filter((t) => t.kind === "internet");
  const onprem = targets.filter((t) => t.kind === "onprem");
  const portText = (t: Target) => (t.proto === "icmp" ? " · icmp" : t.port ? ` · ${t.proto ?? "tcp"}/${t.port}` : "");
  const isInst = value.place.startsWith("inst:");
  return (
    <fieldset className="end">
      <legend>{label}</legend>
      <select value={value.place} onChange={(ev) => pick(ev.target.value)} aria-label={`${label} network`}>
        {choices.clouds.map((c) => (
          <optgroup key={c.id} label={`${c.name}${c.provider === "azure" ? " (Azure)" : ""}`}>
            <option value={`vpc:${c.id}`}>Any address in {c.name}</option>
            {(c.instances ?? []).map((i) => (
              <option key={i.id} value={`inst:${i.id}`}>
                {i.name || i.id} · {i.ip}{i.state && i.state !== "running" ? ` (${i.state})` : ""}
              </option>
            ))}
          </optgroup>
        ))}
        {(choices.sites.length > 0 || onprem.length > 0) && (
          <optgroup label="On-prem">
            {choices.sites.map((s) => <option key={s.id} value={`site:${s.id}`}>Any address at {s.name}</option>)}
            {onprem.map((t) => (
              <option key={targetKey(t)} value={`target:${targetKey(t)}`}>{t.name} · {t.ip}{portText(t)}{t.own ? " (yours)" : ""}</option>
            ))}
          </optgroup>
        )}
        {internet.length > 0 && (
          <optgroup label="Internet">
            {internet.map((t) => (
              <option key={targetKey(t)} value={`target:${targetKey(t)}`}>{t.name} · {t.ip}{portText(t)}{t.own ? " (yours)" : ""}</option>
            ))}
          </optgroup>
        )}
        <option value="ip">Any address (worked out from the IP)</option>
      </select>
      <input
        value={value.ip}
        onChange={(ev) => onChange({ ...value, ip: ev.target.value })}
        placeholder={label === "Destination" ? "10.20.1.15 or a name" : "10.20.1.15"}
        aria-label={`${label} IP address`}
        disabled={isInst}
        title={isInst ? "The instance's own address is used" : undefined}
      />
    </fieldset>
  );
}

function PortPicker({ value, onChange }: { value: PortSpec; onChange: (p: PortSpec) => void }) {
  return (
    <fieldset className="end port">
      <legend>Port (optional)</legend>
      <select value={value.proto} onChange={(ev) => onChange({ ...value, proto: ev.target.value as PortSpec["proto"] })} aria-label="Protocol">
        <option value="tcp">TCP</option>
        <option value="udp">UDP</option>
        <option value="icmp">ICMP (ping)</option>
      </select>
      <input
        value={value.proto === "icmp" ? "" : value.port}
        onChange={(ev) => onChange({ ...value, port: ev.target.value.replace(/[^0-9]/g, "").slice(0, 5) })}
        placeholder="443"
        inputMode="numeric"
        aria-label="Port"
        disabled={value.proto === "icmp"}
      />
    </fieldset>
  );
}

const emptyTarget: Target = { name: "", kind: "internet", ip: "", proto: "tcp" };

function TargetForm({ choices, own, onSave }: { choices: PathChoices; own: Target[]; onSave: (t: Target[]) => void }) {
  const [t, setT] = useState<Target>(emptyTarget);
  const [port, setPort] = useState("");
  const [problem, setProblem] = useState("");
  const add = () => {
    const next: Target = {
      name: t.name.trim(),
      kind: t.kind,
      ip: t.ip.trim(),
      site: t.kind === "onprem" ? t.site || choices.sites[0]?.id : undefined,
      proto: t.proto,
      port: t.proto === "icmp" || !port ? undefined : Number(port),
    };
    const p = targetProblem(next, choices);
    setProblem(p);
    if (p) return;
    onSave([...own.filter((x) => targetKey(x) !== targetKey(next)), next]);
    setT({ ...emptyTarget, kind: t.kind, site: t.site });
    setPort("");
  };
  return (
    <details className="targets">
      <summary>Your internet and on-prem targets{own.length > 0 ? ` (${own.length})` : ""}</summary>
      <p className="muted small">Add an address you want to trace to or from, such as a partner API or a server in your data centre. Targets are kept in this browser only.</p>
      <div className="form">
        <label>Name<input value={t.name} onChange={(ev) => setT({ ...t, name: ev.target.value })} placeholder="Payments API" /></label>
        <label>
          Where
          <select value={t.kind} onChange={(ev) => setT({ ...t, kind: ev.target.value as Target["kind"] })}>
            <option value="internet">Internet</option>
            <option value="onprem" disabled={choices.sites.length === 0}>On-prem</option>
          </select>
        </label>
        {t.kind === "onprem" && (
          <label>
            Site
            <select value={t.site ?? choices.sites[0]?.id ?? ""} onChange={(ev) => setT({ ...t, site: ev.target.value })}>
              {choices.sites.map((s) => <option key={s.id} value={s.id}>{s.name}</option>)}
            </select>
          </label>
        )}
        <label>IP address<input value={t.ip} onChange={(ev) => setT({ ...t, ip: ev.target.value })} placeholder={t.kind === "onprem" ? "10.0.4.20" : "203.0.113.10"} /></label>
        <label>
          Protocol
          <select value={t.proto} onChange={(ev) => setT({ ...t, proto: ev.target.value })}>
            <option value="tcp">TCP</option>
            <option value="udp">UDP</option>
            <option value="icmp">ICMP (ping)</option>
          </select>
        </label>
        <label>Port<input value={t.proto === "icmp" ? "" : port} disabled={t.proto === "icmp"} inputMode="numeric" placeholder="443" onChange={(ev) => setPort(ev.target.value.replace(/[^0-9]/g, "").slice(0, 5))} /></label>
        <button type="button" onClick={add}>Add target</button>
      </div>
      {problem && <p className="notice warn">{problem}</p>}
      {own.length > 0 && (
        <ul className="target-list">
          {own.map((x) => (
            <li key={targetKey(x)}>
              {x.name} · {x.ip}
              {x.kind === "onprem" ? ` at ${choices.sites.find((s) => s.id === x.site)?.name ?? x.site}` : " (internet)"}
              {x.proto === "icmp" ? " · icmp" : x.port ? ` · ${x.proto}/${x.port}` : ""}{" "}
              <button type="button" className="link" onClick={() => onSave(own.filter((y) => targetKey(y) !== targetKey(x)))}>Remove</button>
            </li>
          ))}
        </ul>
      )}
    </details>
  );
}

const checkTone: Record<PortFilterCheck["result"], string> = { allowed: "tone-ok", blocked: "tone-bad", unknown: "unknown", skipped: "unknown" };
const portTone: Record<PortCheck["result"], string> = { allowed: "tone-ok", blocked: "tone-bad", unknown: "unknown", "not-checked": "unknown" };

function PortTable({ pc }: { pc: PortCheck }) {
  return (
    <>
      <h2>
        Port check {pc.port} <span className={`status ${portTone[pc.result]}`}>{pc.result}</span>
      </h2>
      <p className="muted small">{pc.summary}</p>
      {pc.checks.length > 0 && (
        <table className="hops">
          <thead><tr><th>End</th><th>Filter</th><th>Direction</th><th>Result</th><th>Why</th></tr></thead>
          <tbody>
            {pc.checks.map((k, i) => (
              <tr key={i} className={k.result === "blocked" ? "bad" : ""}>
                <td>{k.side}</td>
                <td>{k.what}<div className="muted small">{k.name}</div></td>
                <td>{k.direction}</td>
                <td><span className={`status ${checkTone[k.result]}`}>{k.result}</span></td>
                <td>{k.detail}</td>
              </tr>
            ))}
          </tbody>
        </table>
      )}
      {pc.notChecked && pc.notChecked.length > 0 && (
        <div className="notice">
          <b>Not checked:</b>
          <ul>{pc.notChecked.map((n) => <li key={n}>{n}</li>)}</ul>
        </div>
      )}
    </>
  );
}

function PathTable({ title, path }: { title: string; path: TracePath }) {
  if (path.verdict === "not-computed") {
    return (
      <>
        <h2>{title}</h2>
        <p className="muted">{path.reason || "Not computed."}</p>
      </>
    );
  }
  return (
    <>
      <h2>
        {title}{" "}
        <span className={`status ${path.verdict === "reached" ? "tone-ok" : path.verdict === "unknown" ? "unknown" : "tone-bad"}`}>{path.verdict}</span>
      </h2>
      <table className="hops">
        <thead><tr><th>#</th><th>Hop</th><th>Where</th><th>Decided by</th><th>Firewall</th></tr></thead>
        <tbody>
          {path.hops.map((h, i) => (
            <tr key={i} className={h.status === "blocked" ? "bad" : ""}>
              <td>{i + 1}</td>
              <td>
                {h.title}
                {h.provider && <small className="muted"> · {h.provider === "azure" ? "Azure" : "AWS"}</small>}
              </td>
              <td>{h.where}</td>
              <td>
                {h.decidedBy}
                {h.note && <div className="muted small">{h.note}</div>}
              </td>
              <td>
                {h.firewall ?? "–"}
                {h.status !== "ok" && <> <span className={`status ${statusTone[h.status]}`}>{h.status.toUpperCase()}</span></>}
              </td>
            </tr>
          ))}
        </tbody>
      </table>
      {path.reason && path.verdict !== "reached" && <p className={path.verdict === "unknown" ? "notice" : "notice warn"}>{path.reason}</p>}
    </>
  );
}

function HopStrip({ path }: { path: TracePath }) {
  if (path.verdict === "not-computed" || path.hops.length === 0) return null;
  return (
    <ol className="hopstrip" aria-label="Forward path">
      {path.hops.map((h, i) => (
        <li key={i} className={`hop ${h.status}`} title={`${h.where} · ${h.decidedBy}`}>
          <span className="n">{i + 1}</span>
          <span className="t">{h.title}</span>
          {h.firewall && <span className="fw">{h.firewall}</span>}
        </li>
      ))}
    </ol>
  );
}

const evalTone: Record<FirewallEval["verdict"], string> = { allowed: "tone-ok", blocked: "tone-bad", unknown: "unknown", "not-read": "unknown" };

function FirewallCard({ f }: { f: FirewallEval }) {
  return (
    <div className={`notice fweval ${f.verdict}`}>
      <div>
        <b>{f.firewall}</b> <span className="muted small">{f.provider === "azure" ? "Azure Firewall" : "AWS Network Firewall"}{f.order ? ` · ${f.order} order` : ""}</span>{" "}
        <span className={`status ${evalTone[f.verdict]}`}>{f.verdict}</span>
      </div>
      <div>{f.summary}</div>
      {f.decided && <div className="mono small">Decided by {f.decided.group} #{f.decided.rule.order}: {f.decided.rule.text || f.decided.rule.name}</div>}
      {f.default && !f.decided && <div className="small">No rule matched, so the default action decided: {f.default}</div>}
      {f.closest && <div className="small">Closest rule that did not match: {f.closest.group} #{f.closest.rule.order} {f.closest.rule.name ?? ""} ({f.closest.detail})</div>}
      {f.missing && f.missing.length > 0 && <div className="small">Not read: {f.missing.join(", ")}</div>}
      {f.steps.length > 0 && (
        <details>
          <summary className="small">Every rule checked, in order ({f.steps.length})</summary>
          <table className="hops">
            <thead><tr><th>Group</th><th>#</th><th>Rule</th><th>Result</th><th>Why</th></tr></thead>
            <tbody>
              {f.steps.map((st, i) => (
                <tr key={i} className={st.result === "match" && /drop|deny|reject/i.test(st.rule.action) ? "bad" : ""}>
                  <td>{st.group}</td>
                  <td>{st.rule.order}</td>
                  <td>{st.rule.name || st.rule.id || st.rule.action}</td>
                  <td>{st.result}</td>
                  <td className="small">{st.detail}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </details>
      )}
    </div>
  );
}

function Evidence({ r, scannedAt }: { r: TraceResult; scannedAt?: string }) {
  const h = headline(r);
  const block = firstBlock(r);
  const download = () => {
    const a = document.createElement("a");
    a.href = URL.createObjectURL(evidenceFile({ scannedAt, result: r }));
    a.download = "pathsight-trace.json";
    a.click();
    URL.revokeObjectURL(a.href);
  };
  return (
    <>
      <div className={`verdictbar ${h.tone}`}>
        <div className="headline">{h.text}</div>
        <div><b>{r.from.label}</b> → <b>{r.to.label}</b> · {r.flow}</div>
        <div>{r.summary}</div>
        <div className="row small">
          {r.asymmetric && <span className="status tone-warn">asymmetric</span>}
          {r.bypass && <span className="status tone-bad">bypasses {r.bypass}</span>}
          <span className="muted">Calculated from the scan read {ago(scannedAt)}, not tested with live traffic.</span>
          <Link to={mapLink(resultFlow(r))}>Show on the map</Link>
          <button type="button" className="link" onClick={download}>Download evidence (JSON)</button>
        </div>
      </div>
      <HopStrip path={r.forward} />
      {block && (
        <div className="notice warn firstblock">
          <b>First blocking evidence:</b> {block.where}
          <div>{block.what}</div>
          {block.detail && <div className="muted small">{block.detail}</div>}
        </div>
      )}
    </>
  );
}

export default function PathAnalyzer() {
  const { url, redact } = useRedact();
  const [query, setQuery] = useSearchParams();
  const choices = useApi<PathChoices>(url("/api/v1/paths/options"));
  const summary = useApi<Summary>(url("/api/v1/summary"));
  const [from, setFrom] = useState<End>({ place: "ip", ip: "" });
  const [to, setTo] = useState<End>({ place: "ip", ip: "" });
  const [port, setPort] = useState<PortSpec>(noPort);
  const [asked, setAsked] = useState<string>();
  const [own, setOwn] = useState<Target[]>(() => loadTargets(localStorage.getItem(TARGETS_KEY)));
  const saveOwn = (t: Target[]) => {
    setOwn(t);
    localStorage.setItem(TARGETS_KEY, JSON.stringify(t));
  };

  // Start from a link (?from=…&to=…), or else from the first preset.
  useEffect(() => {
    const c = choices.data;
    if (!c) return;
    const linked = presetFromQuery(query);
    const start = linked ?? c.presets[0];
    if (!start) {
      if (c.clouds[0]) setFrom({ place: `vpc:${c.clouds[0].id}`, ip: c.clouds[0].example });
      return;
    }
    const ends = presetEnds(start);
    setFrom(ends.from);
    setTo(ends.to);
    setPort(ends.port);
    if (linked) setAsked(tracePath(ends.from, ends.to, ends.port));
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [choices.data]);

  const result = useApi<TraceResult>(asked ? url(asked) : "");
  if (choices.loading) return <p className="muted">Loading…</p>;
  if (choices.error || !choices.data) {
    return <section><h1>Path Analyzer</h1><p className="notice">{choices.error ?? "No scan loaded."}</p></section>;
  }
  const c = choices.data;
  const targets = allTargets(c.targets ?? [], own.filter((t) => !targetProblem(t, c)));
  const run = (f = from, t = to, p = port) => {
    if (!f.ip.trim() && f.place === "ip") return;
    setAsked(tracePath(f, t, p));
  };
  const usePreset = (p: Preset) => {
    const ends = presetEnds(p);
    setFrom(ends.from);
    setTo(ends.to);
    setPort(ends.port);
    setQuery({}, { replace: true });
    run(ends.from, ends.to, ends.port);
  };
  // Picking a target as the destination fills in the port it is usually checked on.
  const targetPort = (t: Target) => {
    if (t.proto === "icmp") setPort({ proto: "icmp", port: "" });
    else if (t.port) setPort({ proto: t.proto === "udp" ? "udp" : "tcp", port: String(t.port) });
  };
  const r = asked ? result.data : undefined;

  return (
    <section className="paths">
      <h1>Path analysis</h1>
      <FilterBar />
      <form className="form" onSubmit={(ev) => { ev.preventDefault(); run(); }}>
        <EndPicker label="Source" value={from} onChange={setFrom} choices={c} targets={targets} />
        <EndPicker label="Destination" value={to} onChange={setTo} choices={c} targets={targets} onTarget={targetPort} />
        <PortPicker value={port} onChange={setPort} />
        <button className="primary" type="submit">Trace</button>
      </form>
      <p className="muted small">
        Pick an instance or VM to trace from its own subnet and address. With a port, the security groups, network ACLs and network security
        groups at both ends and the rules of AWS Network Firewall and Azure Firewall on the path are checked too; on-prem filters are not. The
        destination can be a DNS name: it is resolved as the source network would, and checked against firewall domain rules.{" "}
        {!hasPort(port) && "Without a port, only the routes are traced."}
      </p>
      <TargetForm choices={c} own={own} onSave={saveOwn} />
      {redact && <p className="muted small">Redact is on: addresses show as placeholders, such as NET-05+10 (the 10th address of the range NET-05). Placeholders can be traced like real addresses.</p>}
      {c.presets.length > 0 && (
        <p className="chips">
          <span className="muted">Try</span>
          {c.presets.map((p) => <button key={p.label} type="button" className="chip" onClick={() => usePreset(p)}>{p.label}</button>)}
        </p>
      )}

      {asked && result.loading && <p className="muted">Tracing…</p>}
      {asked && result.error && <p className="notice warn">{result.error}</p>}
      {r && (
        <>
          <Evidence r={r} scannedAt={summary.data?.scannedAt} />
          {r.ports?.firewalls && r.ports.firewalls.length > 0 && (
            <>
              <h2>Firewall rules on the path</h2>
              {r.ports.firewalls.map((f) => <FirewallCard key={f.firewall} f={f} />)}
            </>
          )}
          {r.ports && <PortTable pc={r.ports} />}
          <PathTable title="Forward path" path={r.forward} />
          <PathTable title="Return path" path={r.return} />
          {r.notes && r.notes.length > 0 && (
            <div className="notice warn">
              {r.notes.length === 1 ? r.notes[0] : <ul>{r.notes.map((n) => <li key={n}>{n}</li>)}</ul>}
            </div>
          )}
        </>
      )}
    </section>
  );
}
