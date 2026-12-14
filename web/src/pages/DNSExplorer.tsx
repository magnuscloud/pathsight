import { useEffect, useState } from "react";
import FilterBar from "../components/FilterBar";
import { useRedact } from "../lib/redact";
import type { DNSAnswer, DNSChoices } from "../lib/types";
import { useApi } from "../lib/useApi";

const verdictLabel: Record<DNSAnswer["verdict"], string> = {
  answered: "answered by a private zone",
  "no-record": "NXDOMAIN from a private zone",
  forwarded: "forwarded",
  "custom-dns": "custom DNS server",
  public: "public DNS",
  "no-dns": "no DNS",
  unknown: "unknown",
};

/** The query string for a resolve request. */
export function resolvePath(vpc: string, name: string, type: string): string {
  return `/api/v1/dns/resolve?vpc=${encodeURIComponent(vpc)}&name=${encodeURIComponent(name.trim())}&type=${encodeURIComponent(type)}`;
}

export default function DNSExplorer() {
  const { url } = useRedact();
  const choices = useApi<DNSChoices>(url("/api/v1/dns/sources"));
  const [vpc, setVpc] = useState("");
  const [name, setName] = useState("");
  const [type, setType] = useState("A");
  const [asked, setAsked] = useState<string>();

  useEffect(() => {
    const c = choices.data;
    if (!c) return;
    if (!vpc || !c.sources.some((s) => s.id === vpc)) setVpc(c.sources[0]?.id ?? "");
    if (!name && c.examples.length) setName(c.examples[0]);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [choices.data]);

  const answer = useApi<DNSAnswer>(asked ? url(asked) : "");
  if (choices.loading) return <p className="muted">Loading…</p>;
  if (choices.error || !choices.data) {
    return <section><h1>DNS Explorer</h1><p className="notice">{choices.error ?? "No scan loaded."}</p></section>;
  }
  const c = choices.data;
  const run = (n = name) => vpc && n.trim() && setAsked(resolvePath(vpc, n, type));
  const a = asked ? answer.data : undefined;

  return (
    <section>
      <h1>DNS Explorer</h1>
      <FilterBar />
      <form className="form" onSubmit={(ev) => { ev.preventDefault(); run(); }}>
        <label>From VPC or VNet
          <select value={vpc} onChange={(ev) => setVpc(ev.target.value)}>
            {c.sources.map((s) => <option key={s.id} value={s.id}>{s.name}{s.provider === "azure" ? " (Azure)" : ""}</option>)}
          </select>
        </label>
        <label>Name
          <input value={name} onChange={(ev) => setName(ev.target.value)} placeholder="app.corp.example.com" />
        </label>
        <label style={{ minWidth: 100 }}>Type
          <select value={type} onChange={(ev) => setType(ev.target.value)}>
            {["A", "AAAA", "CNAME"].map((t) => <option key={t}>{t}</option>)}
          </select>
        </label>
        <button className="primary" type="submit" disabled={!vpc || !name.trim()}>Resolve</button>
      </form>
      {c.examples.length > 0 && (
        <p className="chips">
          <span className="muted">Try</span>
          {c.examples.map((x) => <button key={x} type="button" className="chip" onClick={() => { setName(x); run(x); }}>{x}</button>)}
        </p>
      )}

      {asked && answer.loading && <p className="muted">Resolving…</p>}
      {asked && answer.error && <p className="notice warn">{answer.error}</p>}
      {a && (
        <>
          <div className="notice">
            <b>Result: {verdictLabel[a.verdict]} (calculated)</b> · {a.summary}
          </div>
          <h2>How the name is decided</h2>
          <table>
            <thead><tr><th>#</th><th>Step</th><th>Detail</th><th>Result</th></tr></thead>
            <tbody>
              {a.steps.map((s, i) => (
                <tr key={i}>
                  <td>{i + 1}</td>
                  <td>{s.step}</td>
                  <td>{s.detail}</td>
                  <td>{s.tone && s.tone !== "muted" ? <span className={`status tone-${s.tone}`}>{s.result}</span> : <span className={s.tone === "muted" ? "muted" : ""}>{s.result}</span>}</td>
                </tr>
              ))}
            </tbody>
          </table>
          {a.gaps && a.gaps.length > 0 && (
            <div className="notice warn">
              <b>Gap found:</b> {a.gaps.length === 1 ? a.gaps[0] : <ul>{a.gaps.map((g) => <li key={g}>{g}</li>)}</ul>}
            </div>
          )}
        </>
      )}
    </section>
  );
}
