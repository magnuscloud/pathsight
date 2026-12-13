import FilterBar from "./FilterBar";
import { ago, plural, roleLabel } from "../lib/format";
import { useRedact } from "../lib/redact";
import type { Account, Estate } from "../lib/types";
import { useApi } from "../lib/useApi";

export type Cloud = "aws" | "azure";

/** Which cloud an account belongs to, from its ID (real or redacted). */
export function cloudOf(a: Account, estateProvider?: string): Cloud {
  if (estateProvider === "aws" || estateProvider === "azure") return estateProvider;
  return /^\d{12}$/.test(a.id) || a.id.startsWith("ACCT-") ? "aws" : "azure";
}

/** Azure access as the picker shows it: Reader-level when it could be read. */
export function accessOf(a: Account): { label: string; tone: string } {
  if (a.status === "failed") return { label: "no Reader access", tone: "bad" };
  return { label: "Reader-level", tone: "pill ok" };
}

function LastScan({ a }: { a: Account }) {
  if (!a.status) return <span className="muted">not scanned yet</span>;
  const label = { ok: "OK", partial: "PARTIAL", failed: "FAILED" }[a.status];
  return (
    <div>
      <span className={`status ${a.status}`}>{label}</span> <span className="muted">{ago(a.scannedAt)}</span>
      {a.source === "cache" && <span className="muted"> · kept from an earlier scan</span>}
      {!!a.skips && <div className="muted">{plural(a.skips, "call")} not read</div>}
      {a.lastError && a.status !== "ok" && <div className="errline" title={a.lastError}>{a.lastError}</div>}
    </div>
  );
}

// In demo mode sign-in is switched off, so the Connect pages show the demo's
// accounts or subscriptions as the picker would, read-only.
export default function DemoAccounts({ cloud }: { cloud: Cloud }) {
  const { url } = useRedact();
  const { data, error, loading } = useApi<Estate>(url("/api/v1/estate"));
  const name = cloud === "aws" ? "account" : "subscription";
  if (loading) return <p className="muted">Loading…</p>;
  if (error) return <p className="notice warn">{error}</p>;
  const list = (data?.accounts ?? []).filter((a) => cloudOf(a, data?.provider) === cloud).sort((x, y) => x.name.localeCompare(y.name));
  const failed = list.filter((a) => a.status === "failed").length;
  return (
    <>
      <h2>{cloud === "aws" ? "Demo accounts" : "Demo subscriptions"}</h2>
      <FilterBar />
      {list.length === 0 ? (
        <p className="muted">This demo has no {cloud === "aws" ? "AWS" : "Azure"} {name}s. Try <code>pathsight demo {cloud === "aws" ? "" : "--azure"}</code> or <code>--both</code>.</p>
      ) : (
        <>
          <p className="muted">
            {plural(list.length, name)} in this demo{failed > 0 && `, ${failed} could not be read`}. This is how the picker shows them after a scan; nothing here can be changed.
          </p>
          <table>
            <thead>
              <tr>
                <th>{cloud === "aws" ? "Account" : "Subscription"}</th>
                {cloud === "azure" && <th>Your access</th>}
                <th>Stage</th>
                <th>Network role</th>
                <th>Last scan</th>
              </tr>
            </thead>
            <tbody>
              {list.map((a) => {
                const acc = accessOf(a);
                return (
                  <tr key={a.id}>
                    <td>{a.name}<div className="mono muted">{a.id}</div></td>
                    {cloud === "azure" && <td><span className={acc.tone}>{acc.label}</span></td>}
                    <td>{a.stage ? `${a.stage}${a.stagePinned ? "" : " (auto)"}` : <span className="muted">auto</span>}</td>
                    <td>{a.scanned ? roleLabel(a.role) : <span className="muted">unknown</span>}</td>
                    <td><LastScan a={a} /></td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </>
      )}
    </>
  );
}
