import { NavLink, Navigate, Route, Routes } from "react-router-dom";
import type { Info } from "./lib/types";
import { useApi } from "./lib/useApi";
import Topology from "./pages/Topology";
import Planned from "./pages/Planned";
import Diagnostics from "./pages/Diagnostics";
import Connect from "./pages/Connect";
import ConnectAzure from "./pages/ConnectAzure";
import { useRedact } from "./lib/redact";

const screens = [
  { path: "/connect", label: "Connect AWS" },
  { path: "/connect-azure", label: "Connect Azure" },
  { path: "/topology", label: "Topology" },
  { path: "/path-analyzer", label: "Path Analyzer", blurb: "Pick a source and destination and see the forward and return path hop by hop, with the route that decided each hop, the firewall on the way, an asymmetry flag and a verdict. Every path is labelled “calculated”." },
  { path: "/dns", label: "DNS Explorer", blurb: "Resolve a name from a chosen VPC: which Resolver rule or hosted zone decides, and which network path the query takes." },
  { path: "/hybrid", label: "Hybrid Connectivity", blurb: "Direct Connect links, virtual interfaces and BGP status, DX gateways with allowed prefixes, VPN tunnels and on-prem sites." },
  { path: "/findings", label: "Findings", blurb: "Broken, asymmetric or single-path flows and DNS gaps, each with resource, severity, evidence, impact and a suggested fix." },
  { path: "/reports", label: "Reports", blurb: "Markdown and PDF report with diagrams, plus saved scans to compare." },
  { path: "/diagnostics", label: "Diagnostics" },
];

// The landing page: Topology once there is a scan (or the demo), otherwise Connect AWS.
function Home({ demo, ready }: { demo?: boolean; ready: boolean }) {
  const scans = useApi<unknown[]>("/api/v1/scans");
  if (!ready || scans.loading) return <p className="muted">Loading…</p>;
  return <Navigate to={demo || (scans.data?.length ?? 0) > 0 ? "/topology" : "/connect"} replace />;
}

export default function App() {
  const info = useApi<Info>("/api/v1/info");
  const { redact, setRedact } = useRedact();
  const forced = info.data?.redact === true;
  return (
    <div className="shell">
      <nav className="side" aria-label="Main">
        <div className="brand">
          <strong>PathSight</strong>
          <span>Network &amp; DNS Intelligence</span>
        </div>
        {screens.map((s) => (
          <NavLink key={s.path} to={s.path} className={({ isActive }) => (isActive ? "active" : "")}>
            {s.label}
          </NavLink>
        ))}
        <div className="foot">
          <label className="toggle" title="Replace account IDs, ARNs, IPs, CIDRs and names with placeholders">
            <input type="checkbox" checked={redact || forced} disabled={forced} onChange={(e) => setRedact(e.target.checked)} /> Redact
          </label>
          <span className="pill">read-only</span>
          {info.data?.demo && <span className="pill demo">demo estate</span>}
          {info.data && <small>v{info.data.version}</small>}
        </div>
      </nav>
      <main>
        <Routes>
          <Route path="/" element={<Home demo={info.data?.demo} ready={info.data !== undefined} />} />
          <Route path="/connect" element={<Connect />} />
          <Route path="/connect-azure" element={<ConnectAzure />} />
          <Route path="/topology" element={<Topology />} />
          <Route path="/diagnostics" element={<Diagnostics />} />
          {screens.slice(3, -1).map((s) => (
            <Route key={s.path} path={s.path} element={<Planned title={s.label} blurb={s.blurb!} />} />
          ))}
          <Route path="*" element={<Navigate to="/topology" replace />} />
        </Routes>
      </main>
    </div>
  );
}
