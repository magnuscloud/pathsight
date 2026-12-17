import { NavLink, Navigate, Route, Routes, useLocation } from "react-router-dom";
import type { Info } from "./lib/types";
import { useApi } from "./lib/useApi";
import Topology from "./pages/Topology";
import Hybrid from "./pages/Hybrid";
import DNSExplorer from "./pages/DNSExplorer";
import PathAnalyzer from "./pages/PathAnalyzer";
import Findings from "./pages/Findings";
import Reports from "./pages/Reports";
import Diagnostics from "./pages/Diagnostics";
import Connect from "./pages/Connect";
import ConnectAzure from "./pages/ConnectAzure";
import Overview from "./pages/Overview";
import FirewallInsights from "./pages/FirewallInsights";
import DNSDomains from "./pages/DNSDomains";
import { useRedact } from "./lib/redact";
import ErrorBoundary from "./components/ErrorBoundary";
import { AppControls } from "./components/AppControls";
import { versionLabel } from "./lib/app";

const groups = [
  {
    label: "Analyze",
    screens: [
      { path: "/overview", label: "Overview" },
      { path: "/path-analyzer", label: "Path analysis" },
      { path: "/firewall", label: "Firewall insights" },
      { path: "/dns-domains", label: "DNS & domains" },
    ],
  },
  {
    label: "Explore",
    screens: [
      { path: "/topology", label: "Topology" },
      { path: "/hybrid", label: "Hybrid connectivity" },
      { path: "/dns", label: "DNS explorer" },
      { path: "/findings", label: "Findings" },
      { path: "/reports", label: "Reports" },
    ],
  },
  {
    label: "Collect",
    screens: [
      { path: "/connect", label: "Connect AWS" },
      { path: "/connect-azure", label: "Connect Azure" },
      { path: "/diagnostics", label: "Diagnostics" },
    ],
  },
];

// The landing page is the Overview once there is a scan (or the demo), and
// Connect AWS before the first scan: Connect never depends on the estate, so
// bad data cannot blank it.
function Home({ demo }: { demo?: boolean }) {
  const scans = useApi<unknown[]>(demo ? "" : "/api/v1/scans");
  if (!demo && scans.loading) return null;
  const has = demo || (Array.isArray(scans.data) && scans.data.length > 0);
  return <Navigate to={has ? "/overview" : "/connect"} replace />;
}

export default function App() {
  const info = useApi<Info>("/api/v1/info");
  const location = useLocation();
  const { redact, setRedact } = useRedact();
  const forced = info.data?.redact === true;
  return (
    <div className="shell">
      <nav className="side" aria-label="Main">
        <div className="brand">
          <strong>
            PathSight
            {info.data && (
              <em className="brand-version" title={info.data.commit && info.data.commit !== "none" ? `Commit ${info.data.commit}` : undefined}>
                {versionLabel(info.data.version)}
              </em>
            )}
          </strong>
          <span>Network &amp; DNS Intelligence</span>
        </div>
        {groups.map((g) => (
          <div key={g.label} className="navgroup">
            <span className="navhead">{g.label}</span>
            {g.screens.map((s) => (
              <NavLink key={s.path} to={s.path} className={({ isActive }) => (isActive ? "active" : "")}>
                {s.label}
              </NavLink>
            ))}
          </div>
        ))}
        <div className="foot">
          <label className="toggle" title="Replace account IDs, ARNs, IPs, CIDRs and names with placeholders">
            <input type="checkbox" checked={redact || forced} disabled={forced} onChange={(e) => setRedact(e.target.checked)} /> Redact
          </label>
          <span className="pill">read-only</span>
          {info.data?.demo && <span className="pill demo">demo estate</span>}
        </div>
      </nav>
      <div className="content">
      {/* Update and Quit, at the top right of every screen. */}
      <header className="topbar no-print">
        <AppControls />
      </header>
      <main>
        <ErrorBoundary key={location.pathname}>
        <Routes>
          <Route path="/" element={info.loading ? null : <Home demo={info.data?.demo} />} />
          <Route path="/overview" element={<Overview />} />
          <Route path="/firewall" element={<FirewallInsights />} />
          <Route path="/dns-domains" element={<DNSDomains />} />
          <Route path="/connect" element={<Connect />} />
          <Route path="/connect-azure" element={<ConnectAzure />} />
          <Route path="/topology" element={<Topology />} />
          <Route path="/diagnostics" element={<Diagnostics />} />
          <Route path="/hybrid" element={<Hybrid />} />
          <Route path="/dns" element={<DNSExplorer />} />
          <Route path="/path-analyzer" element={<PathAnalyzer />} />
          <Route path="/findings" element={<Findings />} />
          <Route path="/reports" element={<Reports />} />
          <Route path="*" element={<Navigate to="/connect" replace />} />
        </Routes>
        </ErrorBoundary>
      </main>
      </div>
    </div>
  );
}
