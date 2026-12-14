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
import { useRedact } from "./lib/redact";
import ErrorBoundary from "./components/ErrorBoundary";

const screens = [
  { path: "/connect", label: "Connect AWS" },
  { path: "/connect-azure", label: "Connect Azure" },
  { path: "/topology", label: "Topology" },
  { path: "/path-analyzer", label: "Path Analyzer" },
  { path: "/dns", label: "DNS Explorer" },
  { path: "/hybrid", label: "Hybrid Connectivity" },
  { path: "/findings", label: "Findings" },
  { path: "/reports", label: "Reports" },
  { path: "/diagnostics", label: "Diagnostics" },
];

// The landing page is Connect AWS: it shows the sign-in and what is scanned,
// and it never depends on the estate, so bad data cannot blank it.
function Home() {
  return <Navigate to="/connect" replace />;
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
        <ErrorBoundary key={location.pathname}>
        <Routes>
          <Route path="/" element={<Home />} />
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
  );
}
