import { withFilters, useFilters } from "./filters";
import { createContext, useContext, useEffect, useState, type ReactNode } from "react";

// The Redact toggle replaces account IDs, ARNs, IPs, CIDRs and names with
// placeholders on the server, so a screenshot is safe to share. It is stored
// in this browser only.
const KEY = "pathsight.redact";

interface Ctx {
  redact: boolean;
  setRedact: (v: boolean) => void;
  /** Adds ?redact=1 (when on) and the region/stage filters to an API path. */
  url: (path: string) => string;
}

const Redact = createContext<Ctx>({ redact: false, setRedact: () => {}, url: (p) => p });

export function withRedact(path: string, on: boolean): string {
  if (!on) return path;
  return path + (path.includes("?") ? "&" : "?") + "redact=1";
}

export function RedactProvider({ children, forced = false }: { children: ReactNode; forced?: boolean }) {
  const [stored, setStored] = useState(() => localStorage.getItem(KEY) === "1");
  const redact = forced || stored;
  const filters = useFilters();
  useEffect(() => localStorage.setItem(KEY, stored ? "1" : "0"), [stored]);
  return <Redact.Provider value={{ redact, setRedact: setStored, url: (p) => withFilters(withRedact(p, redact), filters) }}>{children}</Redact.Provider>;
}

export const useRedact = () => useContext(Redact);
