import { createContext, useContext, useEffect, useMemo, useState, type ReactNode } from "react";

// Region and stage (environment) filters. They are shared by every screen and
// kept in this browser only, so they stay put when you move between pages.
const KEY = "pathsight.filters";

export interface Filters {
  regions: string[];
  stages: string[];
}

interface Ctx extends Filters {
  setRegions: (v: string[]) => void;
  setStages: (v: string[]) => void;
  clear: () => void;
  active: boolean;
}

const empty: Filters = { regions: [], stages: [] };
const FilterCtx = createContext<Ctx>({ ...empty, setRegions: () => {}, setStages: () => {}, clear: () => {}, active: false });

/** Adds ?region= and ?stage= to an API path. */
export function withFilters(path: string, f: Filters): string {
  const q: string[] = [];
  if (f.regions.length) q.push("region=" + encodeURIComponent(f.regions.join(",")));
  if (f.stages.length) q.push("stage=" + encodeURIComponent(f.stages.join(",")));
  if (!q.length) return path;
  return path + (path.includes("?") ? "&" : "?") + q.join("&");
}

function load(): Filters {
  try {
    const v = JSON.parse(localStorage.getItem(KEY) ?? "null") as Partial<Filters> | null;
    return { regions: v?.regions ?? [], stages: v?.stages ?? [] };
  } catch {
    return empty;
  }
}

export function FilterProvider({ children }: { children: ReactNode }) {
  const [f, setF] = useState<Filters>(load);
  useEffect(() => localStorage.setItem(KEY, JSON.stringify(f)), [f]);
  const value = useMemo<Ctx>(
    () => ({
      ...f,
      setRegions: (regions) => setF((x) => ({ ...x, regions })),
      setStages: (stages) => setF((x) => ({ ...x, stages })),
      clear: () => setF(empty),
      active: f.regions.length + f.stages.length > 0,
    }),
    [f],
  );
  return <FilterCtx.Provider value={value}>{children}</FilterCtx.Provider>;
}

export const useFilters = () => useContext(FilterCtx);
