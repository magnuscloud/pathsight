import { useEffect, useState } from "react";
import { get } from "./api";

export type Loaded<T> = { data?: T; error?: string; loading: boolean };

/**
 * Loads a GET endpoint once and on path change. fix() fills in lists the API
 * may send as null, so a page never dereferences null.
 */
export function useApi<T>(path: string, fix?: (raw: T) => T): Loaded<T> {
  const [state, setState] = useState<Loaded<T>>({ loading: true });
  useEffect(() => {
    const ctrl = new AbortController();
    setState({ loading: true });
    // A request that never answers ends in an error after 30 s, not an endless "Loading…".
    const signal = AbortSignal.any([ctrl.signal, AbortSignal.timeout(30_000)]);
    get<T>(path, signal)
      .then((raw) => setState({ data: fix ? fix(raw) : raw, loading: false }))
      .catch((e: unknown) => {
        if (ctrl.signal.aborted) return;
        setState({ error: e instanceof Error ? e.message : String(e), loading: false });
      });
    return () => ctrl.abort();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [path]);
  return state;
}
