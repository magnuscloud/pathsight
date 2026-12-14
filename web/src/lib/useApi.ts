import { useEffect, useState } from "react";
import { get } from "./api";

export type Loaded<T> = { data?: T; error?: string; loading: boolean };

/** Loads a GET endpoint once and on path change; an empty path loads nothing. */
/**
 * fix() fills in lists the API may send as null, so a page never dereferences null.
 * A request that never answers ends in an error after 30 s, not an endless "Loading…".
 */
export function useApi<T>(path: string, fix?: (raw: T) => T): Loaded<T> {
  const [state, setState] = useState<Loaded<T>>({ loading: true });
  useEffect(() => {
    if (!path) {
      setState({ loading: false });
      return;
    }
    const ctrl = new AbortController();
    setState({ loading: true });
    const signal = AbortSignal.any([ctrl.signal, AbortSignal.timeout(30_000)]);
    get<T>(path, signal)
      .then((raw) => setState({ data: fix ? fix(raw) : raw, loading: false }))
      .catch((e: unknown) => {
        if (ctrl.signal.aborted) return;
        setState({ error: e instanceof Error ? e.message : String(e), loading: false });
      });
    return () => ctrl.abort();
  }, [path]);
  return state;
}
