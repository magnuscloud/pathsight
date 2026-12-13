import { useEffect, useState } from "react";
import { get } from "./api";

export type Loaded<T> = { data?: T; error?: string; loading: boolean };

/** Loads a GET endpoint once and on path change; an empty path loads nothing. */
export function useApi<T>(path: string): Loaded<T> {
  const [state, setState] = useState<Loaded<T>>({ loading: true });
  useEffect(() => {
    if (!path) {
      setState({ loading: false });
      return;
    }
    const ctrl = new AbortController();
    setState({ loading: true });
    get<T>(path, ctrl.signal)
      .then((data) => setState({ data, loading: false }))
      .catch((e: unknown) => {
        if (ctrl.signal.aborted) return;
        setState({ error: e instanceof Error ? e.message : String(e), loading: false });
      });
    return () => ctrl.abort();
  }, [path]);
  return state;
}
