import { useState, type ReactNode } from "react";

/**
 * Pages a long list: the first `size` rows, a button for more, and a filter
 * that narrows the list before paging. The controls are returned separately so
 * they can sit above or below a table (a <table> cannot hold them).
 */
export function usePaged<T>(items: T[], filter: ((x: T, q: string) => boolean) | undefined, size = 50) {
  const [q, setQ] = useState("");
  const [n, setN] = useState(size);
  const needle = q.trim().toLowerCase();
  const matched = needle && filter ? items.filter((x) => filter(x, needle)) : items;
  const rows = matched.slice(0, n);
  const more = matched.length - rows.length;
  const controls = (label: string): ReactNode => (
    <>
      {items.length > size && (
        <p className="row">
          <input placeholder={`Filter ${label}…`} value={q} aria-label={`Filter ${label}`} onChange={(e) => { setQ(e.target.value); setN(size); }} />
          <span className="muted">{matched.length} of {items.length}</span>
        </p>
      )}
      {more > 0 && (
        <p>
          <button onClick={() => setN(n + size)}>Show {Math.min(size, more)} more</button> <span className="muted">{more} not shown yet</span>
        </p>
      )}
    </>
  );
  return { rows, controls, total: items.length, matched: matched.length };
}
