// Thin client. Reads are GET. The few writes (Connect AWS: sign in, choose
// accounts, scan) change only PathSight's own local files and go to
// /api/v1/setup/*; they carry a header a cross-site page cannot send.

export class ApiError extends Error {
  constructor(message: string, public status: number) {
    super(message);
  }
}

async function parse<T>(res: Response): Promise<T> {
  const body = await res.json().catch(() => ({}));
  if (!res.ok) throw new ApiError((body as { error?: string }).error ?? res.statusText, res.status);
  return body as T;
}

export async function get<T>(path: string, signal?: AbortSignal): Promise<T> {
  return parse<T>(await fetch(path, { signal, headers: { Accept: "application/json" } }));
}

export async function post<T>(path: string, body: unknown = {}): Promise<T> {
  return parse<T>(
    await fetch(path, {
      method: "POST",
      headers: { "Content-Type": "application/json", "X-PathSight": "1", Accept: "application/json" },
      body: JSON.stringify(body),
    }),
  );
}
