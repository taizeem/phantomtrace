import { API } from "./live";

export type Case = { name: string; record_count: number; closed: boolean };
export type Incident = {
  source: string;
  severity: string;
  alerts: number;
  rules: string[];
};
export type Verification = { ok: boolean; problems: string[]; head: string };
export type EvidenceRecord = {
  seq: number;
  kind: string;
  occurred_at: string;
  data: unknown;
};

export const KINDS = ["all", "alert", "flow", "stream", "run", "capture_stats"];
export const PAGE_SIZE = 25;

export function casePath(name: string, rest: string): string {
  return `/api/cases/${encodeURIComponent(name)}/${rest}`;
}

export function recordsPath(name: string, kind: string, after: number): string {
  const query = new URLSearchParams({
    after: String(after),
    limit: String(PAGE_SIZE),
  });
  if (kind !== "all") query.set("kind", kind);
  return casePath(name, `records?${query}`);
}

export async function get<T>(
  path: string,
  token: string,
  signal?: AbortSignal,
): Promise<T> {
  const response = await fetch(`http://${API}${path}`, {
    headers: { Authorization: `Bearer ${token}` },
    signal,
  });
  if (response.status === 401) throw new Error("The API rejected the token");
  if (!response.ok) throw new Error(`Request failed (${response.status})`);
  return response.json() as Promise<T>;
}