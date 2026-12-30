import { useEffect, useState } from "react";
import {
  casePath,
  get,
  KINDS,
  PAGE_SIZE,
  recordsPath,
  type EvidenceRecord,
  type Incident,
  type Verification,
} from "./api";

type Props = { name: string; token: string };

/** Fetch `path`, ignoring answers that arrive after the path has changed. */
function useApi<T>(path: string, token: string) {
  const [result, setResult] = useState<{ path: string; data?: T; error?: string }>();

  useEffect(() => {
    const controller = new AbortController();
    get<T>(path, token, controller.signal)
      .then((data) => setResult({ path, data }))
      .catch((reason) => {
        if (!controller.signal.aborted) setResult({ path, error: String(reason) });
      });
    return () => controller.abort();
  }, [path, token]);

  // A result for an earlier path counts as "still loading".
  return result?.path === path ? result : undefined;
}

function Badge({ name, token }: Props) {
  const check = useApi<Verification>(casePath(name, "verify"), token);
  if (!check) return <p>Verifying…</p>;
  if (!check.data) return <p role="alert">{check.error}</p>;
  const { ok, problems, head } = check.data;
  return (
    <p className={ok ? "badge ok" : "badge failed"}>
      {ok ? "✔ Chain verified" : `✘ Verification failed: ${problems.join("; ")}`}
      <br />
      <small>head {head}</small>
    </p>
  );
}

function Incidents({ name, token }: Props) {
  const found = useApi<Incident[]>(casePath(name, "incidents"), token);
  if (!found) return <p>Loading incidents…</p>;
  if (!found.data) return <p role="alert">{found.error}</p>;
  if (found.data.length === 0) return <p>No incidents.</p>;
  return (
    <ul>
      {found.data.map((n, i) => (
        <li key={i} className={n.severity}>
          <b>{n.severity}</b> {n.source}: {n.alerts} alert(s), {n.rules.join(", ")}
        </li>
      ))}
    </ul>
  );
}

function Records({ name, token }: Props) {
  const [kind, setKind] = useState("all");
  // The `after` value of every page visited, so we can go back.
  const [pages, setPages] = useState([0]);
  const after = pages[pages.length - 1];
  const page = useApi<EvidenceRecord[]>(recordsPath(name, kind, after), token);
  const rows = page?.data ?? [];

  return (
    <>
      <label>
        Kind{" "}
        <select
          value={kind}
          onChange={(e) => {
            setKind(e.target.value);
            setPages([0]);
          }}
        >
          {KINDS.map((k) => (
            <option key={k}>{k}</option>
          ))}
        </select>
      </label>
      {!page && <p>Loading records…</p>}
      {page?.error && <p role="alert">{page.error}</p>}
      {page?.data && rows.length === 0 && <p>No more records.</p>}
      {rows.map((r) => (
        <details key={r.seq}>
          <summary>
            #{r.seq} {r.kind} <small>{r.occurred_at}</small>
          </summary>
          <pre>{JSON.stringify(r.data, null, 2)}</pre>
        </details>
      ))}
      <button disabled={pages.length === 1} onClick={() => setPages(pages.slice(0, -1))}>
        Previous
      </button>
      <button
        disabled={rows.length < PAGE_SIZE}
        onClick={() => setPages([...pages, rows[rows.length - 1].seq])}
      >
        Next
      </button>
    </>
  );
}

export default function CaseView({ name, token }: Props) {
  return (
    <section>
      <h2>Case {name}</h2>
      <Badge name={name} token={token} />
      <h3>Incidents</h3>
      <Incidents name={name} token={token} />
      <h3>Evidence records</h3>
      <Records name={name} token={token} />
    </section>
  );
}