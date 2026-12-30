import { useState } from "react";
import { API, useLive } from "./live";

type Case = { name: string; record_count: number; closed: boolean };
type Incident = { source: string; severity: string; alerts: number; rules: string[] };

async function get<T>(path: string, token: string): Promise<T> {
  const response = await fetch(`http://${API}${path}`, {
    headers: { Authorization: `Bearer ${token}` },
  });
  if (!response.ok) throw new Error(`Request failed (${response.status})`);
  return response.json() as Promise<T>;
}

function Dashboard({ token }: { token: string }) {
  const { alerts, protocols, status } = useLive(token);
  const [cases, setCases] = useState<Case[]>([]);
  const [incidents, setIncidents] = useState<Incident[]>([]);
  const [error, setError] = useState("");

  const load = async <T,>(path: string, save: (value: T) => void) => {
    try {
      save(await get<T>(path, token));
      setError("");
    } catch (reason) {
      setError(String(reason));
    }
  };

  return (
    <main>
      <h1>PHANTOMTRACE</h1>
      <p>Stream: {status}</p>
      <p>{Object.entries(protocols).map(([k, v]) => `${k}: ${v}`).join(" · ")}</p>

      <h2>Live alerts</h2>
      {alerts.length === 0 && <p>No alerts yet.</p>}
      <ul>
        {alerts.map((a, i) => (
          <li key={alerts.length - i} className={a.severity}>
            <b>{a.severity}</b> {a.title}: {a.source} → {a.target}
            <small> {a.time}</small>
          </li>
        ))}
      </ul>

      <h2>Cases</h2>
      <button onClick={() => load("/api/cases", setCases)}>Refresh</button>
      {error && <p role="alert">{error}</p>}
      {cases.map((c) => (
        <button
          key={c.name}
          onClick={() => {
            setIncidents([]);
            load(`/api/cases/${encodeURIComponent(c.name)}/incidents`, setIncidents);
          }}
        >
          {c.name} ({c.record_count}){c.closed ? "" : " OPEN"}
        </button>
      ))}
      <ul>
        {incidents.map((n, i) => (
          <li key={i} className={n.severity}>
            <b>{n.severity}</b> {n.source}: {n.alerts} alert(s), {n.rules.join(", ")}
          </li>
        ))}
      </ul>
    </main>
  );
}

export default function App() {
  const [draft, setDraft] = useState("");
  const [token, setToken] = useState("");
  if (token) return <Dashboard token={token} />;
  return (
    <main>
      <h1>PHANTOMTRACE</h1>
      <input
        type="password"
        aria-label="API token"
        placeholder="API token"
        value={draft}
        onChange={(e) => setDraft(e.target.value)}
      />
      <button onClick={() => setToken(draft.trim())}>Connect</button>
    </main>
  );
}