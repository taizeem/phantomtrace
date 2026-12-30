import { useState } from "react";
import { get, type Case } from "./api";
import CaseView from "./CaseView";
import { useLive } from "./live";

function Dashboard({ token }: { token: string }) {
  const { alerts, protocols, status } = useLive(token);
  const [cases, setCases] = useState<Case[]>([]);
  const [selected, setSelected] = useState("");
  const [error, setError] = useState("");

  const refresh = async () => {
    try {
      setCases(await get<Case[]>("/api/cases", token));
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
      <button onClick={refresh}>Refresh</button>
      {error && <p role="alert">{error}</p>}
      {cases.map((c) => (
        <button
          key={c.name}
          aria-pressed={c.name === selected}
          onClick={() => setSelected(c.name)}
        >
          {c.name} ({c.record_count}){c.closed ? "" : " OPEN"}
        </button>
      ))}
      {/* A new key resets all state when another case is chosen. */}
      {selected && <CaseView key={selected} name={selected} token={token} />}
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