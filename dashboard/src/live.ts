import { useEffect, useReducer, useState } from "react";

export const API = "127.0.0.1:8080";

export type Alert = {
  time: string;
  severity: string;
  title: string;
  source: string;
  target: string;
};
export type Live = { alerts: Alert[]; protocols: Record<string, number> };
export type Message =
  | { type: "ready" }
  | { type: "alert"; data: Alert }
  | { type: "stats" | "finished"; data: { protocols: Record<string, number> } };

export const empty: Live = { alerts: [], protocols: {} };

export function reduce(state: Live, message: Message): Live {
  switch (message.type) {
    case "alert": // newest first, and never grow without limit
      return { ...state, alerts: [message.data, ...state.alerts].slice(0, 200) };
    case "stats":
    case "finished":
      return { ...state, protocols: message.data.protocols };
    default:
      return state;
  }
}

export function useLive(token: string) {
  const [state, dispatch] = useReducer(reduce, empty);
  const [status, setStatus] = useState("connecting");

  useEffect(() => {
    let socket: WebSocket;
    let timer: number | undefined;
    let stopped = false;

    const connect = () => {
      socket = new WebSocket(`ws://${API}/ws/events`);
      socket.onopen = () => socket.send(JSON.stringify({ token }));
      socket.onmessage = (event) => {
        const message = JSON.parse(event.data) as Message;
        if (message.type === "ready") setStatus("live");
        dispatch(message);
      };
      socket.onclose = (event) => {
        if (stopped) return;
        if (event.code === 1008) return setStatus("rejected: check the token");
        setStatus("reconnecting");
        timer = window.setTimeout(connect, 2000);
      };
    };

    connect();
    return () => {
      // Cleanup: without this, old sockets would pile up.
      stopped = true;
      window.clearTimeout(timer);
      socket.close();
    };
  }, [token]);

  return { ...state, status };
}