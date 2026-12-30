# Architecture

## Data flow

    capture -> parsing -> TCP tracking -> stream reconstruction
                       -> flow analysis
    events -> detection (+ custom rules) -> evidence store -> correlation
    capture -> Redis -> FastAPI/WebSocket -> React
    evidence store -> FastAPI/REST -> React

## Decisions

1. Modular monolith first. Split processes only for a demonstrated need.
2. Bounded queues between stages. Overload must be measured, not hidden.
3. Only packet capture gets elevated privileges. The API never runs as root.
4. All network data is untrusted input.
5. Dependencies are added in the phase that first uses them.

## Capture

- A reader thread feeds a bounded queue consumed by asyncio.
- Live sources drop and count when full; file sources wait.
- Packets are kept as raw bytes with nanosecond integer timestamps.
- Current limitation: live capture runs the whole command as root.

## Parsing

- Ethernet, VLAN, Linux cooked, raw IP, ARP, IPv4, IPv6, TCP, UDP, ICMP, DNS.
- Parse errors are recorded on the packet; earlier layers are kept.
- Not yet handled: checksums, IP reassembly, DNS over TCP, DNS answers.

## TCP tracking

- Passive state machine with bounded, least-recently-active eviction.
- Timeouts follow packet timestamps.
- Limits: reset checks are heuristic; checksums are not verified, so a
  damaged or forged segment can influence state.

## Stream reconstruction

- First copy wins on overlap; conflicts and gaps are recorded.
- Storage is capped per stream and, approximately, overall.
- Limits: data missing from the very end of a stream is not reported as a gap;
  midstream pickup starts at the first data seen.

## Flows

- Bidirectional records with idle and active timeouts, bounded in number.
- Limits: flows expire only when later packets arrive or input ends; after an
  active-timeout split the initiator is guessed again and may swap; later IP
  fragments form a separate flow without ports.

## Detection

- TOML rules over packet, DNS, flow and stream events, plus an ARP monitor.
- Limits: slow scans stay under thresholds; encrypted content is not visible;
  content rules see only stored stream bytes; flow and stream alerts arrive
  when those end; flooding can push old entries out of bounded state.

## Anomaly detection

- Per-host median/MAD baselines, beacon timing and DNS subdomain entropy.
- Limits: baselines live in memory and are lost on exit; a live window is
  judged only when later traffic arrives; slow changes become the new normal;
  timer-based software resembles beacons; random delays can hide a beacon.

## Evidence

- Per-case SHA-256 hash chain in PostgreSQL, sealed when the run completes.
- Append-only triggers; incidents are computed from stored alerts and flows.
- Limits: a database administrator can rebuild a chain, so head hashes must be
  noted elsewhere; analysis settings other than rules are not recorded;
  database writes are synchronous; verification loads a whole case in memory.

## API and live events

- Capture publishes to Redis; a separate non-root API serves REST and WebSocket.
- Token authentication, Host and Origin checks, bounded client queues.
- Limits: one shared token, no TLS and no rate limiting, so keep it on
  localhost; live messages can be lost, so reload through REST; publishing is
  synchronous; the API uses the same database account as capture.

## Dashboard

- React and TypeScript; the token is held in memory only.
- Live alerts over WebSocket; cases, verification and records over REST.
- Limits: the API address is fixed to 127.0.0.1:8080; live alerts are cleared
  on reload; the case list refreshes only on request.