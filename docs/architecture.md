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
3. Least privilege: capture gets raw sockets; the API never runs as root.
4. All network data is untrusted input.
5. Dependencies are added in the phase that first uses them.

## Capture

- A reader thread feeds a bounded queue consumed by asyncio.
- Live sources drop and count when full; file sources wait.
- Packets are kept as raw bytes with nanosecond integer timestamps.
- Limit: with `sudo` the whole command runs as root; the capture container
  narrows this to the NET_RAW capability.

## Parsing

- Ethernet, VLAN, Linux cooked, raw IP, ARP, IPv4, IPv6, TCP, UDP, ICMP, DNS.
- Parse errors are recorded on the packet; earlier layers are kept.
- Not handled: checksums, IP reassembly, DNS over TCP, DNS answers.

## TCP tracking and streams

- Passive state machine; bounded tables; first copy wins on overlap.
- Limits: reset checks are heuristic; forged or damaged segments can influence
  state; data missing from the end of a stream is not reported as a gap.

## Flows

- Bidirectional records with idle and active timeouts.
- Limits: expiry needs later packets; active-timeout splits may swap direction;
  later IP fragments form a separate flow.

## Detection and anomalies

- TOML rules, an ARP monitor, per-host baselines, beacon and DNS tunnel checks.
- Limits: slow or randomized activity can evade thresholds; encrypted content
  is not visible; baselines are lost on exit.

## Evidence

- Per-case SHA-256 hash chain, append-only triggers, sealed cases.
- Limits: a database administrator can rebuild a chain, so note head hashes
  elsewhere; database writes are synchronous; verification loads a whole case.

## API and dashboard

- Token authentication, Host and Origin checks, bounded client queues.
- The containerized API uses a read-only database account.
- Limits: one shared token, no TLS or rate limiting, localhost only; live
  messages can be lost; the dashboard expects the API at 127.0.0.1:8080.

## Performance

- About 30,000 packets per second for analysis alone on one test core.
- Garbage collection causes occasional stalls of tens of milliseconds.
- Not measured: live capture loss, database write load, very large tables.