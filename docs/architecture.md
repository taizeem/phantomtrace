# Architecture

## Data flow

    capture -> parsing -> TCP tracking -> stream reconstruction
                       -> flow analysis
    events -> detection (+ custom rules) -> correlation -> evidence store
    evidence/alerts -> Redis -> FastAPI/WebSockets -> React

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