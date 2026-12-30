# PHANTOMTRACE

A defensive network intelligence and digital forensics platform written in Python, with a React dashboard. It reads packets from capture files or live interfaces, rebuilds TCP conversations, detects suspicious behavior and stores tamper-evident evidence.

> **Authorized use only.** Monitor only networks and systems you own or have explicit permission to monitor. Captured traffic can contain private data.

## Features

- **Capture:** pcap and pcapng replay, or live interfaces with BPF filters and drop counters
- **Parsing:** Ethernet, VLAN, ARP, IPv4, IPv6, TCP, UDP, ICMP and DNS questions
- **TCP analysis:** connection state tracking and stream reconstruction with SHA-256 fingerprints
- **Flows:** bidirectional flow records, top hosts and services, JSON Lines export
- **Detection:** editable TOML rules and an ARP address-change monitor
- **Anomalies:** per-host volume baselines, beaconing and DNS tunnel indicators
- **Evidence:** hash-chained, append-only cases in PostgreSQL with incident correlation
- **API and dashboard:** authenticated REST, live WebSocket alerts and a case browser

## Architecture

```mermaid
flowchart LR
    A[pcap or interface] --> B[Capture] --> C[Parsing]
    C --> D[TCP tracking and streams]
    C --> E[Flows]
    C --> F[Detection and anomalies]
    D --> F
    E --> F
    F --> G[(PostgreSQL)]
    F --> H[(Redis)]
    G --> I[FastAPI]
    H --> I
    I --> J[React dashboard]
```

Design decisions and known limits are described in [`docs/architecture.md`](docs/architecture.md).

## Requirements

- Linux (developed on Ubuntu)
- Python 3.12 or newer, and [uv](https://docs.astral.sh/uv/)
- Docker with Compose
- `tcpdump`, for live capture filters
- Node.js 20.19+ or 22.12+, for dashboard development

## Installation

```bash
git clone https://github.com/taizeem/phantomtrace
cd phantomtrace
uv sync
(cd dashboard && npm install)

cp .env.example .env
chmod 600 .env
for name in DB_PASSWORD DB_READER_PASSWORD REDIS_PASSWORD API_TOKEN; do
  sed -i "s/^PHANTOMTRACE_${name}=$/PHANTOMTRACE_${name}=$(openssl rand -hex 32)/" .env
done

sudo docker compose up -d --wait
uv run phantomtrace evidence init
uv run phantomtrace evidence create-reader
```

## Quick start

Analyze synthetic traffic. Nothing is sent on the network, and no database is needed:

```bash
uv run python scripts/generate_threat_sample.py data/threat.pcap
uv run phantomtrace capture -r data/threat.pcap -q -C -F
```

## Running the dashboard

### Option A: containers

```bash
sudo docker compose --profile app up -d --build --wait
```

### Option B: development

```bash
uv run phantomtrace serve              # terminal 1
cd dashboard && npm run dev            # terminal 2
```

Use one option at a time, because both use ports 8080 and 5173.

Open <http://localhost:5173> and enter the value of `PHANTOMTRACE_API_TOKEN` from `.env`. Then publish a capture:

```bash
uv run phantomtrace capture -r data/threat.pcap -q --case demo-001 --publish
```

Each case needs a new name.

## Live capture

In a container that has only the raw-socket capability:

```bash
sudo docker compose run --rm --build capture -i lo -d 30 -q --case live-001 --publish
```

Or directly on the host, which runs the whole command as root:

```bash
sudo env PYTHONDONTWRITEBYTECODE=1 .venv/bin/phantomtrace capture -i lo -d 30 -q
```

## Command reference

| Command | Purpose |
|---|---|
| `phantomtrace info` | Show settings, with secrets masked |
| `phantomtrace capture` | Analyze a file or interface |
| `phantomtrace serve` | Run the API |
| `phantomtrace evidence init` | Create database tables |
| `phantomtrace evidence create-reader` | Create the read-only account |
| `phantomtrace evidence list` | List cases |
| `phantomtrace evidence verify CASE [--head HASH]` | Check a case for tampering |
| `phantomtrace evidence incidents CASE` | Group alerts into incidents |

Run these with `uv run`.

### Capture options

| Option | Purpose |
|---|---|
| `-r FILE` / `-i NAME` | Read a file or an interface (one is required) |
| `-f FILTER` | BPF filter, live capture only |
| `-c N` / `-d SECONDS` | Stop after N packets or a duration |
| `-q` | Hide per-packet lines |
| `-C` / `-S` / `-F` | Show connections, streams or flows |
| `--top N` | Show the busiest hosts and services |
| `--rules FILE` | Load extra rules (repeatable) |
| `--flows-out FILE` / `--alerts-out FILE` | Save JSON Lines |
| `--extract DIR` | Save reconstructed payloads (sensitive) |
| `--case NAME` | Store evidence as a new case |
| `--publish` | Send live events to the dashboard |

## Detection rules

Built-in rules are in `src/phantomtrace/detection/default_rules.toml`. Add your own like this:

```toml
[[rule]]
id = "local-rdp"
title = "Remote desktop connection attempt"
severity = "medium"            # low, medium, high or critical
on = "packet"                  # packet, dns, flow or stream
match = [
  { field = "dst_port", op = "eq", value = 3389 },
  { field = "tcp_flags", op = "eq", value = "S" },
]
```

All conditions must match. Operators: `eq`, `ne`, `gt`, `ge`, `lt`, `le`, `in`, `contains`, `not_contains`, `startswith`, `endswith`, `in_cidr`.

| Event | Fields, besides `src_ip`, `src_port`, `dst_ip`, `dst_port` |
|---|---|
| `packet` | `protocol`, `tcp_flags` |
| `dns` | `query_name`, `query_length`, `query_type`, `is_response` |
| `flow` | `protocol`, `bytes_out`, `bytes_in`, `packets_out`, `packets_in`, `duration_seconds` |
| `stream` | `bytes`, `conflicts`, `gaps`, `data` |

Optional keys are `group_by`, `cooldown_seconds` and `threshold`, for example `{ count = 20, window_seconds = 60, distinct = "dst_port" }`.

## Configuration

Settings come from environment variables or `.env`, with the prefix `PHANTOMTRACE_`. See `.env.example`. Unknown keys in `.env` are rejected.

| Group | Controls |
|---|---|
| `LOG_*` | Log level and format |
| `QUEUE_MAX_SIZE` | Capture buffer size |
| `TCP_*`, `STREAM_*`, `FLOW_*` | Timeouts and memory limits |
| `ANOMALY_*` | Window, history and sensitivity |
| `DB_*`, `REDIS_*` | Service connections |
| `API_*` | Address, token, allowed hosts and origins |

## API

All `/api` routes need `Authorization: Bearer <token>`.

| Route | Returns |
|---|---|
| `GET /health` | Service status (no token) |
| `GET /api/cases` | All cases |
| `GET /api/cases/{name}` | One case |
| `GET /api/cases/{name}/records` | Records; `kind`, `after`, `limit` |
| `GET /api/cases/{name}/verify` | Integrity check |
| `GET /api/cases/{name}/incidents` | Correlated incidents |
| `WS /ws/events` | Live events; send `{"token": "..."}` first |

In development mode, interactive documentation is at `/docs`.

## Testing

```bash
./scripts/check.sh                      # lint, types, tests, dashboard build
uv run python scripts/benchmark.py      # analysis throughput
```

Database and Redis tests are skipped if those services are unavailable. The live capture test needs root:

```bash
sudo env PYTHONDONTWRITEBYTECODE=1 .venv/bin/python -m pytest -p no:cacheprovider \
  tests/integration/test_live_capture.py
```

## Project layout

```text
src/phantomtrace/
├── capture/      packet sources, engine, CLI output
├── parsing/      protocol decoders
├── tracking/     TCP connection state
├── reassembly/   byte stream reconstruction
├── flows/        flow records and totals
├── detection/    rule engine and ARP monitor
├── anomaly/      behavioral monitors
├── forensics/    evidence chain, storage, correlation
├── realtime/     Redis publisher
└── api/          FastAPI and WebSocket server
dashboard/        React and TypeScript
scripts/          sample generators, benchmark, checks
rules/            example custom rules
tests/            unit and integration tests
```

## Security and limitations

- The API has one shared token, no TLS and no rate limiting. Keep it on localhost.
- A database administrator could rebuild a hash chain. Record each case's head hash elsewhere.
- Encrypted traffic content can't be inspected.
- IP fragments aren't reassembled, checksums aren't verified, and DNS over TCP and DNS answers aren't decoded.
- Slow or randomized activity can stay below detection thresholds.
- Anomaly baselines are held in memory and reset on each run.
- Alerts are leads to investigate, not proof of an attack.

Analysis alone reached about 30,000 packets per second on one test core. Live capture loss and database load weren't measured.

## Licensing

No license has been chosen yet. Scapy is licensed under GPL-2.0, so consider that before choosing one or distributing the project.