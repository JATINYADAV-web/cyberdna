# CyberDNA — Digital Identity Deviation Monitor

CyberDNA doesn't try to detect attacks. It builds a behavioral fingerprint
of who/what normally talks to whom, when, how often, and with what
privileges — then it detects when that fingerprint changes, and explains
exactly why. This repo is a real, working implementation of that idea: a
FastAPI service you can point real (or realistic) telemetry at, and a
dashboard that shows the live deviation score.

> "Don't detect the attack. Detect the moment your digital DNA changes."

This is **not** a simulator. `POST /events` is a real ingestion endpoint —
the same shape of call a log shipper, SIEM connector, or IdP webhook would
make in production. The `sample_data/` script exists only to give it
something to learn from on a fresh install; every event it sends goes
through the exact same detection pipeline as live traffic would.

---

## Architecture

```
telemetry event (login, api_call, data_access, ...)
        │
        ▼
┌───────────────────┐     new/known edge?           ┌──────────────────────┐
│  Relationship      │───────────────────────────────▶│  Rule Engine (L2)    │
│  Graph (graph_     │                                │  known-bad IPs,      │
│  engine.py)         │                                │  impossible travel,  │
└───────────────────┘                                │  rate spikes, brute-  │
        │                                              │  force, privileged   │
        │                                              │  access to new       │
        ▼                                              │  sensitive targets   │
┌───────────────────┐                                └──────────────────────┘
│  Statistical        │                                          │
│  Baseline (L3)       │  Welford's online algorithm,             │
│  baseline.py          │  confidence ramps 0→1 over ~200          │
│                      │  samples per entity (cold-start           │
│                      │  handling)                                │
└───────────────────┘                                          │
        │                                                        │
        └──────────────────────┬─────────────────────────────────┘
                                ▼
                     ┌────────────────────┐
                     │   Risk Engine        │  fuses all signals into
                     │   (risk_engine.py)    │  a 0–100% deviation score
                     └────────────────────┘  + ranked, human-readable
                                │              explanation
                                ▼
                     Event stored · Alert raised if ≥ threshold
                                │
                                ▼
                     Dashboard (frontend/index.html)
```

### The three fused detection signals

| Layer | Works from event #1? | What it catches |
|---|---|---|
| **Rules** (`rules.py`) | Yes | Known-bad IPs, impossible travel, login-failure bursts, rate spikes, privileged access creating a brand-new path to a sensitive/critical asset |
| **Graph novelty** (`graph_engine.py`) | Yes | "This relationship has never existed before" — independent of any statistics |
| **Statistics** (`baseline.py`) | Ramps up over ~200 events per entity | "This is unusual *for this specific user/device*" — time-of-day, activity rate, etc., via Welford's online mean/variance so no raw history needs to be stored |

This directly implements the cold-start design from the spec: a brand-new
deployment is protected by rules + graph novelty from minute one, while the
statistical layer (which needs a learning period) is weighted in gradually
via a confidence score rather than trusted blindly, and never in place of
the other two.

### Explainability, not verdicts

Every score comes back with a ranked `contributors` list — which factors
fired and how much each contributed — matching the "Show Me What Changed"
philosophy from the design brief. The engine never returns a bare
threat/no-threat verdict; deviation is continuous (0–100%) with categories
(`normal_variation` / `unusual` / `highly_abnormal` / `critical_deviation`)
so a human analyst makes the final call.

---

## Project layout

```
cyberdna/
├── backend/
│   ├── app/
│   │   ├── main.py          FastAPI routes
│   │   ├── models.py        SQLAlchemy schema (Entity, Relationship, Event, Baseline, Alert)
│   │   ├── database.py      DB session/engine (SQLite by default, swap in Postgres via env var)
│   │   ├── baseline.py      Welford incremental statistics
│   │   ├── graph_engine.py  Relationship graph + novelty detection
│   │   ├── rules.py         Deterministic detection rules (Layer 2)
│   │   ├── risk_engine.py   Signal fusion + explanation generation
│   │   └── schemas.py       Pydantic request/response models
│   ├── blocklist_ips.txt    Sample known-bad indicator list (swap for a real feed)
│   ├── requirements.txt
│   └── Dockerfile
├── frontend/
│   └── index.html           Dashboard (vanilla JS, no build step, served by FastAPI)
├── sample_data/
│   └── generate_sample_traffic.py   Seeds a realistic baseline + one anomaly via the real API
├── docker-compose.yml
└── README.md
```

---

## Running it

### Option A — Docker (recommended, one command)

```bash
docker compose up --build
```

Then open **http://localhost:8000**. Data persists in a Docker volume
(`cyberdna_data`) across restarts.

### Option B — Local Python

```bash
cd backend
pip install -r requirements.txt
uvicorn app.main:app --host 0.0.0.0 --port 8000 --reload
```

Open **http://localhost:8000** — FastAPI serves the dashboard directly
alongside the API, so there's nothing else to run.

### Seed it with realistic traffic (optional but recommended for a demo/viva)

```bash
cd sample_data
python3 generate_sample_traffic.py --base-url http://localhost:8000 --days 10
```

This registers a small sample environment (two users, two services, a
sensitive DB and admin console), replays ten days of normal login/API
traffic through the real ingestion endpoint so the baselines mature, then
fires one realistic compromised-credential-style event so you can watch
the score jump and the explanation populate on the dashboard.

---

## API reference (also live at `/docs`)

| Method | Path | Purpose |
|---|---|---|
| `POST` | `/entities` | Register an entity + structural expectations (Layer 1, Day-0 knowledge) |
| `GET` | `/entities` | List registered entities |
| `GET` | `/entities/{name}/baseline` | View an entity's current statistical baseline |
| `POST` | `/events` | **Main ingestion endpoint.** Runs the full detection pipeline and returns the deviation score + explanation |
| `GET` | `/events/recent` | Recent event feed |
| `GET` | `/alerts` | Alerts (events that crossed `ALERT_THRESHOLD`) with full explanations |
| `GET` | `/dna/status` | Rolling-window organizational deviation score |
| `GET` | `/dna/report` | "Show me what changed" — new relationships + behavior deltas over a window |
| `GET` | `/graph` | Relationship graph as nodes/edges (for building your own visualization) |
| `GET` | `/health` | Liveness check |

Example real integration call:

```bash
curl -X POST http://localhost:8000/events \
  -H "Content-Type: application/json" \
  -d '{
    "actor_name": "jdoe",
    "device_name": "jdoe-laptop",
    "target_name": "prod-database",
    "action": "data_access",
    "source_ip": "203.0.113.44",
    "geo": "US-NY",
    "privileged": true
  }'
```

---

## Configuration

Set via environment variables (see `docker-compose.yml`):

| Variable | Default | Notes |
|---|---|---|
| `DATABASE_URL` | `sqlite:///./cyberdna.db` | Point at Postgres for production: `postgresql+psycopg2://user:pass@host/db` |
| `ALERT_THRESHOLD` | `40` | Deviation % at/above which an `Alert` row is created |
| `CORS_ORIGINS` | `*` | Restrict this in production |

---

## Wiring in real telemetry

`POST /events` is the integration point. In a real deployment you'd point
one of these at it:

- **Identity provider webhooks** (Okta/Azure AD/Auth0 sign-in events) → `actor_name`, `source_ip`, `geo`
- **Reverse proxy / API gateway access logs** → `actor_name`, `target_name`, `action: api_call`
- **EDR/device telemetry** → `device_name`, `actor_name`
- **Database audit logs** → `target_name` (mark the DB entity `sensitivity: "critical"` at registration so new privileged paths to it score heavily)

A lightweight log-shipper (Filebeat/Fluent Bit/a small Python cron) that
tails your existing logs and POSTs each line as a JSON event is the
realistic way to connect this to a live environment — no agent needs to
run on production hosts.

---

## Known limitations / where this differs from a production SIEM

Being upfront about this matters for both a viva and real deployment:

- **Single-node SQLite by default.** Fine for a demo or a small
  environment; swap `DATABASE_URL` to Postgres for concurrent-writer
  production use, and consider a message queue (Kafka/Redis Streams) in
  front of `/events` if ingest volume exceeds what one FastAPI process can
  handle synchronously.
- **No "DNA Purification" quarantine yet.** The design doc's idea of
  holding highly-unusual behavior out of the permanent baseline until it's
  confirmed legitimate isn't implemented — right now all events feed the
  baseline. This is the natural next feature to add (`baseline.py` is
  where it would plug in).
- **Geo is a caller-supplied string** (e.g. `"IN-DL"`), not derived from
  IP geolocation. Wire in a MaxMind/IP2Location lookup at the log-shipper
  level for real impossible-travel detection.
- **No auth on the API itself.** Put it behind your existing auth
  gateway/VPN before exposing it beyond localhost — this project focuses
  on the detection engine, not access control to the engine itself.
