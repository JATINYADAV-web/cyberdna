"""
Sends real HTTP requests to a running CyberDNA instance to (a) register a
small sample environment and (b) replay a realistic day of normal traffic
followed by one anomalous scenario, so you can see baselining and detection
working against the live API.

This is a test/integration script, not a mock - every event goes through
the real ingestion pipeline (graph updates, baseline updates, risk scoring)
exactly the way a production log shipper or SIEM connector would call it.

Usage:
    python generate_sample_traffic.py --base-url http://localhost:8000
"""
import argparse
import datetime as dt
import random
import sys
import time

import urllib.request
import json


def post(base_url: str, path: str, payload: dict):
    req = urllib.request.Request(
        base_url + path,
        data=json.dumps(payload).encode(),
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    try:
        with urllib.request.urlopen(req) as resp:
            return json.loads(resp.read())
    except urllib.error.HTTPError as e:
        body = e.read().decode()
        print(f"  [{e.code}] {path} -> {body}", file=sys.stderr)
        return None


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--base-url", default="http://localhost:8000")
    ap.add_argument("--days", type=int, default=10, help="days of normal baseline traffic to replay")
    ap.add_argument("--skip-anomaly", action="store_true")
    args = ap.parse_args()
    base = args.base_url.rstrip("/")

    print("Registering entities (Layer 1 - structural DNA)...")
    entities = [
        {"name": "alice", "type": "user"},
        {"name": "bob", "type": "user"},
        {"name": "app-server-1", "type": "service"},
        {"name": "billing-api", "type": "service"},
        {"name": "prod-database", "type": "server", "sensitivity": "critical"},
        {"name": "admin-console", "type": "server", "sensitivity": "sensitive"},
    ]
    for e in entities:
        post(base, "/entities", e)

    print(f"Replaying {args.days} days of normal traffic for alice and bob...")
    users = [
        ("alice", "alice-laptop", "app-server-1", 10, "49.36.10.5", "IN-DL"),
        ("bob", "bob-desktop", "billing-api", 14, "49.36.22.9", "IN-DL"),
    ]
    now = dt.datetime.utcnow()
    for day in range(args.days, 0, -1):
        for actor, device, target, hour, ip, geo in users:
            ts = (now - dt.timedelta(days=day)).replace(
                hour=hour, minute=random.randint(0, 20), second=0, microsecond=0
            )
            post(base, "/events", {
                "actor_name": actor, "device_name": device, "target_name": target,
                "action": "login", "source_ip": ip, "geo": geo, "privileged": False,
                "timestamp": ts.isoformat(),
            })
            for _ in range(random.randint(3, 8)):
                ts2 = ts + dt.timedelta(minutes=random.randint(1, 90))
                post(base, "/events", {
                    "actor_name": actor, "device_name": device, "target_name": target,
                    "action": "api_call", "source_ip": ip, "geo": geo, "privileged": False,
                    "timestamp": ts2.isoformat(),
                })

    print("Baseline replay complete.")

    if not args.skip_anomaly:
        print("Firing one anomalous scenario for alice (compromised-credential pattern)...")
        result = post(base, "/events", {
            "actor_name": "alice", "device_name": "unknown-device-7",
            "target_name": "prod-database", "action": "data_access",
            "source_ip": "185.220.101.1", "geo": "RU-MOW", "privileged": True,
            "timestamp": now.isoformat(),
        })
        print(json.dumps(result, indent=2))

    print(f"\nDone. Open {base}/ to view the dashboard.")


if __name__ == "__main__":
    main()
