"""
Rule engine (Layer 2 - "generic security baseline").

These checks require zero learning period - they work identically on the
very first event a brand-new deployment ever sees. This is what protects a
site during the days it takes the statistical baseline (baseline.py) to
mature, addressing the "CyberDNA should never wait 7 days to protect the
website" problem directly.
"""
import datetime as dt
import os
from typing import List, Dict, Optional
from sqlalchemy.orm import Session
from sqlalchemy import desc
from .models import Event

RATE_WINDOW_MINUTES = 10
RATE_SPIKE_THRESHOLD = 25       # events from same actor in the window
FAILED_LOGIN_BURST_THRESHOLD = 5
IMPOSSIBLE_TRAVEL_MINUTES = 30  # two different geos for same actor within this window

_BLOCKLIST_PATH = os.path.join(os.path.dirname(__file__), "..", "blocklist_ips.txt")


def _load_blocklist() -> set:
    try:
        with open(_BLOCKLIST_PATH) as f:
            return {line.strip() for line in f if line.strip() and not line.startswith("#")}
    except FileNotFoundError:
        return set()


_BLOCKLIST = _load_blocklist()


def rule_known_bad_ip(source_ip: Optional[str]) -> Optional[Dict]:
    if source_ip and source_ip in _BLOCKLIST:
        return {"factor": "known_bad_indicator", "weight": 45.0,
                "detail": f"Source IP {source_ip} matches a known-bad indicator list"}
    return None


def rule_privileged_new_target(privileged: bool, is_new_edge: bool, target_sensitive: bool) -> Optional[Dict]:
    if privileged and is_new_edge and target_sensitive:
        return {"factor": "new_privileged_relationship", "weight": 30.0,
                "detail": "Privileged action created a new relationship to a sensitive/critical asset"}
    return None


def rule_new_edge_to_sensitive(is_new_edge: bool, target_sensitive: bool) -> Optional[Dict]:
    if is_new_edge and target_sensitive:
        return {"factor": "new_relationship_sensitive_target", "weight": 18.0,
                "detail": "First-ever observed relationship to a sensitive/critical asset"}
    return None


def rule_rate_spike(db: Session, actor_name: Optional[str], now: dt.datetime) -> Optional[Dict]:
    if not actor_name:
        return None
    window_start = now - dt.timedelta(minutes=RATE_WINDOW_MINUTES)
    count = (
        db.query(Event)
        .filter(Event.actor_name == actor_name, Event.timestamp >= window_start)
        .count()
    )
    if count >= RATE_SPIKE_THRESHOLD:
        return {"factor": "rate_spike", "weight": 20.0,
                "detail": f"{count} events from '{actor_name}' in the last {RATE_WINDOW_MINUTES} min "
                          f"(threshold {RATE_SPIKE_THRESHOLD})"}
    return None


def rule_failed_login_burst(db: Session, actor_name: Optional[str], action: str, now: dt.datetime) -> Optional[Dict]:
    if not actor_name or action != "login_failed":
        return None
    window_start = now - dt.timedelta(minutes=RATE_WINDOW_MINUTES)
    count = (
        db.query(Event)
        .filter(Event.actor_name == actor_name, Event.action == "login_failed",
                 Event.timestamp >= window_start)
        .count()
    )
    if count >= FAILED_LOGIN_BURST_THRESHOLD:
        return {"factor": "failed_login_burst", "weight": 35.0,
                "detail": f"{count} failed logins for '{actor_name}' in {RATE_WINDOW_MINUTES} min "
                          "(possible credential stuffing / brute force)"}
    return None


def rule_impossible_travel(db: Session, actor_name: Optional[str], geo: Optional[str],
                            now: dt.datetime) -> Optional[Dict]:
    if not actor_name or not geo:
        return None
    window_start = now - dt.timedelta(minutes=IMPOSSIBLE_TRAVEL_MINUTES)
    last = (
        db.query(Event)
        .filter(Event.actor_name == actor_name, Event.geo.isnot(None), Event.timestamp >= window_start)
        .order_by(desc(Event.timestamp))
        .first()
    )
    if last and last.geo and last.geo != geo:
        return {"factor": "impossible_travel", "weight": 32.0,
                "detail": f"'{actor_name}' seen in '{last.geo}' then '{geo}' within "
                          f"{IMPOSSIBLE_TRAVEL_MINUTES} min"}
    return None


def run_rules(db: Session, *, actor_name, action, source_ip, geo, privileged,
              is_new_edge, target_sensitive, now) -> List[Dict]:
    checks = [
        rule_known_bad_ip(source_ip),
        rule_privileged_new_target(privileged, is_new_edge, target_sensitive),
        rule_new_edge_to_sensitive(is_new_edge, target_sensitive),
        rule_rate_spike(db, actor_name, now),
        rule_failed_login_burst(db, actor_name, action, now),
        rule_impossible_travel(db, actor_name, geo, now),
    ]
    return [c for c in checks if c]
