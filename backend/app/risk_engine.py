"""
Risk engine: fuses three independent detection signals into one explainable
"CyberDNA deviation" score:

  1. Rules        - deterministic, work from event 1 (rules.py)
  2. Statistics    - per-entity baselines, confidence-weighted by maturity (baseline.py)
  3. Graph novelty - is this relationship new at all (graph_engine.py)

Design principle carried over directly from the spec: "CyberDNA should
never automatically assume unusual = malicious." The score is a continuous
deviation measure with a category label, not a binary verdict, and every
score comes with a human-readable list of contributing factors.
"""
import datetime as dt
from typing import Dict, List, Tuple
from sqlalchemy.orm import Session

from . import baseline as bl
from . import rules as rl
from .models import Event


def category_for(deviation_pct: float) -> str:
    if deviation_pct < 15:
        return "normal_variation"
    if deviation_pct < 40:
        return "unusual"
    if deviation_pct < 70:
        return "highly_abnormal"
    return "critical_deviation"


def _statistical_signal(db: Session, actor_name: str, event_time: dt.datetime) -> Tuple[float, List[Dict]]:
    """Compares this event's hour-of-day and the actor's recent event rate
    against that actor's own historical baseline."""
    contributors: List[Dict] = []
    weight_total = 0.0
    if not actor_name:
        return 0.0, contributors

    # Metric 1: hour-of-day the actor is normally active
    hour_baseline = bl.update_baseline(db, actor_name, "login_hour", float(event_time.hour))
    z = bl.z_score(hour_baseline, float(event_time.hour))
    conf = bl.confidence(hour_baseline)
    if abs(z) >= 2.0 and conf > 0.1:
        w = min(15.0, abs(z) * 4.0) * conf
        weight_total += w
        contributors.append({
            "factor": "unusual_time_of_activity", "weight": round(w, 1),
            "detail": f"'{actor_name}' active at hour {event_time.hour}:00, "
                      f"{abs(z):.1f} std-dev from their normal pattern "
                      f"(baseline confidence {conf*100:.0f}%)",
        })

    # Metric 2: rolling event rate for this actor over the last hour
    window_start = event_time - dt.timedelta(hours=1)
    recent_count = (
        db.query(Event)
        .filter(Event.actor_name == actor_name, Event.timestamp >= window_start)
        .count()
    )
    rate_baseline = bl.update_baseline(db, actor_name, "hourly_event_rate", float(recent_count))
    z_rate = bl.z_score(rate_baseline, float(recent_count))
    conf_rate = bl.confidence(rate_baseline)
    if z_rate >= 2.0 and conf_rate > 0.1:
        w = min(20.0, z_rate * 5.0) * conf_rate
        weight_total += w
        contributors.append({
            "factor": "elevated_activity_rate", "weight": round(w, 1),
            "detail": f"'{actor_name}' generated {recent_count} events in the last hour, "
                      f"{z_rate:.1f} std-dev above their baseline",
        })

    return weight_total, contributors


def compute_deviation(
    db: Session, *, actor_name, device_name, target_name, action,
    source_ip, geo, privileged, is_new_edge, target_sensitive, event_time,
) -> Tuple[float, str, List[Dict], float]:
    """Returns (deviation_pct 0-100, category, contributors, overall_confidence)."""

    contributors: List[Dict] = []
    score = 0.0

    # 1) Deterministic rules - always fully trusted, no ramp-up
    rule_hits = rl.run_rules(
        db, actor_name=actor_name, action=action, source_ip=source_ip, geo=geo,
        privileged=privileged, is_new_edge=is_new_edge,
        target_sensitive=target_sensitive, now=event_time,
    )
    for hit in rule_hits:
        score += hit["weight"]
        contributors.append(hit)

    # 2) Plain graph novelty (even to a non-sensitive target, a first-ever
    #    edge is a small but real signal)
    if is_new_edge and not target_sensitive:
        w = 6.0
        score += w
        contributors.append({
            "factor": "new_relationship", "weight": w,
            "detail": f"First-ever observed relationship: "
                      f"'{actor_name or device_name}' -> '{target_name}'",
        })

    # 3) Statistical baseline deviation, confidence-weighted for cold start
    stat_score, stat_contributors = _statistical_signal(db, actor_name, event_time)
    score += stat_score
    contributors.extend(stat_contributors)

    deviation_pct = max(0.0, min(100.0, score))
    contributors.sort(key=lambda c: c["weight"], reverse=True)

    # Overall confidence = how mature the busiest baseline behind this score is,
    # surfaced so consumers know whether to weight this score heavily yet.
    overall_conf = 1.0 if rule_hits else 0.5 + 0.5 * min(1.0, len(stat_contributors))

    return round(deviation_pct, 1), category_for(deviation_pct), contributors, overall_conf
