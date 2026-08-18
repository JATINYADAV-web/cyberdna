"""
Statistical baselining (Layer 3 - "what is normal specifically for THIS
entity"), implemented with Welford's online algorithm so we never need to
store raw event history to keep a running mean/variance - it updates in
O(1) per event, which is what makes this safe to run at real traffic
volume instead of retraining a model on every event.
"""
import math
from sqlalchemy.orm import Session
from .models import Baseline, utcnow

# Below this many observations we don't trust the statistical model much -
# this is the cold-start confidence ramp described in the design doc.
MATURE_AT_N = 200


def get_or_create_baseline(db: Session, entity_name: str, metric_name: str) -> Baseline:
    b = (
        db.query(Baseline)
        .filter_by(entity_name=entity_name, metric_name=metric_name)
        .first()
    )
    if not b:
        b = Baseline(entity_name=entity_name, metric_name=metric_name, n=0, mean=0.0, m2=0.0)
        db.add(b)
        db.flush()
    return b


def update_baseline(db: Session, entity_name: str, metric_name: str, value: float) -> Baseline:
    """Feed one observation into the running baseline and return the updated row."""
    b = get_or_create_baseline(db, entity_name, metric_name)
    b.n += 1
    delta = value - b.mean
    b.mean += delta / b.n
    delta2 = value - b.mean
    b.m2 += delta * delta2
    b.min_value = value if b.min_value is None else min(b.min_value, value)
    b.max_value = value if b.max_value is None else max(b.max_value, value)
    b.updated_at = utcnow()
    db.flush()
    return b


def z_score(b: Baseline, value: float) -> float:
    """How many standard deviations `value` is from this baseline's mean.
    Returns 0 until there is enough history to be meaningful."""
    if b.n < 5:
        return 0.0
    variance = b.m2 / max(b.n - 1, 1)
    std = math.sqrt(variance) if variance > 0 else 0.0
    if std == 0:
        # Perfectly consistent history so far - any deviation is maximally suspicious,
        # but cap it so a single new value doesn't blow up the score.
        return 4.0 if abs(value - b.mean) > 1e-9 else 0.0
    return (value - b.mean) / std


def confidence(b: Baseline) -> float:
    """0..1 - how much we should trust this baseline. Ramps up with sample count,
    implementing the cold-start handling from the design: don't lean hard on a
    statistical model that's only seen a handful of events."""
    return min(1.0, b.n / MATURE_AT_N)
