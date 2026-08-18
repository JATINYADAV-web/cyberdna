import datetime as dt
import json
import os
from typing import List, Optional

from fastapi import FastAPI, Depends, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from fastapi.staticfiles import StaticFiles
from sqlalchemy.orm import Session
from sqlalchemy import desc

from . import schemas, graph_engine as ge, risk_engine as re_
from .database import get_db, init_db
from .models import Entity, EntityRelationship, Event, Alert

ALERT_THRESHOLD = float(os.getenv("ALERT_THRESHOLD", "40"))

app = FastAPI(
    title="CyberDNA",
    description="Behavioral identity / relationship-graph anomaly detection engine.",
    version="1.0.0",
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=os.getenv("CORS_ORIGINS", "*").split(","),
    allow_methods=["*"],
    allow_headers=["*"],
)


@app.on_event("startup")
def on_startup():
    init_db()


# ---------------------------------------------------------------- entities --

@app.post("/entities", response_model=dict)
def register_entity(payload: schemas.EntityCreate, db: Session = Depends(get_db)):
    """Layer 1 - Structural DNA. Register an entity and its declared
    expectations before any behavioral history exists (Day 0)."""
    existing = db.query(Entity).filter_by(name=payload.name).first()
    if existing:
        raise HTTPException(400, f"Entity '{payload.name}' already registered")
    e = ge.get_or_create_entity(db, payload.name, payload.type, payload.sensitivity)
    if payload.expected_peers:
        e.expected_peers = ",".join(payload.expected_peers)
    db.commit()
    return {"status": "registered", "name": e.name, "type": e.type, "sensitivity": e.sensitivity}


@app.get("/entities", response_model=list)
def list_entities(db: Session = Depends(get_db)):
    rows = db.query(Entity).all()
    return [
        {"name": e.name, "type": e.type, "sensitivity": e.sensitivity,
         "expected_peers": (e.expected_peers or "").split(",") if e.expected_peers else []}
        for e in rows
    ]


@app.get("/entities/{name}/baseline")
def entity_baseline(name: str, db: Session = Depends(get_db)):
    from .models import Baseline
    rows = db.query(Baseline).filter_by(entity_name=name).all()
    if not rows:
        raise HTTPException(404, "No baseline data yet for this entity")
    out = []
    for b in rows:
        variance = b.m2 / max(b.n - 1, 1)
        out.append({
            "metric": b.metric_name, "samples": b.n, "mean": round(b.mean, 2),
            "std": round(variance ** 0.5, 2), "min": b.min_value, "max": b.max_value,
            "maturity_pct": round(min(1.0, b.n / 200) * 100, 1),
        })
    return out


# ------------------------------------------------------------------ events --

@app.post("/events", response_model=schemas.EventOut)
def ingest_event(payload: schemas.EventIn, db: Session = Depends(get_db)):
    """Main ingestion pipeline: update the relationship graph, update
    behavioral baselines, run the hybrid risk engine, persist the event,
    and raise an alert if the deviation crosses the threshold."""
    event_time = payload.timestamp or dt.datetime.utcnow()

    is_new_edge = False
    target_sensitive = False

    if payload.actor_name and payload.target_name:
        _, is_new_edge = ge.upsert_relationship(
            db, payload.actor_name, payload.target_name, edge_type="accesses",
            source_type="user", target_type="service",
        )
        target_sensitive = ge.is_sensitive(db, payload.target_name)

    if payload.device_name and payload.actor_name:
        ge.upsert_relationship(
            db, payload.actor_name, payload.device_name, edge_type="uses_device",
            source_type="user", target_type="device",
        )

    deviation_pct, category, contributors, confidence = re_.compute_deviation(
        db,
        actor_name=payload.actor_name, device_name=payload.device_name,
        target_name=payload.target_name, action=payload.action,
        source_ip=payload.source_ip, geo=payload.geo, privileged=payload.privileged,
        is_new_edge=is_new_edge, target_sensitive=target_sensitive, event_time=event_time,
    )

    event = Event(
        timestamp=event_time, actor_name=payload.actor_name, device_name=payload.device_name,
        target_name=payload.target_name, action=payload.action, source_ip=payload.source_ip,
        geo=payload.geo, privileged=payload.privileged,
        metadata_json=json.dumps(payload.metadata) if payload.metadata else None,
        deviation_pct=deviation_pct, category=category, is_new_edge=is_new_edge,
    )
    db.add(event)
    db.flush()

    if deviation_pct >= ALERT_THRESHOLD:
        top = contributors[0]["detail"] if contributors else "Multiple contributing factors"
        alert = Alert(
            timestamp=event_time, event_id=event.id, deviation_pct=deviation_pct,
            category=category, summary=top, explanation_json=json.dumps(contributors),
        )
        db.add(alert)

    db.commit()

    return schemas.EventOut(
        event_id=event.id, deviation_pct=deviation_pct, category=category,
        is_new_edge=is_new_edge, confidence=round(confidence, 2),
        contributors=[schemas.Contributor(**c) for c in contributors],
    )


@app.get("/events/recent")
def recent_events(limit: int = 50, db: Session = Depends(get_db)):
    rows = db.query(Event).order_by(desc(Event.timestamp)).limit(limit).all()
    return [
        {"id": e.id, "timestamp": e.timestamp.isoformat(), "actor": e.actor_name,
         "target": e.target_name, "action": e.action, "deviation_pct": e.deviation_pct,
         "category": e.category, "is_new_edge": e.is_new_edge}
        for e in rows
    ]


# -------------------------------------------------------------------- alerts --

@app.get("/alerts")
def list_alerts(limit: int = 50, db: Session = Depends(get_db)):
    rows = db.query(Alert).order_by(desc(Alert.timestamp)).limit(limit).all()
    return [
        {"id": a.id, "timestamp": a.timestamp.isoformat(), "deviation_pct": a.deviation_pct,
         "category": a.category, "summary": a.summary,
         "contributors": json.loads(a.explanation_json)}
        for a in rows
    ]


# ---------------------------------------------------------------------- DNA --

@app.get("/dna/status", response_model=schemas.DnaStatus)
def dna_status(window_minutes: int = 60, db: Session = Depends(get_db)):
    """Overall organizational digital-DNA reading, aggregated over a rolling window."""
    since = dt.datetime.utcnow() - dt.timedelta(minutes=window_minutes)
    events = db.query(Event).filter(Event.timestamp >= since).all()
    alerts = db.query(Alert).filter(Alert.timestamp >= since).count()

    if not events:
        avg_dev = 0.0
    else:
        # weight recent, higher-deviation events more (max blended with mean)
        avg_dev = sum(e.deviation_pct for e in events) / len(events)
        max_dev = max(e.deviation_pct for e in events)
        avg_dev = 0.5 * avg_dev + 0.5 * max_dev

    return schemas.DnaStatus(
        dna_score_normal_pct=round(max(0.0, 100.0 - avg_dev), 1),
        category=re_.category_for(avg_dev),
        window_minutes=window_minutes,
        events_in_window=len(events),
        alerts_in_window=alerts,
    )


@app.get("/dna/report", response_model=schemas.ChangeReport)
def dna_report(window_minutes: int = 60, db: Session = Depends(get_db)):
    """'Show me what changed' - the centerpiece report from the design doc."""
    since = dt.datetime.utcnow() - dt.timedelta(minutes=window_minutes)

    new_edges = (
        db.query(EntityRelationship)
        .filter(EntityRelationship.first_seen >= since)
        .all()
    )
    new_rel_strs = [f"{r.source.name} -> {r.target.name} ({r.edge_type})" for r in new_edges]

    events = db.query(Event).filter(Event.timestamp >= since).all()
    prior_events = (
        db.query(Event)
        .filter(Event.timestamp < since, Event.timestamp >= since - dt.timedelta(minutes=window_minutes))
        .all()
    )

    def pct_change(curr, prev):
        if prev == 0:
            return 100.0 if curr > 0 else 0.0
        return round((curr - prev) / prev * 100.0, 1)

    behavior_changes = [
        schemas.ChangeReportEntry(
            label="event_volume",
            value=f"{pct_change(len(events), len(prior_events)):+.1f}%",
        ),
        schemas.ChangeReportEntry(
            label="privileged_actions",
            value=f"{pct_change(sum(1 for e in events if e.privileged), sum(1 for e in prior_events if e.privileged)):+.1f}%",
        ),
        schemas.ChangeReportEntry(
            label="new_relationships",
            value=str(len(new_edges)),
        ),
    ]

    top_alert = (
        db.query(Alert)
        .filter(Alert.timestamp >= since)
        .order_by(desc(Alert.deviation_pct))
        .first()
    )

    overall_dev = max((e.deviation_pct for e in events), default=0.0)

    return schemas.ChangeReport(
        window_minutes=window_minutes,
        deviation_pct=overall_dev,
        new_relationships=new_rel_strs,
        behavior_changes=behavior_changes,
        top_alert=top_alert.summary if top_alert else None,
    )


@app.get("/graph")
def graph_data(db: Session = Depends(get_db)):
    entities = db.query(Entity).all()
    edges = db.query(EntityRelationship).all()
    return {
        "nodes": [{"id": e.name, "type": e.type, "sensitivity": e.sensitivity} for e in entities],
        "edges": [
            {"source": r.source.name, "target": r.target.name, "type": r.edge_type,
             "count": r.count, "first_seen": r.first_seen.isoformat()}
            for r in edges
        ],
    }


@app.get("/health")
def health():
    return {"status": "ok"}


# Serve the dashboard as static files at "/" if present (single-container deploy)
_frontend_dir = os.path.join(os.path.dirname(__file__), "..", "..", "frontend")
if os.path.isdir(_frontend_dir):
    app.mount("/", StaticFiles(directory=_frontend_dir, html=True), name="frontend")
