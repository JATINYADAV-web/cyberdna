"""
Core data model.

Entity           -> a user, device, service, or server (a node in the graph)
Relationship     -> an observed edge between two entities (who talks to whom)
Event            -> a single ingested telemetry record (a login, an API
                     call, a data access, etc.)
Baseline         -> incrementally-updated statistics for one metric of one
                     entity (Welford's online algorithm - no need to store
                     raw history to compute mean/variance)
Alert            -> a stored, explained deviation above the alert threshold
"""
import datetime as dt
from sqlalchemy import (
    Column, Integer, String, Float, DateTime, ForeignKey, Text, Boolean,
    UniqueConstraint
)
from sqlalchemy.orm import relationship as orm_relationship
from .database import Base


def utcnow():
    return dt.datetime.utcnow()


class Entity(Base):
    __tablename__ = "entities"

    id = Column(Integer, primary_key=True)
    name = Column(String(255), unique=True, index=True, nullable=False)
    type = Column(String(50), nullable=False)          # user | device | service | server
    sensitivity = Column(String(20), default="normal")  # normal | sensitive | critical
    created_at = Column(DateTime, default=utcnow)

    # Structural DNA (Layer 1) - declared expectations at registration time,
    # available on Day 0 before any behavioral history exists.
    expected_peers = Column(Text, nullable=True)  # comma separated entity names


class EntityRelationship(Base):
    __tablename__ = "relationships"
    __table_args__ = (UniqueConstraint("source_id", "target_id", "edge_type", name="uq_edge"),)

    id = Column(Integer, primary_key=True)
    source_id = Column(Integer, ForeignKey("entities.id"), nullable=False)
    target_id = Column(Integer, ForeignKey("entities.id"), nullable=False)
    edge_type = Column(String(50), default="interacts_with")
    first_seen = Column(DateTime, default=utcnow)
    last_seen = Column(DateTime, default=utcnow)
    count = Column(Integer, default=0)

    source = orm_relationship("Entity", foreign_keys=[source_id])
    target = orm_relationship("Entity", foreign_keys=[target_id])


class Event(Base):
    __tablename__ = "events"

    id = Column(Integer, primary_key=True)
    timestamp = Column(DateTime, default=utcnow, index=True)
    actor_name = Column(String(255), index=True, nullable=True)     # user
    device_name = Column(String(255), nullable=True)
    target_name = Column(String(255), index=True, nullable=True)    # service/server/db
    action = Column(String(100), nullable=False)                     # login, api_call, data_access...
    source_ip = Column(String(64), nullable=True)
    geo = Column(String(100), nullable=True)                         # e.g. "IN-DL" country-region
    privileged = Column(Boolean, default=False)
    metadata_json = Column(Text, nullable=True)

    deviation_pct = Column(Float, default=0.0)
    category = Column(String(30), default="normal")
    is_new_edge = Column(Boolean, default=False)


class Baseline(Base):
    __tablename__ = "baselines"
    __table_args__ = (UniqueConstraint("entity_name", "metric_name", name="uq_entity_metric"),)

    id = Column(Integer, primary_key=True)
    entity_name = Column(String(255), index=True, nullable=False)
    metric_name = Column(String(100), nullable=False)
    n = Column(Integer, default=0)
    mean = Column(Float, default=0.0)
    m2 = Column(Float, default=0.0)   # sum of squared deviations, for Welford variance
    min_value = Column(Float, nullable=True)
    max_value = Column(Float, nullable=True)
    updated_at = Column(DateTime, default=utcnow)


class Alert(Base):
    __tablename__ = "alerts"

    id = Column(Integer, primary_key=True)
    timestamp = Column(DateTime, default=utcnow, index=True)
    event_id = Column(Integer, ForeignKey("events.id"), nullable=True)
    deviation_pct = Column(Float, nullable=False)
    category = Column(String(30), nullable=False)
    summary = Column(String(255), nullable=False)
    explanation_json = Column(Text, nullable=False)  # list of {factor, weight, detail}
