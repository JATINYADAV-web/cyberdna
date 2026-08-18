"""
Relationship graph engine.

This is the piece that answers "does this relationship normally exist?"
independent of any statistics - a brand-new edge between a user and an
administrative system is meaningful on its own, even before we have any
frequency baseline for it.
"""
from typing import Optional, Tuple
from sqlalchemy.orm import Session
from .models import Entity, EntityRelationship, utcnow


def get_or_create_entity(db: Session, name: str, type_: str = "unknown",
                          sensitivity: str = "normal") -> Entity:
    e = db.query(Entity).filter_by(name=name).first()
    if not e:
        e = Entity(name=name, type=type_, sensitivity=sensitivity)
        db.add(e)
        db.flush()
    return e


def upsert_relationship(db: Session, source_name: str, target_name: str,
                         edge_type: str = "interacts_with",
                         source_type: str = "unknown",
                         target_type: str = "unknown") -> Tuple[EntityRelationship, bool]:
    """Record an observed edge. Returns (relationship, is_new_edge)."""
    source = get_or_create_entity(db, source_name, source_type)
    target = get_or_create_entity(db, target_name, target_type)

    rel = (
        db.query(EntityRelationship)
        .filter_by(source_id=source.id, target_id=target.id, edge_type=edge_type)
        .first()
    )
    is_new = False
    if not rel:
        rel = EntityRelationship(
            source_id=source.id, target_id=target.id, edge_type=edge_type,
            first_seen=utcnow(), last_seen=utcnow(), count=1,
        )
        db.add(rel)
        db.flush()
        is_new = True
    else:
        rel.last_seen = utcnow()
        rel.count += 1
    return rel, is_new


def is_sensitive(db: Session, entity_name: Optional[str]) -> bool:
    if not entity_name:
        return False
    e = db.query(Entity).filter_by(name=entity_name).first()
    return bool(e and e.sensitivity in ("sensitive", "critical"))
