from typing import Optional, List
import datetime as dt
from pydantic import BaseModel, Field


class EntityCreate(BaseModel):
    name: str
    type: str = Field(description="user | device | service | server")
    sensitivity: str = "normal"          # normal | sensitive | critical
    expected_peers: Optional[List[str]] = None


class EventIn(BaseModel):
    actor_name: Optional[str] = None
    device_name: Optional[str] = None
    target_name: Optional[str] = None
    action: str
    source_ip: Optional[str] = None
    geo: Optional[str] = None
    privileged: bool = False
    timestamp: Optional[dt.datetime] = None
    metadata: Optional[dict] = None


class Contributor(BaseModel):
    factor: str
    weight: float
    detail: str


class EventOut(BaseModel):
    event_id: int
    deviation_pct: float
    category: str
    is_new_edge: bool
    confidence: float
    contributors: List[Contributor]


class DnaStatus(BaseModel):
    dna_score_normal_pct: float
    category: str
    window_minutes: int
    events_in_window: int
    alerts_in_window: int


class ChangeReportEntry(BaseModel):
    label: str
    value: str


class ChangeReport(BaseModel):
    window_minutes: int
    deviation_pct: float
    new_relationships: List[str]
    behavior_changes: List[ChangeReportEntry]
    top_alert: Optional[str] = None
