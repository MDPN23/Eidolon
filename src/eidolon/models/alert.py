"""Alert, telemetry coverage gap, and tamper-evident audit record models."""

from __future__ import annotations

from datetime import datetime
from typing import Any, Literal

from pydantic import BaseModel, Field

from eidolon.models.ecs import AssetTier, EcsDataset
from eidolon.models.rule import Severity

ActionStatus = Literal[
    "executed",
    "dry_run",
    "pending_approval",
    "blocked_by_safeguard",
    "circuit_breaker_tripped",
]


class Alert(BaseModel):
    alert_id: str
    rule_id: str
    rule_title: str
    severity: Severity
    base_severity: Severity
    severity_boosted: bool = False
    mitre_attack: list[str] = Field(default_factory=list)
    owasp: list[str] = Field(default_factory=list)
    log_source: EcsDataset
    window_start: datetime
    window_end: datetime
    first_seen: datetime
    last_seen: datetime
    detected_at: datetime
    target: str
    target_field: str
    group_keys: dict[str, Any] = Field(default_factory=dict)
    metric_name: str
    metric_value: float
    threshold: float
    event_count: int
    asset_tier: AssetTier = "standard"
    ioc_match: bool = False
    sector: str | None = None
    department_or_unit: str | None = None
    compliance_tags: list[str] = Field(default_factory=list)
    automated_action: str
    require_human_approval: bool = False
    recommended_action: str
    runbook: str | None = None
    evidence: dict[str, Any] = Field(default_factory=dict)
    triage_summary: str | None = None


class CoverageGap(BaseModel):
    ecs_dataset: EcsDataset
    field_name: str
    present_count: int
    total_count: int
    completeness_ratio: float
    threshold: float = 0.95
    message: str


class AuditRecord(BaseModel):
    timestamp: str
    alert_id: str
    rule_id: str
    target: str
    action: str
    status: ActionStatus
    reason: str
    prev_hash: str
    record_hash: str

