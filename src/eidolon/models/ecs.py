"""Elastic Common Schema (ECS) aligned normalized telemetry model."""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator

EcsDataset = Literal["http.access", "system.auth", "ai.gateway"]
EventOutcome = Literal["success", "failure", "unknown"]
ToolRiskTier = Literal["low", "medium", "high", "critical"]
AssetTier = Literal["critical", "standard"]
SectorType = Literal["fintech", "healthcare", "government", "general"]
RecordClassification = Literal["pci", "phi", "pii_nik", "public"]


class NormalizedEvent(BaseModel):
    """Unified telemetry event normalized across HTTP, Linux auth, and AI gateways."""

    model_config = ConfigDict(extra="ignore")

    timestamp: datetime
    ecs_dataset: EcsDataset
    event_action: str | None = None
    event_outcome: EventOutcome | None = None

    src_ip: str | None = None
    host_name: str | None = None
    user_id: str | None = None
    user_name: str | None = None
    session_id: str | None = None
    jti: str | None = None
    user_agent: str | None = None

    http_method: str | None = None
    url_path: str | None = None
    route_template: str | None = None
    resource_id: str | None = None
    status_code: int | None = None

    agent_id: str | None = None
    tool_name: str | None = None
    tool_risk_tier: ToolRiskTier | None = None
    tokens_total: int | None = Field(default=None, ge=0)

    asset_tier: AssetTier = "standard"
    is_internal_ip: bool = False
    ioc_match: bool = False

    sector: SectorType | None = "general"
    amount_idr: float | None = None
    client_type: str | None = None
    record_classification: RecordClassification | None = None
    department_or_unit: str | None = None
    compliance_tags: list[str] = Field(default_factory=list)
    is_off_hours: bool = False

    @field_validator("timestamp", mode="after")
    @classmethod
    def _ensure_utc(cls, value: datetime) -> datetime:
        if value.tzinfo is None:
            return value.replace(tzinfo=UTC)
        return value.astimezone(UTC)

