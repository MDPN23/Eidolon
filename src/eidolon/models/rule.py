"""Pydantic schema for declarative YAML detection rules."""

from __future__ import annotations

import re
from typing import Any, Literal

from pydantic import BaseModel, Field, field_validator

Severity = Literal["low", "medium", "high", "critical"]
FilterOp = Literal["eq", "neq", "in", "not_in", "regex", "gt", "gte", "lt", "lte", "is_not_null"]

ALLOWED_EVENT_FIELDS: frozenset[str] = frozenset(
    {
        "timestamp",
        "ecs_dataset",
        "event_action",
        "event_outcome",
        "src_ip",
        "host_name",
        "user_id",
        "user_name",
        "session_id",
        "jti",
        "user_agent",
        "http_method",
        "url_path",
        "route_template",
        "resource_id",
        "status_code",
        "agent_id",
        "tool_name",
        "tool_risk_tier",
        "tokens_total",
        "asset_tier",
        "is_internal_ip",
        "ioc_match",
        "sector",
        "amount_idr",
        "client_type",
        "record_classification",
        "department_or_unit",
        "is_off_hours",
    }
)

_METRIC_PATTERN = re.compile(r"^(count\(\*\)|(?:count_distinct|sum)\(([a-z_][a-z0-9_]*)\))$")


def validate_metric_expression(expr: str) -> str:
    match = _METRIC_PATTERN.match(expr.strip())
    if not match:
        raise ValueError(
            f"Unsupported metric expression '{expr}'. "
            "Use 'count(*)', 'count_distinct(<field>)', or 'sum(<field>)'."
        )
    field_name = match.group(2)
    if field_name and field_name not in ALLOWED_EVENT_FIELDS:
        raise ValueError(f"Unknown event field in metric: '{field_name}'")
    return expr.strip()


class Frameworks(BaseModel):
    mitre_attack: list[str] = Field(default_factory=list)
    owasp: list[str] = Field(default_factory=list)
    compliance: list[str] = Field(default_factory=list)


class FilterCondition(BaseModel):
    field: str
    op: FilterOp
    value: Any = None

    @field_validator("field")
    @classmethod
    def _validate_field(cls, value: str) -> str:
        if value not in ALLOWED_EVENT_FIELDS:
            raise ValueError(f"Unknown filter field: '{value}'")
        return value


class AdditionalMetric(BaseModel):
    metric: str
    threshold: float = Field(gt=0)

    @field_validator("metric")
    @classmethod
    def _validate_metric(cls, value: str) -> str:
        return validate_metric_expression(value)


class SequenceCondition(BaseModel):
    field: str = "event_outcome"
    failure_value: str = "failure"
    success_value: str = "success"
    min_failures: int = Field(ge=1)
    min_successes: int = Field(ge=1)
    require_success_after_failure: bool = True

    @field_validator("field")
    @classmethod
    def _validate_field(cls, value: str) -> str:
        if value not in ALLOWED_EVENT_FIELDS:
            raise ValueError(f"Unknown sequence field: '{value}'")
        return value


class AggregationSpec(BaseModel):
    group_by: list[str] = Field(min_length=1)
    window_minutes: int = Field(gt=0, le=1440)
    metric: str
    threshold: float = Field(gt=0)
    additional_metrics: list[AdditionalMetric] = Field(default_factory=list)
    sequence: SequenceCondition | None = None

    @field_validator("group_by")
    @classmethod
    def _validate_group_by(cls, fields: list[str]) -> list[str]:
        for field_name in fields:
            if field_name not in ALLOWED_EVENT_FIELDS:
                raise ValueError(f"Unknown group_by field: '{field_name}'")
        return fields

    @field_validator("metric")
    @classmethod
    def _validate_metric(cls, value: str) -> str:
        return validate_metric_expression(value)


class DetectionSpec(BaseModel):
    filters: list[FilterCondition] = Field(default_factory=list)
    aggregation: AggregationSpec


class ResponseSpec(BaseModel):
    automated_action: str
    target_field: str
    require_human_approval: bool = False
    recommended_action: str

    @field_validator("target_field")
    @classmethod
    def _validate_target_field(cls, value: str) -> str:
        if value not in ALLOWED_EVENT_FIELDS:
            raise ValueError(f"Unknown target_field: '{value}'")
        return value


class DetectionRule(BaseModel):
    id: str
    title: str
    description: str
    severity: Severity
    frameworks: Frameworks
    log_source: Literal["http.access", "system.auth", "ai.gateway"]
    detection: DetectionSpec
    response: ResponseSpec
    runbook: str | None = None

