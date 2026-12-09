"""Compiles declarative YAML detection rules into parameterized DuckDB time-bucket SQL."""

from __future__ import annotations

import hashlib
import re
from collections.abc import Sequence
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import duckdb
import yaml

from eidolon.enrichment.context import boost_severity, derive_compliance_tags
from eidolon.models.alert import Alert
from eidolon.models.ecs import AssetTier, NormalizedEvent
from eidolon.models.rule import (
    ALLOWED_EVENT_FIELDS,
    DetectionRule,
    FilterCondition,
)

_METRIC_RE = re.compile(r"^(count\(\*\)|(count_distinct|sum)\(([a-z_][a-z0-9_]*)\))$")

_COLUMN_MAP: dict[str, str] = {
    "timestamp": "ts",
}


def _sql_col(field_name: str) -> str:
    if field_name not in ALLOWED_EVENT_FIELDS:
        raise ValueError(f"Disallowed column name: {field_name}")
    return _COLUMN_MAP.get(field_name, field_name)


def _compile_metric(expr: str) -> str:
    match = _METRIC_RE.match(expr.strip())
    if not match:
        raise ValueError(f"Invalid metric expression: {expr}")
    if match.group(1) == "count(*)":
        return "COUNT(*)"
    func = match.group(2)
    col = _sql_col(match.group(3))
    if func == "count_distinct":
        return f"COUNT(DISTINCT {col})"
    if func == "sum":
        return f"COALESCE(SUM({col}), 0)"
    raise ValueError(f"Unsupported metric function: {func}")


def load_rules(rules_dir: str | Path) -> list[DetectionRule]:
    """Recursively load and Pydantic-validate all YAML detection rules in `rules_dir`."""
    root = Path(rules_dir)
    if not root.exists():
        raise FileNotFoundError(f"Rules directory not found: {root}")

    rules: list[DetectionRule] = []
    for path in sorted(root.rglob("*.y*ml")):
        if path.suffix.lower() not in {".yaml", ".yml"}:
            continue
        with path.open("r", encoding="utf-8") as handle:
            raw = yaml.safe_load(handle)
        if not raw:
            continue
        rules.append(DetectionRule.model_validate(raw))
    return rules


def _compile_filter(condition: FilterCondition, params: list[Any]) -> str:
    col = _sql_col(condition.field)
    op = condition.op

    if op == "is_not_null":
        return f"{col} IS NOT NULL"
    if op == "eq":
        params.append(condition.value)
        return f"{col} = ?"
    if op == "neq":
        params.append(condition.value)
        return f"{col} != ?"
    if op == "gt":
        params.append(condition.value)
        return f"{col} > ?"
    if op == "gte":
        params.append(condition.value)
        return f"{col} >= ?"
    if op == "lt":
        params.append(condition.value)
        return f"{col} < ?"
    if op == "lte":
        params.append(condition.value)
        return f"{col} <= ?"
    if op == "regex":
        params.append(str(condition.value))
        return f"regexp_matches(CAST({col} AS VARCHAR), ?)"
    if op in {"in", "not_in"}:
        values = list(condition.value) if isinstance(condition.value, (list, tuple, set)) else []
        if not values:
            return "FALSE" if op == "in" else "TRUE"
        placeholders = ", ".join("?" for _ in values)
        params.extend(values)
        keyword = "IN" if op == "in" else "NOT IN"
        return f"{col} {keyword} ({placeholders})"

    raise ValueError(f"Unsupported filter operator: {op}")


def _ensure_utc(dt: datetime) -> datetime:
    if dt.tzinfo is None:
        return dt.replace(tzinfo=UTC)
    return dt.astimezone(UTC)


def _deterministic_alert_id(
    rule_id: str,
    window_start: datetime,
    group_keys: dict[str, Any],
) -> str:
    key_str = "|".join(f"{k}={group_keys[k]}" for k in sorted(group_keys))
    raw = f"{rule_id}|{window_start.isoformat()}|{key_str}"
    digest = hashlib.sha256(raw.encode("utf-8")).hexdigest()[:12]
    return f"ALT-{rule_id}-{digest}"


class CorrelationEngine:
    """In-memory DuckDB time-bucket correlation engine for YAML detection rules."""

    def __init__(self, rules: Sequence[DetectionRule]) -> None:
        self.rules: list[DetectionRule] = list(rules)

    @classmethod
    def from_directory(cls, rules_dir: str | Path) -> CorrelationEngine:
        return cls(load_rules(rules_dir))

    def correlate(self, events: Sequence[NormalizedEvent]) -> list[Alert]:
        if not events or not self.rules:
            return []

        conn = duckdb.connect(database=":memory:")
        try:
            self._load_events(conn, events)
            detected_at = datetime.now(tz=UTC)
            alerts: list[Alert] = []
            seen_ids: set[str] = set()

            for rule in self.rules:
                for alert in self._evaluate_rule(conn, rule, detected_at):
                    if alert.alert_id not in seen_ids:
                        seen_ids.add(alert.alert_id)
                        alerts.append(alert)

            alerts.sort(key=lambda a: (a.window_start, a.rule_id, a.alert_id))
            return alerts
        finally:
            conn.close()

    @staticmethod
    def _load_events(conn: duckdb.DuckDBPyConnection, events: Sequence[NormalizedEvent]) -> None:
        columns: list[list[Any]] = [
            [e.timestamp for e in events],
            [e.ecs_dataset for e in events],
            [e.event_action for e in events],
            [e.event_outcome for e in events],
            [e.src_ip for e in events],
            [e.host_name for e in events],
            [e.user_id for e in events],
            [e.user_name for e in events],
            [e.session_id for e in events],
            [e.jti for e in events],
            [e.user_agent for e in events],
            [e.http_method for e in events],
            [e.url_path for e in events],
            [e.route_template for e in events],
            [e.resource_id for e in events],
            [e.status_code for e in events],
            [e.agent_id for e in events],
            [e.tool_name for e in events],
            [e.tool_risk_tier for e in events],
            [e.tokens_total for e in events],
            [e.asset_tier for e in events],
            [e.is_internal_ip for e in events],
            [e.ioc_match for e in events],
            [e.sector for e in events],
            [e.amount_idr for e in events],
            [e.client_type for e in events],
            [e.record_classification for e in events],
            [e.department_or_unit for e in events],
            [e.is_off_hours for e in events],
        ]
        conn.execute(
            """
            CREATE TEMP TABLE events AS
            SELECT
                unnest(?)::TIMESTAMPTZ AS ts,
                unnest(?)::VARCHAR AS ecs_dataset,
                unnest(?)::VARCHAR AS event_action,
                unnest(?)::VARCHAR AS event_outcome,
                unnest(?)::VARCHAR AS src_ip,
                unnest(?)::VARCHAR AS host_name,
                unnest(?)::VARCHAR AS user_id,
                unnest(?)::VARCHAR AS user_name,
                unnest(?)::VARCHAR AS session_id,
                unnest(?)::VARCHAR AS jti,
                unnest(?)::VARCHAR AS user_agent,
                unnest(?)::VARCHAR AS http_method,
                unnest(?)::VARCHAR AS url_path,
                unnest(?)::VARCHAR AS route_template,
                unnest(?)::VARCHAR AS resource_id,
                unnest(?)::INTEGER AS status_code,
                unnest(?)::VARCHAR AS agent_id,
                unnest(?)::VARCHAR AS tool_name,
                unnest(?)::VARCHAR AS tool_risk_tier,
                unnest(?)::BIGINT AS tokens_total,
                unnest(?)::VARCHAR AS asset_tier,
                unnest(?)::BOOLEAN AS is_internal_ip,
                unnest(?)::BOOLEAN AS ioc_match,
                unnest(?)::VARCHAR AS sector,
                unnest(?)::DOUBLE AS amount_idr,
                unnest(?)::VARCHAR AS client_type,
                unnest(?)::VARCHAR AS record_classification,
                unnest(?)::VARCHAR AS department_or_unit,
                unnest(?)::BOOLEAN AS is_off_hours
            """,
            columns,
        )

    def _compile_rule_sql(self, rule: DetectionRule) -> tuple[str, list[Any], list[str]]:
        agg = rule.detection.aggregation
        params: list[Any] = [rule.log_source]
        where_clauses = ["ecs_dataset = ?"]

        for cond in rule.detection.filters:
            where_clauses.append(_compile_filter(cond, params))

        group_cols = [_sql_col(f) for f in agg.group_by]
        primary_metric_sql = _compile_metric(agg.metric)
        interval_literal = f"INTERVAL '{int(agg.window_minutes)} minutes'"

        select_parts = [
            f"time_bucket({interval_literal}, ts) AS window_start",
            *group_cols,
            f"CAST({primary_metric_sql} AS DOUBLE) AS metric_value",
            "COUNT(*) AS event_count",
            "MIN(ts) AS first_seen",
            "MAX(ts) AS last_seen",
            "BOOL_OR(asset_tier = 'critical') AS has_critical_asset",
            "BOOL_OR(ioc_match) AS has_ioc_match",
            "list(DISTINCT src_ip) FILTER (WHERE src_ip IS NOT NULL) AS sample_ips",
            "list(DISTINCT host_name) FILTER (WHERE host_name IS NOT NULL) AS sample_hosts",
            "list(DISTINCT tool_name) FILTER (WHERE tool_name IS NOT NULL) AS sample_tools",
            "list(DISTINCT user_agent) FILTER (WHERE user_agent IS NOT NULL) AS sample_uas",
            "ANY_VALUE(sector) FILTER (WHERE sector IS NOT NULL) AS alert_sector",
            "ANY_VALUE(department_or_unit) FILTER (WHERE department_or_unit IS NOT NULL)"
            " AS alert_dept",
            "ANY_VALUE(record_classification) FILTER (WHERE record_classification IS NOT NULL)"
            " AS alert_classification",
        ]

        having_clauses = [f"{primary_metric_sql} >= ?"]
        having_params: list[Any] = [agg.threshold]

        extra_metric_names: list[str] = []
        for idx, extra in enumerate(agg.additional_metrics):
            extra_sql = _compile_metric(extra.metric)
            alias = f"extra_metric_{idx}"
            select_parts.append(f"CAST({extra_sql} AS DOUBLE) AS {alias}")
            extra_metric_names.append(extra.metric)
            having_clauses.append(f"{extra_sql} >= ?")
            having_params.append(extra.threshold)

        if agg.sequence is not None:
            seq = agg.sequence
            seq_col = _sql_col(seq.field)
            select_parts.append(
                f"SUM(CASE WHEN {seq_col} = ? THEN 1 ELSE 0 END) AS seq_failures"
            )
            select_parts.append(
                f"SUM(CASE WHEN {seq_col} = ? THEN 1 ELSE 0 END) AS seq_successes"
            )
            select_params: list[Any] = [seq.failure_value, seq.success_value]

            having_clauses.append(
                f"SUM(CASE WHEN {seq_col} = ? THEN 1 ELSE 0 END) >= ?"
            )
            having_params.extend([seq.failure_value, seq.min_failures])

            having_clauses.append(
                f"SUM(CASE WHEN {seq_col} = ? THEN 1 ELSE 0 END) >= ?"
            )
            having_params.extend([seq.success_value, seq.min_successes])

            if seq.require_success_after_failure:
                having_clauses.append(
                    f"MAX(CASE WHEN {seq_col} = ? THEN ts END) > "
                    f"MIN(CASE WHEN {seq_col} = ? THEN ts END)"
                )
                having_params.extend([seq.success_value, seq.failure_value])
        else:
            select_params = []

        group_by_expr = ", ".join(["window_start", *group_cols])
        sql = (
            f"SELECT {', '.join(select_parts)} "
            f"FROM events "
            f"WHERE {' AND '.join(where_clauses)} "
            f"GROUP BY {group_by_expr} "
            f"HAVING {' AND '.join(having_clauses)}"
        )

        ordered_params = [*select_params, *params, *having_params]
        return sql, ordered_params, extra_metric_names

    def _evaluate_rule(
        self,
        conn: duckdb.DuckDBPyConnection,
        rule: DetectionRule,
        detected_at: datetime,
    ) -> list[Alert]:
        sql, params, extra_metric_names = self._compile_rule_sql(rule)
        cursor = conn.execute(sql, params)
        rows = cursor.fetchall()
        if not rows:
            return []

        agg = rule.detection.aggregation
        group_fields = agg.group_by
        n_groups = len(group_fields)
        n_extras = len(extra_metric_names)
        alerts: list[Alert] = []

        for row in rows:
            window_start = _ensure_utc(row[0])
            window_end = window_start + timedelta(minutes=agg.window_minutes)
            group_keys = {
                group_fields[i]: row[1 + i] for i in range(n_groups)
            }

            offset = 1 + n_groups
            metric_value = float(row[offset])
            event_count = int(row[offset + 1])
            first_seen = _ensure_utc(row[offset + 2])
            last_seen = _ensure_utc(row[offset + 3])
            has_critical_asset = bool(row[offset + 4])
            has_ioc_match = bool(row[offset + 5])
            sample_ips = [x for x in (row[offset + 6] or []) if x is not None][:10]
            sample_hosts = [x for x in (row[offset + 7] or []) if x is not None][:10]
            sample_tools = [x for x in (row[offset + 8] or []) if x is not None][:10]
            sample_uas = [x for x in (row[offset + 9] or []) if x is not None][:10]
            alert_sector = row[offset + 10]
            alert_dept = row[offset + 11]
            alert_classification = row[offset + 12]

            evidence: dict[str, Any] = {
                "group_keys": group_keys,
                "sample_ips": sample_ips,
                "sample_hosts": sample_hosts,
            }
            if sample_tools:
                evidence["sample_tools"] = sample_tools
            if sample_uas:
                evidence["sample_user_agents"] = sample_uas
            if alert_dept:
                evidence["department_or_unit"] = alert_dept

            extra_offset = offset + 13
            if n_extras:
                evidence["additional_metrics"] = {
                    extra_metric_names[i]: float(row[extra_offset + i])
                    for i in range(n_extras)
                }

            if agg.sequence is not None:
                seq_offset = extra_offset + n_extras
                evidence["sequence_failures"] = int(row[seq_offset])
                evidence["sequence_successes"] = int(row[seq_offset + 1])

            asset_tier: AssetTier = "critical" if has_critical_asset else "standard"
            final_severity, boosted = boost_severity(
                rule.severity,
                asset_tier=asset_tier,
                ioc_match=has_ioc_match,
            )

            target_field = rule.response.target_field
            target_val = group_keys.get(target_field)
            if target_val is None:
                if target_field == "src_ip" and sample_ips:
                    target_val = sample_ips[0]
                else:
                    target_val = str(next(iter(group_keys.values()), "unknown"))

            compliance_tags = sorted(
                set(derive_compliance_tags(alert_sector, alert_classification))
                | set(rule.frameworks.compliance)
            )
            alert_id = _deterministic_alert_id(rule.id, window_start, group_keys)
            alerts.append(
                Alert(
                    alert_id=alert_id,
                    rule_id=rule.id,
                    rule_title=rule.title,
                    severity=final_severity,
                    base_severity=rule.severity,
                    severity_boosted=boosted,
                    mitre_attack=list(rule.frameworks.mitre_attack),
                    owasp=list(rule.frameworks.owasp),
                    log_source=rule.log_source,
                    window_start=window_start,
                    window_end=window_end,
                    first_seen=first_seen,
                    last_seen=last_seen,
                    detected_at=detected_at,
                    target=str(target_val),
                    target_field=target_field,
                    group_keys=group_keys,
                    metric_name=agg.metric,
                    metric_value=metric_value,
                    threshold=agg.threshold,
                    event_count=event_count,
                    asset_tier=asset_tier,
                    ioc_match=has_ioc_match,
                    sector=str(alert_sector) if alert_sector else None,
                    department_or_unit=str(alert_dept) if alert_dept else None,
                    compliance_tags=compliance_tags,
                    automated_action=rule.response.automated_action,
                    require_human_approval=rule.response.require_human_approval,
                    recommended_action=rule.response.recommended_action.strip(),
                    runbook=rule.runbook,
                    evidence=evidence,
                )
            )

        return alerts
