"""Parser for LLM and autonomous AI agent tool-call gateway logs."""

from __future__ import annotations

import json
from datetime import UTC, datetime
from typing import Any

from eidolon.models.ecs import NormalizedEvent, ToolRiskTier
from eidolon.parsers.base import LogParser

_VALID_RISK_TIERS: frozenset[str] = frozenset({"low", "medium", "high", "critical"})


def _parse_timestamp(value: Any) -> datetime:
    if isinstance(value, (int, float)):
        return datetime.fromtimestamp(float(value), tz=UTC)
    if isinstance(value, str):
        return datetime.fromisoformat(value.replace("Z", "+00:00")).astimezone(UTC)
    return datetime.now(tz=UTC)


class LlmGatewayParser(LogParser):
    """Normalizes AI gateway completion and agent tool-call logs to ECS `ai.gateway`."""

    ecs_dataset = "ai.gateway"

    def can_parse(self, raw: str | dict[str, Any]) -> bool:
        obj = self._to_dict(raw)
        if obj is None:
            return False
        dataset = obj.get("ecs_dataset") or obj.get("dataset")
        if dataset == self.ecs_dataset:
            return True
        if dataset is not None and dataset != self.ecs_dataset:
            return False
        return "agent_id" in obj or "tokens_total" in obj or "tool_name" in obj

    def parse(self, raw: str | dict[str, Any]) -> NormalizedEvent | None:
        obj = self._to_dict(raw)
        if obj is None:
            return None

        action = str(obj.get("event_action") or obj.get("action") or "completion")
        raw_tier = obj.get("tool_risk_tier")
        tier: ToolRiskTier | None = None
        if isinstance(raw_tier, str) and raw_tier.lower() in _VALID_RISK_TIERS:
            tier = raw_tier.lower()  # type: ignore[assignment]

        tokens_raw = obj.get("tokens_total")
        if tokens_raw is None and isinstance(obj.get("usage"), dict):
            tokens_raw = obj["usage"].get("total_tokens")
        tokens_total = int(tokens_raw) if tokens_raw is not None else None

        outcome_raw = obj.get("event_outcome") or obj.get("outcome") or "success"
        outcome = outcome_raw if outcome_raw in {"success", "failure", "unknown"} else "unknown"

        return NormalizedEvent(
            timestamp=_parse_timestamp(obj.get("timestamp") or obj.get("ts")),
            ecs_dataset="ai.gateway",
            event_action=action,
            event_outcome=outcome,  # type: ignore[arg-type]
            src_ip=str(obj["src_ip"]) if obj.get("src_ip") else None,
            host_name=str(obj["host_name"]) if obj.get("host_name") else None,
            user_id=str(obj["user_id"]) if obj.get("user_id") is not None else None,
            session_id=str(obj["session_id"]) if obj.get("session_id") is not None else None,
            agent_id=str(obj["agent_id"]) if obj.get("agent_id") is not None else None,
            tool_name=str(obj["tool_name"]) if obj.get("tool_name") is not None else None,
            tool_risk_tier=tier,
            tokens_total=tokens_total,
        )

    @staticmethod
    def _to_dict(raw: str | dict[str, Any]) -> dict[str, Any] | None:
        if isinstance(raw, dict):
            return raw
        if isinstance(raw, str) and raw.startswith("{"):
            try:
                loaded = json.loads(raw)
                return loaded if isinstance(loaded, dict) else None
            except json.JSONDecodeError:
                return None
        return None

