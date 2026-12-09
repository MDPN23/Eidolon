"""Telemetry completeness and schema drift detector."""

from __future__ import annotations

from collections.abc import Callable, Iterable
from dataclasses import dataclass

from eidolon.models.alert import CoverageGap
from eidolon.models.ecs import EcsDataset, NormalizedEvent


@dataclass(frozen=True)
class FieldRequirement:
    field_name: str
    applies_to: Callable[[NormalizedEvent], bool] | None = None


DEFAULT_REQUIRED_FIELDS: dict[EcsDataset, tuple[FieldRequirement, ...]] = {
    "http.access": (
        FieldRequirement("user_id"),
        FieldRequirement("src_ip"),
        FieldRequirement("route_template"),
        FieldRequirement("status_code"),
        FieldRequirement("jti"),
        FieldRequirement("user_agent"),
    ),
    "system.auth": (
        FieldRequirement("user_name"),
        FieldRequirement("src_ip"),
        FieldRequirement("event_outcome"),
        FieldRequirement("host_name"),
    ),
    "ai.gateway": (
        FieldRequirement("agent_id"),
        FieldRequirement("session_id"),
        FieldRequirement("user_id"),
        FieldRequirement("event_action"),
        FieldRequirement(
            "tool_risk_tier",
            applies_to=lambda ev: ev.event_action == "tool_call",
        ),
        FieldRequirement(
            "tokens_total",
            applies_to=lambda ev: ev.event_action == "completion",
        ),
    ),
}


class CoverageMonitor:
    """Monitors per-dataset required field completeness and flags telemetry drift."""

    def __init__(
        self,
        *,
        threshold: float = 0.95,
        required_fields: dict[EcsDataset, tuple[FieldRequirement, ...]] | None = None,
    ) -> None:
        self._threshold = threshold
        self._required_fields = required_fields or DEFAULT_REQUIRED_FIELDS

    def evaluate(self, events: Iterable[NormalizedEvent]) -> list[CoverageGap]:
        totals: dict[tuple[EcsDataset, str], int] = {}
        present: dict[tuple[EcsDataset, str], int] = {}

        for event in events:
            requirements = self._required_fields.get(event.ecs_dataset, ())
            for req in requirements:
                if req.applies_to is not None and not req.applies_to(event):
                    continue
                key = (event.ecs_dataset, req.field_name)
                totals[key] = totals.get(key, 0) + 1
                value = getattr(event, req.field_name, None)
                if value is not None and value != "":
                    present[key] = present.get(key, 0) + 1

        gaps: list[CoverageGap] = []
        for (dataset, field_name), total_count in sorted(totals.items()):
            if total_count == 0:
                continue
            present_count = present.get((dataset, field_name), 0)
            ratio = present_count / total_count
            if ratio < self._threshold:
                gaps.append(
                    CoverageGap(
                        ecs_dataset=dataset,
                        field_name=field_name,
                        present_count=present_count,
                        total_count=total_count,
                        completeness_ratio=round(ratio, 4),
                        threshold=self._threshold,
                        message=(
                            f"Telemetry coverage gap on '{dataset}.{field_name}': "
                            f"{ratio:.1%} present ({present_count}/{total_count}), "
                            f"below {self._threshold:.0%} threshold."
                        ),
                    )
                )
        return gaps

