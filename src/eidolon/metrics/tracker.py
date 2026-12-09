"""Alert Precision, Recall, FPR, Throughput, MTTD, and MTTR reporter."""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass

from eidolon.models.alert import Alert


@dataclass(frozen=True)
class DetectionMetrics:
    total_events: int
    total_alerts: int
    true_positives: int
    false_positives: int
    false_negatives: int
    precision: float
    recall: float
    fpr: float
    throughput_eps: float
    eval_latency_ms: float
    mttd_ms: float
    mttr_ms: float


class MetricsTracker:
    """Computes detection effectiveness and runtime pipeline performance metrics."""

    @staticmethod
    def compute(
        *,
        alerts: Sequence[Alert],
        expected_campaign_keys: set[tuple[str, str]],
        total_events: int,
        benign_events: int,
        elapsed_seconds: float,
        eval_latency_ms: float,
        mttr_ms: float = 0.0,
    ) -> DetectionMetrics:
        observed_keys = {(a.rule_id, a.target) for a in alerts}
        matched_expected = observed_keys & expected_campaign_keys
        tp = len(matched_expected)
        fp = sum(1 for a in alerts if (a.rule_id, a.target) not in expected_campaign_keys)
        fn = len(expected_campaign_keys - observed_keys)

        precision = tp / (tp + fp) if tp + fp > 0 else (1.0 if fn == 0 else 0.0)

        recall = tp / (tp + fn) if (tp + fn) > 0 else 1.0
        fpr = fp / benign_events if benign_events > 0 else 0.0
        throughput = total_events / elapsed_seconds if elapsed_seconds > 0 else 0.0

        return DetectionMetrics(
            total_events=total_events,
            total_alerts=len(alerts),
            true_positives=tp,
            false_positives=fp,
            false_negatives=fn,
            precision=round(precision, 4),
            recall=round(recall, 4),
            fpr=round(fpr, 6),
            throughput_eps=round(throughput, 2),
            eval_latency_ms=round(eval_latency_ms, 2),
            mttd_ms=round(eval_latency_ms, 2),
            mttr_ms=round(mttr_ms, 2),
        )
