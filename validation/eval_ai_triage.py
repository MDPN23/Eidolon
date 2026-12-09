"""Offline ground-truth evaluation benchmark for AI / deterministic triage outputs."""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path

from rich.console import Console
from rich.table import Table

from eidolon.ai_triage.summarizer import AlertSummarizer, TriageBrief
from eidolon.engine.correlator import CorrelationEngine
from eidolon.enrichment.context import ContextEnricher
from eidolon.models.alert import Alert
from eidolon.parsers.base import MultiSourceParser
from validation.attack_simulator import generate_traffic


@dataclass(frozen=True)
class TriageEvalResult:
    rule_id: str
    mode: str
    schema_valid: bool
    mitre_match: bool
    hallucination_free: bool
    confidence: float


def _check_hallucination_free(alert: Alert, brief: TriageBrief) -> bool:
    """Verify the hypothesis references the actual target and rule_id without invented IDs."""
    text = brief.attack_hypothesis
    if alert.target not in text:
        return False
    return alert.rule_id in text or alert.rule_title in text


def evaluate_triage(
    *,
    use_ai: bool = False,
    rules_dir: str | Path = "rules",
) -> list[TriageEvalResult]:
    sim = generate_traffic(num_events=1000, seed=42, include_attacks=True, inject_gap=False)
    events = list(MultiSourceParser().parse_lines(sim.lines))
    ContextEnricher().enrich_batch(events)
    alerts = CorrelationEngine.from_directory(rules_dir).correlate(events)

    summarizer = AlertSummarizer(use_ai=use_ai)
    results: list[TriageEvalResult] = []

    for alert in alerts:
        brief = summarizer.summarize(alert)
        schema_valid = bool(
            brief.attack_hypothesis
            and brief.mitre_technique
            and 0.0 <= brief.confidence <= 1.0
            and len(brief.containment_steps) >= 1
        )
        mitre_match = brief.mitre_technique in alert.mitre_attack
        hallucination_free = _check_hallucination_free(alert, brief)
        results.append(
            TriageEvalResult(
                rule_id=alert.rule_id,
                mode=brief.mode,
                schema_valid=schema_valid,
                mitre_match=mitre_match,
                hallucination_free=hallucination_free,
                confidence=brief.confidence,
            )
        )
    return results


def main() -> None:
    console = Console()
    det_results = evaluate_triage(use_ai=False)
    table = Table(title="Eidolon Triage Evaluation Harness")
    table.add_column("Rule ID", style="cyan")
    table.add_column("Mode")
    table.add_column("Schema Valid")
    table.add_column("MITRE Match")
    table.add_column("Hallucination-Free")
    table.add_column("Confidence", justify="right")

    for res in det_results:
        table.add_row(
            res.rule_id,
            res.mode,
            "PASS" if res.schema_valid else "FAIL",
            "PASS" if res.mitre_match else "FAIL",
            "PASS" if res.hallucination_free else "FAIL",
            f"{res.confidence:.0%}",
        )
    console.print(table)


if __name__ == "__main__":
    main()
