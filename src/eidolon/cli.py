"""Typer CLI entrypoint for Eidolon."""

from __future__ import annotations

import time
from pathlib import Path

import typer
from rich.console import Console
from rich.table import Table

from eidolon.ai_triage.summarizer import AlertSummarizer
from eidolon.engine.correlator import CorrelationEngine
from eidolon.enrichment.context import ContextEnricher
from eidolon.enrichment.coverage_monitor import CoverageMonitor
from eidolon.metrics.tracker import MetricsTracker
from eidolon.parsers.base import MultiSourceParser
from eidolon.soar.responder import SoarResponder, verify_audit_chain
from eidolon.soar.safeguards import SafeguardPolicy

app = typer.Typer(
    name="eidolon",
    help="Deterministic Detection-as-Code, Telemetry Coverage Monitor & Guardrailed SOAR Engine.",
    no_args_is_help=True,
)
console = Console()


def _default_rules_dir() -> Path:
    cwd_rules = Path("rules")
    if cwd_rules.exists():
        return cwd_rules
    return Path(__file__).resolve().parents[2] / "rules"


@app.command()
def simulate(
    events: int = typer.Option(50000, "--events", help="Total synthetic events to generate."),
    seed: int = typer.Option(42, "--seed", help="PRNG seed for reproducibility."),
    out: Path = typer.Option(Path("data/traffic.jsonl"), "--out", help="Output JSONL path."),
    inject_gap: bool = typer.Option(
        False,
        "--inject-gap",
        help="Drop required fields on a subset of events to test coverage gap detection.",
    ),
    sector: str = typer.Option(
        "all",
        "--sector",
        help="Sector filter: all, fintech, healthcare, government, or core.",
    ),
) -> None:
    """Generate reproducible multi-source benign traffic plus injected attack campaigns."""
    from validation.attack_simulator import VALID_SECTOR_SCOPES, write_traffic_file

    if sector not in VALID_SECTOR_SCOPES:
        console.print(
            f"[bold red]Invalid --sector '{sector}'.[/bold red] "
            f"Choose one of: {', '.join(sorted(VALID_SECTOR_SCOPES))}."
        )
        raise typer.Exit(code=2)

    t0 = time.perf_counter()
    result = write_traffic_file(
        out,
        num_events=events,
        seed=seed,
        inject_gap=inject_gap,
        sector=sector,
    )
    elapsed = time.perf_counter() - t0
    console.print(
        f"[bold green]Generated[/bold green] {result.total_events:,} events "
        f"({result.benign_events:,} benign, {result.attack_events:,} attack) "
        f"to [cyan]{out}[/cyan] in {elapsed:.2f}s "
        f"(seed={seed}, sector={sector}, inject_gap={inject_gap})."
    )


@app.command()
def run(
    input_path: Path = typer.Option(..., "--input", help="Input telemetry log file."),
    dry_run: bool = typer.Option(
        False,
        "--dry-run",
        help="Simulate SOAR actions without mutation.",
    ),
    with_ai: bool = typer.Option(False, "--with-ai", help="Enable optional LLM alert enrichment."),
    audit_out: Path = typer.Option(
        Path("data/audit.jsonl"),
        "--audit-out",
        help="Path to hash-chained SOAR audit log.",
    ),
    rules_dir: Path = typer.Option(
        None,
        "--rules-dir",
        help="Directory containing YAML detection rules.",
    ),
    max_actions: int = typer.Option(
        10,
        "--max-actions",
        help="Per-run SOAR circuit breaker limit.",
    ),
) -> None:
    """Run ingestion -> coverage check -> enrichment -> DuckDB correlation -> guardrailed SOAR."""
    resolved_rules = rules_dir or _default_rules_dir()
    t_start = time.perf_counter()

    parser = MultiSourceParser()
    events = parser.parse_file(input_path)

    coverage_gaps = CoverageMonitor().evaluate(events)
    ContextEnricher().enrich_batch(events)

    t_corr_start = time.perf_counter()
    engine = CorrelationEngine.from_directory(resolved_rules)
    alerts = engine.correlate(events)
    corr_ms = (time.perf_counter() - t_corr_start) * 1000.0

    summarizer = AlertSummarizer(use_ai=with_ai)
    for alert in alerts:
        brief = summarizer.summarize(alert)
        alert.triage_summary = brief.markdown

    t_soar_start = time.perf_counter()
    policy = SafeguardPolicy(max_actions_per_run=max_actions, dry_run=dry_run)
    responder = SoarResponder(policy=policy, audit_path=audit_out)
    audit_records = responder.respond_batch(alerts)
    soar_ms = (time.perf_counter() - t_soar_start) * 1000.0

    total_sec = time.perf_counter() - t_start
    eps = len(events) / total_sec if total_sec > 0 else 0.0

    if coverage_gaps:
        gap_table = Table(title="Telemetry Coverage Gaps (<95%)", style="yellow")
        gap_table.add_column("Dataset")
        gap_table.add_column("Field")
        gap_table.add_column("Completeness", justify="right")
        gap_table.add_column("Present / Total", justify="right")
        for gap in coverage_gaps:
            gap_table.add_row(
                gap.ecs_dataset,
                gap.field_name,
                f"{gap.completeness_ratio:.1%}",
                f"{gap.present_count}/{gap.total_count}",
            )
        console.print(gap_table)
    else:
        console.print("[green]Telemetry coverage check passed (>=95% across all datasets).[/green]")

    alert_table = Table(title=f"Detected Alerts ({len(alerts)})")
    alert_table.add_column("Alert ID", style="cyan")
    alert_table.add_column("Rule")
    alert_table.add_column("Severity")
    alert_table.add_column("Target")
    alert_table.add_column("Metric", justify="right")
    alert_table.add_column("SOAR Status")
    for alert, rec in zip(alerts, audit_records, strict=True):
        sev_label = f"{alert.severity.upper()}{'*' if alert.severity_boosted else ''}"
        alert_table.add_row(
            alert.alert_id,
            f"{alert.rule_id} ({alert.rule_title})",
            sev_label,
            f"{alert.target_field}={alert.target}",
            f"{alert.metric_name}={alert.metric_value:g}",
            rec.status,
        )
    console.print(alert_table)

    console.print(
        f"[bold]Summary:[/bold] {len(events):,} events processed in {total_sec:.2f}s "
        f"({eps:,.0f} events/sec) | Correlation: {corr_ms:.1f}ms | SOAR: {soar_ms:.1f}ms | "
        f"Audit log: [cyan]{audit_out}[/cyan]"
    )


@app.command()
def validate(
    events: int = typer.Option(5000, "--events", help="Synthetic events for validation run."),
    seed: int = typer.Option(42, "--seed", help="PRNG seed."),
    rules_dir: Path = typer.Option(None, "--rules-dir", help="Rules directory."),
) -> None:
    """Run purple-team validation asserting 100% Recall and 0 False Positives."""
    from validation.attack_simulator import generate_traffic

    resolved_rules = rules_dir or _default_rules_dir()
    sim = generate_traffic(num_events=events, seed=seed, include_attacks=True, inject_gap=False)

    t0 = time.perf_counter()
    parsed = list(MultiSourceParser().parse_lines(sim.lines))
    ContextEnricher().enrich_batch(parsed)

    t_corr = time.perf_counter()
    engine = CorrelationEngine.from_directory(resolved_rules)
    alerts = engine.correlate(parsed)
    eval_ms = (time.perf_counter() - t_corr) * 1000.0
    total_sec = time.perf_counter() - t0

    metrics = MetricsTracker.compute(
        alerts=alerts,
        expected_campaign_keys=sim.expected_campaigns,
        total_events=len(parsed),
        benign_events=sim.benign_events,
        elapsed_seconds=total_sec,
        eval_latency_ms=eval_ms,
    )

    table = Table(title="Eidolon Purple-Team Validation Gate")
    table.add_column("Metric")
    table.add_column("Value", justify="right")
    table.add_row("Events Evaluated", f"{metrics.total_events:,}")
    table.add_row("True Positives", str(metrics.true_positives))
    table.add_row("False Positives", str(metrics.false_positives))
    table.add_row("False Negatives", str(metrics.false_negatives))
    table.add_row("Alert Precision", f"{metrics.precision:.4f}")
    table.add_row("Recall", f"{metrics.recall:.4f}")
    table.add_row("False Positive Rate (FPR)", f"{metrics.fpr:.6f}")
    table.add_row("MTTD (Correlation Latency)", f"{metrics.mttd_ms:.2f} ms")
    table.add_row("Throughput", f"{metrics.throughput_eps:,.0f} events/sec")
    console.print(table)

    if metrics.recall < 1.0 or metrics.false_positives > 0:
        console.print("[bold red]VALIDATION FAILED:[/bold red] Recall != 1.0 or FP > 0.")
        raise typer.Exit(code=1)
    console.print("[bold green]VALIDATION PASSED:[/bold green] 100% Recall and 0 False Positives.")


@app.command("verify-audit")
def verify_audit(
    audit_log: Path = typer.Option(..., "--audit-log", help="Path to audit.jsonl."),
) -> None:
    """Verify SHA-256 cryptographic hash-chain integrity of the SOAR audit log."""
    result = verify_audit_chain(audit_log)
    if result.valid:
        console.print(
            f"[bold green]AUDIT CHAIN VALID[/bold green]: "
            f"{result.record_count} record(s) verified in [cyan]{audit_log}[/cyan]."
        )
        return

    console.print(f"[bold red]AUDIT CHAIN TAMPERING DETECTED[/bold red] ({audit_log}):")
    for err in result.errors:
        console.print(f"  - {err}")
    raise typer.Exit(code=1)


@app.command()
def benchmark(
    events: int = typer.Option(100000, "--events", help="Number of events to benchmark."),
    seed: int = typer.Option(42, "--seed", help="PRNG seed."),
    rules_dir: Path = typer.Option(None, "--rules-dir", help="Rules directory."),
) -> None:
    """Measure end-to-end ingestion, enrichment, and DuckDB rule evaluation throughput."""
    from validation.attack_simulator import generate_traffic

    resolved_rules = rules_dir or _default_rules_dir()
    console.print(f"Generating {events:,} synthetic events (seed={seed})...")
    sim = generate_traffic(num_events=events, seed=seed, include_attacks=True, inject_gap=False)

    t_total = time.perf_counter()

    t_parse = time.perf_counter()
    parsed = list(MultiSourceParser().parse_lines(sim.lines))
    parse_sec = time.perf_counter() - t_parse

    t_cov = time.perf_counter()
    gaps = CoverageMonitor().evaluate(parsed)
    cov_sec = time.perf_counter() - t_cov

    t_enrich = time.perf_counter()
    ContextEnricher().enrich_batch(parsed)
    enrich_sec = time.perf_counter() - t_enrich

    t_corr = time.perf_counter()
    engine = CorrelationEngine.from_directory(resolved_rules)
    alerts = engine.correlate(parsed)
    corr_sec = time.perf_counter() - t_corr

    total_sec = time.perf_counter() - t_total
    eps = len(parsed) / total_sec if total_sec > 0 else 0.0
    corr_eps = len(parsed) / corr_sec if corr_sec > 0 else 0.0

    table = Table(title=f"Eidolon Benchmark ({len(parsed):,} Events)")
    table.add_column("Stage")
    table.add_column("Duration", justify="right")
    table.add_column("Throughput", justify="right")
    table.add_row(
        "Parse & ECS Normalize",
        f"{parse_sec:.3f} s",
        f"{len(parsed) / parse_sec:,.0f} ev/s",
    )
    table.add_row(
        "Coverage Monitor",
        f"{cov_sec:.3f} s",
        f"{len(parsed) / cov_sec:,.0f} ev/s",
    )
    table.add_row(
        "Context Enrichment",
        f"{enrich_sec:.3f} s",
        f"{len(parsed) / enrich_sec:,.0f} ev/s",
    )
    table.add_row(
        f"DuckDB Rule Evaluation ({len(engine.rules)} rules)",
        f"{corr_sec * 1000:.1f} ms",
        f"{corr_eps:,.0f} ev/s",
    )
    table.add_row(
        "[bold]End-to-End Pipeline[/bold]",
        f"[bold]{total_sec:.3f} s[/bold]",
        f"[bold]{eps:,.0f} ev/s[/bold]",
    )
    console.print(table)
    console.print(
        f"Alerts fired: [bold cyan]{len(alerts)}[/bold cyan] | "
        f"Coverage gaps: [bold]{len(gaps)}[/bold]"
    )


if __name__ == "__main__":
    app()
