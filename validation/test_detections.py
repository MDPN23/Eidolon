"""Pytest suite for parsers, coverage gaps, detection rules, safeguards, and audit integrity."""

from __future__ import annotations

import json
from datetime import UTC, datetime, timedelta
from pathlib import Path

from eidolon.ai_triage.summarizer import AlertSummarizer
from eidolon.engine.correlator import CorrelationEngine, load_rules
from eidolon.enrichment.context import ContextEnricher
from eidolon.enrichment.coverage_monitor import CoverageMonitor
from eidolon.metrics.tracker import MetricsTracker
from eidolon.models.alert import Alert
from eidolon.models.ecs import NormalizedEvent
from eidolon.parsers.api_gateway import ApiGatewayParser, normalize_url_path
from eidolon.parsers.base import MultiSourceParser
from eidolon.parsers.linux_auth import LinuxAuthParser
from eidolon.parsers.llm_gateway import LlmGatewayParser
from eidolon.soar.responder import SoarResponder, verify_audit_chain
from eidolon.soar.safeguards import SafeguardPolicy
from validation.attack_simulator import EXPECTED_CAMPAIGNS, generate_traffic
from validation.eval_ai_triage import evaluate_triage

RULES_DIR = Path(__file__).resolve().parents[1] / "rules"


# ---------------------------------------------------------------------------
# 1. Parsers & ECS Normalization Edge Cases
# ---------------------------------------------------------------------------


def test_api_gateway_url_normalization_variants() -> None:
    assert normalize_url_path("/api/v1/invoices/inv_9042") == (
        "/api/v1/invoices/{id}",
        "inv_9042",
    )
    assert normalize_url_path("/api/v1/users/12345/profile?expand=true") == (
        "/api/v1/users/{id}/profile",
        "12345",
    )
    uuid_path = "/api/v1/orders/550e8400-e29b-41d4-a716-446655440000"
    assert normalize_url_path(uuid_path) == (
        "/api/v1/orders/{id}",
        "550e8400-e29b-41d4-a716-446655440000",
    )
    assert normalize_url_path("/") == ("/", None)


def test_api_gateway_parser_caddy_and_flat_json() -> None:
    parser = ApiGatewayParser()
    caddy_log = {
        "ts": 1765281600.0,
        "status": 200,
        "user_id": "usr_42",
        "jti": "jti_abc",
        "request": {
            "method": "get",
            "uri": "/api/v1/invoices/inv_9042?fmt=json",
            "remote_ip": "203.0.113.5:54321",
            "host": "prod-api-gw-01",
            "headers": {"User-Agent": ["curl/8.7.1"]},
        },
    }
    ev = parser.parse(caddy_log)
    assert ev is not None
    assert ev.ecs_dataset == "http.access"
    assert ev.route_template == "/api/v1/invoices/{id}"
    assert ev.resource_id == "inv_9042"
    assert ev.src_ip == "203.0.113.5"
    assert ev.http_method == "GET"
    assert ev.user_agent == "curl/8.7.1"
    assert ev.event_outcome == "success"


def test_linux_auth_parser_rfc3164_and_iso() -> None:
    parser = LinuxAuthParser(default_year=2026)
    failed_line = (
        "Dec  9 14:22:01 prod-bastion-01 sshd[12345]: "
        "Failed password for invalid user admin from 185.220.101.4 port 54321 ssh2"
    )
    ev_fail = parser.parse(failed_line)
    assert ev_fail is not None
    assert ev_fail.ecs_dataset == "system.auth"
    assert ev_fail.user_name == "admin"
    assert ev_fail.src_ip == "185.220.101.4"
    assert ev_fail.host_name == "prod-bastion-01"
    assert ev_fail.event_outcome == "failure"

    accepted_line = (
        "2026-12-09T14:23:10Z prod-bastion-01 sshd[12346]: "
        "Accepted publickey for ops from 185.220.101.4 port 54322 ssh2"
    )
    ev_ok = parser.parse(accepted_line)
    assert ev_ok is not None
    assert ev_ok.event_outcome == "success"
    assert ev_ok.user_name == "ops"


def test_llm_gateway_parser_tool_call_and_completion() -> None:
    parser = LlmGatewayParser()
    tool_line = json.dumps(
        {
            "timestamp": "2026-12-09T12:00:00Z",
            "ecs_dataset": "ai.gateway",
            "agent_id": "agent-prod-ops",
            "session_id": "sess_1",
            "user_id": "usr_1",
            "event_action": "tool_call",
            "tool_name": "shell_exec",
            "tool_risk_tier": "CRITICAL",
            "usage": {"total_tokens": 312},
        }
    )
    ev = parser.parse(tool_line)
    assert ev is not None
    assert ev.ecs_dataset == "ai.gateway"
    assert ev.tool_risk_tier == "critical"
    assert ev.tokens_total == 312


# ---------------------------------------------------------------------------
# 2. Coverage Gap Detection & Context Enrichment
# ---------------------------------------------------------------------------


def test_coverage_monitor_flags_missing_required_fields() -> None:
    sim = generate_traffic(num_events=500, seed=7, include_attacks=False, inject_gap=True)
    events = list(MultiSourceParser().parse_lines(sim.lines))
    gaps = CoverageMonitor(threshold=0.95).evaluate(events)
    gap_keys = {(g.ecs_dataset, g.field_name) for g in gaps}
    assert ("http.access", "user_id") in gap_keys
    assert ("ai.gateway", "tool_risk_tier") in gap_keys


def test_coverage_monitor_clean_when_telemetry_complete() -> None:
    sim = generate_traffic(num_events=500, seed=7, include_attacks=True, inject_gap=False)
    events = list(MultiSourceParser().parse_lines(sim.lines))
    gaps = CoverageMonitor(threshold=0.95).evaluate(events)
    assert gaps == []


def test_context_enrichment_critical_asset_and_ioc() -> None:
    ev = NormalizedEvent(
        timestamp=datetime(2026, 12, 9, 12, 0, tzinfo=UTC),
        ecs_dataset="http.access",
        src_ip="185.220.101.4",
        route_template="/api/v1/invoices/{id}",
    )
    ContextEnricher().enrich_event(ev)
    assert ev.is_internal_ip is False
    assert ev.asset_tier == "critical"
    assert ev.ioc_match is True


# ---------------------------------------------------------------------------
# 3. All 5 YAML Detection Rules: Precision == 1.0 & Recall == 1.0
# ---------------------------------------------------------------------------


def test_all_rules_load_and_validate() -> None:
    rules = load_rules(RULES_DIR)
    rule_ids = {r.id for r in rules}
    assert rule_ids == {
        "API-AUTH-001",
        "API-AUTH-002",
        "INFRA-SSH-001",
        "AI-AGENT-002",
        "AI-LLM-003",
        "FIN-VEL-001",
        "FIN-TPRM-002",
        "HLTH-PHI-001",
        "HLTH-PRIV-002",
        "GOV-PII-002",
        "GOV-INFRA-001",
    }


def test_benign_traffic_produces_zero_false_positives() -> None:
    sim = generate_traffic(num_events=4000, seed=99, include_attacks=False)
    events = list(MultiSourceParser().parse_lines(sim.lines))
    ContextEnricher().enrich_batch(events)
    alerts = CorrelationEngine.from_directory(RULES_DIR).correlate(events)
    assert alerts == []


def test_attack_campaigns_achieve_perfect_precision_and_recall() -> None:
    sim = generate_traffic(num_events=4000, seed=42, include_attacks=True)
    events = list(MultiSourceParser().parse_lines(sim.lines))
    ContextEnricher().enrich_batch(events)
    alerts = CorrelationEngine.from_directory(RULES_DIR).correlate(events)

    metrics = MetricsTracker.compute(
        alerts=alerts,
        expected_campaign_keys=EXPECTED_CAMPAIGNS,
        total_events=len(events),
        benign_events=sim.benign_events,
        elapsed_seconds=1.0,
        eval_latency_ms=10.0,
    )
    assert metrics.precision == 1.0
    assert metrics.recall == 1.0
    assert metrics.false_positives == 0
    assert metrics.false_negatives == 0

    by_rule = {a.rule_id: a for a in alerts}
    assert len(by_rule) == 11
    assert by_rule["API-AUTH-001"].severity == "critical"
    assert by_rule["API-AUTH-001"].severity_boosted is True
    assert by_rule["INFRA-SSH-001"].ioc_match is True
    assert by_rule["AI-AGENT-002"].require_human_approval is True
    assert by_rule["FIN-VEL-001"].metric_value >= 140_000_000_000
    assert "PCI-DSS" in by_rule["FIN-VEL-001"].compliance_tags
    assert "OJK-POJK11" in by_rule["FIN-VEL-001"].compliance_tags
    assert by_rule["HLTH-PHI-001"].department_or_unit == "icu_er"
    assert "HIPAA-164.312" in by_rule["HLTH-PHI-001"].compliance_tags
    assert "BSSN-SPBE" in by_rule["GOV-PII-002"].compliance_tags
    assert "NIST-800-53" in by_rule["GOV-PII-002"].compliance_tags


def test_ssh_sequence_requires_success_after_failure() -> None:
    base = datetime(2026, 12, 9, 13, 0, tzinfo=UTC)
    events = [
        NormalizedEvent(
            timestamp=base,
            ecs_dataset="system.auth",
            event_action="ssh_login",
            event_outcome="success",
            src_ip="203.0.113.55",
            user_name="ops",
            host_name="app-web-01",
        )
    ]
    for idx in range(6):
        events.append(
            NormalizedEvent(
                timestamp=base + timedelta(seconds=10 + idx),
                ecs_dataset="system.auth",
                event_action="ssh_login",
                event_outcome="failure",
                src_ip="203.0.113.55",
                user_name="ops",
                host_name="app-web-01",
            )
        )
    alerts = CorrelationEngine.from_directory(RULES_DIR).correlate(events)
    assert alerts == []


# ---------------------------------------------------------------------------
# 4. SOAR Safeguards & Tamper-Evident Audit Chain
# ---------------------------------------------------------------------------


def _make_dummy_alert(
    *,
    alert_id: str = "ALT-TEST-1",
    rule_id: str = "INFRA-SSH-001",
    target: str = "198.51.100.77",
    require_human_approval: bool = False,
) -> Alert:
    now = datetime(2026, 12, 9, 12, 0, tzinfo=UTC)
    return Alert(
        alert_id=alert_id,
        rule_id=rule_id,
        rule_title="Test Alert",
        severity="high",
        base_severity="high",
        mitre_attack=["T1110"],
        owasp=["A07:2021"],
        log_source="system.auth",
        window_start=now,
        window_end=now + timedelta(minutes=10),
        first_seen=now,
        last_seen=now,
        detected_at=now,
        target=target,
        target_field="src_ip",
        metric_name="count(*)",
        metric_value=10.0,
        threshold=6.0,
        event_count=10,
        automated_action="block_source_ip",
        require_human_approval=require_human_approval,
        recommended_action="Block offending source IP.",
    )


def test_soar_safeguards_allowlist_hitl_dryrun_and_circuit_breaker() -> None:
    policy = SafeguardPolicy(max_actions_per_run=2, dry_run=False)

    assert policy.evaluate(_make_dummy_alert(target="127.0.0.1")).status == "blocked_by_safeguard"
    assert policy.evaluate(_make_dummy_alert(target="10.42.1.5")).status == "blocked_by_safeguard"
    assert policy.evaluate(_make_dummy_alert(target="admin")).status == "blocked_by_safeguard"
    assert policy.evaluate(_make_dummy_alert(target="system")).status == "blocked_by_safeguard"

    hitl = policy.evaluate(_make_dummy_alert(target="agent-prod-ops", require_human_approval=True))
    assert hitl.status == "pending_approval"

    assert policy.evaluate(_make_dummy_alert(target="198.51.100.1")).status == "executed"
    assert policy.evaluate(_make_dummy_alert(target="198.51.100.2")).status == "executed"
    assert (
        policy.evaluate(_make_dummy_alert(target="198.51.100.3")).status
        == "circuit_breaker_tripped"
    )

    dry_policy = SafeguardPolicy(max_actions_per_run=5, dry_run=True)
    assert dry_policy.evaluate(_make_dummy_alert(target="198.51.100.4")).status == "dry_run"


def test_audit_chain_verification_and_tamper_detection(tmp_path: Path) -> None:
    audit_file = tmp_path / "audit.jsonl"
    responder = SoarResponder(
        policy=SafeguardPolicy(max_actions_per_run=10, dry_run=False),
        audit_path=audit_file,
    )
    alerts = [
        _make_dummy_alert(alert_id="ALT-1", target="198.51.100.1"),
        _make_dummy_alert(alert_id="ALT-2", target="10.0.0.5"),
        _make_dummy_alert(alert_id="ALT-3", target="198.51.100.2", require_human_approval=True),
    ]
    responder.respond_batch(alerts)

    ok = verify_audit_chain(audit_file)
    assert ok.valid is True
    assert ok.record_count == 3

    # Alter a single character in line 2
    original = audit_file.read_text(encoding="utf-8")
    tampered = original.replace("10.0.0.5", "10.0.0.6", 1)
    tampered_file = tmp_path / "audit_tampered.jsonl"
    tampered_file.write_text(tampered, encoding="utf-8")
    bad = verify_audit_chain(tampered_file)
    assert bad.valid is False
    assert len(bad.errors) >= 1

    # Reorder lines
    raw_lines = original.strip().splitlines()
    reordered_file = tmp_path / "audit_reordered.jsonl"
    reordered_file.write_text("\n".join([raw_lines[1], raw_lines[0], raw_lines[2]]) + "\n")
    reordered = verify_audit_chain(reordered_file)
    assert reordered.valid is False


# ---------------------------------------------------------------------------
# 5. Deterministic & AI Triage Fallback + Eval Harness
# ---------------------------------------------------------------------------


def test_ai_triage_falls_back_to_deterministic_when_unconfigured() -> None:
    alert = _make_dummy_alert(alert_id="ALT-TRIAGE-1", rule_id="INFRA-SSH-001")
    summarizer = AlertSummarizer(use_ai=True, base_url="", api_key="")
    brief = summarizer.summarize(alert)
    assert brief.mode == "deterministic"
    assert brief.mitre_technique == "T1110"
    assert "ALT-TRIAGE-1" in brief.markdown


def test_eval_ai_triage_harness_passes_all_checks() -> None:
    results = evaluate_triage(use_ai=False, rules_dir=RULES_DIR)
    assert len(results) == 11
    for res in results:
        assert res.schema_valid is True
        assert res.mitre_match is True
        assert res.hallucination_free is True


# ---------------------------------------------------------------------------
# 6. v0.2 Sector Enrichment, Sector-Specific Safeguards & Scoped Simulation
# ---------------------------------------------------------------------------


def test_sector_compliance_tags_and_wib_off_hours_enrichment() -> None:
    enricher = ContextEnricher()

    fin_ev = NormalizedEvent(
        timestamp=datetime(2026, 12, 9, 3, 0, tzinfo=UTC),  # 10:00 WIB (business hours)
        ecs_dataset="http.access",
        sector="fintech",
        record_classification="pci",
        amount_idr=25_000_000.0,
    )
    enricher.enrich_event(fin_ev)
    assert fin_ev.compliance_tags == ["PCI-DSS", "OJK-POJK11"]
    assert fin_ev.is_off_hours is False

    hlth_ev = NormalizedEvent(
        timestamp=datetime(2026, 12, 9, 16, 30, tzinfo=UTC),  # 23:30 WIB (off-hours)
        ecs_dataset="http.access",
        sector="healthcare",
        record_classification="phi",
        department_or_unit="icu_er",
    )
    enricher.enrich_event(hlth_ev)
    assert hlth_ev.compliance_tags == ["HIPAA-164.312", "UU-PDP"]
    assert hlth_ev.is_off_hours is True

    gov_ev = NormalizedEvent(
        timestamp=datetime(2026, 12, 9, 5, 0, tzinfo=UTC),
        ecs_dataset="http.access",
        sector="government",
        record_classification="pii_nik",
    )
    enricher.enrich_event(gov_ev)
    assert gov_ev.compliance_tags == ["BSSN-SPBE", "NIST-800-53", "UU-PDP"]


def test_healthcare_clinical_safety_override_and_fintech_gov_safeguards() -> None:
    sim = generate_traffic(num_events=1500, seed=42, include_attacks=True, sector="all")
    events = list(MultiSourceParser().parse_lines(sim.lines))
    ContextEnricher().enrich_batch(events)
    alerts = CorrelationEngine.from_directory(RULES_DIR).correlate(events)
    by_rule = {a.rule_id: a for a in alerts}

    policy = SafeguardPolicy(max_actions_per_run=20, dry_run=False)

    # Healthcare ER/ICU clinical safety override -> pending_approval instead of hard lockout
    icu_decision = policy.evaluate(by_rule["HLTH-PHI-001"])
    assert icu_decision.status == "pending_approval"
    assert (
        icu_decision.reason
        == "Clinical safety guardrail: ER/ICU session downgraded to human approval "
        "to prevent care disruption"
    )

    # Non-ER/ICU healthcare session executes automated suspend_ehr_session
    non_icu_alert = by_rule["HLTH-PHI-001"].model_copy(
        update={"department_or_unit": "billing", "target": "usr_billing_01"}
    )
    assert policy.evaluate(non_icu_alert).status == "executed"

    # Fintech outbound settlement circuit breaker executes while core_clearing stays allowlisted
    fin_decision = policy.evaluate(by_rule["FIN-VEL-001"])
    assert fin_decision.status == "executed"
    assert "circuit breaker" in fin_decision.reason.lower()

    core_clearing_alert = by_rule["FIN-VEL-001"].model_copy(update={"target": "core_clearing"})
    assert policy.evaluate(core_clearing_alert).status == "blocked_by_safeguard"

    # Government CMS write-lock executes while keeping public read-only endpoints online
    gov_decision = policy.evaluate(by_rule["GOV-INFRA-001"])
    assert gov_decision.status == "executed"
    assert "read-only" in gov_decision.reason.lower()


def test_sector_scoped_simulation_filters() -> None:
    engine = CorrelationEngine.from_directory(RULES_DIR)
    for sector_name, expected_count in [
        ("fintech", 2),
        ("healthcare", 2),
        ("government", 2),
        ("core", 5),
    ]:
        sim = generate_traffic(
            num_events=800,
            seed=42,
            include_attacks=True,
            sector=sector_name,
        )
        events = list(MultiSourceParser().parse_lines(sim.lines))
        ContextEnricher().enrich_batch(events)
        alerts = engine.correlate(events)
        assert len(alerts) == expected_count
        assert {(a.rule_id, a.target) for a in alerts} == sim.expected_campaigns
