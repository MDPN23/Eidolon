"""Reproducible benign + purple-team attack campaign telemetry generator (v0.2 multi-sector)."""

from __future__ import annotations

import json
import random
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Literal

SectorScope = Literal["all", "fintech", "healthcare", "government", "core"]
VALID_SECTOR_SCOPES: frozenset[str] = frozenset(
    {"all", "fintech", "healthcare", "government", "core"}
)

# 02:00 UTC == 09:00 WIB (business hours window 09:00-13:00 WIB for benign traffic)
BASE_TIME = datetime(2026, 12, 9, 2, 0, 0, tzinfo=UTC)
# 16:15 UTC == 23:15 WIB (off-hours for HLTH-PRIV-002 attack campaign)
OFF_HOURS_TIME = datetime(2026, 12, 9, 16, 15, 0, tzinfo=UTC)

CORE_CAMPAIGNS: set[tuple[str, str]] = {
    ("API-AUTH-001", "usr_attacker_bola"),
    ("API-AUTH-002", "jti_compromised_001"),
    ("INFRA-SSH-001", "185.220.101.4"),
    ("AI-AGENT-002", "agent-prod-ops"),
    ("AI-LLM-003", "usr_token_drainer"),
}

FINTECH_CAMPAIGNS: set[tuple[str, str]] = {
    ("FIN-VEL-001", "client_fin_drain_01"),
    ("FIN-TPRM-002", "vendor_paygw_09"),
}

HEALTHCARE_CAMPAIGNS: set[tuple[str, str]] = {
    ("HLTH-PHI-001", "dr_icu_compromised"),
    ("HLTH-PRIV-002", "usr_night_exporter"),
}

GOVERNMENT_CAMPAIGNS: set[tuple[str, str]] = {
    ("GOV-PII-002", "agency_dukcapil_07"),
    ("GOV-INFRA-001", "cms_admin_compromised"),
}

EXPECTED_CAMPAIGNS: set[tuple[str, str]] = (
    CORE_CAMPAIGNS | FINTECH_CAMPAIGNS | HEALTHCARE_CAMPAIGNS | GOVERNMENT_CAMPAIGNS
)


@dataclass(frozen=True)
class SimulationResult:
    total_events: int
    benign_events: int
    attack_events: int
    expected_campaigns: set[tuple[str, str]]
    lines: list[str]


def expected_campaigns_for_sector(sector: str) -> set[tuple[str, str]]:
    if sector == "all":
        return set(EXPECTED_CAMPAIGNS)
    if sector == "core":
        return set(CORE_CAMPAIGNS)
    if sector == "fintech":
        return set(FINTECH_CAMPAIGNS)
    if sector == "healthcare":
        return set(HEALTHCARE_CAMPAIGNS)
    if sector == "government":
        return set(GOVERNMENT_CAMPAIGNS)
    raise ValueError(f"Unsupported sector scope: '{sector}'")


def _generate_core_attacks(base_time: datetime) -> list[str]:
    lines: list[str] = []

    # 1. API-AUTH-001: BOLA / Object ID enumeration (25 distinct invoice IDs in 2 minutes)
    for idx in range(25):
        ts = (base_time + timedelta(minutes=11, seconds=idx * 4)).isoformat()
        lines.append(
            json.dumps(
                {
                    "timestamp": ts,
                    "ecs_dataset": "http.access",
                    "sector": "general",
                    "host_name": "prod-api-gw-01",
                    "src_ip": "198.51.100.66",
                    "user_id": "usr_attacker_bola",
                    "session_id": "sess_bola_01",
                    "jti": "jti_bola_01",
                    "user_agent": "Mozilla/5.0 (X11; Linux x86_64) EidolonProbe/1.0",
                    "http_method": "GET",
                    "url_path": f"/api/v1/invoices/inv_{9000 + idx}",
                    "status_code": 200 if idx % 3 == 0 else 403,
                }
            )
        )

    # 2. API-AUTH-002: JWT replay across 3 distinct IPs & 3 distinct User-Agents
    replay_profiles = [
        ("203.0.113.10", "Mozilla/5.0 (Macintosh; Intel Mac OS X 14_0)"),
        ("198.51.100.44", "curl/8.7.1"),
        ("91.240.118.172", "python-requests/2.32.3"),
    ]
    for idx, (ip, ua) in enumerate(replay_profiles):
        ts = (base_time + timedelta(minutes=21, seconds=idx * 25)).isoformat()
        lines.append(
            json.dumps(
                {
                    "timestamp": ts,
                    "ecs_dataset": "http.access",
                    "sector": "general",
                    "host_name": "prod-api-gw-01",
                    "src_ip": ip,
                    "user_id": "usr_victim_jwt",
                    "session_id": "sess_victim_jwt",
                    "jti": "jti_compromised_001",
                    "user_agent": ua,
                    "http_method": "GET",
                    "url_path": "/api/v1/profile",
                    "status_code": 200,
                }
            )
        )

    # 3. INFRA-SSH-001: SSH brute-force (8 failures) followed by valid login
    for idx in range(8):
        ts = (base_time + timedelta(minutes=31, seconds=idx * 6)).strftime("%Y-%m-%dT%H:%M:%SZ")
        lines.append(
            f"{ts} prod-bastion-01 sshd[24100]: Failed password for ops_svc "
            f"from 185.220.101.4 port {41000 + idx} ssh2"
        )
    success_ts = (base_time + timedelta(minutes=32, seconds=5)).strftime("%Y-%m-%dT%H:%M:%SZ")
    lines.append(
        f"{success_ts} prod-bastion-01 sshd[24109]: Accepted password for ops_svc "
        f"from 185.220.101.4 port 41099 ssh2"
    )

    # 4. AI-AGENT-002: Autonomous agent excessive high/critical tool calls (12 calls)
    risky_tools = [
        ("shell_exec", "critical"),
        ("db_write", "high"),
        ("iam_modify", "critical"),
        ("secret_read", "high"),
    ]
    for idx in range(12):
        tool_name, risk_tier = risky_tools[idx % len(risky_tools)]
        ts = (base_time + timedelta(minutes=41, seconds=idx * 5)).isoformat()
        lines.append(
            json.dumps(
                {
                    "timestamp": ts,
                    "ecs_dataset": "ai.gateway",
                    "host_name": "prod-llm-gw-01",
                    "src_ip": "10.20.30.40",
                    "agent_id": "agent-prod-ops",
                    "session_id": "sess_hijacked_01",
                    "user_id": "usr_ops_lead",
                    "event_action": "tool_call",
                    "tool_name": tool_name,
                    "tool_risk_tier": risk_tier,
                    "tokens_total": 450,
                }
            )
        )

    # 5. AI-LLM-003: LLM Denial of Wallet / token quota drain (140,000 tokens in 3 mins)
    for idx in range(7):
        ts = (base_time + timedelta(minutes=51, seconds=idx * 20)).isoformat()
        lines.append(
            json.dumps(
                {
                    "timestamp": ts,
                    "ecs_dataset": "ai.gateway",
                    "host_name": "prod-llm-gw-01",
                    "src_ip": "203.0.113.88",
                    "agent_id": "agent-chat-web",
                    "session_id": f"sess_drain_{idx}",
                    "user_id": "usr_token_drainer",
                    "event_action": "completion",
                    "tokens_total": 20000,
                }
            )
        )

    return lines


def _generate_fintech_attacks(base_time: datetime) -> list[str]:
    lines: list[str] = []

    # 6. FIN-VEL-001: Multi-wave Rp 150B outbound velocity drain within a single 5-min window
    for idx in range(10):
        ts = (base_time + timedelta(minutes=61, seconds=idx * 12)).isoformat()
        lines.append(
            json.dumps(
                {
                    "timestamp": ts,
                    "ecs_dataset": "http.access",
                    "sector": "fintech",
                    "record_classification": "pci",
                    "client_type": "internal_service",
                    "department_or_unit": "settlement",
                    "amount_idr": 15_000_000_000.0,
                    "host_name": "prod-api-gw-01",
                    "src_ip": "198.51.100.91",
                    "user_id": "client_fin_drain_01",
                    "session_id": "sess_fin_drain_01",
                    "jti": "jti_fin_drain_01",
                    "user_agent": "SettlementClient/3.4",
                    "http_method": "POST",
                    "url_path": f"/api/v1/transfers/tx_{7000 + idx}",
                    "status_code": 202,
                }
            )
        )

    # 7. FIN-TPRM-002: partner_vendor replaying identical settlement callback 8 times in 60s
    for idx in range(8):
        ts = (base_time + timedelta(minutes=70, seconds=idx * 7)).isoformat()
        lines.append(
            json.dumps(
                {
                    "timestamp": ts,
                    "ecs_dataset": "http.access",
                    "sector": "fintech",
                    "record_classification": "pci",
                    "client_type": "partner_vendor",
                    "department_or_unit": "settlement",
                    "host_name": "prod-api-gw-01",
                    "src_ip": "203.0.113.120",
                    "user_id": "vendor_paygw_09",
                    "session_id": "sess_vendor_09",
                    "jti": "jti_vendor_09",
                    "user_agent": "PartnerWebhookBot/1.2",
                    "http_method": "POST",
                    "url_path": "/api/v1/webhooks/settlement/stl_99001",
                    "status_code": 200,
                }
            )
        )

    return lines


def _generate_healthcare_attacks(base_time: datetime) -> list[str]:
    lines: list[str] = []

    # 8. HLTH-PHI-001: Bulk PHI/EHR enumeration (28 distinct MRNs) from icu_er workstation
    for idx in range(28):
        ts = (base_time + timedelta(minutes=81, seconds=idx * 4)).isoformat()
        lines.append(
            json.dumps(
                {
                    "timestamp": ts,
                    "ecs_dataset": "http.access",
                    "sector": "healthcare",
                    "record_classification": "phi",
                    "client_type": "clinician",
                    "department_or_unit": "icu_er",
                    "host_name": "ehr-api-01",
                    "src_ip": "172.16.40.12",
                    "user_id": "dr_icu_compromised",
                    "session_id": "sess_icu_99",
                    "jti": "jti_icu_99",
                    "user_agent": "MedPortal/4.2",
                    "http_method": "GET",
                    "url_path": f"/api/v1/patients/mrn_{50000 + idx}/ehr",
                    "status_code": 200,
                }
            )
        )

    # 9. HLTH-PRIV-002: Off-hours (23:15 WIB) bulk clinical exports (4 downloads in 2 mins)
    for idx in range(4):
        ts = (OFF_HOURS_TIME + timedelta(seconds=idx * 25)).isoformat()
        lines.append(
            json.dumps(
                {
                    "timestamp": ts,
                    "ecs_dataset": "http.access",
                    "sector": "healthcare",
                    "record_classification": "phi",
                    "client_type": "clinician",
                    "department_or_unit": "billing",
                    "host_name": "ehr-api-01",
                    "src_ip": "172.16.50.88",
                    "user_id": "usr_night_exporter",
                    "session_id": "sess_exp_night",
                    "jti": "jti_exp_night",
                    "user_agent": "MedExportCLI/1.1",
                    "http_method": "GET",
                    "url_path": f"/api/v1/exports/exp_{900 + idx}",
                    "status_code": 200,
                }
            )
        )

    return lines


def _generate_government_attacks(base_time: datetime) -> list[str]:
    lines: list[str] = []

    # 10. GOV-PII-002: Bulk citizen NIK lookup (35 distinct NIKs in 90 seconds)
    for idx in range(35):
        ts = (base_time + timedelta(minutes=90, seconds=idx * 2)).isoformat()
        nik = f"317101010190{idx:04d}"
        lines.append(
            json.dumps(
                {
                    "timestamp": ts,
                    "ecs_dataset": "http.access",
                    "sector": "government",
                    "record_classification": "pii_nik",
                    "client_type": "internal_service",
                    "department_or_unit": "disdukcapil_api",
                    "host_name": "gov-gw-01",
                    "src_ip": "198.51.100.140",
                    "user_id": "agency_dukcapil_07",
                    "session_id": "sess_agency_07",
                    "jti": "jti_agency_07",
                    "user_agent": "AgencySync/2.0",
                    "http_method": "GET",
                    "url_path": f"/api/v1/citizen/{nik}",
                    "status_code": 200 if idx % 4 != 0 else 404,
                }
            )
        )

    # 11. GOV-INFRA-001: CMS webshell upload precursor (POST /admin/media/shell_99.php)
    ts = (base_time + timedelta(minutes=101, seconds=10)).isoformat()
    lines.append(
        json.dumps(
            {
                "timestamp": ts,
                "ecs_dataset": "http.access",
                "sector": "government",
                "record_classification": "public",
                "client_type": "public_portal",
                "department_or_unit": "portal_cms",
                "host_name": "gov-portal-01",
                "src_ip": "203.0.113.201",
                "user_id": "cms_admin_compromised",
                "session_id": "sess_cms_01",
                "jti": "jti_cms_01",
                "user_agent": "Mozilla/5.0 (X11; Linux x86_64) Gecko/20100101 Firefox/131.0",
                "http_method": "POST",
                "url_path": "/admin/media/shell_99.php",
                "status_code": 201,
            }
        )
    )

    return lines


def _generate_attack_lines(base_time: datetime, sector: str) -> list[str]:
    lines: list[str] = []
    if sector in {"all", "core"}:
        lines.extend(_generate_core_attacks(base_time))
    if sector in {"all", "fintech"}:
        lines.extend(_generate_fintech_attacks(base_time))
    if sector in {"all", "healthcare"}:
        lines.extend(_generate_healthcare_attacks(base_time))
    if sector in {"all", "government"}:
        lines.extend(_generate_government_attacks(base_time))
    return lines


def generate_traffic(
    *,
    num_events: int = 5000,
    seed: int = 42,
    include_attacks: bool = True,
    inject_gap: bool = False,
    sector: str = "all",
    base_time: datetime = BASE_TIME,
) -> SimulationResult:
    """Generate deterministic multi-source benign traffic plus optional attack campaigns."""
    if sector not in VALID_SECTOR_SCOPES:
        raise ValueError(f"Unsupported sector scope: '{sector}'")

    rng = random.Random(seed)
    attack_lines = _generate_attack_lines(base_time, sector) if include_attacks else []
    benign_count = max(0, num_events - len(attack_lines))

    benign_routes = [
        "/api/v1/health",
        "/api/v1/catalog",
        "/api/v1/orders/ord_1001",
        "/api/v1/orders/ord_1002",
        "/api/v1/docs/doc_2001",
    ]
    benign_uas = [
        "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/131.0",
        "Mozilla/5.0 (Macintosh; Intel Mac OS X 14_5) Safari/605.1",
        "EidolonSDK/2.1.0",
    ]
    benign_hosts = ["app-web-01", "app-web-02", "app-worker-01"]
    benign_tools = [
        ("docs_search", "low"),
        ("ticket_lookup", "low"),
        ("metrics_query", "medium"),
    ]

    active_pools: list[str]
    if sector == "all":
        active_pools = [
            "core_http",
            "core_http",
            "core_http",
            "core_ssh",
            "core_ai",
            "fintech",
            "fintech",
            "healthcare",
            "healthcare",
            "government",
        ]
    elif sector == "core":
        active_pools = [
            "core_http",
            "core_http",
            "core_http",
            "core_http",
            "core_http",
            "core_http",
            "core_ssh",
            "core_ssh",
            "core_ai",
            "core_ai",
        ]
    else:
        active_pools = [sector]

    lines: list[str] = []
    horizon_seconds = 4 * 3600

    for idx in range(benign_count):
        offset_sec = rng.randint(0, horizon_seconds)
        ts_dt = base_time + timedelta(seconds=offset_sec)
        pool = active_pools[idx % len(active_pools)]

        if pool == "core_http":
            uid_num = idx % 800
            user_id: str | None = f"usr_benign_{uid_num:04d}"
            if inject_gap and idx % 5 == 0:
                user_id = None
            ip = f"10.10.{(uid_num // 250) + 1}.{(uid_num % 250) + 1}"
            ua = benign_uas[uid_num % len(benign_uas)]
            route = benign_routes[idx % len(benign_routes)]
            lines.append(
                json.dumps(
                    {
                        "timestamp": ts_dt.isoformat(),
                        "ecs_dataset": "http.access",
                        "sector": "general",
                        "host_name": benign_hosts[idx % len(benign_hosts)],
                        "src_ip": ip,
                        "user_id": user_id,
                        "session_id": f"sess_b_{uid_num:04d}",
                        "jti": f"jti_b_{uid_num:04d}",
                        "user_agent": ua,
                        "http_method": "GET",
                        "url_path": route,
                        "status_code": 200,
                    }
                )
            )
        elif pool == "core_ssh":
            uid_num = idx % 500
            ip = f"10.20.{(uid_num // 250) + 1}.{(uid_num % 250) + 1}"
            host = benign_hosts[idx % len(benign_hosts)]
            ts_str = ts_dt.strftime("%Y-%m-%dT%H:%M:%SZ")
            if idx % 25 == 0:
                lines.append(
                    f"{ts_str} {host} sshd[{10000 + (idx % 5000)}]: "
                    f"Failed password for dev_{uid_num:04d} from {ip} port 50222 ssh2"
                )
            else:
                lines.append(
                    f"{ts_str} {host} sshd[{10000 + (idx % 5000)}]: "
                    f"Accepted publickey for dev_{uid_num:04d} from {ip} port 50222 ssh2"
                )
        elif pool == "core_ai":
            uid_num = idx % 600
            is_tool_call = idx % 2 == 0
            if is_tool_call:
                tool_name, risk_tier = benign_tools[idx % len(benign_tools)]
                tier_val: str | None = None if (inject_gap and idx % 4 == 0) else risk_tier
                lines.append(
                    json.dumps(
                        {
                            "timestamp": ts_dt.isoformat(),
                            "ecs_dataset": "ai.gateway",
                            "host_name": "app-llm-01",
                            "src_ip": f"10.30.1.{(uid_num % 250) + 1}",
                            "agent_id": f"agent-helper-{uid_num % 50:02d}",
                            "session_id": f"sess_ai_{idx}",
                            "user_id": f"usr_ai_{uid_num:04d}",
                            "event_action": "tool_call",
                            "tool_name": tool_name,
                            "tool_risk_tier": tier_val,
                            "tokens_total": 120,
                        }
                    )
                )
            else:
                lines.append(
                    json.dumps(
                        {
                            "timestamp": ts_dt.isoformat(),
                            "ecs_dataset": "ai.gateway",
                            "host_name": "app-llm-01",
                            "src_ip": f"10.30.1.{(uid_num % 250) + 1}",
                            "agent_id": f"agent-helper-{uid_num % 50:02d}",
                            "session_id": f"sess_ai_{idx}",
                            "user_id": f"usr_ai_{uid_num:04d}",
                            "event_action": "completion",
                            "tokens_total": rng.randint(150, 900),
                        }
                    )
                )
        elif pool == "fintech":
            uid_num = idx % 500
            ip = f"10.40.{(uid_num // 250) + 1}.{(uid_num % 250) + 1}"
            if idx % 3 == 0:
                lines.append(
                    json.dumps(
                        {
                            "timestamp": ts_dt.isoformat(),
                            "ecs_dataset": "http.access",
                            "sector": "fintech",
                            "record_classification": "pci",
                            "client_type": "partner_vendor",
                            "department_or_unit": "settlement",
                            "host_name": "fin-gw-01",
                            "src_ip": ip,
                            "user_id": f"vendor_ok_{uid_num:04d}",
                            "session_id": f"sess_v_{uid_num:04d}",
                            "jti": f"jti_v_{uid_num:04d}",
                            "user_agent": "PartnerWebhookBot/1.2",
                            "http_method": "POST",
                            "url_path": f"/api/v1/webhooks/settlement/stl_{idx}",
                            "status_code": 200,
                        }
                    )
                )
            else:
                lines.append(
                    json.dumps(
                        {
                            "timestamp": ts_dt.isoformat(),
                            "ecs_dataset": "http.access",
                            "sector": "fintech",
                            "record_classification": "pci",
                            "client_type": "internal_service",
                            "department_or_unit": "settlement",
                            "amount_idr": float(rng.randint(250_000, 4_500_000)),
                            "host_name": "fin-gw-01",
                            "src_ip": ip,
                            "user_id": f"fin_usr_{uid_num:04d}",
                            "session_id": f"sess_f_{uid_num:04d}",
                            "jti": f"jti_f_{uid_num:04d}",
                            "user_agent": "FinApp/5.1",
                            "http_method": "POST",
                            "url_path": f"/api/v1/transfers/tx_{idx}",
                            "status_code": 200,
                        }
                    )
                )
        elif pool == "healthcare":
            uid_num = idx % 400
            ip = f"10.50.{(uid_num // 250) + 1}.{(uid_num % 250) + 1}"
            dept = "icu_er" if uid_num % 4 == 0 else "billing"
            mrn_num = (uid_num * 3) + (idx % 2)
            lines.append(
                json.dumps(
                    {
                        "timestamp": ts_dt.isoformat(),
                        "ecs_dataset": "http.access",
                        "sector": "healthcare",
                        "record_classification": "phi",
                        "client_type": "clinician",
                        "department_or_unit": dept,
                        "host_name": "ehr-api-01",
                        "src_ip": ip,
                        "user_id": f"dr_ok_{uid_num:04d}",
                        "session_id": f"sess_h_{uid_num:04d}",
                        "jti": f"jti_h_{uid_num:04d}",
                        "user_agent": "MedPortal/4.2",
                        "http_method": "GET",
                        "url_path": f"/api/v1/patients/mrn_{mrn_num:05d}/ehr",
                        "status_code": 200,
                    }
                )
            )
        else:
            # government benign
            uid_num = idx % 400
            ip = f"10.60.{(uid_num // 250) + 1}.{(uid_num % 250) + 1}"
            if idx % 5 == 0:
                lines.append(
                    json.dumps(
                        {
                            "timestamp": ts_dt.isoformat(),
                            "ecs_dataset": "http.access",
                            "sector": "government",
                            "record_classification": "public",
                            "client_type": "public_portal",
                            "department_or_unit": "portal_cms",
                            "host_name": "gov-portal-01",
                            "src_ip": ip,
                            "user_id": f"cms_editor_{uid_num:04d}",
                            "session_id": f"sess_g_{uid_num:04d}",
                            "jti": f"jti_g_{uid_num:04d}",
                            "user_agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/131.0",
                            "http_method": "POST",
                            "url_path": f"/admin/media/banner_{idx}.png",
                            "status_code": 201,
                        }
                    )
                )
            else:
                nik_suffix = (uid_num * 2) + (idx % 2)
                lines.append(
                    json.dumps(
                        {
                            "timestamp": ts_dt.isoformat(),
                            "ecs_dataset": "http.access",
                            "sector": "government",
                            "record_classification": "pii_nik",
                            "client_type": "internal_service",
                            "department_or_unit": "disdukcapil_api",
                            "host_name": "gov-gw-01",
                            "src_ip": ip,
                            "user_id": f"agency_ok_{uid_num:04d}",
                            "session_id": f"sess_g_{uid_num:04d}",
                            "jti": f"jti_g_{uid_num:04d}",
                            "user_agent": "AgencySync/2.0",
                            "http_method": "GET",
                            "url_path": f"/api/v1/citizen/317101010180{nik_suffix:04d}",
                            "status_code": 200,
                        }
                    )
                )

    lines.extend(attack_lines)
    rng.shuffle(lines)

    return SimulationResult(
        total_events=len(lines),
        benign_events=benign_count,
        attack_events=len(attack_lines),
        expected_campaigns=expected_campaigns_for_sector(sector) if include_attacks else set(),
        lines=lines,
    )


def write_traffic_file(
    out_path: str | Path,
    *,
    num_events: int = 50000,
    seed: int = 42,
    include_attacks: bool = True,
    inject_gap: bool = False,
    sector: str = "all",
) -> SimulationResult:
    result = generate_traffic(
        num_events=num_events,
        seed=seed,
        include_attacks=include_attacks,
        inject_gap=inject_gap,
        sector=sector,
    )
    target = Path(out_path)
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text("\n".join(result.lines) + "\n", encoding="utf-8")
    return result
