<div align="center">

# Eidolon

**Deterministic Detection-as-Code, Telemetry Coverage Monitor & Guardrailed SOAR Engine**

[![Python 3.12+](https://img.shields.io/badge/python-3.12%2B-blue.svg)](https://www.python.org/downloads/)
[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)
[![Engine: DuckDB](https://img.shields.io/badge/engine-DuckDB%20in--memory-FFF000?logo=duckdb&logoColor=black)](https://duckdb.org/)
[![Rules: 11 YAML](https://img.shields.io/badge/rules-11%20YAML%20%284%20verticals%29-purple.svg)](#-detection-rules-catalog-11-rules)
[![Validation Gate](https://img.shields.io/badge/precision%20%7C%20recall-1.00%20%7C%201.00-brightgreen.svg)](#-verification--benchmarks)

[Architecture](#-architecture--data-flow) · [Quickstart](#-quickstart) · [Sector Safeguards](#-sector-specific-soar-safeguards) · [Rules Catalog](#-detection-rules-catalog-11-rules) · [Benchmarks](#-verification--benchmarks) · [License](#-license)

</div>

---

**Eidolon** is an offline-first security detection and guardrailed SOAR engine built for modern **Web APIs**, **Linux infrastructure**, **LLM / autonomous agent runtimes**, and regulated verticals (**Fintech**, **Healthcare**, and **Government**).

> [!IMPORTANT]
> **Deterministic Core, Optional AI Enrichment:** Log normalization (ECS), telemetry drift monitoring, contextual enrichment, DuckDB time-bucket correlation, and SOAR containment execute **100% deterministically locally** with zero external database or API key requirements. Optional LLM triage (`--with-ai`) runs strictly after alert validation and falls back gracefully to deterministic templates.

---

## Architecture & Data Flow

```mermaid
flowchart LR
    A["Raw Telemetry<br/>HTTP JSON · Linux syslog · AI Gateway"] --> B["Multi-Source Parsers<br/>ECS NormalizedEvent"]
    B --> C{"Coverage Monitor<br/>≥95% completeness"}
    C -- "<95% field drift" --> C1["CoverageGap Warnings"]
    B --> D["Context Enricher<br/>Asset Tier · IOC · WIB Off-Hours<br/>PCI / HIPAA / BSSN Tags"]
    D --> E["DuckDB Correlator<br/>11 YAML Rules → time_bucket SQL"]
    E --> F["Validated Alerts"]
    F --> G["Triage Summarizer<br/>Deterministic / Optional --with-ai"]
    F --> H{"Guardrailed SOAR"}
    H -- "Protected IP / Core Clearing" --> H1["blocked_by_safeguard"]
    H -- "Healthcare ICU/ER or HITL" --> H2["pending_approval"]
    H -- "Limit > max_actions" --> H3["circuit_breaker_tripped"]
    H -- "Allowed / Dry-Run" --> H4["executed / dry_run"]
    H1 & H2 & H3 & H4 --> I["SHA-256 Hash-Chained<br/>audit.jsonl"]
```

Deep-dive design notes and threat model: [`docs/architecture.md`](docs/architecture.md).

---

## Quickstart

### 1. Install

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -e ".[dev]"
```

### 2. Simulate, Detect, Respond & Verify Audit Chain

```bash
# 1. Generate 50,000 multi-source events (benign noise + 11 ground-truth attack campaigns)
eidolon simulate --events 50000 --seed 42 --sector all --out data/traffic.jsonl

# 2. Run full pipeline in dry-run mode and emit hash-chained audit trail
eidolon run --input data/traffic.jsonl --dry-run --audit-out data/audit.jsonl

# 3. Verify cryptographic SHA-256 hash-chain integrity of audit.jsonl
eidolon verify-audit --audit-log data/audit.jsonl
```

<details>
<summary><strong>Explore Sector-Scoped CLI Commands (Fintech · Healthcare · Government · Coverage Gaps)</strong></summary>

```bash
# Generate sector-specific telemetry
eidolon simulate --events 10000 --seed 42 --sector fintech --out data/fintech.jsonl
eidolon simulate --events 10000 --seed 42 --sector healthcare --out data/healthcare.jsonl
eidolon simulate --events 10000 --seed 42 --sector government --out data/government.jsonl
eidolon simulate --events 10000 --seed 42 --sector core --out data/core.jsonl

# Inject telemetry schema drift (<95% field completeness) to trigger CoverageGap alerts
eidolon simulate --events 5000 --seed 42 --inject-gap --out data/gap_test.jsonl
eidolon run --input data/gap_test.jsonl --dry-run
```

</details>

<details>
<summary><strong>Optional AI Triage Enrichment (<code>--with-ai</code>)</strong></summary>

```bash
export EIDOLON_LLM_BASE_URL="https://api.openai.com/v1"
export EIDOLON_LLM_API_KEY="sk-..."
export EIDOLON_LLM_MODEL="gpt-4o-mini"

eidolon run --input data/traffic.jsonl --dry-run --with-ai
```

Run the offline ground-truth triage evaluation harness (checks JSON schema adherence, MITRE ID match, and hallucination-free grounding):

```bash
python -m validation.eval_ai_triage
```

</details>

---

## Sector-Specific SOAR Safeguards

Automated containment in Eidolon is governed by [`SafeguardPolicy`](src/eidolon/soar/safeguards.py) so responses respect real-world operational safety:

| Guardrail | Trigger Condition | Action / Outcome |
| :--- | :--- | :--- |
| **Protected Allowlist** | `127.0.0.1`, `10.0.0.0/8`, `admin`, `system`, `core_clearing`, `bi_fast_clearing`, `rtgs_core` | `blocked_by_safeguard` — never contained automatically |
| **Healthcare Clinical-Safety Override** | `sector == "healthcare"` and `department_or_unit == "icu_er"` | `pending_approval` — downgraded to human review to prevent care disruption |
| **Fintech Settlement Circuit Breaker** | `FIN-VEL-001` (`trip_circuit_breaker`) | Isolates offending client's outbound settlement queue while keeping core clearing allowlisted |
| **Government Portal Write-Lock** | `GOV-INFRA-001` (`revoke_admin_session_and_lock_write`) | Revokes compromised CMS admin session & locks writes while keeping public read-only endpoints online |
| **Per-Run Circuit Breaker** | Actions exceed `--max-actions` (default `10`) | `circuit_breaker_tripped` — halts runaway automation |
| **Tamper-Evident Audit Chain** | Every SOAR decision | Appends `SHA-256(fields + prev_hash)` to `audit.jsonl`; verified via `eidolon verify-audit` |

---

## Detection Rules Catalog (11 Rules)

| Rule ID | Sector | Detection | MITRE ATT&CK | Compliance / OWASP | Automated Action | Runbook |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| [`API-AUTH-001`](rules/appsec/bola_enumeration.yaml) | Core | BOLA / Object ID Enumeration | `T1087` | `API1:2023` | `revoke_user_sessions` | [SOP](docs/runbooks/api-auth-001.md) |
| [`API-AUTH-002`](rules/appsec/jwt_session_anomaly.yaml) | Core | JWT Session Anomaly / Token Replay | `T1550.001` | `API2:2023` | `revoke_jwt_token` | [SOP](docs/runbooks/api-auth-001.md) |
| [`INFRA-SSH-001`](rules/infra/ssh_bruteforce_success.yaml) | Core | SSH Brute Force Followed by Success | `T1110` | `A07:2021` | `block_source_ip` | [SOP](docs/runbooks/api-auth-001.md) |
| [`AI-AGENT-002`](rules/ai_runtime/agent_excessive_tool_calls.yaml) | Core | Agent Excessive High-Risk Tool Calls | `T1059` | `LLM06:2025` | `suspend_agent_session` *(HITL)* | [SOP](docs/runbooks/ai-agent-002.md) |
| [`AI-LLM-003`](rules/ai_runtime/llm_token_drain.yaml) | Core | LLM Denial of Wallet / Token Drain | `T1499` | `LLM10:2025` | `throttle_llm_user_quota` | [SOP](docs/runbooks/ai-agent-002.md) |
| [`FIN-VEL-001`](rules/fintech/tx_velocity_drain.yaml) | Fintech | Outbound Transfer Velocity Drain (≥ Rp 500M / 5m) | `T1078` | `PCI-DSS 10.2`, `OJK-POJK11`, `API4:2023` | `trip_circuit_breaker` | [SOP](docs/runbooks/fin-vel-001.md) |
| [`FIN-TPRM-002`](rules/fintech/vendor_webhook_replay.yaml) | Fintech | Third-Party Vendor Webhook Replay | `T1199` | `PCI-DSS 10.2`, `OJK-POJK11`, `API2:2023` | `revoke_vendor_api_key` *(HITL)* | [SOP](docs/runbooks/fin-vel-001.md) |
| [`HLTH-PHI-001`](rules/healthcare/phi_bulk_ehr_enumeration.yaml) | Healthcare | Bulk PHI / EHR Enumeration (≥ 25 MRNs / 5m) | `T1530` | `HIPAA §164.312(b)`, `UU-PDP` | `suspend_ehr_session` *(ER/ICU→HITL)* | [SOP](docs/runbooks/hlth-phi-001.md) |
| [`HLTH-PRIV-002`](rules/healthcare/off_hours_clinical_export.yaml) | Healthcare | Off-Hours Bulk Clinical Export (WIB 20:00–07:00) | `T1048` | `HIPAA §164.308(a)(1)(ii)(D)`, `UU-PDP` | `quarantine_export_token` *(HITL)* | [SOP](docs/runbooks/hlth-phi-001.md) |
| [`GOV-PII-002`](rules/government/citizen_nik_bulk_lookup.yaml) | Government | Citizen NIK Bulk Lookup (≥ 30 NIKs / 3m) | `T1087` | `NIST SP 800-53 AU-6`, `BSSN-SPBE`, `UU-PDP` | `revoke_agency_token` | [SOP](docs/runbooks/gov-infra-001.md) |
| [`GOV-INFRA-001`](rules/government/cms_webshell_upload_precursor.yaml) | Government | CMS Webshell Upload Precursor | `T1505.003` | `NIST SP 800-53 SI-4`, `BSSN-SPBE` | `revoke_admin_session_and_lock_write` | [SOP](docs/runbooks/gov-infra-001.md) |

<details>
<summary><strong>Preview a Declarative YAML Rule (<code>rules/fintech/tx_velocity_drain.yaml</code>)</strong></summary>

```yaml
id: FIN-VEL-001
title: Fintech Outbound Transfer Velocity Drain
severity: critical
frameworks:
  mitre_attack: [T1078]
  owasp: [API4:2023]
  compliance: [PCI-DSS 10.2, OJK-POJK11]
log_source: http.access
detection:
  filters:
    - { field: sector, op: eq, value: fintech }
    - { field: http_method, op: eq, value: POST }
    - { field: route_template, op: eq, value: /api/v1/transfers/{id} }
    - { field: status_code, op: in, value: [200, 202] }
    - { field: amount_idr, op: gt, value: 0 }
  aggregation:
    group_by: [user_id, src_ip]
    window_minutes: 5
    metric: sum(amount_idr)
    threshold: 500000000
response:
  automated_action: trip_circuit_breaker
  target_field: user_id
  require_human_approval: false
```

</details>

---

## Verification & Benchmarks

Run the full local CI verification suite:

```bash
ruff check .
pytest -v
eidolon validate
eidolon benchmark --events 100000
```

### Benchmark Results (`eidolon benchmark --events 100000`)

Measured locally on Python 3.13 with DuckDB in-memory correlation (`seed=42`, 11 YAML rules across Core + Fintech + Healthcare + Government, **11 alerts fired**, **0 coverage gaps**, **0 false positives**):

| Pipeline Stage | Duration | Throughput |
| :--- | ---: | ---: |
| Parse & ECS Normalize | 2.455 s | 40,740 events/sec |
| Coverage Monitor | 0.258 s | 387,946 events/sec |
| Context Enrichment | 0.377 s | 265,077 events/sec |
| DuckDB Rule Evaluation (11 rules) | 3,876.4 ms | 25,797 events/sec |
| **End-to-End Pipeline** | **6.966 s** | **14,355 events/sec** |

<details>
<summary><strong>Sample Output: <code>eidolon validate</code></strong></summary>

```text
       Eidolon Purple-Team Validation Gate
┏━━━━━━━━━━━━━━━━━━━━━━━━━━━━┳━━━━━━━━━━━━━━━━━━┓
┃ Metric                     ┃            Value ┃
┡━━━━━━━━━━━━━━━━━━━━━━━━━━━━╇━━━━━━━━━━━━━━━━━━┩
│ Events Evaluated           │            5,000 │
│ True Positives             │               11 │
│ False Positives            │                0 │
│ False Negatives            │                0 │
│ Alert Precision            │           1.0000 │
│ Recall                     │           1.0000 │
│ False Positive Rate (FPR)  │         0.000000 │
│ MTTD (Correlation Latency) │        532.78 ms │
│ Throughput                 │ 7,620 events/sec │
└────────────────────────────┴──────────────────┘
VALIDATION PASSED: 100% Recall and 0 False Positives.
```

</details>

<details>
<summary><strong>Repository Structure</strong></summary>

```text
eidolon/
├── .github/workflows/ci.yml        # Ruff lint + Pytest + eidolon validate CI gate
├── docs/
│   ├── architecture.md             # Architecture, threat model & tradeoffs
│   └── runbooks/                   # Incident response SOPs (Core + Fintech + Health + Gov)
├── rules/
│   ├── appsec/                     # API-AUTH-001, API-AUTH-002
│   ├── infra/                      # INFRA-SSH-001
│   ├── ai_runtime/                 # AI-AGENT-002, AI-LLM-003
│   ├── fintech/                    # FIN-VEL-001, FIN-TPRM-002
│   ├── healthcare/                 # HLTH-PHI-001, HLTH-PRIV-002
│   └── government/                 # GOV-PII-002, GOV-INFRA-001
├── src/eidolon/
│   ├── cli.py                      # Typer CLI (simulate, run, validate, verify-audit, benchmark)
│   ├── models/                     # ECS, Rule, Alert & AuditRecord Pydantic v2 schemas
│   ├── parsers/                    # API Gateway, Linux SSH syslog, LLM Gateway parsers
│   ├── enrichment/                 # ContextEnricher & CoverageMonitor
│   ├── engine/                     # DuckDB time-bucket SQL correlator
│   ├── soar/                       # Sector SafeguardPolicy & SHA-256 hash-chained responder
│   ├── ai_triage/                  # Deterministic + optional OpenAI-compatible summarizer
│   └── metrics/                    # Precision, Recall, FPR, Throughput, MTTD & MTTR
├── validation/
│   ├── attack_simulator.py         # Multi-sector benign + attack campaign generator
│   ├── eval_ai_triage.py           # Offline triage evaluation harness
│   └── test_detections.py          # 18-test Pytest suite
├── LICENSE                         # MIT License
└── pyproject.toml
```

</details>

---

## License

Distributed under the **MIT License**. See [LICENSE](LICENSE) for details.
