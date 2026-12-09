# Eidolon Architecture

## 1. Design Philosophy

Eidolon is a deterministic **Detection-as-Code, Telemetry Coverage Monitor & Guardrailed SOAR Engine**. Its core design separates deterministic security telemetry processing from optional generative AI enrichment:

- **Deterministic Core:** Ingestion, ECS normalization, telemetry completeness monitoring, contextual enrichment, time-bucket SQL correlation (in-memory DuckDB), and guardrailed SOAR response execute 100% locally and deterministically with zero external database or API key dependencies.
- **Rules-as-Code:** Detection logic lives in version-controlled YAML files validated by Pydantic, mapped to **MITRE ATT&CK** and **OWASP Top 10 (API & LLM)**, and regression-tested in CI against purple-team campaigns.
- **Guardrailed Automation:** Every containment decision passes through allowlist, human-in-the-loop (HITL), circuit-breaker, and dry-run checks before writing to a tamper-evident **SHA-256 hash-chained JSONL audit log**.
- **Optional AI Enrichment:** An optional OpenAI-compatible summarizer (`--with-ai`) sits strictly at the tail of the pipeline to produce structured incident briefs from already-validated alerts, with automatic fallback to deterministic templates.

---

## 2. Data Flow

```text
Raw Logs (JSON HTTP / Linux syslog / AI Gateway JSON)
        │
        ▼
[1. Multi-Source Parsers] ──► NormalizedEvent (ECS-aligned Pydantic v2)
        │
        ├──► [2. Coverage Monitor] ──► CoverageGap warnings (<95% completeness)
        │
        ▼
[3. Context Enricher] ──► asset_tier (critical/standard), is_internal_ip, ioc_match
        │
        ▼
[4. DuckDB Correlation Engine] ◄── Declarative YAML Rules (rules/**/*.yaml)
        │   • Parameterized SQL + time_bucket(INTERVAL '<N> minutes', ts)
        │   • Sequence conditions & multi-metric HAVING clauses
        │   • Severity boosting for critical assets / IOC matches
        ▼
Validated Alerts
        │
        ├──► [5. Triage Summarizer] (Deterministic template or optional --with-ai)
        │
        ▼
[6. Guardrailed SOAR Responder]
        │   • Protected Allowlist (127.0.0.1, 10.0.0.0/8, admin/system)
        │   • HITL Gate (require_human_approval -> pending_approval)
        │   • Circuit Breaker (max_actions_per_run)
        │   • Dry-Run Simulation
        ▼
Tamper-Evident audit.jsonl (SHA-256 Hash Chain)
```

---

## 3. Threat Model & Safeguards

| Threat / Failure Mode | Mitigation in Eidolon |
| :--- | :--- |
| **Telemetry drift silently blinding detections** | `CoverageMonitor` enforces a 95% per-dataset field completeness gate before correlation. |
| **SQL injection via malformed YAML rules** | All column names and metric expressions are strictly allowlisted in Pydantic; all filter and threshold values are bound as DuckDB SQL parameters. |
| **Automated SOAR self-DoS / friendly fire** | `SafeguardPolicy` blocks loopback/RFC1918 `10.0.0.0/8` IPs and `admin`/`system` principals, caps blast radius via `max_actions_per_run`, and queues high-impact actions for human approval. |
| **Post-incident audit log tampering** | Every SOAR decision is chained via `SHA-256(fields + prev_hash)` and verified with `eidolon verify-audit`. |
| **LLM hallucination or outage in triage** | AI enrichment never gates detection or containment, enforces strict JSON schema validation, and falls back to deterministic briefs on any error. |

---

## 4. Key Tradeoffs

- **In-memory DuckDB vs. streaming daemon:** Columnar in-memory DuckDB ingestion (`UNNEST` batch loading) delivers tens of thousands of events/sec with zero operational overhead, ideal for micro-batch pipelines, CI detection gates, and forensic replay.
- **Tumbling `time_bucket` windows:** Fixed time buckets provide deterministic, deduplicated alerting with predictable memory bounds; boundary-straddling attacks can be addressed in future releases via overlapping sliding windows.

