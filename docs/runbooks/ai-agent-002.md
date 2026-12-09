# Runbook: AI-AGENT-002 — Autonomous Agent Excessive High-Risk Tool Calls

- **Rule ID:** `AI-AGENT-002`
- **Frameworks:** MITRE ATT&CK `T1059`, OWASP `LLM06:2025` (Excessive Agency)
- **Automated Action:** `suspend_agent_session` (Human approval: `true`)

## 1. Triage Checklist

1. Identify the `agent_id`, `session_id`, and `sample_tools` from the alert evidence.
2. Review the agent's prompt transcript and retrieved RAG/external documents for indirect prompt injection payloads.
3. Determine whether the high-risk/critical tools (`shell_exec`, `db_write`, `iam_modify`, `secret_read`) executed mutations or were denied by downstream IAM policies.
4. Correlate with `AI-LLM-003` alerts to check for runaway token consumption or recursive loops.

## 2. Containment & Eradication

1. Approve the queued `suspend_agent_session` action (HITL gate) to halt further tool invocations.
2. Revoke short-lived credentials or scoped OAuth tokens issued to `agent_id`.
3. Roll back unauthorized state changes in target databases, IAM roles, or infrastructure.

## 3. Recovery & Post-Incident

1. Tighten tool-call allowlists and enforce per-session rate caps for `high` and `critical` risk tiers.
2. Add the triggering prompt injection pattern to the offline evaluation suite (`validation/eval_ai_triage.py`).

