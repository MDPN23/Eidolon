"""Deterministic template and optional OpenAI-compatible LLM alert enricher."""

from __future__ import annotations

import json
import os
import urllib.error
import urllib.request
from typing import Literal

from pydantic import BaseModel, Field

from eidolon.models.alert import Alert


class TriageBrief(BaseModel):
    """Structured triage output enforced for both deterministic and LLM modes."""

    attack_hypothesis: str
    mitre_technique: str
    confidence: float = Field(ge=0.0, le=1.0)
    containment_steps: list[str] = Field(min_length=1)
    mode: Literal["deterministic", "ai"] = "deterministic"
    markdown: str = ""


_RULE_CONTAINMENT_STEPS: dict[str, list[str]] = {
    "API-AUTH-001": [
        "Revoke active session tokens for the offending user_id.",
        "Audit object-level authorization checks on the enumerated route_template.",
        "Review accessed resource_ids to determine PII or billing data exposure.",
    ],
    "API-AUTH-002": [
        "Blocklist the compromised JWT jti across all API gateways.",
        "Force re-authentication and MFA step-up for the token owner.",
        "Investigate source IPs and User-Agents for session hijacking or XSS.",
    ],
    "INFRA-SSH-001": [
        "Block the attacking source IP at the perimeter firewall.",
        "Terminate active SSH sessions for the compromised account.",
        "Rotate SSH keys/passwords and inspect host persistence mechanisms.",
    ],
    "AI-AGENT-002": [
        "Suspend the offending autonomous agent session pending analyst review.",
        "Inspect recent tool-call arguments and retrieved context for prompt injection.",
        "Verify downstream side effects of high-risk or critical tool invocations.",
    ],
    "AI-LLM-003": [
        "Apply an emergency token quota throttle to the user principal.",
        "Inspect request payloads for automated scraping or recursive prompt loops.",
        "Rotate the user's API key if credential leakage is suspected.",
    ],
    "FIN-VEL-001": [
        "Trip the outbound settlement circuit breaker for the offending client/user queue.",
        "Verify core clearing channels remain unaffected and reconcile pending transfers.",
        "Notify fraud operations and initiate OJK POJK 11 / PCI-DSS incident logging.",
    ],
    "FIN-TPRM-002": [
        "Suspend or rotate the replaying partner_vendor API key after human verification.",
        "Inspect webhook idempotency keys and deduplicate replayed settlement callbacks.",
        "Contact the third-party vendor SOC to check for credential compromise.",
    ],
    "HLTH-PHI-001": [
        "Suspend the offending EHR session (or route to clinical approval if ICU/ER).",
        "Audit enumerated patient MRNs for HIPAA 164.312(b) and UU-PDP breach scope.",
        "Force credential reset and review workstation access logs.",
    ],
    "HLTH-PRIV-002": [
        "Quarantine the off-hours export token pending clinical supervisor approval.",
        "Inspect exported clinical bundles and destination endpoints for exfiltration.",
        "Confirm whether the clinician was scheduled on an authorized night shift.",
    ],
    "GOV-PII-002": [
        "Revoke the offending agency API token and throttle source IP.",
        "Quantify accessed citizen NIK records for UU-PDP and BSSN-SPBE reporting.",
        "Verify interagency mutual-TLS certificates and credential hygiene.",
    ],
    "GOV-INFRA-001": [
        "Revoke the compromised CMS admin session and enforce write-lock on admin paths.",
        "Keep public read-only portal endpoints online while quarantining uploaded files.",
        "Scan webroot for dropped webshells (.php/.jsp/.aspx/.sh) and persistence.",
    ],
}


def _render_markdown(alert: Alert, brief: TriageBrief) -> str:
    steps = "\n".join(f"{idx}. {step}" for idx, step in enumerate(brief.containment_steps, start=1))
    boost_note = " (boosted)" if alert.severity_boosted else ""
    runbook_line = f"- **Runbook:** `{alert.runbook}`\n" if alert.runbook else ""
    return (
        f"### Incident Brief: {alert.rule_title} (`{alert.alert_id}`)\n"
        f"- **Severity:** {alert.severity.upper()}{boost_note} | "
        f"**MITRE:** `{brief.mitre_technique}` | "
        f"**Confidence:** {brief.confidence:.0%} ({brief.mode})\n"
        f"- **Target:** `{alert.target_field}={alert.target}` | "
        f"**Metric:** `{alert.metric_name}={alert.metric_value:g}` "
        f"(threshold `{alert.threshold:g}`, {alert.event_count} events)\n"
        f"- **Window:** `{alert.window_start.isoformat()}` -> `{alert.window_end.isoformat()}`\n"
        f"{runbook_line}"
        f"\n**Attack Hypothesis:** {brief.attack_hypothesis}\n\n"
        f"**Containment Steps:**\n{steps}\n"
    )


class AlertSummarizer:
    """Generates deterministic incident briefs with optional OpenAI-compatible AI enrichment."""

    def __init__(
        self,
        *,
        use_ai: bool = False,
        base_url: str | None = None,
        api_key: str | None = None,
        model: str | None = None,
        timeout_seconds: float = 15.0,
    ) -> None:
        self.use_ai = use_ai
        self.base_url = (base_url or os.getenv("EIDOLON_LLM_BASE_URL", "")).rstrip("/")
        self.api_key = api_key or os.getenv("EIDOLON_LLM_API_KEY", "")
        self.model = model or os.getenv("EIDOLON_LLM_MODEL", "gpt-4o-mini")
        self.timeout_seconds = timeout_seconds

    def summarize(self, alert: Alert) -> TriageBrief:
        if self.use_ai and self.base_url and self.api_key:
            ai_result = self._call_llm(alert)
            if ai_result is not None:
                return ai_result
        return self._deterministic_brief(alert)

    def _deterministic_brief(self, alert: Alert) -> TriageBrief:
        mitre = alert.mitre_attack[0] if alert.mitre_attack else "UNMAPPED"
        confidence = 0.85
        if alert.ioc_match:
            confidence = min(0.98, confidence + 0.1)
        if alert.asset_tier == "critical":
            confidence = min(0.98, confidence + 0.05)

        hypothesis = (
            f"Rule {alert.rule_id} ({alert.rule_title}) triggered on {alert.log_source} "
            f"for {alert.target_field}='{alert.target}' with {alert.metric_name}="
            f"{alert.metric_value:g} (threshold {alert.threshold:g}) across "
            f"{alert.event_count} events."
        )
        if alert.ioc_match:
            hypothesis += " Correlated with a known malicious IOC."
        if alert.asset_tier == "critical":
            hypothesis += " Targets a critical-tier asset."

        steps = list(
            _RULE_CONTAINMENT_STEPS.get(
                alert.rule_id,
                [alert.recommended_action],
            )
        )
        brief = TriageBrief(
            attack_hypothesis=hypothesis,
            mitre_technique=mitre,
            confidence=round(confidence, 2),
            containment_steps=steps,
            mode="deterministic",
        )
        brief.markdown = _render_markdown(alert, brief)
        return brief

    def _call_llm(self, alert: Alert) -> TriageBrief | None:
        endpoint = f"{self.base_url}/chat/completions"
        system_prompt = (
            "You are a SOC triage analyst. Return strictly valid JSON with keys: "
            "attack_hypothesis (string), mitre_technique (string), "
            "confidence (float 0..1), containment_steps (list of strings). "
            "Base every claim strictly on the supplied alert evidence."
        )
        user_payload = json.dumps(
            {
                "rule_id": alert.rule_id,
                "rule_title": alert.rule_title,
                "severity": alert.severity,
                "mitre_attack": alert.mitre_attack,
                "owasp": alert.owasp,
                "target": alert.target,
                "target_field": alert.target_field,
                "metric_name": alert.metric_name,
                "metric_value": alert.metric_value,
                "threshold": alert.threshold,
                "event_count": alert.event_count,
                "asset_tier": alert.asset_tier,
                "ioc_match": alert.ioc_match,
                "evidence": alert.evidence,
                "recommended_action": alert.recommended_action,
            }
        )
        body = json.dumps(
            {
                "model": self.model,
                "temperature": 0.0,
                "response_format": {"type": "json_object"},
                "messages": [
                    {"role": "system", "content": system_prompt},
                    {"role": "user", "content": user_payload},
                ],
            }
        ).encode("utf-8")

        req = urllib.request.Request(
            endpoint,
            data=body,
            headers={
                "Content-Type": "application/json",
                "Authorization": f"Bearer {self.api_key}",
            },
            method="POST",
        )
        try:
            with urllib.request.urlopen(req, timeout=self.timeout_seconds) as resp:
                raw_resp = json.loads(resp.read().decode("utf-8"))
            content = raw_resp["choices"][0]["message"]["content"]
            parsed = json.loads(content)
            brief = TriageBrief(
                attack_hypothesis=str(parsed["attack_hypothesis"]),
                mitre_technique=str(parsed["mitre_technique"]),
                confidence=float(parsed["confidence"]),
                containment_steps=[str(s) for s in parsed["containment_steps"]],
                mode="ai",
            )
            brief.markdown = _render_markdown(alert, brief)
            return brief
        except (urllib.error.URLError, KeyError, ValueError, TypeError, json.JSONDecodeError):
            return None

