"""Guardrailed SOAR action executor with SHA-256 hash-chained JSONL audit log."""

from __future__ import annotations

import hashlib
import json
from collections.abc import Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path

from eidolon.models.alert import Alert, AuditRecord
from eidolon.soar.safeguards import SafeguardPolicy

GENESIS_HASH = "GENESIS"


def compute_record_hash(
    *,
    timestamp: str,
    alert_id: str,
    rule_id: str,
    target: str,
    action: str,
    status: str,
    reason: str,
    prev_hash: str,
) -> str:
    payload = (
        f"{timestamp}|{alert_id}|{rule_id}|{target}|{action}|{status}|{reason}|{prev_hash}"
    )
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


@dataclass(frozen=True)
class AuditVerificationResult:
    valid: bool
    record_count: int
    errors: list[str] = field(default_factory=list)


def verify_audit_chain(audit_path: str | Path) -> AuditVerificationResult:
    """Verify cryptographic hash-chain integrity of an audit.jsonl file."""
    path = Path(audit_path)
    if not path.exists():
        return AuditVerificationResult(
            valid=False,
            record_count=0,
            errors=[f"Audit log file not found: {path}"],
        )

    errors: list[str] = []
    expected_prev = GENESIS_HASH
    count = 0

    with path.open("r", encoding="utf-8") as handle:
        for line_no, raw_line in enumerate(handle, start=1):
            stripped = raw_line.strip()
            if not stripped:
                continue
            count += 1
            try:
                data = json.loads(stripped)
                record = AuditRecord.model_validate(data)
            except Exception as exc:
                errors.append(f"Line {line_no}: malformed audit record ({exc})")
                continue

            if record.prev_hash != expected_prev:
                errors.append(
                    f"Line {line_no}: prev_hash mismatch "
                    f"(expected '{expected_prev}', got '{record.prev_hash}')."
                )

            expected_hash = compute_record_hash(
                timestamp=record.timestamp,
                alert_id=record.alert_id,
                rule_id=record.rule_id,
                target=record.target,
                action=record.action,
                status=record.status,
                reason=record.reason,
                prev_hash=record.prev_hash,
            )
            if record.record_hash != expected_hash:
                errors.append(
                    f"Line {line_no}: record_hash mismatch "
                    f"(expected '{expected_hash}', got '{record.record_hash}')."
                )

            expected_prev = record.record_hash

    return AuditVerificationResult(valid=len(errors) == 0, record_count=count, errors=errors)


class SoarResponder:
    """Evaluates alerts against SafeguardPolicy and appends hash-chained audit entries."""

    def __init__(
        self,
        *,
        policy: SafeguardPolicy | None = None,
        audit_path: str | Path | None = None,
    ) -> None:
        self.policy = policy or SafeguardPolicy()
        self.audit_path = Path(audit_path) if audit_path is not None else None
        self._last_hash = self._load_last_hash()

    def _load_last_hash(self) -> str:
        if self.audit_path is None or not self.audit_path.exists():
            return GENESIS_HASH
        last_line = ""
        with self.audit_path.open("r", encoding="utf-8") as handle:
            for line in handle:
                if line.strip():
                    last_line = line.strip()
        if not last_line:
            return GENESIS_HASH
        data = json.loads(last_line)
        return str(data["record_hash"])

    def respond_to_alert(self, alert: Alert) -> AuditRecord:
        decision = self.policy.evaluate(alert)
        timestamp = datetime.now(tz=UTC).isoformat()
        prev_hash = self._last_hash
        record_hash = compute_record_hash(
            timestamp=timestamp,
            alert_id=alert.alert_id,
            rule_id=alert.rule_id,
            target=alert.target,
            action=alert.automated_action,
            status=decision.status,
            reason=decision.reason,
            prev_hash=prev_hash,
        )
        record = AuditRecord(
            timestamp=timestamp,
            alert_id=alert.alert_id,
            rule_id=alert.rule_id,
            target=alert.target,
            action=alert.automated_action,
            status=decision.status,
            reason=decision.reason,
            prev_hash=prev_hash,
            record_hash=record_hash,
        )
        self._last_hash = record_hash

        if self.audit_path is not None:
            self.audit_path.parent.mkdir(parents=True, exist_ok=True)
            with self.audit_path.open("a", encoding="utf-8") as handle:
                handle.write(record.model_dump_json() + "\n")

        return record

    def respond_batch(self, alerts: Sequence[Alert]) -> list[AuditRecord]:
        return [self.respond_to_alert(alert) for alert in alerts]

