"""Guardrailed SOAR safeguards and tamper-evident responder."""

from eidolon.soar.responder import (
    AuditVerificationResult,
    SoarResponder,
    compute_record_hash,
    verify_audit_chain,
)
from eidolon.soar.safeguards import SafeguardDecision, SafeguardPolicy

__all__ = [
    "AuditVerificationResult",
    "SafeguardDecision",
    "SafeguardPolicy",
    "SoarResponder",
    "compute_record_hash",
    "verify_audit_chain",
]

