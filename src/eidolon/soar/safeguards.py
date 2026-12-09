"""SOAR safeguard policy: protected allowlists, circuit breaker, HITL gate, and dry-run."""

from __future__ import annotations

import ipaddress
from dataclasses import dataclass

from eidolon.models.alert import ActionStatus, Alert

DEFAULT_PROTECTED_NETWORKS: tuple[ipaddress.IPv4Network | ipaddress.IPv6Network, ...] = (
    ipaddress.ip_network("127.0.0.0/8"),
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("::1/128"),
)

DEFAULT_PROTECTED_PRINCIPALS: frozenset[str] = frozenset(
    {
        "admin",
        "root",
        "system",
        "svc_admin",
        "svc_system",
        "internal-gateway",
        "prod-api-gw-01",
        "prod-llm-gw-01",
        "core_clearing",
        "bi_fast_clearing",
        "rtgs_core",
    }
)

DEFAULT_PROTECTED_PREFIXES: tuple[str, ...] = (
    "admin",
    "system",
    "svc_internal_",
    "internal-gw",
)


@dataclass(frozen=True)
class SafeguardDecision:
    status: ActionStatus
    reason: str


class SafeguardPolicy:
    """Enforces containment guardrails before any automated response action is taken."""

    def __init__(
        self,
        *,
        max_actions_per_run: int = 10,
        dry_run: bool = False,
        protected_networks: tuple[
            ipaddress.IPv4Network | ipaddress.IPv6Network, ...
        ] = DEFAULT_PROTECTED_NETWORKS,
        protected_principals: frozenset[str] = DEFAULT_PROTECTED_PRINCIPALS,
        protected_prefixes: tuple[str, ...] = DEFAULT_PROTECTED_PREFIXES,
    ) -> None:
        self.max_actions_per_run = max_actions_per_run
        self.dry_run = dry_run
        self._protected_networks = protected_networks
        self._protected_principals = protected_principals
        self._protected_prefixes = protected_prefixes
        self._actions_taken = 0

    @property
    def actions_taken(self) -> int:
        return self._actions_taken

    def reset_run_counter(self) -> None:
        self._actions_taken = 0

    def is_protected_target(self, target: str) -> tuple[bool, str]:
        normalized = target.strip().lower()
        if normalized in self._protected_principals:
            return True, f"Target '{target}' is on the protected principal allowlist."

        for prefix in self._protected_prefixes:
            if normalized == prefix or normalized.startswith(f"{prefix}-") or normalized.startswith(
                f"{prefix}_"
            ):
                return True, f"Target '{target}' matches protected principal prefix '{prefix}'."

        try:
            addr = ipaddress.ip_address(target.strip())
        except ValueError:
            return False, ""

        for net in self._protected_networks:
            if addr.version == net.version and addr in net:
                return True, f"Target IP '{target}' belongs to protected CIDR '{net}'."

        return False, ""

    def evaluate(self, alert: Alert) -> SafeguardDecision:
        protected, protected_reason = self.is_protected_target(alert.target)
        if protected:
            return SafeguardDecision(status="blocked_by_safeguard", reason=protected_reason)

        if alert.sector == "healthcare" and alert.department_or_unit == "icu_er":
            return SafeguardDecision(
                status="pending_approval",
                reason=(
                    "Clinical safety guardrail: ER/ICU session downgraded to human approval "
                    "to prevent care disruption"
                ),
            )

        if alert.require_human_approval:
            return SafeguardDecision(
                status="pending_approval",
                reason=(
                    f"Rule '{alert.rule_id}' requires human-in-the-loop approval "
                    f"before executing '{alert.automated_action}'."
                ),
            )

        if self._actions_taken >= self.max_actions_per_run:
            return SafeguardDecision(
                status="circuit_breaker_tripped",
                reason=(
                    f"Per-run circuit breaker tripped: reached limit of "
                    f"{self.max_actions_per_run} automated actions."
                ),
            )

        self._actions_taken += 1
        if alert.rule_id == "FIN-VEL-001" and alert.automated_action == "trip_circuit_breaker":
            prefix = "Dry-run simulation: " if self.dry_run else ""
            return SafeguardDecision(
                status="dry_run" if self.dry_run else "executed",
                reason=(
                    f"{prefix}Fintech outbound settlement circuit breaker tripped for "
                    f"'{alert.target}' (core clearing remains allowlisted)."
                ),
            )

        if (
            alert.rule_id == "GOV-INFRA-001"
            and alert.automated_action == "revoke_admin_session_and_lock_write"
        ):
            prefix = "Dry-run simulation: " if self.dry_run else ""
            return SafeguardDecision(
                status="dry_run" if self.dry_run else "executed",
                reason=(
                    f"{prefix}Government portal admin session revoked and CMS write-lock "
                    f"enabled for '{alert.target}' (public read-only endpoints remain online)."
                ),
            )

        if self.dry_run:
            return SafeguardDecision(
                status="dry_run",
                reason=f"Dry-run simulation of '{alert.automated_action}' on '{alert.target}'.",
            )

        return SafeguardDecision(
            status="executed",
            reason=f"Executed '{alert.automated_action}' on '{alert.target}'.",
        )

