"""Asset criticality, CIDR classification, and local IOC lookup enrichment."""

from __future__ import annotations

import ipaddress
from collections.abc import Iterable
from datetime import datetime, timedelta, timezone

from eidolon.models.ecs import AssetTier, NormalizedEvent
from eidolon.models.rule import Severity

WIB_TZ = timezone(timedelta(hours=7))

COMPLIANCE_TAG_MAP: dict[tuple[str, str], tuple[str, ...]] = {
    ("fintech", "pci"): ("PCI-DSS", "OJK-POJK11"),
    ("healthcare", "phi"): ("HIPAA-164.312", "UU-PDP"),
    ("government", "pii_nik"): ("BSSN-SPBE", "NIST-800-53", "UU-PDP"),
}

_SEVERITY_ORDER: tuple[Severity, ...] = ("low", "medium", "high", "critical")

DEFAULT_CRITICAL_HOSTS: frozenset[str] = frozenset(
    {
        "prod-bastion-01",
        "prod-db-01",
        "prod-auth-01",
        "prod-api-gw-01",
        "prod-llm-gw-01",
    }
)

DEFAULT_CRITICAL_ROUTE_PREFIXES: tuple[str, ...] = (
    "/api/v1/invoices",
    "/api/v1/billing",
    "/api/v1/admin",
    "/api/v1/secrets",
    "/api/v1/payments",
    "/api/v1/transfers",
    "/api/v1/patients",
    "/api/v1/citizen",
    "/admin/media",
    "/wp-admin",
)

DEFAULT_CRITICAL_AGENTS: frozenset[str] = frozenset(
    {
        "agent-prod-ops",
        "agent-finops-01",
        "agent-deploy-bot",
    }
)

DEFAULT_MALICIOUS_IPS: frozenset[str] = frozenset(
    {
        "185.220.101.4",
        "185.220.101.42",
        "45.155.205.99",
        "91.240.118.172",
        "198.51.100.66",
        "203.0.113.77",
    }
)

DEFAULT_MALICIOUS_ACTORS: frozenset[str] = frozenset(
    {
        "usr_threat_actor",
        "agent-compromised-99",
    }
)


def boost_severity(
    base_severity: Severity,
    *,
    asset_tier: AssetTier,
    ioc_match: bool,
) -> tuple[Severity, bool]:
    """Elevate severity by one tier when an alert touches a critical asset or known IOC."""
    if asset_tier != "critical" and not ioc_match:
        return base_severity, False
    idx = _SEVERITY_ORDER.index(base_severity)
    boosted = _SEVERITY_ORDER[min(idx + 1, len(_SEVERITY_ORDER) - 1)]
    return boosted, boosted != base_severity


def is_off_hours_wib(ts: datetime) -> bool:
    """Return True if timestamp falls outside 07:00-20:00 WIB (UTC+7)."""
    wib_hour = ts.astimezone(WIB_TZ).hour
    return wib_hour < 7 or wib_hour >= 20


def derive_compliance_tags(
    sector: str | None,
    record_classification: str | None,
) -> list[str]:
    if not sector or not record_classification:
        return []
    return list(COMPLIANCE_TAG_MAP.get((sector, record_classification), ()))


def is_internal_ip(ip_str: str | None) -> bool:
    """Return True if the IP belongs to a private, loopback, or link-local range."""
    if not ip_str:
        return False
    try:
        addr = ipaddress.ip_address(ip_str)
    except ValueError:
        return False
    return bool(addr.is_private or addr.is_loopback or addr.is_link_local)


class ContextEnricher:
    """Enriches normalized telemetry events with asset criticality, CIDR, and IOC context."""

    def __init__(
        self,
        *,
        critical_hosts: frozenset[str] = DEFAULT_CRITICAL_HOSTS,
        critical_route_prefixes: tuple[str, ...] = DEFAULT_CRITICAL_ROUTE_PREFIXES,
        critical_agents: frozenset[str] = DEFAULT_CRITICAL_AGENTS,
        malicious_ips: frozenset[str] = DEFAULT_MALICIOUS_IPS,
        malicious_actors: frozenset[str] = DEFAULT_MALICIOUS_ACTORS,
    ) -> None:
        self._critical_hosts = critical_hosts
        self._critical_route_prefixes = critical_route_prefixes
        self._critical_agents = critical_agents
        self._malicious_ips = malicious_ips
        self._malicious_actors = malicious_actors
        self._ip_cache: dict[str, bool] = {}

    def _check_internal(self, ip_str: str | None) -> bool:
        if not ip_str:
            return False
        cached = self._ip_cache.get(ip_str)
        if cached is None:
            cached = is_internal_ip(ip_str)
            self._ip_cache[ip_str] = cached
        return cached

    def _classify_asset_tier(self, event: NormalizedEvent) -> AssetTier:
        if event.host_name and event.host_name in self._critical_hosts:
            return "critical"
        if event.route_template and event.route_template.startswith(self._critical_route_prefixes):
            return "critical"
        if event.agent_id and event.agent_id in self._critical_agents:
            return "critical"
        return "standard"

    def _check_ioc(self, event: NormalizedEvent) -> bool:
        if event.src_ip and event.src_ip in self._malicious_ips:
            return True
        if event.user_id and event.user_id in self._malicious_actors:
            return True
        return bool(event.agent_id and event.agent_id in self._malicious_actors)

    def enrich_event(self, event: NormalizedEvent) -> NormalizedEvent:
        event.is_internal_ip = self._check_internal(event.src_ip)
        event.asset_tier = self._classify_asset_tier(event)
        event.ioc_match = self._check_ioc(event)
        event.is_off_hours = is_off_hours_wib(event.timestamp)
        event.compliance_tags = derive_compliance_tags(
            event.sector,
            event.record_classification,
        )
        return event

    def enrich_batch(self, events: Iterable[NormalizedEvent]) -> list[NormalizedEvent]:
        return [self.enrich_event(event) for event in events]
