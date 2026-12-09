"""Telemetry enrichment and coverage monitoring."""

from eidolon.enrichment.context import ContextEnricher, boost_severity
from eidolon.enrichment.coverage_monitor import CoverageMonitor

__all__ = ["ContextEnricher", "CoverageMonitor", "boost_severity"]

