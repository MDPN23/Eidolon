"""Parser for Linux syslog / auth.log SSH authentication events."""

from __future__ import annotations

import re
from datetime import UTC, datetime
from typing import Any

from eidolon.models.ecs import NormalizedEvent
from eidolon.parsers.base import LogParser

_SSH_SYSLOG_RE = re.compile(
    r"^(?P<ts>(?:\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?)"
    r"|(?:[A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2}))\s+"
    r"(?P<host>\S+)\s+sshd(?:\[\d+\])?:\s+"
    r"(?P<verb>Failed|Accepted)\s+(?P<method>password|publickey)\s+for\s+"
    r"(?:invalid user\s+)?(?P<user>\S+)\s+from\s+(?P<ip>[0-9a-fA-F:.]+)"
)


def _parse_syslog_timestamp(raw_ts: str, default_year: int | None = None) -> datetime:
    if raw_ts[0].isdigit():
        return datetime.fromisoformat(raw_ts.replace("Z", "+00:00")).astimezone(UTC)
    year = default_year or datetime.now(tz=UTC).year
    normalized = " ".join(raw_ts.split())
    return datetime.strptime(f"{year} {normalized}", "%Y %b %d %H:%M:%S").replace(tzinfo=UTC)


class LinuxAuthParser(LogParser):
    """Parses OpenSSH syslog lines into ECS `system.auth` NormalizedEvents."""

    ecs_dataset = "system.auth"

    def __init__(self, default_year: int | None = None) -> None:
        self._default_year = default_year

    def can_parse(self, raw: str | dict[str, Any]) -> bool:
        if isinstance(raw, dict):
            return raw.get("ecs_dataset") == self.ecs_dataset and "raw_syslog" in raw
        return "sshd" in raw and ("Failed " in raw or "Accepted " in raw)

    def parse(self, raw: str | dict[str, Any]) -> NormalizedEvent | None:
        line = raw["raw_syslog"] if isinstance(raw, dict) else raw
        match = _SSH_SYSLOG_RE.match(line.strip())
        if not match:
            return None

        verb = match.group("verb")
        outcome = "success" if verb == "Accepted" else "failure"
        ts = _parse_syslog_timestamp(match.group("ts"), self._default_year)

        return NormalizedEvent(
            timestamp=ts,
            ecs_dataset="system.auth",
            event_action="ssh_login",
            event_outcome=outcome,
            src_ip=match.group("ip"),
            host_name=match.group("host"),
            user_name=match.group("user"),
        )

