"""Base parser interface and multi-source log router."""

from __future__ import annotations

import json
from abc import ABC, abstractmethod
from collections.abc import Iterable, Iterator
from pathlib import Path
from typing import Any

from eidolon.models.ecs import NormalizedEvent


class LogParser(ABC):
    """Abstract base class for source-specific telemetry parsers."""

    ecs_dataset: str

    @abstractmethod
    def can_parse(self, raw: str | dict[str, Any]) -> bool:
        """Return True if this parser handles the given raw line or JSON object."""

    @abstractmethod
    def parse(self, raw: str | dict[str, Any]) -> NormalizedEvent | None:
        """Parse raw telemetry into a NormalizedEvent, or return None if unparseable."""


class MultiSourceParser:
    """Routes heterogeneous raw log lines to the appropriate ECS parser."""

    def __init__(self, parsers: list[LogParser] | None = None) -> None:
        if parsers is None:
            from eidolon.parsers.api_gateway import ApiGatewayParser
            from eidolon.parsers.linux_auth import LinuxAuthParser
            from eidolon.parsers.llm_gateway import LlmGatewayParser

            parsers = [
                LlmGatewayParser(),
                ApiGatewayParser(),
                LinuxAuthParser(),
            ]
        self._parsers = parsers

    def parse_line(self, line: str) -> NormalizedEvent | None:
        stripped = line.strip()
        if not stripped:
            return None

        payload: str | dict[str, Any] = stripped
        if stripped.startswith("{"):
            try:
                parsed_json = json.loads(stripped)
            except json.JSONDecodeError:
                return None
            if not isinstance(parsed_json, dict):
                return None
            if "raw_syslog" in parsed_json and isinstance(parsed_json["raw_syslog"], str):
                payload = parsed_json["raw_syslog"]
            else:
                payload = parsed_json

        for parser in self._parsers:
            if parser.can_parse(payload):
                return parser.parse(payload)
        return None

    def parse_lines(self, lines: Iterable[str]) -> Iterator[NormalizedEvent]:
        for line in lines:
            event = self.parse_line(line)
            if event is not None:
                yield event

    def parse_file(self, path: str | Path) -> list[NormalizedEvent]:
        with Path(path).open("r", encoding="utf-8") as handle:
            return list(self.parse_lines(handle))

