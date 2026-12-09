"""Parser for Caddy, Nginx, and JSON HTTP API gateway access logs."""

from __future__ import annotations

import json
import re
from datetime import UTC, datetime
from typing import Any
from urllib.parse import urlsplit

from eidolon.models.ecs import NormalizedEvent
from eidolon.parsers.base import LogParser

_UUID_RE = re.compile(
    r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$"
)
_NUMERIC_ID_RE = re.compile(r"^\d+$")
_PREFIXED_ID_RE = re.compile(r"^[a-zA-Z]{2,10}[_-][a-zA-Z0-9]{2,}$")
_HEX_ID_RE = re.compile(r"^[0-9a-fA-F]{12,}$")
_FILE_RESOURCE_RE = re.compile(
    r"^[a-zA-Z0-9._-]+\.(?:php|jsp|aspx|sh|csv|json|zip|pdf|xml)$",
    re.IGNORECASE,
)
_VALID_SECTORS: frozenset[str] = frozenset({"fintech", "healthcare", "government", "general"})
_VALID_CLASSIFICATIONS: frozenset[str] = frozenset({"pci", "phi", "pii_nik", "public"})


def normalize_url_path(raw_path: str) -> tuple[str, str | None]:
    """Normalize dynamic object IDs in a URL path to `{id}` and extract the last resource ID."""
    clean_path = urlsplit(raw_path).path or "/"
    if clean_path == "/":
        return "/", None

    segments = clean_path.split("/")
    normalized: list[str] = []
    resource_id: str | None = None

    for seg in segments:
        if not seg:
            normalized.append("")
            continue
        if (
            _NUMERIC_ID_RE.match(seg)
            or _UUID_RE.match(seg)
            or _PREFIXED_ID_RE.match(seg)
            or _HEX_ID_RE.match(seg)
            or _FILE_RESOURCE_RE.match(seg)
        ):
            normalized.append("{id}")
            resource_id = seg
        else:
            normalized.append(seg)

    return "/".join(normalized), resource_id


def _parse_timestamp(value: Any) -> datetime:
    if isinstance(value, (int, float)):
        return datetime.fromtimestamp(float(value), tz=UTC)
    if isinstance(value, str):
        return datetime.fromisoformat(value.replace("Z", "+00:00")).astimezone(UTC)
    return datetime.now(tz=UTC)


def _extract_header(headers: dict[str, Any], name: str) -> str | None:
    target = name.lower()
    for key, val in headers.items():
        if key.lower() == target:
            if isinstance(val, list) and val:
                return str(val[0])
            if val is not None:
                return str(val)
    return None


class ApiGatewayParser(LogParser):
    """Normalizes Caddy, Nginx, and middleware JSON HTTP access logs to ECS `http.access`."""

    ecs_dataset = "http.access"

    def can_parse(self, raw: str | dict[str, Any]) -> bool:
        obj = self._to_dict(raw)
        if obj is None:
            return False
        dataset = obj.get("ecs_dataset") or obj.get("dataset")
        if dataset == self.ecs_dataset:
            return True
        if dataset is not None and dataset != self.ecs_dataset:
            return False
        return (
            "http_method" in obj
            or "method" in obj
            or ("request" in obj and isinstance(obj["request"], dict))
        )

    def parse(self, raw: str | dict[str, Any]) -> NormalizedEvent | None:
        obj = self._to_dict(raw)
        if obj is None:
            return None

        req = obj.get("request") if isinstance(obj.get("request"), dict) else {}
        headers = req.get("headers") if isinstance(req.get("headers"), dict) else {}

        raw_path = (
            obj.get("url_path")
            or obj.get("path")
            or obj.get("uri")
            or req.get("uri")
            or "/"
        )
        route_template, resource_id = normalize_url_path(str(raw_path))
        if obj.get("route_template"):
            route_template = str(obj["route_template"])
        if obj.get("resource_id") is not None:
            resource_id = str(obj["resource_id"])

        raw_ip = (
            obj.get("src_ip")
            or obj.get("remote_ip")
            or obj.get("client_ip")
            or req.get("remote_ip")
            or req.get("client_ip")
        )
        src_ip = str(raw_ip).split(":")[0] if raw_ip else None

        user_agent = (
            obj.get("user_agent")
            or obj.get("http_user_agent")
            or _extract_header(headers, "User-Agent")
        )
        http_method = obj.get("http_method") or obj.get("method") or req.get("method")
        status_raw = obj.get("status_code") if "status_code" in obj else obj.get("status")
        status_code = int(status_raw) if status_raw is not None else None

        outcome: str | None = None
        if status_code is not None:
            outcome = "success" if 200 <= status_code < 400 else "failure"

        ts_raw = obj.get("timestamp") or obj.get("ts") or obj.get("time")
        user_id = obj.get("user_id")
        session_id = obj.get("session_id")
        jti = obj.get("jti") or obj.get("jwt_id") or session_id
        host_name = obj.get("host_name") or obj.get("host") or req.get("host")

        raw_sector = obj.get("sector")
        sector = (
            str(raw_sector).lower()
            if isinstance(raw_sector, str) and raw_sector.lower() in _VALID_SECTORS
            else "general"
        )
        amount_raw = obj.get("amount_idr")
        amount_idr = float(amount_raw) if amount_raw is not None else None
        client_type = str(obj["client_type"]) if obj.get("client_type") is not None else None
        raw_class = obj.get("record_classification")
        record_classification = (
            str(raw_class).lower()
            if isinstance(raw_class, str) and raw_class.lower() in _VALID_CLASSIFICATIONS
            else None
        )
        department_or_unit = (
            str(obj["department_or_unit"]) if obj.get("department_or_unit") is not None else None
        )

        return NormalizedEvent(
            timestamp=_parse_timestamp(ts_raw),
            ecs_dataset="http.access",
            event_action="http_request",
            event_outcome=outcome,  # type: ignore[arg-type]
            src_ip=src_ip,
            host_name=str(host_name) if host_name else None,
            user_id=str(user_id) if user_id is not None else None,
            session_id=str(session_id) if session_id is not None else None,
            jti=str(jti) if jti is not None else None,
            user_agent=str(user_agent) if user_agent is not None else None,
            http_method=str(http_method).upper() if http_method else None,
            url_path=urlsplit(str(raw_path)).path or "/",
            route_template=route_template,
            resource_id=resource_id,
            status_code=status_code,
            sector=sector,  # type: ignore[arg-type]
            amount_idr=amount_idr,
            client_type=client_type,
            record_classification=record_classification,  # type: ignore[arg-type]
            department_or_unit=department_or_unit,
        )

    @staticmethod
    def _to_dict(raw: str | dict[str, Any]) -> dict[str, Any] | None:
        if isinstance(raw, dict):
            return raw
        if isinstance(raw, str) and raw.startswith("{"):
            try:
                loaded = json.loads(raw)
                return loaded if isinstance(loaded, dict) else None
            except json.JSONDecodeError:
                return None
        return None

