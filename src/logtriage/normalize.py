"""Load JSON event exports and map them to a small canonical schema."""

from __future__ import annotations

import json
import re
from datetime import datetime, timezone
from pathlib import Path
from typing import Any


class LogTriageError(ValueError):
    """Raised when an input file or JSON export cannot be processed."""


_TIMESTAMP_RE = re.compile(
    r"^(\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2})(?:\.(\d+))?(Z|[+-]\d{2}:?\d{2})?$"
)


def normalize_timestamp(value: Any) -> str | None:
    """Normalize ISO-8601 timestamps to UTC with milliseconds; keep unknown text."""

    if value is None:
        return None
    text = str(value).strip()
    if not text:
        return None
    match = _TIMESTAMP_RE.match(text)
    if not match:
        return text
    base = match.group(1).replace(" ", "T")
    raw_fraction = match.group(2)
    fraction = raw_fraction.ljust(6, "0")[:6] if raw_fraction else ""
    suffix = match.group(3) or "+00:00"
    if suffix == "Z":
        suffix = "+00:00"
    elif re.fullmatch(r"[+-]\d{4}", suffix):
        suffix = suffix[:3] + ":" + suffix[3:]
    candidate = base + (f".{fraction}" if fraction else "") + suffix
    try:
        parsed = datetime.fromisoformat(candidate)
    except ValueError:
        return text
    parsed = parsed.astimezone(timezone.utc)
    return parsed.strftime("%Y-%m-%dT%H:%M:%S.") + f"{parsed.microsecond // 1000:03d}Z"


def _unwrap(value: Any) -> Any:
    if isinstance(value, dict):
        for key in (
            "#text",
            "@SystemTime",
            "SystemTime",
            "@TimeCreated",
            "TimeCreated",
            "@Value",
            "Value",
        ):
            if key in value:
                return value[key]
        return None
    return value


def _event_data(inner: dict[str, Any]) -> dict[str, Any]:
    data = inner.get("EventData")
    if isinstance(data, dict):
        return data
    if isinstance(data, list):
        result: dict[str, Any] = {}
        for item in data:
            if not isinstance(item, dict):
                continue
            name = item.get("@Name", item.get("Name", item.get("name")))
            if isinstance(name, str):
                result[name] = item.get("@Value", item.get("#text", item.get("Value")))
        return result
    return {}


def _event_id(value: Any) -> int | str | None:
    value = _unwrap(value)
    if value is None:
        return None
    if isinstance(value, bool):
        return None
    if isinstance(value, int):
        return value
    if isinstance(value, float) and value.is_integer():
        return int(value)
    text = str(value).strip()
    if not text:
        return None
    if text.isdigit():
        return int(text)
    return text


def _as_text(value: Any) -> str | None:
    value = _unwrap(value)
    if value is None:
        return None
    text = str(value).strip()
    return text or None


def _port(value: Any) -> int | str | None:
    value = _unwrap(value)
    if value is None:
        return None
    if isinstance(value, bool):
        return None
    if isinstance(value, int):
        return value
    if isinstance(value, float) and value.is_integer():
        return int(value)
    text = str(value).strip()
    if not text:
        return None
    return int(text) if text.isdigit() else text


def normalize_event(raw: dict[str, Any], index: int = 0) -> dict[str, Any]:
    """Map one Sysmon/Windows-style JSON event to the canonical schema."""

    if not isinstance(raw, dict):
        raise LogTriageError(f"event {index} is not a JSON object")
    nested = raw.get("Event")
    inner = nested if isinstance(nested, dict) else raw
    system_value = inner.get("System")
    system: dict[str, Any] = system_value if isinstance(system_value, dict) else {}
    data = _event_data(inner)
    lookup: dict[str, Any] = {}
    for source in (inner, system, data):
        for key, value in source.items():
            if isinstance(key, str):
                lookup[key.lower()] = value

    def pick(*names: str) -> Any:
        for name in names:
            if name in lookup:
                value = _unwrap(lookup[name])
                if value is not None and value != "":
                    return value
        return None

    return {
        "index": index,
        "timestamp": normalize_timestamp(
            pick("utctime", "timecreated", "systemtime", "timestamp", "@timestamp")
        ),
        "host": _as_text(pick("computer", "hostname", "host", "workstationname")),
        "event_id": _event_id(pick("eventid", "event_id")),
        "event_name": _as_text(pick("eventname", "description")),
        "user": _as_text(pick("user", "targetusername", "subjectusername", "username")),
        "image": _as_text(pick("image", "newprocessname", "processname", "processimage")),
        "parent_image": _as_text(pick("parentimage", "parentprocessname", "parentimagepath")),
        "command_line": _as_text(pick("commandline", "processcommandline", "cmdline")),
        "source_ip": _as_text(pick("sourceip", "ipaddress", "sourceaddress", "clientip")),
        "destination_ip": _as_text(pick("destinationip", "destip", "destinationaddress")),
        "destination_port": _port(pick("destinationport", "destport")),
        "target_image": _as_text(pick("targetimage", "targetprocessname")),
        "source_image": _as_text(pick("sourceimage", "sourceprocessname")),
        "granted_access": _as_text(pick("grantedaccess")),
        "target_object": _as_text(pick("targetobject", "objectname", "regkey")),
        "target_filename": _as_text(pick("targetfilename", "filename")),
        "service_name": _as_text(pick("servicename", "service")),
        "service_image_path": _as_text(pick("imagepath", "serviceimagepath", "binarypath")),
        "hashes": _as_text(pick("hashes", "hash")),
    }


def parse_export(text: str) -> list[dict[str, Any]]:
    """Parse JSON text containing a list, an Events wrapper, or one event."""

    try:
        document = json.loads(text)
    except json.JSONDecodeError as exc:
        raise LogTriageError(f"invalid JSON: {exc}") from exc
    if isinstance(document, list):
        raw_events = document
    elif isinstance(document, dict):
        if "Events" in document:
            raw_events = document["Events"]
            if not isinstance(raw_events, list):
                raise LogTriageError("'Events' must be a JSON array")
        elif any(key in document for key in ("Event", "EventID", "event_id", "System")):
            raw_events = [document]
        else:
            raise LogTriageError(
                "JSON must be an array, an object with an Events array, or one event"
            )
    else:
        raise LogTriageError("JSON must be an array, an object with an Events array, or one event")
    return [normalize_event(item, index) for index, item in enumerate(raw_events)]


def load_export(path: str | Path) -> list[dict[str, Any]]:
    """Read and normalize one JSON export file."""

    try:
        text = Path(path).read_text(encoding="utf-8")
    except OSError as exc:
        raise LogTriageError(f"cannot read {path}: {exc}") from exc
    return parse_export(text)
