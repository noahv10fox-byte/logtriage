"""Suspicious-pattern detectors for normalized event exports."""

from __future__ import annotations

import re
from typing import Any

_POWERSHELL_HIGH = (
    ("encoded command", re.compile(r"(?:^|\s)-(?:enc|encodedcommand)\b")),
    ("Invoke-Expression", re.compile(r"\b(?:invoke-expression|iex)\b")),
    (
        "download or decode",
        re.compile(r"\b(?:frombase64string|downloadstring|downloadfile)\b"),
    ),
    ("hidden window", re.compile(r"(?:^|\s)-(?:w|windowstyle)\s+hidden\b")),
)

_POWERSHELL_MEDIUM = (
    ("no profile", re.compile(r"(?:^|\s)-(?:nop|noprofile)\b")),
    ("execution policy bypass", re.compile(r"\bexecutionpolicy\s+(?:bypass|unrestricted)\b")),
)

_LOLBIN_PATTERNS = (
    ("certutil cache/download", re.compile(r"\bcertutil(?:\.exe)?\b.*(?:-urlcache|-decode)")),
    ("bitsadmin transfer", re.compile(r"\bbitsadmin(?:\.exe)?\b.*\/transfer\b")),
    ("mshta remote payload", re.compile(r"\bmshta(?:\.exe)?\b.*https?://")),
    (
        "regsvr32 remote scriptlet",
        re.compile(r"\bregsvr32(?:\.exe)?\b.*\/i:https?://"),
    ),
    ("curl or wget download", re.compile(r"\b(?:curl|wget)(?:\.exe)?\b.*https?://")),
)

_EXECUTABLE_EXTENSIONS = (
    ".exe",
    ".dll",
    ".scr",
    ".bat",
    ".cmd",
    ".com",
    ".ps1",
    ".sh",
    ".vbs",
    ".js",
    ".hta",
    ".msi",
    ".pif",
)

_USER_WRITABLE_MARKERS = (
    "\\appdata\\local\\temp\\",
    "\\windows\\temp\\",
    "\\users\\public\\",
    "\\downloads\\",
)
_POSIX_WRITABLE_MARKERS = ("/tmp/", "/var/tmp/")

_FAILED_LOGON_EVENT = 4625
_SUCCESS_LOGON_EVENT = 4624
_FAILED_LOGON_THRESHOLD = 5
_PRIOR_FAILURES_FOR_SUCCESS = 3


def _severity_rank(severity: str) -> int:
    return {"high": 0, "medium": 1, "low": 2}.get(severity, 3)


def _base_name(path: Any) -> str:
    if not isinstance(path, str) or not path:
        return ""
    normalized = path.replace("/", "\\").rstrip("\\")
    return normalized.rsplit("\\", 1)[-1].lower()


def _lower(value: Any) -> str:
    return value.lower() if isinstance(value, str) else ""


def _finding(
    rule: str,
    severity: str,
    event: dict[str, Any],
    detail: str,
) -> dict[str, Any]:
    return {
        "rule": rule,
        "severity": severity,
        "event_index": event["index"],
        "event_id": event.get("event_id"),
        "host": event.get("host"),
        "timestamp": event.get("timestamp"),
        "detail": detail,
    }


def _powershell_findings(event: dict[str, Any]) -> list[dict[str, Any]]:
    command = _lower(event.get("command_line"))
    image = _base_name(event.get("image"))
    if (
        "powershell" not in command
        and "pwsh" not in command
        and image
        not in (
            "powershell.exe",
            "pwsh.exe",
            "pwsh",
        )
    ):
        return []
    high_hits: list[str] = []
    medium_hits: list[str] = []
    for label, pattern in _POWERSHELL_HIGH:
        if pattern.search(command):
            high_hits.append(label)
    for label, pattern in _POWERSHELL_MEDIUM:
        if pattern.search(command):
            medium_hits.append(label)
    if not high_hits and not medium_hits:
        return []
    severity = "high" if high_hits else "medium"
    labels = high_hits + medium_hits
    return [
        _finding(
            "suspicious_powershell",
            severity,
            event,
            "PowerShell command line matches: " + ", ".join(labels),
        )
    ]


def _command_findings(event: dict[str, Any]) -> list[dict[str, Any]]:
    findings: list[dict[str, Any]] = []
    command = _lower(event.get("command_line"))
    if not command:
        return findings
    for label, pattern in _LOLBIN_PATTERNS:
        if pattern.search(command):
            findings.append(
                _finding("lolbin_download", "medium", event, f"Command line matches {label}")
            )
            break
    if re.search(r"\bschtasks(?:\.exe)?\b.*\/create\b", command):
        findings.append(
            _finding(
                "scheduled_task_creation",
                "medium",
                event,
                "Command line creates a scheduled task",
            )
        )
    if re.search(
        r"\b(?:wevtutil(?:\.exe)?\s+cl|clear-eventlog|vssadmin(?:\.exe)?\s+delete\s+shadows)\b",
        command,
    ):
        findings.append(
            _finding(
                "event_log_or_shadow_copy_clear",
                "high",
                event,
                "Command line clears event logs or shadow copies",
            )
        )
    return findings


def _process_path_findings(event: dict[str, Any]) -> list[dict[str, Any]]:
    image = _lower(event.get("image"))
    if not image:
        return []
    normalized = image.replace("/", "\\")
    in_writable = any(marker in normalized for marker in _USER_WRITABLE_MARKERS) or any(
        marker in image for marker in _POSIX_WRITABLE_MARKERS
    )
    if not in_writable:
        return []
    if event.get("event_id") not in (None, 1, 4688):
        return []
    if not normalized.endswith(_EXECUTABLE_EXTENSIONS):
        return []
    return [
        _finding(
            "suspicious_process_path",
            "medium",
            event,
            f"Executable runs from a user-writable path: {event.get('image')}",
        )
    ]


def _event_specific_findings(event: dict[str, Any]) -> list[dict[str, Any]]:
    findings: list[dict[str, Any]] = []
    event_id = event.get("event_id")
    target_image = _lower(event.get("target_image"))

    if event_id == 10 and _base_name(event.get("target_image")) == "lsass.exe":
        access = event.get("granted_access") or "unknown"
        findings.append(
            _finding(
                "lsass_access",
                "high",
                event,
                f"Process access to lsass.exe (GrantedAccess={access})",
            )
        )
    if event_id == 8:
        source = event.get("source_image") or event.get("image") or "unknown"
        target = event.get("target_image") or "unknown"
        findings.append(
            _finding(
                "process_injection",
                "high",
                event,
                f"CreateRemoteThread from {source} to {target}",
            )
        )
    if event_id == 13:
        target_object = _lower(event.get("target_object"))
        if (
            "\\currentversion\\run\\" in target_object
            or "\\currentversion\\runonce\\" in target_object
        ):
            findings.append(
                _finding(
                    "run_key_persistence",
                    "medium",
                    event,
                    f"Registry Run key modified: {event.get('target_object')}",
                )
            )
    if event_id == 7045:
        service_name = event.get("service_name") or "unknown"
        image_path = event.get("service_image_path") or "unknown"
        findings.append(
            _finding(
                "service_creation",
                "medium",
                event,
                f"Service installed: {service_name} -> {image_path}",
            )
        )
    if event_id == 10 and target_image.endswith("lsass.exe") and not findings:
        findings.append(_finding("lsass_access", "high", event, "Process access to lsass.exe"))
    return findings


def _aggregate_findings(events: list[dict[str, Any]]) -> list[dict[str, Any]]:
    findings: list[dict[str, Any]] = []
    failures: dict[str, list[dict[str, Any]]] = {}
    for event in events:
        source_ip = str(event.get("source_ip") or "unknown")
        if event.get("event_id") == _FAILED_LOGON_EVENT:
            failures.setdefault(source_ip, []).append(event)
        elif event.get("event_id") == _SUCCESS_LOGON_EVENT:
            prior = failures.get(source_ip, [])
            if len(prior) >= _PRIOR_FAILURES_FOR_SUCCESS:
                findings.append(
                    _finding(
                        "success_after_failures",
                        "high",
                        event,
                        (
                            f"Successful logon for {event.get('user') or 'unknown'} after "
                            f"{len(prior)} failed logons from {source_ip}"
                        ),
                    )
                )
    for source_ip, items in failures.items():
        if len(items) >= _FAILED_LOGON_THRESHOLD:
            first = items[0]
            findings.append(
                _finding(
                    "multiple_failed_logons",
                    "high",
                    first,
                    f"{len(items)} failed logons from {source_ip}",
                )
            )
    return findings


def triage(events: list[dict[str, Any]]) -> dict[str, Any]:
    """Normalize input is assumed done; return findings and a summary."""

    findings: list[dict[str, Any]] = []
    for event in events:
        findings.extend(_powershell_findings(event))
        findings.extend(_command_findings(event))
        findings.extend(_process_path_findings(event))
        findings.extend(_event_specific_findings(event))
    findings.extend(_aggregate_findings(events))
    findings.sort(
        key=lambda item: (
            item["event_index"],
            _severity_rank(item["severity"]),
            item["rule"],
        )
    )
    by_severity = {"high": 0, "medium": 0, "low": 0}
    by_rule: dict[str, int] = {}
    for finding in findings:
        severity = finding["severity"]
        if severity in by_severity:
            by_severity[severity] += 1
        by_rule[finding["rule"]] = by_rule.get(finding["rule"], 0) + 1
    return {
        "findings": findings,
        "summary": {
            "events": len(events),
            "findings": len(findings),
            "by_severity": by_severity,
            "by_rule": dict(sorted(by_rule.items())),
        },
    }
