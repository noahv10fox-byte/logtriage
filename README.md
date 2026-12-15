# logtriage

`logtriage` is a small offline Python tool that normalizes JSON event exports
(Sysmon and Windows-style events) into a canonical schema and flags a set of
suspicious patterns for triage. Version **0.1.0**.

It is defensive and analytical: it reads local JSON files, never contacts the
network, and never modifies its inputs.

## What it does

- Loads a JSON array of events, an object with an `Events` array, or a single
  event object.
- Unwraps nested `Event` / `System` / `EventData` records and maps common fields
  to fixed keys: `timestamp`, `host`, `event_id`, `user`, `image`,
  `parent_image`, `command_line`, `source_ip`, `destination_ip`,
  `destination_port`, `target_image`, `source_image`, `granted_access`,
  `target_object`, `target_filename`, `service_name`, `service_image_path`,
  and `hashes`.
- Normalizes ISO-8601 timestamps to UTC with milliseconds. Timestamps without a
  zone are treated as UTC; non-ISO values are kept as text.
- Reports findings with rule name, severity, event index, event ID, host,
  timestamp, and a short detail.
- Prints JSON with normalized events, findings, and a summary by rule and
  severity.

### Detection rules

| Rule | Severity | Signal |
| --- | --- | --- |
| `suspicious_powershell` | high / medium | PowerShell command line with encoded command, `Invoke-Expression`, download/decode strings, or hidden window (high); `-NoProfile` or execution policy bypass (medium) |
| `lolbin_download` | medium | `certutil -urlcache/-decode`, `bitsadmin /transfer`, `mshta`/`regsvr32` remote payload, `curl`/`wget` URL |
| `scheduled_task_creation` | medium | `schtasks ... /create` |
| `event_log_or_shadow_copy_clear` | high | `wevtutil cl`, `Clear-EventLog`, `vssadmin delete shadows` |
| `suspicious_process_path` | medium | Event ID 1/4688 executes an executable from Temp, Users\Public, Downloads, `/tmp`, or `/var/tmp` |
| `lsass_access` | high | Sysmon Event ID 10 targeting `lsass.exe` |
| `process_injection` | high | Sysmon Event ID 8 (CreateRemoteThread) |
| `run_key_persistence` | medium | Event ID 13 modifying `CurrentVersion\Run` or `RunOnce` |
| `service_creation` | medium | Event ID 7045 (service installed) |
| `multiple_failed_logons` | high | 5 or more Event ID 4625 from the same source IP |
| `success_after_failures` | high | Event ID 4624 from a source IP with 3 or more prior 4625 events |

Thresholds are constants in `src/logtriage/triage.py`.

## Install

Python 3.10 or newer is required. The runtime has no third-party dependencies.

```bash
python -m pip install .
```

For development:

```bash
python -m pip install -e ".[dev]"
```

## Usage

```bash
logtriage events.json
logtriage part1.json part2.json
python -m logtriage events.json
```

Input examples:

```json
{"Events": [{"Event": {"System": {"EventID": 1}, "EventData": {"Image": "...", "CommandLine": "..."}}}]}
```

```json
[{"EventID": 4625, "IpAddress": "203.0.113.5", "TargetUserName": "admin"}]
```

Exit codes: `0` when processing succeeds (with or without findings), `2` when a
file cannot be read or is not valid JSON in a supported shape. Output is always
JSON on stdout; errors go to stderr.

### Real output example

Input file (`events.json`) contained 8 events: a PowerShell process with
`-NoP -EncodedCommand`, five failed logons (`4625`) from `203.0.113.5`, a
successful logon (`4624`) from the same IP, and a Sysmon Event ID 10 targeting
`lsass.exe`.

Command:

```bash
logtriage events.json
```

Real output (the normalized `events` array is omitted here for brevity; the
rest is the exact output):

```json
{
  "tool": "logtriage",
  "version": "0.1.0",
  "events_total": 8,
  "findings": [
    {
      "rule": "suspicious_powershell",
      "severity": "high",
      "event_index": 0,
      "event_id": 1,
      "host": "WS01",
      "timestamp": "2026-12-15T21:00:00.000Z",
      "detail": "PowerShell command line matches: encoded command, no profile"
    },
    {
      "rule": "multiple_failed_logons",
      "severity": "high",
      "event_index": 1,
      "event_id": 4625,
      "host": "DC01",
      "timestamp": "2026-12-15T21:00:01.000Z",
      "detail": "5 failed logons from 203.0.113.5"
    },
    {
      "rule": "success_after_failures",
      "severity": "high",
      "event_index": 6,
      "event_id": 4624,
      "host": "DC01",
      "timestamp": "2026-12-15T21:01:00.000Z",
      "detail": "Successful logon for admin after 5 failed logons from 203.0.113.5"
    },
    {
      "rule": "lsass_access",
      "severity": "high",
      "event_index": 7,
      "event_id": 10,
      "host": "WS01",
      "timestamp": "2026-12-15T21:02:00.000Z",
      "detail": "Process access to lsass.exe (GrantedAccess=0x1010)"
    }
  ],
  "summary": {
    "events": 8,
    "findings": 4,
    "by_severity": {
      "high": 4,
      "medium": 0,
      "low": 0
    },
    "by_rule": {
      "lsass_access": 1,
      "multiple_failed_logons": 1,
      "success_after_failures": 1,
      "suspicious_powershell": 1
    }
  }
}
```

## Development and tests

```bash
python -m pytest
ruff check .
ruff format --check .
mypy src
```

The test suite covers normalization of flat and nested events, timestamp edge
cases, JSON shape errors, each detection rule, aggregation thresholds, CLI
output, multi-file input, and CLI error handling. CI runs Python 3.10, 3.11,
and 3.12 with coverage gating at 85%.

## Honest limits

- This is a heuristic triage helper, not an EDR, SIEM, or full parser for
  Windows event XML/EVTX. It does not read `.evtx` files directly.
- Field mapping covers common Sysmon and Security event fields; uncommon or
  vendor-specific keys are ignored, and events are always emitted with the
  full canonical key set (missing fields are `null`).
- Event ID parsing accepts numeric strings. XML-to-JSON shapes vary between
  exporters; `EventData` dictionaries and simple name/value lists are handled,
  but arbitrary nesting is not.
- Timestamps that are not ISO-8601 are preserved as text and not normalized.
  Naive ISO timestamps are assumed to be UTC.
- Thresholds are fixed (5 failed logons, 3 prior failures before a success) and
  do not correlate across source IPs or usernames beyond those simple buckets.
- Detectors are regex and event-field based, so they miss obfuscated commands
  and can produce false positives on benign administrative activity. A finding
  is a lead to review, not proof of compromise.
- No whitelisting, risk scoring beyond severity labels, or log enrichment.
- All input is loaded into memory as JSON; very large exports may need to be
  split into multiple files.
