import json
from pathlib import Path

import pytest

from logtriage.normalize import (
    LogTriageError,
    load_export,
    normalize_event,
    normalize_timestamp,
    parse_export,
)


def test_normalize_flat_event_and_timestamp() -> None:
    raw = {
        "UtcTime": "2026-12-15 21:00:01.1234567",
        "Computer": "HOST1",
        "EventID": "1",
        "User": "CONTOSO\\alice",
        "Image": "C:\\Windows\\System32\\cmd.exe",
        "ParentImage": "C:\\Windows\\explorer.exe",
        "CommandLine": "cmd.exe /c whoami",
        "Hashes": "SHA256=abc",
        "DestinationIp": "203.0.113.5",
        "DestinationPort": "443",
    }
    event = normalize_event(raw, index=3)
    assert event["index"] == 3
    assert event["timestamp"] == "2026-12-15T21:00:01.123Z"
    assert event["host"] == "HOST1"
    assert event["event_id"] == 1
    assert event["user"] == "CONTOSO\\alice"
    assert event["image"] == "C:\\Windows\\System32\\cmd.exe"
    assert event["parent_image"] == "C:\\Windows\\explorer.exe"
    assert event["command_line"] == "cmd.exe /c whoami"
    assert event["hashes"] == "SHA256=abc"
    assert event["destination_ip"] == "203.0.113.5"
    assert event["destination_port"] == 443
    assert event["source_ip"] is None
    assert event["target_image"] is None


def test_normalize_nested_sysmon_event_and_eventdata_list() -> None:
    nested = {
        "Event": {
            "System": {
                "EventID": {"#text": "4625", "@Name": "Logon"},
                "Computer": "DC01",
                "TimeCreated": {"@SystemTime": "2026-12-15T21:00:00.123Z"},
            },
            "EventData": {
                "TargetUserName": "admin",
                "IpAddress": "198.51.100.7",
                "LogonType": "3",
            },
        }
    }
    event = normalize_event(nested)
    assert event["event_id"] == 4625
    assert event["host"] == "DC01"
    assert event["timestamp"] == "2026-12-15T21:00:00.123Z"
    assert event["user"] == "admin"
    assert event["source_ip"] == "198.51.100.7"

    list_data = {
        "Event": {
            "System": {"EventID": 7045, "Computer": "WS01"},
            "EventData": [
                {"@Name": "ServiceName", "#text": "EvilSvc"},
                {"@Name": "ImagePath", "@Value": "C:\\Temp\\svc.exe"},
            ],
        }
    }
    event = normalize_event(list_data)
    assert event["event_id"] == 7045
    assert event["service_name"] == "EvilSvc"
    assert event["service_image_path"] == "C:\\Temp\\svc.exe"


def test_timestamp_variants() -> None:
    assert normalize_timestamp(None) is None
    assert normalize_timestamp("") is None
    assert normalize_timestamp("2026-12-15T21:00:00Z") == "2026-12-15T21:00:00.000Z"
    assert normalize_timestamp("2026-12-15T22:00:00+01:00") == "2026-12-15T21:00:00.000Z"
    assert normalize_timestamp("2026-12-15T21:00:00.1Z") == "2026-12-15T21:00:00.100Z"
    assert normalize_timestamp("2026-12-15T21:00:00.123456789Z") == "2026-12-15T21:00:00.123Z"
    assert normalize_timestamp("not-a-date") == "not-a-date"
    assert normalize_timestamp("2026-13-99T99:99:99Z") == "2026-13-99T99:99:99Z"


def test_parse_export_shapes_and_errors() -> None:
    events = parse_export(json.dumps([{"EventID": 1}, {"EventID": "2"}]))
    assert [event["event_id"] for event in events] == [1, 2]
    wrapped = parse_export(json.dumps({"Events": [{"EventID": 3}]}))
    assert wrapped[0]["event_id"] == 3
    single = parse_export(json.dumps({"EventID": 4, "Host": "H"}))
    assert single[0]["event_id"] == 4
    assert single[0]["host"] == "H"

    with pytest.raises(LogTriageError, match="invalid JSON"):
        parse_export("{")
    with pytest.raises(LogTriageError, match="Events"):
        parse_export(json.dumps({"Events": "nope"}))
    with pytest.raises(LogTriageError, match="must be an array"):
        parse_export(json.dumps({"foo": "bar"}))
    with pytest.raises(LogTriageError, match="must be an array"):
        parse_export("42")
    with pytest.raises(LogTriageError, match="not a JSON object"):
        parse_export(json.dumps(["nope"]))


def test_normalize_edge_values_and_load_export(tmp_path: Path) -> None:
    event = normalize_event(
        {
            "EventID": "abc",
            "SourceIp": "",
            "DestinationPort": "https",
            "EventData": "ignored",
            "System": "ignored",
        }
    )
    assert event["event_id"] == "abc"
    assert event["source_ip"] is None
    assert event["destination_port"] == "https"
    assert event["event_name"] is None

    with pytest.raises(LogTriageError, match="not a JSON object"):
        normalize_event("not-a-dict")  # type: ignore[arg-type]

    export = tmp_path / "events.json"
    export.write_text('[{"EventID": 1, "Host": "A"}]', encoding="utf-8")
    assert load_export(export)[0]["host"] == "A"
    with pytest.raises(LogTriageError, match="cannot read"):
        load_export(tmp_path / "missing.json")
