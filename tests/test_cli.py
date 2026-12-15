import json
from pathlib import Path
from typing import Any

from logtriage import __version__
from logtriage.cli import main

SAMPLE = (
    [
        {
            "Event": {
                "System": {
                    "EventID": 1,
                    "Computer": "WS01",
                    "TimeCreated": {"@SystemTime": "2026-12-15T21:00:00Z"},
                },
                "EventData": {
                    "Image": "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe",
                    "CommandLine": "powershell.exe -EncodedCommand SQBFAFgA",
                    "User": "CONTOSO\\alice",
                },
            }
        }
    ]
    + [
        {
            "EventID": 4625,
            "Computer": "DC01",
            "TimeCreated": f"2026-12-15T21:00:0{i}Z",
            "IpAddress": "203.0.113.5",
            "TargetUserName": "admin",
        }
        for i in range(1, 6)
    ]
    + [
        {
            "EventID": 4624,
            "Computer": "DC01",
            "TimeCreated": "2026-12-15T21:01:00Z",
            "IpAddress": "203.0.113.5",
            "TargetUserName": "admin",
        }
    ]
)


def test_cli_json_output_and_summary(tmp_path: Path, capsys: Any) -> None:
    path = tmp_path / "events.json"
    path.write_text(json.dumps({"Events": SAMPLE}), encoding="utf-8")
    assert main([str(path)]) == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["tool"] == "logtriage"
    assert payload["version"] == "0.1.0"
    assert payload["events_total"] == 7
    assert payload["events"][0]["timestamp"] == "2026-12-15T21:00:00.000Z"
    assert payload["events"][0]["event_id"] == 1
    assert payload["events"][1]["source_ip"] == "203.0.113.5"
    assert payload["events"][1]["event_id"] == 4625
    rules = [item["rule"] for item in payload["findings"]]
    assert rules == ["suspicious_powershell", "multiple_failed_logons", "success_after_failures"]
    assert [item["event_index"] for item in payload["findings"]] == [0, 1, 6]
    assert payload["summary"]["findings"] == 3
    assert payload["summary"]["by_severity"]["high"] == 3
    assert payload["summary"]["by_rule"]["suspicious_powershell"] == 1


def test_cli_multiple_files_reindexes_and_aggregates(tmp_path: Path, capsys: Any) -> None:
    first = tmp_path / "one.json"
    second = tmp_path / "two.json"
    first.write_text(
        json.dumps([{"EventID": 1, "Image": "C:\\Users\\Public\\a.exe"}]),
        encoding="utf-8",
    )
    second.write_text(
        json.dumps([{"EventID": 8, "SourceImage": "a", "TargetImage": "b"}]),
        encoding="utf-8",
    )
    assert main([str(first), str(second)]) == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["events_total"] == 2
    assert [event["index"] for event in payload["events"]] == [0, 1]
    findings = payload["findings"]
    assert findings[0]["rule"] == "suspicious_process_path"
    assert findings[1]["rule"] == "process_injection"
    assert findings[1]["event_index"] == 1


def test_cli_clean_export_and_errors(tmp_path: Path, capsys: Any) -> None:
    clean = tmp_path / "clean.json"
    clean.write_text(
        json.dumps([{"EventID": 1, "Image": "C:\\Windows\\notepad.exe"}]),
        encoding="utf-8",
    )
    assert main([str(clean)]) == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["findings"] == []
    assert payload["summary"]["findings"] == 0

    missing = tmp_path / "missing.json"
    assert main([str(missing)]) == 2
    assert "cannot read" in capsys.readouterr().err

    bad = tmp_path / "bad.json"
    bad.write_text("{", encoding="utf-8")
    assert main([str(bad)]) == 2
    assert "invalid JSON" in capsys.readouterr().err


def test_cli_version(capsys: Any) -> None:
    try:
        main(["--version"])
    except SystemExit as exc:
        assert exc.code == 0
    assert __version__ == "0.1.0"
    assert "0.1.0" in capsys.readouterr().out
