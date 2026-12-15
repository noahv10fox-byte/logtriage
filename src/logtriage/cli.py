"""Command line interface for logtriage."""

from __future__ import annotations

import argparse
import json
import sys
from collections.abc import Sequence

from logtriage import __version__
from logtriage.normalize import LogTriageError, load_export
from logtriage.triage import triage


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="logtriage",
        description="Normalize JSON event exports and flag suspicious patterns.",
    )
    parser.add_argument("files", nargs="+", help="JSON export file(s) to analyze.")
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    events = []
    for raw_path in args.files:
        try:
            events.extend(load_export(raw_path))
        except LogTriageError as exc:
            print(f"error: {raw_path}: {exc}", file=sys.stderr)
            return 2
    for index, event in enumerate(events):
        event["index"] = index
    result = triage(events)
    payload = {
        "tool": "logtriage",
        "version": __version__,
        "events_total": len(events),
        "events": events,
        "findings": result["findings"],
        "summary": result["summary"],
    }
    print(json.dumps(payload, indent=2, ensure_ascii=False))
    return 0
