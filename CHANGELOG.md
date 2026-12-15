# Changelog

All notable changes to this project are documented in this file.

## [0.1.0] - 2026-12-15

### Added

- Load JSON exports as a list, an `Events` wrapper, or a single event.
- Normalize Sysmon/Windows-style fields into a canonical schema with UTC millisecond timestamps.
- Detect suspicious PowerShell, download LOLBins, scheduled tasks, log/shadow-copy clearing, user-writable executable paths, LSASS access, process injection, Run key persistence, service creation, multiple failed logons, and success after failures.
- JSON output with normalized events, findings, and a summary by rule and severity.
- CLI entry point `logtriage`.

[0.1.0]: https://github.com/noahv10fox-byte/logtriage/releases/tag/v0.1.0
