# Spec 001: CLI frame, report schema v1, run manifest, terminal-safe rendering

| Field | Value |
|---|---|
| Status | Done |
| Traces to | FR-010, FR-020, NFR-006, NFR-008; DESIGN.md §6.1, §6.2, §9 |
| Milestone | M1 |
| Depends on | — |

## Summary
The skeleton every later spec builds on: the `intake` binary and its command dispatch and exit codes, the report data model (schema v1) with validation, a Markdown renderer that escapes every untrusted string, the run manifest, and the host isolation decision behind FR-020.

## User stories
- As a security reviewer, I want a report that always lists what ran, what was skipped, and what the checks can't see, so that a clean report is never mistaken for "safe".
- As a reviewer reading in a terminal or a pull request, I want hostile text in tool names and descriptions shown inertly, so that it can't rewrite what I see.
- As a developer on macOS, I want the report to tell me up front when isolation isn't guaranteed.

## Acceptance criteria (EARS)
- **AC-1:** WHEN `intake` runs with no arguments or an unknown command, THE CLI SHALL print usage to stderr and exit with code 2.
- **AC-2:** WHEN `intake version` runs, THE CLI SHALL print the Intake version, the pinned Bulwark version, and the rule-table version, and exit 0.
- **AC-3:** THE report package SHALL define schema v1 (DESIGN.md §6.2) as Go types and ship `schemas/report.v1.json`; a test SHALL show that the schema's required fields and the Go JSON field names agree.
- **AC-4:** IF a report lacks `checks_run`, `checks_skipped`, `limits`, a valid `verdict` (`block`, `review`, `no-findings`), or a valid `host.isolation`, THEN validation SHALL fail (NFR-006).
- **AC-5:** THE renderer SHALL always include the standard limits (sandbox-aware or time-delayed behavior; process sampling; IPv6 disabled) in every rendered report, even if the JSON omits them.
- **AC-6:** THE renderer SHALL escape every code point in Unicode categories Cc, Cf, Zl, and Zp as `\u{XXXX}`, invalid UTF-8 bytes as `\x{XX}`, and Markdown metacharacters in untrusted strings, so that no untrusted string can add a line, a table cell, a link, or HTML (NFR-008).
- **AC-7:** WHEN `host.isolation` is not `guaranteed`, THE first line of `report.md` SHALL state that isolation is not guaranteed on this host (FR-020).
- **AC-8:** THE host decision SHALL return `guaranteed` only for Linux with Docker Engine; Docker Desktop on any OS, or any non-Linux OS, SHALL return `not-guaranteed`.
- **AC-9:** THE manifest SHALL generate run IDs as `run_<UTC timestamp>_<4 hex>`, record versions, image digests, and per-phase start, end, and status, and be written atomically (temporary file + rename).
- **AC-10:** WHEN `intake render <report.json>` runs, THE CLI SHALL validate the JSON and write the Markdown rendering to stdout, with no network access; an invalid report SHALL exit 1.
- **AC-11:** THE verdict text in a rendered report SHALL never be "safe"; `no-findings` SHALL render as "No findings with these checks".

## Out of scope
Every check, the sandbox, and publishing (later specs). Commands from §6.1 other than `version` and `render` print "not implemented yet" and exit 1 until their spec lands.
