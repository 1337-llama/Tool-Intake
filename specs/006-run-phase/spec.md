# Spec 006: Run phase (C4): `bulwark wrap`, scripted client, transcript

| Field | Value |
|---|---|
| Status | Done |
| Traces to | FR-005, FR-006, FR-007; T-12, T-15, T-16, T-17; DESIGN.md §4.2, §5.1, §5.9, §6.5, decisions 13, 14 |
| Milestone | M3 |
| Depends on | 004, 005 |

## Summary
C4 starts the installed subject from the run image I1 under `bulwark wrap --mode warn`, read-only, in the sinkhole's namespace. Intake's scripted client speaks MCP to it over the attached stdio, lists what the server offers, makes the per-subject sample calls, and keeps a bounded transcript of every message. Bulwark's fingerprints and observation are read back from C4 as **untrusted evidence**; spec 007 recomputes them in C5 from the transcript.

## Acceptance criteria (EARS)

**Container**
- **AC-1:** THE run container SHALL start from I1 with the §5.7 hardening, `--read-only` rootfs, a size-limited `noexec` tmpfs at `/run/intake` for Bulwark's state and `HOME`, and `--network container:<sinkhole>`; it SHALL have no mount besides that tmpfs.
- **AC-2:** THE Bulwark binary SHALL be copied into C3 as a root-owned file at `/opt/intake/bulwark` (so it is part of I1 but not writable by the subject), and `docker diff` SHALL exclude `/opt/intake`.
- **AC-3:** THE command SHALL be `bulwark wrap --mode warn --server-id <id> --state-dir /run/intake/bulwark --config /opt/intake/bulwark.yaml -- <launch>`, where `<id>` is derived from the subject (`npm.example.mcp-notes`) and the config file is absent so Bulwark uses its defaults.
- **AC-4:** THE launch command SHALL come from the per-subject script (`launch`) if given, else from the package metadata: the npm `bin` or Python console script named after the package, otherwise the first by name (the report records which was used). IF no launch command can be found, THEN the run SHALL stop with a `review` finding.

**Scripted client (§5.9)**
- **AC-5:** THE client SHALL send `server/discover`; on an error or a 5 s timeout it SHALL fall back to `initialize` (2025-11-25) and `notifications/initialized`. It SHALL then call `tools/list`, `prompts/list`, and `resources/templates/list`, following `nextCursor` up to 100 pages each, then each sample call from the script.
- **AC-6:** THE client SHALL refuse every server-to-client request with JSON-RPC error -32601 and SHALL never block on the server's output.
- **AC-7:** THE transcript SHALL hold every message in both directions with sequence, direction, timestamp, and the raw bytes (base64), capped at 16 MiB. IF the server writes a line that is not JSON-RPC 2.0, or exceeds a cap, THEN the session SHALL end with a medium finding (`run.protocol`, `run.transcript_limit`).

**Per-subject script (§6.5)**
- **AC-8:** THE script SHALL be YAML `version: 1` with `launch`, `calls`, and `expected_destinations`; unknown keys SHALL be rejected.

**Observation and findings**
- **AC-9:** WHILE C4 still runs, Intake SHALL read `bulwark tools list --json` (exit 0 or 3, where 3 means items need review) and the observation file with `docker exec` as the unprivileged user, capped at 16 MiB each; THEN close stdin and wait for exit (10 s, then kill). A read failure SHALL be a medium `run.collection_failed` finding.
- **AC-10:** THE orchestrator SHALL record from outside the container the sinkhole events in the session window (`run.network`: high, or low when the script expects the destination) and processes other than Bulwark and the launch command (`run.process`, low).
- **AC-11:** THE report SHALL mark C4's fingerprints and observation as untrusted; the bundle (spec 010) SHALL NOT use them.

## Out of scope
Recompute in C5 and the mismatch check (spec 007). Verdicts and wiring the phase into `intake check`, including the report fields of AC-4 and AC-11 (spec 008). Running a subject that needs network to start (v0.1 has none, §1.2).
