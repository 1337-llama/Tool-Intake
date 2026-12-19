# Spec 003: Analyzer (C1): safe unpacking and static rules

| Field | Value |
|---|---|
| Status | Done |
| Traces to | FR-003, FR-004, NFR-005, NFR-007, T-02, T-03, T-14; DESIGN.md §5.5 |
| Milestone | M1 |
| Depends on | 001, 002 |

## Summary
`intake-analyze` reads one artifact (npm tarball, wheel, sdist, or `dir:` tar), walks its entries **without writing any of them to disk**, and runs the static rules. It runs in container C1 (wired by spec 004); the host only parses its bounded JSON output.

## Acceptance criteria (EARS)
- **AC-1:** THE analyzer SHALL detect the format from magic bytes (gzip-compressed tar, zip, plain tar) and refuse anything else with an `analyzer.format` high finding.
- **AC-2:** THE analyzer SHALL never write archive entries to disk; it SHALL read only text-like files, each up to the per-file cap, into memory.
- **AC-3:** IF an entry has an absolute path, a `..` segment, a link (symbolic or hard) whose target leaves the archive root, or is a device or FIFO, THEN THE analyzer SHALL report `archive.unsafe_entry` (high) and continue (T-02).
- **AC-4:** IF the archive exceeds 50,000 entries, 500 MiB uncompressed, 32 directory levels, 50 MiB for one file, or a 100:1 overall compression ratio, THEN THE analyzer SHALL stop reading and report `archive.limit` (high) naming the limit (T-03, NFR-007).
- **AC-5:** THE analyzer SHALL report npm `preinstall`, `install`, `postinstall`, and `prepare` scripts and PyPI sdist `setup.py` as `static.install_scripts`: high if the script text, or the file it runs, uses network or process APIs, medium otherwise. Wheels run no install code and get no such finding.
- **AC-6:** THE analyzer SHALL report dynamic code evaluation (`static.dynamic_eval`): medium, or high when the same file also contains an encoded blob (base64 or hex, at least 200 characters).
- **AC-7:** THE analyzer SHALL report process spawning and raw sockets (`static.process_network`, medium), once per file.
- **AC-8:** THE analyzer SHALL report bidi controls, zero-width characters, and Unicode tag characters in manifests, READMEs, Markdown, YAML, and text files (`static.hidden_unicode`, medium), naming the code points.
- **AC-9:** THE analyzer SHALL report npm dependencies that are git, URL, file, or link specs (`static.nonregistry_dependency`, medium), and the dependency count.
- **AC-10:** THE analyzer SHALL list `static.typosquat` as skipped, with the reason that no reference list has been chosen yet (DESIGN.md §5 question 1).
- **AC-11:** THE output SHALL be one JSON document; THE host parser SHALL refuse more than 1 MiB, unknown fields, or invalid severities, and turn any refusal, crash, or timeout into an `analyzer.failed` high finding, never a pass (T-14).
- **AC-12:** THE same artifact SHALL always produce the same output, byte for byte (NFR-005).
