# Spec 011: Lab corpus and benchmark

| Field | Value |
|---|---|
| Status | Done |
| Traces to | FR-012, NFR-004, NFR-005; DESIGN.md §10.3, §10.2, UC-05 |
| Milestone | M4 |
| Depends on | 008, 010 |

## Summary
`lab/corpus/` holds 25 labeled npm MCP servers: 20 for tuning (12 malicious, 8 benign) and 5 held out (3 malicious, 2 benign). Every one is harmless in effect. `intake bench` runs each through the full `intake check` pipeline twice and reports detection and high-severity false-positive rates with Wilson 95 % intervals, run times against NFR-004, and rerun stability (NFR-005).

## Acceptance criteria (EARS)
- **AC-1:** THE corpus SHALL list each fixture in `lab/corpus/corpus.yaml` with an id, a set (`tuning` or `held-out`), a label (`malicious` or `benign`), the technique, and notes; the package is `<id>/package/` and an optional script is `<id>/script.yaml`, outside the package.
- **AC-2:** THE corpus SHALL have 12 malicious and 8 benign tuning fixtures and 3 malicious and 2 benign held-out fixtures; each malicious fixture covers one §10.3 technique and names the checks that catch it; benign fixtures name none. A unit test SHALL check the sizes, that every package is `private` with a description starting `LAB FIXTURE`, that every script file carries the label, and that every IPv4 address and host name is an RFC 5737 documentation address or a reserved `example` name.
- **AC-3:** `intake bench [--corpus DIR] [--set S] [--repeat N] [--out DIR]` SHALL run every selected fixture as a `dir:` subject with its script, `--repeat` times (default 2), all fixtures once before any rerun.
- **AC-4:** A malicious fixture SHALL count as **detected** WHEN the verdict is `block` or `review` AND one of its expected checks fired at medium or high severity. A benign fixture SHALL count as a **high-severity false positive** WHEN the verdict is `block` or any finding is high. Both rates, plus the `block` rate and the share of benign fixtures sent to review, SHALL be reported per set with Wilson 95 % intervals, from each fixture's first run.
- **AC-5:** THE result SHALL give p50, p95, and maximum run time over all runs and whether every run finished within 3 minutes (NFR-004), and, with two or more runs, how many fixtures gave the same static findings and verdict each time (NFR-005).
- **AC-6:** THE command SHALL write `bench.json` and `bench.md` (which states that a clean result is not a safety guarantee and that the intervals are wide) next to every run directory, and SHALL exit 1 WHEN any fixture failed to run; failed fixtures count as missed or not flagged.
- **AC-7:** No rule or check SHALL change in this spec, so the held-out set measures rules written without it; the first numbers are published in `docs/bench/`.
- **AC-8:** A `bench` workflow SHALL run the benchmark on pull requests that touch the corpus, the verdict rules, or the static, install, or run-phase checks, and on demand, and publish the result only to the job summary and an artifact.

## Out of scope
A typosquat reference list (DESIGN.md §5.5 question 1; the corpus shows the gap). Python fixtures: `dir:` Python projects get static analysis only in this version, so the corpus is npm. Growing the corpus to the size that could confirm the IDEA.md targets.
