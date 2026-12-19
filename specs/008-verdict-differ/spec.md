# Spec 008: Verdict rule table v1, differ, and `intake check`

| Field | Value |
|---|---|
| Status | Done |
| Traces to | FR-008, FR-009, FR-010, NFR-004, NFR-005, NFR-008; DESIGN.md §4.5, §5.10, §5.11, §6.1–§6.4 |
| Milestone | M3 |
| Depends on | 001–007 |

## Summary
The rule table turns findings into `block`, `review`, or `no-findings`, deterministically, and the report says which rules fired. The differ compares a run with the highest other approved version in the catalog. `intake check` runs every phase from fetch to recompute and writes a run directory; `intake diff` compares two run directories.

## Acceptance criteria (EARS)

**Rule table (§5.10)**
- **AC-1:** THE rule table SHALL be data (`internal/verdict/rules.v1.json`) embedded in the release, strictly decoded, with a version equal to `rule_table_version` in the report.
- **AC-2:** THE rules SHALL be, in order: B1 high finding in the install phase; B2 any `install.network` record; B3 provenance `failed`; B4 `integrity.observation_mismatch`; B5 a high `run.network` record (a destination the script doesn't expect); R1 any other high or medium finding; R2 provenance `none`; R3 any change from the baseline; R4 `analyzer.failed`; R5 a refused dependency; R6 isolation not guaranteed.
- **AC-3:** THE verdict SHALL be `block` if any B rule fires, else `review` if any R rule fires, else `no-findings`. THE report SHALL list in `verdict_reasons` the rules that fired, in table order, with the finding IDs that triggered them.
- **AC-4:** THE same inputs SHALL give the same verdict and reasons whatever the order of the findings (NFR-005).

**Differ (§5.11)**
- **AC-5:** THE differ SHALL report, in a fixed order: tools, prompts, resource templates, and the metadata added, removed, or changed (by fingerprint, with up to 10 JSON Pointer paths of the structural snapshot difference); dependencies added, removed, or changed in version (npm lock v2/v3 or the pip lock); install scripts added or changed; network destinations (DNS name, or protocol with host or address and port) not seen in the baseline; and a changed publisher identity.
- **AC-6:** THE baseline SHALL be the highest version directory of the package in the catalog other than the version being checked (SemVer 2.0.0 for npm, PEP 440 for PyPI). Package paths SHALL be built only from names that pass the ecosystem's validation (npm scope as one level, PEP 503 normalized PyPI names); symlinked directories and non-version names SHALL be refused or ignored.
- **AC-7:** `intake diff <run> (--against <run> | --catalog DIR)` SHALL print the changes with untrusted text made terminal-safe.

**`intake check`**
- **AC-8:** `intake check` SHALL run fetch, static analysis (C1), prefetch (C0), the sinkhole (C2), install (C3), run (C4), and recompute (C5); WHEN a phase can't run, THE report SHALL list each dependent check as skipped with the reason, and the run SHALL continue to a report.
- **AC-9:** THE run directory SHALL hold `report.json`, `report.md`, `run.json`, C5's `fingerprints.json` and `observed.json`, the lockfile, `launch.txt`, and `evidence/` (static output, sinkhole log, transcript, install file diff, processes, prefetch proxy log, C4's untrusted fingerprints and observation). The output directory SHALL be new or empty.
- **AC-10:** Findings SHALL be ordered by phase (none, static, install, run, recompute) and numbered `F-1`… in that order; Bulwark's analyzer findings from C5 SHALL appear as `bulwark.analyzers` with Bulwark's maximum severity.
- **AC-11:** THE exit code SHALL be 3 for `block`, 0 for `review` and `no-findings`, 2 for usage errors, 1 for errors.
- **AC-12:** A `dir:` subject with a `package.json` that names the package at its root SHALL be installed as an npm package; other directories SHALL be analyzed statically only, with the sandbox checks skipped and the reason given.

## Out of scope
Provenance (spec 009; until then the report says `not-checked` and lists the check as skipped). Bundle extras, `publish`, `export` (spec 010). The benchmark (spec 011).
