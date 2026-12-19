# Plan 008

| Package | Role |
|---|---|
| `internal/verdict` | Rule table v1 (embedded JSON), `Load`, `Evaluate` |
| `internal/differ` | `Diff`, `Baseline`, `PackageDir`, SemVer and PEP 440 ordering, structural JSON diff |
| `internal/rundir` | Run directory layout, `Load`, writers |
| `internal/check` | The pipeline; writes the run directory |
| `internal/cli` | `intake check`, `intake diff` |
| `internal/report` | `verdict_reasons` (schema v1, optional field); report title without `@` for `dir:` |
| `internal/engine` | `ImageID` for the report's image list |
| `lab/scripts/` | Per-subject scripts for the lab fixtures |

## Decisions made while building
- **Reasons in the report.** A verdict without its reasons sends the reviewer hunting. `verdict_reasons` is an optional array added to schema v1 before any release, so no reader breaks.
- **Bulwark's findings.** C5's `tools list --json` gives each item's finding count and maximum severity; Intake reports one `bulwark.analyzers` finding per flagged item at that severity, pointing at `observed.json` for the details, rather than copying Bulwark's rule text.
- **`dir:` as npm.** Packing a directory as an npm tarball is tar re-framing on the host (entries under `package/`, regular files and directories only, nothing extracted). It lets the lab fixtures go through the full pipeline, which the Docker tests and the benchmark (spec 011) use.
- **Provenance placeholder.** Until spec 009, `provenance.status` is `not-checked` and the check is listed as skipped; R2 (`none`) does not fire for it.
- **Timing (NFR-004).** On the build host a full run of the lab server (fetch through recompute) takes about 11 s, far under the 3-minute budget; spec 011 measures it on the CI runner.
