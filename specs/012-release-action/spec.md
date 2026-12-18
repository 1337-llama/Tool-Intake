# Spec 012: Release pipeline and GitHub Action

| Field | Value |
|---|---|
| Status | Done (the pipeline runs on the first tag) |
| Traces to | DESIGN.md §11, T-09, T-15, T-19, UC-01; decisions 24, 25, 32–34 |
| Milestone | M4 |
| Depends on | 010, 011 |

## Summary
A tag on `main` produces a signed, attested, reproducible release: the `intake-tools` image pushed and signed by digest, and an `intake` binary that names that digest. Each archive has an SBOM, and the release carries the benchmark. Bulwark comes from its own signed release and is pinned by hash. A composite GitHub Action installs a verified release and runs `intake check` and `intake publish`. A catalog workflow template opens the pull request.

## Acceptance criteria (EARS)
- **AC-1:** WHEN a `vX.Y.Z` tag on a commit on `main` is pushed, THE release workflow SHALL:
  - run `govulncheck`;
  - build, push, sign (cosign, keyless), attest, and SBOM the `intake-tools` image by digest;
  - build `intake` for linux/amd64 with GoReleaser (`-trimpath`, CGO off, commit timestamps), with the image digest compiled in;
  - write an SPDX SBOM per archive, sign `checksums.txt` keylessly, attest the archives, and name the Bulwark and rule-table versions in the notes.
- **AC-2:** THE build SHALL pin MCP Bulwark v0.2.0 by the SHA-256 of its release archive and binary, in the Makefile, the Action, and `internal/version`, and a test SHALL fail if they disagree. `make bulwark` SHALL download the release, check the keyless signature on its `checksums.txt` when cosign is installed (always with `REQUIRE_COSIGN=1`), and check both hashes. `intake check` and `intake bench` SHALL refuse a Bulwark binary with another hash unless `INTAKE_BULWARK_UNPINNED=1`, and `run.json` SHALL record the hash.
- **AC-3:** The release SHALL stay a draft until four things pass:
  - a second build matches byte for byte;
  - a job verifies the signatures, checksums, image signature, and Bulwark as a user would;
  - with the released binary and image, that job gets `review` for the benign lab server and `block` for the raw-IP fixture, and attaches `intake bench` results;
  - the draft holds exactly the verified files.
- **AC-4:** `intake version` SHALL print the Intake version, the Bulwark version and binary hash, the rule-table version, and the tools image.
- **AC-5:** THE Action SHALL run only on Linux x64. In release mode it SHALL verify the Intake release's signature identity (this repository's release workflow at the requested tag) and the pinned Bulwark before running anything. It SHALL pass inputs through the environment, never into script text. It SHALL write the report to the job summary, set `verdict`, `report`, `run-dir`, and `version-dir` outputs, run `intake publish` only when the verdict isn't `block` (never for `dir:` subjects), fail with exit 3 on `block`, and never commit, push, or receive a token.
- **AC-6:** CI SHALL run the Action from the checkout (source mode) and get `review` for the benign lab server and a failed step with verdict `block` for the raw-IP fixture.
- **AC-7:** `templates/catalog/` SHALL include a workflow that runs the Action on a fresh GitHub-hosted runner for a requested subject and, unless the verdict is `block`, pushes a branch with the version directory and opens a pull request. The token SHALL be used only in that step.

## Out of scope
macOS, Windows, and arm64 builds (decision 32). Signing reports (FR-013, M5). Making the image package public (a one-time manual step in docs/RELEASING.md).
