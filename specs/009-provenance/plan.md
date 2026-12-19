# Plan 009

| Package | Role |
|---|---|
| `internal/provenance` | npm signatures (standard library ECDSA), npm and PyPI attestations (`sigstore-go` v1.4.2), repository normalization, PEP 740 to Sigstore bundle conversion |
| `internal/check` | Runs the provenance phase after fetch; findings, checks, and the report's provenance section |
| `internal/cli` | `--trusted-root` |
| `internal/differ` | Publisher compared without its ref |
| `internal/fetch` | Artifacts written world-readable (bug found by the first registry run) |

## Decisions made while building
- **`sigstore-go`, not our own verifier.** Certificate chains, SCTs, Rekor inclusion proofs, and DSSE are easy to get subtly wrong; `sigstore-go` is the Sigstore project's Go verifier. It raises the module's Go version to 1.27.3 and adds its dependency tree (about 340 `go.sum` lines). The npm registry signature uses only the standard library.
- **PEP 740 in Go (resolves the `VERIFY:` in §5.3).** A PEP 740 attestation carries the same parts as a Sigstore bundle: the certificate, Rekor transparency entries, and a DSSE envelope. Intake re-frames it as a v0.3 bundle, as the `pypi-attestations` reference implementation does, and verifies it with `sigstore-go`. Checked against the real attestation of `sampleproject` 4.0.0 (test data).
- **No expected identity on first intake.** The first approval can't know which workflow should have signed; the policy accepts any Fulcio identity, records it, and compares it with the package's claim. Later versions are compared with the approved publisher by the differ (R3).
- **Test data.** Real, public registry responses (npm `pacote` 22.0.2 and its attestations, the npm keys, PyPI `sampleproject` 4.0.0 and its provenance) and the Sigstore `trusted_root.json` from `sigstore/root-signing` at commit `a7deb7bd8b9e`. They are public cryptographic fixtures, used because signatures can't be faked; they are not customer data.
- **Permissions bug.** The fetcher wrote the artifact 0600, so the analyzer and prefetch containers (uid 65534) couldn't read their read-only bind mount. The Docker tests had written fixtures 0644 themselves and missed it; the fetcher test now checks the mode. Found by running `intake check` on a real MCP server package with provenance, which then went through every phase (provenance verified, 9 tools, recompute matched) in about 11 s.
