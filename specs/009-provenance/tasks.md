# Tasks 009

- [x] T1: npm: real package verifies (signature and SLSA attestation, signer, claim match, commit). (AC-1, AC-2, AC-4)
- [x] T2: npm failures: other tarball, corrupted signature, no attestation, no signature, attestation off the registry, mismatched claim, metadata for another version. (AC-3, AC-4)
- [x] T3: Expired key accepted only for earlier publications. (AC-1)
- [x] T4: PyPI: real PEP 740 attestation verifies; absent, other file, other publisher, malformed. (AC-5)
- [x] T5: Trust root unavailable → `not-checked` with a medium finding. (AC-6)
- [x] T6: Repository normalization; `dir:` not applicable; publisher diff ignores the ref. (AC-4, AC-8, AC-9)
- [x] T7: Fetched artifact is world-readable (regression). Manual run: `intake check` on a real npm MCP server with provenance passes every phase.
