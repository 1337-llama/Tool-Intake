# Spec 009: Provenance checks (npm, PyPI)

| Field | Value |
|---|---|
| Status | Done |
| Traces to | FR-002; T-13; DESIGN.md §5.3, decision 18 |
| Milestone | M4 |
| Depends on | 002, 008 |

## Summary
Intake checks where a package came from before anything runs and without installing it: npm registry signatures and SLSA provenance attestations, and PyPI PEP 740 attestations, verified with `sigstore-go` against the Sigstore public-good trust root. The report shows who signed the build, what repository the package claims, and whether they match.

## Acceptance criteria (EARS)
- **AC-1:** FOR npm, THE checker SHALL verify each `dist.signatures[]` entry as ECDSA P-256 over SHA-256 of `<name>@<version>:<integrity>` with the key of the same `keyid` from `<registry>/-/npm/v1/keys`. A key that has expired SHALL count only for a version published before its expiry (publish time from the packument's `time`). Result: pass; `fail` → status `failed` with `provenance.signature_invalid` (high); absent → `provenance.signature_absent` (medium).
- **AC-2:** FOR npm, WHEN `dist.attestations.url` is present, THE checker SHALL fetch it only from the registry host, verify the SLSA provenance bundle (v1 or v0.2) with `sigstore-go` (one transparency log entry, one observer timestamp, one SCT), require the in-toto subject digest to equal the tarball's `sha512`, and require the statement's predicate to be SLSA provenance.
- **AC-3:** THE status SHALL be `verified` when the attestation verifies and no signature failed; `none` with `provenance.none` (medium) when there is no attestation; `failed` with a high finding when a signature or attestation doesn't verify, the attestation URL points off the registry, or the metadata doesn't match the fetched package.
- **AC-4:** THE report SHALL record the signer (the certificate's Build Signer URI), the package's claimed repository, and whether the two repositories match after normalization; a mismatch SHALL be `provenance.repository_mismatch` (medium).
- **AC-5:** FOR PyPI, THE checker SHALL `GET <index>/integrity/<project>/<version>/<file>/provenance`; 404 → `none`. Each PEP 740 attestation SHALL be converted to a Sigstore bundle (v0.3: certificate, transparency entries, DSSE envelope with the in-toto payload type) and verified against the file's `sha256`; the statement subject SHALL name the file; for GitHub and GitLab Trusted Publishers the certificate's source repository SHALL equal the publisher's repository. Any failure → `failed`.
- **AC-6:** IF the trust root, the keys, or an attestation can't be fetched, THEN the status SHALL stay `not-checked`, the check SHALL be listed as skipped with the reason, and the run SHALL get `provenance.unavailable` (medium), so the verdict can't be `no-findings`.
- **AC-7:** THE trust root SHALL default to the public-good root fetched through TUF (`sigstore-go`, cached); `--trusted-root FILE` (or `INTAKE_SIGSTORE_TRUSTED_ROOT`) SHALL load a `trusted_root.json` instead.
- **AC-8:** THE differ SHALL compare publisher identities without the ref after `@`, so a new release tag is not a publisher change.
- **AC-9:** `dir:` subjects SHALL be `not-applicable`.

## Out of scope
Verifying npm's own publish attestation (signed with the registry key). Expected-identity pinning in the catalog beyond the publisher diff (Later).
