# Spec 002: Resolver and fetcher

| Field | Value |
|---|---|
| Status | Done |
| Traces to | FR-001, NFR-001, NFR-007, T-13; DESIGN.md §5.2 |
| Milestone | M1 |
| Depends on | 001 |

## Summary
Turns a request such as `npm:@example/mcp-notes@1.4.2` into an exact subject, downloads the artifact from the official registry, and verifies its integrity hash **before anything parses it**. Nothing is unpacked or executed on the host.

## Acceptance criteria (EARS)
- **AC-1:** THE resolver SHALL accept `npm:<name>@<version>`, `pypi:<name>@<version>`, and `dir:<path>`, and SHALL refuse anything else as a usage error.
- **AC-2:** IF a version is a range, a dist-tag, a wildcard, or missing, THEN THE resolver SHALL refuse it (FR-001). npm versions must be exact SemVer 2.0.0; PyPI versions must be a single PEP 440 version with no specifier.
- **AC-3:** IF a package name breaks its ecosystem's naming rules (npm: lowercase, URL-safe, at most 214 characters, optional `@scope/`; PyPI: the core-metadata name pattern), THEN THE resolver SHALL refuse it, so names are safe to use in URLs and paths.
- **AC-4:** WHEN fetching from npm, THE fetcher SHALL read `GET <registry>/<name>/<version>` (scoped names encoded `@scope%2fname`), require `dist.integrity` to be a `sha512` SRI value, and require the tarball URL to be HTTPS on an allowed host.
- **AC-5:** WHEN fetching from PyPI, THE fetcher SHALL read `GET <index>/pypi/<name>/<version>/json` and choose a `py3-none-any` wheel, else a `manylinux` x86-64 wheel for the sandbox's Python, else the sdist; the file URL must be HTTPS on an allowed host.
- **AC-6:** THE fetcher SHALL verify the downloaded bytes against the registry's hash (npm `sha512`, PyPI `sha256`) before writing the artifact to its final path; IF they differ, THEN the artifact SHALL NOT be written and the run SHALL fail with an integrity error (T-13).
- **AC-7:** IF a metadata response exceeds 8 MiB or an artifact exceeds the size cap (default 100 MiB), or a request exceeds its timeout, THEN THE fetcher SHALL stop and return a limit error (NFR-007).
- **AC-8:** WHEN the subject is `dir:<path>`, THE fetcher SHALL pack the directory's regular files into a deterministic tar (sorted names, zeroed times and owners), record symlinks as entries without following them, refuse other file types, and use the tar's `sha256` as the integrity; provenance is `not-applicable`.
- **AC-9:** THE fetcher SHALL keep the raw registry metadata for the provenance checker (spec 009).

## Out of scope
Signature and attestation checks (spec 009); unpacking (spec 003); dependency resolution (spec 005).
