# ADR-0003: Implementation language: Go

| Field | Value |
|---|---|
| Status | Accepted (DESIGN.md decision 26) |
| Date | 2026-12-18 |
| Design sections | DESIGN.md §2.3, §4.3, §11 |
| Requirements affected | FR-001–FR-011, NFR-004, NFR-007 |

## Context
Intake is an orchestrator: it fetches artifacts, verifies signatures, drives Docker, speaks MCP over stdio, and writes reports. It ships as a binary that a CI job or a developer runs (§11), plus small helpers inside containers (`intake-analyze`, `intake-sinkhole`, `intake-replay`). It depends on MCP Bulwark only through Bulwark's CLI and files (ADR-0001), so sharing Bulwark's language is a convenience, not a requirement.

## Options considered
| Option | Docker | Sigstore | MCP | Distribution | Fit with NFRs |
|---|---|---|---|---|---|
| **Go** | Docker's own Engine API client is Go | `sigstore-go` library | Official Go SDK (Bulwark uses it); Intake mostly needs raw JSON-RPC framing anyway | Single static binary; helpers are tiny static binaries in a scratch-based image | Memory-safe parsing of hostile archives (NFR-007); fast startup (NFR-004); same toolchain, CI, and release pipeline as Bulwark |
| Python | Docker SDK for Python | `sigstore-python`, `pypi-attestations` (native PEP 740) | Official SDK | Needs a Python runtime on the host and in helper images | PEP 740 handling is easiest here; otherwise heavier to distribute and slower to start |
| TypeScript | Community clients | `sigstore-js` | Reference SDK | Needs Node | No advantage for an orchestrator |
| Rust | Community clients | `sigstore-rs` | Official SDK | Single binary | Strong safety, slower iteration and review |

## Decision
We will write Intake and its in-container helpers in **Go**, with the same release pipeline as Bulwark (decision 24).

## Consequences
- **Easier:** one static binary; the Engine API client and `sigstore-go` are first-party Go; reviewers who know Bulwark's codebase can read Intake's.
- **Harder:** PEP 740 attestation objects have their best tooling in Python. If no Go path exists, PyPI verification runs the `pypi-attestations` CLI inside a C1-style container. (Resolved in spec 009: a Go path exists. PEP 740 attestations are converted to Sigstore bundles and verified with `sigstore-go`.)
- **Revisit if:** Bulwark exposes a stable Go library (then direct import becomes possible, ADR-0001 option B).
