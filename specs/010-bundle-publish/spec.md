# Spec 010: Handoff bundle, `publish`, `export`, catalog layout, Bulwark round trip

| Field | Value |
|---|---|
| Status | Done |
| Traces to | FR-011, FR-017, NFR-003; T-05, T-08, T-19; DESIGN.md §6.3, §6.4, UC-07, ADR-0002 |
| Milestone | M4 |
| Depends on | 007, 008 |

## Summary
A run that reached the recompute leaves a handoff bundle: C5's fingerprints, the launch command, the Bulwark version, and suggested `arg_roles` and deny rules. `intake export` gives a Bulwark host the bundle; `intake publish` puts the whole run into a catalog working tree for a pull request. A Docker test approves a separately installed copy of the server from the bundle and checks that Bulwark then shows every tool.

## Acceptance criteria (EARS)
- **AC-1:** WHEN the recompute succeeds, THE run directory SHALL also hold `bulwark-version.txt`, `suggested-config.yaml`, and `suggested-deny.rego`.
- **AC-2:** `suggested-config.yaml` SHALL be a Bulwark configuration fragment (`version: 1`, `servers.<id>.arg_roles`) whose roles (`egress_url`, `fs_path`, `recipient`) are guessed from each tool's argument names and JSON Schema `format`, marked as a suggestion, and written with a YAML encoder so untrusted names can't break the document.
- **AC-3:** `suggested-deny.rego` SHALL contain only a `deny` rule (T-08): the server's `egress_url` arguments may target only hosts the run phase tried or the script declares; host names that aren't plain DNS names or addresses SHALL be left out; with no hosts, every `egress_url` is denied.
- **AC-4:** `intake export <run> --bulwark DIR` SHALL copy the bundle (fingerprints, launch, Bulwark version, suggestions, report, lockfile) and no evidence into a new or empty directory; it SHALL refuse a `block` verdict, a run without recomputed fingerprints, and any non-regular file.
- **AC-5:** `intake publish <run> --catalog DIR` SHALL copy the whole run directory to `<ecosystem>/<name>/<version>/` (npm scope as one level, PEP 503 PyPI names), never overwrite an existing version, refuse `block` verdicts, `dir:` subjects, unsafe names, and symlinked catalog directories, and write through a temporary directory and a rename.
- **AC-6:** Neither command SHALL run git, commit, push, or merge (FR-017).
- **AC-7:** A Docker test SHALL install the vetted server separately (standing in for the agent host), start it under `bulwark wrap --mode enforce` (no tools listed), approve from the bundle with `tools approve --all --fingerprints` and the command approval, start it again with the suggested configuration and deny rule loaded, and see every tool listed and a call to an unseen egress host blocked by the suggested rule (NFR-003, T-05).
- **AC-8:** THE repository SHALL ship a catalog README and CODEOWNERS template stating the required forge settings (ADR-0002, T-19).

## Out of scope
Opening the catalog pull request (the GitHub Action, spec 012). Labels for Bulwark's taint tracking (the operator's call).
