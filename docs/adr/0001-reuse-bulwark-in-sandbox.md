# ADR-0001: Reuse MCP Bulwark by running it inside the sandbox

| Field | Value |
|---|---|
| Status | Accepted (DESIGN.md decision 3) |
| Date | 2026-12-09 (decision); 2026-12-16 (this record) |
| Design sections | DESIGN.md §1.1, §2.3, §5.1, §6.3, §7 |
| Requirements affected | FR-007, FR-011, NFR-003, NFR-001 |

## Context
Intake's main output is a baseline that MCP Bulwark loads on the host (G5). For that to work, the fingerprints Intake hands over must be **byte-identical** to the ones Bulwark computes (NFR-003). Bulwark's fingerprints are `sha256` over canonical JSON (JCS with a documented deviation for numbers), over whole tool, prompt, resource-template, and metadata objects. Its analyzers (`unicode.hidden`, `text.imperative`, `text.cross_reference`, `schema.side_channel`) are also what Intake's reviewers want to see in the report.

Facts that constrain the choice (from Bulwark's code at `v0.2.0`; see the [research note](../research/2026-12-verify-sweep.md) §A):
- The analyzers and the fingerprint code are in Go `internal/` packages, so another module can't import them.
- `bulwark tools approve --all --fingerprints FILE` already accepts a `tools list --json` file and approves only items whose host-observed fingerprint matches it.
- Bulwark's file formats may change during 0.x, with a migration or a clear error.
- `bulwark wrap` starts the server as a child process with the same user ID.

## Options considered
| Option | Pros | Cons | Fit with NFRs |
|---|---|---|---|
| **A. Run `bulwark wrap` inside the sandbox**, pinned per Intake release | Fingerprints and analyzers are Bulwark's own, so they can't drift. No Bulwark change for the handoff. Prompts and resource templates come with Bulwark v0.2 | Intake depends on Bulwark's 0.x file formats; each Intake release pins one Bulwark version. Bulwark and the subject share a container and a user ID (see Consequences) | NFR-003 by construction; NFR-001 unaffected (Bulwark is trusted code inside the untrusted boundary) |
| B. Bulwark exports a library (move fingerprinting and analyzers out of `internal/`) | Intake calls the code directly, no subprocess, no observation-file parsing | Needs a Bulwark change and a public Go API to keep stable; Intake then has to compute fingerprints over what it read, outside Bulwark's own MCP handling | NFR-003 holds only if both use the same library version and the same parsing of server output |
| C. Reimplement fingerprints and analyzers in Intake | No dependency on Bulwark at all | Two implementations of a canonical-JSON hash with a number deviation will drift; every Bulwark analyzer change must be copied | NFR-003 at risk; needs a permanent cross-check test |
| D. No sandbox observation: let the host's Bulwark pin at first use, Intake only reports | Simplest | It is exactly the trust-on-first-use gap the project exists to close (IDEA "Problem") | Fails G5 |

## Decision
We will run the subject as `bulwark wrap --mode warn --server-id <subject> -- <exact launch command>` inside the sandbox, with the Bulwark binary installed in the sandbox image **by digest** and one Bulwark version named per Intake release (starting with **v0.2.0**). Intake reads Bulwark's observation file and `tools list --json` output, and exports the latter as `fingerprints.json`.

## Consequences
- **Easier:** NFR-003 holds by construction; the handoff needs no Bulwark change; Bulwark's analyzer improvements reach Intake by bumping one pin.
- **Harder:** Intake must parse Bulwark's observation file (`schema_version: 1`) and fail closed on any other version. A Bulwark upgrade is an Intake release.
- **New threat (T-12):** because `bulwark wrap` runs the subject with its own user ID, the subject can write Bulwark's state directory and could rewrite the observation file, for example to show a benign snapshot in the report while the fingerprints file lists the definition the host will later see. The host-side match in `approve --all` does not catch this, because a matching fingerprint is exactly what the attacker wants. Mitigated by DESIGN.md decision 13 (2026-12-17): the scripted client's transcript is replayed through the pinned Bulwark in a subject-free container, a mismatch blocks the run, and the bundle uses only that recomputed output. A separate-UID child mode remains a proposal for Bulwark.
- **Command identity:** `approve --all` never covers the command, and the sandbox's `command_digest` won't match the host's, so the host approves the command as a separate step (§5.1, Q5).
- **Revisit if:** Bulwark publishes a stable library API (option B becomes cheap), or Bulwark adds a mode that runs the child under a different user ID (removes T-12 at the source).
