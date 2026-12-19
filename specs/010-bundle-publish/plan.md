# Plan 010

| Package | Role |
|---|---|
| `internal/bundle` | `SuggestConfig`, `SuggestDeny`, `Export`, `Publish` |
| `internal/check` | Writes the bundle files after the recompute |
| `internal/cli` | `intake export`, `intake publish` |
| `internal/differ` | `NoLinks` exported for `Publish` |
| `templates/catalog/` | Catalog README and CODEOWNERS |

## Decisions made while building
- **Refuse `block`.** A blocked package has nothing to hand to a host or a catalog of approved versions; the report stays in the run directory for the reviewer.
- **Round trip inside the sandbox.** The "host" side of the test runs in a hardened container from a second, independent install of the same package, so the test needs no subject code on the real host and still exercises Bulwark's own `enforce` path and its own fingerprinting.
- **What the round trip showed.** Bulwark needs the `initialize` response before the first listing in a 2025-11-25 session; a client that pipelines `tools/list` gets `-32022`. Intake's scripted client already waits, so only the test's shell client needed a pause.
- **Deny suggestion checked for real.** The test loads `suggested-config.yaml` (plus a `policy.dirs` line) and `suggested-deny.rego` into Bulwark; a call with a URL the sandbox never saw is blocked by `policy:intake-egress-<server>`.
