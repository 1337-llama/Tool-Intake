# Draft proposal to MCP Bulwark: command identity and stable formats

| Field | Value |
|---|---|
| Status | **Draft, not filed.** For the maintainer to review and file on the Bulwark repository if wanted |
| Date | 2026-12-18 |
| From | Tool Intake design (DESIGN.md Q5, Q7, decision 13) |

## 1. Match a command by `argv` across hosts (Q5)
**Today** (Bulwark `v0.2.0`, `internal/state/state.go`): `command_digest` hashes `{argv, executable, executable_sha256}`, where `executable` is the absolute path of `argv[0]`. A vetting tool that observes a server in a sandbox produces a different digest from the agent host whenever the launcher's path or binary differs, so `tools approve --all` can't carry the command approval, and the operator approves it by hand after `tools diff --command`.

**Ask:** an option for `tools approve --command` to accept an expected `argv` (for example `--argv-file FILE`) and approve the host's observed digest only if the host's `argv` equals it exactly. The host still computes and stores its own digest; nothing about the gateway's runtime check changes.

## 2. Run the wrapped server under a separate user ID (decision 13, option b)
**Today:** `bulwark wrap` starts the server as a child process with the gateway's own user ID (it only sets a process group), so the server can write the gateway's state directory, including the observation file. Tool Intake works around this by recomputing fingerprints in a second, subject-free container.

**Ask:** an optional `--run-as UID:GID` for `wrap` (when the gateway has the privilege to drop to it), so the state directory can be made unwritable by the server.

## 3. Treat two formats as stable interfaces (Q7)
**Today:** Bulwark's DESIGN.md §11 allows format changes during 0.x with a migration or a clear error. `tools list --json` has no version field; the observation file has `schema_version: 1`.

**Ask:** add a version field to `tools list --json`, and list it and the observation file among the formats that 1.0 will keep stable.
