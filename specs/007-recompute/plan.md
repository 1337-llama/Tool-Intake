# Plan 007

| Package | Role |
|---|---|
| `internal/replay` | Parses a transcript into exchanges and serves them over stdio |
| `cmd/intake-replay` | The C5 stand-in server; built into `intake-tools` |
| `internal/recompute` | Starts C5 (`runphase.Drive` without process recording), compares observations, produces findings |
| `internal/runphase` | `Drive` extracted from `Run` so C4 and C5 share the session and the reads of Bulwark's state |
| `internal/sandbox` | `Validate` refuses any network for the recompute role |
| `lab/fixtures/npm-mcp-observed-rewrite` | T-12 fixture: rewrites Bulwark's observation inside C4 |

## Decisions made while building
- **Client-side transcript.** C4's transcript is what Bulwark forwarded to the client, not what the server wrote. Bulwark in `warn` mode forwards listings unchanged, so replaying the forwarded bytes reproduces the observation; the Docker test confirms identical fingerprints, snapshots, and findings for the benign fixture over repeated runs.
- **Gateway-originated requests.** Bulwark sends its own `server/discover` only before a modern request that isn't one, and re-checks a listing only when its view is stale (5 min by default). The scripted client discovers and lists first, so neither happens in a normal session; the replay still answers a repeated request from the earlier response in case it does.
- **Late responses.** The scripted client is sequential, so a response that arrives after the client's next request was late (the client timed out). The replay sends it at the same point, so Bulwark sees the same sequence in C5 as in C4.
- **Bulwark into C5.** C5 has a read-only rootfs, so the archive copy used for C3 doesn't work; the pinned binary is bind-mounted read-only instead.
- **No Bulwark import.** The observation format is decoded by Intake's own structs, read from Bulwark's `internal/registry/observed.go` at the pinned commit, so Bulwark stays a CLI-and-files dependency.
