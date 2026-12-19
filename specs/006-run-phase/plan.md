# Plan 006

| Package | Role |
|---|---|
| `internal/engine` | `Attach` (HTTP hijack of `/containers/{id}/attach`), `Exec` with bounded output; stdout/stderr demultiplexing |
| `internal/mcpclient` | The scripted client: discovery with fallback, paginated lists, sample calls, refusal of server requests, bounded transcript |
| `internal/script` | Per-subject script v1 (strict YAML), `Expected(host, port)`, launch command from script or metadata |
| `internal/static` | `Manifest.Bin`: npm `bin` entries and Python console scripts, read from the artifact without running it |
| `internal/install` | Copies the pinned Bulwark into C3 as `/opt/intake/bulwark` (root-owned) |
| `internal/runphase` | Starts C4, drives the session, reads Bulwark's view with `exec`, records processes and network, produces findings |
| `Makefile` | `make bulwark` builds Bulwark from a pinned commit for the Docker tests and the release |
| `lab/fixtures/npm-mcp-notes` | Benign plain-Node MCP server that also tries one undeclared connection, for the Docker test |

## Decisions made while building
- **Scratch directory.** I1 holds the installed subject under `/tmp`, so C4 can't use a tmpfs there as C1 does. C4 and C5 mount their tmpfs at `/run/intake` instead and set `HOME` to it.
- **Reading Bulwark's state.** Bulwark keeps its state on C4's tmpfs, which disappears when the container stops, so Intake reads it with `docker exec` before closing stdin. Process recording stops before those execs so Intake's own commands are not reported.
- **Exit code 3.** `bulwark tools list` exits 3 when items need review, which is the normal state before anyone approves them. It is accepted, like 0.
- **Bulwark binary.** Built from commit `0ee8948746ee7525b394b6260ee0909abe37ac17` with `CGO_ENABLED=0`; the Makefile pins it. (Spec 012 replaced this with the signed v0.2.0 release binary, pinned by hash.)
- **No deadlock on stdio.** Docker's attach stream is unbuffered, so refusing a server request in the reader would block if the server is also blocked writing. Refusals are sent from a goroutine, and the reader drains output after the session ends.
