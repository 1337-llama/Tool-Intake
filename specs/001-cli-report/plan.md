# Plan 001

| Package | Role |
|---|---|
| `cmd/intake` | `main`: calls `cli.Run(os.Args[1:], stdin, stdout, stderr)` and exits with its code |
| `internal/cli` | Command dispatch, usage, exit codes (`ExitOK=0`, `ExitError=1`, `ExitUsage=2`, `ExitBlock=3`) |
| `internal/version` | Intake version (set by `-ldflags`), pinned Bulwark version, rule-table version |
| `internal/termsafe` | `String` (escape hidden code points), `Markdown` (also escape Markdown metacharacters) |
| `internal/report` | Schema v1 types, `Validate`, `StandardLimits`, `RenderMarkdown` |
| `internal/hostinfo` | `Isolation(goos, runtimeName)` → `guaranteed` / `not-guaranteed` |
| `internal/manifest` | `NewRunID(now, rand)`, `Manifest` type, `Phase` start/end, `WriteAtomic` |

**Dependencies:** standard library only. The schema-agreement test parses `schemas/report.v1.json` and walks its `required` lists against the Go struct tags with reflection, instead of pulling in a JSON Schema library.

**Tests:** table tests per AC; an exhaustive code-point test for `termsafe` (as in Bulwark's own test); golden files for `RenderMarkdown`.
