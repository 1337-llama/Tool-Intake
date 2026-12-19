# Plan 011

| Package or path | Role |
|---|---|
| `lab/corpus/` | `corpus.yaml` and 25 fixtures, each a self-contained npm package with a shared `mcp.js` stdio helper |
| `internal/bench` | `Load`, `Score`, `Wilson`, `Run`, `Markdown`; corpus lint test; Docker test on a three-fixture subset |
| `internal/cli` | `intake bench` (the last planned command) |
| `Makefile` | `make bench` |
| `.github/workflows/bench.yml` | Benchmark on relevant pull requests and on demand |
| `docs/bench/` | Published results |

## Decisions made while building
- **What "detected" means.** A malicious fixture counts only when a check aimed at its technique fired and the verdict sends it to a person. A fixture flagged for an unrelated reason (for example the sandbox-detection fixture, which static analysis marks for using sockets) is not counted as caught, so the rate can't be inflated by noisy checks. The per-fixture table still shows every medium and high check.
- **Known misses are kept in.** The delayed-payload, typosquat, and sandbox-detection fixtures are expected to evade v0.1, matching the limits every report states. Dropping them would make the numbers look better and say less.
- **Runs are interleaved.** All fixtures run once before any reruns, so a rerun can't reuse warm state from the run just before it.
- **Scripts sit outside the package.** A script inside the package would be analyzed as part of it.
- **The corpus is written by hand, not generated at test time,** so a reviewer can read exactly what each fixture does.
