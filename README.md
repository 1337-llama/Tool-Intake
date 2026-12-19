# Tool Intake

> Pre-install vetting for AI agent extensions (MCP servers, agent skills, plugin packages): provenance checks, static and sandboxed dynamic inspection, version diffs, and a vetted baseline for MCP Bulwark to load at runtime.

**Theme:** Securing AI · **Stage:** 3: Build (design approved 2026-12-18)

## Documents
| Doc | Status | What it is |
|---|---|---|
| [IDEA.md](IDEA.md) | Ready for design | Problem, goals, scope, success metrics |
| [DESIGN.md](DESIGN.md) | Approved (v1.0.x, kept in sync with the build) | Requirements, pipeline, Bulwark handoff, sandbox, threat model, and spec backlog |
| [specs/](specs/README.md) | 001–012 done | One spec per vertical slice, each with acceptance criteria and tests |
| [docs/RELEASING.md](docs/RELEASING.md) | Active | Release checklist and how to verify a release |
| [CLAUDE.md](CLAUDE.md) | Active | Project context and guardrails for Claude |
| [docs/bench/](docs/bench/README.md) | Published | Benchmark results over the lab corpus (detection and false-positive rates with intervals) |

## The core idea in one picture

```
 package ──► provenance ──► static checks ──► sandbox run ──► diff vs. last approved
                                                                  │
                         intake report + pin file + starting policy ◄┘ ──► human approval ──► MCP Bulwark
```

## Using it

Tool Intake runs on **Linux x64 with Docker Engine**. Isolation on other hosts is not guaranteed, and v0.1 doesn't support them.

```sh
make build image bulwark          # intake, the intake-tools image, and the pinned, verified MCP Bulwark v0.2.0
bin/intake check npm:@example/mcp-notes@1.4.2 --script notes.yaml --out run/   # exit 3 on block
bin/intake export run/ --bulwark bundle/       # fingerprints and suggestions for a Bulwark host
bin/intake publish run/ --catalog ../catalog   # version directory for a catalog pull request
bin/intake bench                                # the lab corpus benchmark
```

Releases (see [docs/RELEASING.md](docs/RELEASING.md)) ship a signed binary that names the `intake-tools` image by digest. The [GitHub Action](action.yml) installs a verified release, runs `intake check`, puts the report in the job summary, and runs `intake publish`. A catalog runs the Action through the [intake workflow template](templates/catalog/.github/workflows/intake.yml), which opens the pull request.

A report with no findings is not a safety guarantee. Every report lists the checks that ran and what they can't detect. The [benchmark](docs/bench/README.md) shows what the lab corpus catches and what it misses.

## Next steps
1. Merge the spec pull requests and tag v0.1.0 (the release checklist covers the one manual step: making the image package public).
2. Decide whether to file the [Bulwark proposal](docs/proposals/bulwark-command-identity-and-stable-formats.md), and raise the cross-tool shadowing gap found by the benchmark.

## License
Apache-2.0, the same license as MCP Bulwark. See [LICENSE](LICENSE).

## Origin
This project started in the maintainer's idea hub and moved here with its history when the design began. The shared workflow (`docs/WORKFLOW.md`), templates (`templates/`), and hard rules (`CLAUDE.md`) were copied over so this repo stands on its own.
