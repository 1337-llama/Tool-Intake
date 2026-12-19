# Tool Intake

> Pre-install vetting for AI agent extensions (MCP servers, agent skills, plugin packages): provenance checks, static and sandboxed dynamic inspection, version diffs, and a vetted baseline for MCP Bulwark to load at runtime.

**Theme:** Securing AI · **Stage:** 3: Build (design approved 2026-12-18)

## Documents
| Doc | Status | What it is |
|---|---|---|
| [IDEA.md](IDEA.md) | Ready for design | Problem, goals, scope, success metrics |
| [DESIGN.md](DESIGN.md) | Approved (v1.0.0) | Requirements, pipeline, Bulwark handoff, sandbox, threat model, and spec backlog, to be finished section by section with Claude |
| [CLAUDE.md](CLAUDE.md) | Active | Project context and guardrails for Claude |
| [docs/bench/](docs/bench/README.md) | Published | Benchmark results over the lab corpus (detection and false-positive rates with intervals) |

## The core idea in one picture

```
 package ──► provenance ──► static checks ──► sandbox run ──► diff vs. last approved
                                                                  │
                         intake report + pin file + starting policy ◄┘ ──► human approval ──► MCP Bulwark
```

## Next steps
1. Build specs 001–012 in order (DESIGN.md §15), one pull request each.
2. Decide whether to file the [Bulwark proposal](docs/proposals/bulwark-command-identity-and-stable-formats.md).

## Origin
This project started in the maintainer's idea hub and moved here with its history when the design began. The shared workflow (`docs/WORKFLOW.md`), templates (`templates/`), and hard rules (`CLAUDE.md`) were copied over so this repo stands on its own.
