# Tool Intake

> Pre-install vetting for AI agent extensions (MCP servers, agent skills, plugin packages): provenance checks, static and sandboxed dynamic inspection, version diffs, and a vetted baseline for MCP Bulwark to load at runtime.

**Theme:** Securing AI · **Stage:** 1: Design (§1–§2 agreed; not yet in the idea hub's build order)

## Documents
| Doc | Status | What it is |
|---|---|---|
| [IDEA.md](IDEA.md) | Ready for design | Problem, goals, scope, success metrics |
| [DESIGN.md](DESIGN.md) | Draft: §1–§2 agreed, §3, §4, §7 drafted | Requirements, pipeline, Bulwark handoff, sandbox, threat model, and spec backlog, to be finished section by section with Claude |
| [CLAUDE.md](CLAUDE.md) | Active | Project context and guardrails for Claude |

## The core idea in one picture

```
 package ──► provenance ──► static checks ──► sandbox run ──► diff vs. last approved
                                                                  │
                         intake report + pin file + starting policy ◄┘ ──► human approval ──► MCP Bulwark
```

## Next steps
1. Review §3, §4 and §7, then continue `DESIGN.md` with §5–§6, following [docs/WORKFLOW.md](docs/WORKFLOW.md#stage-1-design).
2. Early ADRs to write: **reuse of MCP Bulwark in the sandbox** and **sandbox technology**.
3. Resolve every `VERIFY:` item before the design review.

## Origin
This project started in the maintainer's idea hub and moved here with its history when the design began. The shared workflow (`docs/WORKFLOW.md`), templates (`templates/`), and hard rules (`CLAUDE.md`) were copied over so this repo stands on its own.
