# Tool Intake

> Pre-install vetting for AI agent extensions (MCP servers, agent skills, plugin packages): provenance checks, static and sandboxed dynamic inspection, version diffs, and a vetted baseline for MCP Bulwark to load at runtime.

**Theme:** Securing AI · **Stage:** 0: Idea (proposed; not yet in the build order)

## Documents
| Doc | Status | What it is |
|---|---|---|
| [IDEA.md](IDEA.md) | Draft | Problem, goals, scope, success metrics. Edit freely. |
| [CLAUDE.md](CLAUDE.md) | Active | Project context and guardrails for Claude |

`DESIGN.md` is created from [templates/DESIGN_TEMPLATE.md](../templates/DESIGN_TEMPLATE.md) once `IDEA.md` reaches `Ready for design`.

## The core idea in one picture

```
 package ──► provenance ──► static checks ──► sandbox run ──► diff vs. last approved
                                                                  │
                         intake report + pin file + starting policy ◄┘ ──► human approval ──► MCP Bulwark
```

## Next steps
1. Edit `IDEA.md`: cut what you don't believe in and add your own notes.
2. Ask Claude to stress-test the idea (prompt in [docs/WORKFLOW.md](../docs/WORKFLOW.md#stage-0-idea)).
3. Resolve the `VERIFY:` items in the prior-art and "Why now" sections before starting the design.
