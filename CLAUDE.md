# Instructions for Claude: Tool Intake

Read the root `CLAUDE.md` first. Its hard rules apply here.

## Current stage
**Stage 1: Design.** `DESIGN.md` is a seeded skeleton, worked one section at a time per `docs/WORKFLOW.md`. **No implementation code yet.**

## Project context
Pre-install vetting for AI agent extensions (MCP servers, agent skills, plugin packages): provenance checks, static and sandboxed dynamic inspection, version diffs, and a vetted baseline for MCP Bulwark to load at runtime.

## Domain guardrails
- **Untrusted code runs only in the sandbox.** No network by default; disposable containers; no host mounts beyond a read-only package directory.
- **Malicious fixtures are lab-only.** Test packages in `lab/` are clearly labeled, harmless in effect, and never published to a public registry.
- **A clean report is not a safety guarantee.** Reports must say which checks ran and what they cannot detect.
- **Bulwark is a dependency, not a fork.** Reuse MCP Bulwark through its CLI and file formats; check claims about Bulwark against its own DESIGN.md and README.
- **Flag uncertainty.** Tool names, feature sets, and format versions in the prior-art table are marked `VERIFY:` where unchecked. Never present them as confirmed.
