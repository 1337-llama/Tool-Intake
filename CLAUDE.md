# Instructions for Claude: Tool Intake

This repository holds Tool Intake, a portfolio-grade security engineering project that started in the maintainer's idea hub. It goes through the stages in `docs/WORKFLOW.md`: **Idea → Design → Specs → Build → Graduate**.

## Hard rules

1. **No personal information, ever.** Do not add names, employers, email addresses, locations, certifications, or biographical details to any file, commit message, or PR. Refer to the owner as "the maintainer". Personal background belongs in a resume, not this repo.
2. **Respect stage gates.** Do not write implementation code for a project until its `DESIGN.md` has status `Approved` and the relevant spec in `specs/` has status `Ready`. Before that, the deliverables are documents.
3. **Use fictional sample data only.** Use `Example Corp` / `example.com`, documentation IP ranges (RFC 5737: `192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`), and obviously fake credentials (`AKIAEXAMPLE…`). Never use real organizations, people, or customer data.
4. **Offensive content is lab-only.** Attack emulation uses public, well-known tooling (for example Atomic Red Team) in isolated labs. Do not write novel malware, weaponized exploits, or anything aimed at real third-party systems. Malicious test fixtures, such as poisoned MCP servers, must be clearly labeled, harmless in effect, and confined to `lab/` directories.
5. **Respect licensing.** Do not paste copyrighted standard text (for example ISO/IEC 42001 controls) into the repo. Cite clause and control IDs and write original paraphrases. NIST publications are public domain and may be quoted with citation.

## How to collaborate on design documents

- **Work one section at a time.** Before filling a section, read `IDEA.md`, the related sections, and any ADRs. Then ask the maintainer the questions under "Questions to resolve", up to about 5 at a time, before you write.
- **Make recommendations.** For each open choice, state the options briefly, recommend one, and explain why. Record each resolved choice in the Decision Log, and write a full ADR (`templates/ADR_TEMPLATE.md`) for significant decisions.
- **Write testable requirements.** Number them (`FR-001`, `NFR-001`) and make each one verifiable. Specs trace back to these IDs.
- **Cite standards precisely.** Give the name, version, and section or ID (for example "OWASP Top 10 for LLM Applications 2026, LLM01", "NIST SP 800-53 Rev. 5 AU-9").
- **Flag uncertainty.** Mark any fact you are not sure of with `VERIFY:` and say what to check. Never invent standard IDs, API names, library features, or statistics. Resolve `VERIFY:` items before a design is approved.
- **Keep it current.** Update the document control table (version, date, status) whenever you change a design doc.

## Style

- Write concise technical prose. Prefer tables and diagrams (Mermaid renders on GitHub) to long paragraphs.
- Every design choice needs a reason. "Alternatives considered" sections are required, not optional.
- These are portfolio projects, so show engineering judgment: explicit non-goals, honest prior-art comparisons, measurable success criteria, and threat models of the tools themselves.

## Current stage
**Stage 3: Build.** `DESIGN.md` is **Approved** (v1.0.0, decision 31). The maintainer authorized Claude to write each spec in `specs/`, mark it `Ready`, and implement it, one spec per pull request, in the §15 order. Test first; keep the design and specs in sync with the code.

## Project context
Pre-install vetting for AI agent extensions (MCP servers, agent skills, plugin packages): provenance checks, static and sandboxed dynamic inspection, version diffs, and a vetted baseline for MCP Bulwark to load at runtime.

## Domain guardrails
- **Untrusted code runs only in the sandbox.** No network by default; disposable containers; no host mounts beyond a read-only package directory.
- **Malicious fixtures are lab-only.** Test packages in `lab/` are clearly labeled, harmless in effect, and never published to a public registry.
- **A clean report is not a safety guarantee.** Reports must say which checks ran and what they cannot detect.
- **Bulwark is a dependency, not a fork.** Reuse MCP Bulwark through its CLI and file formats; check claims about Bulwark against its own DESIGN.md and README.
- **Flag uncertainty.** Tool names, feature sets, and format versions in the prior-art table are marked `VERIFY:` where unchecked. Never present them as confirmed.
