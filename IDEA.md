# Tool Intake: Idea Brief

| Field | Value |
|---|---|
| Status | Ready for design |
| Theme | Securing AI |
| Working name | Tool Intake (placeholder; check for collisions before publishing) |
| Last updated | 2026-12-16 |

## Elevator pitch

Tool Intake is **pre-install vetting for AI agent extensions**: MCP servers, agent skills, and plugin packages. Before a tool reaches an agent, Intake checks where it came from, reads what it claims to do, runs it in a sandbox to see what it actually does, and writes an intake report (signed from v0.2). Approved tools leave with a **pin file and a starting policy for MCP Bulwark to load** (the pins go in through `bulwark tools approve --all --fingerprints`, which needs no Bulwark change; policy is a reviewed suggestion, see DESIGN §6.3), so the runtime gateway starts from a vetted baseline instead of trust on first use.

## Problem

- **Agent extensions are a new software supply chain.** Teams install MCP servers and skills from npm, PyPI, container registries, and Git with one command, often with broad file, shell, and network access.
- **Existing package scanners don't read the agent-facing parts.** Tool descriptions, prompt templates, and skill instruction files are where tool poisoning hides, and general malware scanners treat them as plain text.
- **Runtime approval lacks evidence.** MCP Bulwark hides new tools in `enforce` mode until a reviewer approves them, and pins them automatically in `learn` mode. Either way the pin records whatever the tool looked like at first sight, and the reviewer has little to go on beyond the tool definition.
- **Install time has its own attack surface.** Install scripts and first-run behavior execute before any tool call is made, so a call-level gateway never sees them.

## Why now

- Public MCP server registries and skill marketplaces are growing quickly, and most listings carry no provenance. The official MCP registry is still in preview and verifies namespace and package-name ownership only, with no signatures or build provenance ([research note](docs/research/2026-12-verify-sweep.md) §B3).
- Package ecosystems now offer build provenance that can be checked automatically (for example npm provenance attestations and PyPI attestations from Trusted Publishing, both built on Sigstore). Both are generally available; the verification commands and endpoints are in DESIGN §1.1.
- Malicious-package campaigns on npm and PyPI are a steady, well-documented trend, and agent tooling is an attractive new target.

## Target users

| Persona | Need | How they use it |
|---|---|---|
| **Platform / AI enablement engineer** (primary) | Offer an approved catalog of agent tools | Runs Intake in CI on every requested tool; publishes approved pins and policies |
| **Security reviewer** | Evidence to approve or reject a tool quickly | Reads the intake report: provenance, findings, observed behavior, diff from the last approved version |
| **Developer using agents** | Know a tool is safe before installing it | Runs `intake check <package>` locally |

## Vision (12 months)

An open intake pipeline and benchmark for agent extensions. Any team can put it in front of their agent tool catalog, and every approval comes with a reproducible report and a ready-to-load MCP Bulwark baseline.

## Goals

- **G1 Provenance.** Resolve the package and verify its signatures and build attestations where the ecosystem supports them. Report clearly when none exist.
- **G2 Static inspection.** Analyze install scripts, code, and the agent-facing surface (tool definitions, prompts, skill files) for known risky patterns.
- **G3 Dynamic inspection.** Install and start the tool in an isolated sandbox, list its tools, run scripted calls, and record file, process, and network activity.
- **G4 Version diffing.** Compare a new version with the last approved one and highlight new capabilities, new egress, and changed descriptions.
- **G5 Bulwark handoff.** Emit a pin file and a least-privilege starting policy that MCP Bulwark can import.
- **G6 Benchmark.** A labeled corpus of benign and deliberately malicious (harmless, lab-only) tool packages, with published detection results.

## Non-goals

- **NG1** Not a runtime gateway. Enforcement during use stays in MCP Bulwark.
- **NG2** Not a general malware scanner or antivirus for arbitrary packages.
- **NG3** No guarantee of safety. A clean report means "no findings with these checks", and the report says so.
- **NG4** No scanning of third-party registries at scale. It vets tools a team asks for, one at a time.

## Scope

### MVP (v0.1)
- Package sources: npm and PyPI MCP servers, plus local directories
- Provenance checks where available, with an explicit "no provenance" finding otherwise
- Static checks: install scripts, obfuscation indicators, shell and network calls, hidden instructions and invisible Unicode in tool definitions
- Sandbox run in a container with no outbound network by default and egress logging when allowed; scripted `tools/list` and sample calls
- Intake report (Markdown + JSON) and a Bulwark pin file
- Lab corpus of about 20 packages (benign and malicious, labeled)

### Later (v0.2+)
- Container images and Git sources; agent skill bundles
- Signed intake reports (Sigstore) that Bulwark verifies before loading pins
- A stronger sandbox (for example gVisor or microVMs) and syscall tracing
- LLM-assisted review of tool descriptions, always as a flagged suggestion
- An approved-catalog service with version pinning

## Key capabilities

1. **Vet before trust.** Pins are created from a reviewed baseline, not from first contact.
2. **Reads the agent-facing surface.** Tool descriptions and prompts get the same scrutiny as code.
3. **Shows behavior, not only code.** The sandbox run records what the tool actually touched.
4. **Diffs every update.** Reviewers see what changed since the last approval.
5. **Hands off to runtime.** The output is designed to load into MCP Bulwark.

## Prior art and differentiation

| Existing tool / approach | What it does well | Gap this project fills |
|---|---|---|
| MCP-specific scanners (for example Snyk Agent Scan, formerly mcp-scan) | Scan MCP servers and agent skills found in agent configs for prompt injection, tool poisoning, toxic flows, and malicious skill payloads | Runs stdio servers on the host to read their tools and sends descriptions to a remote API; no package provenance or sandboxed install run ([research note](docs/research/2026-12-verify-sweep.md) §C1) |
| Package malware scanners (for example GuardDog, Socket) | Detect malicious npm/PyPI packages | GuardDog has no rules for tool definitions, prompts, or skills. Socket's own MCP-security glossary (checked 2026-12-18, https://socket.dev/glossary/mcp-security.md) describes its package firewall as answering whether an artifact is known-bad, "not 'is this tool description lying'"; it claims no tool-description scanning |
| OpenSSF Package Analysis | Dynamic analysis of packages in a sandbox | General purpose; no MCP tool enumeration or agent-specific checks. **Design reference.** |
| OpenSSF Scorecard | Project security posture signals | Repository health, not package behavior |
| MCP Bulwark | Runtime pinning, policy, and audit | Starts at first use. **Intake provides its vetted baseline.** |

## Success metrics

| Metric | Target (refine in design) | How measured |
|---|---|---|
| Malicious packages in the lab corpus flagged | ≥ 90% | Benchmark run |
| Benign packages flagged high-severity | ≤ 10% | Benchmark run |
| Intake time per package (MVP sources) | < 3 minutes | CI timing |
| Approved tools that load into Bulwark without edits | 100% | Integration test |
| Sandbox escapes or real outbound traffic during lab runs | 0 | Egress logs |

## What this project demonstrates

| Area | Evidence in this project |
|---|---|
| Security depth | Software supply chain security, provenance and attestation, sandboxing, malicious package analysis |
| AI/ML engineering | Agent-specific attack surface (tool poisoning, prompt templates), benchmark design |
| Software engineering | Multi-ecosystem package handling, container isolation, report schemas, CI integration |
| Engineering leadership | A gate that fits an approval workflow and produces evidence reviewers can act on |

## Risks and open questions

- **R1 Running untrusted code.** The sandbox is the riskiest component. *Mitigation:* no network by default, disposable containers, threat model of the sandbox itself before any code; lab fixtures are harmless by design.
- **R2 Evasion.** Malicious packages can detect sandboxes or delay behavior. *Mitigation:* document this limit honestly (NG3); diffing and runtime enforcement are separate layers.
- **R3 Overlap with existing scanners.** *Mitigation:* survey before design and reuse where possible; differentiate on the agent surface and the Bulwark handoff.
- **Q1** Language: Go (matches MCP Bulwark and may share its analyzers) or Python? Bulwark's analyzers live in Go `internal/` packages and can't be imported from another module, so reuse is by running Bulwark (DESIGN decision 3).
- **Q2** Sandbox: plain containers for the MVP, or gVisor from the start?
- **Q3** Which provenance formats can actually be verified today for npm and PyPI?
- **Q4** Report format: a custom JSON schema, or an existing attestation format (for example in-toto)?

## Maintainer notes

<!-- Your thoughts, edits, and field experience go here. -->
