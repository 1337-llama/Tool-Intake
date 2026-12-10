# Tool Intake: Design Document

## Document control
| Field | Value |
|---|---|
| Status | Draft (seeded; 🌱 = starting material, 📝 = not yet written) |
| Version | 0.1 |
| Last updated | 2026-12-09 |
| Idea brief | [IDEA.md](IDEA.md) |
| Reviewers | Staff security engineer, platform engineer, MCP Bulwark maintainer (roles) |

### Change history
| Version | Date | Summary |
|---|---|---|
| 0.1 | 2026-12-09 | Initial skeleton: scope, draft requirements, pipeline, Bulwark handoff design, sandbox design, threat model starters, spec backlog |

> **How to use this document:** follow [docs/WORKFLOW.md](../docs/WORKFLOW.md) Stage 1. Work through each section's **Questions to resolve** with Claude, replace the seeded material with agreed content, and log decisions in §14. Sections are done in the workflow's order: §1–§2 first, then §3, §4, §7, §5–§6, §8, §9–§11, §12–§15.

---

## 1. Context and scope 🌱

### 1.1 Background
- **How MCP servers are distributed.** Most local (stdio) MCP servers are launched straight from a package registry, for example `npx -y <package>` (npm) or `uvx <package>` (PyPI), or as a container image. Without an exact version or digest, each launch can run different code.
- **What MCP Bulwark already does** (from its own design; section numbers refer to [Robust-MCP-Bulwark DESIGN.md](https://github.com/1337-llama/Robust-MCP-Bulwark/blob/main/DESIGN.md)):

| Bulwark capability | Where | Relevance to Intake |
|---|---|---|
| Modes `learn` / `warn` / `enforce`; in `enforce`, unapproved or changed tools are hidden | §5.3 | Intake supplies the evidence behind an approval |
| Fingerprints: `sha256` over canonical JSON (JCS, with a documented deviation for numbers) | §5.3 | Intake's fingerprints must match Bulwark's exactly |
| Observation file `pins/<server_id>.observed.json` (command, per-item fingerprint, snapshot, findings) | §6.4 | A ready-made, Bulwark-computed record of what a server exposes |
| `bulwark tools approve --all --fingerprints FILE` approves only items that still match the file | §6.1; spec 005 | The handoff path, with no Bulwark change needed for pins |
| Analyzers (`unicode.hidden`, `text.imperative`, `text.cross_reference`, `schema.side_channel`) in Go `internal/analyzers` | §5.4 | Not importable from another module; reachable by running Bulwark itself |
| `identity.unpinned_package` warning for `npx`/`uvx` without an exact version, or images without `@sha256:` | §5.3 | Intake should require exact versions and digests |
| Policy: Rego `deny` rules restrict, with `tool.arg_roles` from operator config | §5.6 | Intake can *suggest* deny rules and `arg_roles`; it never writes trusted policy itself |
| Stated limit: "Bulwark is not a sandbox" (AR-1) | README "Limitations" | Install-time and out-of-band behavior is Intake's job |

- **Provenance available today** (`VERIFY:` each item, with the exact verification command or API):
  - npm: registry signatures and provenance attestations, checked with `npm audit signatures`.
  - PyPI: attestations published through Trusted Publishing (PEP 740).
  - Containers: Sigstore/cosign signatures and attestations where the publisher provides them.
  - MCP registry: whether entries record publisher identity or signatures.

### 1.2 Scope
The MVP vets **one stdio MCP server package at a time**, from **npm, PyPI, or a local directory**, on a **Linux host with Docker**. The output is a report for a human reviewer plus a handoff bundle for MCP Bulwark. Container images, Git sources, agent skill bundles, and remote (HTTP) servers are out of scope for v0.1.

### 1.3 Glossary
| Term | Definition |
|---|---|
| Subject | The package version being vetted, identified by ecosystem, name, exact version, and content hash |
| Intake run | One execution of the pipeline against one subject, with a run ID |
| Finding | One result from a check: check ID, severity, location, evidence excerpt |
| Observation | What the sandbox recorded: tools, prompts, and templates exposed, plus file, process, and network activity |
| Verdict | `block`, `review`, or `no-findings`: a deterministic summary of findings. Never "safe" |
| Intake report | The human-readable and JSON record of one run |
| Handoff bundle | Files for MCP Bulwark: a fingerprints file for `tools approve --all`, the exact launch command, and suggested policy fragments |
| Baseline | The last approved intake run for the same package, used for diffs |

**Questions to resolve**
1. Is the MVP platform Linux + Docker only, or must it run on macOS (Docker Desktop) too? (Recommendation: Linux + Docker for v0.1, macOS "best effort", because sandbox guarantees differ.)
2. stdio servers only, or also remote Streamable HTTP servers? (Recommendation: stdio only. Remote servers can't be sandboxed, only probed.)
3. Is the reviewer always a human, or may a team auto-approve `no-findings` runs? (Recommendation: always human in v0.1, matching Bulwark's "approval only through the CLI" rule.)

---

## 2. Requirements 🌱

### 2.1 Functional requirements (draft)
| ID | Requirement | Priority | Source |
|---|---|---|---|
| FR-001 | The system shall resolve a subject to an exact version and a content hash, and refuse to proceed with a version range or a floating tag. | MVP | G1 |
| FR-002 | The system shall verify registry signatures and provenance attestations where the ecosystem supports them, and record `provenance: none` as a finding when none exist. | MVP | G1 |
| FR-003 | The system shall unpack the subject without executing any of its code and run static checks over install scripts, source files, and manifests. | MVP | G2 |
| FR-004 | Static checks shall include at least: install-time scripts, network and process-spawning APIs, obfuscation indicators (encoded blobs, dynamic code evaluation), and dependency count and novelty. | MVP | G2 |
| FR-005 | The system shall install and start the subject inside an isolated sandbox (§5.2) and run a scripted MCP session: `initialize`, list tools, prompts, and resource templates, and sample calls from a per-subject script. | MVP | G3 |
| FR-006 | The sandbox shall record file writes outside the working directory, processes spawned, and network connection attempts, separately for the install phase and the run phase. | MVP | G3 |
| FR-007 | The system shall run the subject under `bulwark wrap` inside the sandbox and take tool definitions, fingerprints, and analyzer findings from Bulwark's observation file. | MVP | G2, G5 |
| FR-008 | The system shall compare a run with the subject's baseline, and report added or removed tools, changed definitions (structural diff), new dependencies, new install scripts, and new network destinations. | MVP | G4 |
| FR-009 | The system shall compute a verdict (`block` / `review` / `no-findings`) from findings using a versioned, deterministic rule table. | MVP | G2, G3 |
| FR-010 | The system shall write an intake report in Markdown and JSON, listing every check that ran, every check that was skipped and why, and the verdict. | MVP | G2 |
| FR-011 | The system shall export a handoff bundle: a fingerprints file accepted by `bulwark tools approve --all --fingerprints`, the exact launch command, and suggested `arg_roles` and Rego `deny` fragments based on observed behavior. | MVP | G5 |
| FR-012 | The project shall include a lab corpus of benign and malicious (harmless, labeled) packages, and a benchmark command that reports detection and false-positive rates. | MVP | G6 |
| FR-013 | Intake reports shall be signed (Sigstore), and Bulwark shall be able to verify a report before approving. | Later | G5 |
| FR-014 | The system shall vet container images and Git sources. | Later | — |
| FR-015 | The system shall vet agent skill bundles (instruction files plus scripts). | Later | — |
| FR-016 | An LLM reviewer shall summarize findings and flag suspicious descriptions, as suggestions only, never changing the verdict. | Later | — |

### 2.2 Non-functional requirements (draft)
| ID | Category | Requirement | Measure |
|---|---|---|---|
| NFR-001 | Isolation | No subject code runs outside the sandbox, including during unpacking and static analysis | Test: subject with a malicious install script; host canary untouched |
| NFR-002 | Isolation | No real outbound network traffic from the sandbox unless egress is explicitly enabled for that run | Egress log + host firewall counter in CI |
| NFR-003 | Fidelity | Fingerprints in the handoff bundle are byte-identical to what Bulwark computes on the host | Integration test: approve via bundle, then `enforce` shows every tool |
| NFR-004 | Performance | One intake run (MVP ecosystems, no egress) completes in < 3 minutes on a CI runner | CI timing |
| NFR-005 | Reproducibility | Two runs on the same subject with the same Intake version give the same static findings and the same verdict | Rerun test |
| NFR-006 | Honesty | Every report lists the checks that ran and the known limits (sandbox evasion, time-delayed behavior) | Report schema + golden test |
| NFR-007 | Robustness | Hostile inputs (archive bombs, huge tool lists, deep JSON) cannot crash Intake or exhaust the host; limits fail closed with a finding | Fuzz + limit tests |
| NFR-008 | Terminal safety | Untrusted text in reports is escaped before display | Test with control characters and bidi text |

### 2.3 Constraints and assumptions
- Bulwark v0.2.0 or later is installed in the sandbox image (`VERIFY:` the observation file and `--all --fingerprints` formats are stable across Bulwark releases, or pin a Bulwark version per Intake release).
- Intake is written in **Go**, matching Bulwark (decided in Bulwark ADR-0003), unless §13 shows a reason not to.

**Questions to resolve**
1. Should Intake reuse Bulwark by running it in the sandbox (FR-007, recommended: exact fingerprints and analyzers with no code sharing), or should Bulwark export its `canon` and `analyzers` packages as a library?
2. Is the verdict rule table (FR-009) shipped as data with Intake, or editable per team?
3. Are the MVP targets in §2.2 right (3 minutes, no egress by default)?

---

## 3. Users and use cases 📝
Seed use cases:
- **UC-01** A platform engineer requests a new MCP server. CI runs Intake, the reviewer reads the report, approves, and the bundle is applied to the team's Bulwark configuration.
- **UC-02** A new version of an approved server is published. Intake diffs it against the baseline and highlights a new tool that sends email.
- **UC-03** A developer runs `intake check npm:<package>@<version>` locally before trying a server.
- **UC-04** A package has a postinstall script that contacts an unknown host. The install-phase network log shows the attempt and the verdict is `block`.
- **UC-05** A maintainer runs the benchmark to measure a new static rule's false-positive rate.

---

## 4. Architecture 🌱

### 4.1 Pipeline overview

```mermaid
flowchart LR
  REQ(["Intake request<br/>npm:pkg@1.2.3"]) --> RES["Resolve<br/>exact version + hash"]
  RES --> FET["Fetch & unpack<br/>(no code runs)"]
  FET --> PROV["Provenance checks"]
  FET --> STAT["Static checks"]
  FET --> SB
  subgraph SB["Sandbox (disposable container)"]
    INST["Install phase<br/>(scripts run here)"] --> RUN["Run phase:<br/>bulwark wrap -- server"]
    CLI["Scripted MCP client"] --> RUN
  end
  SB --> OBS[("Observation<br/>Bulwark observed.json<br/>+ fs / proc / net logs")]
  PROV & STAT & OBS --> VER["Verdict rules"]
  BASE[("Baseline<br/>last approved run")] --> DIFF["Diff"]
  OBS --> DIFF
  VER & DIFF --> REP["Intake report<br/>md + json"]
  REP --> HUM(["Human review"])
  HUM -->|approve| HB["Handoff bundle<br/>fingerprints, command,<br/>suggested policy"]
  HB --> BW["MCP Bulwark on the host<br/>tools approve --all"]
```

### 4.2 Components
| Component | Responsibility |
|---|---|
| Resolver | Turns a request into an exact subject; rejects ranges and floating tags |
| Fetcher | Downloads the artifact, checks the registry's integrity hash, unpacks it with size and file-count limits |
| Provenance checker | Verifies signatures and attestations per ecosystem; records what was checked |
| Static analyzer | Rules over install scripts, source, and manifests |
| Sandbox runner | Builds and runs the disposable container for the install and run phases; collects activity logs |
| Scripted client | Drives the MCP session through Bulwark inside the sandbox |
| Verdict engine | Applies the versioned rule table to findings |
| Differ | Compares a run with the baseline |
| Reporter | Markdown and JSON reports; escapes untrusted text |
| Exporter | Builds the Bulwark handoff bundle |
| CLI | `intake` commands (§6.1) |

---

## 5. Detailed design 📝 (seed notes)

### 5.1 Reusing Bulwark inside the sandbox (key design point)
Running the subject as `bulwark wrap --mode warn --server-id <subject> -- <exact launch command>` inside the sandbox gives Intake three things without reimplementing them:
1. **Identical fingerprints** (NFR-003): Bulwark computes them, so its canonical-JSON deviation for numbers can't drift between two implementations.
2. **Bulwark's analyzers and findings**, including prompts and resource templates (Bulwark v0.2).
3. **A fingerprints file** that `bulwark tools approve --all --fingerprints` already accepts, so v0.1 needs no Bulwark change.

**Known gap:** Bulwark's `command_digest` includes the resolved executable path and its hash, which differ between the sandbox and the reviewer's host. Tool fingerprints don't depend on it, but in `enforce` mode the host still needs `bulwark tools approve --command`. Options: document this as a manual step, or propose a Bulwark change. (`VERIFY:` exact behavior with the Bulwark maintainer.)

### 5.2 Sandbox (draft)
- **Runtime:** Docker with `--network none` (default), `--read-only` root filesystem plus a `tmpfs` work directory, `--cap-drop ALL`, `--security-opt no-new-privileges`, a non-root user, and `--pids-limit`, `--memory`, and CPU limits.
- **Phases:** a fresh container for install, then a snapshot (or a second container from the installed layer) for the run phase, so install-time and run-time activity are logged separately.
- **Activity logging:** file-system diff of the container layer; process list over time; network attempts captured at a sinkhole (DNS and TCP) inside an internal network when egress logging is enabled. `VERIFY:` the simplest reliable way to log connection attempts with no real egress.
- **Stronger isolation later:** gVisor (`runsc`) or microVMs (§13).
- **Evasion is expected:** a subject can detect the sandbox or wait. Reports state this (NFR-006). Bulwark's runtime pinning and policy remain the second layer.

### 5.3 Static checks (draft)
| Check | Ecosystem | Severity |
|---|---|---|
| Install-time scripts (`preinstall`/`install`/`postinstall`; setup-time code in `setup.py`) | npm, PyPI | high if they use network or spawn processes; medium otherwise |
| Dynamic code evaluation and encoded payloads | both | medium–high |
| Process spawning and raw sockets outside the declared purpose | both | medium |
| Dependency count, packages younger than N days, typosquat distance to popular names | both | low–medium |
| Hidden Unicode and imperative text in tool definitions | from Bulwark (§5.1) | Bulwark's severities |

### 5.4 Verdict rules (draft)
- `block`: any high-severity finding in the install phase; any sandbox network attempt to a non-allowlisted host; provenance verification **failed** (not merely absent).
- `review`: any other high or medium finding, `provenance: none`, or any diff against the baseline.
- `no-findings`: nothing above. The report still says "no findings with these checks", never "safe".

**Questions to resolve**
1. One container with a filesystem snapshot between phases, or two containers?
2. How is egress logged without real traffic: a sinkhole proxy, or packet capture on an internal network?
3. Which typosquat reference list (top-N packages) is used, and how is it kept current?

---

## 6. Interfaces and data model 🌱

### 6.1 CLI (draft)
```
intake check   <ecosystem>:<name>@<exact-version> [--egress log|none] [--script FILE] [--out DIR]
intake check   dir:<path>                       # local directory
intake diff    <run-id> [--against <run-id>]    # default: the subject's baseline
intake approve <run-id> --reviewer-role ROLE    # records approval; sets the baseline
intake export  <run-id> --bulwark DIR           # writes the handoff bundle
intake bench   [--corpus lab/corpus]            # detection and false-positive rates
```
Exit codes follow Bulwark's convention where possible: 0 success, 1 error, 2 usage, 3 check failed (`block` verdict).

### 6.2 Intake report (draft JSON)
```json
{
  "schema_version": 1,
  "run_id": "run_2026-12-09T15-00-00Z_7c1e",
  "intake_version": "0.1.0",
  "subject": {"ecosystem": "npm", "name": "@example/mcp-notes", "version": "1.4.2", "integrity": "sha512-…"},
  "provenance": {"status": "verified", "checks": [{"kind": "npm-provenance", "result": "pass"}]},
  "checks_run": ["static.install_scripts", "static.dynamic_eval", "sandbox.install", "sandbox.run", "bulwark.analyzers"],
  "checks_skipped": [{"id": "provenance.pypi", "reason": "not applicable"}],
  "findings": [{"check": "sandbox.net", "phase": "install", "severity": "high", "detail": "TCP connect attempt to 203.0.113.7:443"}],
  "observed": {"tools": 4, "prompts": 0, "resource_templates": 1, "bulwark_observation": "observed.json"},
  "diff": {"baseline_run": null},
  "verdict": "block",
  "limits": ["Sandbox-aware or time-delayed behavior may not appear in this run."]
}
```

### 6.3 Handoff bundle (draft)
| File | Content | Trust |
|---|---|---|
| `fingerprints.json` | The fingerprints file for `bulwark tools approve --all --fingerprints` (`VERIFY:` exact format from Bulwark spec 005) | Written only after `intake approve` |
| `launch.txt` | The exact launch command, with the pinned version | Informational |
| `suggested-config.yaml` | `arg_roles` suggestions per tool (for example a URL argument → `egress_url`) | **Suggestion**: the operator copies it into trusted config |
| `suggested-deny.rego` | Deny rules derived from observed behavior (for example hosts contacted) | **Suggestion**: reviewed before use |
| `report.json`, `report.md` | The intake report | — |

**Questions to resolve**
1. Where do baselines and approvals live: a Git repository (auditable, recommended) or a local state directory?
2. Should `intake approve` exist at all, or is approval a merged pull request on the catalog repo?

---

## 7. Security and threat model 🌱

| ID | Component | STRIDE | Threat | Mitigation (draft) |
|---|---|---|---|---|
| T-01 | Sandbox | Elevation | Subject escapes the container and reaches the host | Hardened flags (§5.2), non-root, no host mounts except a read-only input directory; gVisor later; run Intake on a disposable CI runner |
| T-02 | Fetcher / static analyzer | Elevation | Subject code runs during unpacking or analysis (for example archive path traversal, symlinks) | Unpack with path and symlink checks into a scratch directory; never execute or import subject code outside the sandbox |
| T-03 | Fetcher | Denial of service | Archive bomb, millions of files, huge tool lists | Size, file-count, and depth limits that fail closed with a finding (NFR-007); Bulwark's own listing caps |
| T-04 | Sandbox | Spoofing | Subject detects the sandbox and behaves well | Accepted and documented (NFR-006); runtime Bulwark enforcement is the second layer |
| T-05 | Handoff | Tampering | What is installed on the host differs from what was vetted (time-of-check vs. time-of-use) | Exact version + integrity hash in `launch.txt`; Bulwark's `identity.unpinned_package` warning; fingerprints must match at approve time |
| T-06 | Reporter | Tampering | Tool descriptions inject instructions into a reviewer's terminal or into an LLM summarizer | Escape untrusted text (NFR-008); LLM output never changes the verdict (FR-016) |
| T-07 | Baseline store | Tampering | Someone edits a baseline to hide a diff | Baselines in Git with review; signed reports later (FR-013) |
| T-08 | Exporter | Elevation | Suggested policy grants too much | Suggestions only restrict (`deny`) or label (`arg_roles`); they never add `allow` rules |
| T-09 | Supply chain | Tampering | Compromised Intake dependency or sandbox base image | Pinned dependencies and image digests, SBOM, signed releases (as in Bulwark) |

---

## 8. AI/ML design 📝
v0.1 uses **no AI model**. Every check and the verdict are deterministic. An optional LLM reviewer is Later (FR-016) and, if added, needs an evaluation set, failure-mode analysis, and a non-AI fallback per the design review checklist.

## 9. Observability and operations 📝
Seed: run manifests (subject, Intake and Bulwark versions, image digests, rule-table version); CI summary with the verdict; JSON reports suitable for a catalog dashboard.

## 10. Testing and evaluation strategy 📝
Seed: unit tests per static rule (positive and negative fixtures); golden-file report tests; sandbox isolation tests with a host canary (NFR-001/002); a Bulwark round-trip test (approve via bundle, then `enforce` shows every vetted tool, NFR-003); the benchmark over the lab corpus with held-out packages, reporting rates with confidence intervals as Bulwark does.

## 11. Deployment and packaging 📝
Seed: Go binary + sandbox base image (pinned digest); reusable GitHub Action ("intake check" on catalog PRs); signed releases.

## 12. Milestones and roadmap 🌱
| Milestone | Scope | Exit criteria |
|---|---|---|
| M0 | Design approved | Checklist passed |
| M1 | Resolver, fetcher, static checks, report | Static report for 5 real packages and 5 lab fixtures |
| M2 | Sandbox runner (install + run phases) and activity logs | Isolation tests green; install-phase network attempt caught |
| M3 | Bulwark-in-sandbox observation, verdict rules, diff | Round-trip test with Bulwark `enforce` green |
| M4 | Handoff bundle, lab corpus, benchmark; **v0.1 release** | Benchmark report published |
| M5 | Provenance for all MVP ecosystems, signed reports | Bulwark verifies a signed report (with a Bulwark change) |

## 13. Alternatives considered 📝
Expected ADRs: reuse Bulwark in the sandbox vs. a shared library vs. reimplementation; sandbox technology (Docker vs. gVisor vs. microVM); baseline storage (Git vs. state directory); implementation language (Go vs. Python).

## 14. Decision log and open questions

### 14.1 Decision log
| # | Decision | Rationale | ADR | Date |
|---|---|---|---|---|
| 1 | Design started without the Stage 0 stress test, at the maintainer's direction | Maintainer chose to move straight to design; IDEA.md risks R1–R3 are carried into §7 and §14.2 | — | 2026-12-09 |

### 14.2 Open questions (carried from IDEA.md)
- Q1 Language (seeded as Go in §2.3; confirm by ADR)
- Q2 Sandbox technology for v0.1
- Q3 Which provenance formats can be verified today for npm and PyPI (§1.1 `VERIFY:` items)
- Q4 Report format: custom schema (seeded in §6.2) or an attestation format such as in-toto
- Q5 How to handle Bulwark's environment-specific `command_digest` (§5.1)

## 15. Spec backlog (draft)
| Spec | Title | Traces to | Milestone |
|---|---|---|---|
| 001 | Repo skeleton, CLI frame, report schema | FR-010, NFR-006 | M1 |
| 002 | Resolver + fetcher with limits | FR-001, NFR-007, T-02, T-03 | M1 |
| 003 | Static checks (install scripts, dynamic eval, spawning) | FR-003, FR-004 | M1 |
| 004 | Sandbox runner: install phase + activity logs | FR-005, FR-006, NFR-001, NFR-002 | M2 |
| 005 | Sandbox run phase + scripted client under Bulwark | FR-005, FR-007 | M3 |
| 006 | Verdict rules + baseline diff | FR-008, FR-009 | M3 |
| 007 | Handoff bundle + Bulwark round-trip test | FR-011, NFR-003 | M4 |
| 008 | Lab corpus + benchmark | FR-012 | M4 |
| 009 | Provenance checks (npm, PyPI) | FR-002 | M5 |

## Appendix: References
- MCP Bulwark design, README, and spec 005 (tools CLI): github.com/1337-llama/Robust-MCP-Bulwark
- Model Context Protocol specification (`VERIFY:` current revision; Bulwark targets 2026-07-28)
- npm provenance and `npm audit signatures` documentation (`VERIFY:`)
- PEP 740 (index-hosted attestations) and PyPI Trusted Publishing documentation (`VERIFY:`)
- Sigstore / cosign documentation
- OpenSSF Package Analysis (dynamic analysis design reference)
- Docker security options reference; gVisor documentation
