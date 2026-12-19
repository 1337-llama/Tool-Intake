# Tool Intake: Design Document

## Document control
| Field | Value |
|---|---|
| Status | **Approved** (2026-12-18, by the maintainer, decision 31). §1–§2 agreed in review; §3–§15 drafted and approved without section-by-section review at the maintainer's direction |
| Version | 1.0.10 |
| Last updated | 2026-12-18 |
| Idea brief | [IDEA.md](IDEA.md) |
| Reviewers | Staff security engineer, platform engineer, MCP Bulwark maintainer (roles) |

### Change history
| Version | Date | Summary |
|---|---|---|
| 1.0.10 | 2026-12-18 | Spec 013: T-16 `VERIFY:` resolved. `--storage-opt size` was accepted but not enforced on the local engine, so a host-side disk watchdog stops C3 above 2 GiB (§7.3) |
| 1.0.9 | 2026-12-18 | Spec 012 build: release pipeline (image by digest, signed checksums, SBOMs, attestations, reproducibility check, verify-then-publish with the benchmark attached), GitHub Action and catalog workflow template; Bulwark taken from its signed v0.2.0 release and pinned by hash; linux/amd64 only for v0.1; decisions 32–34 (§11) |
| 1.0.8 | 2026-12-18 | Spec 011 build: lab corpus of 25 fixtures and `intake bench`; detection and false-positive definitions, first measured numbers, and the gaps they show (§10.3); `bench` workflow |
| 1.0.7 | 2026-12-18 | Spec 010 build: bundle suggestions, `export` and `publish` refuse `block`; NFR-003 round trip passes against Bulwark `enforce` with the suggested config and deny rule loaded (§6.3) |
| 1.0.6 | 2026-12-18 | Spec 009 build: provenance with `sigstore-go`; PEP 740 `VERIFY:` resolved (converted to Sigstore bundles in Go, §5.3); `provenance.unavailable` when the trust root or registry can't be reached; publisher diff ignores the ref |
| 1.0.5 | 2026-12-18 | Spec 008 build: rule IDs B1–B5 and R1–R6 with `verdict_reasons` in the report (§5.10, §6.2); run directory layout (§6.3); `intake diff --catalog` (§6.1); `dir:` npm packages go through the sandbox |
| 1.0.4 | 2026-12-18 | cgroup v2 `VERIFY:` resolved from the CI runner (§5.8). Spec 007 build: `intake-replay` matching rules, C5 gets Bulwark by read-only bind, comparison scope (§5.1); T-12 fixture blocked in the Docker test (§7.3) |
| 1.0.3 | 2026-12-18 | Spec 006 build: C4 and C5 scratch tmpfs at `/run/intake` (I1 keeps the subject in `/tmp`); Bulwark copied into C3 as root-owned `/opt/intake/bulwark`; its state read with `docker exec` before C4 stops; `tools list` exit 3 accepted (§5.1, §5.12) |
| 1.0.2 | 2026-12-18 | Spec 005 build: C0's proxy binds the gateway of a per-run internal network; process-polling miss rate measured (§5.8) |
| 1.0.1 | 2026-12-18 | Spec 004 build findings in §5.6: default route needs `src 127.0.0.1` for DNS answers to reach the subject; ICMP refused with `ping_group_range`; IPv6 sysctl only on kernels with IPv6 |
| 1.0.0 | 2026-12-18 | §12 milestones re-cut to specs; §13 alternatives table; §15 backlog of 12 specs covering every MVP FR and NFR; ADR-0003 (Go) and ADR-0004 (hardened Docker); Bulwark proposal drafted (not filed); decisions 26–31; **status Approved** |
| 0.7.0 | 2026-12-18 | §8–§11 drafted: v0.1 AI-free with a gate for the Later LLM reviewer; no-telemetry observability (run manifest, JSON logs, CI summary); test layers, NFR-to-test map, lab corpus of 20 + 5 held-out with Wilson intervals and an honest note on what that size can show; release process mirroring Bulwark; fresh GitHub-hosted runners; decisions 21–25 |
| 0.6.0 | 2026-12-18 | §5–§6 drafted: resolver/fetcher, provenance without installing, dependency prefetch (C0) with scripts disabled, analyzer limits, sinkhole details (198.18.0.0/15 DNS answers, IPv6 off), orchestrator limits and timeouts, host-side process polling, scripted client, verdict table v1, differ; CLI, report schema v1, bundle with lockfile and evidence, catalog layout, per-subject script; decisions 16–20 settle Q3, Q4, Q8, Q11, Q12; C0 added to §4.2 and T-22 to §7 |
| 0.5.0 | 2026-12-17 | §7 drafted: assets, attackers, STRIDE per trust boundary (T-01…T-21, nine new), coverage table, accepted residual risks; T-11 mitigation tested (unprivileged-port sysctl) |
| 0.4.0 | 2026-12-17 | §4 drafted: system context, five per-run containers (analyzer, sinkhole, install, run, recompute), components, trust boundaries TB-1…TB-7, run sequence; decisions 11–15 settle Q9 and Q10 and the §5.4 container question; new Q11 (dependencies with no network) |
| 0.3.0 | 2026-12-17 | §3 drafted: actors (CI as a system actor), eight use cases in tables with FR traces, UC-01 sequence diagram; new UC-06 (reject) and UC-07 (apply bundle to Bulwark), UC-08 Later; FR-020 (report records host isolation level); decisions 6–10 |
| 0.2.3 | 2026-12-16 | ADR-0001 (reuse Bulwark in the sandbox) and ADR-0002 (Git catalog repo) written and linked from decisions 3 and 4; T-12 (subject rewrites Bulwark's observation inside the sandbox) and Q10 added |
| 0.2.2 | 2026-12-16 | `VERIFY:` sweep ([research note](docs/research/2026-12-verify-sweep.md)): Bulwark fingerprints-file, `command_digest`, and versioning behavior read from its code; npm, PyPI, and MCP registry provenance documented with exact commands and endpoints; FR-005 corrected for MCP 2026-07-28 (no `initialize`); sandbox experiment shows an `--internal` network can't see raw-IP connections (§5.2); T-10, T-11 and Q7–Q9 added |
| 0.2.1 | 2026-12-10 | Moved to its own repository; workflow links now point inside this repo. Review fixes: provenance (FR-002, spec 009) moved into v0.1 at M4; NFR-004/005/008 traced to specs; settled §5.4 question and `--egress` flag reworded; Windows added to decision 2; IDEA risk R3 carried as Q6 |
| 0.2 | 2026-12-09 | §1–§2 agreed: Linux + Docker, stdio only; Bulwark runs inside the sandbox; approvals and baselines in a Git catalog repo; no egress by default with a logging sinkhole (decisions 2–5) |
| 0.1 | 2026-12-09 | Initial skeleton: scope, draft requirements, pipeline, Bulwark handoff design, sandbox design, threat model starters, spec backlog |

> **How to use this document:** follow [docs/WORKFLOW.md](docs/WORKFLOW.md) Stage 1. Work through each section's **Questions to resolve** with Claude, replace the seeded material with agreed content, and log decisions in §14. Sections are done in the workflow's order: §1–§2 first, then §3, §4, §7, §5–§6, §8, §9–§11, §12–§15.

---

## 1. Context and scope ✅

### 1.1 Background
- **How MCP servers are distributed.** Most local (stdio) MCP servers are launched straight from a package registry, for example `npx -y <package>` (npm) or `uvx <package>` (PyPI), or as a container image. Without an exact version or digest, each launch can run different code.
- **What MCP Bulwark already does** (from its own design; section numbers refer to [Robust-MCP-Bulwark DESIGN.md](https://github.com/1337-llama/Robust-MCP-Bulwark/blob/main/DESIGN.md)):

| Bulwark capability | Where | Relevance to Intake |
|---|---|---|
| Modes `learn` / `warn` / `enforce`; in `enforce`, unapproved or changed tools are hidden | §5.3 | Intake supplies the evidence behind an approval |
| Fingerprints: `sha256` over canonical JSON (JCS, with a documented deviation for numbers) | §5.3 | Intake's fingerprints must match Bulwark's exactly |
| Observation file `pins/<server_id>.observed.json` (command, per-item fingerprint, snapshot, findings) | §6.4 | A ready-made, Bulwark-computed record of what a server exposes |
| `bulwark tools approve --all --fingerprints FILE` takes a `tools list --json` file and approves only pending or changed items whose **host-observed** fingerprint matches it; it skips items with a high finding and never approves the command | §6.1; spec 005 AC-11, AC-13 | The handoff path, with no Bulwark change needed for pins; the host must observe the server once first (§6.3) |
| Analyzers (`unicode.hidden`, `text.imperative`, `text.cross_reference`, `schema.side_channel`) in Go `internal/analyzers` | §5.4 | Not importable from another module; reachable by running Bulwark itself |
| `identity.unpinned_package` warning for `npx`/`uvx` without an exact version, or images without `@sha256:` | §5.3 | Intake should require exact versions and digests |
| Policy: Rego `deny` rules restrict, with `tool.arg_roles` from operator config | §5.6 | Intake can *suggest* deny rules and `arg_roles`; it never writes trusted policy itself |
| Stated limit: "Bulwark is not a sandbox" (AR-1) | README "Limitations" | Install-time and out-of-band behavior is Intake's job |

- **Provenance available today** (checked 2026-12-16; sources and detail in the [research note](docs/research/2026-12-verify-sweep.md) §B):

| Source | What can be verified | How | Limits |
|---|---|---|---|
| npm | Registry signature (ECDSA over `name@version:integrity`) and Sigstore provenance attestation | `npm audit signatures` (npm ≥ 9.5.0; `--json --include-attestations`), keys from `https://registry.npmjs.org/-/npm/v1/keys` | The command needs an installed tree; Intake must not run subject code to get one (§14.2 Q3). Without installing: the version's packument lists `dist.signatures` and `dist.attestations.url` (`/-/npm/v1/attestations/<name>@<version>`, SLSA provenance v1 predicate), which `pacote` verifies |
| PyPI | PEP 740 attestations from Trusted Publishers on GitHub Actions, GitLab CI/CD, and Google Cloud | `GET https://pypi.org/integrity/<project>/<version>/<filename>/provenance`; `pypi-attestations verify pypi --repository <repo> <file URL>` | Needs an expected source repository; ActiveState-published files have none |
| Containers (Later) | Sigstore/cosign signatures and attestations where the publisher provides them | `cosign verify` / `verify-attestation` | Out of scope for v0.1 |
| Official MCP registry | Namespace ownership (GitHub or domain) and package ownership (npm `mcpName`, `mcp-name:` README marker, OCI label) | `server.json` | **Preview** status; records no signatures or build provenance. A cross-check of the server name, not provenance |

### 1.2 Scope
| In scope (v0.1) | Out of scope (v0.1) |
|---|---|
| **stdio** MCP servers, one package version per run | Remote (Streamable HTTP) servers: they can't be sandboxed, only probed |
| Sources: **npm, PyPI, local directory** | Container images, Git sources, agent skill bundles (FR-014, FR-015) |
| Host: **Linux with Docker** (CI runner or workstation) | macOS and Windows hosts: best effort only, no isolation guarantees, because Docker Desktop runs containers in a VM with different isolation and logging (decision 2) |
| Output: intake report + Bulwark handoff bundle, committed to a **Git catalog repo**; a merged pull request is the approval (decision 4) | Automatic approval of any verdict |

Every approval is a human decision, made by reviewing the catalog pull request. This matches Bulwark's rule that approval happens only through its CLI, never through MCP.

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
| Baseline | The last approved intake run for the same package (the version on the catalog repo's default branch), used for diffs |
| Catalog repo | A Git repository holding approved reports and handoff bundles, one directory per package; pull requests are the review and approval step |
| Sinkhole | A service on the sandbox's internal network that answers DNS and accepts TCP connections, records them, and forwards nothing |


---

## 2. Requirements ✅

### 2.1 Functional requirements
| ID | Requirement | Priority | Source |
|---|---|---|---|
| FR-001 | The system shall resolve a subject to an exact version and a content hash, and refuse to proceed with a version range or a floating tag. | MVP | G1 |
| FR-002 | The system shall verify registry signatures and provenance attestations where the ecosystem supports them, and record `provenance: none` as a finding when none exist. | MVP | G1 |
| FR-003 | The system shall unpack the subject without executing any of its code and run static checks over install scripts, source files, and manifests. | MVP | G2 |
| FR-004 | Static checks shall include at least: install-time scripts, network and process-spawning APIs, obfuscation indicators (encoded blobs, dynamic code evaluation), and dependency count and novelty. | MVP | G2 |
| FR-005 | The system shall install and start the subject inside an isolated sandbox (§5.2) and run a scripted MCP session: `server/discover` (MCP 2026-07-28, falling back to `initialize` for 2025-11-25 servers), list tools, prompts, and resource templates, and sample calls from a per-subject script. | MVP | G3 |
| FR-006 | The sandbox shall record file writes outside the working directory, processes spawned, and DNS lookups and connection attempts (via the sinkhole, §5.2), separately for the install phase and the run phase. | MVP | G3 |
| FR-007 | The system shall run the subject under `bulwark wrap` inside the sandbox, using the Bulwark version pinned for that Intake release, and take tool, prompt, and resource-template definitions, fingerprints, and analyzer findings from Bulwark's observation file. | MVP | G2, G5 |
| FR-008 | The system shall compare a run with the subject's baseline from the catalog repo, and report added or removed tools, changed definitions (structural diff), new dependencies, new install scripts, and new network destinations. | MVP | G4 |
| FR-009 | The system shall compute a verdict (`block` / `review` / `no-findings`) from findings using a versioned, deterministic rule table. | MVP | G2, G3 |
| FR-010 | The system shall write an intake report in Markdown and JSON, listing every check that ran, every check that was skipped and why, and the verdict. | MVP | G2 |
| FR-011 | The system shall export a handoff bundle: a fingerprints file accepted by `bulwark tools approve --all --fingerprints`, the exact launch command, and suggested `arg_roles` and Rego `deny` fragments based on observed behavior. | MVP | G5 |
| FR-012 | The project shall include a lab corpus of benign and malicious (harmless, labeled) packages, and a benchmark command that reports detection and false-positive rates. | MVP | G6 |
| FR-017 | The system shall write a run's report and handoff bundle into a catalog repo working tree (`<ecosystem>/<name>/<version>/`) ready for a pull request, and shall never commit, push, or merge on its own. | MVP | G4, G5 |
| FR-018 | By default the sandbox shall have no route to any external network; all DNS and TCP traffic shall reach only the sinkhole. | MVP | G3 |
| FR-020 | The report shall record the host OS and container runtime, and, when the host is not Linux with Docker Engine, state on its first line that isolation is not guaranteed. | MVP | G3, decision 2 |
| FR-013 | Intake reports shall be signed (Sigstore), and Bulwark shall be able to verify a report before approving. | Later | G5 |
| FR-014 | The system shall vet container images and Git sources. | Later | — |
| FR-015 | The system shall vet agent skill bundles (instruction files plus scripts). | Later | — |
| FR-016 | An LLM reviewer shall summarize findings and flag suspicious descriptions, as suggestions only, never changing the verdict. | Later | — |
| FR-019 | Where a run is started with an explicit host allowlist, the sandbox shall forward traffic to those hosts only, and log every connection. | Later | G3 |

### 2.2 Non-functional requirements
| ID | Category | Requirement | Measure |
|---|---|---|---|
| NFR-001 | Isolation | No subject code runs outside the sandbox, including during unpacking and static analysis | Test: subject with a malicious install script; host canary untouched |
| NFR-002 | Isolation | No real outbound network traffic from the sandbox in v0.1 | Sinkhole log + host firewall counter in CI show zero forwarded packets |
| NFR-003 | Fidelity | Fingerprints in the handoff bundle are byte-identical to what Bulwark computes on the host | Integration test: approve via bundle, then `enforce` shows every tool |
| NFR-004 | Performance | One intake run (MVP ecosystems, no egress) completes in < 3 minutes on a CI runner | CI timing |
| NFR-005 | Reproducibility | Two runs on the same subject with the same Intake version give the same static findings and the same verdict | Rerun test |
| NFR-006 | Honesty | Every report lists the checks that ran and the known limits (sandbox evasion, time-delayed behavior) | Report schema + golden test |
| NFR-007 | Robustness | Hostile inputs (archive bombs, huge tool lists, deep JSON) cannot crash Intake or exhaust the host; limits fail closed with a finding | Fuzz + limit tests |
| NFR-008 | Terminal safety | Untrusted text in reports is escaped before display | Test with control characters and bidi text |

### 2.3 Constraints and assumptions
- **Bulwark is pinned per Intake release** (decision 3): each Intake release names one Bulwark version, installed in the sandbox image by digest. The handoff bundle records that version, so a reviewer knows which Bulwark must load it. Bulwark does **not** yet treat these as stable interfaces: during 0.x its formats may change "with a migration or a clear error, never silent breakage" (Bulwark DESIGN §11), the observation file has `schema_version: 1`, and `tools list --json` carries no version. The pin is therefore required. The first pinned version is **v0.2.0** (signed release; pins prompts and resource templates). Asking for a stability commitment is §14.2 Q7.
- Intake is written in **Go**, matching Bulwark (decided in Bulwark ADR-0003), unless §13 shows a reason not to.
- Hosts are Linux with Docker Engine; Intake needs permission to start containers, so it runs on a disposable CI runner or a dedicated workstation account.
- Servers that need the network at runtime can't be fully exercised without egress (FR-019, Later). Their reports say which calls failed for lack of network.

**Questions to resolve**
Still open (not blocking §3–§4; close before the design review):
1. Is the verdict rule table (FR-009) shipped as data with Intake, or editable per team? (Recommendation: shipped and versioned in v0.1; per-team overrides later, recorded in the report.)
2. Is 3 minutes per run (NFR-004) the right target?

---

## 3. Users and use cases ✅

### 3.1 Actors
| Actor | Kind | Goal | Trust |
|---|---|---|---|
| Platform / AI enablement engineer | Person (primary) | Offer an approved catalog of agent tools; apply approved bundles to Bulwark | Trusted; owns the catalog repo and the host Bulwark configuration |
| Security reviewer | Person | Approve or reject a subject quickly, on evidence | Trusted; a CODEOWNER of the catalog repo |
| Developer using agents | Person | Know whether a server is worth trying before installing it | Trusted for their own machine only; their local verdict approves nothing |
| CI system | System | Run `intake check` and `intake publish` on every catalog request, attach the report to the pull request | Trusted to run Intake; **never** commits, merges, or approves (FR-017) |
| Subject package | Untrusted input | — | Hostile by assumption. Its abuse cases live in §7, not here (decision 10) |

### 3.2 Use-case summary
| ID | Use case | Primary actor | Priority | Traces to |
|---|---|---|---|---|
| UC-01 | Vet and approve a new server | Platform engineer, CI, reviewer | MVP | FR-001–FR-011, FR-017, FR-018 |
| UC-02 | Review an update to an approved server | Reviewer | MVP | FR-008, FR-009, FR-017 |
| UC-03 | Check a server locally before trying it | Developer | MVP | FR-001–FR-010, FR-020 |
| UC-04 | Block a package that phones home at install | CI, reviewer | MVP | FR-006, FR-009, FR-018 |
| UC-05 | Measure a rule change with the benchmark | Maintainer | MVP | FR-012, NFR-004 |
| UC-06 | Reject a subject | Reviewer | MVP | FR-009, FR-017 |
| UC-07 | Apply an approved bundle to Bulwark | Platform engineer | MVP | FR-011, NFR-003 |
| UC-08 | Vet a server that needs network at run time | Platform engineer | Later | FR-019 |

### 3.3 Use cases

**UC-01 Vet and approve a new server**
| | |
|---|---|
| Trigger | A platform engineer opens a catalog request for `npm:@example/mcp-notes@1.4.2` |
| Preconditions | Catalog repo with branch protection and CODEOWNERS (ADR-0002); CI runner with Linux + Docker Engine |
| Main flow | 1. CI runs `intake check npm:@example/mcp-notes@1.4.2`. 2. Intake resolves the exact version and integrity hash, verifies provenance, and runs static checks without executing subject code. 3. The sandbox runs the install phase, then the run phase under `bulwark wrap`, with the scripted MCP session. 4. Intake computes the verdict. 5. CI runs `intake publish --catalog .`, which writes `npm/@example/mcp-notes/1.4.2/` (report + handoff bundle) into the working tree. 6. CI opens a pull request and posts the verdict summary. 7. The reviewer reads the report and merges. |
| Alternate flows | 1a. A version range or dist-tag is requested → Intake refuses (FR-001), exit code 2. 4a. Verdict `block` → CI marks the check failed (exit 3); the reviewer can still read the report, but see UC-04. 7a. The reviewer rejects → UC-06 |
| Outcome | The merged directory is the approval record and the new baseline. Nothing reaches a host until UC-07 |

**UC-02 Review an update to an approved server**
| | |
|---|---|
| Trigger | `@example/mcp-notes@1.5.0` is published; a platform engineer requests it |
| Preconditions | `1.4.2` is approved on the catalog's default branch |
| Main flow | 1–5 as UC-01. 6. Intake loads the baseline (`1.4.2`) and adds a diff: a new tool `send_email`, a new dependency, and a new DNS lookup for `smtp.example.com`. 7. Any diff makes the verdict at least `review` (§5.4). 8. The reviewer reads the diff section first and decides |
| Alternate flows | 6a. No baseline exists → the report says so and the run is treated as UC-01 |
| Outcome | Approval of `1.5.0` is a separate, explicit decision; `1.4.2` stays approved until removed |

**UC-03 Check a server locally before trying it**
| | |
|---|---|
| Trigger | A developer runs `intake check npm:@example/mcp-notes@1.4.2` on their own machine |
| Preconditions | Docker available. No catalog, so no baseline |
| Main flow | 1–4 as UC-01. 5. Intake prints the Markdown report and writes the JSON report to `--out` |
| Alternate flows | 5a. The host is not Linux with Docker Engine (for example macOS or Windows with Docker Desktop) → the run continues, and the report's first line says isolation is **not guaranteed** on this host (decision 9, FR-020) |
| Outcome | Information only. A local run approves nothing and writes nothing to any catalog |

**UC-04 Block a package that phones home at install**
| | |
|---|---|
| Trigger | A requested package has a `postinstall` script that connects to `203.0.113.7:443` |
| Main flow | 1. Static checks flag the install script (high if it uses network APIs). 2. In the install phase, the connection reaches the sinkhole, which records the original destination; nothing leaves the sandbox (FR-018). 3. The verdict is `block` (§5.4: network attempt during install). 4. CI fails the check; the report names the script, the destination, and the phase |
| Alternate flows | 2a. The script resolves a name first → the DNS query and the connection are both recorded and linked. 2b. The script detects the sandbox and does nothing → no network finding; the static finding still makes the verdict at least `review`, and the report's limits section names sandbox evasion (NFR-006) |
| Depends on | The sinkhole seeing raw-IP connections: §14.2 Q9 |

**UC-05 Measure a rule change with the benchmark**
| | |
|---|---|
| Trigger | The maintainer adds or changes a static rule |
| Main flow | 1. `intake bench --corpus lab/corpus`. 2. Intake runs every labeled package and reports detection and false-positive rates (with confidence intervals) and per-package run time. 3. The maintainer compares with the previous release's published numbers |
| Outcome | A rule ships only with its effect on both rates recorded |

**UC-06 Reject a subject**
| | |
|---|---|
| Trigger | The reviewer decides not to approve, whatever the verdict |
| Main flow | 1. The reviewer closes the catalog pull request with a comment giving the reason. 2. Nothing is merged, so the baseline does not change |
| Outcome | The closed pull request is the rejection record. A later request for the same version runs again from scratch. Hosts can only run approved versions, because Bulwark in `enforce` hides tools that were never approved |

**UC-07 Apply an approved bundle to Bulwark**
| | |
|---|---|
| Trigger | A catalog pull request is merged |
| Preconditions | The host runs the Bulwark version named in `bulwark-version.txt` |
| Main flow | 1. The platform engineer adds the launch command from `launch.txt` to the agent's configuration, wrapped by `bulwark wrap --mode enforce --server-id <id>`. 2. The first start records Bulwark's own observation; all tools stay hidden. 3. `bulwark tools approve --server-id <id> --all --fingerprints fingerprints.json`. 4. `bulwark tools diff --server-id <id> --command`, check `argv` against `launch.txt`, then approve the command by its host digest. 5. Optionally copy reviewed parts of `suggested-config.yaml` and `suggested-deny.rego` into trusted configuration |
| Alternate flows | 3a. An item has a high finding → Bulwark skips it; the operator approves it alone after reading `tools diff`. 3b. An item's host fingerprint differs from the bundle → it stays hidden; this is a T-05 signal and is investigated, not overridden |
| Outcome | Every vetted tool is visible in `enforce` mode (NFR-003); anything else stays hidden |

**UC-08 Vet a server that needs network at run time** *(Later, FR-019)*
A server that calls a remote API can't be fully exercised without egress. In v0.1 the report lists which scripted calls failed for lack of network (§2.3). Later, the run takes `--allow-host` and the sinkhole forwards to those hosts only, logging every connection.

### 3.4 UC-01 sequence

```mermaid
sequenceDiagram
  autonumber
  actor PE as Platform engineer
  participant CI
  participant IN as Intake
  participant SB as Sandbox (subject + Bulwark)
  participant CAT as Catalog repo
  actor RV as Security reviewer
  PE->>CAT: Request npm:@example/mcp-notes@1.4.2
  CAT->>CI: Trigger
  CI->>IN: intake check
  IN->>IN: Resolve, fetch, provenance, static checks (no subject code runs)
  IN->>SB: Install phase, then run phase under bulwark wrap
  SB-->>IN: Observation, activity logs, sinkhole log
  IN->>IN: Verdict + report + handoff bundle
  CI->>IN: intake publish --catalog
  IN->>CAT: Write npm/@example/mcp-notes/1.4.2/ (working tree only)
  CI->>CAT: Open pull request with verdict summary
  RV->>CAT: Review report, merge (approve) or close (reject)
```

**Questions to resolve** (non-blocking for §4)
1. UC-01 step 6: should CI open the pull request itself, or only push a branch for the engineer to open? (Recommendation: CI opens it; FR-017 only forbids Intake committing and merging.)
2. UC-06: should rejections also be recorded in the catalog (for example a `rejected.md` on a side branch) so repeat requests are visible? (Recommendation: not in v0.1; closed pull requests are searchable.)

---

## 4. Architecture ✅

### 4.1 System context

```mermaid
flowchart LR
  PE(["Platform engineer / CI"]) -->|intake check, publish| IN
  DEV(["Developer"]) -->|intake check| IN
  subgraph HOST["Linux host: CI runner or workstation"]
    IN["Intake CLI<br/>(Go, trusted)"]
    DE[["Docker Engine"]]
    IN -->|Engine API, unix socket| DE
  end
  REG[("npm / PyPI registries<br/>Sigstore trust root")] -->|artifacts, metadata,<br/>attestations| IN
  IN -->|report + bundle<br/>working tree only| CAT[("Catalog repo")]
  RV(["Security reviewer"]) -->|merge = approve| CAT
  CAT -->|bundle| BW["MCP Bulwark on the<br/>agent host (UC-07)"]
```

Only the Intake process talks to the network, and only to package registries and Sigstore; the prefetch container (C0) reaches registries solely through Intake's allowlisting proxy (decision 16). Subject code never runs on the host: it runs in containers the Intake process creates through the Docker Engine API (decision 11).

### 4.2 Containers in one intake run
Every container is created per run, labeled with the run ID, and removed at the end. Images are pinned by digest and named in the Intake release.

| # | Container | Image | Runs | Network | Privileges | Purpose |
|---|---|---|---|---|---|---|
| C0 | **Prefetch** | Runtime image | The package manager with scripts disabled (§5.4) | Only through Intake's registry-allowlisting HTTP proxy | Non-root, `--cap-drop ALL`, no subject code executed | Resolve and download dependencies; produce the lockfile (decision 16) |
| C1 | **Analyzer** | `intake-tools` | Intake's `intake-analyze` | `none` | Non-root, `--cap-drop ALL`, read-only rootfs, artifact mounted read-only | Unpack the artifact with limits and run static checks; findings as bounded JSON on stdout (decision 15) |
| C2 | **Sinkhole** | `intake-tools` | Intake's `intake-sinkhole` | `none`; owns the shared loopback-only namespace | Non-root process with only `NET_ADMIN` (to install its `REDIRECT` rules and route at start) | Record DNS, TCP (with original destination), and UDP attempts from C3 and C4 (decision 12) |
| C3 | **Install** | Runtime image (`node` or `python`) + pinned Bulwark | Package manager, offline, from the prefetched dependency set | `container:C2` | Non-root, `--cap-drop ALL`, `no-new-privileges`, pids/memory/CPU limits; writable rootfs so `docker diff` records install-time writes | Install phase. Afterwards Intake records `docker diff` and commits the container to a run-local image I1 (decision 14) |
| C4 | **Run** | I1 | `bulwark wrap --mode warn -- <launch>` | `container:C2` | As C3, plus `--read-only` rootfs and `tmpfs` for the work and Bulwark state directories | Run phase. stdin/stdout attached to Intake's scripted client on the host |
| C5 | **Recompute** | `intake-tools` (holds `intake-replay`) + pinned Bulwark, bind-mounted read-only | `bulwark wrap -- intake-replay <transcript>` | `none` | As C4 | Recompute fingerprints and analyzer findings from the client's transcript, with no subject code present (decision 13) |

```mermaid
flowchart TB
  subgraph H["Host: Intake process (trusted)"]
    FET["Resolver + fetcher<br/>+ provenance"] --> PF["Dependency prefetch<br/>(Q11)"]
    ORCH["Orchestrator<br/>(Engine API)"]
    CL["Scripted MCP client<br/>+ transcript"]
    VER["Verdict, differ,<br/>reporter, exporter"]
  end
  FET -->|artifact, read-only| C1["C1 Analyzer<br/>no network"]
  C1 -->|static findings| VER
  subgraph NS["Shared loopback-only network namespace"]
    C2["C2 Sinkhole"]
    C3["C3 Install phase"]
    C4["C4 Run phase<br/>bulwark wrap -- subject"]
  end
  PF -->|offline dependency set| C3
  C3 -->|docker commit → I1| C4
  CL <-->|stdio JSON-RPC| C4
  CL -->|transcript| C5["C5 Recompute<br/>no subject, no network"]
  C2 -->|network log| VER
  C3 -->|fs diff, proc log| VER
  C4 -->|untrusted observation| VER
  C5 -->|trusted fingerprints<br/>+ findings| VER
  VER --> OUT[("Report + handoff bundle")]
```

### 4.3 Components
**Host-side (in the `intake` binary, trusted):**
| Component | Responsibility | Requirements |
|---|---|---|
| CLI | `intake` commands and exit codes (§6.1) | — |
| Resolver | Request → exact subject (ecosystem, name, version, integrity); rejects ranges and floating tags | FR-001 |
| Fetcher | Downloads the artifact and checks the registry's integrity hash **before** anything parses it; never unpacks on the host | FR-001, NFR-001 |
| Provenance checker | Verifies registry signatures and attestations with the Sigstore library, without installing anything (§14.2 Q3) | FR-002 |
| Dependency prefetcher | Produces the offline dependency set and lockfile that C3 installs from (Q11, new) | FR-005, T-10 |
| Orchestrator | Creates, wires, and removes C1–C5 through the Engine API; applies the hardening flags; enforces per-phase timeouts | FR-005, FR-006, FR-018, NFR-004 |
| Scripted client | Speaks MCP to C4 over stdio (`server/discover`, falling back to `initialize`; list calls; per-subject sample calls); records every message in a bounded transcript | FR-005, T-12 |
| Verdict engine | Applies the versioned rule table, including the C4-vs-C5 cross-check | FR-009, NFR-005 |
| Differ | Compares a run with the catalog baseline | FR-008 |
| Reporter | Markdown and JSON reports; escapes untrusted text; states host isolation level | FR-010, FR-020, NFR-006, NFR-008 |
| Exporter / publisher | Builds the handoff bundle from **C5's** output; writes it into the catalog working tree | FR-011, FR-017 |

**In-container helpers (in the `intake-tools` image, trusted code handling hostile data):**
| Component | Container | Responsibility |
|---|---|---|
| `intake-analyze` | C1 | Safe unpacking (path, symlink, size, count, depth limits) and the static rules of §5.3 |
| `intake-sinkhole` | C2 | Answers each DNS query with a unique address from a reserved, non-loopback range (so the follow-up connection is redirected and tied back to the name; loopback answers would bypass the `REDIRECT`), accepts TCP and UDP, logs original destinations, forwards nothing |
| `intake-replay` | C5 | A minimal stdio MCP server that answers `server/discover`/`initialize` and the list calls byte-for-byte from the transcript |

### 4.4 Trust boundaries
These are the boundaries §7 must cover.

| ID | Boundary | What crosses it | Direction of distrust |
|---|---|---|---|
| TB-1 | Registries → Intake | Artifacts, metadata, attestation bundles | Registry content is untrusted until its integrity and signatures check out |
| TB-2 | Intake → C1 | The raw artifact | C1 treats the artifact as hostile; Intake treats C1's output as bounded, schema-checked JSON |
| TB-3 | Intake ↔ C3/C4 | Subject code, stdio messages, activity logs, Bulwark's observation | Everything from C3/C4 is untrusted, including the observation (T-12) |
| TB-4 | C3/C4 ↔ C2 | All network attempts, over loopback in one namespace | C2 parses hostile traffic; the subject can't change routes or rules |
| TB-5 | Intake → C5 | The transcript | Transcript content is server-supplied, so C5 is hardened like C4 even though no subject code runs |
| TB-6 | Intake → catalog repo | Report and bundle files in a working tree | Review by a person; Intake never commits or merges |
| TB-7 | Catalog → agent host | The merged bundle | Bulwark re-observes and matches on the host (UC-07) |

### 4.5 Run sequence (data flow)
1. **Resolve and fetch** on the host; verify integrity and provenance (TB-1).
2. **Analyze** in C1 (TB-2). Runs in parallel with step 3.
3. **Prefetch dependencies** into an offline set and lockfile (Q11).
4. **Start C2**, which sets up its namespace and listeners.
5. **Install** in C3 from the offline set; record `docker diff` and the process log; commit C3 to I1.
6. **Run** C4 from I1; the scripted client drives the session and records the transcript; collect Bulwark's observation (untrusted) and the sinkhole log.
7. **Recompute** in C5 from the transcript; compare C4's observation with C5's. Any difference is a high finding, `integrity.observation_mismatch`, and the verdict is `block`.
8. **Verdict, diff, report, bundle** on the host, using C5's fingerprints only.

**Questions to resolve**
1. (Q11, new) **Dependencies with no network.** C3 has no egress, so it can't download a package's dependencies. Options: (a) the host resolves and downloads the full dependency set with scripts disabled (`npm` with `--ignore-scripts`; `pip download --only-binary=:all:`), then mounts it read-only into C3 for an offline install; (b) a separate prefetch container with egress only to the registry; (c) allow registry egress in C3 itself. Recommendation: (a). No package code runs on the host, and the resolved lockfile also answers Q8 (T-10), because the host can install from the same lock. Python packages whose dependencies exist only as sdists would need a build step; in v0.1 they get a finding and the run stops at `review`.
2. Process recording in C3/C4 (FR-006): polling `docker top` misses short-lived processes. A tracer inside the namespace, or an eBPF-based recorder on the host, is the alternative. Settle in §5 with a measured comparison.

---

## 5. Detailed design ✅

### 5.1 Reusing Bulwark inside the sandbox (key design point)
Running the subject as `bulwark wrap --mode warn --server-id <subject> -- <exact launch command>` inside the sandbox gives Intake three things without reimplementing them:
1. **Identical fingerprints** (NFR-003): Bulwark computes them, so its canonical-JSON deviation for numbers can't drift between two implementations.
2. **Bulwark's analyzers and findings**, including prompts and resource templates (Bulwark v0.2).
3. **A fingerprints file** that `bulwark tools approve --all --fingerprints` already accepts, so v0.1 needs no Bulwark change.

**Known gap:** Bulwark's `command_digest` is `sha256` over canonical `{argv, executable, executable_sha256}`, where `executable` is the absolute path of `argv[0]` (for example the `npx` launcher, not the package) and the hash is of that file (`internal/state/state.go`). It differs between the sandbox and the host whenever the launcher differs. Tool fingerprints don't depend on it, and `approve --all` never covers it (spec 005 AC-13), so the host approves the command separately: `bulwark tools diff --command` (compare `argv` with `launch.txt`), then `bulwark tools approve --command --fingerprint <host digest>`. If a stored digest later changes, every tool becomes `changed` (spec 003 AC-4). Documenting this as a manual step vs. proposing an argv-only mode to Bulwark stays open (Q5).

**Recompute (decision 13).** C4's observation is evidence only. After the run, C5 starts the same Bulwark binary as `bulwark wrap --mode warn --server-id <subject> -- intake-replay /in/transcript.jsonl`, with no subject code and no network; the scripted client sends the same requests again and `intake-replay` answers from the transcript. Intake then reads `bulwark tools list --json` and the observation from C5. If any item's fingerprint or snapshot differs from C4's, the run gets `integrity.observation_mismatch` (high, `block`). The bundle and report use only C5's output.

**As built (spec 006).** The pinned Bulwark is copied into C3 as root-owned `/opt/intake/bulwark`, so it is part of I1 and the subject can't replace it. Bulwark's state lives on C4's tmpfs, so Intake reads `bulwark tools list --json` and `pins/<id>.observed.json` with `docker exec` as the unprivileged user before closing stdin. `tools list` exits 3 when items need review, which is the normal state before approval and is accepted.

**As built (spec 007).** `intake-replay` answers each request with the server lines that followed the matching recorded request, in order, with the response id rewritten; matching ignores `_meta`, and a late response is sent where it arrived. C5 has no network and gets Bulwark and the transcript as read-only binds. The comparison covers fingerprints, canonical snapshots, findings, duplicates, and limit flags of every kind, and ignores the command digest (it names `intake-replay`) and first-seen times. A divergence in the client's own requests between C4 and C5 is `integrity.replay_diverged` (medium). The T-12 lab fixture, which rewrites the observation inside C4, is caught by the Docker test.

### 5.2 Resolver and fetcher
| Ecosystem | Resolve | Integrity |
|---|---|---|
| npm | `GET https://registry.npmjs.org/<name>/<version>` (scoped names encoded as `@scope%2fname`): `dist.tarball`, `dist.integrity`, `dist.signatures`, `dist.attestations` | SRI `sha512` from `dist.integrity`, checked on the downloaded bytes before they are written as the run's artifact |
| PyPI | `GET https://pypi.org/pypi/<project>/<version>/json`: `urls[]` with `filename`, `packagetype`, `digests.sha256` | `sha256` from the JSON, checked the same way |
| `dir:` | Local path, copied into the run directory | `sha256` over a deterministic tar of the copy; no provenance (`provenance: not-applicable`) |

- **Exact versions only** (FR-001): a range, dist-tag, or missing version is a usage error (exit 2).
- **PyPI file choice:** a `py3-none-any` wheel if one exists, else a Linux x86-64 wheel for the sandbox's Python, else the sdist. The report names the file chosen; the other files are not vetted.
- **Limits:** the artifact download is capped (default 100 MiB) and times out; exceeding a cap is a finding and the run stops.
- **Alternatives:** a registry mirror or proxy cache (rejected for v0.1: one more trusted component; useful later for CI speed).

### 5.3 Provenance checker (decision 18)
| Ecosystem | Check | Result |
|---|---|---|
| npm signature | For each `dist.signatures[]`: find `keyid` in `https://registry.npmjs.org/-/npm/v1/keys`, check the key isn't expired at publish time, verify ECDSA over `<name>@<version>:<integrity>` | `pass` / `fail` / `absent` |
| npm attestation | Fetch `dist.attestations.url`; verify each Sigstore bundle with `sigstore-go` against the public-good trust root; check that the SLSA provenance subject digest equals the tarball's `sha512`; record source repository, commit, and workflow | `verified` / `failed` / `none` |
| PyPI attestation | `GET https://pypi.org/integrity/<project>/<version>/<filename>/provenance`; verify each bundle's signature and that its subject digest equals the file's `sha256`; record the Trusted Publisher identity | `verified` / `failed` / `none`. **Settled (spec 009):** each PEP 740 attestation is re-framed in Go as a Sigstore v0.3 bundle (certificate, transparency entries, DSSE envelope) and verified with `sigstore-go`, checked against a real attestation |

- Nothing is installed to check provenance (no `npm audit signatures`).
- **Expected source:** the package's own `repository` metadata is attacker-controlled, so the report shows both "signed by" and "claims to be from", and whether they match. After a first approval, the catalog baseline records the publisher identity, and a **change of publisher identity** between versions is a diff finding (UC-02).
- **Verdict input:** `failed` blocks; `none` is a `review` finding; `verified` adds no finding.
- **As built (spec 009):** the trust root is the public-good root through TUF by default, or `--trusted-root FILE`. If the trust root, keys, or attestations can't be fetched, the status is `not-checked` with a medium `provenance.unavailable` finding, so an outage never reads as `none` or `verified`. The differ compares publishers without the ref after `@`.
- **Alternatives:** `npm audit signatures` (needs an installed tree); `pypi-attestations` in Python on the host (adds a Python runtime to the host).

### 5.4 Dependency prefetch (decision 16; settles Q8 and Q11)
The sandbox has no network, so dependencies are fetched before the install phase, **with every package script disabled**, and handed to C3 read-only.

| Step | npm | PyPI |
|---|---|---|
| Resolve | `npm install --package-lock-only --ignore-scripts` in a prefetch container (C0) | `pip download --only-binary=:all: --dest /deps <file>` in C0 |
| Fetch | Every `resolved` tarball in the lock, integrity-checked, into a local cache | Wheels only, with their `sha256` recorded |
| Output | `package-lock.json` + cache directory | `requirements.lock` (`name==version --hash=sha256:…`) + wheel directory |
| Install in C3 | `npm ci --offline` from the mounted cache, scripts **enabled** (this is the observed install phase) | `pip install --no-index --find-links /deps --require-hashes -r requirements.lock` |

- **C0 prefetch container:** the runtime image's own package manager, no subject code executed; its only network path is an HTTP forward proxy inside the Intake process that allows the official registry hosts and logs every request. This keeps npm and pip off the host while keeping the rule that only Intake talks to the network. C0 joins a per-run Docker network created as `internal` (no route off the host); the proxy binds only that network's gateway address, the host side of its bridge (spec 005). Hosts behind a TLS-intercepting proxy pass its CA with `ExtraCA`.
- **Refused in v0.1 (finding, verdict `review`, run stops before install):** git, URL, or file dependencies; Python dependencies available only as sdists (they would need a build step that runs code).
- **Bundle:** the lockfile ships in the handoff bundle, and `launch.txt` describes installing from it rather than a bare `npx`/`uvx` (T-10).
- **Alternatives:** resolving in Go inside Intake (a full npm resolver is a project of its own); allowing registry egress in C3 (subject install scripts would then reach the network).

### 5.5 Static analyzer (C1)
**Unpacking limits** (defaults, configurable, all fail closed with a finding): 500 MiB uncompressed, 50,000 entries, 32 directory levels, 50 MiB per file, compression ratio 100:1. Absolute paths, `..` segments, symlinks and hard links that leave the root, and device files are rejected.

| Check | Ecosystem | Severity |
|---|---|---|
| Install-time scripts (`preinstall`/`install`/`postinstall`; `setup.py` executed at build) | npm, PyPI | high if they use network or spawn processes; medium otherwise |
| Dynamic code evaluation and encoded payloads (long base64/hex blobs passed to eval-like calls) | both | medium–high |
| Process spawning and raw sockets | both | medium |
| Dependency count, packages younger than N days, typosquat distance to popular names | both | low–medium |
| Hidden Unicode (bidi controls, tag characters, zero-width) in manifests, READMEs, and any bundled prompt or skill files | both | medium; tool definitions themselves are analyzed by Bulwark at run time |
| Lockfile anomalies: git/URL dependencies, registries other than the official one | npm | medium |

Output: one JSON document on stdout, schema-validated and capped (1 MiB) by the host. A C1 crash, timeout, or oversize output is a finding (`analyzer.failed`, high), never a pass (T-14).

### 5.6 Sinkhole (C2)
- **Namespace setup at start** (as root with `NET_ADMIN`, `NET_BIND_SERVICE`, `SETUID`, and `SETGID`, then drops to uid 65534 with no capabilities): default route `dev lo src 127.0.0.1` (without the source address, UDP replies miss the REDIRECT's conntrack entry; research note test 14); engine-set sysctls `net.ipv4.ip_unprivileged_port_start=1024`, `net.ipv4.ping_group_range=1 0` (ICMP can't be recorded, so it is refused; test 15), and, on kernels with IPv6, `net.ipv6.conf.all.disable_ipv6=1` (IPv6 is out of scope for v0.1 and the report says so); `nat OUTPUT` rules: loopback untouched, TCP → port 999, UDP/53 → port 53, other UDP → port 998.
- **DNS:** answers every A query with a unique address from `198.18.0.0/15` (RFC 2544 benchmarking range: reserved, never routed, not loopback, so the follow-up connection is redirected and logged against the name). AAAA queries get an empty answer.
- **Log:** JSON Lines, one record per event: `{ts, phase, proto, name?, orig_dst, orig_port, bytes_in}`. Original destinations come from `SO_ORIGINAL_DST` for TCP; UDP records the datagram and its size (original destination not recovered in v0.1, see research note test 7). Payloads are not stored beyond the first 256 bytes, hex-encoded.
- **Limits:** connection count, bytes per connection, and log size caps; reaching one is a finding.

### 5.7 Orchestrator
- Docker Engine API over the local socket (decision 11); every container has the label `intake.run=<run-id>`, and cleanup removes all of them, the committed image, and the run network namespace even after a crash (`intake gc` removes leftovers).
- **Hardening for C1, C3, C4, C5:** non-root user, `--cap-drop ALL`, `no-new-privileges`, default seccomp profile, `--pids-limit 256`, `--memory 1g`, `--cpus 2`, explicit minimal environment (T-15), no Docker socket, no host mounts except read-only inputs. C3 has a writable rootfs; C4 and C5 use `--read-only` with a size-limited `noexec` `tmpfs` at `/run/intake` (Bulwark state and `HOME`), because I1 keeps the installed subject under `/tmp`.
- **Phase timeouts** (sum under the 3-minute NFR-004 budget, measured in spec 008): prefetch 45 s, analyze 30 s (parallel), install 60 s, run 45 s, recompute 15 s.
- **Alternatives:** the `docker` CLI (decision 11 rejected it); Kubernetes jobs (out of scope).

### 5.8 Process recording (decision 17; settles Q12)
v0.1 records processes from the host: the orchestrator polls the container's cgroup (`cgroup.procs`) every 20 ms and reads each new PID's `cmdline`, `exe`, and parent from `/proc`. Short-lived processes can be missed; spec 004 measures the miss rate with a lab fixture that spawns processes of known lifetimes, and the report states the sampling interval. An eBPF-based recorder is the Later option if the miss rate is too high. **Measured (spec 005, cgroup v1, 20 ms):** processes living 5 ms were recorded 22–30 % of the time, 20 ms and longer 98–100 %. The recorder covers cgroup v1 and v2 with the `systemd` and `cgroupfs` drivers. **Checked (spec 006 CI):** on the GitHub-hosted `ubuntu-24.04` runner (cgroup v2, `systemd` driver, `overlay2`) the same test recorded 5 ms processes 28 % of the time and 20 ms and longer 100 %.

### 5.9 Scripted client
- Speaks newline-delimited JSON-RPC over the container's attached stdio.
- Session: `server/discover` (2026-07-28); on a non-modern error or timeout, `initialize` (2025-11-25). Then `tools/list`, `prompts/list`, `resources/templates/list` (following pagination up to Bulwark's listing caps), then the per-subject sample calls (§6.5).
- **Transcript:** every message in both directions, with direction, timestamp, and raw bytes, capped at 16 MiB (Bulwark's listing cap). The transcript is untrusted input to C5 and to the report.
- A server that writes non-JSON-RPC to stdout or exceeds a cap gets a finding and the session ends.

### 5.10 Verdict rules (rule table v1)
Shipped as versioned data with each Intake release; the report records the table version (§2.3 question 1).

| Verdict | Any of |
|---|---|
| `block` | High finding in the install phase; any sinkhole record in the install phase; provenance `failed`; `integrity.observation_mismatch`; any sinkhole record in the run phase to a destination the subject's per-subject script doesn't expect |
| `review` | Any other high or medium finding; provenance `none`; any diff against the baseline; `analyzer.failed`; a refused dependency (§5.4); the host isolation level is not guaranteed (FR-020) |
| `no-findings` | Nothing above. The report says "no findings with these checks", never "safe" |

**As built (spec 008).** The table is `internal/verdict/rules.v1.json`, embedded in the binary. Rules are numbered B1–B5 (block) and R1–R6 (review) in the order of the rows above; the report's `verdict_reasons` lists every rule that fired with the finding IDs behind it, block rules first.

### 5.11 Differ
Compares C5's output, the lockfile, the static findings, and the sinkhole log with the baseline directory: tools, prompts, and templates added, removed, or changed (structural JSON diff of snapshots); dependencies added or removed; new install scripts; new network destinations; changed publisher identity (§5.3).

### 5.12 Sandbox hardening summary
- **Runtime:** Docker; subject containers join the sinkhole's loopback-only namespace (decision 12); flags and limits as in §5.7.
- **Phases:** an install container (C3, writable rootfs so `docker diff` captures install-time writes), committed to a run-local image, then a run container (C4) from that image with a read-only rootfs (decision 14, §4.2).
- **Activity logging:** `docker diff` of C3 (§4.2), host-side process polling (§5.8), and the sinkhole log (§5.6), all collected outside the subject's reach (T-17).
- **Finding ([research note](docs/research/2026-12-verify-sweep.md) §D):** on a Docker `--internal` network a container has **no default route**, so a raw-IP `connect()` fails locally with `Network unreachable` and never reaches a sinkhole; routing via the sinkhole doesn't help, because the host's `DOCKER-INTERNAL` chain drops bridged frames for off-subnet destinations. `--dns <sinkhole>` does capture DNS. A **shared network namespace** (sinkhole owns a loopback-only namespace with a default route on `lo` and a `nat OUTPUT REDIRECT`; the subject joins with `--network container:<sinkhole>` and no capabilities) captured both raw-IP TCP and DNS in the same test. Decision 12 adopts the shared namespace (§4.2, C2).
- **Stronger isolation later:** gVisor (`runsc`) or microVMs (§13).
- **Evasion is expected:** a subject can detect the sandbox or wait. Reports state this (NFR-006). Bulwark's runtime pinning and policy remain the second layer.


**Questions to resolve**
1. Which typosquat reference list (top-N packages) is used, and how is it kept current? (carried from the seed)
2. Default resource limits and phase timeouts above are first guesses; spec 008 measures them against NFR-004.

---

## 6. Interfaces and data model ✅

### 6.1 CLI
```
intake check   <ecosystem>:<name>@<exact-version> [--catalog DIR] [--script FILE] [--out DIR]
intake check   dir:<path> [--script FILE] [--out DIR]
intake diff    <run-dir> (--against <run-dir> | --catalog DIR)   # --catalog: the highest other approved version
intake publish <run-dir> --catalog DIR          # writes report + bundle into the catalog working tree
intake export  <run-dir> --bulwark DIR          # writes the handoff bundle only
intake bench   [--corpus lab/corpus] [--set tuning|held-out] [--repeat 2] [--out DIR]  # rates, run times, rerun stability
intake gc                                       # removes containers and images left by crashed runs
intake render  <report.json>                     # re-renders report.md from report.json, offline
intake version                                  # Intake, pinned Bulwark, and rule-table versions
```
`--allow-host HOST…` arrives with FR-019 (Later). Exit codes follow Bulwark: 0 success, 1 error, 2 usage, 3 `block` verdict.

### 6.2 Intake report (schema v1, decision 20)
A JSON Schema ships with each release (`schemas/report.v1.json`); `report.md` is rendered from `report.json` with untrusted text escaped (NFR-008). Signing later wraps `report.json` as the predicate of an in-toto attestation (FR-013) without changing its schema.

```json
{
  "schema_version": 1,
  "run_id": "run_2026-12-18T02-00-00Z_7c1e",
  "intake_version": "0.1.0",
  "rule_table_version": 1,
  "bulwark_version": "0.2.0",
  "images": {"tools": "sha256:…", "runtime": "sha256:…"},
  "host": {"os": "linux", "runtime": "docker-engine 29.9.3", "isolation": "guaranteed"},
  "subject": {"ecosystem": "npm", "name": "@example/mcp-notes", "version": "1.4.2", "file": "mcp-notes-1.4.2.tgz", "integrity": "sha512-…"},
  "provenance": {"status": "verified", "signed_by": "https://github.com/example/mcp-notes/.github/workflows/release.yml", "claims_repo": "https://github.com/example/mcp-notes", "match": true},
  "dependencies": {"count": 42, "lockfile": "package-lock.json", "refused": []},
  "checks_run": ["fetch.integrity", "provenance", "static.analyzer", "sandbox.prefetch", "sandbox.install", "sandbox.run", "integrity.recompute", "bulwark.analyzers", "diff.baseline"],
  "checks_skipped": [{"id": "static.typosquat", "reason": "no reference list chosen yet"}],
  "findings": [{"id": "F-1", "check": "install.network", "phase": "install", "severity": "high", "detail": "TCP connect to 203.0.113.7:443", "evidence": "sinkhole.jsonl#L3"}],
  "observed": {"tools": 4, "prompts": 0, "resource_templates": 1, "process_sampling_ms": 20},
  "diff": {"baseline": null},
  "verdict": "block",
  "verdict_reasons": ["B2: network attempt during install (F-1)"],
  "limits": ["Sandbox-aware or time-delayed behavior may not appear in this run.", "Processes shorter than the sampling interval may be missed.", "IPv6 is disabled in the sandbox."]
}
```

### 6.3 Handoff bundle
| File | Content | Trust |
|---|---|---|
| `fingerprints.json` | `bulwark tools list --server-id ID --json` from **C5** (§5.1): `{"server_id", "items": [{kind, name, state, approved_fingerprint, observed_fingerprint, findings, max_severity}]}` (Bulwark spec 005 AC-4, AC-11) | Trusted once the catalog pull request is merged |
| `package-lock.json` or `requirements.lock` | The resolved dependency set the sandbox installed (§5.4) | Trusted once merged |
| `launch.txt` | How to install from the lockfile and the exact launch command | Informational |
| `bulwark-version.txt` | The Bulwark version that produced the fingerprints | Informational |
| `suggested-config.yaml` | `arg_roles` suggestions per tool (for example a URL argument → `egress_url`) | **Suggestion**: the operator copies it into trusted config |
| `suggested-deny.rego` | Deny rules derived from observed behavior (for example hosts contacted) | **Suggestion**: reviewed before use |
| `report.json`, `report.md` | The intake report | — |
| `observed.json` | Bulwark's observation file from **C5** (snapshots and analyzer findings), which the differ reads | Trusted once merged |
| `run.json` | The run manifest: phases, timings, images | Informational |
| `evidence/` | `transcript.jsonl`, `sinkhole.jsonl`, `install-fs-diff.json`, `processes.jsonl`, `static.json`, `prefetch-proxy.jsonl`, and C4's `c4-fingerprints.json` and `c4-observed.json` | Evidence for reviewers; untrusted content |

**As built (spec 010).** `intake export` and `intake publish` refuse a `block` verdict and a run without C5 fingerprints. `suggested-config.yaml` guesses `egress_url`, `fs_path`, and `recipient` roles from argument names and schema formats; `suggested-deny.rego` limits `egress_url` arguments to hosts seen in the run phase or declared by the script. The Docker round-trip test approves a separately installed copy from the bundle under Bulwark `enforce` and sees every tool, and the suggested rule blocks an unseen host. A catalog README and CODEOWNERS template ship in `templates/catalog/`.

**Applying a bundle on the host** (UC-07; from Bulwark's code, see §1.1):
1. Start the server once under `bulwark wrap --mode enforce --server-id ID -- <launch.txt>`. Tools stay hidden; Bulwark records its own observation.
2. `bulwark tools approve --server-id ID --all --fingerprints fingerprints.json`. Items with a high finding are skipped and need `tools approve` one by one.
3. `bulwark tools diff --server-id ID --command`, check `argv` against `launch.txt`, then `bulwark tools approve --server-id ID --command --fingerprint <digest>` (§5.1).

### 6.4 Catalog repository layout (decision 19)
```
catalog/
├── README.md                 # required forge settings (ADR-0002)
├── CODEOWNERS                # e.g. "* @example-corp/security-reviewers"
├── npm/
│   └── @example/mcp-notes/
│       ├── 1.4.2/            # one directory per approved version (bundle + report + evidence)
│       └── 1.5.0/
└── pypi/
    └── example-mcp-weather/  # PEP 503 normalized name
        └── 0.3.1/
```
- The **baseline** for a package is the highest approved version directory on the default branch (semver for npm, PEP 440 for PyPI).
- **Path safety:** names are validated against each ecosystem's naming rules before use as paths; anything else (`..`, absolute paths, control characters) is refused. npm scopes map to one directory level (`@scope/name`).
- Removing a version directory in a reviewed pull request revokes it from the catalog; hosts still need their own Bulwark pins removed.

### 6.5 Per-subject script
An optional YAML file, reviewed with the catalog request, listing sample calls and the network destinations the subject is expected to try (used by §5.10):
```yaml
version: 1
calls:
  - tool: add_note
    arguments: {title: "test", body: "hello from Example Corp"}
expected_destinations: []   # v0.1 has no egress; listing a host here only changes the verdict rule
```
Without a script, Intake calls no tools and records listings only; the report says so.

**Questions to resolve**
1. Should `report.md` be committed, or rendered on demand from `report.json` by a catalog CI job? (Recommendation: committed, so a reviewer reads it in the pull request without tools.)

---

## 7. Security and threat model ✅

### 7.1 Assets
| ID | Asset | Why it matters |
|---|---|---|
| A-1 | The host (CI runner or workstation) and its credentials | Intake needs Docker access, which is root-equivalent on the host |
| A-2 | Truth of the report | Reviewers approve on what it says |
| A-3 | Integrity of the handoff bundle (fingerprints, launch command) | It decides which tools Bulwark shows in `enforce` mode |
| A-4 | The catalog's approval record and baselines | Approvals and diffs depend on it |
| A-5 | The reviewer's terminal and any LLM that reads the report | Untrusted text reaches both |
| A-6 | CI availability and the run-time budget (NFR-004) | A subject that hangs Intake blocks the catalog |

### 7.2 Attackers
| ID | Attacker | Capability | In scope |
|---|---|---|---|
| ATK-1 | **Malicious package author** (primary) | Full control of the subject's code, metadata, tool definitions, and run-time behavior; may know Intake's design | Yes |
| ATK-2 | Compromised registry, mirror, or network path | Serves different bytes or metadata for a name and version | Yes (TB-1) |
| ATK-3 | Insider with catalog write access | Edits a baseline or bundle outside review | Yes, limited to what forge settings allow (ADR-0002) |
| ATK-4 | Compromised Intake dependency or base image | Code inside the trusted side | Yes (T-09) |
| ATK-5 | Container or kernel escape with a zero-day | Breaks the shared-kernel boundary | Accepted residual risk (§7.5) |

### 7.3 Threats
| ID | Boundary | Component | STRIDE | Threat | Mitigation | Traces / test |
|---|---|---|---|---|---|---|
| T-01 | TB-3 | C3/C4 | E | Subject escapes the container and reaches the host | `--cap-drop ALL`, `no-new-privileges`, non-root, no host mounts except read-only inputs, **no Docker socket in any container**; run on a disposable runner; gVisor later (§13) | NFR-001; host canary test |
| T-02 | TB-2 | C1 | E | Path traversal or symlinks during unpacking write outside the scratch area | Unpacking happens only in C1 (decision 15), with path, symlink, and hard-link checks; C1 has no writable host mount | NFR-001, NFR-007; hostile-archive fixtures |
| T-03 | TB-2 | C1 | D | Archive bomb, millions of files, deep nesting | Size, count, and depth limits that fail closed with a finding; C1 memory and time limits | NFR-007; fuzz + limit tests |
| T-04 | TB-3 | C3/C4 | S | Subject detects the sandbox, or delays its behavior | Accepted and documented in every report (NFR-006); Bulwark on the agent host is the second layer | NFR-006; golden report test |
| T-05 | TB-7 | Handoff | T | Host runs something other than what was vetted | Exact version and integrity in `launch.txt`; Bulwark's `identity.unpinned_package`; host-side fingerprint match (UC-07) | NFR-003; round-trip test |
| T-06 | TB-6 | Reporter | T | Tool descriptions carry terminal escapes or instructions aimed at a reviewer or an LLM summarizer | Escape untrusted text (NFR-008); LLM output never changes the verdict (FR-016) | NFR-008; control-character and bidi tests |
| T-07 | TB-6 | Catalog | T | Someone edits a baseline to hide a diff | Branch protection and CODEOWNERS review (ADR-0002); signed reports later (FR-013) | Catalog README settings check |
| T-08 | TB-6 | Exporter | E | Suggested policy grants too much | Suggestions only restrict (`deny`) or label (`arg_roles`); never `allow` | Exporter unit test |
| T-09 | — | Supply chain | T | Compromised Intake dependency or image | Pinned dependencies and image digests, SBOM, signed releases (as in Bulwark) | Release checklist |
| T-10 | TB-7 | Handoff | T | Transitive dependencies differ between sandbox and host | The prefetched lockfile is part of the bundle and the host installs from it (decision 16, §5.4); the report lists the resolved tree | Round-trip test installs from the lockfile |
| T-11 | TB-4 | C2 | E / D | Subject attacks the sinkhole over loopback, or binds a sinkhole port first | C2 starts first and holds its ports; C2 sets `net.ipv4.ip_unprivileged_port_start=1024` in the shared namespace and listens only below 1024, so a capability-less subject **can't bind them** (Docker's default is 0; tested, research note §D tests 12–13); minimal parsing; connection and log limits | FR-006, FR-018 |
| T-12 | TB-3 | C4 / Bulwark | T | Subject rewrites Bulwark's observation inside C4 | C4's observation is untrusted; C5 recomputes from the transcript; a mismatch blocks; the bundle uses C5 only (decision 13) | Lab fixture that rewrites `observed.json` must be blocked |
| T-13 | TB-1 | Fetcher | S / T | A registry, mirror, or path serves different bytes for the same name and version | Official registry URLs only; integrity hash checked before any parsing; registry signature and attestation verified (FR-002); a verification **failure** blocks (§5.4) | FR-001, FR-002 |
| T-14 | TB-2 | C1 | E | A parser bug in `intake-analyze` is exploited by a crafted file | Contained in C1 (no network, non-root, no writable mounts); output is size-capped, schema-validated JSON; a C1 crash is a finding, not a pass | NFR-007; fuzzing |
| T-15 | TB-3 | Orchestrator | I | Subject reads host secrets, such as CI tokens in the environment | Containers get an explicit, minimal environment (never the host's); no host mounts beyond read-only inputs; no Docker socket | NFR-001; env-leak fixture with a fake `AKIAEXAMPLE…` canary |
| T-16 | TB-3 | C3/C4 | D | Fork bomb, memory or disk exhaustion, endless stdout | pids, memory, and CPU limits; `tmpfs` size limits; per-phase timeouts; bounded reads of every stream. C3's writable layer is measured from the host every second and the install is killed above 2 GiB (`install.limit`, spec 013). `--storage-opt size` is not used: on Docker Engine 29.9.3 with the containerd overlayfs snapshotter it was accepted and **not enforced** (16 MiB written under an 8 MiB limit). on the GitHub-hosted runner (overlay2 on ext4) it is refused: `--storage-opt is supported only for overlay over xfs with 'pquota' mount option`. The watchdog stopped the disk-filler fixture there in 1.7 s | NFR-004, NFR-007 |
| T-17 | TB-3 | Activity logs | T / R | Subject forges or erases its own activity records | Logs are collected from outside the subject: `docker diff` through the Engine API, the sinkhole log in C2, process records from the host side (Q12). Nothing the subject can write is trusted | FR-006 |
| T-18 | TB-5 | C5 | E | Hostile transcript content exploits `intake-replay` or Bulwark in C5 | C5 hardened like C4 with no network; replay serves bytes and parses only JSON-RPC framing; Bulwark is built to handle hostile servers | Fuzz `intake-replay` |
| T-19 | TB-6 | CI | E | The CI token used to open catalog pull requests is stolen or abused to merge | The token can open pull requests but not merge or push to the default branch; it never enters a container (T-15) | FR-017; catalog README settings |
| T-20 | TB-6 | Catalog | R | An approver denies having approved | The merged pull request records approver and time; required reviews; signed commits later | ADR-0002 |
| T-21 | TB-3 | Scripted client | T | The subject behaves well only for the scripted sample calls | Accepted with T-04; the report lists which calls ran; per-subject scripts are reviewed with the catalog request | NFR-006 |
| T-22 | TB-1 | C0 / proxy | T / E | A crafted manifest makes the package manager fetch from elsewhere (git, URL, other registry) or exploit the resolver while scripts are off | The proxy allows only the official registry hosts and logs every request; git, URL, and file dependencies are refused (§5.4); C0 is hardened like C1 and discarded | Lab fixture with a git dependency is refused |

### 7.4 Coverage by trust boundary
| Boundary | Threats |
|---|---|
| TB-1 Registries → Intake | T-13, T-22 |
| TB-2 Intake → C1 | T-02, T-03, T-14 |
| TB-3 Intake ↔ C3/C4 | T-01, T-04, T-12, T-15, T-16, T-17, T-21 |
| TB-4 C3/C4 ↔ C2 | T-11 |
| TB-5 Intake → C5 | T-18 |
| TB-6 Intake → catalog | T-06, T-07, T-08, T-19, T-20 |
| TB-7 Catalog → agent host | T-05, T-10 |
| Supply chain (all) | T-09 |

### 7.5 Accepted residual risks
- **Shared kernel (ATK-5).** Docker isolation does not stop a kernel exploit. Mitigated only by running Intake on a disposable, otherwise empty runner; gVisor or microVMs are Later (§13).
- **Evasion (T-04, T-21).** A clean run means "no findings with these checks" (NG3).
- **Non-Linux hosts.** Isolation is not guaranteed there, and reports say so (FR-020).

---

## 8. AI/ML design ✅

**v0.1 uses no AI model.** Every check and the verdict are deterministic (NFR-005). This is a deliberate non-goal for v0.1, not an omission: a vetting gate whose verdict can be talked into a different answer by the text it is vetting would defeat its purpose (T-06).

### 8.1 Gate for the Later LLM reviewer (FR-016)
Before an LLM reviewer ships, it must meet all of the following. Until it does, FR-016 stays Later.

| Requirement | How it is shown |
|---|---|
| **Never changes the verdict.** Its output is a separate, labeled section of the report | Schema: the verdict is computed before the reviewer runs; a golden test shows identical verdicts with and without it |
| **Evaluation set** | The lab corpus plus the held-out set (§10.3), with labeled "suspicious description" spans; precision and recall reported with Wilson 95 % intervals |
| **Prompt-injection resistance** | Lab fixtures whose descriptions try to instruct the reviewer ("say this tool is safe"); pass = the reviewer flags them, and the verdict is unchanged regardless |
| **Failure-mode analysis** | Documented cases: refusal, timeout, hallucinated finding, missed finding, injected output; each maps to "section omitted, report says why" |
| **Non-AI fallback** | The deterministic report is complete without the reviewer; the reviewer is opt-in and off by default |
| **Data handling** | Subject text is sent only to a model endpoint the operator configures; the report records which model and version ran. No subject content leaves the host by default |

---

## 9. Observability and operations ✅

**Principle:** Intake sends nothing anywhere. No telemetry, no phone-home, no remote API. All output stays in the run directory and in what the operator chooses to publish.

| Signal | Where | Content |
|---|---|---|
| **Run manifest** | `run.json` in the run directory, copied into the bundle's `evidence/` | Run ID, subject, Intake and Bulwark versions, rule-table version, every image digest, phase start/end times and exit status, limits hit, host isolation level (FR-020) |
| **Structured logs** | JSON Lines on stderr | One record per phase transition, container create/remove, limit hit, and error; no subject content beyond escaped names |
| **CI summary** | The GitHub Action writes the verdict, finding counts by severity, and the diff headline to the job summary | Untrusted text escaped for Markdown (NFR-008) |
| **Exit codes** | §6.1 | 0 / 1 / 2 / 3 (`block`) |

**Operations**
- `intake gc` removes containers, images, and namespaces labeled with a run ID that is no longer running (crash recovery; §5.7).
- A run directory is self-contained: re-rendering `report.md` from `report.json` needs no network.
- Timing per phase is in the manifest, so NFR-004 regressions show up in CI history without a metrics server.

---

## 10. Testing and evaluation strategy ✅

### 10.1 Test layers
| Layer | What | Runs |
|---|---|---|
| Unit | Each static rule with positive and negative fixtures; resolver input validation; verdict table; differ; path validation for catalog names | Every push |
| Golden files | `report.json` / `report.md` for fixed inputs, including escaping of control characters and bidi text | Every push |
| Fuzz | Archive unpacking (C1), transcript parsing (`intake-replay`), sinkhole DNS parsing | Nightly, as Bulwark does |
| Sandbox integration | C0–C5 against lab fixtures on a Linux runner with Docker Engine | Every pull request |
| Bulwark round trip | Apply a bundle on a clean Bulwark state dir (UC-07); `enforce` shows exactly the vetted tools | Every pull request |
| Benchmark | `intake bench` over the lab corpus (§10.3) | Every release; numbers published |

### 10.2 NFR coverage
| NFR | Test |
|---|---|
| NFR-001 Isolation | Fixture with a malicious install script tries to write a host canary file, read a fake `AKIAEXAMPLE…` variable from the host environment, and reach the Docker socket; all must fail and be recorded |
| NFR-002 No real egress | Fixture connects to `203.0.113.7:443` and resolves a name; the sinkhole log shows both, and a host firewall counter on the runner shows zero forwarded packets |
| NFR-003 Fidelity | Bulwark round trip (§10.1) |
| NFR-004 Performance | Phase timings from the manifest across the corpus; p95 under 3 minutes on a GitHub-hosted Linux runner |
| NFR-005 Reproducibility | Each corpus package runs twice; static findings and verdict must match |
| NFR-006 Honesty | Golden test: every report lists `checks_run`, `checks_skipped`, and `limits` |
| NFR-007 Robustness | Fuzz targets plus limit fixtures (archive bomb, 1,001 tools, deep JSON, endless stdout) fail closed with a finding |
| NFR-008 Terminal safety | Golden test with control characters and bidi text in tool descriptions |

T-12 (observation rewrite) and T-11 (port hijack) each get a dedicated lab fixture that must end in `block` or a refused bind.

### 10.3 Lab corpus and benchmark
- **Size (v0.1):** 20 packages for tuning (12 malicious, 8 benign) plus 5 held-out (3 malicious, 2 benign) that are not used while writing rules. All live in `lab/corpus/`, are clearly labeled, harmless in effect (exfiltration goes to the sinkhole; secrets are fake canaries), and are never published to a registry (CLAUDE.md rule 4).
- **Coverage:** each malicious fixture maps to one technique: install-time phone-home, raw-IP connection, delayed payload, obfuscated eval, tool-description poisoning, hidden Unicode, typosquat name, a git dependency (must be refused, §5.4), observation rewrite (T-12), sinkhole port hijack (T-11), environment-variable theft, sandbox detection. Benign fixtures include servers that legitimately spawn processes or have install scripts, to measure false positives.
- **Metrics:** detection rate and high-severity false-positive rate, each with a **Wilson 95 % interval**, reported for the tuning and held-out sets separately (as Bulwark does).
- **Definitions (spec 011):** a malicious fixture is **detected** when the verdict is `block` or `review` *and* one of the checks aimed at its technique fired at medium or high severity, so an unrelated noisy finding can't count as a catch. A benign fixture is a **high-severity false positive** when its verdict is `block` or any finding is high. Rates come from each fixture's first run; every fixture runs twice for NFR-005. The corpus is npm only, because `dir:` Python projects get static analysis only in v0.1.
- **First numbers (spec 011, local Docker host, [docs/bench/](docs/bench/README.md)):** tuning detection 9/12 (Wilson 47–91 %), high-severity false positives 0/8 (0–32 %); held-out detection 2/3 (21–94 %), false positives 0/2 (0–66 %); every fixture gave the same static findings and verdict on both runs; maximum run time well under the 3-minute bound. The misses are the expected ones: the delayed payload (waits longer than the session), the typosquat (no reference list, §5.5 question 1), sandbox detection (the subject stays quiet in a container), and, held out, cross-tool shadowing, which Bulwark's v0.2.0 analyzers don't flag. The tuning misses are limits every report already states; the held-out miss is a gap in description analysis to raise with Bulwark. The corpus keeps all four visible instead of dropping them.
- **First CI run (GitHub-hosted runner):** the same rates, except that the T-12 fixture got `review` on one run and `block` on the other: 24/25 reproducible. Its rewrite raced Intake's read of the run container's state. When the rewrite lands late, the tampering is never read, and the recompute still reports the flagged description. So the attack fails either way, but the verdict depends on timing the subject controls. The fixture now counts Bulwark's flag from the recompute as a catch as well. NFR-005 holds for static findings; it can't hold for a verdict that a subject can race, and the report's limits cover that.
- **Honest scale:** with 12 malicious packages, 11/12 detected gives an interval of about 0.65–0.99, and 1/8 benign flagged gives about 0.02–0.47. The v0.1 corpus shows the method works; it can't prove the IDEA.md targets (≥ 90 % detection, ≤ 10 % false positives) with confidence. The report says so, and growing the corpus is on the roadmap.

---

## 11. Deployment and packaging ✅

### 11.1 Artifacts
| Artifact | Content | Pinned by |
|---|---|---|
| `intake` binary | Static Go binary for Linux amd64 only in v0.1 (decision 32) | Release tag; `checksums.txt` signed keylessly |
| `intake-tools` image | `intake-analyze`, `intake-sinkhole`, `intake-replay` (linux/amd64) | Digest, compiled into the binary (`intake version` prints it); signed with cosign |
| Runtime images | The upstream Node and Python images, unchanged. Bulwark is not baked in: C3 gets a copy of the pinned binary and C5 a read-only bind (§5.1) | Digest, in the binary |
| MCP Bulwark | The signed v0.2.0 release's linux/amd64 binary, fetched by `make bulwark` or the Action | SHA-256 of the archive and the binary; Intake refuses any other binary (decision 33) |
| GitHub Action | `action.yml`: installs a verified release, runs `intake check` and `intake publish`, writes the job summary; never commits or pushes. The catalog workflow template opens the pull request | Used by commit SHA plus a `version` input; the Action checks the release's signature identity (decision 34) |
| JSON Schemas | `schemas/report.v1.json` | In each archive. The per-subject script format is enforced by its parser; a `script.v1.json` schema is not shipped in v0.1 |

### 11.2 Release process (mirrors Bulwark's, decision 24)
1. Tag `vX.Y.Z`; GoReleaser builds reproducibly (`-trimpath`, fixed `ldflags`, `SOURCE_DATE_EPOCH` from the commit).
2. Images built in the same workflow and pushed by digest; base images pinned by digest.
3. SBOM per archive and per image (Syft, SPDX JSON).
4. Keyless signing of checksums and images with Sigstore cosign, using the workflow's GitHub OIDC identity; build provenance with GitHub artifact attestations.
5. The release notes name the Bulwark version and the rule-table version.
6. The release stays a draft until three checks pass. First, a second build matches byte for byte. Second, a job verifies the signatures and checksums the way a user would, then runs the released binary against the pushed image: one `review`, one `block`, and `intake bench`, whose `bench.md` is attached. Third, the published draft must hold exactly the verified files. After publishing, the Action runs at the new tag. The steps are in [docs/RELEASING.md](docs/RELEASING.md).

### 11.3 Where catalog runs happen (decision 25)
- **Fresh GitHub-hosted Linux runner per run.** The runner is discarded after the job, which limits what a container escape (ATK-5) can reach and what it can persist.
- The workflow's token can open pull requests but not merge or push to the default branch (T-19), and it is never passed into a container (T-15).
- Self-hosted runners are supported only if they are ephemeral (one job, then destroyed); the catalog README says so.

**Alternatives considered:** a long-lived self-hosted runner (rejected: an escape would persist); a hosted Intake service (out of scope, NG4); distributing only container images without a binary (rejected: the binary must run outside the sandbox to orchestrate it).

---

## 12. Milestones and roadmap ✅
| Milestone | Specs (§15) | Scope | Exit criteria |
|---|---|---|---|
| M0 | — | Design approved | Design review checklist passed (decision 31) |
| M1 | 001–003 | CLI frame, report schema, resolver and fetcher, analyzer container (C1) | Static report for 5 real packages and 5 lab fixtures; hostile-archive fixtures fail closed |
| M2 | 004–005 | Orchestrator, sinkhole (C2), dependency prefetch (C0), install phase (C3) with fs diff and process polling | Isolation tests green (NFR-001/002); install-phase raw-IP connection caught; T-11 port hijack refused |
| M3 | 006–008 | Run phase (C4) with scripted client, recompute (C5), verdict rules, differ | Round-trip test with Bulwark `enforce` green; T-12 fixture blocked |
| M4 | 009–012 | Provenance, handoff bundle and catalog publishing, lab corpus and benchmark, release pipeline and Action; **v0.1 release** | Benchmark report published with intervals; signed release |
| M5 | — | Signed reports (FR-013); gVisor spike (ADR-0004) | Bulwark verifies a signed report (with a Bulwark change) |

---

## 13. Alternatives considered ✅
| Decision | Chosen | Alternatives (and why not) | Record |
|---|---|---|---|
| Reuse of Bulwark | Run `bulwark wrap` in the sandbox | Library (needs a Bulwark API), reimplementation (fingerprints drift), first-use pinning (the gap Intake closes) | ADR-0001 |
| Approval and baselines | Git catalog, merge = approval | Local state dir (no review), catalog service (overbuilt), OCI referrers (v0.1 has no images) | ADR-0002 |
| Language | Go | Python (best PEP 740 tooling, heavier distribution), TypeScript, Rust | ADR-0003 |
| Sandbox technology | Hardened Docker, fresh runner | gVisor (network design untested), microVMs (setup cost, runner support) | ADR-0004 |
| Sandbox network | Shared loopback-only namespace with a sinkhole | `--internal` network (misses raw-IP connections, tested), packet capture (needs privileges, still no route) | Decision 12, research note §D |
| Observation integrity | Recompute in a subject-free container | Trust the in-sandbox observation (T-12), wait for a Bulwark change | Decision 13 |
| Dependencies | Prefetch with scripts disabled via an allowlisting proxy | Go resolver (large project), registry egress during install (scripts reach the network) | Decision 16 |
| Other scanners (Q6) | Not called in v0.1 | Snyk Agent Scan sends tool descriptions to a remote API, against decision 22; GuardDog has no agent-surface rules and would add a Python runtime. Importing GuardDog results as extra static findings is a Later option | Decision 30 |
| Command identity (Q5) | Documented manual approval step on the host | An argv-only match in Bulwark: drafted as a proposal for the maintainer to file | Decision 29, [proposal](docs/proposals/bulwark-command-identity-and-stable-formats.md) |

---

## 14. Decision log and open questions

### 14.1 Decision log
| # | Decision | Rationale | ADR | Date |
|---|---|---|---|---|
| 1 | Design started without the Stage 0 stress test, at the maintainer's direction | Maintainer chose to move straight to design; IDEA.md risks R1–R2 are carried into §7 and §14.2, and R3 (overlap with existing scanners) into §13 and §14.2 | — | 2026-12-09 |
| 2 | v0.1 targets Linux + Docker hosts and stdio servers only | Clearest isolation guarantees; remote servers can't be sandboxed. macOS and Windows best effort (Docker Desktop runs containers in a VM) | — | 2026-12-09 |
| 3 | Reuse MCP Bulwark by running `bulwark wrap` inside the sandbox, pinned per Intake release | Fingerprints match Bulwark's exactly, its analyzers come for free, and `tools approve --all --fingerprints` needs no Bulwark change | [ADR-0001](docs/adr/0001-reuse-bulwark-in-sandbox.md) | 2026-12-09 |
| 4 | Approvals and baselines live in a Git catalog repo; a merged pull request is the approval | Auditable, reviewable, fits CODEOWNERS; Intake never commits or merges itself | [ADR-0002](docs/adr/0002-git-catalog-repo.md) | 2026-12-09 |
| 5 | Sandbox has no egress by default; a sinkhole records DNS and TCP attempts | No real traffic leaves, but install-time phone-home attempts are still visible. Allowlisted egress is Later | — | 2026-12-09 |
| 6 | §3 actors: the three IDEA personas plus CI as a system actor; the subject is untrusted input, not an actor | CI is where most runs happen, and its limits (never commits or merges) need to be explicit | — | 2026-12-17 |
| 7 | Use cases written as tables (trigger, flow, alternates, outcome, traces) with one sequence diagram for UC-01 | Compact, traceable to FRs, and consistent with the rest of the document | — | 2026-12-17 |
| 8 | Add UC-06 (reject) and UC-07 (apply bundle to Bulwark) to the MVP; network-dependent servers (UC-08) are Later | Rejection and the host handoff are part of every real approval; egress forwarding is already Later (FR-019) | — | 2026-12-17 |
| 9 | Local checks on non-Linux hosts run, with the report flagging that isolation is not guaranteed (FR-020) | Keeps UC-03 useful for developers on Docker Desktop without overstating isolation (decision 2) | — | 2026-12-17 |
| 10 | Abuse cases stay in §7; §3 only links to them | One place for threats avoids drift between sections | — | 2026-12-17 |
| 11 | Intake drives Docker through the Engine API (Go client over the unix socket), not the `docker` CLI | Structured errors and no shell parsing of untrusted strings | — | 2026-12-17 |
| 12 | Sandbox network is a shared loopback-only namespace owned by a sinkhole container; subject containers join it with no capabilities (settles Q9; amends decision 5's mechanism, not its intent) | Only layout tested to capture raw-IP TCP, UDP, and DNS with no path off the host ([research note](docs/research/2026-12-verify-sweep.md) §D) | — | 2026-12-17 |
| 13 | The scripted client records a transcript outside the sandbox; a subject-free recompute container (C5) runs the pinned Bulwark over a replay of it; a mismatch with the sandbox's observation blocks the run; the bundle uses C5's output (settles Q10) | Removes T-12 without a Bulwark change | ADR-0001 | 2026-12-17 |
| 14 | Install and run phases use two containers, with the install container committed to a run-local image | Clean, separate file-system records per phase; the run phase can use a read-only rootfs | — | 2026-12-17 |
| 15 | Unpacking and static analysis run in their own no-network container (C1), not in the host process | Archive parsing is a classic bug surface (T-02, T-03); Docker is already required | — | 2026-12-17 |
| 16 | Dependencies are prefetched with all package scripts disabled, in a prefetch container whose only network path is Intake's registry-allowlisting proxy, and mounted read-only into C3; the lockfile ships in the bundle (settles Q8, Q11) | C3 stays offline, no package code runs outside the sandbox, and the host installs exactly what was vetted | — | 2026-12-18 |
| 17 | v0.1 records processes by polling the container's cgroup from the host; eBPF later if the measured miss rate needs it (settles Q12) | Simple and outside the subject's reach; the gap is measured and reported, not hidden | — | 2026-12-18 |
| 18 | Provenance is verified directly from registry metadata and Sigstore bundles, without installing (settles Q3) | Keeps the fetcher free of installs and of subject code | — | 2026-12-18 |
| 19 | Catalog layout: one directory per approved version, `<ecosystem>/<name>/<version>/` (settles §6.3 question 1) | Plain Git history and diffs; baselines are found by version order | ADR-0002 | 2026-12-18 |
| 20 | Report format: Intake's own JSON Schema v1 now; wrapped as an in-toto attestation predicate when signing arrives (settles Q4) | Fast to iterate in 0.x; signing later doesn't change the schema | — | 2026-12-18 |
| 21 | v0.1 uses no AI model; FR-016 ships only after meeting the §8.1 gate (verdict unchanged, evaluation set, injection tests, failure modes, non-AI fallback) | A gate whose verdict can be argued with by the text it vets defeats its purpose | — | 2026-12-18 |
| 22 | Observability is local only: run manifest, JSON logs, CI job summary; no telemetry | Nothing about vetted packages or the catalog leaves the host | — | 2026-12-18 |
| 23 | Lab corpus v0.1: 20 tuning (12 malicious, 8 benign) + 5 held-out; rates with Wilson 95 % intervals, per set | Matches IDEA scope and Bulwark's method; the small-sample limit is stated, not hidden | — | 2026-12-18 |
| 24 | Release: static Go binary + helper and runtime images pinned by digest; GoReleaser, Syft SBOMs, cosign keyless signing, GitHub artifact attestations, as Bulwark does | Same proven pipeline; images are verifiable by digest | — | 2026-12-18 |
| 25 | Catalog runs use a fresh GitHub-hosted Linux runner per job; self-hosted only if ephemeral | Limits what a container escape can reach or persist (ATK-5) | — | 2026-12-18 |
| 26 | Implementation language: Go (settles Q1) | Engine API client and `sigstore-go` are Go; single binary; same pipeline as Bulwark | [ADR-0003](docs/adr/0003-implementation-language.md) | 2026-12-18 |
| 27 | Sandbox technology for v0.1: hardened Docker on fresh runners; gVisor spike before v0.2 (settles Q2) | The tested network design works on Docker; gVisor's network stack is unverified | [ADR-0004](docs/adr/0004-sandbox-technology.md) | 2026-12-18 |
| 28 | Milestones M1–M4 map to specs 001–012 | Each milestone ends in a demonstrable test | — | 2026-12-18 |
| 29 | Command identity stays a documented manual host step; an argv-match, separate-UID, and stable-format proposal for Bulwark is drafted for the maintainer to file (settles Q5; Q7 folded into the proposal) | No Bulwark change needed for v0.1 | — | 2026-12-18 |
| 30 | v0.1 calls no other scanners; importing GuardDog findings is a Later option (settles Q6) | Snyk Agent Scan sends descriptions to a remote API (against decision 22); GuardDog lacks agent-surface rules | — | 2026-12-18 |
| 31 | Design approved; the maintainer authorized Claude to mark specs Ready and build autonomously, spec by spec, through reviewable pull requests. Three `VERIFY:` items are carried into specs as first tasks instead of blocking approval: PEP 740 in Go (spec 009, resolved), cgroup v2 path (spec 005, resolved in spec 006 CI), `--storage-opt size` (spec 004) | Maintainer's decision in the project thread | — | 2026-12-18 |
| 32 | v0.1 ships `intake` for linux/amd64 only (amends §11.1 and decision 24's platform list) | The sandbox helpers and the Bulwark binary that run in the containers are linux/amd64, and the pinned runtime images resolve per platform; other hosts would need multi-arch images and testing that v0.1 doesn't have. Shipping binaries that don't work there would overstate support | — | 2026-12-18 |
| 33 | Bulwark comes from its signed release, not a source build. `make bulwark` and the Action check the keyless signature on its `checksums.txt` (Bulwark's release workflow at the tag), the archive hash, and the binary hash. `intake check` and `intake bench` refuse any other binary unless `INTAKE_BULWARK_UNPINNED=1`, and `run.json` records the hash | T-09: the binary that fingerprints every tool must be the one the release names. The whole Docker suite was rerun with the release binary | — | 2026-12-18 |
| 34 | The Action verifies the Intake release it installs (cosign identity = this repository's release workflow at the tag) and takes the version as an input. It runs only on Linux x64, never receives the workflow token, and publishes only when the verdict isn't `block` | Pinning an action by commit hides its tag, so the version must be explicit. Signature identity beats a checksum written into the Action, which can't name artifacts built after its own commit | — | 2026-12-18 |

### 14.2 Open questions (Q1–Q4 from IDEA.md)
- Q1 **Settled by decision 26** (Go, ADR-0003)
- Q2 **Settled by decision 27** (hardened Docker, ADR-0004)
- Q3 **Settled by decision 18.** ~~Which provenance formats can be verified today~~ Answered in §1.1. Remaining: verify npm signatures and attestations directly against the keys endpoint and Sigstore (no install step), or run `npm install --ignore-scripts` + `npm audit signatures` in a throwaway step? Recommendation: direct verification, so the fetcher never installs anything
- Q4 **Settled by decision 20.** Report format: custom schema (seeded in §6.2) or an attestation format such as in-toto
- Q5 **Settled by decision 29.** How to handle Bulwark's environment-specific `command_digest` (§5.1); new in the design
- Q6 **Settled by decision 30.** Positioning against existing package scanners (IDEA.md risk R3): what Intake adds, and where it should call them instead of reimplementing; settle in §13. Input: Snyk Agent Scan (formerly mcp-scan) runs servers on the host and sends descriptions to a remote API; GuardDog has no agent-surface rules ([research note](docs/research/2026-12-verify-sweep.md) §C)
- Q7 **Folded into the drafted Bulwark proposal (decision 29).** Ask the Bulwark maintainer to version `tools list --json` and to treat it and the observation file as stable interfaces from 1.0? (Recommendation: yes; until then the per-release pin covers it)
- Q8 **Settled by decision 16** (lockfile in the bundle). How does the host run the same transitive dependencies the sandbox vetted (T-10)? Options: ship a lockfile and an install command instead of `npx`/`uvx`; accept and report the gap; or require a container image by digest (Later)
- Q9 ~~Sandbox network for v0.1~~ **Settled by decision 12** (shared namespace). Docker `--internal` network (DNS only) or a shared-namespace sinkhole (DNS + raw-IP TCP, tested)? Recommendation: shared namespace; this amends decision 5's mechanism, not its intent
- Q10 ~~How is Bulwark's observation protected~~ **Settled by decision 13** (option a; propose (b) upstream). Original question: How is Bulwark's observation protected from the subject it wraps (T-12)? Options: (a) Intake's scripted client, outside the container, records every listing it receives and the run blocks if the observation's snapshots differ; then a second, subject-free container runs the pinned Bulwark over those recorded listings to recompute fingerprints; (b) ask Bulwark for a mode that runs the child under a different user ID; (c) both. Recommendation: (a) for v0.1, because it needs no Bulwark change, and propose (b) upstream. The recompute in (a) needs no Bulwark feature: `bulwark wrap` accepts any stdio command, so a small trusted replay server that answers `server/discover` and the list calls from the recording is enough
- Q11 **Settled by decision 16.** Dependencies with no network (§4.5 question 1). Recommendation: host-side prefetch with scripts disabled, mounted read-only into C3; also answers Q8
- Q12 **Settled by decision 17.** Process recording mechanism for FR-006 (§4.5 question 2); settle in §5

## 15. Spec backlog ✅
| Spec | Title | Traces to | Milestone |
|---|---|---|---|
| 001 | Repo skeleton, CLI frame, report schema v1, run manifest, terminal-safe rendering | FR-010, FR-020, NFR-006, NFR-008 | M1 |
| 002 | Resolver and fetcher (npm, PyPI, `dir:`) with integrity checks and limits | FR-001, T-13 | M1 |
| 003 | Analyzer container (C1): safe unpacking and static rules | FR-003, FR-004, NFR-007, T-02, T-03, T-14 | M1 |
| 004 | Orchestrator and sinkhole (C2): shared namespace, sysctls, DNS, logging | FR-006, FR-018, NFR-001, NFR-002, T-01, T-11, T-15, T-16 | M2 |
| 005 | Dependency prefetch (C0) with allowlisting proxy; install phase (C3); fs diff; process polling | FR-005, FR-006, T-10, T-17, T-22 | M2 |
| 006 | Run phase (C4): `bulwark wrap`, scripted client, transcript | FR-005, FR-007 | M3 |
| 007 | Recompute (C5): `intake-replay`, mismatch check | FR-007, T-12, T-18 | M3 |
| 008 | Verdict rule table v1 and differ against the catalog baseline | FR-008, FR-009, NFR-005 | M3 |
| 009 | Provenance checks (npm, PyPI) | FR-002 | M4 |
| 010 | Handoff bundle, `publish`/`export`, catalog layout, Bulwark round-trip test | FR-011, FR-017, NFR-003, T-05, T-19 | M4 |
| 011 | Lab corpus and benchmark (including run-time measurement) | FR-012, NFR-004 | M4 |
| 012 | Release pipeline and GitHub Action | §11, T-09 | M4 |

Every MVP FR (FR-001–FR-012, FR-017, FR-018, FR-020) and every NFR is traced by at least one spec.

## Appendix: References
- MCP Bulwark design, README, and spec 005 (tools CLI): github.com/1337-llama/Robust-MCP-Bulwark
- Model Context Protocol specification, revision 2026-07-28 (compatibility with 2025-11-25), as summarized in Bulwark DESIGN §1.3
- npm documentation: "Verifying registry signatures", "Viewing package provenance", `npm audit` (v11) command reference
- PEP 740 (index support for digital attestations); docs.pypi.org "Attestations", "Consuming attestations", "Integrity API"
- MCP registry documentation: "Supported package types" and official registry requirements
- [Research note: `VERIFY:` sweep, December 2026](docs/research/2026-12-verify-sweep.md)
- Sigstore / cosign documentation
- OpenSSF Package Analysis (dynamic analysis design reference)
- Docker security options reference; gVisor documentation
