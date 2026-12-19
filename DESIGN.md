# Tool Intake: Design Document

## Document control
| Field | Value |
|---|---|
| Status | Draft (§1–§2 agreed, §3 drafted; ✅ = agreed, 🌱 = starting material, 📝 = not yet written) |
| Version | 0.3.0 |
| Last updated | 2026-12-17 |
| Idea brief | [IDEA.md](IDEA.md) |
| Reviewers | Staff security engineer, platform engineer, MCP Bulwark maintainer (roles) |

### Change history
| Version | Date | Summary |
|---|---|---|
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

## 3. Users and use cases 🌱

> Drafted 2026-12-17 from the recommended answers to the §3 questions (decisions 6–10). Awaiting the maintainer's review before it is marked ✅.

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

**Known gap:** Bulwark's `command_digest` is `sha256` over canonical `{argv, executable, executable_sha256}`, where `executable` is the absolute path of `argv[0]` (for example the `npx` launcher, not the package) and the hash is of that file (`internal/state/state.go`). It differs between the sandbox and the host whenever the launcher differs. Tool fingerprints don't depend on it, and `approve --all` never covers it (spec 005 AC-13), so the host approves the command separately: `bulwark tools diff --command` (compare `argv` with `launch.txt`), then `bulwark tools approve --command --fingerprint <host digest>`. If a stored digest later changes, every tool becomes `changed` (spec 003 AC-4). Documenting this as a manual step vs. proposing an argv-only mode to Bulwark stays open (Q5).

### 5.2 Sandbox (draft)
- **Runtime:** Docker with `--network none` (default), `--read-only` root filesystem plus a `tmpfs` work directory, `--cap-drop ALL`, `--security-opt no-new-privileges`, a non-root user, and `--pids-limit`, `--memory`, and CPU limits.
- **Phases:** a fresh container for install, then a snapshot (or a second container from the installed layer) for the run phase, so install-time and run-time activity are logged separately.
- **Activity logging:** file-system diff of the container layer; process list over time; DNS lookups and TCP connection attempts captured by the **sinkhole** with no route out (FR-018).
- **Finding ([research note](docs/research/2026-12-verify-sweep.md) §D):** on a Docker `--internal` network a container has **no default route**, so a raw-IP `connect()` fails locally with `Network unreachable` and never reaches a sinkhole; routing via the sinkhole doesn't help, because the host's `DOCKER-INTERNAL` chain drops bridged frames for off-subnet destinations. `--dns <sinkhole>` does capture DNS. A **shared network namespace** (sinkhole owns a loopback-only namespace with a default route on `lo` and a `nat OUTPUT REDIRECT`; the subject joins with `--network container:<sinkhole>` and no capabilities) captured both raw-IP TCP and DNS in the same test. Choosing between them is §14.2 Q9 (recommendation: shared namespace).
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
2. ~~Does the sinkhole also need packet capture for raw-IP connections?~~ Answered by experiment (§5.2 finding): an `--internal` network can't see them at all; a shared-namespace `REDIRECT` can, without packet capture. The remaining choice is §14.2 Q9.
3. Which typosquat reference list (top-N packages) is used, and how is it kept current?

---

## 6. Interfaces and data model 🌱

### 6.1 CLI (draft)
```
intake check   <ecosystem>:<name>@<exact-version> [--allow-host HOST…]  # Later (FR-019); every other attempt goes to the logging sinkhole [--script FILE] [--out DIR]
intake check   dir:<path>                       # local directory
intake diff    <run-id> [--against <run-id>]    # default: the subject's baseline
intake publish <run-id> --catalog DIR          # writes report + bundle into the catalog repo working tree for a PR
intake export  <run-id> --bulwark DIR           # writes the handoff bundle only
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
| `fingerprints.json` | Output of `bulwark tools list --server-id ID --json` inside the sandbox: `{"server_id", "items": [{kind, name, state, approved_fingerprint, observed_fingerprint, findings, max_severity}]}` (Bulwark spec 005 AC-4, AC-11) | Trusted once the catalog pull request is merged |
| `launch.txt` | The exact launch command, with the pinned version | Informational |
| `bulwark-version.txt` | The Bulwark version that produced the fingerprints | Informational |
| `suggested-config.yaml` | `arg_roles` suggestions per tool (for example a URL argument → `egress_url`) | **Suggestion**: the operator copies it into trusted config |
| `suggested-deny.rego` | Deny rules derived from observed behavior (for example hosts contacted) | **Suggestion**: reviewed before use |
| `report.json`, `report.md` | The intake report | — |

**Applying a bundle on the host** (from Bulwark's code; see §1.1):
1. Start the server once under `bulwark wrap --mode enforce --server-id ID -- <launch.txt>`. Tools stay hidden; Bulwark records its own observation.
2. `bulwark tools approve --server-id ID --all --fingerprints fingerprints.json`. Items with a high finding are skipped and need `tools approve` one by one.
3. `bulwark tools diff --server-id ID --command`, check `argv` against `launch.txt`, then `bulwark tools approve --server-id ID --command --fingerprint <digest>` (§5.1).

**Questions to resolve**
1. Catalog repo layout and CODEOWNERS conventions: one directory per package version, or per package with a history file?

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
| T-10 | Handoff | Tampering | Transitive dependencies differ between sandbox and host: `npx pkg@x.y.z` and `uvx pkg==x.y.z` pin only the top-level package and resolve dependencies at launch | Record the resolved dependency tree in the report; open question Q8 on how the host reproduces it |
| T-11 | Sinkhole | Elevation / DoS | Subject attacks the sinkhole listener it shares a network namespace with (§5.2 option), or binds its port first | Sinkhole starts first and holds its ports; parses no payload beyond what logging needs; runs as a separate container with only `NET_ADMIN`; limits on connections and log size |
| T-12 | Sandbox / Bulwark | Tampering | `bulwark wrap` runs the subject with Bulwark's own user ID, so the subject can rewrite Bulwark's observation file: a benign snapshot in the report, while `fingerprints.json` lists the definition the host will later see. The host-side fingerprint match doesn't catch it | Open: §14.2 Q10 (ADR-0001) |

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
| M4 | Handoff bundle, provenance checks (npm, PyPI), lab corpus, benchmark; **v0.1 release** | Benchmark report published |
| M5 | Signed reports (FR-013) | Bulwark verifies a signed report (with a Bulwark change) |

## 13. Alternatives considered 📝
Expected ADRs: reuse Bulwark in the sandbox vs. a shared library vs. reimplementation; sandbox technology (Docker vs. gVisor vs. microVM); baseline storage (Git vs. state directory); implementation language (Go vs. Python).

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

### 14.2 Open questions (Q1–Q4 from IDEA.md)
- Q1 Language (seeded as Go in §2.3; confirm by ADR)
- Q2 Docker hardening flags vs. gVisor for v0.1 (Docker is the host requirement either way)
- Q3 ~~Which provenance formats can be verified today~~ Answered in §1.1. Remaining: verify npm signatures and attestations directly against the keys endpoint and Sigstore (no install step), or run `npm install --ignore-scripts` + `npm audit signatures` in a throwaway step? Recommendation: direct verification, so the fetcher never installs anything
- Q4 Report format: custom schema (seeded in §6.2) or an attestation format such as in-toto
- Q5 How to handle Bulwark's environment-specific `command_digest` (§5.1); new in the design
- Q6 Positioning against existing package scanners (IDEA.md risk R3): what Intake adds, and where it should call them instead of reimplementing; settle in §13. Input: Snyk Agent Scan (formerly mcp-scan) runs servers on the host and sends descriptions to a remote API; GuardDog has no agent-surface rules ([research note](docs/research/2026-12-verify-sweep.md) §C)
- Q7 Ask the Bulwark maintainer to version `tools list --json` and to treat it and the observation file as stable interfaces from 1.0? (Recommendation: yes; until then the per-release pin covers it)
- Q8 How does the host run the same transitive dependencies the sandbox vetted (T-10)? Options: ship a lockfile and an install command instead of `npx`/`uvx`; accept and report the gap; or require a container image by digest (Later)
- Q9 Sandbox network for v0.1: Docker `--internal` network (DNS only) or a shared-namespace sinkhole (DNS + raw-IP TCP, tested)? Recommendation: shared namespace; this amends decision 5's mechanism, not its intent
- Q10 How is Bulwark's observation protected from the subject it wraps (T-12)? Options: (a) Intake's scripted client, outside the container, records every listing it receives and the run blocks if the observation's snapshots differ; then a second, subject-free container runs the pinned Bulwark over those recorded listings to recompute fingerprints; (b) ask Bulwark for a mode that runs the child under a different user ID; (c) both. Recommendation: (a) for v0.1, because it needs no Bulwark change, and propose (b) upstream. The recompute in (a) needs no Bulwark feature: `bulwark wrap` accepts any stdio command, so a small trusted replay server that answers `server/discover` and the list calls from the recording is enough

## 15. Spec backlog (draft)
| Spec | Title | Traces to | Milestone |
|---|---|---|---|
| 001 | Repo skeleton, CLI frame, report schema | FR-010, FR-020, NFR-006, NFR-008 | M1 |
| 002 | Resolver + fetcher with limits | FR-001, NFR-007, T-02, T-03 | M1 |
| 003 | Static checks (install scripts, dynamic eval, spawning) | FR-003, FR-004 | M1 |
| 004 | Sandbox runner: install phase, sinkhole, activity logs | FR-005, FR-006, FR-018, NFR-001, NFR-002 | M2 |
| 005 | Sandbox run phase + scripted client under Bulwark | FR-005, FR-007 | M3 |
| 006 | Verdict rules + baseline diff | FR-008, FR-009, NFR-005 | M3 |
| 007 | Handoff bundle, catalog publishing, Bulwark round-trip test | FR-011, FR-017, NFR-003 | M4 |
| 008 | Lab corpus + benchmark (including run-time measurement) | FR-012, NFR-004 | M4 |
| 009 | Provenance checks (npm, PyPI) | FR-002 | M4 |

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
