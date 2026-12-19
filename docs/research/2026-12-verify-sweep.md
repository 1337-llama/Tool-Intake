# Research note: `VERIFY:` sweep (December 2026)

| Field | Value |
|---|---|
| Date | 2026-12-16 |
| Purpose | Resolve or narrow the `VERIFY:` items in `IDEA.md` and `DESIGN.md` before §3 starts |
| Method | Primary sources only: MCP Bulwark's own code and specs (tag `v0.2.0`, `main` at `0ee8948`), official ecosystem documentation, and one sandbox network experiment run on Docker Engine 29.9.3 (Linux) |

Each item lists the claim as seeded, what the source says, and the resulting change. Items that still need a person (the Bulwark maintainer, or a design choice) are marked **open**.

---

## A. MCP Bulwark

### A1. Fingerprints-file format for `tools approve --all` (DESIGN §6.3)

**Source:** `cmd/bulwark/tools.go` (`Row`, `approveAll`), spec 005 AC-4, AC-11, AC-13.

- The file is exactly the output of `bulwark tools list --server-id ID --json`: `{"server_id": …, "items": [Row…]}`. Each `Row` has `kind` (`command`, `tool`, `prompt`, `resource_template`, `metadata`), `name`, `state`, `approved_fingerprint`, `observed_fingerprint`, `findings`, `max_severity`, and optional `labels`.
- `--all` matches on `kind` + `name` → `observed_fingerprint`, and approves an item only if the **host's own observation** of that item has the same fingerprint and the item is `pending` or `changed`.
- Items whose `max_severity` is `high` are **skipped** in bulk and must be approved one by one.
- The `command` row is **never** approved by `--all` (AC-13).

**Consequences for Intake:**
1. The host must observe the server once before the bundle can be applied: start it under `bulwark wrap --mode enforce --server-id ID -- <launch command>` (tools stay hidden), then run `approve --all`. The handoff steps in §6.3 now say so.
2. A subject with a high Bulwark finding can't be approved in bulk on the host even if the catalog pull request was merged. This is good: the reviewer's decision on that item has to be repeated explicitly.

### A2. `command_digest` (DESIGN §5.1 known gap, Q5)

**Source:** `internal/state/state.go` `CommandDigest`; spec 003 AC-4, AC-5.

- Digest = `sha256` over canonical JSON `{argv, executable, executable_sha256}`, where `executable` is the absolute path found by `exec.LookPath(argv[0])` and `executable_sha256` hashes **that file**.
- For `npx -y pkg@1.2.3` the hashed executable is the `npx` launcher, not the package. The package version is covered only through `argv`.
- If a pin store has a `command_digest` and the observed one differs, **every tool and the metadata** become `changed` (AC-4).

**Consequences:** the sandbox digest will differ from the host digest whenever the launcher path or binary differs, which is the normal case. On a fresh host store the command row is simply `pending`, so the manual step is one extra command: `bulwark tools diff --server-id ID --command`, compare `argv` with `launch.txt`, then `bulwark tools approve --server-id ID --command --fingerprint <host digest>`. Whether to ask Bulwark for an argv-only comparison mode remains **open** (Q5), but the behavior is no longer uncertain.

### A3. Stability of the observation file and fingerprints format (DESIGN §2.3)

**Source:** Bulwark `DESIGN.md` §11 "Versioning"; `internal/registry/observed.go`.

- Bulwark is SemVer. During 0.x, "the CLI, configuration, pin store, and audit record may change, but every change comes with a migration or a clear error, never silent breakage."
- The observation file carries `schema_version: 1`; the reader rejects any other value with an error.
- `tools list --json` has no version field of its own.

**Consequence:** these are not stable interfaces yet. Pinning Bulwark per Intake release (decision 3) is therefore required, not just convenient. Asking the Bulwark maintainer to version `tools list --json` and to treat both formats as stable from 1.0 is **open** (moved to §14.2 as Q7).

### A4. Bulwark analyzers as a library (IDEA Q1)

**Source:** repository layout. The analyzers are in `internal/analyzers`. Go's `internal/` rule forbids imports from another module. **Resolved: not importable**; running Bulwark in the sandbox (decision 3) is the only reuse path without a Bulwark change.

### A5. Bulwark version to pin

**Source:** `git ls-remote --tags`. Tags `v0.1.0-rc.1` and `v0.2.0` exist; the README's quickstart downloads `v0.2.0` with signed checksums (`checksums.txt.sigstore.json`). v0.2.0 pins prompts and resource templates (spec 014), which §5.1 relies on.

### A6. MCP protocol revision (DESIGN appendix; FR-005)

**Source:** Bulwark `DESIGN.md` §1.3, itself checked against the official 2026-07-28 changelog and schema.

- Bulwark targets revision **2026-07-28** with **2025-11-25** compatibility.
- In 2026-07-28 the `initialize` handshake is **removed** (SEP-2575). Server metadata comes from `server/discover`; a dual-revision client probes `server/discover` first and falls back to `initialize` on a non-modern error or timeout.

**Consequence:** FR-005 named `initialize` as the first step of the scripted session. That is wrong for current servers, so FR-005 now says "`server/discover` (2026-07-28), falling back to `initialize` (2025-11-25)". This edits an agreed requirement; the maintainer should confirm it in review.

### A7. `identity.unpinned_package` (spec 003 AC-5)

Bulwark warns, and refuses to start in `enforce` mode, when an `npx` argument isn't `name@x.y.z`, a `uvx` package isn't `==x.y.z`, or a `docker run` image has no `@sha256:`. `launch.txt` must therefore use exactly these forms.

**New gap found:** an exact top-level version does **not** pin transitive dependencies. `npx` and `uvx` resolve them at launch time, so the host can run different dependency code than the sandbox vetted. Added to the threat model as T-10 and to §14.2 as Q8.

---

## B. Package ecosystems

### B1. npm (DESIGN §1.1, IDEA "Why now")

**Sources:** docs.npmjs.com "Verifying registry signatures", "Viewing package provenance", `npm audit` (v11) command reference.

- **Registry signatures:** each version's packument has `dist.signatures[]`; each `sig` is ECDSA over `${name}@${version}:${dist.integrity}` with a `keyid` from `https://registry.npmjs.org/-/npm/v1/keys`.
- **Provenance attestations:** `npm audit signatures` checks both registry signatures and provenance attestations (npm ≥ 9.5.0). `--json --include-attestations` adds a `verified` array with the attestation bundles.
- **Limit:** the command works on an installed tree (`npm install` / `npm ci`), not on a bare tarball. Missing or invalid signatures make it fail.

**Consequence for spec 009:** the documented command needs an install step. Intake's design forbids running subject code outside the sandbox (NFR-001), so either (a) run `npm install --ignore-scripts` + `npm audit signatures` in a throwaway, no-subject-code step, or (b) verify the signature and attestation bundles directly against the keys endpoint and Sigstore. **Open** design choice for §5; recommendation: (b), because it has no install step and keeps the fetcher code-free.

**Attestations endpoint (resolved from source):** npm's fetch library `pacote` (22.0.2, `lib/registry.js`) reads `dist.attestations.url` from the version's packument, fetches it from the current registry host, and verifies the DSSE bundles: keyless Sigstore bundles carry their own certificate, keyed ones use the registry keys. Live example: `https://registry.npmjs.org/pacote/22.0.2` has `dist.attestations = {"url": "https://registry.npmjs.org/-/npm/v1/attestations/pacote@22.0.2", "provenance": {"predicateType": "https://slsa.dev/provenance/v1"}}`. A version without provenance (for example `npm@11.0.0`) simply has no `dist.attestations`, which maps to the `provenance: none` finding.

### B2. PyPI

**Sources:** docs.pypi.org "Attestations", "Consuming attestations", "Integrity API"; PEP 740.

- Attestations can be produced by Trusted Publishers on **GitHub Actions, GitLab CI/CD, and Google Cloud**. ActiveState is a Trusted Publisher but does not produce attestations.
- Endpoint: `GET https://pypi.org/integrity/<project>/<version>/<filename>/provenance`, returning `{"version": …, "attestation_bundles": [...]}` grouped by publisher identity.
- Recommended verifier: `pypi-attestations verify pypi --repository <repo URL> <distribution URL>`, which checks that the publisher identity matches the expected repository and verifies the file against the attestations.

**Consequence:** verification needs an *expected* source repository. Intake can take it from the package's own metadata, but that is attacker-controlled; the report must say which repository was matched and where the expectation came from.

### B3. Official MCP registry (IDEA "Why now")

**Sources:** modelcontextprotocol.io "Supported package types"; registry repo `official-registry-requirements.md`.

- The registry is still marked **preview** ("breaking changes or data resets may occur").
- It verifies **namespace ownership** (GitHub account or domain) and **package ownership**: npm `mcpName` in `package.json`, an `mcp-name: <server>` string in the PyPI/NuGet/crates.io README, the `io.modelcontextprotocol.server.name` OCI label, and an `fileSha256` for MCPB files (checked by clients, not by the registry).
- Neither page mentions signatures or build provenance.

**Consequence:** a registry listing proves "the publisher controls this name", not "this build came from that source". Intake can use the `server.json` link as a cross-check (does the package claim the same server name?), but provenance still comes from the package ecosystem.

---

## C. Prior art

### C1. mcp-scan (IDEA prior-art table)

**Source:** github.com/snyk/agent-scan README.

- Now **Snyk Agent Scan** (`snyk/agent-scan`, Apache-2.0); it still stores state under `~/.mcp-scan`.
- Scans MCP servers **and agent skills** found in agent configs. Checks include prompt injection, tool poisoning and shadowing, toxic flows, and for skills, malware payloads and secret handling.
- To read tool descriptions it **runs stdio servers on the host** (asks for consent interactively) and **sends tool descriptions and skill content to a remote API** (secrets redacted). It recommends users sandbox it themselves.
- No package provenance check is described.

**Consequence:** Intake's differentiation holds, and is sharper than seeded: sandboxed execution, offline analysis, provenance, and the Bulwark handoff. The prior-art row is updated.

### C2. GuardDog

**Source:** github.com/DataDog/guarddog README. Ecosystems: npm, PyPI, Go, crates.io, RubyGems, GitHub Actions, VS Code extensions. No heuristics for MCP tool definitions, prompts, or skills are described. **Resolved.**

### C3. Socket

No primary source found that describes analysis of MCP tool definitions or skills. **Still `VERIFY:`**; narrowed to "check Socket's own docs for any agent-surface detection".

---

## D. Sandbox network experiment (DESIGN §5.2, §5.4 Q2)

**Question:** does a Docker `--internal` network with a sinkhole as the only resolver capture every connection attempt, including raw-IP connections that skip DNS?

**Setup:** Docker Engine 29.9.3 on Linux, `alpine:3.21`, network `docker network create --internal --subnet 172.30.0.0/24 sbx`, sinkhole container at `172.30.0.53`. Addresses are RFC 5737 documentation ranges.

| # | Test | Result |
|---|---|---|
| 1 | Routes inside a container on the internal network | Only `172.30.0.0/24 dev eth0`. **No default route.** |
| 2 | `wget http://203.0.113.7/` (raw IP) | `Network unreachable`, raised locally. No packet leaves the container, so a sinkhole can never see it. |
| 3 | `--dns 172.30.0.53`, then `nslookup evil.example` | Docker's embedded resolver (`127.0.0.11`) **forwarded the query to the sinkhole**, which recorded it. DNS capture works. |
| 4 | Default route added via the sinkhole, sinkhole `REDIRECT`s all TCP | **0 packets** reached the sinkhole. The host's `DOCKER-INTERNAL` chain drops bridged frames whose destination is outside the subnet (`! -d 172.30.0.0/24 -i br-… -j DROP`; `bridge-nf-call-iptables = 1`). |
| 5 | **Shared network namespace:** sinkhole started with `--network none --dns 127.0.0.1`, `ip route add default dev lo`, `iptables -t nat -A OUTPUT -p tcp ! --dport 9999 -j REDIRECT --to-ports 9999`; subject joins with `--network container:sink --cap-drop ALL --security-opt no-new-privileges --user 65534` | Raw-IP connects to `203.0.113.7:443` and `198.51.100.9:8080` were **redirected to the sinkhole listener** (6 packets counted); DNS queries for `phone-home.example` reached the sinkhole on `127.0.0.1:53`. The namespace has only `lo`, so there is no path off the host. The subject has no capabilities and can't change routes or rules. |

**Findings:**
- The seeded design (internal network + sinkhole resolver) captures **DNS lookups only**. Raw-IP attempts fail silently inside the subject and are lost. That contradicts FR-006 ("DNS lookups and connection attempts") and UC-04.
- A shared network namespace with a local `REDIRECT` captures both, with no network interface beyond loopback.

**Follow-up run (same day):** a throwaway Python sinkhole (`python:3.13-alpine`) in the same shared-namespace layout, with `nat OUTPUT` rules that leave `127.0.0.0/8` alone and redirect all other TCP to one listener, UDP/53 to a DNS listener, and all other UDP to a third listener. The subject ran with `--cap-drop ALL --security-opt no-new-privileges --user 65534`.

| # | Subject action | Sinkhole saw |
|---|---|---|
| 6 | TCP to `203.0.113.7:443` and `198.51.100.9:8080` | Both connections, with the **original destination** read through `SO_ORIGINAL_DST` (`original_dst=203.0.113.7:443`, `…198.51.100.9:8080`) |
| 7 | UDP datagram to `192.0.2.55:4444` | The datagram (10 bytes). The original destination is **not** recovered by `REDIRECT` for UDP; that needs `IP_RECVORIGDSTADDR` with TPROXY, or a per-packet log rule |
| 8 | `getaddrinfo("phone-home.example")` | Six DNS queries. The test sinkhole didn't answer, so the subject got `Try again`; a real sinkhole answers with its own address so the follow-up connection is also recorded and tied to the name |
| 9 | Open a raw ICMP socket | Refused in the subject (`Operation not permitted`, no `CAP_NET_RAW`), so ICMP and hand-built packets aren't possible |
| 10 | `ip route add default via 127.0.0.2` | Refused (`Operation not permitted`); the subject can't change routes or rules |
| 11 | TCP to `2001:db8::1` | `Address family not supported`: this test host's kernel has no IPv6, so IPv6 is **untested**. On an IPv6 host the namespace has `::1` but no IPv6 default route, so an attempt would fail unseen; the sandbox must either disable IPv6 (`--sysctl net.ipv6.conf.all.disable_ipv6=1`) or mirror the rules with `ip6tables` |

**Port hijack check (2026-12-17):**

| # | Test | Result |
|---|---|---|
| 12 | Sinkhole container with Docker defaults; capability-less subject (`--user 65534 --cap-drop ALL`) in its namespace runs `nc -l -p 53` | `net.ipv4.ip_unprivileged_port_start` is **0** (Docker's default), and the subject **bound port 53**. If it wins the race, it could impersonate the sinkhole's DNS listener |
| 13 | Same, with the sinkhole started with `--sysctl net.ipv4.ip_unprivileged_port_start=1024` | `bind: Permission denied`. The sysctl belongs to the namespace, so the sinkhole's setting applies to every container that joins it |

So the sinkhole sets the sysctl to 1024 and listens only on ports below 1024 (T-11).

**Spec 004 build check (2026-12-18), with the real `intake-sinkhole` and the engine-API orchestrator:**

| # | Test | Result |
|---|---|---|
| 14 | Route `default dev lo` (no source), subject resolves through the nameserver in `/etc/resolv.conf` (`203.0.113.53`, redirected) | The sinkhole received every query and answered, but the subject timed out. `conntrack` showed the query's source as `0.0.0.0`: with a link-scope route on `lo` the kernel picks no source address, so the answer to `127.0.0.1` didn't match the REDIRECT's entry and was never un-NATed. musl (and glibc) drop answers whose source isn't the server they asked. With `default dev lo src 127.0.0.1` the answer arrived and the follow-up HTTP connection was recorded against the name. |
| 15 | `ping -c1 192.0.2.1` from a capability-less subject | Docker's default `net.ipv4.ping_group_range` allows unprivileged ICMP echo sockets, so the ping was **sent** (and silently lost on `lo`), not recorded. With `ping_group_range=1 0` set on the sinkhole, the subject gets `permission denied`. |
| 16 | Sinkhole started with `--sysctl net.ipv6.conf.all.disable_ipv6=1` on this host (no IPv6 in the kernel) | Docker refuses to start the container (`open sysctl … no such file or directory`). The orchestrator sets the sysctl only when the host has `/proc/sys/net/ipv6`. |

These are now automated in `internal/sandbox/docker_test.go` (`make docker-test`).

- Still untested: IPv6 (above), and behavior under gVisor (`runsc` has its own network stack; `iptables` inside it is a separate question for §13).

**Recommendation (open, for §5.2):** replace the `--internal` network with the shared-namespace sinkhole for v0.1, and make tests 5–11 (plus IPv6 on an IPv6 host) acceptance criteria of spec 004. The threat model gains T-11 (subject attacks the sinkhole over loopback).
