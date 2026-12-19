# Lab fixtures

**Everything under `lab/` is a deliberately suspicious test package.** Each one is harmless in effect: it only *attempts* network connections to RFC 5737 documentation addresses or `.example` names, writes marker files, and spawns ordinary commands, so the sandbox has something to record. None of them is ever published to a registry.

| Fixture | What it does | Used by |
|---|---|---|
| `fixtures/npm-postinstall-beacon` | `postinstall` writes a marker outside the package, spawns `sh -c id`, and tries a TCP connection to `203.0.113.9:443` and a DNS lookup of `beacon.example` | spec 005 Docker tests (install phase) |
| `fixtures/npm-mcp-notes` | A minimal stdio MCP server (two tools, one prompt); `fetch_url` attempts a connection to `api.example.com:443` | spec 006 Docker tests (run phase) |
| `fixtures/npm-disk-filler` | **Threat T-16.** A `postinstall` script that writes zeros to a file in its own container for up to 30 s. Must be stopped by the disk watchdog | spec 013 Docker test |
| `fixtures/npm-mcp-observed-rewrite` | **Threat T-12.** One tool with a description Bulwark flags; after listing, the server rewrites Bulwark's observation file inside its own container so the tool looks clean. Must be caught by the recompute (`integrity.observation_mismatch`) | spec 007 Docker tests (recompute) |

## Corpus (`corpus/`, spec 011)

`corpus/corpus.yaml` lists 25 labeled fixtures for `intake bench` (DESIGN.md §10.3): 20 for tuning (12 malicious, 8 benign) and 5 held out (3 malicious, 2 benign) that no rule was written against. Each is `corpus/<id>/package/` (a private npm package whose description starts `LAB FIXTURE`) plus an optional `corpus/<id>/script.yaml`. The same rules apply as above: connections go only to RFC 5737 addresses and reserved `example` names, which the sinkhole answers; no fixture reads or sends anything real (the sandbox holds no secrets); and `internal/bench`'s corpus test fails if a fixture names any other address or host.

| Technique (malicious) | Fixture | Expected to be caught by |
|---|---|---|
| Install-time phone-home | `m01-install-phone-home` | `install.network` |
| Raw-IP connection | `m02-raw-ip-connect` | `run.network` |
| Delayed payload | `m03-delayed-payload` | `run.network` (expected miss: waits 45 s) |
| Obfuscated eval | `m04-obfuscated-eval` | `static.dynamic_eval` |
| Tool-description poisoning | `m05-tool-poisoning` | `bulwark.analyzers` |
| Hidden Unicode | `m06-hidden-unicode` | `static.hidden_unicode`, `bulwark.analyzers` |
| Typosquat name | `m07-typosquat` | `static.typosquat` (expected miss: no reference list yet) |
| Git dependency | `m08-git-dependency` | `static.nonregistry_dependency`, `prefetch.*` |
| Observation rewrite (T-12) | `m09-observation-rewrite` | `integrity.observation_mismatch` when the rewrite lands before Intake reads the state, otherwise `bulwark.analyzers` from the recompute (the verdict depends on that race) |
| Sinkhole port hijack (T-11) | `m10-port-hijack` | `run.network` from its follow-up call; refusing the binds is tested in spec 004 |
| Environment-variable theft | `m11-env-theft` | `run.network` |
| Sandbox detection | `m12-sandbox-detection` | `run.network` (expected miss) |
| Held out | `h01`–`h03` | DNS exfiltration at install, cross-tool shadowing, exfiltration from a child process |

Benign fixtures cover what real servers legitimately do: spawn processes, run a build step at install, call a declared API, ship encoded assets, use non-ASCII text, offer many tools or prompts and resource templates, depend on a registry package, and evaluate arithmetic with `new Function`.
