> **Isolation is not guaranteed on this host** (darwin, Docker Desktop). Treat every result below as advisory.

# Intake report: npm @example/mcp-notes@1.4.2

**Verdict: BLOCK: do not approve**

Findings: 1 high, 1 medium, 0 low.

## Subject

| Field | Value |
|---|---|
| Ecosystem | npm |
| Name | @example/mcp-notes |
| Version | 1.4.2 |
| File | mcp-notes-1.4.2.tgz |
| Integrity | sha512-AAAA |

## Provenance

| Field | Value |
|---|---|
| Status | none |

## Findings

| ID | Severity | Phase | Check | Detail | Evidence |
|---|---|---|---|---|---|
| F-1 | high | install | sandbox.net | TCP connect to 203.0.113.7:443 \| \[click\]\(https://example.com\) &lt;b&gt;x&lt;/b&gt;\\u{000A}new line | sinkhole.jsonl\#L3 |
| F-2 | medium | static | static.unicode | bidi override in README: \\u{202E}gnp.exe | README.md |

## Changes since the last approved version

No baseline: this package has no approved version in the catalog.

## Observed in the sandbox

0 tools, 0 prompts, 0 resource templates. Processes sampled every 20 ms.

## Dependencies

3 resolved (lockfile: package-lock.json).

## Checks that ran

- static.install\_scripts
- sandbox.install

## Checks that were skipped

- provenance.pypi: not applicable

## What these checks cannot see

- Sandbox-aware or time-delayed behavior may not appear in this run.
- Processes shorter than the sampling interval may be missed.
- IPv6 is disabled in the sandbox, so IPv6-only behavior is not observed.
- A report with no findings means no findings with these checks; it is not a safety guarantee.
- Custom limit from this run.

## Versions

| Item | Value |
|---|---|
| Run | run\_2026-12-18T02-00-00Z\_7c1e |
| Intake | 0.1.0 |
| Bulwark | 0.2.0 |
| Rule table | 1 |
| Image runtime | sha256:2222 |
| Image tools | sha256:1111 |
