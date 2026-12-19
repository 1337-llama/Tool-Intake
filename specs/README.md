# Specs

One vertical slice per spec, built in the order of DESIGN.md §15. Each has `spec.md` (what and why, EARS acceptance criteria), `plan.md` (how), and `tasks.md` (test-first checklist).

| Spec | Title | Status |
|---|---|---|
| [001](001-cli-report/spec.md) | CLI frame, report schema v1, run manifest, terminal-safe rendering | Done |
| [002](002-resolver-fetcher/spec.md) | Resolver and fetcher | Done |
| [003](003-analyzer/spec.md) | Analyzer (C1): safe unpacking and static rules | Done |
| [004](004-orchestrator-sinkhole/spec.md) | Orchestrator and sinkhole (C2) | Done |
| [005](005-prefetch-install/spec.md) | Dependency prefetch (C0), install phase (C3), file diff, process polling | Done |
| [006](006-run-phase/spec.md) | Run phase (C4): `bulwark wrap`, scripted client, transcript | Done |
| [007](007-recompute/spec.md) | Recompute (C5), `intake-replay`, observation mismatch check | Done |
| [008](008-verdict-differ/spec.md) | Verdict rule table v1, differ, and `intake check` | Done |
| [009](009-provenance/spec.md) | Provenance checks (npm, PyPI) | Done |
| [010](010-bundle-publish/spec.md) | Handoff bundle, `publish`, `export`, catalog layout, Bulwark round trip | Done |
| [011](011-corpus-bench/spec.md) | Lab corpus and `intake bench` | Done |
| [012](012-release-action/spec.md) | Release pipeline and GitHub Action | Done |
| [013](013-disk-watchdog/spec.md) | Disk-usage watchdog for the install phase (T-16) | Done |
