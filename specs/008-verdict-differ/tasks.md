# Tasks 008

- [x] T1: Rule table tests: each rule fires alone; low-only findings give `no-findings`; expected run destinations don't block; order-independence; malformed tables refused. (AC-1–AC-4)
- [x] T2: Differ tests: items added, removed, changed with structural paths; unchanged items silent; npm and pip lock changes; install scripts; destinations by name; publisher; self-diff empty; deterministic order; path cap. (AC-5)
- [x] T3: Version ordering (SemVer §11 precedence list, PEP 440 dev/pre/post/epoch) and `Baseline`: highest other version, normalization, unsafe names and symlinks refused. (AC-6)
- [x] T4: CLI tests: `check` exit codes and flags after the subject, usage errors, terminal-safe output; `diff` with `--against` and `--catalog`. (AC-7, AC-11)
- [x] T5: Orchestrator unit tests: npm tarball from a `dir:` tar, launch text quoting, output directory rules, finding order, IDs, verdict, escaped report. (AC-9, AC-10, AC-12)
- [x] T6: Docker tests: benign fixture twice (same static findings and verdict, all checks ran, every file present); T-12 fixture blocked by B4; undeclared destination blocked by B5 and not when declared. (AC-2, AC-3, AC-8–AC-12, NFR-005)
