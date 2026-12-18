# Plan 003

| Package | Role |
|---|---|
| `internal/unpack` | `Format` (magic bytes), `Walk` over tgz, tar, and zip in memory with a budget (entries, bytes, depth, per-file, ratio); path cleaning and link-escape checks; reads text-like files only, up to 2 MiB each |
| `internal/static` | `Analyze(bytes, kind, limits)` runs the rules of DESIGN.md §5.5 and returns `Output`; `ParseOutput` is the strict host-side parser; `Failed` turns any analyzer error into a high finding; `KindFor` picks the kind |
| `cmd/intake-analyze` | The C1 entry point: `--kind K ARTIFACT`, reads at most 100 MiB, prints one JSON document |

- **Nothing is extracted.** Entries are streamed; only text-like files are buffered, so a hostile archive cannot plant files or exhaust disk (T-02, T-03).
- **Determinism (NFR-005):** files are visited in archive order, findings are sorted by check, evidence, then detail, and the output has no timestamps.
- **Regex rules, not parsers.** JavaScript and Python are not parsed; the rules are deliberately coarse and reported as heuristics. False positives cost a review, false negatives are covered by the dynamic phase (DESIGN.md §5.5).
- **The analyzer is untrusted at runtime.** It processes attacker bytes, so the host treats its output as untrusted too: 1 MiB cap, unknown fields refused, severities checked (AC-11).
