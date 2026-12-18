# Benchmark results

Results of `intake bench` over [`lab/corpus/`](../../lab/corpus/corpus.yaml) (DESIGN.md §10.3, spec 011). Each file is the `bench.md` the command wrote, with one comment line naming the host. Releases add theirs (spec 012); the `bench` workflow also posts results in the job summary of any pull request that changes the corpus, the verdict rules, or the checks.

| Date | Intake | Bulwark | Rules | Host | Tuning detection | Tuning high-severity FP | Held-out detection | Held-out FP | Max run time |
|---|---|---|---|---|---|---|---|---|---|
| 2026-12-18 | 0.0.0-dev (spec 011) | 0.2.0 | v1 | Local Docker host | 9/12 (47–91 %) | 0/8 (0–32 %) | 2/3 (21–94 %) | 0/2 (0–66 %) | 9.5 s |

Read the intervals, not the point estimates: with 12 malicious fixtures, the corpus can show the method works but can't confirm the ≥ 90 % detection target. Every miss is listed with its reason in DESIGN.md §10.3.
