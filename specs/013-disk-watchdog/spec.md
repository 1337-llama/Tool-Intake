# Spec 013: Disk-usage watchdog for the install phase

| Field | Value |
|---|---|
| Status | Done |
| Traces to | T-16, NFR-007; DESIGN.md §7.3, §5.12 |
| Milestone | M4 (hardening follow-up after the §15 backlog) |
| Depends on | 005 |

## Summary
T-16 left a `VERIFY:` open: does `--storage-opt size` cap a container's disk use on the hosts Intake runs on? It doesn't on the local Docker Engine 29.9.3, which runs the containerd overlayfs snapshotter. The option was accepted, and a 16 MiB write went through under an 8 MiB limit. A cap that's silently ignored is worse than none. So Intake measures C3's writable layer from the host and kills the install above a limit. C4 and C5 already have read-only root file systems and 64 MiB tmpfs.

## Acceptance criteria (EARS)
- **AC-1:** WHILE C3 runs, Intake SHALL measure its writable layer (`SizeRw` from the Engine API) every `DiskInterval` (default 1 s).
- **AC-2:** WHEN the layer exceeds `MaxDisk` (default 2 GiB), Intake SHALL kill C3, SHALL NOT commit it to I1, and SHALL skip the run phase.
- **AC-3:** THE report SHALL then hold a medium `install.limit` finding with the limit and the largest size seen. The install phase SHALL end with status `limit`, and `run.json` SHALL list `install.disk` under `limits_hit`.
- **AC-4:** A Docker test SHALL install a lab fixture that keeps writing to its own container, and check that the watchdog stops it well before the phase timeout.
- **AC-5:** A Docker test SHALL record whether the engine enforces `--storage-opt size`, without depending on the answer.

## Known limits
The watchdog bounds disk use to about the limit plus one interval of writes. In the test, a fixture writing about 400 MB/s reached 104 MiB against a 64 MiB limit with a 200 ms interval. Measuring the layer walks it, so the interval stays at a second. The fresh runner per run (decision 25) bounds what's left.
