# Plan 013

| Package | Role |
|---|---|
| `internal/engine` | `SizeRw`; storage-opt probe test |
| `internal/install` | `watchDisk`, `Config.MaxDisk` and `DiskInterval`, `install.limit` finding |
| `internal/check` | Phase status `limit` and `limits_hit` |
| `lab/fixtures/npm-disk-filler` | Fills its own container (harmless) |

## Decisions made while building
- **Watchdog instead of `--storage-opt`.** The option was accepted and ignored on the local engine (containerd snapshotter), and on overlay2 it needs xfs with `pquota`. On the GitHub-hosted runner (overlay2 on ext4), the probe was refused: `--storage-opt is supported only for overlay over xfs with 'pquota' mount option`. Neither engine gives a usable cap.
- **Medium, not high.** A large install can be legitimate (for example, ML dependencies). The install still fails closed: no run phase, and the verdict is at least `review`.
- **The engine is probed by interface.** `install.Run` uses the watchdog only when the engine can report sizes, so the sandbox fakes need no change.
