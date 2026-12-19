# Plan 004

| Package | Role |
|---|---|
| `internal/engine` | Minimal Engine API client over the Unix socket, pinned to `v1.44`: create, start, wait, kill, stop, remove, inspect, logs (demultiplexed, capped), list and remove by label |
| `internal/sandbox` | `Hardened(role, …)` builds the §5.7 configuration; `Validate` refuses unsafe ones before every create; `Run` (timeout, kill, bounded output); `Analyze` (C1); `StartSinkhole` / `Stop` (C2); `Cleanup` and `GC` |
| `internal/sinkhole` | DNS parsing and answers, the `198.18.0.0/15` allocator, TCP/UDP recording with `SO_ORIGINAL_DST`, per-kind caps, namespace `Setup` and privilege drop, strict host-side `ParseLog` |
| `cmd/intake-sinkhole` | The C2 entry point |
| `images/intake-tools` | Ubuntu 24.04 (pinned digest) with `iptables` and `iproute2`, plus the two static helper binaries |
| `internal/cli` | `intake gc` |

## Decisions made while building
- **Route source address.** `ip route add default dev lo` alone makes the kernel choose `0.0.0.0` as the source for off-host destinations. TCP still worked, but UDP replies (DNS answers) missed the REDIRECT's conntrack entry and never reached the subject. The route is `default dev lo src 127.0.0.1`. Found by the AC-13 test; recorded in the research note (test 14).
- **ICMP.** Docker allows unprivileged ICMP echo sockets by default (`net.ipv4.ping_group_range`). The sinkhole can't record ICMP, so C2 sets `ping_group_range=1 0` and ICMP is refused instead (research note test 15).
- **IPv6 sysctl only where IPv6 exists.** Docker refuses to start a container that sets `net.ipv6.conf.all.disable_ipv6` on a kernel without IPv6. The orchestrator sets it whenever the host has `/proc/sys/net/ipv6`, and `Validate` requires it then. The engine must be local (`unix://` only), so the host's kernel is the engine's kernel.
- **Bind-mount rule.** `Validate` refuses any bind that is not read-only, is relative, or comes from `/run`, `/var/run`, or names a `docker.sock` or `containerd.sock`. Run directories must live elsewhere.
- **Images are built from host binaries**, so the image build needs no Go toolchain image; spec 012 pins and signs released images.

## Tests
- Unit: `Validate` refusal table (26 cases), `Run` timeout and refusal with a fake engine, analyzer failure modes, DNS parser refusals, recorder caps, log parser refusals, a loopback server test.
- Docker (`make docker-test`, CI job `docker`): analyzer end to end; sinkhole isolation (raw-IP TCP with original destination, DNS answer, named follow-up TCP, UDP; only `lo`; port 53, route, and ICMP refused); env canary; timeout and cleanup.
