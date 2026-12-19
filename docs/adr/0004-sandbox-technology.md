# ADR-0004: Sandbox technology for v0.1: hardened Docker

| Field | Value |
|---|---|
| Status | Accepted (DESIGN.md decision 27) |
| Date | 2026-12-18 |
| Design sections | DESIGN.md §4.2, §5.6, §5.7, §7.5, §11.3 |
| Requirements affected | FR-005, FR-006, FR-018, NFR-001, NFR-002, NFR-004 |

## Context
Subject code is hostile by assumption (ATK-1). The sandbox must contain it (NFR-001), observe its network attempts with no real egress (FR-018, NFR-002), record install-time file changes and processes (FR-006), and keep a run under 3 minutes (NFR-004). Linux with Docker Engine is already the host requirement (decision 2). The shared-namespace sinkhole design (decision 12) was tested on plain Docker (research note §D).

## Options considered
| Option | Isolation | Fits the tested network design | Observability | Run time and setup | Availability on GitHub-hosted runners |
|---|---|---|---|---|---|
| **A. Docker (runc) with hardening** (non-root, no capabilities, `no-new-privileges`, default seccomp, limits, read-only rootfs where possible) | Shared kernel; a kernel exploit escapes (ATK-5) | Yes: tested end to end | `docker diff`, cgroup polling, sinkhole: all tested or standard | Fast; nothing extra to install | Yes |
| B. gVisor (`runsc`) as the Docker runtime | User-space kernel; much smaller host kernel surface | **No** (spike, 2026-12-18, [research note](../research/2026-12-gvisor-spike.md)): each `runsc` container has its own network stack, so a subject joining `--network container:<sinkhole>` gets neither the sinkhole's route nor its redirect (`ENETUNREACH`). The `nat` redirect works only with `--net-raw` and `iptables-legacy` | `docker diff` works; host-side `/proc` polling sees the sandbox process, not the guest's processes | Slower start and syscalls; must be installed on the runner | Installable per job; adds run time |
| C. MicroVMs (Firecracker, Kata) | Separate kernel per run | Needs a new network design | Needs in-guest agents | Highest setup cost; nested virtualization on hosted runners is limited | Not reliably |

## Decision
We will use **option A for v0.1**, with the flags in DESIGN.md §5.7, on a **fresh runner per run** (decision 25) so that the residual kernel risk has little to reach. gVisor (option B) is the first upgrade path. The spike showed it needs a different capture design (research note).

## Consequences
- **Easier:** everything in §4.2 works on stock Docker; the network design has evidence behind it.
- **Accepted risk:** a kernel exploit can escape (DESIGN.md §7.5). Every report states the isolation used.
- **Follow-up:** a gVisor spike (network design, process recording) before v0.2; if it passes, gVisor becomes the default where installed and reports record which runtime ran.
