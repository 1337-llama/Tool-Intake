# Spec 004: Orchestrator and sinkhole (C2)

| Field | Value |
|---|---|
| Status | Done |
| Traces to | FR-006, FR-018, NFR-001, NFR-002; T-01, T-11, T-15, T-16; DESIGN.md §4.2, §5.6, §5.7, §5.12, decisions 11 and 12, ADR-0004 |
| Milestone | M2 |
| Depends on | 001, 003 |

## Summary
The orchestrator creates, runs, and removes sandbox containers through the Docker Engine API (no `docker` CLI), applies the hardening flags of §5.7 to every one of them, and wires C1 (the analyzer from spec 003) end to end. The sinkhole (C2) owns a loopback-only network namespace that later phases join; it answers DNS with addresses it can tie back to names, accepts TCP and UDP, records the original destination, and forwards nothing. `intake gc` removes anything a crashed run left behind.

## Acceptance criteria (EARS)

**Engine client and orchestrator**
- **AC-1:** THE orchestrator SHALL talk to Docker only through the Engine API over the local Unix socket, at a pinned API version (`v1.44`, Docker Engine 25 and later).
- **AC-2:** EVERY container the orchestrator creates SHALL carry the labels `intake.run=<run-id>` and `intake.role=<role>`.
- **AC-3:** EVERY container for C1, C3, C4, and C5 SHALL run as a non-root user with all capabilities dropped, `no-new-privileges`, the default seccomp profile, a pids limit of 256, 1 GiB memory, 2 CPUs, and an explicit environment that never includes the host's (T-01, T-15, T-16).
- **AC-4:** THE orchestrator SHALL refuse to create a container whose configuration is privileged, keeps any capability other than the sinkhole's fixed set, mounts the Docker socket, mounts any host path read-write, or uses the host's network, PID, or IPC namespace (T-01).
- **AC-5:** WHEN a container exceeds its phase timeout, THE orchestrator SHALL kill it and report the timeout; stdout and stderr SHALL be read with a byte cap, and truncation SHALL be reported (T-16).
- **AC-6:** THE analyzer phase SHALL run `intake-analyze` in C1 with no network, a read-only root filesystem, and the artifact as its only (read-only) mount, and SHALL turn a non-zero exit, a timeout, truncated output, or unparseable output into `analyzer.failed` (high).
- **AC-7:** WHEN a run ends, successfully or not, THE orchestrator SHALL remove every container and image labeled with that run's ID; `intake gc` SHALL remove those of every run.

**Sinkhole (C2)**
- **AC-8:** THE sinkhole SHALL start as root with only `NET_ADMIN`, `NET_BIND_SERVICE`, `SETUID`, and `SETGID`, and with `--network none`, `net.ipv4.ip_unprivileged_port_start=1024`, `net.ipv4.ping_group_range=1 0` (no unprivileged ICMP), and, where the kernel has IPv6, `net.ipv6.conf.all.disable_ipv6=1`; it SHALL install a default route on `lo` with source `127.0.0.1` and the `nat OUTPUT` rules (loopback untouched; TCP to port 999; UDP/53 to port 53; other UDP to port 998), bind its listeners, and then drop to an unprivileged user, losing every capability, before it reads any traffic.
- **AC-9:** THE sinkhole SHALL answer every DNS `A` query with a distinct address from `198.18.0.0/15`, the same address for the same name within a run, and an empty answer for every other query type; it SHALL record each query's name and type.
- **AC-10:** THE sinkhole SHALL record each TCP connection with its original destination (`SO_ORIGINAL_DST`) and, where the destination is a sinkhole DNS answer, the name it was issued for; and each UDP datagram with its size. It SHALL store at most the first 256 bytes of a payload, hex-encoded, and send nothing upstream.
- **AC-11:** THE sinkhole SHALL cap connections, bytes read per connection, and log records; WHEN a cap is reached it SHALL record one `limit` event and stop recording that kind of event.
- **AC-12:** THE sinkhole log SHALL be JSON Lines on its stdout, read by the host with a byte cap; the host SHALL refuse unknown fields and treat an unparseable log as a high finding (`sinkhole.failed`).

**Isolation tests (Docker integration, `INTAKE_DOCKER_TESTS=1`)**
- **AC-13:** A capability-less subject joined to the sinkhole's namespace SHALL have its raw-IP TCP connections (`203.0.113.7:443`), its DNS lookups, its follow-up connections to looked-up names, and its UDP datagrams recorded, and SHALL get no reply from any real host (FR-006, FR-018, NFR-002; research note tests 5–8).
- **AC-14:** The subject SHALL fail to bind port 53, add a route, or open an ICMP or raw socket, and SHALL see no network interface but `lo` (T-11; research note tests 9, 10, 13, 15).
- **AC-15:** A secret in the host's environment (`AWS_ACCESS_KEY_ID=AKIAEXAMPLE…`) SHALL NOT appear in any sandbox container's environment (T-15).

## Out of scope
Process polling, `docker diff`, and the install phase (spec 005); IPv6 capture (disabled instead, and reported as a limit); UDP original destinations (research note test 7).
