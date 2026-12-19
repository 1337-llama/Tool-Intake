# Spec 005: Dependency prefetch (C0), install phase (C3), file diff, process polling

| Field | Value |
|---|---|
| Status | Done |
| Traces to | FR-005, FR-006; T-10, T-17, T-22; DESIGN.md §4.2, §5.4, §5.8, decisions 14, 16, 17 |
| Milestone | M2 |
| Depends on | 002, 004 |

## Summary
C0 resolves and downloads the subject's dependencies with every package script off, through an allowlisting proxy in the Intake process, and produces a lockfile and an offline dependency set. C3 installs the subject from that set with no network but the sinkhole, scripts **on**; Intake records file changes, processes, and network attempts, then commits C3 to the run-local image I1 that the run phase (spec 006) starts from.

## Acceptance criteria (EARS)

**Prefetch (C0)**
- **AC-1:** THE prefetch SHALL run in the runtime image with `--cap-drop ALL`, non-root, on a per-run **internal** Docker network whose only reachable host address is the proxy, with the artifact mounted read-only and package scripts disabled (`npm_config_ignore_scripts=true`; pip wheels only).
- **AC-2:** THE proxy SHALL listen only on the run network's gateway address, allow only `CONNECT` to `registry.npmjs.org:443`, `pypi.org:443`, and `files.pythonhosted.org:443`, refuse everything else with 403, cap tunnels and bytes, and log every request (T-22).
- **AC-3:** FOR npm, THE prefetch SHALL produce `package-lock.json` (v2 or v3) and the tarball cache; THE host SHALL refuse any locked package that is a link, is not resolved from `https://registry.npmjs.org/`, or lacks a `sha512` integrity, except the subject itself (T-10).
- **AC-4:** FOR PyPI, THE prefetch SHALL download wheels only, and THE host SHALL write `requirements.lock` with the `sha256` of every wheel. For an sdist subject, the requirements come from its `Requires-Dist` metadata and SHALL be refused if any line is not a plain registry requirement (a URL, `@`, or a pip option); the build backend (`setuptools`, `wheel`) is prefetched too.
- **AC-5:** THE dependency set SHALL leave C0 as a tar through the Engine API and SHALL never be extracted on the host; the host reads only the lockfile and wheel hashes from it. IF the prefetch fails or refuses a dependency, THEN the run SHALL stop before install with a `review` finding.

**Install (C3)**
- **AC-6:** THE install SHALL run offline in the sinkhole's namespace (`npm ci --offline` from the lock and cache; `pip install --no-index --require-hashes`), as non-root with the §5.7 limits and a writable root filesystem; THE dependency set SHALL be copied in through the Engine API.
- **AC-7:** THE orchestrator SHALL record, from outside the container (T-17): the `docker diff` entries outside the install directories and mounts (`install.fs_write`, medium); processes, by polling the container's cgroup every 20 ms (`install.process`, low, for anything beyond the package manager); and sinkhole events between the phase's start and end (`install.network`, high).
- **AC-8:** THE report SHALL state the process sampling interval, and spec 005 SHALL measure the miss rate for processes of known lifetimes.
- **AC-9:** WHEN the install succeeds, THE orchestrator SHALL commit C3 to an image labeled with the run ID; cleanup SHALL remove it and the prefetch network.

## Out of scope
The run phase (spec 006). Python sdist dependencies (refused in v0.1, §5.4). Rootless Docker for C0: the proxy binds the bridge gateway on the host, which a rootless engine's network namespace doesn't expose Docker's rootless documentation (checked 2026-12-18, docs.docker.com/engine/security/rootless/troubleshoot/) says container addresses are "namespaced inside RootlessKit's network namespace", so the gateway isn't an address on the host. Two possible routes are untested and unsupported in v0.1: running Intake inside that namespace (`nsenter` into RootlessKit's process), or moving the proxy into its own container on the run network.
