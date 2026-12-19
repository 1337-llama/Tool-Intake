# Plan 005

| Package | Role |
|---|---|
| `internal/proxy` | CONNECT-only allowlisting proxy with caps and a request log; `DialUpstream` honors the host's `HTTPS_PROXY` |
| `internal/prefetch` | Creates the internal network, starts the proxy on its gateway, runs C0, copies `/tmp/out` out as `deps.tar`, checks the npm lock or builds the pip lock |
| `internal/install` | Runs C3 with the dependency set copied in, polls processes, reads `docker diff`, commits I1; `Findings` turns the observation into report findings |
| `internal/procwatch` | Finds a container's cgroup (v1 and v2, systemd and cgroupfs drivers) and polls `cgroup.procs`, reading `/proc/<pid>/stat` and `cmdline` |
| `internal/engine` | New calls: networks, archive copy in and out, changes, commit |
| `lab/fixtures/npm-postinstall-beacon` | Labeled, harmless fixture used by the Docker test |

## Decisions made while building
- **Where the proxy listens.** C0 joins a per-run Docker network created with `Internal: true`. A container there has no route off the host (research note test 1), but it can reach the bridge's gateway address, which is the host. The proxy binds that address only, with an ephemeral port. Checked on Docker 29.9.3 before building.
- **Extra CA.** Hosts behind a TLS-intercepting proxy need its CA inside C0. `Config.ExtraCA` mounts it read-only and sets `NODE_EXTRA_CA_CERTS` or `PIP_CERT`. The Docker test uses `INTAKE_EXTRA_CA`.
- **npm lock and cache.** `npm install --package-lock-only` resolves; `npm ci --ignore-scripts` in a scratch copy fills the cache, so the dependency set holds only the lockfile, `package.json`, and the cache. In C3, `npm ci --offline` installs from it with scripts on.
- **Node compile cache.** npm 10 turns on Node's module compile cache, which wrote hundreds of files to `/tmp/node-compile-cache` and drowned the diff. C3 sets `NODE_DISABLE_COMPILE_CACHE=1` instead of exempting the directory, so every write outside the install directories stays a finding.
- **Bind mounts in the diff.** `docker diff` lists mount points (`/in`, `/in/subject.tgz`) as added; they are excluded by path.
- **Miss rate (§5.8).** Measured on Docker 29.9.3, cgroup v1 (`cgroupfs`), 20 ms polling, 40 processes per lifetime, three runs: 5 ms: 22–30 %; 20 ms: 98–100 %; 50 ms: 98–100 %; 100 ms: 100 %. Processes under ~10 ms are mostly missed; the report says so. The CI job checks the cgroup v2 path on the GitHub runner.
