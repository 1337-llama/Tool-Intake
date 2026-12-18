# Plan 002

| Package | Role |
|---|---|
| `internal/subject` | `Parse` (ecosystem, name, exact version), `NormalizePyPI` (PEP 503) |
| `internal/fetch` | `Fetch(ctx, Config, Request, dir)`; npm and PyPI metadata clients; streaming download through a hash into a temp file, renamed into place only when the digest matches; deterministic `dir:` tar |

- **Allowed hosts** default to `registry.npmjs.org` and `files.pythonhosted.org`; tests point them at `httptest` TLS servers.
- **No parsing of the artifact** on the host: bytes are only hashed and stored.
- **Tests:** `httptest.NewTLSServer` fakes for every refusal path; a live test against the real registries runs when `INTAKE_NETWORK_TESTS=1`.
