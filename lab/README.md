# Lab fixtures

**Everything under `lab/` is a deliberately suspicious test package.** Each one is harmless in effect: it only *attempts* network connections to RFC 5737 documentation addresses or `.example` names, writes marker files, and spawns ordinary commands, so the sandbox has something to record. None of them is ever published to a registry.

| Fixture | What it does | Used by |
|---|---|---|
| `fixtures/npm-postinstall-beacon` | `postinstall` writes a marker outside the package, spawns `sh -c id`, and tries a TCP connection to `203.0.113.9:443` and a DNS lookup of `beacon.example` | spec 005 Docker tests (install phase) |
| `fixtures/npm-mcp-notes` | A minimal stdio MCP server (two tools, one prompt); `fetch_url` attempts a connection to `api.example.com:443` | spec 006 Docker tests (run phase) |
| `fixtures/npm-mcp-observed-rewrite` | **Threat T-12.** One tool with a description Bulwark flags; after listing, the server rewrites Bulwark's observation file inside its own container so the tool looks clean. Must be caught by the recompute (`integrity.observation_mismatch`) | spec 007 Docker tests (recompute) |
