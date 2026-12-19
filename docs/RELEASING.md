# Releasing Tool Intake

The `release` workflow (`.github/workflows/release.yml`, spec 012) does the work. It mirrors MCP Bulwark's release workflow (DESIGN.md §11.2, decision 24).

## Checklist

1. **Before the first release**, after the first image push, make the `intake-tools` package on ghcr.io public. Without that, users' runs can't pull the sandbox image. The workflow's own jobs log in, so they can't catch this.
2. Make sure `main` is green, including the `bench` workflow if the rules or the corpus changed.
3. Tag a commit on `main`, for example `git tag -a v0.1.0 -m v0.1.0 && git push origin v0.1.0`. The workflow refuses tags that aren't semver or that point to commits not on `main`.
4. The workflow then runs these jobs:
   - **vuln**: `govulncheck` must find no reachable vulnerability.
   - **image**: builds `intake-tools`, pushes it by digest, signs it with cosign (keyless, the workflow's identity), attests its provenance, and writes an SPDX SBOM.
   - **release**: GoReleaser builds `intake` for linux/amd64 with the image digest compiled in. It writes an SBOM per archive and signs `checksums.txt` keylessly. The release stays a **draft**.
   - **reproducible**: a second build must match byte for byte.
   - **verify**: does what a user would do. It verifies the signature, the checksums, the image signature, and the pinned Bulwark (cosign required). Then it runs the released binary against the pushed image: the benign lab server must get `review` and the raw-IP fixture must get `block`. It runs `intake bench` and attaches `bench.md` and `bench.json` to the draft.
   - **publish**: checks that the draft holds exactly the verified files, then publishes it.
   - **action**: runs the Action at the new tag, the way a catalog would.
5. Add the benchmark numbers to `docs/bench/README.md` in a follow-up pull request.

## Bumping the pinned Bulwark

1. Read the new Bulwark release's notes. Check its formats against DESIGN.md §2.3 and the Bulwark DESIGN.md.
2. Update `BULWARK_VERSION`, `BULWARK_ARCHIVE_SHA256`, and `BULWARK_BINARY_SHA256` in the `Makefile` and `action.yml`, and update `Bulwark` and `BulwarkSHA256` in `internal/version`. `TestBulwarkPinsAgree` fails until all of them agree.
3. Run `make docker-test` and `make bench`, and compare the results with the last published numbers.

## What a user verifies

```sh
VERSION=v0.1.0
base=https://github.com/1337-llama/tool-intake/releases/download/$VERSION
curl -fsSLO "$base/checksums.txt" -fsSLO "$base/checksums.txt.sigstore.json" -fsSLO "$base/intake_${VERSION#v}_linux_amd64.tar.gz"
cosign verify-blob --bundle checksums.txt.sigstore.json \
  --certificate-identity "https://github.com/1337-llama/Tool-Intake/.github/workflows/release.yml@refs/tags/$VERSION" \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com checksums.txt
sha256sum --ignore-missing -c checksums.txt
```
