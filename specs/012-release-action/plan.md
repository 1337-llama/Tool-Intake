# Plan 012

| Path | Role |
|---|---|
| `.goreleaser.yaml` | linux/amd64 build, archive with README and schema, SBOMs, signed checksums, draft release |
| `.github/workflows/release.yml` | vuln, image, release, reproducible, verify, publish, action |
| `tools/verify-bulwark.sh` | Download and check the pinned Bulwark (`make bulwark`, the Action, CI) |
| `action.yml`, `tools/action-install.sh`, `tools/action-run.sh` | The composite Action |
| `templates/catalog/.github/workflows/intake.yml` | Catalog workflow that opens the pull request |
| `internal/version`, `internal/cli` | `BulwarkSHA256`, `ToolsImage`, the pin check, `intake version` |
| `docs/RELEASING.md` | Release checklist and user verification |

## Decisions made while building
- **Bulwark v0.2.0 release instead of a source build.** The whole Docker suite (including the NFR-003 round trip and T-12) passes with the release binary, so nothing depended on the later commit. A signature identity, an archive hash, and a binary hash leave little room for a swapped binary.
- **The image is built before the binary.** The binary then names the image by digest, and the reproducibility check rebuilds against the same digest. The image itself isn't claimed to be byte-reproducible. It is signed and attested instead.
- **Verify before publishing.** Like Bulwark, the draft is published only after a job has used the artifacts the way a user would. Here that means real intake runs and the benchmark against the pushed image.
- **The Action needs a version input when pinned by commit.** The signature identity then ties the downloaded binary to a tag. A checksum inside `action.yml` can't name artifacts built after the Action's own commit.
- **Local checks.** `goreleaser check` and two snapshot builds (identical archives) ran locally. The Action's run script was exercised with a review and a block. Signing, pushing, and attestations need the GitHub OIDC identity, so they first run on a real tag.
