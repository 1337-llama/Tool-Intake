# Example Corp MCP server catalog

Each directory `<ecosystem>/<name>/<version>/` is one **approved** package version, written by `intake publish` and merged through a reviewed pull request (DESIGN.md §6.4, ADR-0002). A merged pull request is the approval; removing a version directory in a reviewed pull request revokes it.

## Required repository settings

The catalog is only as strong as these settings. Check them before relying on it:

| Setting | Value |
|---|---|
| Branch protection on the default branch | On; no direct pushes, no force pushes, no deletion |
| Required reviews | At least one, from CODEOWNERS |
| Dismiss stale approvals on new commits | On |
| The CI token that opens catalog pull requests | Can open pull requests; cannot merge or push to the default branch (T-19) |
| Signed commits | Recommended (required later, with signed reports, FR-013) |

## What a version directory holds

| File | Use |
|---|---|
| `report.md`, `report.json` | The intake report; read it before approving |
| `fingerprints.json` | `bulwark tools approve --all --fingerprints` input |
| `launch.txt` | How the server was installed and started |
| `suggested-config.yaml`, `suggested-deny.rego` | Suggestions; review before copying into trusted configuration |
| `observed.json`, `package-lock.json` or `requirements.lock`, `evidence/` | Baseline for the next version's diff; evidence for reviewers |

A report with no findings means no findings with the checks it lists. It is not a safety guarantee.

## Requesting a package

Run the **intake** workflow (`.github/workflows/intake.yml`, copied from Tool Intake's `templates/catalog/`) with an exact subject such as `npm:@example/mcp-notes@1.4.2`, and optionally a per-subject script committed to this repository. A fresh GitHub-hosted runner vets the package with the Tool Intake Action. If the verdict is not `block`, a pull request adds the version directory, and the job summary shows the report either way. Self-hosted runners are acceptable only if each one runs a single job and is then destroyed.
