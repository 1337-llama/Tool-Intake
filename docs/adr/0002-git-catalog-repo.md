# ADR-0002: Approvals and baselines live in a Git catalog repository

| Field | Value |
|---|---|
| Status | Accepted (DESIGN.md decision 4) |
| Date | 2026-12-09 (decision); 2026-12-16 (this record) |
| Design sections | DESIGN.md §1.2, §1.3, §6.1, §6.3, §7 |
| Requirements affected | FR-008, FR-011, FR-017, FR-013 (Later) |

## Context
Intake produces evidence; a person decides. That decision needs a durable record of **who approved which package version, based on which report**, and the next run needs the **last approved run** of the same package as its baseline for diffs (FR-008). The platform engineer persona already publishes an approved catalog from CI (IDEA "Target users"). Bulwark's own rule is that approval happens only through its CLI, never through MCP, so Intake must not be an approval channel either.

## Options considered
| Option | Pros | Cons | Fit |
|---|---|---|---|
| **A. Git catalog repo; a merged pull request is the approval** | Review, history, and sign-off come from the forge: CODEOWNERS, required reviews, branch protection. Baseline = the version directory on the default branch. Works offline and in CI. Signed commits and FR-013 signed reports fit later | Needs a repo and branch protection set up correctly; approval strength equals the forge's settings | FR-017 directly; T-07 mitigated by review |
| B. Local state directory (like Bulwark's `state_dir`) | No forge needed; simplest for a single developer (UC-03) | No review trail, no second person, easy to edit silently | Weak against T-07; fine for local `intake check` only |
| C. Catalog service with a database and an approval UI | Rich queries, dashboards | A new service to build, secure, and run; out of scope for one maintainer over v0.1 | Overbuilt for v0.1 (IDEA scope) |
| D. OCI registry: reports attached to images as referrers | Natural for container sources; signed with cosign | v0.1 sources are npm and PyPI, not images; approval still needs a human workflow elsewhere | Revisit with FR-014 |

## Decision
We will write each run's report and handoff bundle into a **catalog repo working tree** at `<ecosystem>/<name>/<version>/` (`intake publish`). Intake **never commits, pushes, or merges** (FR-017); a person or CI opens the pull request, and **merging it is the approval**. The baseline for a package is the newest version directory on the default branch. `intake check` without `--catalog` still works for local use (UC-03), with no baseline.

## Consequences
- **Easier:** an auditable approval trail with no new service; reviewers use tools they already know; diffs between versions are also Git diffs.
- **Harder:** the guarantee depends on forge configuration. The catalog repo's README must state the required settings: branch protection on the default branch, required review from CODEOWNERS, no direct pushes, and (later) signed commits.
- **Directory layout** (`<ecosystem>/<name>/<version>/` vs. a per-package history file) is still §6.3 question 1. Scoped npm names (`@scope/name`) need a path encoding that can't collide or traverse; settle it in spec 007.
- **Trust boundary:** what a merge approves is the content of the bundle, and T-12 (ADR-0001) means that content must be trustworthy before review is meaningful.
- **Revisit if:** container sources arrive (option D), or a team needs approvals across many catalogs (option C).
