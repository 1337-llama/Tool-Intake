# Spec 007: Recompute (C5), `intake-replay`, observation mismatch check

| Field | Value |
|---|---|
| Status | Done |
| Traces to | FR-007, NFR-003; T-12, T-18; DESIGN.md §4.2, §5.1 "Recompute", decision 13 |
| Milestone | M3 |
| Depends on | 006 |

## Summary
The subject runs in C4 as the same user as Bulwark, so it can rewrite Bulwark's state (T-12). C5 recomputes the observation with no subject code: the same pinned Bulwark wraps `intake-replay`, which answers the scripted client's requests from the transcript C4's client recorded. Intake compares C4's observation with C5's; any difference is `integrity.observation_mismatch` (high). The report and bundle use C5's output only.

## Acceptance criteria (EARS)
- **AC-1:** THE recompute container SHALL run the `intake-tools` image with the §5.7 hardening, `--read-only` rootfs, the `/run/intake` tmpfs, **no network** (`Validate` refuses any other mode for this role), and only two read-only binds: the pinned Bulwark binary at `/opt/intake/bulwark` and the transcript at `/in/transcript.jsonl`.
- **AC-2:** THE command SHALL be C4's command with the launch replaced by `intake-replay /in/transcript.jsonl`, and the same server id; the scripted client SHALL run the same session with the same sample calls.
- **AC-3:** `intake-replay` SHALL answer each client request with the server lines that followed the matching recorded request until the client's next request, in recorded order: the response with its id set to the incoming id, then notifications, server requests, and late responses. A request is matched to the next unused recorded request with the same method and params (ignoring `_meta`), then the same method; a request seen before (a gateway re-check) gets the earlier response; an unknown request gets -32601. A recorded request with no timely response gets none.
- **AC-4:** `intake-replay` SHALL cap the transcript at 16 MiB of messages and each input line at 16 MiB, refuse malformed transcripts, and survive arbitrary input (fuzz test, T-18).
- **AC-5:** THE comparison SHALL cover, for the metadata and every tool, prompt, and resource template: fingerprint, canonical snapshot, and the set of findings; per kind, duplicates and the limit flag; and every non-command item's observed fingerprint in `tools list --json`. It SHALL ignore the command (its digest names `intake-replay`) and first-seen times.
- **AC-6:** WHEN C4's observation is missing or unreadable and C5's is readable, THE comparison SHALL count it as a difference. IF C5 fails or yields no readable observation, THEN the run SHALL get `recompute.failed` (medium) instead.
- **AC-7:** ANY difference SHALL produce `integrity.observation_mismatch` (high, phase `recompute`) listing up to 20 differences; the verdict table maps it to `block` (spec 008).
- **AC-8:** IF the client's requests in C5 differ from those in C4, THEN the run SHALL get `integrity.replay_diverged` (medium), because the recomputation may be incomplete.

## Out of scope
Verdicts (spec 008). Using C5's output in the bundle (spec 010).
