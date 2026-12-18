# Tasks 007

- [x] T1: Replay tests: in-order answers with prelude and notifications; unanswered request stays silent and a late response follows the next one; id rewriting, `_meta`-insensitive matching, re-check answered, unknown request -32601; malformed and oversized transcripts refused; fuzz `Parse` and `Serve`. (AC-3, AC-4)
- [x] T2: `intake-replay` command test. (AC-2)
- [x] T3: Comparison tests: equal when only the command, times, and key order differ; each kind of tampering found; missing C4 differs; missing C5 is an error. (AC-5, AC-6)
- [x] T4: Findings tests: mismatch high, failures medium, divergence medium. (AC-6–AC-8)
- [x] T5: `Validate` refuses a network for the recompute role. (AC-1)
- [x] T6: Docker tests: the benign fixture recomputes with no findings (three repeated runs); the T-12 fixture yields `integrity.observation_mismatch`. (AC-1–AC-7)
