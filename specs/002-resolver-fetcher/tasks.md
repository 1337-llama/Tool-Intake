# Tasks 002

- [x] T1: `subject.Parse` table tests (valid and refused requests), then implementation. (AC-1–AC-3)
- [x] T2: npm fake registry tests: happy path, integrity mismatch writes nothing, disallowed host, non-sha512, wrong name, oversize metadata, 404, artifact cap; then implementation. (AC-4, AC-6, AC-7, AC-9)
- [x] T3: PyPI file-choice table test and fake index test, then implementation. (AC-5, AC-6)
- [x] T4: `dir:` determinism, symlink not followed, FIFO refused; then implementation. (AC-8)
- [x] T5: Live smoke test behind `INTAKE_NETWORK_TESTS=1` (passed 2026-12-18 against npm and PyPI).
