# Tasks 004

- [x] T1: Engine client tests against a fake Unix-socket server (create, wait, list filter, 404 on remove, error message), stream demux with caps; then implementation. (AC-1, AC-5)
- [x] T2: `Hardened` passes `Validate` for every role; `Validate` refusal table; then implementation. (AC-2–AC-4)
- [x] T3: `Run` timeout kills and removes; `Analyze` turns every failure into `analyzer.failed`; `GC` removes containers and images. (AC-5–AC-7)
- [x] T4: Sinkhole DNS parser and answer tests, allocator, recorder caps, `ParseLog` refusals, loopback server test; then implementation. (AC-9–AC-12)
- [x] T5: `intake-tools` image; namespace setup and privilege drop. (AC-8)
- [x] T6: Docker integration tests: analyzer, sinkhole isolation, env canary, timeout and cleanup. (AC-6, AC-13–AC-15)
- [x] T7: `intake gc` command.
