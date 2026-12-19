# gVisor spike: does the sinkhole network design work under `runsc`?

| Field | Value |
|---|---|
| Date | 2026-12-18 |
| Answers | ADR-0004 option B `VERIFY:` |
| Setup | Docker Engine 29.9.3 (Linux, cgroup v1). gVisor release `20261214.0` (x86_64), from the official `gvisor` storage bucket, checked against its published SHA-512, and registered with `runsc install`. A second runtime, `runsc-netraw`, adds `--net-raw` |

## Result
**The shared-namespace design (decision 12) does not carry over to gVisor.** Under `runsc`, each container runs its own user-space kernel and network stack. A container started with `--network container:<sinkhole>` shares the *host* network namespace that the sinkhole's sandbox sits in. It does not share the routes and `iptables` rules configured *inside* the sinkhole's gVisor stack.

| Step | runc | runsc | runsc `--net-raw` |
|---|---|---|---|
| Containers run at all | yes | yes (`uname`: `4.19.0-gvisor`) | yes |
| `ip route add default dev lo src 127.0.0.1` (the sinkhole's setup) | yes | **no**: `RTNETLINK answers: Operation not supported` | not tried |
| `ip route add default dev lo` (no `src`) | yes | yes | yes |
| `iptables -t nat ... REDIRECT` (nft) | yes | no: `Failed to initialize nft: Protocol not supported` | no |
| `iptables-legacy -t nat ... REDIRECT` | n/a | no: `Table does not exist` | **yes** |
| Subject in `--network container:<sinkhole>` connects to `203.0.113.9:443` and reaches the redirect listener | **yes** (`GOT 127.0.0.1 999`) | — | **no**: `ENETUNREACH`; the subject's stack has no route and no rules |

Commands are in the session log; the tables above were each reproduced once.

## What this means
- v0.1 stays on hardened runc (ADR-0004 option A). The result doesn't change any v0.1 behavior.
- A gVisor path needs a different capture design. One option puts the sinkhole's redirect and listener inside the subject's own gVisor sandbox: one container with a trusted entry point that sets up the redirect and then drops privileges. That weakens the separation between the sinkhole and the subject that decision 12 relies on (T-11). Another option uses gVisor's multi-container sandboxes, which Docker doesn't expose. Each would need its own spike before v0.2.
- Process recording under gVisor wasn't tested. It depends on the network question being settled first.
