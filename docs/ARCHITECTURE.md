# Architecture

## One core, three pieces, four seams

```
                         ┌─────────────────────────────────────┐
         PolicySource ──▶│                                     │──▶ AuditSink
                         │         enforcer (BPF-LSM)          │
     IdentityResolver ──▶│   classify · gate · apply · emit    │
                         │                                     │
        ApprovalGate ◀──▶│   (consulted on "ask" mutations)    │
                         └─────────────────────────────────────┘
```

The enforcer is the only piece that touches the kernel. It depends on four Go
interfaces (`seam` package) and nothing else. The three *pieces* the project
talks about each implement one seam:

- **enforcer** — the gate loop. The reference backend is Linux BPF-LSM
  (`bpf/`, `enforcer/linux`, pending the lift); a `Noop` backend ships for
  tests and non-Linux composition.
- **person server / broker** — implements `IdentityResolver`. Reference: aauth-go.
- **human gate** — implements `ApprovalGate`. Reference: the hardware gate.

The private platform implements richer versions of the *same* seams (a signed
roster `PolicySource`, a SIEM `AuditSink`, an org `IdentityResolver`, a fleet
`ApprovalGate`) and stacks org/grants/vault/console/tiers on top. The core does
not know any of that exists.

## How one action is decided

1. The kernel hook fires (exec / open-for-write / connect / a mutation).
2. The enforcer reads the actor's `(dev, ino)` and pid, and the target.
3. It consults policy (compiled into BPF maps from the `PolicySource`):
   allow → return; deny → block + emit; ask → step 4.
4. For a mutating "ask", the userspace side resolves the actor via
   `IdentityResolver` (pid + optional AAuth token → `Principal`) and calls
   `ApprovalGate.Decide`. The result is written back as a `PreAuth` the kernel
   path consults. No approver, or timeout → deny (fail-closed).
5. Every step emits to the `AuditSink`.

The split matters: the kernel never knows about humans or orgs; it knows pids,
inodes, addresses, and a `PreAuth` table. Consent reaches it only as data.

## Why identity is a seam, not a pid

Today the stack maps a process to a principal by walking `/proc` parentage; the
cryptographic identity (aauth-go) is only consulted on a cooperative HTTP door,
never on the kernel path. `IdentityResolver` exists to unify those: a `Subject`
carries the pid, the binary, and an optional signed token, and the resolver
returns a `Principal` with `Verified` set only when a signature was checked.
aauth-go becomes the reference implementation, so identity is AAuth, not a pid
shortcut. This is the gap the aauth-usage audit surfaced.

## Data model

- `enforcer.Event` — one observed/gated action, carrying `FileID{Dev,Ino}`.
- `enforcer.PreAuth` — the cross-platform pre-authorization the gate writes.
- `policy.Policy` — YAML rules + profiles with pure `Decide*` methods.
- `seam.Principal` — a resolved actor (person/agent/unknown, parent, verified).

All of the above are platform-free Go and are unit-tested. The kernel backend
compiles the policy into maps and implements the `Enforcer` interface.
