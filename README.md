# interposed / core

A small, pluggable runtime-enforcement core for governing what a process — in
particular an autonomous AI agent — may **exec**, **read/write**, and **connect
to**, decided in the Linux kernel with BPF-LSM.

The core is the enforcer plus four interfaces. Everything else — who an actor
is, whether a human approves, where audit goes, where policy comes from — plugs
in behind those interfaces. That is what lets you run the enforcer alone, the
enforcer with identity, or the full three-piece stack.

> **Status: pre-release, not yet public-ready.** The enforcer is being extracted
> and hardened from a production daemon. The BPF programs in [`bpf/`](bpf/) are
> built, loaded, and **behaviorally proven on live kernels** — a 22-case suite
> passes on Linux 6.12 and 7.0 — and `interposed run` enforces a policy on a real
> kernel end to end. Before the first tagged release: widen the kernel matrix
> (6.1 / 6.6 LTS) and close the open items tracked in
> [`docs/HARDENING.md`](docs/HARDENING.md) and
> [`docs/TESTPLAN.md`](docs/TESTPLAN.md). Do not deploy this yet.

## The four seams

| Seam | Answers | Reference implementation |
|---|---|---|
| `PolicySource` | what are the rules? | a YAML file (default); a signed roster (platform) |
| `AuditSink` | where do events go? | OCSF JSON to stdout (default); a signed SIEM stream (platform) |
| `IdentityResolver` | who is acting? | aauth-go (AAuth agent identity) |
| `ApprovalGate` | resolve a quarantined item | a hardware human-approval gate |

The core depends only on the interfaces; the reference implementations are
separable modules. See [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md).

## Composition states

Not separate repos or binaries — just which pieces are wired:

```
core      enforcer alone          identity: anonymous   consent: fail-closed
duo       + aauth identity        identity: verified    consent: fail-closed
trio      + human gate            identity: verified    consent: ceremony
quattro   + durable memory        (trio) + continuity
```

There is deliberately no "enforcer + gate but no identity" state: a consent
ceremony has to know who is asking, so the human gate requires identity. That is
why `duo` is enforcer + identity and the gate first appears at `trio`.

## What it is honest about

- **Coercive-lite is write + egress governance, not read confidentiality.**
  Reads of non-denied files are not gated; the boundary is on what an agent
  can *change* and *reach*. Denied files are denied on read too.
- **Enforcement rests on effects.** Exec gating is a signal, not the whole story;
  the load-bearing denials are on connect and write. Identity is `(device,
  inode)`, so a renamed or bind-mounted path cannot launder a decision.
- **It needs privilege to attach, like any kernel enforcer.** Loading BPF-LSM
  programs requires `CAP_BPF` + `CAP_SYS_ADMIN` and a one-time boot flag
  (`lsm=...,bpf`). The daemon runs capability-bounded and defends itself against
  its own root. See [`docs/SECURITY.md`](docs/SECURITY.md).
- **Default is fail-closed.** An unreadable policy or an unresolvable path: deny.
  Anything not in the allow or deny list: quarantine — blocked and held, never
  allowed through by default. With `--approve` on a terminal, an unknown binary
  is resolved by a basic allow/deny prompt (below); with no terminal, it stays
  held.

## Run a policy

The core is runnable standalone — put a policy on a machine and enforce it:

```
interposed run <policy.yaml> -- <command> [args...]   # enforce on a command + its descendants
interposed run --pid <pid> <policy.yaml>              # enforce on an existing process tree
interposed run --approve <policy.yaml> -- <command>   # prompt allow/deny on an unknown binary (default on)
```

It loads the policy, attaches the BPF-LSM floor, watches the process tree, and
streams audit (OCSF JSON on stdout; the run log on stderr). Needs root on a
BPF-LSM kernel; machine-level (no per-agent identity — that arrives with the
`IdentityResolver` seam).

**Three policy actions — `allow` / `deny` / `quarantine`:**

- **allow** — the binary runs. No prompt.
- **deny** — the binary is blocked. No prompt.
- **quarantine** — anything *not* in the allow or deny list: blocked fail-closed
  and recorded. With `--approve` on a terminal it is resolved by a **basic
  allow/deny prompt** (the open-core moat); otherwise it is **held**.

**Basic approval (the moat).** The one in-core way to resolve a quarantine is a
plain yes/no on the unknown binary — a `y/n` in the CLI, a button in a UI, via
the `ApprovalGate` seam. Allow lets the binary run (it is allowed for the rest of
the run, so the agent's retry proceeds — the kernel already blocked the first
attempt fail-closed, and a decision on a human cannot un-block a returned
syscall); deny, a refusal, or no terminal keeps it blocked. It is deliberately
basic: **no PIN, no hardware ceremony, no identity, no escalation.** Those — a
hardware consent ceremony, an authority check that makes a decision permanent by
writing policy, and *escalate* (delegating to another enrolled decision-maker) —
ride the identity plane and live in the composed stack, not here. The core
carries the enforcement floor, the quarantine state, the basic approval, and the
audit records the richer layer consumes.

Inspect a policy without privilege (any OS):

```
interposed policy validate <policy.yaml>
interposed policy show     <policy.yaml>
interposed policy compile  <policy.yaml>
```

## Build and test

```
GOWORK=off go build ./...
GOWORK=off go test ./...          # logic layer, runs anywhere

make bpf                          # compile the BPF objects (Linux, clang + bpftool)
sudo make test-integration        # kernel layer: load, attach, run the regressions
```

The logic layer runs anywhere. The BPF build and the kernel regression layer
need a Linux box with BPF-LSM enabled (`lsm=...,bpf`, kernel 6.1+); see
`docs/TESTPLAN.md`. The loader (`loader/`) loads the verifier-checked objects,
shares the common maps across them, attaches every LSM hook and BTF tracepoint,
and exposes the result as an `enforcer.Enforcer`.

## License

The BPF objects (`bpf/`) are **GPL-2.0** — required, because BPF-LSM and the
kernel helpers they use (`bpf_d_path`, CO-RE reads of kernel structs) are
GPL-only. The Go userspace is **Apache-2.0**, so a separate private daemon can
link it. See [`LICENSE`](LICENSE) (Apache-2.0) and [`bpf/LICENSE`](bpf/LICENSE)
(GPL-2.0); the BPF sources carry an SPDX `GPL-2.0` identifier.
