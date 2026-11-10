# interposed / core

A small, pluggable runtime-enforcement core for governing what a process — in
particular an autonomous AI agent — may **exec**, **read/write**, and **connect
to**, decided in the Linux kernel with BPF-LSM.

The core is the enforcer plus four interfaces. Everything else — who an actor
is, whether a human approves, where audit goes, where policy comes from — plugs
in behind those interfaces. That is what lets you run the enforcer alone, the
enforcer with identity, or the full three-piece stack.

> **Status: pre-release, not yet public-ready.** The enforcer is being extracted
> and hardened from a production daemon. A red-team pass found gaps that must be
> closed with kernel regression tests before the first tagged release — they are
> tracked openly in [`docs/HARDENING.md`](docs/HARDENING.md) and
> [`docs/TESTPLAN.md`](docs/TESTPLAN.md). The Go decision logic is tested and
> green; the BPF programs in [`bpf/`](bpf/) are reviewed source that still needs
> the Linux compile + verifier + VM-matrix pass. Do not deploy this yet.

## The four seams

| Seam | Answers | Reference implementation |
|---|---|---|
| `PolicySource` | what are the rules? | a YAML file (default); a signed roster (platform) |
| `AuditSink` | where do events go? | OCSF JSON to stdout (default); a signed SIEM stream (platform) |
| `IdentityResolver` | who is acting? | aauth-go (AAuth agent identity) |
| `ApprovalGate` | may this mutating action proceed? | a hardware human-approval gate |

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
  Reads of non-quarantined files are not gated; the boundary is on what an agent
  can *change* and *reach*. Quarantined files are denied on read too.
- **Enforcement rests on effects.** Exec gating is a signal, not the whole story;
  the load-bearing denials are on connect and write. Identity is `(device,
  inode)`, so a renamed or bind-mounted path cannot launder a decision.
- **It needs privilege to attach, like any kernel enforcer.** Loading BPF-LSM
  programs requires `CAP_BPF` + `CAP_SYS_ADMIN` and a one-time boot flag
  (`lsm=...,bpf`). The daemon runs capability-bounded and defends itself against
  its own root. See [`docs/SECURITY.md`](docs/SECURITY.md).
- **Default is fail-closed.** An unreadable policy, an unresolvable path, a
  mutating action with no approver: deny.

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
