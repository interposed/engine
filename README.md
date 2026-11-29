# interposed / engine

A small, pluggable runtime-enforcement core for governing what a process - in
particular an autonomous AI agent - may **exec**, **read/write**, and **connect
to**, decided in the Linux kernel with BPF-LSM.

The core is the enforcer plus four interfaces. Everything else - who an actor
is, whether a human approves, where audit goes, where policy comes from - plugs
in behind those interfaces. That is what lets you run the enforcer alone as an
open core, or wire those same seams to the full interposed platform.

> **Status: early.** The BPF programs in [`bpf/`](bpf/) are built, loaded and
> **behaviourally proven on live kernels**: a 76-case suite passes on Linux
> 6.12, 7.0 and 7.1 ([`docs/TESTMATRIX.md`](docs/TESTMATRIX.md)), and
> `interposed run` enforces a policy on a real kernel end to end. Not there yet:
> the 6.1 and 6.6 LTS kernels in the matrix, and signed release artifacts. Read
> [`docs/SECURITY.md`](docs/SECURITY.md) and
> [`docs/HARDENING.md`](docs/HARDENING.md) for what it does and does not defend
> before you rely on it.

## The four seams

| Seam | Answers | Reference implementation |
|---|---|---|
| `PolicySource` | what are the rules? | a YAML file (default); a signed roster (platform) |
| `AuditSink` | where do events go? | OCSF JSON to stdout (default); a signed SIEM stream (platform) |
| `IdentityResolver` | who is acting? | aauth-go (AAuth agent identity) |
| `ApprovalGate` | resolve a quarantined item | a hardware human-approval gate |

The core depends only on the interfaces; the reference implementations are
separable modules. See [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md).

## Open core, proprietary platform

The enforcer and its four seams are the open core: runnable alone, governing a
machine from a YAML policy with a basic allow/deny approval, depending on nothing
else. The commercial interposed platform wires the same seams to the rest of the
stack - it is a separate, private daemon that links the Apache-2.0 userspace
behind these interfaces, never a fork of the core:

- **Identity** - `IdentityResolver` resolves each agent to a verified AAuth
  identity (the `aauth-go` module), so a decision is attributed to *who* is
  acting, not just to a process.
- **Human consent** - `ApprovalGate` becomes a hardware approval ceremony (a PIN
  and a physical gate), and a quarantined item can be *escalated* to another
  enrolled decision-maker instead of a plain yes/no.
- **Org and fleet** - policy arrives as a signed roster across a fleet, audit
  streams to a signed SIEM, and org roles, grants, entitlements, and durable
  agent memory layer on top.

A consent ceremony has to know who is asking, so the human gate always rides on
identity; the core on its own is anonymous and fail-closed. Whatever is wired
above it, the core keeps carrying the same floor: the enforcement decisions, the
quarantine state, the basic approval, and the audit records the richer layers
consume.

## What it is honest about

- **Reads are not gated by default; confidentiality is opt-in.** Coercive-lite
  governs what an agent can *change* and *reach*. A `file` deny protects a file
  from being *changed or deleted*, not from being *read*. To also keep the agent
  out of a secret's *contents*, mark the rule `confidential`: that seals the
  file's inode so a watched process cannot open, be handed, map, or read it,
  while the daemon and operator keep their own access. (An `exec` deny blocks a
  binary's open entirely, read included - that is the one deny that is global.)
- **Enforcement rests on effects.** Exec gating is a signal, not the whole story;
  the load-bearing denials are on connect and write. Identity is `(device,
  inode)`, so a renamed or bind-mounted path cannot launder a decision.
- **It needs privilege to attach, like any kernel enforcer.** Loading BPF-LSM
  programs requires `CAP_BPF` + `CAP_SYS_ADMIN` and a one-time boot flag
  (`lsm=...,bpf`). The daemon runs capability-bounded, and the governed agent can
  never `bpf()`, `ptrace`, or kill the enforcer that watches it (always on).
  Against a *local root* it only raises the cost: an opt-in root-proof mode gates
  a clean detach and a daemon-kill, but it does not claim to win - root can reboot
  without the flag, and in the open core can still edit the maps. Policy integrity
  against the machine's own operator (a signed roster) is a platform concern, not
  the core. See [`docs/SECURITY.md`](docs/SECURITY.md).
- **Default is fail-closed.** An unreadable policy or an unresolvable path: deny.
  Anything not in the allow or deny list: quarantine - blocked and held, never
  allowed through by default. With `--approve` on a terminal, an unknown binary
  is resolved by a basic allow/deny prompt (below); with no terminal, it stays
  held.

## Run a policy

The core is runnable standalone - put a policy on a machine and enforce it:

```
interposed run <policy.yaml> -- <command> [args...]   # enforce on a command + its descendants
interposed run --pid <pid> <policy.yaml>              # enforce on an existing process tree
interposed run --approve <policy.yaml> -- <command>   # prompt allow/deny on an unknown binary (default on)
```

It loads the policy, attaches the BPF-LSM floor, watches the process tree, and
streams audit (OCSF JSON on stdout; the run log on stderr). Needs root on a
BPF-LSM kernel; machine-level (no per-agent identity - that arrives with the
`IdentityResolver` seam).

A policy may carry named **profiles** (sub-policies, one per agent role) selected
with `interposed run --profile <name>`; an unknown name falls back to the base
policy, never to allow. A profile inherits the base posture, defaults, and limits
unless it sets its own. A policy (or profile) may also carry a **`limits:`** block
(`cpu_seconds`, `memory_bytes`, `file_size_bytes`, `open_files`, `processes`)
applied to the spawned tree with `setrlimit`. An operator can also set a
**machine-level ceiling** over every run on the box - a central
`/etc/interposed/limits.yaml` (or `--limits-config <path>`) with the same fields,
off unless present; a policy may lower that ceiling per run but never raise it.
In the open core a profile is selected by name; binding a profile to a *verified
identity* is the platform's job, through the `IdentityResolver` seam.

**Three policy actions - `allow` / `deny` / `quarantine`:**

- **allow** - the binary runs. No prompt.
- **deny** - the binary is blocked. No prompt.
- **quarantine** - anything *not* in the allow or deny list: blocked fail-closed
  and recorded. With `--approve` on a terminal it is resolved by a **basic
  allow/deny prompt** (the open-core moat); otherwise it is **held**.

**Three postures - `enforce` / `guard` / `observe`** (`posture:` in the policy;
a profile may set its own, so one machine-level enforce file can carry an
agent profile that runs in guard):

- **enforce** - denies block; the unknown is quarantined and may be resolved by
  approval. The default.
- **guard** - denies block exactly as in enforce, but a quarantine hardens to a
  **silent deny**: no hold, no prompt, no approval path (`--approve` is inert).
  Rules without friction - the posture for unattended agent runs.
- **observe** - every computed deny is recorded and allowed through. Nothing
  blocks; the run only records.

**Basic approval (the moat).** The one in-core way to resolve a quarantine is a
plain yes/no on the unknown binary - a `y/n` in the CLI, a button in a UI, via
the `ApprovalGate` seam. Allow lets the binary run (it is allowed for the rest of
the run, so the agent's retry proceeds - the kernel already blocked the first
attempt fail-closed, and a decision made by a human cannot un-block a syscall that
already returned); deny, a refusal, or no terminal keeps it blocked. It is
deliberately basic: **no PIN, no hardware ceremony, no identity, no escalation.**
Those ride the identity plane and belong to the platform (see above), not the
core.

Inspect, sign, and verify a policy without privilege (any OS):

```
interposed policy validate <policy.yaml>
interposed policy show     <policy.yaml>
interposed policy compile  <policy.yaml>
interposed policy keygen --out <prefix>                    # ed25519 key pair
interposed policy sign   --key <priv.pem> <policy.yaml>    # detached signature
interposed policy verify --pubkey <pub.pem> <policy.yaml>  # VERIFIED / FAILED
```

A signature gives a policy **provenance** - proof it came from the key holder,
unaltered - and `interposed run --policy-key <pub.pem>` refuses to start unless
the policy verifies. This is provenance, not tamper-resistance: a hostile root
can still bypass it. The *enforced, revocable* signed roster an individual root
cannot weaken is the platform's `PolicySource`. See
[`docs/SIGNING.md`](docs/SIGNING.md).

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

**Which clang.** The kernel programs are tested with clang 18, 19 and 21: each
build loads and passes the kernel regression layer on Linux 6.12 and 7.0, and
CI loads each one on every push (`make verify` does the same locally). The
interposed daemon's releases are built with clang 19. The verifier judges the
code the compiler emits, not the C, so a version outside that set can compile
cleanly and still be refused at load. If a load fails with a verifier error,
rebuild with one of those three before looking further:

```
make bpf CLANG=clang-19
```

## License

The BPF objects (`bpf/`) are **GPL-2.0** - required, because BPF-LSM and the
kernel helpers they use (`bpf_d_path`, CO-RE reads of kernel structs) are
GPL-only. The Go userspace is **Apache-2.0**, so a separate private daemon can
link it. See [`LICENSE`](LICENSE) (Apache-2.0) and [`bpf/LICENSE`](bpf/LICENSE)
(GPL-2.0); the BPF sources carry an SPDX `GPL-2.0` identifier.
