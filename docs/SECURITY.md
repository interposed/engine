# Security model

## What it defends

A **watched process tree** — typically an autonomous agent running with a normal
user's privileges — is prevented from execing unknown or denied binaries, writing
or deleting protected files, reaching denied network destinations, and from
disabling the enforcer (killing it, ptracing it, detaching its BPF programs).
Identity is `(device, inode)`, so a rename, hardlink, bind-mount, or symlink swap
cannot re-point an allow or deny decision at a different file.

The policy has three actions — **allow**, **deny**, **quarantine**. A binary in
the allow list runs, one in the deny list is blocked, and anything in neither is
**quarantined**: blocked fail-closed and held, pending resolution. Only the
unknown is held; allow and deny are applied without a prompt.

## What it does not defend (stated plainly)

- **Read confidentiality.** Coercive-lite governs what an agent can *change* and
  *reach*, not what it can read. Non-denied reads are not gated. Denied
  files are denied on read.
- **A hostile root.** Root on the host can unload kernel programs and edit maps.
  The core *raises the cost* (root-proof mode gates detach and daemon-kill, maps
  are pinned, `stop_protect` can default on) but does not claim to stop a
  determined root. This is the same honest limit every BPF-LSM tool has.
- **A kernel without BPF-LSM.** Without `lsm=...,bpf` at boot, only the network
  (cgroup) path can enforce; exec/file/self-protection are refused, and the
  posture probe says so rather than failing open.

## Why it needs privilege

Attaching a BPF-LSM program is a privileged kernel operation. The kernel gates it
behind `CAP_BPF` + `CAP_SYS_ADMIN` (plus `CAP_PERFMON`/`CAP_SYS_RESOURCE` for
maps and ring buffers, and `CAP_SYS_PTRACE`/`CAP_DAC_READ_SEARCH` to read process
and path state). No kernel enforcer avoids this. "Needs root" splits three ways:

1. **Enable BPF-LSM** — one-time boot flag (`lsm=...,bpf`). Root once, at
   provisioning.
2. **Load + attach** — the capability set above, at daemon startup.
3. **Steady state** — run under systemd with `NoNewPrivileges=yes` and a bounded
   `CapabilityBoundingSet`: those caps and nothing more. Even as root, the daemon
   bounds its own privilege and defends itself against it (root-proof mode).

The reservation "I don't want to give a security tool root" is reasonable, but
what is granted is the capability to attach a kernel hook — the entire point of a
kernel enforcer. The core treats its own privilege as part of the threat model
rather than a given.

## Posture

- **Fail-closed by default.** Unreadable policy → refuse to run. Unresolvable
  path → deny. An action not in allow or deny → quarantine (blocked, held), or,
  with `--approve` on a terminal, resolved by a basic allow/deny prompt where a
  refusal or no answer still denies. Unconfigured map → deny.
- **OBSERVE** records a policy deny as a would-deny and allows it through, for
  rollout. Integrity denials (self-protection, deny, path-unresolvable)
  stay hard in either posture.

## Reporting

Before first public release this section will carry a security contact and a
coordinated-disclosure policy. Until then, see `docs/HARDENING.md` for the known
open items; they are tracked in the open, not hidden.
