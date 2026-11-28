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

- **Read confidentiality is opt-in, off by default.** Coercive-lite governs what
  an agent can *change* and *reach*; ordinary reads are not gated, and a `file`
  deny write-protects a file without hiding its contents. To keep a watched agent
  out of a secret's contents, mark the rule `confidential`: that seals the inode
  read-denied, so a watched process cannot open, be handed, map, or read it
  (through a fresh open or an fd that predates the seal), while the daemon and
  operator keep their own access. An `exec` deny blocks a binary's open entirely.
  Reads of everything not sealed are not gated.
- **Policy integrity.** The core loads a plain local policy file and trusts it; it
  does not sign or verify it. The watched agent cannot choose or edit the policy,
  but protecting it from the machine's own operator - an org-signed roster an
  individual root cannot weaken - is a platform concern, wired behind the
  `PolicySource` seam.
- **A hostile root.** Root on the host can unload kernel programs and edit maps.
  The core *raises the cost* and protects itself from the processes it watches,
  but does not claim to stop a determined root. This is the same honest limit every BPF-LSM tool has.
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
  rollout. Integrity denials stay hard in either posture: self-protection, an
  inode deny (exec/file), an unresolvable path, and the link-local / cloud-
  metadata egress floor are enforced even in OBSERVE. A written egress policy
  deny (an explicit allow/deny of a host, CIDR, or address) is a policy deny:
  OBSERVE records it and allows it through, like any policy deny.

## Reporting

Please report a suspected vulnerability privately, through GitHub's "Report a
vulnerability" button under this repository's Security tab, and not in a public
issue. Say what you observed, on which kernel and version, and how to reproduce
it. You will get an acknowledgement, and a fix or a stated position before any
public discussion.

The known limits are in [HARDENING.md](HARDENING.md).
