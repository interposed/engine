# Host hardening

The enforcer attaches in the kernel, so the kernel's own local-root boundary is
the floor underneath it. A recent-CVE review (2026-08 to 2026-11) is blunt about
that boundary: this window produced multiple default-config, public-exploit
local-to-root escalations that hit the 6.1 to 6.12 kernel range (an AF_ALG
page-cache overwrite that needs no namespaces; an nf_tables use-after-free
reached through unprivileged user namespaces; io_uring chains). Once an attacker
is root they can unload the enforcer's programs, remount bpffs, or kill the
daemon.

So the design assumption is **assume root can be reached**, not "root cannot
happen." Enforcement is a strong, auditable boundary against a non-root agent,
and a cost-raiser against root, not a guarantee against it. Two consequences:

1. Ship audit off-box, tamper-evident, so a root compromise is detectable after
   the fact (a platform `AuditSink` concern, not the open default).
2. Watch for the enforcer's own programs being detached and for boot-parameter
   tampering; treat a missing hook as an alarm.

## Recommended host configuration

These take most of the recent CVE surface off the table for a box running the
enforcer. They are host policy, applied by the operator or the platform, not by
the open core.

- **`kernel.unprivileged_bpf_disabled=1`** — removes local reachability of the
  verifier-bug cluster (a verifier bug that yields out-of-bounds or corruption
  defeats any LSM enforcer, but the gate is who may load BPF).
- **`kernel.io_uring_disabled=2`** where io_uring is not needed — closes the
  seccomp/audit-bypass surface and the fuse-uring / zerocopy-refcount chains.
  Where io_uring IS needed, the core hooks its LSM command surface (see below).
- **Restrict unprivileged user namespaces** (`kernel.unprivileged_userns_clone=0`,
  or `user.max_user_namespaces=0`, or the AppArmor userns restriction) — cuts the
  nf_tables-to-root route, the most common LPE path this year.
- **Blacklist rarely-needed, high-surface modules**: `rds`, `ksmbd`, and the
  usual `n_hdlc` / `sctp` / `rxrpc` set, unless a workload needs them.
- **Mount bpffs non-world-accessible** and keep the enforcer's `bpf_link` fds
  held by the daemon, never pinned to a world-reachable path. A pinned BPF object
  historically gets `o+rw`, so a world-reachable pin is a detach hazard. The
  kernel also shipped a "detach a BPF program without the expected capability"
  bug this year for tcx/netkit, so the detach-authorization surface is fallible;
  do not rely on it alone.

## Why the core hooks io_uring

io_uring submits operations without syscalls, so it bypasses seccomp syscall
filters and syscall auditing. It does **not** bypass LSM: io_uring network and
file ops re-enter the same LSM hooks the core already attaches (socket_connect,
file_open, bprm_check). The one gap is the io_uring command and credential
surface, which has its own LSM hooks. The core attaches `uring_cmd`,
`uring_override_creds`, and `uring_sqpoll` (`bpf/iouring.bpf.c`) so that "io_uring
does not bypass the gate" is true by construction, not by assumption. This is a
real distinction from syscall-filter tools, and it holds only because those
hooks are attached.

## BPF-LSM own-subsystem notes

A compiled-in but not-enabled BPF LSM has misbehaved in this window (an inode
security-blob offset bug), so verify BPF-LSM is actually enabled at boot
(`lsm=...,bpf`, confirmed via `/sys/kernel/security/lsm`) rather than assuming a
`CONFIG_BPF_LSM=y` kernel has it on. The posture probe reports this honestly;
without BPF-LSM, only the network (cgroup) path can enforce.

> This file is operational guidance, not a vendor advisory. CVE identifiers are
> deliberately omitted here; track kernel.org stable and your distro backports
> for the current fixed versions, and prioritize the default-config local-root
> escalations first.
