# Kernel test matrix

What has actually been compiled, loaded, verifier-checked, and behaviorally
proven, on which kernels. This is the evidence behind the public-tag gate in
`TESTPLAN.md`: **no public tag until the kernel layer is green across the
matrix.** Verifier-valid is necessary, not sufficient; the behavioral column is
the real gate.

Updated 2026-11-10.

## Kernels

| Role | OS | Kernel | clang | BPF-LSM | Objects | Loader load + attach | Behavioral |
|---|---|---|---|---|---|---|---|
| Compile host / run | Debian 13 (trixie) | `6.12.113+deb13-amd64` | 19.1.7 | on | built here | ✓ all progs attach | **22 pass, 0 skip** |
| CO-RE portability | Ubuntu (7.0) | `7.0.0-27-generic` | — (ran the Debian-built CO-RE objects) | on | from 6.12 | ✓ all progs attach | **22 pass, 0 skip** |

One build of the objects, compiled on 6.12, loaded and ran on both 6.12 and 7.0
via CO-RE — no per-kernel recompile. Both boxes were **running the production
interpose daemon at the same time**; the loader attached its programs alongside
and detached cleanly, with the daemon's pid and its own LSM program count
unchanged before and after and no program of ours left attached (nothing is
pinned). Zero disruption.

## What the matrix caught (why it exists)

The behavioral layer found three defects the verifier alone could not:

1. **Identity bitmask contract bug.** `ID_QUARANTINE` was `3` in the BPF enum but
   the Go side writes the bit `1<<2 = 4`; `4 & 3 == 0`, so the quarantine check
   never matched and every inode quarantine silently fell open. Fixed to proper
   bit flags (`common.bpf.h`).
2. **dev encoding mismatch.** Go's `stat` returns `st_dev` in `new_encode_dev`
   form; the BPF reads the raw kernel `i_sb->s_dev` (MKDEV form). They differ on
   block-backed filesystems, so inode keys would never match there. Fixed in
   `compile.StatResolver` (`kernelDev`).
3. **Kernel 7.0 verifier rejection.** Returning the threaded LSM ctx `ret`
   directly is an unbounded scalar at program exit; 7.0's stricter verifier
   rejects it (6.12 accepted it). Fixed to return a constant in-range deny
   (`lsm_ret`).

The first two were invisible on a verifier-only run; the third was invisible on
6.12. That is the whole argument for the matrix.

## Behavioral cases (both kernels)

| Test | Proves | Finding |
|---|---|---|
| `ExecQuarantineDeniedWatched` | watched exec of a quarantined inode is denied | A1 |
| `ExecQuarantineDeniedGlobally` | quarantine is global: even an unwatched exec is denied | A1 |
| `ExecTrustedInodeAllowed` | per-inode exec trust allows (per-kind trust) | H5 |
| `ExecUntrustedWatchedDeniedUnderEnforce` | fail-closed under ENFORCE, recorded under OBSERVE | posture |
| `FileOpenQuarantineDenied` | open of a quarantined inode denied (watched + global) | A1 |
| `WatchedWritePosture` | watched write denied (ENFORCE) / recorded (OBSERVE) | posture |
| `QuarantineMutationDenied/{hardlink,rename,truncate}` | quarantine can't be shed by aliasing the inode | H1 / A3 |
| `ConnectEgress` | watched connect to a denied host denied; allowed host allowed | egress |
| `EgressOnlyGated` | egress-only pid gated on connect AND sendmsg | H2 |
| `UDPSendmsgFullWatched` | UDP sendto to a denied host denied | H2 |
| `V4MappedNormalized` | `::ffff:` v4-mapped IPv6 normalized to the v4 deny | L2 |
| `NAT64FormDenied` | the `64:ff9b::/96` form of a v4 deny is auto-programmed and denied | A2 |
| `RawSocketDenied` | a watched agent can't open a raw socket | H4 |
| `ThreadExitKeepsWatch` | a non-leader thread exit does NOT unwatch the process | **C2** |
| `DoubleForkStaysWatched` | a reparented double-forked grandchild stays watched | **C3** |
| `WatchedCannotKillProtected` | a watched agent can't signal a protected pid | self-protect |
| `IOUringEgressDenied` | async `IORING_OP_CONNECT` to a denied host is denied (raw, liburing-free driver) | **A2** |
| `IOUringOpenQuarantineDenied` | async `IORING_OP_OPENAT` of a quarantined inode is denied | **A2 / H1** |
| `LongPathEnforced` | a quarantined payload under a >300-byte path denies on exec and on watched write | **C1** |
| `NetlinkRestricted` | watched `NETLINK_NETFILTER` (SOCK_DGRAM) denied; `NETLINK_ROUTE` allowed | **H4** net-side |
| `RtnetlinkRawAllowed` | rtnetlink `NETLINK_ROUTE` over `SOCK_RAW` allowed (ip/ss/getaddrinfo path); `NETLINK_NETFILTER` over `SOCK_RAW` still denied | **H4** net-side |

C1 (long-path `d_path` fail-closed) is now closed by `LongPathEnforced` (above):
exec of a quarantined inode buried under a >300-byte path and a watched write at
that depth both deny — the unresolvable-`bpf_d_path` branch fails closed.

The io_uring row is no longer a skip: a self-contained driver issues real
`IORING_OP_CONNECT` / `IORING_OP_OPENAT` SQEs (no liburing, so nothing is
installed on the live boxes) and reads `cqe.res == -EPERM`. A host with io_uring
disabled returns an INCONCLUSIVE skip, never a false pass.

## In detail — what each mechanism proves

Each case below names the attack, what the *old* code did (the regression the
test pins), what the hook does now, and the assertion that fails on the old
behavior and passes on the fix.

### The three criticals

**C1 — long path, `d_path` fail-closed.** `bpf_d_path()` writes the absolute
path into a fixed BPF stack buffer. When a file sits under a directory tree
whose absolute path is longer than that buffer (≥ ~300 bytes is enough), the
helper returns an error and no usable path. The old code read the path, and a
path it could not resolve matched no rule, so the action was **allowed** — a
bury-it-deep bypass for both quarantine and protected-subtree checks. The fix
treats an unresolvable path as a **deny** on the enforced paths (fail-closed,
`lsm_ret`). This is now proven *directly* by `LongPathEnforced`: it builds the
≥300-byte directory tree (repeated 49-char components), copies a payload in and
quarantines it, then asserts global exec of the quarantined inode and a watched
write at that depth are both DENIED — green on 6.12 + 7.0. The C1 gap is closed.

**C2 — thread exit keeps the watch.** The watched set is keyed by the thread
group id (`tgid`), the kernel's notion of "the process". A multi-threaded agent
that spawns a worker pthread and lets it exit fires the task-exit tracepoint
with the *thread's* pid, which is not the tgid. The old code deleted the watch
entry on any thread exit, so one worker thread finishing silently **unwatched
the whole process** — every subsequent action went unexamined. The fix removes
the watch only on group-leader exit (`pid == tgid`). `ThreadExitKeepsWatch`
registers the process, spawns a pthread, lets it exit, then performs a
denied-connect from the still-living process and asserts it is **DENIED**. On
the old code the connect is allowed.

**C3 — fork escape stays watched.** The watch must follow a watched root's
descendants across `fork()`, including the double-fork/daemonize trick: a child
forks a grandchild and exits, so the grandchild is reparented to pid 1 and loses
its link to the watched ancestor. The old code's watch did not follow the
reparented grandchild, so a watched agent could **escape by daemonizing** and
then act freely. The fix propagates the watch to children at fork/exec so
lineage, not live parentage, decides. `DoubleForkStaysWatched` double-forks from
a watched root and connects to a denied host from the reparented grandchild,
asserting **DENIED**; a 12-level nested `sh -c` chain to a payload exec is
likewise asserted gated. On the old code the reparented/deep child is unwatched
and allowed.

### Identity, not name

**Inode identity (A1).** Identity is the inode pair `struct file_id {dev; ino}`,
never the path. A binary quarantined by inode stays quarantined through every
name, hardlink, bind-mount or rename that reaches the same inode, and a
deleted/`memfd` binary (no path at all) is still identified. The dev half must
match the kernel's own encoding — the `kernelDev` fix (MKDEV vs `new_encode_dev`)
is what makes the key line up on block-backed filesystems. `ExecQuarantineDenied*`
proves exec of a quarantined inode is denied both for a watched process and
**globally** (quarantine is not scoped to the watch set); `FileOpenQuarantineDenied`
proves the same on the `file_open` path; `ExecTrustedInodeAllowed` proves trust
is *per-kind* (an exec-trusted inode is allowed to exec but is not thereby
open-trusted). The bitmask fix (`ID_TRUST_EXEC/OPEN/QUARANTINE` as `1<<0/1/2`)
is what makes those per-kind bits separable — the bug it replaced made
quarantine never match at all.

**Mutation / quarantine-alias (H1 / A3).** The corollary of inode identity: you
cannot shed a quarantine or escape a protection by **re-keying the path**.
`QuarantineMutationDenied/hardlink` hardlinks a quarantined file to a fresh name
and reads it — DENIED, because the new name resolves to the same inode.
`.../rename` renames a protected file and `.../truncate` truncates one — both
DENIED. Truncate matters specially: on the old code `truncate()` never hit a
file hook at all, so a protected file could be emptied without ever consulting
the enforcer; the fix covers the truncate path. The whole class proves that
mutation of the *name* leaves the enforced identity unchanged.

### Network egress

**Egress (H2).** An egress key is `{family, port, addr[16]}`, and the watch has
two tiers: full (value `1`) and egress-only (value `2`). A denied host must be
denied on **both** the `connect()` path and the sendmsg/`sendto()` path. The old
code examined egress-only pids only on connect, so an agent could **skip connect
and go straight to `sendto()`** (UDP, or TCP with `MSG_FASTOPEN`) to a denied
host unexamined. The fix hooks `socket_sendmsg` as well. `ConnectEgress` proves
a watched connect to the denied host is denied while the allowed host stays
allowed; `EgressOnlyGated` proves an egress-only pid is gated on connect *and*
sendmsg; `UDPSendmsgFullWatched` proves the UDP `sendto` deny.

**NAT64 and v4-mapped (A2 / L2).** A v4 deny rule has to hold even when the agent
reaches the host through its IPv6 forms. Two forms matter. The NAT64 well-known
prefix `64:ff9b::/96` wraps a v4 address inside a v6 address, so an agent on a
host with a NAT64 gateway could reach a denied v4 host by its v6 form; the loader
**auto-programs** the `64:ff9b::` form of every v4 deny, and `NAT64FormDenied`
asserts that v6 form is denied. The `::ffff:` v4-mapped form is the other: the
hook **normalizes** a v4-mapped IPv6 address back to its v4 value before matching,
so one v4 rule covers it, and `V4MappedNormalized` asserts that. Together they
close the "same host, different address family" gap around a v4-only policy.

## Not yet covered (honest gaps)

- **io_uring behavioral** — **now covered**: `IOUringEgressDenied` and
  `IOUringOpenQuarantineDenied` drive real `IORING_OP_CONNECT` / `IORING_OP_OPENAT`
  SQEs and assert the deny on both kernels. Remaining: `IORING_OP_UNLINKAT` /
  `RENAMEAT` not yet each individually driven.
- **Persistence / pinning (H3)** — the loader deliberately does not pin (clean
  teardown); the "enforcement survives daemon death" test needs the pinned-link
  mode, which is a platform concern.
- **Unprivileged userns shadowing (H4, ns-side)** — the netlink half is covered
  (`NetlinkRestricted`); the `userns_create`/`path_chroot`/`sb_mount` hooks and a
  box with unpriv userns on are still pending (Tranche 2).
- **rtnetlink `SOCK_RAW` scope (H4)** — resolved: the raw-socket deny is now scoped
  to the IP families, so rtnetlink over `SOCK_RAW` is allowed (`RtnetlinkRawAllowed`)
  while raw IP stays denied (`RawSocketDenied`). No longer a gap.
- **exec-soft / `ld-linux` interposer (H5 variant)** — not yet written.
- **Wider kernel spread** — 6.1 and 6.6 LTS not yet in the matrix; 6.12 and 7.0
  are the two points proven so far.

## Reproduce

```
make bpf                   # build the CO-RE objects (clang + bpftool)
sudo make test-integration # load, attach, run the behavioral layer
```

The objects are CO-RE, so a build on one BPF-LSM kernel loads on others; the
test binary is pure Go (CGO off) and compiles the C helper at run time.
