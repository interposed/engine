# Hardening ledger

> Status: **open items block first public release.** This ledger is the gate.
> The enforcer is extracted from the interpose daemon; before the core goes
> public it must sit at or above the bar of a high assurance bar, with tested bypass coverage rather than asserted. A red-team pass over the source
> being extracted found three critical gaps in the core hook logic plus several
> highs. Every item below names the finding, the fix, and the regression test
> that must pass before the item is closed. No item is "done" until its test is
> green **on a real kernel** (this repo's Go logic tests run anywhere; the BPF
> items need the kernel VM matrix, see TESTPLAN.md).

Legend: ☐ open · ◐ fix drafted in source, needs Linux verify + test · ☑ closed with a passing kernel test.

**Verification log (2026-11-10):** all BPF programs (exec, file, net, guard,
iouring) now **compile and pass the kernel verifier on Linux 6.12** (Debian
trixie, clang 19, loaded with `bpftool prog loadall`). So the C1/C2/C3 fixes and
the A1/A3 hooks are kernel-valid source, not just drafts. What is still ☐/◐ below
is the **behavioral** proof — attaching the programs and showing each exploit is
actually denied on a live kernel (TESTPLAN.md). Verifier-valid is necessary, not
sufficient; the gate remains the behavioral regressions.

**Behavioral log (2026-11-10):** the loader (`loader/`, cilium/ebpf) attaches
every program on a live kernel and the behavioral suite is **green on 6.12
(Debian 6.12.113) and 7.0 (Ubuntu 7.0.0-27)** — **22 cases, no skips**. **C1, C2,
C3, H1, H2 and L2 are now closed (☑)** with passing kernel tests. **C1** closed
outright by a dedicated ≥300-byte case (exec + watched write at depth both deny).
The **io_uring** async surface is now behaviorally driven, not skipped:
`IORING_OP_CONNECT` to a denied host and `IORING_OP_OPENAT` of a quarantined inode
both deny on both kernels (A2). The **H4 net-side** (netlink) is proven — the
nf_tables `NETLINK_NETFILTER` LPE surface is denied while `NETLINK_ROUTE` stays
usable — but **H4 overall stays ☐** until the userns/chroot ns-side hooks land,
and **H3, H5** remain open behavioral gaps (H5 needs new hooks). The behavioral
layer caught three real defects the verifier could not — an identity bitmask bug,
a dev-encoding mismatch, and a 7.0-only verifier rejection — and one scope finding
now **fixed**: the `SOCK_RAW` deny in `socket_create` was blanket and preceded the
netlink allowlist, denying rtnetlink over `SOCK_RAW` (the `ip`/`ss`/getaddrinfo
path); it is now scoped to the IP families, so raw IP stays denied while rtnetlink
`SOCK_RAW` is decided by the protocol allowlist (`TestRtnetlinkRawAllowed`, green
on both kernels). Full matrix + per-mechanism detail: `docs/TESTMATRIX.md`.

Severity is the red-team's. "Verify" = the exploit's own regression test, written to fail on the old behavior and pass on the fix.

---

## Critical — a non-root watched agent bypasses the core gate

### C1 ☑ `bpf_d_path` error treated as allow (long-path bypass)
> Closed with a dedicated kernel case (`TestLongPathEnforced`, green on 6.12 + 7.0): a quarantined payload buried under a >300-byte path is denied both on global exec and on a watched write at depth. The unresolvable-`bpf_d_path` branch now fails closed.
- **Finding:** in `file_open` and `bprm_check`, a `bpf_d_path` error (returned for any path ≥ 256 bytes, which fails `-ENAMETOOLONG`) returns 0 = allow. The "truncation deny" code never runs. A watched agent builds a ≥ 300-byte directory, drops or hardlinks a payload there, and execs/writes it ungated — quarantine included. Total bypass of exec, file, and quarantine for the watched tree.
- **Source:** interpose `lsm.c:860-863` (file), `:969-970` (bprm).
- **Fix:** treat `bpf_d_path` error as a **hard deny** (not observe-able), and in `bprm_check` place the deny **before** the watched-pid check so an unresolvable path denies regardless of parent. See `bpf/exec.bpf.c`, `bpf/file.bpf.c`.
- **Verify:** open and exec a 300-byte path; both must deny. `TESTPLAN.md#long-path` — green on both kernels.

### C2 ☑ thread exit unwatches the whole process
- **Finding:** `sched_process_exit` deletes `tgid` from the watch maps on **any** thread exit; it never checks `task->pid == task->tgid`. Every multithreaded agent (node, python) unwatches itself; an agent can also force it by spawning and exiting a thread.
- **Source:** interpose `lsm.c:1313-1324`.
- **Fix:** read `BPF_CORE_READ(task, pid)` and return early unless it equals `tgid` (leader exit only). See `bpf/guard.bpf.c` (`sched_process_exit`).
- **Verify:** watch a process, spawn+exit a thread, assert still watched. `TESTPLAN.md#thread-exit`.

### C3 ☑ watch membership is a bounded parent walk, no fork propagation
- **Finding:** watch is a `real_parent` walk capped at 8 levels; only the registered root is in the map; nothing propagates the watch on fork. A double-fork (orphan reparented to pid 1) or 9+ nested shells escapes the walk, and every hook returns allow. The escaped child shares the agent's uid, so with `stop_protect` off (the default) it can even signal the daemon.
- **Source:** interpose `lsm.c:478-562`.
- **Fix:** add a `tp_btf/sched_process_fork` program that copies the parent's membership (watched / lite / egress) to the child, backed by task-local storage so it survives reparenting; keep the ancestor walk only as a backstop. This is new code, not a tweak — see `bpf/guard.bpf.c` (`sched_process_fork`) and TESTPLAN.
- **Verify:** double-fork then connect/exec from the orphan, assert gated; nest 12 shells, assert gated. `TESTPLAN.md#fork-escape`.

---

## High

### H1 ☑ no mutation hooks → quarantine path-aliasable, file.delete/write unenforced (A3 + A1)
> Closed for the filesystem paths (hardlink / rename / truncate green on both kernels). The **io_uring surface** is now behaviorally driven, not just attached: `TestIOUringOpenQuarantineDenied` (`IORING_OP_OPENAT` of a quarantined inode) and `TestIOUringEgressDenied` (`IORING_OP_CONNECT` to a denied host) both deny on 6.12 + 7.0, via a raw, liburing-free driver (A2). Remaining io_uring file ops (`IORING_OP_UNLINKAT`/`RENAMEAT`) ride the same `file->f_inode` keying but are not yet each individually driven.
- **Finding:** the only file hook is `lsm/file_open`. `truncate`, `unlink`, `rename`, `link`, `symlink`, `chmod`, `chown`, and the io_uring equivalents never reach it. A hardlink or rename gives a quarantined file a new name that hashes differently, and lite-mode reads are ungated, so the quarantine is defeated. "file.delete"/"file.write" policy kinds are not actually enforced.
- **Fix:** add `lsm/path_unlink`, `path_rename`, `path_link`, `path_symlink`, `path_truncate`, `path_chmod`, `path_chown` (A3), each keyed like `file_open`; and key quarantine + file identity on `(s_dev, i_ino)` read from `file->f_inode`, not only the path (A1). Deny link/rename onto or from a quarantined inode. See `bpf/file.bpf.c`.
- **Verify:** hardlink then read a quarantined file → deny; rename a protected file → deny; truncate a protected file → deny. `TESTPLAN.md#mutation`.

### H2 ☑ `socket_sendmsg` skips egress-only pids and the infra floor
- **Finding:** `gate_msg_dest` runs only for fully-watched pids via `find_watched_ancestor_any`; it never walks `egress_watch`, and it omits the infra floor, the deny map, and per-handle folding that `socket_connect` applies. An egress-only cell does `sendto()`/`sendto(MSG_FASTOPEN)` to the metadata IP or any denied host and is not examined.
- **Source:** interpose `lsm.c:1512-1555`, `1620-1622`.
- **Fix:** factor one decision function and call it from both `connect` and `sendmsg`; walk `egress_watch` in `sendmsg`. See `bpf/net.bpf.c`.
- **Verify:** from an egress-only pid, `sendto` UDP to a denied host and `sendto(MSG_FASTOPEN)` to one → both deny. `TESTPLAN.md#sendmsg-egress`.

### H3 ☐ daemon death is total fail-open; root-proof mode is thin
- **Finding:** LSM links and maps are not pinned, so any daemon exit/crash/upgrade detaches everything and loses all watch/trust/quarantine state with no re-adopt. Root-proof mode gates only two bpf() commands; `BPF_MAP_UPDATE_ELEM` on `enforcement_mode`/`daemon_unlock`/`trust_paths` and `BPF_LINK_UPDATE` remain open to root. `task_kill` protects only the daemon tgid, not the run-wrapper/helpers.
- **Fix:** pin links + maps in bpffs; add `lsm/bpf` gating for map-update and link-update on our own objects by map id; protect wrapper/helper pids; `OOMScoreAdjust=-1000` in the unit; default `stop_protect` on with a documented unlock. Partly new design — track in TESTPLAN.
- **Verify:** kill -9 the daemon, assert pinned programs still deny a watched agent; as root attempt `LINK_UPDATE` on a core link in root-proof mode → deny. `TESTPLAN.md#persistence`.

### H4 ◐ net-side closed (netlink); userns/chroot ns-side still open
> **Net-side proven** on 6.12 + 7.0: `socket_create` restricts `AF_NETLINK` to `NETLINK_ROUTE` + `NETLINK_KOBJECT_UEVENT`, so `NETLINK_NETFILTER` (the nf_tables LPE surface) denies while route stays usable — over **both** `SOCK_DGRAM` and `SOCK_RAW` (`TestNetlinkRestricted` + `TestRtnetlinkRawAllowed`). The raw-socket deny is scoped to the IP families (`AF_INET`/`AF_INET6`), so raw IP stays denied (`TestRawSocketDenied`) while rtnetlink over `SOCK_RAW` — the path `ip`/`ss` and glibc `getaddrinfo` take — is allowed and decided by the protocol allowlist. **ns-side still ☐**: no `userns_create` / `path_chroot` / `sb_mount` / `sb_pivotroot` hook yet — that half keeps H4 from closing outright (Tranche 2).
- **Finding:** where unprivileged user namespaces are enabled, `unshare(CLONE_NEWUSER)` + `chroot()` spoofs trusted paths (a jail's `usr/bin/x` resolves as `/usr/bin/x`); the mount-ns check does not detect a chroot. (Netlink half addressed above.)
- **Fix:** deny `lsm/userns_create`, `path_chroot`, `sb_pivotroot`, `sb_mount` for watched pids (ns-side, pending); netlink restriction landed in `socket_create` with the raw deny scoped to the IP families. See `bpf/net.bpf.c`, `bpf/guard.bpf.c`.
- **Verify:** `unshare -r` + chroot exec of a jailed payload → gated (pending); `socket(AF_NETLINK, {SOCK_DGRAM,SOCK_RAW}, NETLINK_NETFILTER)` → deny ✔, `NETLINK_ROUTE` → allow ✔, `socket(AF_INET, SOCK_RAW, …)` → deny ✔. `TESTPLAN.md#userns`.

### H5 ☐ exec gate is soft; trust is kind-agnostic
- **Finding:** anything under `/usr/bin`, `/bin`, etc. is exec-trusted, so interpreters (`python`, `bash`) and `ld-linux … payload` always run; there is no `mmap_file`/`mprotect` hook, so read-then-`mmap(PROT_EXEC)` loads code. `trust_paths` is checked before the kind, so an exec-trusted path that the agent can also write is replaceable.
- **Fix:** per-kind trust sets (exec/open/connect separated); bind exec approvals to `(dev, ino, mtime)` or a content hash (A1); optional `mmap_file` applying exec policy to `PROT_EXEC`. Document plainly that enforcement rests on effects (connect/write), not exec alone.
- **Verify:** `ld-linux.so <payload>` under lite mode → payload gated on its effects; replace an exec-trusted writable path → new inode denied. `TESTPLAN.md#exec-soft`.

---

## Medium / Low (disclose or fix before release)

- **M1 ◐ AF_UNIX dgram `sendto` bypass** — `gate_msg_dest` returns 0 for non-INET families; an unconnected `AF_UNIX` datagram to `/run/systemd/notify` or `/dev/log` skips the connect gate. Add the dgram gate. (`bpf/net.bpf.c`)
- **M2 ☐ no `socket_bind`/`listen`/`accept`** — an agent can open an inbound listener and exfiltrate to a connecting party. Add the hooks.
- **M3 ☐ SNI deny gate evadable** — first-packet only, 24-extension cap, no lowercasing, LRU evictable, silent attach failure. Treat as best-effort observability, make attach failure loud, make deny entries non-evictable, document the segmentation bypass.
- **M4 ◐ event ringbuf floodable** — a deny loop fills the 256 KiB ring and the log. Add a per-pid token bucket in BPF; aggregate in userspace.
- **L1 ◐ fail-open early returns** — `lsm.c:1116` (unreadable sockaddr), `hash_buf` key-unset, and the AF_UNIX autobind returns should be explicit denies, not 0. Cosmetic in practice, wrong on a security path.
- **L2 ☑ v4-mapped IPv6 floor bypass** — `::ffff:169.254.169.254` normalized to AF_INET in the hook before matching; `V4MappedNormalized` green on both kernels.

---

## Fold-in from the stack security remediation plan

The core must not re-import the stack's known issues. Two patterns from `security-audit/REMEDIATION-PLAN.md` touch this surface directly:

- **P2 (tomb-blind revocation reads → reaches the kernel enforcer).** A revoked admin's rules kept being pushed into BPF-LSM. In the core this is a **PolicySource contract**: the core applies exactly what the source returns and caches nothing past a `Changed()` signal, so freshness/revocation is the source's duty. Documented on `seam.PolicySource`. The platform's signed-roster source is where `ActiveRules(now)` lives; the open default is static by design.
- **P4 (unsigned update channel).** The core ships signed releases (cosign/Fulcio verify-before-swap, SLSA provenance, SBOM) from day one — A4. No same-channel-sha-only path.

---

## Over-claims to correct before any public prose

The red-team flagged language in the original enforcer source that the public README must not inherit: "truncation closed" (it fails open), "quarantine catches respawns" (hardlink/rename/copy/long-path defeat it), "file.delete/file.write enforced" (no hook), "root-proof mode" (thin), "mandatory infra floor no allow-list can punch through" (connect only). The core's docs state the real posture: coercive-lite is **write + egress governance, not read confidentiality** (except quarantined paths), and enforcement rests on effects.

---

## Claim → evidence (A4 seed)

| Claim the README will make | Test that proves it |
|---|---|
| Exec decides on inode identity, denies unlinked binaries | `policy.TestDecideExecInodeWins`, `TestDecideExecUnlinkedDenied` (green) + `TESTPLAN#long-path`, `#exec-soft` (kernel) |
| Egress denies before it allows; metadata floor holds | `policy.TestDecideEgressDenyBeforeAllow`, `TestEgressMetadataDeny` (green) + `TESTPLAN#sendmsg-egress` (kernel) |
| Default is fail-closed | `policy.TestNormalizeNeverAllows`, `compose.TestCoreIsFailClosed` (green) |
| Quarantine survives rename/hardlink | `QuarantineMutationDenied/{hardlink,rename,truncate}` (kernel green, 6.12+7.0) |
| Watch survives thread exit and double-fork | `ThreadExitKeepsWatch`, `DoubleForkStaysWatched` (kernel green, 6.12+7.0) |
| Egress-only pid gated on sendmsg; v4-mapped + NAT64 denied | `EgressOnlyGated`, `V4MappedNormalized`, `NAT64FormDenied` (kernel green) |
| Shipped profiles are valid | `policy.TestShippedProfilesValid` (green) |

Green = logic test verified on the authoring machine. "Kernel green" = behavioral
regression passing on the live-kernel matrix (6.12 + 7.0); see `docs/TESTMATRIX.md`.
