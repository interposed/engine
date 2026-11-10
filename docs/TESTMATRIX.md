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
| Compile host | Debian 13 (trixie) | `6.12.107+deb13-cloud-amd64` | 19.1.7 | on | built here | ✓ all progs attach | **19 pass, 1 skip** |
| CO-RE portability | Ubuntu 26.04 LTS | `7.0.0-27-generic` | — (ran the Debian-built CO-RE objects) | on | from 6.12 | ✓ all progs attach | **19 pass, 1 skip** |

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
| `IOUringCommandSurface` | *skipped* — hooks verifier-checked + attached; behavioral driver (liburing) pending | A2 |

C1 (long-path `d_path` fail-closed) is exercised indirectly by the quarantine
and write paths, which deny on an unresolvable path; a dedicated ≥300-byte-path
case is still to add.

## Not yet covered (honest gaps)

- **io_uring behavioral** — hooks attach and pass the verifier on both kernels;
  a liburing driver to submit `IORING_OP_*` and assert the deny is pending.
- **Persistence / pinning (H3)** — the loader deliberately does not pin (clean
  teardown); the "enforcement survives daemon death" test needs the pinned-link
  mode, which is a platform concern.
- **Unprivileged userns shadowing (H4)** — needs a box with unpriv userns on.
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
