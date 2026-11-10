# bpf/ — the kernel enforcer (hardened reference)

> **Status: compiles + passes the kernel verifier on Linux 6.12** (Debian
> trixie, clang 19, every program loaded with `bpftool prog loadall`). These
> files are the modular structure for the enforcer, extracted from the daemon's
> single `lsm.c` and **hardened** against the red-team findings in
> `../docs/HARDENING.md`. What remains before it is load-bearing: **behavioral
> attach-tests** (the regressions in `../docs/TESTPLAN.md` that prove each
> fix denies the exploit on a live kernel) and the multi-kernel matrix. Treat it
> as verifier-valid, reviewed source, not yet a fully behavior-tested binary.

## Why it is split

The original enforcer (`lsm.c`) is one ~2,000-line file. That is hard to review and hard to
test a change in isolation. The core splits the same programs by domain, sharing
maps and helpers through one header:

| File | Hooks | Closes (HARDENING.md) |
|---|---|---|
| `common.bpf.h` | maps, the `file_id` (dev+ino) key, shared helpers, the fail-closed `d_path` reader | A1 data model, C1 |
| `exec.bpf.c` | `bprm_check_security` | C1, H5, A1 (exec on inode) |
| `file.bpf.c` | `file_open` + `path_unlink/rename/link/symlink/truncate/chmod/chown` | H1 (A3 mutation hooks), A1 (file on inode) |
| `net.bpf.c` | `socket_connect`, `socket_create`, `socket_sendmsg` | H2, H4 (netlink), M1 |
| `guard.bpf.c` | `bpf`, `task_kill`, `ptrace_access_check`, `sched_process_fork`, `sched_process_exit` | C2, C3, H3 |
| `iouring.bpf.c` | `uring_cmd`, `uring_override_creds`, `uring_sqpoll` | io_uring command/cred surface (so io_uring does not bypass the gate) |

## Build (on Linux, later — not run here)

```
clang -O2 -g -target bpf -D__TARGET_ARCH_x86 \
  -I. -c exec.bpf.c -o exec.bpf.o   # etc. per file, or one TU that #includes them
```

The real extraction (B2) reconciles these map definitions with the Go loader's
`bpf2go` layout in `pkg/enforcer/linux`. Until then the map shapes here are the
intended ones, not the generated ones.

## Map-shape note (A1)

Identity maps are keyed on `struct file_id { __u64 dev; __u64 ino; }` instead of
a path hash, so a bind-mount, rename, hardlink, or symlink swap cannot re-point an
allowed entry at a different file. The resolved path is kept only for the audit
label. The path-hash maps remain for the few cases with no stable on-disk
identity (and those default to deny for exec, per A1).
