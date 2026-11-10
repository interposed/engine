# Morning report — overnight on `core` + `interposed`

> **Since this report:** `interposed run <policy> -- <cmd>` landed (load a policy,
> attach the floor, watch a tree, stream audit); the policy actions are now
> **allow / deny / quarantine** (quarantine = the held, fail-closed state for the
> unknown; resolution is a separate layer); and the "trust" vocabulary was renamed
> to "allow" across Go and BPF (`verdict_by_id`, `ID_ALLOW_EXEC/OPEN`). Still
> local, nothing pushed.

Built autonomously overnight. All work is **local, nothing pushed**. The legacy
daemon and operator were **not touched** (read only). aauth-go was **not
touched**. human-gate got one small local, uncommitted adapter (below).

## Headlines (updated — loader built, kernel layer green)

1. **Proven, not just compiled.** **22 behavioral cases pass on 6.12 and 7.0,
   no skips.** The three criticals (C1/C2/C3), inode identity, mutation/deny-
   alias, egress, NAT64, raw-socket, self-protection, the **io_uring async surface**
   (`IORING_OP_CONNECT` / `IORING_OP_OPENAT` both denied), the **C1 long-path**
   fail-closed (dedicated >300-byte case), and the **H4 netlink** restriction
   (`NETLINK_NETFILTER` denied, `NETLINK_ROUTE` allowed) are now **behaviorally
   denied on a live kernel**, not just verifier-valid. The loader (`loader/`,
   cilium/ebpf) loads the five objects, shares the common maps, attaches every
   hook, and reads events - and `Close()` fully reverses the attach (nothing
   pinned). One CO-RE build runs on both kernels (Debian 6.12 / Ubuntu 7.0),
   alongside the live interpose daemon with zero disruption. The io_uring driver
   is raw (no liburing), so nothing is installed on the live boxes. Full results
   and the per-mechanism detail: `docs/TESTMATRIX.md`.
2. **The matrix earned its keep** — it caught three real defects the verifier
   could not (a deny bitmask contract bug, a dev-encoding mismatch, and a
   kernel-7.0 verifier rejection that 6.12 masked). All fixed and re-proven green.
3. **Decisions applied:** repo name `core`; license split committed —
   `LICENSE` (Apache-2.0, Go) + `bpf/LICENSE` (GPL-2.0, BPF). The internal
   `docs/DECISIONS.md` is now **out of git** (gitignored), as you asked.
4. **The gate still holds:** no public tag until the kernel layer is green across
   the *full* 6.1+ matrix. Two kernels are proven; 6.1/6.6 LTS remain, plus the
   remaining open items (H3 persistence, H4 userns/chroot ns-side, H5 exec-soft).
   The `SOCK_RAW` netlink scope finding is now fixed (raw deny scoped to the IP
   families; rtnetlink `SOCK_RAW` allowed, raw IP still denied; objects rebuilt on
   the 6.12/clang-19 host and re-proven green on both kernels). Nothing is pushed.
5. `interposed` (`core-stack/`, remote `interposed/interposed`) composes core +
   aauth-go + human-gate; every competitor/product name stays scrubbed.

## Verified on a live kernel (Debian trixie, 6.12.107, clang 19)

Compiled every BPF program and loaded each with `bpftool prog loadall` — all pass
the verifier. Fixes found during verification (now in the source):
- `bpf_d_path` needs a **trusted** pointer: pass `&file->f_path` directly, and in
  exec use the direct trusted `bprm->file`, not `BPF_CORE_READ` (which yields a
  scalar). This was the real subtlety.
- `FMODE_WRITE` is an fs.h macro (not in BTF) → defined it; `path_chown` uid/gid
  read as `__u32` (kuid_t struct breaks the ctx cast); net needs `bpf_endian.h`.

Note: both the Debian and Ubuntu boxes are **running the live interpose daemon**,
so I only *loaded* programs (runs the verifier) and never attached them — no
enforcement experiments on a box running the real daemon, no disruption. Fedora
(37.27.94.37) rejected the key I have; I left it alone. Behavioral attach-tests
need a clean box (or a maintenance window on the test box) — see TESTPLAN.md.

## io_uring (from the CVE review)

Added `bpf/iouring.bpf.c` — `uring_cmd` / `uring_override_creds` / `uring_sqpoll`,
verifier-checked. io_uring bypasses seccomp and syscall auditing but **not** LSM,
*provided* you hook its command surface. Now we do. This is a real differentiator
and it's grounded in the recent-CVE landscape, not asserted.

## Recent-CVE review → `docs/HOST-HARDENING.md`

A 3-month kernel-CVE sweep. Bottom line: multiple default-config local-root
escalations hit the 6.1–6.12 range this year (AF_ALG page-cache overwrite, an
nf_tables UAF via unprivileged userns, io_uring chains). **Design assumption:
assume root can be reached; the enforcer is a strong boundary against a non-root
agent and a cost-raiser against root, not a guarantee.** The doc has the concrete
host config (disable unprivileged BPF, cap io_uring, restrict userns, blacklist
rds/ksmbd, mount bpffs non-world-accessible, hold link fds in the daemon). No CVE
numbers are quoted in the repo (NVD was unreliable; track distro backports).

## `core` — what's in it (all `go build/vet/test` green on darwin)

- `enforcer/` contract + `FileID{dev,ino}`; `seam/` the four interfaces;
  `compose/` core/duo/trio/quattro; `policy/` YAML + decision logic; `compile/`
  policy→kernel-map bridge; `bpf/` the verifier-passing programs.
- **`cmd/interposed`** — the CLI, pure commands, no TUI: `version`,
  `policy validate|show|compile`. Smoke-tested.
- Enforce vs observe is in the core already (the `enforcement_mode` map + policy
  posture), as you asked.

## `interposed` (`core-stack/`, remote `interposed/interposed`) — green skeleton

- Composes `compose.Trio(core enforcer, file policy, OCSF sink, aauth identity,
  human-gate consent)`. `interposed status --policy <f>` prints the wired trio.
- `adapters/` satisfy core's seams now, with marked wiring points for the real
  aauth-go verification and human-gate ceremony (`WIRING.md`). Fail-closed by
  default.
- This is the "continue buildup from here" repo; the legacy daemon is archived
  once parity lands here.

## human-gate — one local, **uncommitted** touch

Added `coregate/coregate.go` (in the local `nono-biogate` checkout, module
`github.com/interposed/human-gate`): a `humangate.Approver` → `seam.ApprovalGate`
shim, fail-closed on refusal/timeout. Builds green. I also added a `replace
=> ../core` to its `go.mod`. **Left uncommitted** — you own that existing repo's
git; review and commit if you want it. Nothing pushed.

## Next steps

1. ~~Loader in core~~ **DONE** — `loader/` loads, shares maps, attaches, pumps
   events; `enforce` vs `observe` both exercised.
2. ~~Behavioral attach-tests~~ **DONE on 6.12 + 7.0** — 19 cases green
   (`docs/TESTMATRIX.md`). Remaining before a public tag: **widen the kernel
   matrix** (6.1 / 6.6 LTS), add the **io_uring behavioral driver** (liburing),
   and the userns/persistence cases.
3. **Finish aauth-go + human-gate wiring** in `interposed` (WIRING.md).
4. **Public tag** — only after the full matrix is green. The gate holds.

Commits: `git -C core log --oneline`, `git -C core-stack log --oneline`. All local.
