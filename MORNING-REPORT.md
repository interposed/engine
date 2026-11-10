# Morning report — overnight on `core`

Built autonomously overnight. Everything is **local, nothing pushed**. The
interpose daemon, the operator, and aauth-go were **not touched** (read only).
Two things you need before anything else:

1. **Do not open-source yet.** A red-team pass over the enforcer being extracted
   found **three critical bypasses in the core hook logic** (a non-root agent can
   shed enforcement cheaply). They are fixed in the new `bpf/` source but
   **unverified** — I could not compile or load BPF on the Mac. The gate is in
   `docs/HARDENING.md`: no public tag until the kernel regression tests pass on a
   Linux VM.
2. **Two decisions need you** (`docs/DECISIONS.md`): the license split (proposed:
   BPF = GPL-2.0, Go = Apache-2.0) and the repo name (`core` vs `interpose-core`).

## What got built (verified on this Mac)

The pluggable spine, fully `go build` / `go vet` / `go test` green (GOWORK=off):

- **`enforcer/`** — the portable contract: `Event`/`Decision`/`PreAuth`, a
  `FileID{Dev,Ino}` on every event (the A1 identity), the `Enforcer` interface
  (stable subset), and a `Noop` backend for tests.
- **`seam/`** — the four interfaces: `PolicySource`, `AuditSink`,
  `IdentityResolver`, `ApprovalGate` (+ optional `Memory`). `seam/defaults` has
  dependency-free impls (file policy, OCSF sink, anonymous identity, fail-closed
  `AutoDeny`).
- **`compose/`** — `core` / `duo` / `trio` / `quattro` as composition states.
  Duo = enforcer + identity; the gate first appears at trio (consent needs
  identity). Fail-closed by default (tested).
- **`policy/`** — YAML model + pure decision logic. Exec decides on inode (A1),
  denies unlinked/memfd binaries, egress denies-before-allows, metadata floor
  holds. 11 logic tests + shipped-profile validation, all green.
- **`compile/`** — the bridge from `policy.Policy` to the kernel maps: resolves
  exec paths to `(dev, ino)` trust entries (A1), tested with real `stat` on this
  machine.
- **`profiles/`** — sample `agent-strict.yaml` and `observe.yaml`.

## What got built (needs a Linux box to verify)

- **`bpf/`** — the original single `lsm.c` split into `common.bpf.h` + `exec` /
  `file` / `net` / `guard`, keyed on `struct file_id {dev,ino}`, with the
  red-team fixes applied and annotated. Every file carries a NEEDS-LINUX-VERIFY
  banner. It needs: compile against a real `vmlinux.h`, pass the verifier, and
  the regression tests.
- **`test/integration/`** — the kernel-layer harness skeleton (tagged so the Mac
  build skips it) for the bypass tests.

## The red-team findings (full detail in `docs/HARDENING.md`)

Critical — a non-root watched agent bypasses the gate:
- **C1** long-path `d_path` error was treated as *allow*; any path ≥ 256 bytes
  was ungated (exec, file, quarantine). Fixed: hard-deny on error, before the
  watched check. Drafted in `bpf/exec.bpf.c`, `bpf/file.bpf.c`.
- **C2** a single thread exit unwatched the whole process (every node/python
  agent self-unwatches). Fixed: only a leader exit removes it. `bpf/guard.bpf.c`.
- **C3** watch was a bounded parent-walk; a double-fork/reparent escaped it.
  Fixed: propagate watch on fork (`sched_process_fork`), retire the walk.

High: no mutation hooks (quarantine aliasable by hardlink/rename) → added
`path_*` hooks keyed on inode (A3+A1); `sendmsg` skipped egress-only pids → now
shares the connect decision (H2); daemon death is fail-open (pin maps, default
root-proof) — H3, partly loader-side, still open; no userns/chroot hook, netlink
unrestricted → `socket_create` tightened (H4). Mediums/lows catalogued.

The ledger also lists the **over-claims** in the original prose the public README
must not inherit (e.g. "quarantine catches respawns" — it didn't survive a
rename). The new docs state the real posture: coercive-lite is write+egress
governance, not read confidentiality.

## The aauth finding (why identity is a seam)

The aauth-usage audit confirmed your hunch: aauth-go is used only to verify/sign
and for a small Person Server; the **kernel enforcement path maps pid→principal
by `/proc` parentage and never touches aauth**. The root `pkg/aauth/` is dead
code. So `IdentityResolver` is built to unify pid + AAuth-claims into one
`Principal` (Verified only on a checked signature), making aauth-go the real
identity instead of a pid shortcut. Design in `docs/ARCHITECTURE.md`.

## Suggested order when you're back

1. Decide license + repo name (`docs/DECISIONS.md`).
2. On a Linux BPF-LSM box: `make bpf` (needs `vmlinux.h`), fix what the verifier
   rejects, then wire + run `make test-integration` for C1/C2/C3.
3. Only then consider a public tag. The CFP deadline (if you submit) is 13 Jan.
4. Later, and only then touching private repos: wire aauth-go as the reference
   `IdentityResolver`, the human gate as `ApprovalGate`, and repoint the daemon
   at the core (B4).

Commits: `git -C core log --oneline`. All local.
