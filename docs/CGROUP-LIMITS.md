# Cgroup-backed resource limits (design spec)

> **Status: Phase 1 BUILT and proven on kernel 6.12** (`runner/cgroup.go`,
> `runner/cgroup_linux.go`, wired in `runner/runner.go` + `cmd/interposed/run_linux.go`;
> policy fields in `policy/policy.go`). The trio `memory_max_bytes` / `pids_max` /
> `cpu_percent` applies per run via a transient cgroup, with CLONE_NEWCGROUP
> escape prevention, fail-closed creation, and teardown. It extends the rlimit
> tier that ships too (`runner/limits.go`, the `limits:` block), which stays the
> portable floor. Remaining for Phase 1: the LSM file-gate (an independent second
> escape layer; the namespace already refuses the migration-escape). Phase 2
> (io.max, memory.high, live breach events, systemd transient scope) is unbuilt.

## Why

The POSIX-rlimit tier is real but blunt:

| Need | rlimit today | cgroup v2 |
|---|---|---|
| process/thread cap | `RLIMIT_NPROC`, counted **per real-UID** (the whole uid, not this tree) | `pids.max`, **per-tree** |
| memory | `RLIMIT_AS`, **address space** (allocators reserve huge AS, so it over- or under-fires) | `memory.max`, actual **RSS + page cache**, OOM-kills on breach |
| CPU | `RLIMIT_CPU`, total **seconds** then SIGXFSZ-style kill | `cpu.max`, continuous **bandwidth** (quota/period) |
| disk I/O | none | `io.max`, per-device bps/iops |

The agent-governance use case wants "this agent tree may use at most N MiB, M
processes, X% CPU, Y MB/s disk" - which is exactly what cgroup v2 expresses per
tree, and what rlimits approximate badly.

## Non-interference with enforcement

The enforcer is LSM-based and pid-keyed (`watched_pids` / task storage; the
network path is `lsm/socket_*`, not `cgroup/connect4` - see
`bpf/net.bpf.c:115`). It does **not** attach to or depend on any cgroup. So a
per-run limits cgroup is orthogonal: no re-attach, no composition with the net
programs, no change to the enforcement model. The cgroup is purely a resource
boundary that sits beside the security boundary.

## Policy model

Extend the existing `limits:` block. New cgroup fields sit alongside the rlimit
fields; a profile inherits them like any other limit.

```yaml
limits:
  # rlimit tier (portable floor, always applied):
  file_size_bytes: 1048576
  open_files: 256

  # cgroup v2 tier (applied when cgroup v2 is present):
  memory_max_bytes:  536870912    # memory.max  - hard RSS+cache ceiling, OOM-kills the tree
  memory_high_bytes: 402653184    # memory.high - throttle/reclaim before the hard kill (optional)
  cpu_percent:       50           # cpu.max     - 50% of one CPU (quota=50000 period=100000)
  pids_max:          128          # pids.max    - per-tree process/thread cap
  io:                             # io.max      - per block device
    - device: "259:0"            # major:minor
      read_bps:  10485760
      write_bps: 10485760
```

Precedence and mapping:

| Policy field | cgroup v2 file | Notes |
|---|---|---|
| `memory_max_bytes` | `memory.max` (+ `memory.swap.max`=0) | preferred memory cap when cgroup v2 is active. Swap is pinned to 0 so this is a hard TOTAL-memory ceiling that OOM-kills on breach: without it, `memory.max` caps RSS only and a host with swap lets the tree exceed the cap via swap (verified) |
| `memory_high_bytes` | `memory.high` | soft throttle; optional |
| `cpu_percent` | `cpu.max` | `quota = cpu_percent/100 * period`, period fixed at 100000us |
| `pids_max` | `pids.max` | supersedes the per-uid `processes`/`RLIMIT_NPROC` |
| `io[].{read,write}_bps/iops` | `io.max` | one line per device |

The existing `memory_bytes` (RLIMIT_AS) and `processes` (RLIMIT_NPROC) remain as
the **fallback** applied when cgroup v2 is absent (cgroup v1-only host). When
cgroup v2 is active, `memory_max_bytes` and `pids_max` win and the coarse rlimit
equivalents are not set (to avoid double, conflicting ceilings). `cpu_seconds`
(RLIMIT_CPU, a total budget) and `cpu_percent` (bandwidth) express different
things and may both apply.

## Central (machine-level) limits config

Limits live in two places, and the cgroup tier inherits both:

1. **Per-policy / per-profile** `limits:` - what a given policy or agent role may
   use. Already shipped.
2. **Machine-level** - a central ceiling an operator sets once for the whole box,
   independent of any single policy. This is the per-invocation-CLI analog of a
   resource budget set at daemon start, and the seam the platform's machine-wide
   limits toggle plugs into (orthogonal to any one policy, exactly like the
   machine-wide audit toggle).

The machine ceiling is a file - `/etc/interposed/limits.yaml` by default,
overridable with `interposed run --limits-config <path>` - carrying the same
fields as a policy `limits:` block. It is **absent by default, so machine limits
are off** and nothing changes until an operator opts in. A missing default file
is off; an explicitly requested file that is missing, or any malformed file, is
fail-closed (refuse to run rather than silently drop the operator's cap); strict
decoding rejects a misspelled key.

**Precedence - the machine value is a ceiling the policy may lower but never
raise.** For each field the stricter (lower, non-zero) of the machine and policy
value wins; a zero field is unset. So an operator floor (`no run on this box may
exceed X`) holds, while a policy can still pin a stricter per-agent cap. A nil
machine ceiling leaves policy limits untouched (machine off).

This layer is **built and proven for the rlimit tier today**
(`policy/machine_limits.go`: `LoadMachineLimits` + `TightenLimits`, wired in
`cmd/interposed/run_linux.go`; unit-tested in `policy/machine_limits_test.go`;
live-proven on kernel 6.12 - a default-path file caps a run whose policy sets no
limit, a policy tightens below the ceiling, and an absent file is off). The
cgroup tier reads the **same merged result**, so the machine ceiling and the
policy limits compose once and feed whichever tier applies.

**Core vs platform.** The core supplies the mechanism: a machine file, the
ceiling semantics, and the single merge point. The commercial platform supplies
central *management* over that same seam - a machine-wide / org-wide on-off
toggle and signed, pushed limit defaults across a fleet - just as it does for
audit logging. The core stays runnable standalone with a local file; the platform
replaces where that file comes from, not how it is enforced.

## Mechanism (runner) - BUILT

Implemented in `runner/cgroup_linux.go` (`cgroupRun`), driven from
`Config.Supervise`. The clean join point already existed: Supervise spawns the
trampoline, waits for its self-`SIGSTOP`, and later `SIGCONT`s it. The cgroup
work slots into that gap, so the whole tree is confined before the target execs.

1. **Create** a transient cgroup for the run:
   `/<root>/interposed/<run-id>/` where `<run-id>` is `pid-<rand>`. Enable the
   controllers in the parent's `cgroup.subtree_control`
   (`+memory +pids +cpu +io`).
2. **Configure**: write `memory.max`, `memory.high`, `cpu.max`, `pids.max`,
   `io.max` from the policy.
3. **Join**: while the trampoline is stopped, write its pid to
   `<cg>/cgroup.procs`. Descendants inherit the cgroup, so the entire tree is
   bounded. Then `SIGCONT`.
4. **Teardown** on exit: write `1` to `<cg>/cgroup.kill` to reap stragglers,
   then `rmdir` the cgroup (retry on `EBUSY`).

The rlimit apply in the stub stays (a cheap floor, and the only tier on a v1
host). The cgroup join is done by the **supervisor**, not the stub, so the stub
needs no cgroup knowledge - except the namespace step below.

## Escape prevention

A watched process must not be able to leave its own limits cgroup (write its pid
into a parent or sibling `cgroup.procs`). Defense in depth:

1. **cgroup namespace - BUILT.** The stub `unshare(CLONE_NEWCGROUP)` after it is
   joined into the run cgroup and before exec, so the tree sees its own cgroup as
   the namespace root. This is not only a view change: the kernel's
   `cgroup_procs_write_permission` refuses a migration whose destination is
   outside the namespace root, so the tree cannot write its pid into a parent or
   sibling `cgroup.procs`. **Verified on 6.12**: a watched process's attempts to
   migrate to `/sys/fs/cgroup/cgroup.procs` and `/sys/fs/cgroup/interposed/cgroup.procs`
   are both refused with `ENOENT`, while its own `/proc/self/cgroup` reads `0::/`.
   This alone closes the migration-escape.
2. **LSM file gate - not yet built (independent second layer).** Deny a watched
   process writing to cgroup control files (`cgroup.procs`,
   `cgroup.subtree_control`, `cgroup.threads`) under `/sys/fs/cgroup`, reusing the
   file-write gating. Independent of the namespace and useful where a cgroup
   namespace is unavailable; the namespace already covers the core escape, so this
   is additive hardening, not a prerequisite.

## Observability

- On teardown, read `memory.peak` (or `memory.events`), `pids.events`,
  `cpu.stat`, and emit a run-scoped resource summary to the audit sink.
- A breach is an auditable event, not a silent kill: `memory.events` `oom_kill`
  and `pids.events` `max` are surfaced as audit records (polled at teardown in
  phase 1; a `memory.events`/`cgroup.events` poller streams them live in
  phase 2). An OOM-killed tree exiting non-zero is enforcement working.

## Failure modes (fail-closed)

- **Create/configure/join fails** while cgroup limits are specified: refuse to
  start. Never run a tree that asked for a cap uncapped.
- **A requested controller is not delegated** (absent from the parent's
  `subtree_control`, e.g. the host did not delegate `memory`): refuse that run
  with a clear error naming the missing controller, rather than silently
  dropping the cap.
- **cgroup v1-only host**: fall back to the rlimit tier for what maps
  (`memory_bytes`, `processes`, `file_size_bytes`, `open_files`) and warn that
  the cgroup knobs (`cpu_percent`, `io`, precise memory) are unavailable.
- **systemd-managed host**: `/sys/fs/cgroup` may be owned by systemd. Detect it
  (`sd_booted` / `/run/systemd/system`); if present, create the run cgroup as a
  **transient scope** (via `systemd-run --scope` or the D-Bus transient-unit
  API) so systemd delegates it cleanly, instead of racing systemd by raw
  `mkdir`. On a non-systemd host, raw `mkdir` under a delegated parent.

## Testing (behavioral, on the kernels) - DONE on 6.12

Permanent regression: `runner/cgroup_linux_test.go` (root + cgroup v2, else
skipped) covers knob application, the `memory.swap.max=0` pin, join, and teardown
reaping. End-to-end `interposed run` behavioral results on kernel 6.12:

- `pids_max = 16`: a fork loop is capped at 15 (`pids.events max` hit, fork
  returns `EAGAIN`). PASS.
- `memory_max_bytes = 64MiB`: a 220 MiB allocation is OOM-killed - child exits
  137, `memory.events oom_kill = 1`, alloc never completes. PASS. (Required the
  swap pin; without it the alloc completed via swap.)
- `cpu_percent = 25`: a 2 s busy loop used ~0.52 s CPU (`cpu.stat usage_usec`) =
  ~26%, at the cap. PASS.
- **escape**: a watched process's attempts to migrate to the root and parent
  `cgroup.procs` are both refused (`ENOENT`); the tree stays in its cgroup. PASS.
- teardown: no leftover cgroups under `/sys/fs/cgroup/interposed/` after any run.
  PASS.

Still to run on 7.0 / 7.1 (6.12 proven); the path is kernel-feature-gated on
cgroup.kill (>= 5.14) with a SIGKILL fallback below that.

## Rollout

- **Phase 1 - BUILT (6.12)**: `memory.max` (+ swap pin), `pids.max`, `cpu.max`;
  parent delegation; transient cgroup lifecycle; fail-closed; CLONE_NEWCGROUP
  escape prevention; teardown summary. The high-value trio that fixes the per-uid
  NPROC and the AS-vs-RSS problems. Remaining Phase-1 hardening: the LSM file-gate
  (independent second escape layer), and runs on 7.0 / 7.1.
- **Phase 2**: `io.max`, `memory.high` throttling, live breach events streamed
  to the audit sink, and the systemd transient-scope path.
- The rlimit tier remains the portable floor throughout.

## Files this touches

- `runner/cgroup_linux.go` (new): create/configure/join/teardown, controller
  detection, systemd detection.
- `runner/cgroup_other.go` (new): `!linux` no-op returning an error if cgroup
  limits were requested.
- `runner/runner.go`: call the limiter around the existing stop/cont join point
  in `Supervise`; carry a `cgroup` handle for teardown.
- `runner/runstub*.go`: `unshare(CLONE_NEWCGROUP)` before exec.
- `policy/policy.go`: the new `Limits` fields and their validation.
- `cmd/interposed/run_linux.go`: plumb the fields (already plumbs `Limits`).
- `docs/`: fold the cgroup knobs into the policy reference; note the precedence.

## Decisions (resolved)

1. **Root cgroup path & systemd model** - DECIDED: detect systemd
   (`sd_booted` / `/run/systemd/system`) and create the run cgroup as a transient
   scope there; raw delegated `mkdir` under a fixed parent on non-systemd hosts.
2. **`memory_bytes` semantics** - DECIDED: keep `memory_bytes` as the RLIMIT_AS
   fallback and add a distinct `memory_max_bytes` for `memory.max`, with the
   documented precedence above. No redefinition of the existing field.
3. **cgroup v2 required vs optional** - DECIDED: on a v1-only host, degrade with a
   loud warning for the knobs that map to rlimits (`memory_bytes`, `processes`,
   `file_size_bytes`, `open_files`), and refuse the run for a knob that has no
   rlimit form (`io`, `cpu_percent`) rather than silently dropping it.
