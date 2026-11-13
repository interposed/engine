# Security audits

A dated log of security audits run against core. Each entry records the method,
the state audited, and the outcome. Newest first.

## 2026-11-13 - run-3 (re-audit to a clean pass)

A re-audit of the run-2 fixes carried over two review waves to the point where a
fresh adversarial pass finds nothing left to fix. The first wave settled the two
residuals run-2 had labelled exotic or irreducible and found a live regression a
run-2 change had introduced. A second wave (paired red-team and blue-team review
of that wave's own fixes) found that one of those fixes was itself unsound, plus
two same-class write-paths it had missed and a functional regression it had
introduced. All were closed. The regression suite now reproduces every historical
bypass and the run-3 ones and asserts each is closed - **77 pass / 0 fail / 0 skip
on Debian 6.12, Ubuntu 7.0, and Fedora 7.1**, with a negative control run for
each fix (the fix reverted on a live kernel and the test observed to fail).

**Watch-set exhaustion fail-open, fixed soundly.** Run-2 added a degraded-mode
fallback: when the fork-time watch set overflows, the hooks walk `real_parent` to
find a watched ancestor. The first wave found this walk was wired into the network
and file hooks but not the self-protection (`task_kill` / `ptrace` / `bpf`) or
io_uring hooks, and wired it everywhere. The second wave found the walk itself is
unsound: it is bounded to 16 hops and is defeated outright by orphaning (a watched
descendant that double-forks and reparents to init has no watched ancestor left to
find). The real fix is a task-local watch mark (`watched_task`), copied onto a
child at fork from the parent's effective mark. Task-local storage has no fixed
ceiling to overflow and is attached to the task itself, so it survives both
overflow and reparenting. The mark is applied to every child task including a new
thread (`CLONE_THREAD`), which a later pass caught: a thread is a separate task,
so without its own mark a thread of a task-storage-only descendant would read as
unwatched once the map is full. The `real_parent` walk is kept only as a secondary
net. Tests evict a marked descendant from the fast-path map and clear the degraded
flag, so only the task mark can gate it, then confirm it is still refused egress,
still cannot signal the daemon, and that a thread it spawns is gated too.

**Write-seal enforced only at open time, fixed across every write path.** The inode
write-seal was checked only by the open-time hooks (`file_open` / `file_receive`).
A write fd opened while a file was still allowed and sealed afterwards never
re-enters them. The first wave added a `file_permission` hook that re-checks the
seal on every `write`/`writev`/`pwrite` and every io_uring `OP_WRITE`. The second
wave found two more write paths that bypass `file_permission`: a writable shared
`mmap` (page-cache stores issue no per-write check) and `ftruncate(2)` (which goes
through `security_file_truncate`, not the `path_truncate` hook). Both are now
sealed by an `mmap_file` and a `file_truncate` hook. Covered by write(2), io_uring
`OP_WRITE`, mmap and ftruncate tests, plus a control proving an unsealed inode
stays writable.

**Preauth outliving its inode, fixed without the regression it first introduced.**
A file or exec approval is resolved to an inode at grant time; on an inode-reusing
filesystem (ext4, xfs) a deleted-then-recreated file could reuse that number and
match a stale grant within its TTL. The grant is now invalidated when its inode is
freed (unlink, rmdir, or rename-over), across all tgids, so it cannot outlive the
file. This closes the reuse precondition on every filesystem, which is stronger
than an `i_generation` check (a no-op on tmpfs and overlayfs). The first wave ran
the invalidation before the hook that consults the grant, which wrongly killed
legitimately pre-authorized deletes and let any process revoke a grant by
attempting an unlink; the second wave moved the drop to run only after the remove
is permitted. Tests cover the drop on unlink, rename-over, and an unwatched
unlinker, that a pre-authorized delete is still honored, and that an unrelated
grant is untouched.

**Read-confidentiality gap, surfaced and closed.** Reviewing the "coercive-lite is
not read confidentiality" wording exposed a real gap: a `file` deny only
write-protected a secret, so a watched agent could still read its contents, and
nothing in the policy could stop that. Since kernel agent-governors are reached
for exactly this, read-confidentiality is now an opt-in: a `file` rule marked
`confidential` seals the inode `ID_READ_DENIED`, and a watched process cannot
open, be handed, map, or read it (a fresh open via `file_open`, an inherited-fd
read via `file_permission`, an mmap read via `mmap_file`, an fd-pass via
`file_receive`), while the daemon and operator keep their own access. A per-read
fast-path flag keeps the cost at one array lookup when no confidential file is
configured. Covered by a four-vector regression test with a negative control.

**Residuals, documented not hidden.** Each is fail-safe and bounded:
(1) if task-local storage cannot be allocated at fork (kernel memory exhaustion),
the child is unmarked - but in that regime the child could not have been cheaply
created either, and the degraded walk still applies. (2) The task-local mark is
sticky: `Unwatch` clears the fast-path map entry but not a descendant's task
mark, so a marked descendant stays watched until it exits. This errs toward
over-watching, never toward escape. (3) The grant drop runs when the LSM layer
permits the remove, before DAC; a remove the LSM allows but DAC then refuses still
drops the grant. This is availability-only and fail-closed (an approval is
removed, never granted), and an LSM hook cannot observe the later DAC result.
(4) Inode frees through paths with no `path_unlink` / `path_rename` / `path_rmdir`
(kernel-internal removals on special filesystems) are not covered; grants are
TTL-bounded and dropped on process exit regardless. (5) The write seal stops a
NEW writable mapping (`mmap_file`) and an upgrade of an existing one
(`file_mprotect`), but a writable shared mapping that already existed before the
inode was sealed keeps writing through memory; this needs the same pre-seal
writable fd, and the mapping, like the fd, predates the seal. The run-2
floor-encoding residual also stands: a non-routable network-prefix corner with no
reachable principal. Full detail is in the run-3 record outside this repository.

## 2026-11-12 - run-2 (fixes verification)

A re-audit after the run-1 fixes: a three-kernel behavioral regression campaign
plus a fresh adversarial review of the fix diff. The regression suite reproduces
every run-1 bypass and asserts it is now closed - **60 pass / 0 fail on Debian
6.12, Ubuntu 7.0, and Fedora 7.1** (50 enforcer tests + 10 fix regressions).

The fix review found 10 issues in the first-pass fixes, two of them real holes
that would have left a fix incomplete - most notably that `file_receive` did not
apply the new inode write-seal (an SCM_RIGHTS write-fd handoff would have
bypassed it) and that the seal over-sealed directory inodes. All were fixed
except one exotic floor-encoding residual (IPv4-compatible and NAT64
network-specific prefixes, neither routable), and re-verified on the three
kernels. Two intended behavior changes are noted for rollout: strict YAML now
rejects unknown policy keys, and a portless literal-IP allow now actually opens
the address (previously a silent no-op). Full detail is in the run-2 record
outside this repository.

## 2026-11-12 - run-1 (first full pass)

**Method.** A source-first, boundary-driven audit using the `security-audit`
skill: a six-phase workflow (reconnaissance, coverage-led hunting waves, fresh
independent candidate validation, structured findings, second fresh-eyes
verification, and a target-neutral report), followed by a behavioral validation
campaign on live BPF-LSM kernels. Every candidate was required to name a concrete
lower-trust principal, the control it crosses, and an observed result; a
candidate without that is not a finding.

**Scope.** The whole repository at its then-current commit: the five BPF objects
(exec, file, net, guard, iouring), the loader, the runner, the policy/compile
pipeline, the approval and audit surface, and the resource limits. The one
defended boundary under test is a watched process versus the enforcement
programmed around it; root and read-confidentiality are out of scope by design.

**Coverage.** 18 deterministic coverage units, two coverage-critic passes to a
clean final pass. 25 unique candidate root causes survived hunting; each was
independently validated by a fresh reviewer, and the kernel-dependent ones were
then exercised behaviorally on three kernels - Debian 6.12, Ubuntu 7.0, and
Fedora 7.1 - with identical results on all three.

**Result at audit time: 15 confirmed, 10 needs-validation, 0 rejected.**

What held: the deny-first rank order and non-evictable deny maps, v4-mapped
normalization ahead of the floor, the bounded SNI parser, the complete
agent-facing self-protection hooks (no kill/ptrace/bpf of the enforcer), and
fail-closed policy normalization. The confirmed findings are all places where a
rule never reaches the kernel floor, or a process never reaches a rule - not a
defeat of the floor itself.

Confirmed findings, by theme:

- **File protection had no inode seal.** A path-protected file could be written
  through a hardlink into an allowed subtree, or have its nested deny re-keyed
  out of coverage by renaming an allowed ancestor. (high)
- **Watch coverage had holes.** Attaching to an existing process tree (`--pid`)
  covered only the named pid, not its already-running descendants; a group
  leader's exit unwatched a still-live thread group; sockets connected before
  the watch began were never egress-gated. (high)
- **Approvals and AF_UNIX.** An exec approval was a session-global,
  content-unbound inode grant with no write-plane guard; AF_UNIX egress was
  entirely ungated. (high)
- **Silent policy failures.** An unknown YAML key was dropped silently so a
  typo erased written egress denies; a path-scoped egress deny validated but
  nothing in the shipped runtime enforced it; a portless literal-IP deny was
  programmed as a key the kernel never consults; mkdir/mknod were unhooked so a
  watched process could create entries in a protected subtree. (medium)
- **Audit integrity.** The supervised agent shared the audit output descriptor
  and could forge records byte-identical to the enforcer's. (medium)
- **Doc/behaviour conflicts.** The link-local floor missed the NAT64 encoding;
  in OBSERVE posture the egress floor was softened to allow, contrary to the
  documented "integrity denials stay hard in either posture." (low)

The 10 needs-validation candidates are source-grounded but await a targeted
harness (special protocols, a controlling terminal, inode/pid-reuse timing, or a
resized map); they are tracked for the next campaign increment.

**Remediation (same day).** All 15 confirmed findings were fixed and each is
pinned by a regression test that reproduces the original bypass and asserts it
is now closed. The tests run on the full three-kernel matrix (6.12, 7.0, 7.1),
all green. In brief:

- File protection now follows the inode: a concrete protected file is sealed
  (`ID_WRITE_DENIED`), so a hardlink alias or an ancestor rename cannot shed it;
  an exec-approved inode is write-protected so an approved binary cannot be
  rewritten and re-run.
- Watch coverage: `--pid` attach enumerates and watches the existing descendant
  tree; the watch is removed only on real thread-group death, not leader-task
  exit; a connected-socket send is re-judged on the socket's actual peer, so a
  pre-watch connection is no longer an open channel.
- AF_UNIX egress is gated on the egress default (denied under containment);
  `mkdir` is gated by path and special-file `mknod` is denied under
  write-default-deny.
- Exec approvals leave approved binaries write-protected (the scoped-TTL
  primitive remains the path for richer approvals).
- Policy: strict YAML decode rejects unknown keys; a matcher-less egress rule is
  refused; a path-scoped egress deny is reported (and the runtime warns) rather
  than silently dropped; a portless literal-IP deny is programmed as a
  host-route so it blocks on any port; a port-scoped host allow warns that the
  DNS-learned set widens the port.
- Audit integrity: the supervised child no longer inherits the audit output
  descriptor, so it cannot forge records.
- The link-local floor now covers the NAT64/6to4 encodings and is an integrity
  denial, hard even in OBSERVE; the docs are reconciled.

The 10 needs-validation candidates remain open for the next campaign increment.
Full records and reproduction live in the audit run directory outside this
repository; this log is the in-repo pointer.
