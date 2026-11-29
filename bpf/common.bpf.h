/* SPDX-License-Identifier: GPL-2.0
 *
 * common.bpf.h - shared maps, keys, and helpers for the interposed core
 * enforcer. The BPF objects declare SEC("license") = "GPL" because BPF-LSM and
 * several helpers (bpf_d_path, CO-RE reads of kernel structs) are GPL-only; the
 * Go userspace is licensed separately (Apache-2.0). See ../LICENSE.
 *
 * Compiles and passes the kernel verifier on Linux 6.12 (Debian trixie).
 * Behavioral attach-tests pending (see ../docs/TESTPLAN.md).
 */
#ifndef INTERPOSED_CORE_COMMON_BPF_H
#define INTERPOSED_CORE_COMMON_BPF_H

#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_core_read.h>
#include <bpf/bpf_tracing.h>

#define EPERM 1
#define EACCES 13 /* integrity-floor denial sentinel: kept hard in observe */

/* fs.h FMODE_* flags are #defines (not in BTF/vmlinux.h); define what we use. */
#define FMODE_WRITE 0x2

/* ---- identity (Workstream A1) -------------------------------------------
 * A file's stable identity is its superblock device + inode number, read in
 * kernel at decision time. Keying allow/deny on this instead of a path
 * string closes the whole bind-mount / rename / hardlink / symlink alias class
 * (HARDENING C1 companion, H1). The resolved path is kept only as an audit
 * label, never as a decision key for a linked file.
 */
struct file_id {
	__u64 dev; /* s_dev of the superblock */
	__u64 ino; /* i_ino */
};

/* verdict stored in the identity maps: a BITMASK (not an enumeration of distinct
 * states), so the values MUST be independent bits. They mirror the Go side in
 * compile.go (AllowExec/AllowOpen/Deny = 1<<0/1<<1/1<<2) and the loader;
 * a plain 0,1,2,3 enumeration silently breaks the `& ID_DENIED` test
 * (3 overlaps the allow bits) - caught by the kernel-layer tests. */
enum id_verdict {
	ID_NONE       = 0,
	ID_ALLOW_EXEC = 1 << 0, /* may be exec'd */
	ID_ALLOW_OPEN = 1 << 1, /* may be opened */
	ID_DENIED = 1 << 2, /* never exec, never open, never be a rename/link target */
	/* ID_WRITE_DENIED: write-protection that follows the inode, not the path.
	 * A watched write-open of this inode is refused through ANY name, so a
	 * path-protected file cannot be written through a hardlink into an allowed
	 * subtree, nor by renaming an allowed ancestor out from over it. Unlike
	 * ID_DENIED it leaves reads and unwatched processes alone and is openable
	 * by a scoped preauth grant, exactly like a path-deny. */
	ID_WRITE_DENIED = 1 << 3,
	/* ID_READ_DENIED: read-confidentiality that follows the inode. A watched
	 * process may not OPEN this inode at all (read or write), may not receive an
	 * fd to it, map it, or read through an already-open fd. Unlike ID_DENIED it
	 * is scoped to WATCHED processes and is posture-gated (observe records, does
	 * not block), so the daemon and the operator keep their own access to the
	 * secret; the confidentiality boundary is on the governed agent. This is the
	 * opt-in that turns coercive-lite's write+egress default into read
	 * protection for a named secret. */
	ID_READ_DENIED = 1 << 4,
	/* ID_QUIET_DENIED: a silent, hard deny scoped to WATCHED processes. A watched
	 * process may not open this inode at all (read or write), receive an fd to
	 * it, map it, or read or write it through an already-open fd; the refusal is
	 * -EPERM in either posture and NO event is emitted. It backs the "these files
	 * are off limits, period" list: the operator approved the list once, so a
	 * per-attempt record would only be noise. Unwatched processes are untouched. */
	ID_QUIET_DENIED = 1 << 5,
	/* ID_ALIASED: a watched process made a hardlink to this inode while writes
	 * were default-deny. A path rule is a rule about a NAME; a hardlink gives a
	 * file a second name, so linking any file into an allowed directory would
	 * make it writable there whatever its own path said. The link is not
	 * refused (it is how many tools work); instead the inode stops being
	 * opened for write by a path ALLOW or a path grant - only an explicit
	 * approval of that inode (preauth) opens it. Set by the kernel
	 * (core_path_link), never by policy; it lasts until the inode is freed. */
	ID_ALIASED = 1 << 6,
};

/* verdict_by_id / deny_by_id: identity-keyed decision maps. Per-kind verdict
 * (H5: a file allowed to exec is not thereby allowed to open) is encoded in the
 * value, not by sharing one map across kinds. */
struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 65536);
	__type(key, struct file_id);
	__type(value, __u32); /* bitmask of enum id_verdict */
} verdict_by_id SEC(".maps");

/* watch_val: what the watch set records for a process.
 *
 *   mode   - WATCH_FULL (1): every hook gates it. WATCH_EGRESS (2): ONLY its IP
 *            egress is gated (connect, sendmsg to an address) plus the
 *            self-protection rules; no file, exec, mutation, ptrace, socket
 *            family, AF_UNIX, fd-pass or io_uring rule applies. 3 is reserved
 *            (lite) and is treated like WATCH_FULL.
 *   handle - for an egress-only tree: 0 = judge against the machine-global
 *            egress tables; >= 2 = judge against that handle's OWN allow-list
 *            (egress_handle_allow in net.bpf.c) and default-deny the rest.
 *   tree   - the watch-tree id userspace assigned when it watched the root;
 *            every descendant inherits it at fork. Tree-scoped approvals
 *            (socket-create, ptrace, fd-pass) are keyed on it. Ids are never
 *            reused within a loader's lifetime, so an orphan of a dead tree can
 *            never match an approval granted to a later one. */
struct watch_val {
	__u8  mode;
	__u8  pad[3];
	__u32 handle;
	__u32 tree;
	__u32 root; /* tgid of the process userspace watched to start this tree:
		     * a LABEL carried into every event so userspace can name the
		     * tree without walking /proc. Never a decision input - a tgid
		     * can be recycled; the tree id above is what approvals key on. */
};
#define WATCH_FULL   1
#define WATCH_EGRESS 2

/* watched_pids: the registered agent roots. Membership is propagated on fork
 * (guard.bpf.c, C3) and only a *leader* exit removes it (C2). */
struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	/* Large enough that a watched tree cannot realistically exhaust it by
	 * forking before hitting RLIMIT_NPROC; if it ever does, exec.bpf.c fails
	 * closed (a watched tree's untrackable child is denied exec) rather than
	 * letting the child run unwatched. */
	__uint(max_entries, 262144);
	__type(key, __u32);   /* tgid */
	__type(value, struct watch_val);
} watched_pids SEC(".maps");

/* watch_degraded[0]: set to 1 by core_fork when a watched parent's child could
 * not be recorded in watched_pids (the fast-path map is full). While set, the
 * enforcement hooks fall back to a bounded real_parent walk. This is a legacy
 * secondary fallback; the authoritative overflow-proof mechanism is the
 * watched_task task-local storage below. Normally 0, so the fallback costs one
 * array lookup. */
struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, __u8);
} watch_degraded SEC(".maps");

/* watched_task: the authoritative watch mark, kept in TASK-LOCAL storage. On
 * fork, core_fork copies the parent's effective mark onto the child's task
 * storage (guard.bpf.c). Unlike watched_pids this has no fixed ceiling to
 * overflow, and unlike the real_parent walk it is attached to the task itself,
 * so it survives reparenting: a watched tree's descendant that double-forks and
 * orphans to init, or nests deeper than the walk's bound, stays watched. This
 * is what makes watch-set exhaustion genuinely not a fail-open. The value
 * mirrors watched_pids (mode, egress handle, tree id). */
struct {
	__uint(type, BPF_MAP_TYPE_TASK_STORAGE);
	__uint(map_flags, BPF_F_NO_PREALLOC);
	__type(key, int);
	__type(value, struct watch_val);
} watched_task SEC(".maps");

/* ---- io_uring polling threads (SQPOLL) ----------------------------------
 * A ring set up with IORING_SETUP_SQPOLL has a kernel thread that takes
 * submissions from shared memory and runs them - with no syscall from the
 * submitter at all. That thread belongs to the process that CREATED the ring:
 * its operations reach every hook as the creator's tgid. A watched process may
 * not create one (iouring.bpf.c), but it could hold one an unwatched process
 * made: inherited before it was watched, or handed over a unix socket. Its
 * ring operations would then run as the unwatched creator, ungated.
 *
 * sqpoll_gate closes that: it maps the polling thread's TASK id (not its tgid)
 * to the mark of the watched process that holds the ring, and watch_ptr gives
 * an io_uring kernel thread (PF_IO_WORKER) found there that mark. The thread
 * then runs every operation as a member of the holder's tree, for every ring
 * it serves - the closed direction: the creator gave the ring away. Entries
 * are written when a holder is found (the loader scans a process's rings when
 * it is watched; core_file_receive when a ring arrives over a socket) and
 * dropped when the thread exits (guard.bpf.c). */
#define PF_IO_WORKER_ 0x00000010

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 4096);
	__type(key, __u32); /* task id (pid) of the polling thread */
	__type(value, struct watch_val);
} sqpoll_gate SEC(".maps");

/* The two io-wq fields sqpoll_mark reads, as CO-RE flavors so the build does
 * not depend on these io_uring-internal types being in vmlinux.h. */
struct io_wq___eng {
	struct task_struct *task;
} __attribute__((preserve_access_index));
struct io_worker___eng {
	struct io_wq___eng *wq;
} __attribute__((preserve_access_index));

/* sqpoll_mark: the gate of a polling thread, for that thread and for the io-wq
 * workers it runs work on. Work the polling thread PUNTS (IOSQE_ASYNC, or an
 * operation that would block) runs on an io-wq worker, a thread of its own
 * that no gate names; the worker's queue belongs to the polling thread
 * (io_worker->wq->task), so the worker answers to that thread's gate. Looked
 * up at each hook rather than copied at worker creation, so a worker that
 * existed before the ring was gated is covered too. */
static __always_inline struct watch_val *sqpoll_mark(struct task_struct *cur)
{
	if (!cur || !(cur->flags & PF_IO_WORKER_))
		return 0;
	__u32 tid = (__u32)bpf_get_current_pid_tgid();
	struct watch_val *w = bpf_map_lookup_elem(&sqpoll_gate, &tid);
	if (w)
		return w;
	if (!bpf_core_field_exists(struct io_worker___eng, wq))
		return 0;
	struct io_worker___eng *iw = (struct io_worker___eng *)BPF_CORE_READ(cur, worker_private);
	if (!iw)
		return 0;
	struct task_struct *owner = BPF_CORE_READ(iw, wq, task);
	if (!owner)
		return 0;
	__u32 otid = BPF_CORE_READ(owner, pid);
	if (!otid || otid == tid)
		return 0;
	return bpf_map_lookup_elem(&sqpoll_gate, &otid);
}

/* sqpoll_thread_of: for an io_uring file whose ring was set up with SQPOLL,
 * 1 with the polling thread's task id and tgid (both 0 if the thread is not
 * running); 0 for any other file. The file is recognised by its operations
 * table (io_uring_fops, whose address the loader reads from kallsyms), or -
 * where it cannot be read - by being the anonymous inode named "[io_uring]",
 * which only the kernel's io_uring code makes. */
/* iouring_fops_addr[0]: the address of the kernel's io_uring_fops, written by
 * the loader from /proc/kallsyms; 0 when it could not be read. */
struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, __u64);
} iouring_fops_addr SEC(".maps");
#define IORING_SETUP_SQPOLL_ (1U << 1)
#define ANON_INODE_FS_MAGIC_ 0x09041934UL

static __always_inline int sqpoll_thread_of(struct file *f, __u32 *tid, __u32 *tgid)
{
	*tid = 0;
	*tgid = 0;
	if (!f)
		return 0;
	__u64 fop = (__u64)BPF_CORE_READ(f, f_op);
	__u32 z = 0;
	__u64 *want = bpf_map_lookup_elem(&iouring_fops_addr, &z);
	if (want && *want) {
		if (fop != *want)
			return 0;
	} else {
		if (BPF_CORE_READ(f, f_inode, i_sb, s_magic) != ANON_INODE_FS_MAGIC_)
			return 0;
		char nm[12] = {};
		const unsigned char *np = BPF_CORE_READ(f, f_path.dentry, d_name.name);
		if (bpf_probe_read_kernel_str(nm, sizeof(nm), np) != 11)
			return 0;
		if (__builtin_memcmp(nm, "[io_uring]", 11) != 0)
			return 0;
	}
	struct io_ring_ctx *ctx = (struct io_ring_ctx *)BPF_CORE_READ(f, private_data);
	if (!ctx)
		return 0;
	if (!(BPF_CORE_READ(ctx, flags) & IORING_SETUP_SQPOLL_))
		return 0;
	struct io_sq_data *sqd = BPF_CORE_READ(ctx, sq_data);
	if (!sqd)
		return 1;
	struct task_struct *th = (struct task_struct *)BPF_CORE_READ(sqd, thread);
	if (!th)
		return 1;
	*tid = BPF_CORE_READ(th, pid);
	*tgid = BPF_CORE_READ(th, tgid);
	return 1;
}

/* watch_ptr: the effective watch mark for the CURRENT task, or NULL when it is
 * not watched. Checks, in order: the watched_pids fast-path map (explicitly-
 * watched roots, exec re-records), the task-local watched_task mark (inherited
 * at fork, overflow-proof, reparent-proof), and finally - only while degraded -
 * the legacy bounded real_parent walk. The task-storage check is what closes
 * the exhaustion escape; the walk is kept as a secondary net for a
 * retroactively watched tree whose descendants predate the mark. */
static __always_inline struct watch_val *watch_ptr(__u32 tgid)
{
	struct watch_val *w = bpf_map_lookup_elem(&watched_pids, &tgid);
	if (w)
		return w;
	struct task_struct *cur = (struct task_struct *)bpf_get_current_task_btf();
	if (cur) {
		struct watch_val *ts = bpf_task_storage_get(&watched_task, cur, 0, 0);
		if (ts)
			return ts;
		struct watch_val *sq = sqpoll_mark(cur);
		if (sq)
			return sq;
	}
	__u32 z = 0;
	__u8 *dg = bpf_map_lookup_elem(&watch_degraded, &z);
	if (!dg || !*dg)
		return 0; /* not degraded: a genuine unwatched process */
	struct task_struct *t = cur;
	if (!t)
		return 0;
#pragma unroll
	for (int i = 0; i < 16; i++) {
		t = BPF_CORE_READ(t, real_parent);
		if (!t)
			break;
		__u32 ptg = BPF_CORE_READ(t, tgid);
		struct watch_val *pw = bpf_map_lookup_elem(&watched_pids, &ptg);
		if (pw)
			return pw;
		if (ptg <= 1)
			break; /* reached init */
	}
	return 0;
}

/* watch_mark_fast: the current task's own mark from the fast-path map or its
 * task-local storage, WITHOUT the degraded real_parent walk. Used where the
 * mark is wanted as data (the tree id for a tree-scoped approval, the tree
 * label on an event) rather than to decide whether the task is governed: a
 * task reachable only through the degraded walk gets no tree-scoped approval
 * and an unlabelled event, which is the closed direction. */
static __always_inline struct watch_val *watch_mark_fast(void)
{
	__u32 tgid = bpf_get_current_pid_tgid() >> 32;
	struct watch_val *w = bpf_map_lookup_elem(&watched_pids, &tgid);
	if (w)
		return w;
	struct task_struct *cur = (struct task_struct *)bpf_get_current_task_btf();
	if (!cur)
		return 0;
	struct watch_val *ts = bpf_task_storage_get(&watched_task, cur, 0, 0);
	if (ts)
		return ts;
	return sqpoll_mark(cur);
}

/* ---- host mount namespace requirement (opt-in) ---------------------------
 * Path rules are matched on the path as the CALLER's mount namespace resolves
 * it. A watched process in a private mount namespace can bind-mount any
 * directory over an allowed prefix, so there a path ALLOW says nothing about
 * which file is really being written. With the switch on, a fully watched task
 * outside the host mount namespace gets no path-rule allow and no approval:
 * its exec and its write-class operations are refused outright, with an event.
 * Inode denies, seals, reads and egress keep working as everywhere else.
 *
 * The check is made at every use, not at the moment of entry (unshare, setns,
 * clone flags): whichever way a task arrived in a foreign namespace, it is
 * judged by where it is now. Entry by mount inside the HOST namespace is closed
 * separately (file.bpf.c denies mount and move_mount to a watched task while
 * the switch is on).
 *
 * mntns_cfg[0] = 1 when the requirement is on. Off (the default) keeps the
 *                engine able to govern containers.
 * mntns_cfg[1] = the host mount namespace inum, written by userspace. 0 means
 *                unknown, and unknown while the switch is on is FOREIGN for
 *                every task: fail closed. */
struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 2);
	__type(key, __u32);
	__type(value, __u32);
} mntns_cfg SEC(".maps");

static __always_inline int foreign_mntns(void)
{
	__u32 i0 = 0, i1 = 1;
	__u32 *on = bpf_map_lookup_elem(&mntns_cfg, &i0);
	if (!on || !*on)
		return 0;
	__u32 *host = bpf_map_lookup_elem(&mntns_cfg, &i1);
	if (!host || !*host)
		return 1; /* required but unknown: every task is foreign */
	struct task_struct *t = (struct task_struct *)bpf_get_current_task_btf();
	/* An unreadable nsproxy (a task being torn down) reads as inum 0, which
	 * is never the host's: foreign, the closed direction. */
	__u32 inum = BPF_CORE_READ(t, nsproxy, mnt_ns, ns.inum);
	return inum != *host;
}

/* watched_eff: the current task's watch mode, 0 when unwatched. ANY non-zero
 * mode answers "is this process in a governed tree at all" - the question the
 * self-protection hooks (task_kill, bpf) and the egress hooks ask. */
static __always_inline __u8 watched_eff(__u32 tgid)
{
	struct watch_val *w = watch_ptr(tgid);
	return w ? w->mode : 0;
}

/* watched_full: non-zero only for a FULLY watched process. An egress-only
 * process reads as 0 here, which is what keeps every non-egress hook (file,
 * exec, mutation, ptrace, socket family, fd-pass, io_uring) off it. */
static __always_inline __u8 watched_full(__u32 tgid)
{
	__u8 m = watched_eff(tgid);
	return m == WATCH_EGRESS ? 0 : m;
}

enum event_kind {
	EV_EXEC = 1,
	EV_FILE_OPEN,
	EV_FILE_WRITE,
	EV_FILE_DELETE,
	EV_CONNECT,
	EV_SIGNAL,
	EV_PTRACE,
	EV_SOCKET_CREATE,
	EV_BPF,
	EV_FDPASS, /* SCM_RIGHTS fd received (file_receive) */
	EV_GAP,    /* events of one tree or cgroup NOT recorded (event budget) */
};

/* preauth: the scoped, expiring approval table - how a consent decision made
 * in userspace (a human gate, an identity plane) reaches the kernel hooks
 * without the kernel knowing anything about humans (enforcer.PreAuth).
 *
 * Scope is deliberate and narrow: one tgid (not its descendants), one kind,
 * one target. The target field is kind-specific: exec and file kinds carry
 * the inode identity (dev u64 + ino u64, the same bytes as struct file_id);
 * EV_CONNECT carries the v6-space address with the port in the key (port 0 =
 * any port, checked as a second lookup). The value is a CLOCK_MONOTONIC
 * deadline in ns (bpf_ktime_get_ns clock): entries expire exactly at lookup
 * time, with no sweeper on the enforcement path - userspace sweeps lazily.
 *
 * RANK: preauth is an ALLOW SOURCE, consulted after every explicit deny
 * (denied inode, exact/CIDR egress deny, the infra floor), so an approval can
 * open what the DEFAULT closes but can never override a written deny. */
struct preauth_key {
	__u32 tgid;
	__u16 kind; /* enum event_kind */
	__u16 port; /* EV_CONNECT only; 0 otherwise / any-port */
	__u8  tgt[16];
};
struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 4096);
	__type(key, struct preauth_key);
	__type(value, __u64); /* monotonic deadline ns */
} preauth SEC(".maps");

/* Tree-scoped kinds. socket-create, ptrace and fd-pass have no target that a
 * userspace approver could name ahead of time (a socket family, a traced pid, a
 * passed fd), and each attempt comes from a fresh short-lived child, so their
 * approval is "this watched TREE may do this for a bounded time": the key's
 * tgid field carries the tree id (watch_val.tree), port and target are zero.
 * They share the table with the tgid-scoped kinds; the kind keeps the two key
 * spaces apart, and the exit/inode sweeps below skip them (a tree id is not a
 * tgid, and it is never reused, so a stale entry can only expire). */
static __always_inline int preauth_kind_is_tree(__u16 kind)
{
	return kind == EV_SOCKET_CREATE || kind == EV_PTRACE || kind == EV_FDPASS;
}

static __always_inline int preauth_tree_ok(__u32 tree, __u16 kind)
{
	if (!tree)
		return 0;
	struct preauth_key k = {};
	k.tgid = tree;
	k.kind = kind;
	__u64 *dl = bpf_map_lookup_elem(&preauth, &k);
	return dl && *dl > bpf_ktime_get_ns();
}

/* PREAUTH_TREE_FLAG: set in the key's kind for a TARGET grant that is scoped
 * to a watch tree instead of one process. The key's tgid field then carries
 * the tree id. It is how "the operator approved this command for this agent"
 * survives the agent retrying it as a NEW child process: the retry has a new
 * tgid and the same tree. The flag keeps the two key spaces apart (a tree id
 * and a tgid are both small integers), so a per-process grant can never be
 * read as a tree grant or the reverse. */
#define PREAUTH_TREE_FLAG 0x8000

/* preauth_ok: is (kind, port, target) approved for the acting task - by a
 * grant for this very process, or by a grant for the watch tree it is in.
 * Both forms hold a monotonic deadline that is compared here, so expiry is
 * exact for both. Rank is unchanged: every caller consults this only after
 * its written denies and floors. */
static __always_inline int preauth_ok(__u32 tgid, __u16 kind, __u16 port,
				      const __u8 *tgt16)
{
	struct preauth_key k = {};
	k.tgid = tgid;
	k.kind = kind;
	k.port = port;
	__builtin_memcpy(k.tgt, tgt16, 16);
	__u64 now = bpf_ktime_get_ns();
	__u64 *dl = bpf_map_lookup_elem(&preauth, &k);
	if (dl && *dl > now)
		return 1;
	struct watch_val *w = watch_mark_fast();
	if (!w || !w->tree)
		return 0;
	k.tgid = w->tree;
	k.kind = kind | PREAUTH_TREE_FLAG;
	dl = bpf_map_lookup_elem(&preauth, &k);
	return dl && *dl > now;
}

/* preauth_drop_tgid: bpf_for_each_map_elem callback that deletes every preauth
 * grant belonging to the tgid in ctx. Used on process exit so a recycled tgid
 * cannot inherit a dead process's still-unexpired grant. */
static __attribute__((unused)) long preauth_drop_tgid(struct bpf_map *map,
						      const void *key, void *value, void *ctx)
{
	const struct preauth_key *k = key;
	if (preauth_kind_is_tree(k->kind) || (k->kind & PREAUTH_TREE_FLAG))
		return 0; /* keyed on a tree id, not a tgid */
	if (k->tgid == *(__u32 *)ctx)
		bpf_map_delete_elem(&preauth, (void *)key);
	return 0;
}

/* preauth_drop_inode: delete every file/exec grant whose target inode is the
 * (dev,ino) in ctx, across all tgids. Called when an inode is freed (unlink,
 * rename-over), so a grant resolved to that inode cannot outlive it and match a
 * DIFFERENT file that later reuses the inode number - the "swap at the same
 * path" the PreAuthorize contract warns is otherwise uncovered. Keyed on the
 * inode, not the path, so an unwatched accomplice freeing the file still
 * invalidates a watched process's grant. EV_CONNECT grants carry a v6 address
 * in tgt (not an inode) and are skipped. */
struct inode_drop_ctx {
	__u64 dev;
	__u64 ino;
};
static __attribute__((unused)) long preauth_drop_inode_cb(struct bpf_map *map,
							  const void *key, void *value, void *ctx)
{
	const struct preauth_key *k = key;
	const struct inode_drop_ctx *c = ctx;
	/* A tree-scoped exec/file grant names an inode exactly like a per-process
	 * one, so it is dropped with the inode too. */
	__u16 base = k->kind & ~PREAUTH_TREE_FLAG;
	if (base == EV_CONNECT || preauth_kind_is_tree(base))
		return 0; /* target is an address (or none), not an inode */
	__u64 dev, ino;
	__builtin_memcpy(&dev, k->tgt, 8);
	__builtin_memcpy(&ino, k->tgt + 8, 8);
	if (dev == c->dev && ino == c->ino)
		bpf_map_delete_elem(&preauth, (void *)key);
	return 0;
}
static __always_inline void preauth_drop_inode(__u64 dev, __u64 ino)
{
	struct inode_drop_ctx c = {dev, ino};
	bpf_for_each_map_elem(&preauth, preauth_drop_inode_cb, &c, 0);
}

/* enforcement_mode[0]: 1 = OBSERVE (policy denies recorded + allowed), else
 * ENFORCE. Integrity denials ignore this. */
struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, __u8);
} enforcement_mode SEC(".maps");

/* events: ring buffer of enforcement events to userspace. */
struct {
	__uint(type, BPF_MAP_TYPE_RINGBUF);
	/* 8 MiB: about 24,000 records. Sized against the event budget below: one
	 * tree's whole burst is a sixth of the ring, so one flooding tree cannot
	 * fill it on its own. */
	__uint(max_entries, 8 * 1024 * 1024);
} events SEC(".maps");

/* event: one record to userspace. The layout has no interior padding and is
 * mirrored field for field by bpfEvent in loader_linux.go - change both together.
 *
 * would_deny: 0 = denied, 1 = OBSERVE (computed deny, allowed through),
 *             2 = LEARNED (a learn-cgroup process did this; NO verdict was
 *                 computed and nothing was gated - see the learn plane below).
 * cgid:       the level-2 ancestor cgroup id (system.slice/<unit>), which is
 *             the workload identity userspace resolves to a unit name.
 * d*:         the destination of a net.connect event; dfamily 0 = none. */
struct event {
	__u32 pid;
	__u32 kind;
	__u64 dev;
	__u64 ino;
	__u64 cgid;
	__u32 uid;
	__u16 dport;
	__u8  dfamily;
	__u8  would_deny;
	__u8  daddr[16];
	char  comm[16];
	char  path[256];
	__u32 tree; /* the acting task's watch-tree id, 0 when it has none */
	__u32 root; /* tgid of that tree's root as watched (a label, see watch_val) */
	__u32 num;  /* kind-specific number: the signal (EV_SIGNAL), the socket
		     * family (EV_SOCKET_CREATE), the bpf() command (EV_BPF); else 0 */
	__u32 peer; /* the target tgid of a signal or ptrace; else 0 */
};

/* fdpass_cfg[0]: 1 = STRICT fd-passing for a fully watched process: any fd
 * arriving over SCM_RIGHTS, and any ancillary data sent on a unix socket, is
 * refused unless the tree holds an fd-pass approval. 0 (the default) keeps the
 * narrower rules: a received SOCKET is refused, a received write fd is judged
 * by the path rules, a read-only fd passes, and sending is not gated. The
 * switch only ever adds denials. */
struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, __u8);
} fdpass_cfg SEC(".maps");

static __always_inline int fdpass_strict(void)
{
	__u32 z = 0;
	__u8 *v = bpf_map_lookup_elem(&fdpass_cfg, &z);
	return v && *v;
}

#define EV_WD_DENY    0
#define EV_WD_OBSERVE 1
#define EV_WD_LEARNED 2
/* LEARNED, by a task whose mount namespace is not the host's. Its paths are
 * relative to that namespace (a container, or a private mount tree a process
 * built for itself), so userspace must not read them as host paths. */
#define EV_WD_LEARNED_NS 3

/* ev_dst: the destination of a connect, carried into the event. */
struct ev_dst {
	__u16 port;
	__u8  family; /* AF_INET / AF_INET6, 0 = unset */
	__u8  addr[16];
};

/* ---- learn plane ----------------------------------------------------------
 * Learning records what an UNWATCHED workload does so userspace can propose a
 * policy from it. It is strictly additive and strictly passive:
 *
 *   - it runs only where a hook has already decided "this process is not
 *     watched, return 0", so it can never change a verdict;
 *   - it computes no verdict and returns nothing to the hook;
 *   - it is keyed on the workload's cgroup (a systemd unit), not on a pid, so
 *     nothing is added to watched_pids and no process becomes "watched".
 *
 * A production service in a learn cgroup therefore keeps exactly the behaviour
 * of any other unwatched process - including the integrity floors it is NOT
 * subject to - while its exec / write-open / connect activity is recorded.
 *
 * learn_mode[0]   : 1 = learning on (set by the daemon only in OBSERVE posture)
 * learn_cgroups   : level-2 cgroup ids to learn from (written by userspace)
 * learn_seen      : LRU of (cgroup, kind, object) -> last emit time, so a hot
 *                   path (a database writing its WAL) emits once a minute per
 *                   distinct object instead of once per syscall. */
/* ev_dropped[0]: events lost: the ring buffer was full, or a learn cgroup was over its rate budget. */
struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, __u64);
} ev_dropped SEC(".maps");

#define LEARN_CG_LEVEL 2
#define LEARN_QUIET_NS (60ULL * 1000000000ULL)

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, __u8);
} learn_mode SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 4096);
	__type(key, __u64);
	__type(value, __u8);
} learn_cgroups SEC(".maps");

struct learn_key {
	__u64 cgid;
	__u64 a; /* dev, or the high half of the address */
	__u64 b; /* ino, or the low half of the address */
	__u32 kind;
	__u16 port;
	__u16 family;
};

struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__uint(max_entries, 32768);
	__type(key, struct learn_key);
	__type(value, __u64);
} learn_seen SEC(".maps");

/* learn_hostns[0]: the host mount namespace inum, written by userspace. 0 means
 * unknown, in which case every learned path is treated as foreign. */
struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, __u32);
} learn_hostns SEC(".maps");

/* learn_wd: the would_deny tag for a learned exec / file event - LEARNED when
 * the task sees the host's mount tree, LEARNED_NS otherwise. */
static __always_inline __u8 learn_wd(void)
{
	__u32 z = 0;
	__u32 *host = bpf_map_lookup_elem(&learn_hostns, &z);
	if (!host || !*host)
		return EV_WD_LEARNED_NS;
	struct task_struct *t = (struct task_struct *)bpf_get_current_task_btf();
	__u32 inum = BPF_CORE_READ(t, nsproxy, mnt_ns, ns.inum);
	return inum == *host ? EV_WD_LEARNED : EV_WD_LEARNED_NS;
}

/* learn_rate: a per-cgroup budget on learn records, so one workload cannot
 * flood the shared event ring (blinding the audit of watched processes) or
 * thrash the dedup table. LEARN_RATE_MAX records per cgroup per second; past
 * it the record is dropped and counted in ev_dropped, which userspace writes
 * out as a gap. The counter is racy across CPUs by design: it only has to be
 * roughly right. */
#define LEARN_RATE_MAX 64
#define LEARN_RATE_NS 1000000000ULL
struct learn_rate_val {
	__u64 window;
	__u64 count;
};
struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__uint(max_entries, 4096);
	__type(key, __u64);
	__type(value, struct learn_rate_val);
} learn_rate SEC(".maps");

/* learn_cg: the current task's learn cgroup id, or 0 when learning is off or
 * the task is not in a learn cgroup. */
static __always_inline __u64 learn_cg(void)
{
	__u32 z = 0;
	__u8 *on = bpf_map_lookup_elem(&learn_mode, &z);
	if (!on || !*on)
		return 0;
	__u64 cg = bpf_get_current_ancestor_cgroup_id(LEARN_CG_LEVEL);
	if (!cg)
		return 0;
	__u8 *in = bpf_map_lookup_elem(&learn_cgroups, &cg);
	return (in && *in) ? cg : 0;
}

/* learn_fresh: 1 when this key has not been emitted within the quiet window
 * AND the cgroup is inside its rate budget. The budget is checked before the
 * dedup table is touched, so a flooding cgroup cannot evict other workloads'
 * dedup entries either. */
static __always_inline int learn_fresh(struct learn_key *k)
{
	__u64 now = bpf_ktime_get_ns();
	__u64 *last = bpf_map_lookup_elem(&learn_seen, k);
	if (last && now - *last < LEARN_QUIET_NS)
		return 0;
	__u64 cg = k->cgid;
	struct learn_rate_val *rv = bpf_map_lookup_elem(&learn_rate, &cg);
	if (rv) {
		if (now - rv->window >= LEARN_RATE_NS) {
			rv->window = now;
			rv->count = 1;
		} else if (rv->count >= LEARN_RATE_MAX) {
			__u32 dz = 0;
			__u64 *dc = bpf_map_lookup_elem(&ev_dropped, &dz);
			if (dc)
				__sync_fetch_and_add(dc, 1);
			return 0;
		} else {
			rv->count++;
		}
	} else {
		struct learn_rate_val nv = { .window = now, .count = 1 };
		bpf_map_update_elem(&learn_rate, &cg, &nv, BPF_ANY);
	}
	bpf_map_update_elem(&learn_seen, k, &now, BPF_ANY);
	return 1;
}

/* ---- posture ------------------------------------------------------------ */

static __always_inline __u8 observe_on(void)
{
	__u32 z = 0;
	__u8 *m = bpf_map_lookup_elem(&enforcement_mode, &z);
	return m && *m == 1;
}

/* lsm_ret threads the prior LSM verdict: never override an existing deny. It is
 * called only when ret != 0 (another hook already denied), so it returns a
 * constant in-range deny rather than the raw ctx ret. Returning the ctx ret
 * directly is an unbounded scalar at program exit that the stricter verifier on
 * newer kernels rejects (observed: 7.0 rejects, 6.12 accepts; a register-level
 * clamp did not survive the compiler's sign-extension). A constant passes on
 * every kernel, and the exact prior errno (EACCES vs EPERM) is not
 * security-relevant: the deny is preserved either way. */
static __always_inline int lsm_ret(int ret)
{
	return ret ? -EPERM : 0;
}

/* ---- repeat suppression (HARDENING M4) -----------------------------------
 * One watched process looping on the same refused action would otherwise fill
 * the shared event ring, after which every event is lost - including a
 * DIFFERENT denial right after the flood. So each task may emit at most
 * EV_REPEAT_BURST identical events per repeat window; past that, an identical
 * event is not written to the ring at all and is counted in ev_suppressed
 * instead. The window starts at the first emit of a key and the next
 * identical event after it ends starts a new one, so a long-running repeat
 * stays visible (EV_REPEAT_BURST per window). A burst rather than one per
 * window because two different syscalls can produce byte-identical records
 * (O_RDWR and O_TRUNC are both a file.open of the path; sendto, sendmsg and a
 * UDP connect are all a net.connect), and because the same action repeated
 * right after a policy change is a new decision: at ordinary rates every one
 * of them is kept; only a flood is compressed. Only EVENTS are affected: every
 * verdict is computed and returned exactly as before.
 *
 * Identical means: the same pid, kind, would_deny, uid, inode (dev, ino),
 * destination (family, address, port), num, peer, policy generation AND the
 * same path / label bytes. The comparison is EXACT (no hash), so no crafted path can collide
 * with another and be suppressed in its place, and a hardlink name of an
 * already-reported inode is a different event.
 *
 * Storage is TASK-LOCAL: a task's recent keys live on the task and are read
 * and written only by programs running as that task. No other process can
 * evict them, fill them, or make the kernel suppress ITS events; a flooding
 * process can only cycle its own slots, which at worst turns its own
 * suppression off. If the storage cannot be had (allocation failure, a nested
 * emit on the same task) the event is emitted as before: the fallback is to
 * emit, never to suppress.
 *
 * Learned records (would_deny >= EV_WD_LEARNED) are exempt: the learn plane
 * already dedups them per cgroup (learn_seen, 60 s) and rate-limits them, and
 * a second layer could only lose a record learn_seen has already marked seen.
 *
 * ev_repeat_cfg[0]: the window in ns. 0 turns suppression off. The loader
 * writes the default (EV_REPEAT_DEFAULT_NS, 1 s) at load. */
#define EV_REPEAT_DEFAULT_NS 1000000000ULL
#define EV_REPEAT_BURST 16
#define EV_REP_SLOTS 8
#define EV_REP_PATH 256 /* == sizeof(struct event.path) */

struct ev_rep_key {
	__u64 dev;
	__u64 ino;
	__u8  daddr[16];
	__u32 pid;
	__u32 kind;
	__u32 num;
	__u32 peer;
	__u32 uid;
	__u16 dport;
	__u8  dfamily;
	__u8  wd;
	__u32 gen; /* policy_gen when the event was decided (see below) */
};

struct ev_rep_ent {
	__u64 at; /* bpf_ktime_get_ns when this key's window began; 0 = empty */
	__u32 n;  /* events of this key emitted in that window */
	__u32 pad;
	struct ev_rep_key k;
	char path[EV_REP_PATH]; /* zero padded, so equal bytes == equal label */
};

struct ev_rep {
	__u32 busy; /* set while this task is inside emit_all: a nested emit skips */
	__u32 next; /* round-robin victim when no slot holds the key */
	struct ev_rep_ent cur; /* the event being emitted now */
	struct ev_rep_ent slot[EV_REP_SLOTS];
};

struct {
	__uint(type, BPF_MAP_TYPE_TASK_STORAGE);
	__uint(map_flags, BPF_F_NO_PREALLOC);
	__type(key, int);
	__type(value, struct ev_rep);
} ev_repeat SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, __u64);
} ev_repeat_cfg SEC(".maps");

/* policy_gen[0]: bumped by the kernel every time the engine's own process
 * writes or deletes a map entry (core_bpf in guard.bpf.c, for the tgid in
 * policy_writer[0], which the loader writes at load). It is part of the repeat
 * key, so the same action repeated right after ANY policy change - a rule, an
 * approval, a posture switch, a watch - is a new event with a new window and
 * is never folded into a burst decided under the old policy. Map writes by any
 * other process do not bump it. */
struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, __u32);
} policy_gen SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, __u32);
} policy_writer SEC(".maps");

/* ev_suppressed[0]: identical events not written to the ring (see above). */
struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, __u64);
} ev_suppressed SEC(".maps");

/* ---- event budget (distinct-event floods) --------------------------------
 * Repeat suppression folds a flood of ONE event. A flood of DIFFERENT events
 * (a new path every time) folds nothing, so one tree could still fill the
 * shared ring and blind the record of every other tree. Each source therefore
 * has a token bucket: EV_BUDGET_BURST events at once, refilled at
 * EV_BUDGET_RATE per second. Past it an event is not written; it is counted,
 * per source and in ev_throttled, and the source's next event that is within
 * budget is preceded by one EV_GAP record that says how many were lost (num),
 * for which tree (tree, root) and which process (pid, comm). The record never
 * goes silent: what is lost is a count, not a fact that anything happened.
 *
 * A source is a watch tree (by tree id) for a watched task, else its cgroup.
 * Forking stays inside both, so a flooder cannot split itself into new
 * budgets; only userspace creates trees, and making cgroups needs privilege.
 *
 * Only EVENTS are affected: every verdict is computed and returned exactly as
 * before, and a deny is a deny whether or not its record was written. Learned
 * records (would_deny >= EV_WD_LEARNED) are exempt: the learn plane has its own
 * per-cgroup rate (learn_rate). The arithmetic is a GCRA in nanoseconds - credit
 * accrues with time up to the burst, each event costs 1e9/rate - so it is exact
 * in integers. The value is updated without atomics; concurrent CPUs of one
 * source can only make it roughly right, never let a flood through.
 *
 * ev_budget_cfg[0] = burst, [1] = rate per second; either 0 turns it off. The
 * loader writes the defaults at load. */
#define EV_BUDGET_BURST 4096
#define EV_BUDGET_RATE 2048
#define EV_BUDGET_SCOPE_TREE 1
#define EV_BUDGET_SCOPE_CGROUP 2

struct ev_budget_key {
	__u64 id;
	__u32 scope;
	__u32 pad;
};

struct ev_budget_val {
	__u64 last;    /* bpf_ktime_get_ns of the last refill */
	__u64 credit;  /* accrued nanoseconds, capped at burst * cost */
	__u64 dropped; /* events refused since the last gap record */
};

struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__uint(max_entries, 16384);
	__type(key, struct ev_budget_key);
	__type(value, struct ev_budget_val);
} ev_budget SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 2);
	__type(key, __u32);
	__type(value, __u64);
} ev_budget_cfg SEC(".maps");

/* ev_throttled[0]: events not written because their source was over budget. */
struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, __u64);
} ev_throttled SEC(".maps");

/* ev_budget_take: 1 when the event may be written, 0 when its source is over
 * budget (counted). *gap receives the count of this source's events refused
 * since its last gap record, to be written before this one. */
static __always_inline int ev_budget_take(__u64 *gap, struct watch_val *w)
{
	*gap = 0;
	__u32 i0 = 0, i1 = 1;
	__u64 *bp = bpf_map_lookup_elem(&ev_budget_cfg, &i0);
	__u64 *rp = bpf_map_lookup_elem(&ev_budget_cfg, &i1);
	if (!bp || !rp || !*bp || !*rp)
		return 1;
	__u64 burst = *bp, rate = *rp;
	if (rate > 1000000000ULL)
		rate = 1000000000ULL;
	if (burst > 1000000ULL)
		burst = 1000000ULL;
	__u64 cost = 1000000000ULL / rate;
	__u64 cap = burst * cost;
	struct ev_budget_key k = {};
	if (w && w->tree) {
		k.id = w->tree;
		k.scope = EV_BUDGET_SCOPE_TREE;
	} else {
		k.id = bpf_get_current_cgroup_id();
		k.scope = EV_BUDGET_SCOPE_CGROUP;
	}
	__u64 now = bpf_ktime_get_ns();
	struct ev_budget_val *v = bpf_map_lookup_elem(&ev_budget, &k);
	if (!v) {
		struct ev_budget_val nv = { .last = now, .credit = cap - cost, .dropped = 0 };
		/* No room to record the source (should not happen with LRU): let
		 * the event through, the closed direction for the record. */
		bpf_map_update_elem(&ev_budget, &k, &nv, BPF_ANY);
		return 1;
	}
	__u64 el = now > v->last ? now - v->last : 0;
	__u64 c = v->credit;
	c = (el >= cap || c + el >= cap) ? cap : c + el;
	v->last = now;
	if (c < cost) {
		v->credit = c;
		__sync_fetch_and_add(&v->dropped, 1);
		__u64 *t = bpf_map_lookup_elem(&ev_throttled, &i0);
		if (t)
			__sync_fetch_and_add(t, 1);
		return 0;
	}
	v->credit = c - cost;
	if (v->dropped)
		*gap = __sync_lock_test_and_set(&v->dropped, 0);
	return 1;
}

/* ev_gap_emit writes the EV_GAP record for n lost events of the current
 * task's source. A full ring loses it too, counted in ev_dropped as usual. */
static __always_inline void ev_gap_emit(__u32 pid, __u64 n, struct watch_val *w)
{
	struct event *e = bpf_ringbuf_reserve(&events, sizeof(*e), 0);
	if (!e) {
		__u32 dz = 0;
		__u64 *dc = bpf_map_lookup_elem(&ev_dropped, &dz);
		if (dc)
			__sync_fetch_and_add(dc, n + 1);
		return;
	}
	__builtin_memset(e, 0, sizeof(*e));
	e->pid = pid;
	e->kind = EV_GAP;
	__u64 cg = bpf_get_current_ancestor_cgroup_id(LEARN_CG_LEVEL);
	if (!cg)
		cg = bpf_get_current_cgroup_id();
	e->cgid = cg;
	e->uid = (__u32)bpf_get_current_uid_gid();
	e->num = n > 0xffffffffULL ? 0xffffffffU : (__u32)n;
	if (w) {
		e->tree = w->tree;
		e->root = w->root;
	}
	bpf_get_current_comm(&e->comm, sizeof(e->comm));
	__builtin_memcpy(e->path, "(throttled)", 12);
	bpf_ringbuf_submit(e, 0);
}

struct ev_rep_scan {
	struct ev_rep *st;
	__u64 now;
	__u64 win;
	__s32 idx; /* slot holding the same key, -1 = none */
	__s32 hit; /* that slot is inside its window AND past its burst */
	__s32 cont; /* that slot is inside its window, under its burst */
};

/* ev_rep_cmp: bpf_loop callback over the slots. Stops at the slot whose key
 * and path equal cur, and says whether it is inside its window, and if so
 * whether the burst is spent. */
static __attribute__((unused)) int ev_rep_cmp(__u64 idx, void *ctxp)
{
	struct ev_rep_scan *c = ctxp;
	struct ev_rep *st = c->st;
	if (!st || idx >= EV_REP_SLOTS)
		return 1;
	struct ev_rep_ent *s = &st->slot[idx];
	if (!s->at)
		return 0;
	const __u64 *a = (const __u64 *)&s->k;
	const __u64 *b = (const __u64 *)&st->cur.k;
	for (int i = 0; i < (int)(sizeof(struct ev_rep_key) / 8); i++)
		if (a[i] != b[i])
			return 0;
	a = (const __u64 *)s->path;
	b = (const __u64 *)st->cur.path;
	for (int i = 0; i < EV_REP_PATH / 8; i++)
		if (a[i] != b[i])
			return 0;
	c->idx = (__s32)idx;
	if (c->now - s->at < c->win) {
		if (s->n >= EV_REPEAT_BURST)
			c->hit = 1;
		else
			c->cont = 1;
	}
	return 1;
}

/* ev_str_size: the size to hand a string read for a path of plen bytes into a
 * buffer of cap bytes: plen + 1, capped at cap.
 *
 * Written unsigned, with the value hidden from the optimiser before the cap is
 * applied, on purpose. As a signed "plen + 1 < cap ? plen + 1 : cap" the
 * verifier's view of the result depended on the compiler: clang 19 emitted a
 * compare the verifier could bound, clang 18 and 21 sign-extended the result
 * afterwards and the verifier refused the read ("R2 min value is negative").
 * Unsigned, the result is zero-extended and its upper bound is the cap whatever
 * the compiler does. */
static __always_inline __u32 ev_str_size(int plen, __u32 cap)
{
	__u32 n = (__u32)plen + 1;
	barrier_var(n);
	if (n > cap)
		n = cap;
	return n;
}

/* ev_rep_enter: this task's suppression state with cur filled in, or NULL when
 * suppression is off or unavailable (then the caller emits as before). On a
 * non-NULL return busy is set and the caller MUST clear it on every path. */
static __always_inline struct ev_rep *ev_rep_enter(__u32 pid, __u32 kind, struct file_id id,
						   __u8 would_deny, const char *path, int plen,
						   const struct ev_dst *dst, __u32 num, __u32 peer)
{
	if (would_deny >= EV_WD_LEARNED)
		return 0;
	__u32 z = 0;
	__u64 *w = bpf_map_lookup_elem(&ev_repeat_cfg, &z);
	if (!w || !*w)
		return 0;
	struct task_struct *t = (struct task_struct *)bpf_get_current_task_btf();
	if (!t)
		return 0;
	struct ev_rep *st = bpf_task_storage_get(&ev_repeat, t, 0, BPF_LOCAL_STORAGE_GET_F_CREATE);
	if (!st || st->busy)
		return 0;
	st->busy = 1;
	__builtin_memset(&st->cur.k, 0, sizeof(st->cur.k));
	st->cur.k.dev = id.dev;
	st->cur.k.ino = id.ino;
	st->cur.k.pid = pid;
	st->cur.k.kind = kind;
	st->cur.k.num = num;
	st->cur.k.peer = peer;
	st->cur.k.uid = (__u32)bpf_get_current_uid_gid();
	st->cur.k.wd = would_deny;
	__u32 *gen = bpf_map_lookup_elem(&policy_gen, &z);
	st->cur.k.gen = gen ? *gen : 0;
	if (dst) {
		st->cur.k.dport = dst->port;
		st->cur.k.dfamily = dst->family;
		__builtin_memcpy(st->cur.k.daddr, dst->addr, sizeof(st->cur.k.daddr));
	}
	__builtin_memset(st->cur.path, 0, sizeof(st->cur.path));
	if (path && plen > 0) {
		/* plen + 1: see the matching read in emit_all. */
		bpf_probe_read_kernel_str(st->cur.path, ev_str_size(plen, EV_REP_PATH), path);
	}
	return st;
}

/* emit_full pushes one event; best-effort (drops under flood, which is the safe
 * direction - the deny still holds). An identical repeat past the burst inside
 * the window is suppressed BEFORE the ring reserve, so repeats never take ring space (see
 * repeat suppression above). dst, when set, is the destination of a connect. */
static __always_inline void emit_all(__u32 pid, __u32 kind, struct file_id id,
				     __u8 would_deny, const char *path, int plen,
				     const struct ev_dst *dst, __u32 num, __u32 peer)
{
	struct ev_rep *st = ev_rep_enter(pid, kind, id, would_deny, path, plen, dst, num, peer);
	struct ev_rep_scan sc = { .st = st, .idx = -1, .hit = 0, .cont = 0 };
	if (st) {
		__u32 z = 0;
		__u64 *w = bpf_map_lookup_elem(&ev_repeat_cfg, &z);
		sc.win = w ? *w : 0;
		sc.now = bpf_ktime_get_ns();
		bpf_loop(EV_REP_SLOTS, ev_rep_cmp, &sc, 0);
		if (sc.hit && sc.win) {
			__u64 *sp = bpf_map_lookup_elem(&ev_suppressed, &z);
			if (sp)
				__sync_fetch_and_add(sp, 1);
			st->busy = 0;
			return;
		}
	}
	struct watch_val *ew = watch_mark_fast();
	if (would_deny < EV_WD_LEARNED) {
		__u64 gap = 0;
		if (!ev_budget_take(&gap, ew)) {
			/* Over budget: not written, counted (see event budget). The
			 * key is not recorded as emitted either. */
			if (st)
				st->busy = 0;
			return;
		}
		if (gap)
			ev_gap_emit(pid, gap, ew);
	}
	struct event *e = bpf_ringbuf_reserve(&events, sizeof(*e), 0);
	if (!e) {
		/* The ring is full: the event is lost (the deny, if any, still
		 * holds). Count it so userspace can record the gap honestly. The
		 * key is NOT recorded as emitted, so the next identical event
		 * tries the ring again rather than being suppressed. */
		__u32 dz = 0;
		__u64 *dc = bpf_map_lookup_elem(&ev_dropped, &dz);
		if (dc)
			__sync_fetch_and_add(dc, 1);
		if (st)
			st->busy = 0;
		return;
	}
	e->pid = pid;
	e->kind = kind;
	e->dev = id.dev;
	e->ino = id.ino;
	__u64 cg = bpf_get_current_ancestor_cgroup_id(LEARN_CG_LEVEL);
	if (!cg)
		cg = bpf_get_current_cgroup_id();
	e->cgid = cg;
	e->uid = (__u32)bpf_get_current_uid_gid();
	e->dport = 0;
	e->dfamily = 0;
	__builtin_memset(e->daddr, 0, sizeof(e->daddr));
	if (dst) {
		e->dport = dst->port;
		e->dfamily = dst->family;
		__builtin_memcpy(e->daddr, dst->addr, sizeof(e->daddr));
	}
	e->would_deny = would_deny;
	e->tree = 0;
	e->root = 0;
	e->num = num;
	e->peer = peer;
	if (ew) {
		e->tree = ew->tree;
		e->root = ew->root;
	}
	bpf_get_current_comm(&e->comm, sizeof(e->comm));
	if (st) {
		/* The label was already read (and zero padded) into cur: copy it,
		 * and count this emit - in the open window of the slot that holds
		 * the key, else as a new window in that slot (its window ended) or
		 * in the round-robin victim. */
		bpf_probe_read_kernel(e->path, sizeof(e->path), st->cur.path);
		__u32 v = sc.idx >= 0 ? (__u32)sc.idx : st->next;
		if (sc.idx < 0)
			st->next = (st->next + 1) % EV_REP_SLOTS;
		if (v < EV_REP_SLOTS) {
			if (sc.cont) {
				st->slot[v].n++;
			} else {
				bpf_probe_read_kernel(&st->slot[v], sizeof(st->slot[v]), &st->cur);
				st->slot[v].at = sc.now ? sc.now : 1;
				st->slot[v].n = 1;
			}
		}
		st->busy = 0;
	} else {
		__builtin_memset(e->path, 0, sizeof(e->path));
	}
	if (!st && path && plen > 0) {
		/* plen + 1: the string read copies at most size-1 bytes and then
		 * terminates, so a LABEL passed with its strlen needs one more byte
		 * or it loses its last character ("(mknod" for "(mknod)"). A resolved
		 * path is passed with its terminator already counted; reading one
		 * byte further is harmless because the read stops at that NUL. */
		bpf_probe_read_kernel_str(e->path, ev_str_size(plen, sizeof(e->path)), path);
	}
	bpf_ringbuf_submit(e, 0);
}

static __always_inline void emit_full(__u32 pid, __u32 kind, struct file_id id,
				      __u8 would_deny, const char *path, int plen,
				      const struct ev_dst *dst)
{
	emit_all(pid, kind, id, would_deny, path, plen, dst, 0, 0);
}

static __always_inline void emit(__u32 pid, __u32 kind, struct file_id id,
				 __u8 would_deny, const char *path, int plen)
{
	emit_full(pid, kind, id, would_deny, path, plen, 0);
}

/* learn_obj_want: 1 when the current task is in a learn cgroup and this
 * (kind, inode) has not been recorded within the quiet window. Split from the
 * emit so the caller resolves a path only when a record will be written. */
static __always_inline int learn_obj_want(__u32 kind, struct file_id id)
{
	__u64 cg = learn_cg();
	if (!cg)
		return 0;
	struct learn_key k = {};
	k.cgid = cg;
	k.a = id.dev;
	k.b = id.ino;
	k.kind = kind;
	return learn_fresh(&k);
}

/* learn_dst: record a connect destination for a learn-cgroup task. */
static __always_inline void learn_dst(__u32 tgid, const struct ev_dst *dst)
{
	__u64 cg = learn_cg();
	if (!cg)
		return;
	struct learn_key k = {};
	k.cgid = cg;
	__builtin_memcpy(&k.a, dst->addr, 8);
	__builtin_memcpy(&k.b, dst->addr + 8, 8);
	k.kind = EV_CONNECT;
	k.port = dst->port;
	k.family = dst->family;
	if (!learn_fresh(&k))
		return;
	struct file_id z = {};
	emit_full(tgid, EV_CONNECT, z, EV_WD_LEARNED, 0, 0, dst);
}

/* ---- identity reader ---------------------------------------------------- */

/* ---- inode identity, btrfs-aware ------------------------------------------
 * Identity is (device, inode). For almost every filesystem the device is the
 * superblock's s_dev, which is also what stat(2) reports, so a rule resolved
 * in userspace with stat and a lookup made here agree.
 *
 * btrfs is the exception. One superblock holds many subvolumes, each with its
 * own inode-number space: the root directory of EVERY subvolume is inode 256,
 * and the first file made in each is 257. stat(2) tells them apart by
 * reporting a per-subvolume anonymous device (btrfs_getattr returns
 * root->anon_dev), while s_dev is one value for the whole filesystem. Keyed
 * on s_dev, a rule stat'ed in userspace would never match here (the deny is
 * missed), and two files in two subvolumes would be the same identity here (a
 * grant to one is a grant to the other). So for a btrfs inode the device is
 * the subvolume's anon_dev - exactly the device stat(2) reports.
 *
 * btrfs is usually a module, so its types live in the module's BTF and are
 * relocated only if the module was loaded when the engine was. Without them a
 * btrfs inode is keyed on s_dev with the top bit set (INODE_DEV_UNRESOLVED):
 * no userspace rule can be keyed on that value (the loader refuses to key a
 * btrfs file it cannot resolve the same way, see loader BtrfsIdentity), so an
 * inode grant cannot reach such a file and the closed defaults (quarantine,
 * write default-deny, path rules) still govern it. */
#define BTRFS_SUPER_MAGIC_ 0x9123683EUL
#define INODE_DEV_UNRESOLVED (1ULL << 63)

struct btrfs_root___eng {
	dev_t anon_dev;
} __attribute__((preserve_access_index));

struct btrfs_inode___eng {
	struct btrfs_root___eng *root;
	struct inode vfs_inode;
} __attribute__((preserve_access_index));

static __always_inline __u64 inode_dev(struct inode *inode)
{
	struct super_block *sb = BPF_CORE_READ(inode, i_sb);
	__u64 dev = (__u64)BPF_CORE_READ(sb, s_dev);
	if (BPF_CORE_READ(sb, s_magic) != BTRFS_SUPER_MAGIC_)
		return dev;
	if (!bpf_core_type_exists(struct btrfs_inode___eng))
		return dev | INODE_DEV_UNRESOLVED;
	/* container_of(inode, struct btrfs_inode, vfs_inode), with the member
	 * offset taken from the running module's BTF. */
	__u64 off = bpf_core_field_offset(struct btrfs_inode___eng, vfs_inode);
	struct btrfs_inode___eng *bi = (struct btrfs_inode___eng *)((char *)inode - off);
	struct btrfs_root___eng *root = BPF_CORE_READ(bi, root);
	if (!root)
		return dev | INODE_DEV_UNRESOLVED;
	__u64 ad = (__u64)BPF_CORE_READ(root, anon_dev);
	return ad ? ad : (dev | INODE_DEV_UNRESOLVED);
}

static __always_inline struct file_id inode_id(struct inode *inode)
{
	struct file_id id = {};
	if (!inode)
		return id;
	id.dev = inode_dev(inode);
	id.ino = (__u64)BPF_CORE_READ(inode, i_ino);
	return id;
}

/* file_identity reads (s_dev, i_ino) from a struct file. A zero return (both
 * fields 0) means "no stable on-disk identity" - a memfd, an anonymous inode,
 * or an unlinked file (i_nlink == 0). Callers treat that as deny for exec
 * (A1). */
static __always_inline struct file_id file_identity(struct file *f)
{
	struct file_id id = {};
	struct inode *inode = BPF_CORE_READ(f, f_inode);
	if (!inode)
		return id;
	/* i_nlink == 0 => deleted or memfd: refuse to grant it an identity. */
	unsigned int nlink = BPF_CORE_READ(inode, __i_nlink);
	if (nlink == 0)
		return id;
	return inode_id(inode);
}

/* file_identity_raw: (s_dev, i_ino) whether or not the file is still linked.
 * Used ONLY to look up denies: a deny must not be shed by unlinking the file
 * while holding it open and re-opening or exec'ing it through /proc/<pid>/fd.
 * (file_identity's zero for an unlinked file is what refuses to GRANT such a
 * file anything; that stays.) */
static __always_inline struct file_id file_identity_raw(struct file *f)
{
	return inode_id(BPF_CORE_READ(f, f_inode));
}

static __always_inline int id_is_zero(struct file_id id)
{
	return id.dev == 0 && id.ino == 0;
}

static __always_inline __u32 id_verdict(struct file_id id)
{
	__u32 *v = bpf_map_lookup_elem(&verdict_by_id, &id);
	return v ? *v : 0;
}

/* ---- fail-closed path resolution (HARDENING C1) -------------------------
 * The original enforcer treated a bpf_d_path error as allow (0), so any path
 * >= 256 bytes (which fails -ENAMETOOLONG) was ungated. Here a resolution error
 * is a HARD deny, reported to the caller so it denies regardless of posture.
 * Returns the resolved length (> 0) on success, or <= 0 on failure.
 *
 * bpf_d_path requires a TRUSTED kernel pointer, so it must be handed
 * &file->f_path directly (the embedded path of the trusted file arg), never a
 * pointer to a stack copy of the path. */
static __always_inline int resolve_file_path(struct file *f, char *buf, int cap)
{
	return bpf_d_path(&f->f_path, buf, cap);
}

#endif /* INTERPOSED_CORE_COMMON_BPF_H */
