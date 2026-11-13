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
	__type(value, __u8);  /* 1 watched, 2 egress-only, 3 lite */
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
 * mirrors watched_pids (1 watched, 2 egress-only, 3 lite). */
struct {
	__uint(type, BPF_MAP_TYPE_TASK_STORAGE);
	__uint(map_flags, BPF_F_NO_PREALLOC);
	__type(key, int);
	__type(value, __u8);
} watched_task SEC(".maps");

/* watched_eff: the effective watched value for the CURRENT task. Checks, in
 * order: the watched_pids fast-path map (explicitly-watched roots, exec
 * re-records), the task-local watched_task mark (inherited at fork, overflow-
 * proof, reparent-proof), and finally - only while degraded - the legacy
 * bounded real_parent walk. The task-storage check is what closes the
 * exhaustion escape; the walk is kept as a secondary net for a retroactively
 * watched tree whose descendants predate the mark. */
static __always_inline __u8 watched_eff(__u32 tgid)
{
	__u8 *w = bpf_map_lookup_elem(&watched_pids, &tgid);
	if (w)
		return *w;
	struct task_struct *cur = (struct task_struct *)bpf_get_current_task_btf();
	if (cur) {
		__u8 *ts = bpf_task_storage_get(&watched_task, cur, 0, 0);
		if (ts)
			return *ts;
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
		__u8 *pw = bpf_map_lookup_elem(&watched_pids, &ptg);
		if (pw)
			return *pw;
		if (ptg <= 1)
			break; /* reached init */
	}
	return 0;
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

static __always_inline int preauth_ok(__u32 tgid, __u16 kind, __u16 port,
				      const __u8 *tgt16)
{
	struct preauth_key k = {};
	k.tgid = tgid;
	k.kind = kind;
	k.port = port;
	__builtin_memcpy(k.tgt, tgt16, 16);
	__u64 *dl = bpf_map_lookup_elem(&preauth, &k);
	return dl && *dl > bpf_ktime_get_ns();
}

/* preauth_drop_tgid: bpf_for_each_map_elem callback that deletes every preauth
 * grant belonging to the tgid in ctx. Used on process exit so a recycled tgid
 * cannot inherit a dead process's still-unexpired grant. */
static __attribute__((unused)) long preauth_drop_tgid(struct bpf_map *map,
						      const void *key, void *value, void *ctx)
{
	const struct preauth_key *k = key;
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
	if (k->kind == EV_CONNECT)
		return 0; /* target is an address, not an inode */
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
	__uint(max_entries, 256 * 1024);
} events SEC(".maps");

struct event {
	__u32 pid;
	__u32 kind;
	__u64 dev;
	__u64 ino;
	__u8  would_deny; /* OBSERVE: computed deny, allowed through */
	char  comm[16];
	char  path[256];
};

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

/* emit pushes one event; best-effort (drops under flood, which is the safe
 * direction - the deny still holds). HARDENING M4 adds a token bucket later. */
static __always_inline void emit(__u32 pid, __u32 kind, struct file_id id,
				 __u8 would_deny, const char *path, int plen)
{
	struct event *e = bpf_ringbuf_reserve(&events, sizeof(*e), 0);
	if (!e)
		return;
	e->pid = pid;
	e->kind = kind;
	e->dev = id.dev;
	e->ino = id.ino;
	e->would_deny = would_deny;
	bpf_get_current_comm(&e->comm, sizeof(e->comm));
	__builtin_memset(e->path, 0, sizeof(e->path));
	if (path && plen > 0) {
		int n = plen < (int)sizeof(e->path) ? plen : (int)sizeof(e->path) - 1;
		bpf_probe_read_kernel_str(e->path, n, path);
	}
	bpf_ringbuf_submit(e, 0);
}

/* ---- identity reader ---------------------------------------------------- */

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
	id.dev = (__u64)BPF_CORE_READ(inode, i_sb, s_dev);
	id.ino = (__u64)BPF_CORE_READ(inode, i_ino);
	return id;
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
