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

/* fs.h FMODE_* flags are #defines (not in BTF/vmlinux.h); define what we use. */
#define FMODE_WRITE 0x2

/* ---- identity (Workstream A1) -------------------------------------------
 * A file's stable identity is its superblock device + inode number, read in
 * kernel at decision time. Keying trust/quarantine on this instead of a path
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
 * compile.go (TrustExec/TrustOpen/Quarantine = 1<<0/1<<1/1<<2) and the loader;
 * a plain 0,1,2,3 enumeration silently breaks the `& ID_QUARANTINE` test
 * (3 overlaps the trust bits) - caught by the kernel-layer tests. */
enum id_verdict {
	ID_NONE       = 0,
	ID_TRUST_EXEC = 1 << 0, /* may be exec'd */
	ID_TRUST_OPEN = 1 << 1, /* may be opened */
	ID_QUARANTINE = 1 << 2, /* never exec, never open, never be a rename/link target */
};

/* trust_by_id / quarantine_by_id: identity-keyed decision maps. Per-kind trust
 * (H5: a file trusted to exec is not thereby trusted to open) is encoded in the
 * value, not by sharing one map across kinds. */
struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 65536);
	__type(key, struct file_id);
	__type(value, __u32); /* bitmask of enum id_verdict */
} trust_by_id SEC(".maps");

/* watched_pids: the registered agent roots. Membership is propagated on fork
 * (guard.bpf.c, C3) and only a *leader* exit removes it (C2). */
struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 65536);
	__type(key, __u32);   /* tgid */
	__type(value, __u8);  /* 1 watched, 2 egress-only, 3 lite */
} watched_pids SEC(".maps");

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
};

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
	__u32 *v = bpf_map_lookup_elem(&trust_by_id, &id);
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
