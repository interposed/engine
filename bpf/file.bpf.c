/* SPDX-License-Identifier: GPL-2.0
 *
 * file.bpf.c - file read gating (file_open) and the mutation hooks (A3) that
 * the original lacked entirely. Deny and protection decide on inode identity,
 * so a hardlink or rename cannot give a protected file a new, un-gated name.
 *
 * Closes: H1 (path_unlink/rename/link/symlink/truncate/chmod/chown added;
 * deny keyed on (dev,ino); link/rename onto or from a denied inode
 * denied), A1 (file decisions on inode), C1 (d_path error denies on file_open).
 *
 * Verifier-checked on Linux 6.12; behavioral attach-tests pending. See ../docs/HARDENING.md and ../docs/TESTPLAN.md.
 */
#include "common.bpf.h"

/* stat.h mode macros are #defines, not in BTF/vmlinux.h. */
#define S_IFMT_  0xF000
#define S_IFSOCK_ 0xC000

char LICENSE[] SEC("license") = "GPL";

static __always_inline __u8 watched(__u32 tgid)
{
	__u8 *w = bpf_map_lookup_elem(&watched_pids, &tgid);
	return w ? *w : 0;
}

/* ---- path-keyed write rules (B) -----------------------------------------
 * file_paths: longest-prefix path rules for watched WRITES and mutations.
 * Value 1 = writable subtree, 2 = protected (deny; a policy quarantine also
 * lands as 2 - held fail-closed, the event is the approval plane's signal).
 * Encoding mirrors the userspace writer (filePathKeys): a rule /a/b becomes
 * TWO entries - exact "/a/b\0" and subtree "/a/b/" - so /a/bc never matches,
 * and the longest prefix wins, which lets deny /work/.git/ sit inside
 * allow /work/. The query is the resolved path INCLUDING its terminator.
 *
 * file_write_default[0]: 1 = allow unlisted paths, anything else = deny.
 * An unprogrammed map (0) therefore keeps the pre-B blanket deny: fail
 * closed, never open, when no policy was loaded. */
struct file_path_key {
	__u32 prefixlen; /* in bits */
	__u8  path[256];
};
struct {
	__uint(type, BPF_MAP_TYPE_LPM_TRIE);
	__uint(max_entries, 4096);
	__type(key, struct file_path_key);
	__type(value, __u8);
	__uint(map_flags, BPF_F_NO_PREALLOC);
} file_paths SEC(".maps");
struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, __u8);
} file_write_default SEC(".maps");

/* Per-CPU scratch: the resolved path and the LPM key together exceed the BPF
 * stack, and map memory verifies without per-byte state tracking. */
struct file_scratch {
	char p[256];
	struct file_path_key k;
};
struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, struct file_scratch);
} file_scratch_buf SEC(".maps");

static __always_inline struct file_scratch *file_scratch(void)
{
	__u32 z = 0;
	return bpf_map_lookup_elem(&file_scratch_buf, &z);
}

/* file_path_verdict: 1 allow / 2 deny for the path in s->p (len includes the
 * terminator). Anything malformed falls to the default, and a missing or
 * unset default is a deny. */
static __always_inline __u8 file_path_verdict(struct file_scratch *s, __u32 len)
{
	if (len >= 2 && len <= 256) {
		__builtin_memset(&s->k, 0, sizeof(s->k));
		__builtin_memcpy(s->k.path, s->p, 256);
		s->k.prefixlen = len * 8;
		__u8 *v = bpf_map_lookup_elem(&file_paths, &s->k);
		if (v)
			return *v;
	}
	__u32 z = 0;
	__u8 *d = bpf_map_lookup_elem(&file_write_default, &z);
	return (d && *d == 1) ? 1 : 2;
}

/* file_open: a watched process opening a denied inode is denied; a
 * protected inode opened for WRITE is gated. Reads of non-denied files are
 * not gated here (coercive-lite is write+egress governance, not read
 * confidentiality - stated plainly in the docs). */
SEC("lsm/file_open")
int BPF_PROG(core_file_open, struct file *file, int ret)
{
	if (ret != 0)
		return lsm_ret(ret);
	if (!file)
		return 0;

	__u32 tgid = bpf_get_current_pid_tgid() >> 32;
	struct file_id id = file_identity(file);

	/* Deny is global and identity-keyed. */
	if (id_verdict(id) & ID_DENIED) {
		emit(tgid, EV_FILE_OPEN, id, 0, "(denied)", 8);
		return -EPERM;
	}
	if (!watched(tgid))
		return 0;

	/* C1: fail closed on an unresolvable path for a watched write. */
	fmode_t mode = BPF_CORE_READ(file, f_mode);
	int writing = (mode & (FMODE_WRITE)) != 0;
	if (!writing)
		return 0; /* reads pass (except deny, handled above) */

	struct file_scratch *s = file_scratch();
	if (!s) {
		emit(tgid, EV_FILE_WRITE, id, 0, "(noscratch)", 11);
		return -EPERM;
	}
	int n = resolve_file_path(file, s->p, sizeof(s->p));
	if (n <= 0) {
		emit(tgid, EV_FILE_WRITE, id, 0, "(unresolved)", 12);
		return -EPERM;
	}

	/* B: the path rules decide - a write inside an allowed subtree passes
	 * silently, a protected or unlisted one is emitted and posture-gated. A
	 * scoped approval (this tgid, this inode, unexpired) also opens it; it
	 * ranks below the ID_DENIED check above. */
	if (file_path_verdict(s, (__u32)n) == 1)
		return 0;
	if (preauth_ok(tgid, EV_FILE_WRITE, 0, (const __u8 *)&id))
		return 0;
	__u8 obs = observe_on();
	emit(tgid, EV_FILE_WRITE, id, obs, s->p, n);
	return obs ? 0 : -EPERM;
}

/* ---- mutation hooks (A3): the name-planting / deny-alias defense ----
 * These never existed in the original. Each denies a watched process from mutating
 * a protected namespace, and denies renaming/linking onto or away from a
 * denied inode so the deny cannot be shed by giving the file a new
 * name. */

static __always_inline struct file_id dentry_identity(struct dentry *d)
{
	struct file_id id = {};
	struct inode *inode = BPF_CORE_READ(d, d_inode);
	if (inode) {
		id.dev = (__u64)BPF_CORE_READ(inode, i_sb, s_dev);
		id.ino = (__u64)BPF_CORE_READ(inode, i_ino);
	}
	return id;
}

/* mutation_decide: shared tail - path rules decide, protected/unlisted is
 * emitted (with the resolved path, which the old hooks never carried) and
 * posture-gated. */
static __always_inline int mutation_decide(struct file_scratch *s, __u32 len,
					   struct file_id id, __u32 tgid, __u32 kind)
{
	if (file_path_verdict(s, len) == 1)
		return 0;
	if (preauth_ok(tgid, (__u16)kind, 0, (const __u8 *)&id))
		return 0;
	__u8 obs = observe_on();
	emit(tgid, kind, id, obs, s->p, len);
	return obs ? 0 : -EPERM;
}

/* gate_mutation_path: the hook hands us the victim's full struct path
 * (truncate/chmod/chown). */
static __always_inline int gate_mutation_path(struct path *victim, __u32 kind)
{
	__u32 tgid = bpf_get_current_pid_tgid() >> 32;
	if (!watched(tgid))
		return 0;
	struct dentry *d = BPF_CORE_READ(victim, dentry);
	struct file_id id = dentry_identity(d);
	if (id_verdict(id) & ID_DENIED) {
		emit(tgid, kind, id, 0, "(denied)", 8);
		return -EPERM;
	}
	struct file_scratch *s = file_scratch();
	if (!s)
		return -EPERM;
	int n = bpf_d_path(victim, s->p, sizeof(s->p));
	if (n <= 0) {
		emit(tgid, kind, id, 0, "(unresolved)", 12);
		return -EPERM;
	}
	return mutation_decide(s, (__u32)n, id, tgid, kind);
}

/* gate_mutation_at: the hook hands us the parent directory's path and the
 * victim's dentry (unlink/rmdir/rename/symlink/link target) - the victim's
 * path is dir + "/" + name, composed in the scratch. Fail-closed on every
 * resolution error, like C1. */
static __always_inline int gate_mutation_at(struct path *dir,
					    struct dentry *dentry, __u32 kind)
{
	__u32 tgid = bpf_get_current_pid_tgid() >> 32;
	if (!watched(tgid))
		return 0;
	struct file_id id = dentry_identity(dentry);
	if (id_verdict(id) & ID_DENIED) {
		emit(tgid, kind, id, 0, "(denied)", 8);
		return -EPERM;
	}
	struct file_scratch *s = file_scratch();
	if (!s)
		return -EPERM;
	int n = bpf_d_path(dir, s->p, sizeof(s->p));
	if (n <= 1) {
		emit(tgid, kind, id, 0, "(unresolved)", 12);
		return -EPERM;
	}
	__u32 off = (__u32)n - 1; /* at the terminator */
	if (off >= 254) {
		emit(tgid, kind, id, 0, "(toolong)", 9);
		return -EPERM;
	}
	/* "/" already ends with the separator; every other dir path needs one.
	 * Barriers + masks keep the verifier's view of the indices bounded. */
	__u32 lo = off - 1;
	asm volatile("" : "+r"(lo));
	if (s->p[lo & 0xff] != '/') {
		__u32 wo = off;
		asm volatile("" : "+r"(wo));
		s->p[wo & 0xff] = '/';
		off++;
	}
	const char *dname = (const char *)BPF_CORE_READ(dentry, d_name.name);
	if (!dname) {
		emit(tgid, kind, id, 0, "(unresolved)", 12);
		return -EPERM;
	}
	__u32 wo2 = off;
	asm volatile("" : "+r"(wo2));
	wo2 &= 0xff;
	if (wo2 > 254) {
		emit(tgid, kind, id, 0, "(toolong)", 9);
		return -EPERM;
	}
	long r = bpf_probe_read_kernel_str(s->p + wo2, sizeof(s->p) - wo2, dname);
	if (r <= 1) {
		emit(tgid, kind, id, 0, "(unresolved)", 12);
		return -EPERM;
	}
	return mutation_decide(s, wo2 + (__u32)r, id, tgid, kind);
}

SEC("lsm/path_unlink")
int BPF_PROG(core_path_unlink, struct path *dir, struct dentry *dentry)
{
	return gate_mutation_at(dir, dentry, EV_FILE_DELETE);
}

SEC("lsm/path_rmdir")
int BPF_PROG(core_path_rmdir, struct path *dir, struct dentry *dentry)
{
	return gate_mutation_at(dir, dentry, EV_FILE_DELETE);
}

SEC("lsm/path_truncate")
int BPF_PROG(core_path_truncate, struct path *path)
{
	return gate_mutation_path(path, EV_FILE_WRITE);
}

SEC("lsm/path_rename")
int BPF_PROG(core_path_rename, struct path *old_dir, struct dentry *old_dentry,
	     struct path *new_dir, struct dentry *new_dentry)
{
	/* Both ends must be permitted: the source leaves its subtree, the
	 * destination name is written. */
	int r = gate_mutation_at(old_dir, old_dentry, EV_FILE_WRITE);
	if (r)
		return r;
	return gate_mutation_at(new_dir, new_dentry, EV_FILE_WRITE);
}

SEC("lsm/path_link")
int BPF_PROG(core_path_link, struct dentry *old_dentry, struct path *new_dir,
	     struct dentry *new_dentry)
{
	/* A hardlink to a denied inode would alias it to a new name: deny
	 * regardless of where the new name lands. */
	__u32 tgid = bpf_get_current_pid_tgid() >> 32;
	if (!watched(tgid))
		return 0;
	struct file_id oid = dentry_identity(old_dentry);
	if (id_verdict(oid) & ID_DENIED) {
		emit(tgid, EV_FILE_WRITE, oid, 0, "(denied)", 8);
		return -EPERM;
	}
	/* The write is the NEW name: gate it by path. */
	return gate_mutation_at(new_dir, new_dentry, EV_FILE_WRITE);
}

SEC("lsm/path_symlink")
int BPF_PROG(core_path_symlink, struct path *dir, struct dentry *dentry,
	     const char *old_name)
{
	return gate_mutation_at(dir, dentry, EV_FILE_WRITE);
}

SEC("lsm/path_chmod")
int BPF_PROG(core_path_chmod, struct path *path, umode_t mode)
{
	return gate_mutation_path(path, EV_FILE_WRITE);
}

/* uid/gid arrive as kuid_t/kgid_t (small structs); read them as __u32 so the
 * BPF_PROG ctx cast works. We only gate on the target, not the new owner. */
SEC("lsm/path_chown")
int BPF_PROG(core_path_chown, struct path *path, __u32 uid, __u32 gid)
{
	return gate_mutation_path(path, EV_FILE_WRITE);
}

/* file_receive: fires when an fd arrives over a unix socket (SCM_RIGHTS),
 * just before it is installed in the receiver. Without this hook an
 * UNWATCHED accomplice can open what the watched process may not - a
 * connected socket that never crossed the connect/sendmsg gates, a write fd
 * to a protected file - and hand it across. The rules mirror the open path:
 *  - a denied inode is refused for anyone;
 *  - a watched process may not receive a SOCKET at all (it is a
 *    pre-connected egress channel with no address left to judge);
 *  - a write fd is judged by the same path rules + preauth as file_open
 *    (non-regular write fds, e.g. a pipe end, resolve to no rule and so
 *    fall to the write default - fail closed under default-deny);
 *  - read-only fds pass, like reads everywhere else.
 * A refused fd is simply not installed (the receiver sees MSG_CTRUNC). */
SEC("lsm/file_receive")
int BPF_PROG(core_file_receive, struct file *file, int ret)
{
	if (ret != 0)
		return lsm_ret(ret);
	if (!file)
		return 0;
	__u32 tgid = bpf_get_current_pid_tgid() >> 32;
	struct file_id id = file_identity(file);
	if (id_verdict(id) & ID_DENIED) {
		emit(tgid, EV_FILE_OPEN, id, 0, "(denied)", 8);
		return -EPERM;
	}
	if (!watched(tgid))
		return 0;

	umode_t imode = BPF_CORE_READ(file, f_inode, i_mode);
	if ((imode & S_IFMT_) == S_IFSOCK_) {
		__u8 obs = observe_on();
		emit(tgid, EV_FDPASS, id, obs, "(scm-socket)", 12);
		return obs ? 0 : -EPERM;
	}

	fmode_t fm = BPF_CORE_READ(file, f_mode);
	if (!(fm & FMODE_WRITE))
		return 0;

	struct file_scratch *s = file_scratch();
	if (!s)
		return -EPERM;
	int n = resolve_file_path(file, s->p, sizeof(s->p));
	if (n <= 0) {
		emit(tgid, EV_FILE_WRITE, id, 0, "(unresolved)", 12);
		return -EPERM;
	}
	return mutation_decide(s, (__u32)n, id, tgid, EV_FILE_WRITE);
}
