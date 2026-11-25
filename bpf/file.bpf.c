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

/* MAY_WRITE from linux/fs.h, PROT_WRITE / MAP_SHARED from mman (all #defines,
 * not in BTF). A writable shared mapping is prot&PROT_WRITE with the mapping
 * type (flags & 0xf) being MAP_SHARED(1) or MAP_SHARED_VALIDATE(3); both have
 * bit 0x1 set, MAP_PRIVATE(2) does not. */
#define MAY_WRITE   0x00000002
#define MAY_READ    0x00000004
#define PROT_WRITE  0x2
#define MAP_SHARED  0x1
/* VM_SHARED / VM_WRITE from linux/mm.h: a mapping that can write back to the
 * file is VM_SHARED (a private mapping copies on write). */
#define VM_WRITE    0x00000002
#define VM_SHARED   0x00000008

char LICENSE[] SEC("license") = "GPL";

/* have_read_denied[0]: 1 when at least one inode is sealed ID_READ_DENIED, else
 * 0. The per-read file_permission hook consults it first so that a machine with
 * no confidential files configured (the common case) pays nothing on the read
 * hot path - only one array lookup - and the per-read identity check runs solely
 * when read-confidentiality is actually in use. Set by the loader. */
struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, __u8);
} have_read_denied SEC(".maps");

static __always_inline int read_denied_on(void)
{
	__u32 z = 0;
	__u8 *v = bpf_map_lookup_elem(&have_read_denied, &z);
	return v && *v;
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
	if (!watched_eff(tgid)) {
		/* Learn plane: a write-open by a workload in a learn cgroup is
		 * recorded with its path. Nothing is decided and nothing is gated;
		 * an unresolvable path is simply not recorded. */
		if ((BPF_CORE_READ(file, f_mode) & FMODE_WRITE) &&
		    learn_obj_want(EV_FILE_WRITE, id)) {
			struct file_scratch *ls = file_scratch();
			if (ls) {
				int ln = resolve_file_path(file, ls->p, sizeof(ls->p));
				if (ln > 0)
					emit_full(tgid, EV_FILE_WRITE, id, learn_wd(),
						  ls->p, ln, 0);
			}
		}
		return 0;
	}

	/* Read-confidentiality: a watched process may not open a read-sealed inode
	 * at all - read OR write - so the secret's contents never reach the agent.
	 * Posture-gated (observe records, enforce blocks), and scoped to watched
	 * processes so the daemon/operator keep their own access. Ranks below the
	 * global ID_DENIED check above. */
	if (id_verdict(id) & ID_READ_DENIED) {
		__u8 o = observe_on();
		emit(tgid, EV_FILE_OPEN, id, o, "(confidential)", 14);
		if (!o)
			return -EPERM;
	}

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
	/* An inode sealed ID_WRITE_DENIED is protected through every name, so an
	 * allowed path does not open it; this is what makes the protection survive
	 * a hardlink alias or an ancestor rename. An exec-approved inode
	 * (ID_ALLOW_EXEC) is write-protected too, so an approved binary cannot be
	 * rewritten in place and re-executed with different content. A path-deny
	 * protects as well. A scoped preauth still opens any of these. */
	__u32 idv = id_verdict(id);
	int wdeny = (idv & (ID_WRITE_DENIED | ID_ALLOW_EXEC)) != 0;
	if (file_path_verdict(s, (__u32)n) == 1 && !wdeny)
		return 0;
	if (preauth_ok(tgid, EV_FILE_WRITE, 0, (const __u8 *)&id))
		return 0;
	__u8 obs = observe_on();
	emit(tgid, EV_FILE_WRITE, id, obs, s->p, n);
	return obs ? 0 : -EPERM;
}

/* file_permission: the per-WRITE enforcement of the inode identity seal.
 *
 * The open-time hooks (file_open / file_receive) check the seal when a write fd
 * is OBTAINED. Two paths never re-enter them: a write fd opened while the file
 * was still allowed and sealed afterward, and any io_uring OP_WRITE /
 * OP_WRITE_FIXED to an already-open fd (io_uring submits without a syscall, but
 * its read/write ops still pass through security_file_permission). Both would
 * let a watched process keep writing a protected inode through a stale fd. This
 * hook re-checks the inode seal on every write so the protection holds for the
 * life of the fd, not only at open.
 *
 * It checks ONLY the identity seal (dev,ino): ID_DENIED, and the write seals
 * ID_WRITE_DENIED / ID_ALLOW_EXEC. It does NOT resolve a path - bpf_d_path is
 * not callable from file_permission, and per-write path resolution would be the
 * hot-path cost the docs warn about. Path-scoped allow/deny stays an open-time
 * decision; the inode seal is what must hold continuously. The hot path (a
 * write to an unsealed inode, or any read) returns after a mask test, a watch
 * lookup, and one identity lookup. */
SEC("lsm/file_permission")
int BPF_PROG(core_file_permission, struct file *file, int mask, int ret)
{
	if (ret != 0)
		return lsm_ret(ret);
	if (!file)
		return 0;
	int writing = (mask & MAY_WRITE) != 0;
	/* The read branch only runs when read-confidentiality is actually in use,
	 * so a machine with no confidential files pays a single array lookup and no
	 * per-read identity work. */
	int reading = (mask & MAY_READ) != 0 && read_denied_on();
	if (!writing && !reading)
		return 0;
	__u32 tgid = bpf_get_current_pid_tgid() >> 32;
	if (!watched_eff(tgid))
		return 0;
	struct file_id id = file_identity(file);
	__u32 idv = id_verdict(id);

	/* Read-confidentiality through an already-open / inherited / io_uring-read
	 * fd: file_open gates the OPEN, this gates a READ on a fd that never passed
	 * it. A scoped preauth opens it, mirroring the write seal. */
	if (reading && (idv & ID_READ_DENIED)) {
		if (!preauth_ok(tgid, EV_FILE_OPEN, 0, (const __u8 *)&id)) {
			__u8 o = observe_on();
			emit(tgid, EV_FILE_OPEN, id, o, "(confidential)", 14);
			if (!o)
				return -EPERM;
		}
	}
	if (!writing)
		return 0;

	if (idv & ID_DENIED) {
		emit(tgid, EV_FILE_WRITE, id, 0, "(denied-write)", 14);
		return -EPERM;
	}
	if (!(idv & (ID_WRITE_DENIED | ID_ALLOW_EXEC)))
		return 0; /* no inode seal: the open-time path decision stands */
	/* Sealed inode: a scoped preauth still opens it, mirroring file_open. */
	if (preauth_ok(tgid, EV_FILE_WRITE, 0, (const __u8 *)&id))
		return 0;
	__u8 obs = observe_on();
	emit(tgid, EV_FILE_WRITE, id, obs, "(sealed-write)", 14);
	return obs ? 0 : -EPERM;
}

/* file_truncate: ftruncate(2) acts on an already-open fd and goes through
 * security_file_truncate, NOT security_path_truncate (which core_path_truncate
 * hooks, and which only the path-based truncate(2) reaches). So a watched
 * process could shrink or zero a sealed inode through a writable fd - including
 * one opened before the seal - without the path_truncate gate ever firing.
 * Apply the same inode seal as file_permission. Path-scoped protection stays an
 * open-time decision: an fd writable enough to ftruncate was gated for its path
 * at file_open, so an identity-only check here is consistent. */
SEC("lsm/file_truncate")
int BPF_PROG(core_file_truncate, struct file *file, int ret)
{
	if (ret != 0)
		return lsm_ret(ret);
	if (!file)
		return 0;
	__u32 tgid = bpf_get_current_pid_tgid() >> 32;
	if (!watched_eff(tgid))
		return 0;
	struct file_id id = file_identity(file);
	__u32 idv = id_verdict(id);
	if (idv & ID_DENIED) {
		emit(tgid, EV_FILE_WRITE, id, 0, "(denied-ftrunc)", 15);
		return -EPERM;
	}
	if (!(idv & (ID_WRITE_DENIED | ID_ALLOW_EXEC)))
		return 0;
	if (preauth_ok(tgid, EV_FILE_WRITE, 0, (const __u8 *)&id))
		return 0;
	__u8 obs = observe_on();
	emit(tgid, EV_FILE_WRITE, id, obs, "(sealed-ftrunc)", 15);
	return obs ? 0 : -EPERM;
}

/* mmap_file: a writable SHARED mapping of a sealed inode is a write path that
 * stores straight to the page cache and never reaches file_permission, so the
 * per-write seal check above would miss it. A watched process that opened a
 * sealed inode O_RDWR before the seal (the same window file_permission closes
 * for write(2)) could otherwise map it MAP_SHARED|PROT_WRITE and mutate it
 * through memory. Gate the mapping with the same inode seal. A private mapping
 * copies on write and never reaches the file, so only MAP_SHARED is gated. */
SEC("lsm/mmap_file")
int BPF_PROG(core_mmap_file, struct file *file, unsigned long reqprot,
	     unsigned long prot, unsigned long flags, int ret)
{
	if (ret != 0)
		return lsm_ret(ret);
	if (!file)
		return 0; /* anonymous mapping: no inode */
	int writes_back = (prot & PROT_WRITE) && (flags & MAP_SHARED);
	/* A read-sealed inode must not be mapped at all: mmap page-cache reads
	 * never reach file_permission, so ANY mapping (even PROT_READ private)
	 * would expose the secret. Only consulted when the feature is in use. */
	int confidential = read_denied_on();
	if (!writes_back && !confidential)
		return 0; /* read/exec or private mapping, no confidential files: skip */
	__u32 tgid = bpf_get_current_pid_tgid() >> 32;
	if (!watched_eff(tgid))
		return 0;
	struct file_id id = file_identity(file);
	__u32 idv = id_verdict(id);
	if (confidential && (idv & ID_READ_DENIED)) {
		if (!preauth_ok(tgid, EV_FILE_OPEN, 0, (const __u8 *)&id)) {
			__u8 o = observe_on();
			emit(tgid, EV_FILE_OPEN, id, o, "(confidential)", 14);
			if (!o)
				return -EPERM;
		}
	}
	if (!writes_back)
		return 0; /* nothing more to do for a non-writeback mapping */
	if (idv & ID_DENIED) {
		emit(tgid, EV_FILE_WRITE, id, 0, "(denied-mmap)", 13);
		return -EPERM;
	}
	if (!(idv & (ID_WRITE_DENIED | ID_ALLOW_EXEC)))
		return 0; /* no inode seal: the open-time path decision stands */
	if (preauth_ok(tgid, EV_FILE_WRITE, 0, (const __u8 *)&id))
		return 0;
	__u8 obs = observe_on();
	emit(tgid, EV_FILE_WRITE, id, obs, "(sealed-mmap)", 13);
	return obs ? 0 : -EPERM;
}

/* file_mprotect: mmap_file gates a mapping created writable-shared, but a
 * watched process can instead map a sealed inode MAP_SHARED|PROT_READ (which
 * mmap_file lets pass) and then mprotect() it to PROT_WRITE, upgrading to a
 * writable shared mapping without re-entering mmap_file. That requires the
 * underlying fd to have been opened writable (the same pre-seal-open window),
 * so it is the mmap arm of the stale-fd seal gap. Gate the upgrade with the
 * same inode seal. Only a shared mapping can write back, so a private one is
 * left alone. */
SEC("lsm/file_mprotect")
int BPF_PROG(core_file_mprotect, struct vm_area_struct *vma, unsigned long reqprot,
	     unsigned long prot, int ret)
{
	if (ret != 0)
		return lsm_ret(ret);
	if (!(prot & PROT_WRITE))
		return 0; /* not upgrading to writable */
	unsigned long vmflags = BPF_CORE_READ(vma, vm_flags);
	if (!(vmflags & VM_SHARED))
		return 0; /* private mapping: writes COW, never hit the file */
	struct file *file = BPF_CORE_READ(vma, vm_file);
	if (!file)
		return 0; /* anonymous mapping: no inode */
	__u32 tgid = bpf_get_current_pid_tgid() >> 32;
	if (!watched_eff(tgid))
		return 0;
	struct file_id id = file_identity(file);
	__u32 idv = id_verdict(id);
	if (idv & ID_DENIED) {
		emit(tgid, EV_FILE_WRITE, id, 0, "(denied-mprot)", 14);
		return -EPERM;
	}
	if (!(idv & (ID_WRITE_DENIED | ID_ALLOW_EXEC)))
		return 0;
	if (preauth_ok(tgid, EV_FILE_WRITE, 0, (const __u8 *)&id))
		return 0;
	__u8 obs = observe_on();
	emit(tgid, EV_FILE_WRITE, id, obs, "(sealed-mprot)", 14);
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
	/* An inode write-sealed (ID_WRITE_DENIED) or exec-approved (ID_ALLOW_EXEC)
	 * is protected through every name, so an allowed path does not open it to
	 * mutation - this is what makes the protection survive a hardlink alias or
	 * an ancestor rename, and keeps an approved binary from being truncated or
	 * re-moded. Posture-gated like a path-deny; a scoped preauth still opens it.
	 * ID_DENIED is the hard case and is handled by the callers before here. */
	int wdeny = (id_verdict(id) & (ID_WRITE_DENIED | ID_ALLOW_EXEC)) != 0;
	if (file_path_verdict(s, len) == 1 && !wdeny)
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
	if (!watched_eff(tgid))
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
	if (!watched_eff(tgid))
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

/* drop_grants_if_permitted: once a remove is permitted at our layer, the inode
 * may be freed and its number reused, so drop any file/exec grant resolved to
 * it (across all tgids, watched or not) - a stale grant must not later match a
 * different file that reuses the number. The drop runs only on r == 0 (the
 * remove is allowed here, including OBSERVE would-denies that still proceed) so
 * an approved delete consults its own grant first and a denied attempt revokes
 * nothing. An unwatched accomplice's permitted unlink still invalidates,
 * because the gate returns 0 for an unwatched caller. */
static __always_inline int drop_grants_if_permitted(int r, struct file_id fid)
{
	if (r == 0 && fid.ino)
		preauth_drop_inode(fid.dev, fid.ino);
	return r;
}

SEC("lsm/path_unlink")
int BPF_PROG(core_path_unlink, struct path *dir, struct dentry *dentry)
{
	struct file_id fid = dentry_identity(dentry);
	int r = gate_mutation_at(dir, dentry, EV_FILE_DELETE);
	return drop_grants_if_permitted(r, fid);
}

SEC("lsm/path_rmdir")
int BPF_PROG(core_path_rmdir, struct path *dir, struct dentry *dentry)
{
	struct file_id fid = dentry_identity(dentry);
	int r = gate_mutation_at(dir, dentry, EV_FILE_DELETE);
	return drop_grants_if_permitted(r, fid);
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
	/* The victim: a rename ONTO an existing name frees that destination inode.
	 * Captured before the gates (no mutation has happened yet). */
	struct file_id vid = dentry_identity(new_dentry);
	/* Both ends must be permitted: the source leaves its subtree, the
	 * destination name is written. */
	int r = gate_mutation_at(old_dir, old_dentry, EV_FILE_WRITE);
	if (r)
		return r;
	r = gate_mutation_at(new_dir, new_dentry, EV_FILE_WRITE);
	if (r)
		return r;
	/* Both permitted: the rename will proceed and free the victim inode (if the
	 * destination existed). Drop its grants, like a permitted unlink. The source
	 * inode keeps its number and content under a new name, so its grant stays. */
	return drop_grants_if_permitted(0, vid);
}

SEC("lsm/path_link")
int BPF_PROG(core_path_link, struct dentry *old_dentry, struct path *new_dir,
	     struct dentry *new_dentry)
{
	/* A hardlink to a denied inode would alias it to a new name: deny
	 * regardless of where the new name lands. */
	__u32 tgid = bpf_get_current_pid_tgid() >> 32;
	if (!watched_eff(tgid))
		return 0;
	struct file_id oid = dentry_identity(old_dentry);
	if (id_verdict(oid) & ID_DENIED) {
		emit(tgid, EV_FILE_WRITE, oid, 0, "(denied)", 8);
		return -EPERM;
	}
	/* The write is the NEW name: gate it by path. */
	return gate_mutation_at(new_dir, new_dentry, EV_FILE_WRITE);
}

/* Creating an entry inside a protected subtree is a mutation of that namespace:
 * gate mkdir and mknod (directories, regular files, FIFOs, sockets, device
 * nodes) by the new entry's path, like the other mutation hooks. Without these
 * a watched process could populate a deny subtree even though content writes
 * into a created file stay gated by file_open. */
SEC("lsm/path_mkdir")
int BPF_PROG(core_path_mkdir, struct path *dir, struct dentry *dentry, umode_t mode)
{
	return gate_mutation_at(dir, dentry, EV_FILE_WRITE);
}

/* path_mknod cannot use bpf_d_path (not on the kernel's d_path allowlist), so it
 * cannot do the full path match path_mkdir does. mknod - of a device node,
 * FIFO, socket, OR a regular file (mknod(S_IFREG) plants an empty name without
 * ever hitting file_open, which is where regular-file writes are otherwise
 * gated) - is denied for a watched process under file-write default-deny (the
 * containment posture). Legitimate file creation uses open(O_CREAT), which is
 * path-gated at file_open; mknod is rare and does not need a path to refuse here. */
SEC("lsm/path_mknod")
int BPF_PROG(core_path_mknod, struct path *dir, struct dentry *dentry, umode_t mode,
	     unsigned int dev)
{
	__u32 tgid = bpf_get_current_pid_tgid() >> 32;
	if (!watched_eff(tgid))
		return 0;
	__u32 z = 0;
	__u8 *d = bpf_map_lookup_elem(&file_write_default, &z);
	if (d && *d == 1)
		return 0; /* write default-allow: not in containment */
	struct file_id id = dentry_identity(dentry);
	__u8 obs = observe_on();
	emit(tgid, EV_FILE_WRITE, id, obs, "(mknod)", 7);
	return obs ? 0 : -EPERM;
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
	if (!watched_eff(tgid))
		return 0;

	/* A read-sealed inode must not reach a watched process through an fd handed
	 * over a unix socket either, read-only fds included - otherwise an unwatched
	 * accomplice could open the secret and pass the read fd across. */
	if (id_verdict(id) & ID_READ_DENIED) {
		__u8 o = observe_on();
		emit(tgid, EV_FDPASS, id, o, "(confidential)", 14);
		if (!o)
			return -EPERM;
	}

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
	/* mutation_decide applies the inode write-seal (ID_WRITE_DENIED /
	 * ID_ALLOW_EXEC) as well as the path rules, so a received write fd to a
	 * sealed inode is refused even when its path is allowed - closing the
	 * accomplice-handoff this hook exists for against the inode seal. */
	return mutation_decide(s, (__u32)n, id, tgid, EV_FILE_WRITE);
}
