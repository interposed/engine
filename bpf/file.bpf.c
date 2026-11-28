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
#define FMODE_CREATED_ 0x100000 /* linux/fs.h: this open created the file */
#define FMODE_EXEC_FLAG_ 0x20   /* __FMODE_EXEC in f_flags: opened by execve */
#define O_TRUNC_ 0x200          /* asm-generic/fcntl.h (x86, arm64) */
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
struct path_grant_key {
	__u32 tree; /* watch-tree id (never reused) */
	__u32 kind; /* EV_FILE_WRITE or EV_FILE_DELETE */
	char  path[256]; /* the resolved path, zero padded */
};
struct file_scratch {
	char p[256];
	struct file_path_key k;
	struct path_grant_key g;
	/* A quiet-path arrival noticed by a path_* hook and not yet acted on. The
	 * path hooks run BEFORE the kernel's own permission checks, so writing
	 * state there would let a caller who is about to be refused (no write
	 * permission on the directory) seal a file of its choosing. They only
	 * note the arrival here; the matching inode_* hook, which the kernel
	 * calls after those checks, does the write. Per task, so it cannot be
	 * consumed by another task's operation. */
	__u32 pend_kind; /* 0 none, PEND_SEAL, PEND_RESERVE */
	__u32 pend_bits; /* PEND_SEAL: the seal bits the arriving name carries */
	__u64 pend_dev;
	__u64 pend_ino;
	/* The second arrival of a RENAME_EXCHANGE: the inode at the NEW name
	 * lands on the OLD name. pend2_bits == 0: none. */
	__u32 pend2_bits;
	__u64 pend2_dev;
	__u64 pend2_ino;
	/* A create at a listed name: the seal bits its file is to carry, kept
	 * from path_mknod until the file exists (file_open with FMODE_CREATED
	 * for open(O_CREAT), path_post_mknod for mknod(2)). */
	__u32 resv_bits;
};
#define PEND_SEAL    1 /* rename / link: seal (pend_dev, pend_ino) */
#define PEND_RESERVE 2 /* create: reserve room for the seal of the new file */
#define PEND_ALIAS   3 /* link by an unwatched task: mark (pend_dev, pend_ino) ID_ALIASED */

/* ---- path grants -----------------------------------------------------------
 * path_grant: an expiring approval for a watch TREE to perform one write-class
 * kind on one exact PATH. Unlike a preauth (which names an inode and so needs
 * the file to exist) this names the path, so it can approve creating a file
 * that does not exist yet, and it stays with the name if the file is replaced.
 * The value is a CLOCK_MONOTONIC deadline compared at every lookup.
 *
 * What each kind opens, for exactly that path and nothing beneath it:
 *   EV_FILE_WRITE  - open for write (create included), truncate by path,
 *                    mkdir, mknod of a regular file / FIFO / socket, symlink,
 *                    the NEW name of a hardlink, chmod, chown, and EITHER END
 *                    of a rename (a rename needs both ends permitted, each by
 *                    a path rule or by its own grant).
 *   EV_FILE_DELETE - unlink and rmdir.
 * These are the kinds the hooks emit for those operations, so a grant answers
 * exactly the (kind, path) an event asked about.
 *
 * Rank: an ALLOW source, consulted where a preauth is - after the denied-inode
 * check, the silent deny list and the mount-namespace requirement, never
 * instead of them. It opens a path-deny for the approved tree. It does NOT
 * open a sealed inode (write-sealed, exec-approved, aliased): it names a path,
 * and a path can be given to any file by hardlinking it, so only an approval
 * of the inode itself (preauth) opens a seal. Being keyed on a path it is as
 * alias-able as a path rule in a foreign mount namespace; the mount-namespace
 * requirement closes that, and it is checked first.
 * Written only by userspace (Loader.PreAuthorizePath). */
struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 1024);
	__type(key, struct path_grant_key);
	__type(value, __u64);
} path_grant SEC(".maps");
/* The scratch is TASK-LOCAL storage, not a per-CPU slot. These hooks fill
 * s->p with the path, make further helper calls, and only then build the key
 * they decide on from it. A BPF-LSM program can be preempted in between (it
 * is, on a fully preemptible kernel), and a second task entering the same
 * hook on that CPU would overwrite a per-CPU slot: this task would then be
 * judged on the OTHER task's path - a denied write passing as an allowed one.
 * A task's own storage cannot be written by another task, and a task is never
 * inside two of these hooks at once. If the storage cannot be allocated the
 * callers fail closed, as they always did for a missing scratch. */
struct {
	__uint(type, BPF_MAP_TYPE_TASK_STORAGE);
	__uint(map_flags, BPF_F_NO_PREALLOC);
	__type(key, int);
	__type(value, struct file_scratch);
} file_task_scratch SEC(".maps");

static __always_inline struct file_scratch *file_scratch(void)
{
	struct task_struct *t = (struct task_struct *)bpf_get_current_task_btf();
	if (!t)
		return 0;
	return bpf_task_storage_get(&file_task_scratch, t, 0, BPF_LOCAL_STORAGE_GET_F_CREATE);
}

/* path_grant_ok: 1 when the acting task's tree holds an unexpired grant of
 * kind for the path in s->p. */
static __always_inline int path_grant_ok(struct file_scratch *s, __u32 kind)
{
	struct watch_val *w = watch_mark_fast();
	if (!w || !w->tree)
		return 0;
	__u32 tree = w->tree;
	__builtin_memset(&s->g, 0, sizeof(s->g));
	s->g.tree = tree;
	s->g.kind = kind;
	if (bpf_probe_read_kernel_str(s->g.path, sizeof(s->g.path), s->p) <= 1)
		return 0;
	__u64 *dl = bpf_map_lookup_elem(&path_grant, &s->g);
	return dl && *dl > bpf_ktime_get_ns();
}

/* foreign_ns_deny: the mount-namespace requirement for a write-class
 * operation. Hard in either posture, recorded with the kind the operation
 * would have had. */
static __always_inline int foreign_ns_deny(__u32 tgid, __u32 kind, struct file_id id)
{
	if (!foreign_mntns())
		return 0;
	emit(tgid, kind, id, 0, "(foreign-mntns)", 15);
	return 1;
}

/* ---- silent path deny ------------------------------------------------------
 * quiet_paths: exact paths a watched process may not open at all, refused with
 * -EPERM in either posture and WITHOUT an event. Same key encoding as
 * file_paths, but only the exact entry ("/a/b\0") is ever written, so an LPM
 * hit is an exact-path hit. It is the path half of the silent deny; the inode
 * half is ID_QUIET_DENIED in verdict_by_id, which the loader sets on whatever
 * the path names when the rule is added. The inode bit is what survives a
 * rename or a hardlink alias; the path entry is what covers a file that did not
 * exist yet, or that was deleted and re-created at the same name.
 *
 * have_quiet_paths[0]: 1 while at least one path entry exists. Only then does
 * a watched READ pay for a path resolution; otherwise the read hot path is
 * unchanged. Set and cleared by the loader. */
struct {
	__uint(type, BPF_MAP_TYPE_LPM_TRIE);
	__uint(max_entries, 4096);
	__type(key, struct file_path_key);
	__type(value, __u8);
	__uint(map_flags, BPF_F_NO_PREALLOC);
} quiet_paths SEC(".maps");
struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, __u8);
} have_quiet_paths SEC(".maps");

static __always_inline int quiet_paths_on(void)
{
	__u32 z = 0;
	__u8 *v = bpf_map_lookup_elem(&have_quiet_paths, &z);
	return v && *v;
}

/* ---- confidential paths -------------------------------------------------------
 * conf_paths: exact paths a policy marks Confidential. The inode half of read
 * confidentiality (ID_READ_DENIED) is put by the loader on whatever the path
 * names when the policy is programmed; a secret is usually REPLACED, though,
 * not edited (write a temp file and rename it over, or delete and re-create),
 * and the new file is a new inode with no seal. So, like the quiet list, the
 * name is listed too: a file that arrives at it - created there, renamed or
 * exchanged or hardlinked there, by any process - is sealed ID_READ_DENIED, and
 * a watched open of the name is treated as a read-sealed open (and seals what
 * it finds). Unlike the quiet list it is policy: posture-gated, with an
 * event, and a scoped open approval opens it. Same key encoding as
 * file_paths, exact entries only. have_conf_paths[0] = 1 while non-empty. */
struct {
	__uint(type, BPF_MAP_TYPE_LPM_TRIE);
	__uint(max_entries, 4096);
	__type(key, struct file_path_key);
	__type(value, __u8);
	__uint(map_flags, BPF_F_NO_PREALLOC);
} conf_paths SEC(".maps");
struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, __u8);
} have_conf_paths SEC(".maps");

static __always_inline int conf_paths_on(void)
{
	__u32 z = 0;
	__u8 *v = bpf_map_lookup_elem(&have_conf_paths, &z);
	return v && *v;
}

/* listed_on: a quiet or a confidential name exists, so names are looked up. */
static __always_inline int listed_on(void)
{
	return quiet_paths_on() || conf_paths_on();
}

/* quiet_path_hit: 1 when the path in s->p (len includes the terminator) is on
 * the silent deny list. */
static __always_inline int quiet_path_hit(struct file_scratch *s, __u32 len)
{
	if (len < 2 || len > 256)
		return 0;
	__builtin_memset(&s->k, 0, sizeof(s->k));
	__builtin_memcpy(s->k.path, s->p, 256);
	s->k.prefixlen = len * 8;
	return bpf_map_lookup_elem(&quiet_paths, &s->k) != 0;
}

/* listed_bits: the seal an inode at the path in s->p is to carry -
 * ID_QUIET_DENIED for a quiet path, ID_READ_DENIED for a confidential one,
 * both, or 0. */
static __always_inline __u32 listed_bits(struct file_scratch *s, __u32 len)
{
	if (len < 2 || len > 256)
		return 0;
	__builtin_memset(&s->k, 0, sizeof(s->k));
	__builtin_memcpy(s->k.path, s->p, 256);
	s->k.prefixlen = len * 8;
	__u32 b = 0;
	if (quiet_paths_on() && bpf_map_lookup_elem(&quiet_paths, &s->k))
		b |= ID_QUIET_DENIED;
	if (conf_paths_on() && bpf_map_lookup_elem(&conf_paths, &s->k))
		b |= ID_READ_DENIED;
	return b;
}

/* quiet_seal: put the inode half of the silent deny on id, from the kernel.
 *
 * The loader seals whatever inode a listed path names when the rule is added.
 * A file that arrives at the path LATER - created there, renamed there (the
 * write-temp-then-rename every editor and credential refresher does), or
 * hardlinked there - would otherwise be covered by the path entry alone, and a
 * path entry is shed by giving the file another name. So the engine seals the
 * inode at the moment it is seen at a listed path:
 *   - created there by ANY process (file_open with FMODE_CREATED);
 *   - renamed or hardlinked there by ANY process (path_rename, path_link);
 *   - opened there by a watched process (core_file_open's path-half hit).
 * From then on the deny follows the inode through any later rename or link.
 * Not covered, and left to the loader re-applying the list: a listed file that
 * comes into place because an ANCESTOR directory was renamed over.
 * The seal only ever adds a deny for watched processes; it cannot open
 * anything. It also arms the per-read flag the fd-based hooks look at. */
/* ---- path guards --------------------------------------------------------------
 * A path-keyed protection (a write-deny rule, a quiet path) holds only while
 * the protected name still leads to the protected thing. Renaming a directory
 * ABOVE it moves the whole subtree to a name the rule does not cover; renaming
 * something else INTO one of those names plants a different tree under the
 * rule. path_guard lists, as exact paths, every protected path and every
 * ancestor directory of one (the loader derives it from the rules). A fully
 * watched process may not rename a listed path, nor rename or exchange
 * anything onto one: value 1 = guards a deny rule (refused like the deny it
 * protects: an event, posture-gated), value 2 = guards a quiet path (hard,
 * silent). No approval opens it - an approval for one name must not be a way
 * to move a rule's subtree. The same list switches on the mount gate below:
 * a bind mount of an ancestor is the same move by another route.
 * have_path_guard[0] = 1 while the list is non-empty. */
struct {
	__uint(type, BPF_MAP_TYPE_LPM_TRIE);
	__uint(max_entries, 16384);
	__type(key, struct file_path_key);
	__type(value, __u8);
	__uint(map_flags, BPF_F_NO_PREALLOC);
} path_guard SEC(".maps");
struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, __u8);
} have_path_guard SEC(".maps");

static __always_inline int path_guards_on(void)
{
	__u32 z = 0;
	__u8 *v = bpf_map_lookup_elem(&have_path_guard, &z);
	return v && *v;
}

/* quiet_seal_fail[0]: how many times an inode that arrived at a listed path
 * could NOT be sealed (the verdict map was full). Each one was refused where
 * the operation could still be refused; the counter is for the cases that
 * could not be (see core_file_open) and for the operator. */
struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, __u64);
} quiet_seal_fail SEC(".maps");

static __always_inline void quiet_seal_failed(void)
{
	__u32 z = 0;
	__u64 *c = bpf_map_lookup_elem(&quiet_seal_fail, &z);
	if (c)
		__sync_fetch_and_add(c, 1);
}

/* Returns 0 when the inode carries the seal on return, -1 when it could not
 * be written (the verdict map is full). */
static __always_inline int seal_bits(struct file_id id, __u32 bits)
{
	if (!id.ino || !bits)
		return 0;
	__u32 nv = bits;
	__u32 *cur = bpf_map_lookup_elem(&verdict_by_id, &id);
	if (cur) {
		if ((*cur & bits) == bits)
			return 0;
		nv |= *cur;
	}
	if (bpf_map_update_elem(&verdict_by_id, &id, &nv, BPF_ANY)) {
		quiet_seal_failed();
		return -1;
	}
	__u32 z = 0;
	__u8 one = 1;
	bpf_map_update_elem(&have_read_denied, &z, &one, BPF_ANY);
	return 0;
}

static __always_inline int quiet_seal(struct file_id id)
{
	return seal_bits(id, ID_QUIET_DENIED);
}

/* quiet_name_listed: 1 when dir + "/" + the dentry's name is a silently denied
 * path, 0 when it is not or cannot be resolved (the path entry still covers
 * opens in that case). via_kfunc picks the resolver, as in
 * gate_mutation_at_impl. */
extern int bpf_path_d_path(struct path *path, char *buf, size_t buf__sz) __weak __ksym;

/* name_compose: resolve dir + "/" + the dentry's name into s->p. Returns the
 * length including the terminator, 0 when it cannot be resolved. */
static __always_inline __u32 name_compose(struct file_scratch *s, struct path *dir,
					  struct dentry *name, const int via_kfunc)
{
	int n;
	if (via_kfunc)
		n = bpf_path_d_path(dir, s->p, sizeof(s->p));
	else
		n = bpf_d_path(dir, s->p, sizeof(s->p));
	if (n <= 1 || n > (int)sizeof(s->p))
		return 0;
	__u32 off = (__u32)n - 1;
	if (off >= 254)
		return 0;
	__u32 lo = off - 1;
	asm volatile("" : "+r"(lo));
	if (s->p[lo & 0xff] != '/') {
		__u32 wo = off;
		asm volatile("" : "+r"(wo));
		s->p[wo & 0xff] = '/';
		off++;
	}
	const char *dname = (const char *)BPF_CORE_READ(name, d_name.name);
	if (!dname)
		return 0;
	__u32 wo2 = off;
	asm volatile("" : "+r"(wo2));
	wo2 &= 0xff;
	if (wo2 > 254)
		return 0;
	long r = bpf_probe_read_kernel_str(s->p + wo2, sizeof(s->p) - wo2, dname);
	if (r <= 1)
		return 0;
	return wo2 + (__u32)r;
}

static __always_inline __u32 listed_name_bits(struct path *dir, struct dentry *name,
					      const int via_kfunc)
{
	if (!listed_on())
		return 0;
	struct file_scratch *s = file_scratch();
	if (!s)
		return 0;
	__u32 len = name_compose(s, dir, name, via_kfunc);
	if (!len)
		return 0;
	return listed_bits(s, len);
}

/* guard_name: the path_guard value for dir + "/" + name (0 = not guarded),
 * with the composed path left in s->p for the event. An unresolvable name
 * while guards exist is treated as guarded by a deny (1): fail closed. */
static __always_inline int guard_name(struct file_scratch *s, struct path *dir,
				      struct dentry *name, __u32 *lenp)
{
	__u32 len = name_compose(s, dir, name, 0);
	*lenp = len;
	if (!len)
		return 1;
	if (len < 2 || len > 256)
		return 1;
	__builtin_memset(&s->k, 0, sizeof(s->k));
	__builtin_memcpy(s->k.path, s->p, 256);
	s->k.prefixlen = len * 8;
	__u8 *v = bpf_map_lookup_elem(&path_guard, &s->k);
	return v ? *v : 0;
}

/* quiet_note_arrival: for path_rename / path_link, after this layer has
 * decided to let the operation through. If the name being created is on the
 * quiet list, NOTE the inode that is about to carry it; nothing is written
 * yet (see pend_kind). The seal is written by core_inode_rename /
 * core_inode_link, which the kernel calls only once its own permission checks
 * have passed - so a rename or link the kernel refuses seals nothing. */
static __always_inline void quiet_note_arrival(struct path *dir, struct dentry *name,
					       struct dentry *incoming)
{
	struct file_scratch *s = file_scratch();
	if (!s)
		return;
	s->pend_kind = 0;
	s->pend2_bits = 0;
	if (!listed_on())
		return;
	__u32 b = listed_name_bits(dir, name, 0);
	if (!b)
		return;
	struct inode *inode = BPF_CORE_READ(incoming, d_inode);
	if (!inode)
		return;
	struct file_id pid_ = inode_id(inode);
	s->pend_dev = pid_.dev;
	s->pend_ino = pid_.ino;
	s->pend_bits = b;
	s->pend_kind = PEND_SEAL;
}

/* exchange_note_arrival: the other half of a RENAME_EXCHANGE - the inode at
 * the NEW name lands on the OLD name. Noted in the second slot (the first is
 * the plain rename's arrival, which an exchange has too). */
static __always_inline void exchange_note_arrival(struct path *old_dir, struct dentry *old_dentry,
						  struct dentry *new_dentry)
{
	struct file_scratch *s = file_scratch();
	if (!s || !listed_on())
		return;
	__u32 b = listed_name_bits(old_dir, old_dentry, 0);
	if (!b)
		return;
	struct inode *inode = BPF_CORE_READ(new_dentry, d_inode);
	if (!inode)
		return;
	struct file_id id = inode_id(inode);
	s->pend2_dev = id.dev;
	s->pend2_ino = id.ino;
	s->pend2_bits = b;
}

/* pend_peek: the task's scratch, without creating it. */
static __always_inline struct file_scratch *pend_peek(void)
{
	struct task_struct *t = (struct task_struct *)bpf_get_current_task_btf();
	if (!t)
		return 0;
	return bpf_task_storage_get(&file_task_scratch, t, 0, 0);
}

/* pend_take: consume the task's pending arrival if it is of this kind. */
static __always_inline struct file_scratch *pend_take(__u32 kind)
{
	struct task_struct *t = (struct task_struct *)bpf_get_current_task_btf();
	if (!t)
		return 0;
	struct file_scratch *s = bpf_task_storage_get(&file_task_scratch, t, 0, 0);
	if (!s || s->pend_kind != kind)
		return 0;
	s->pend_kind = 0;
	return s;
}

/* A file CREATED at a listed path cannot be sealed before it exists (it has
 * no inode number yet), and cannot be un-created once file_open finds the map
 * full. So room is reserved first: path_mknod, which runs before the create,
 * inserts a placeholder entry for the creating thread and refuses the create
 * if that fails; file_open then swaps the placeholder for the real inode. */
static __always_inline struct file_id quiet_placeholder(void)
{
	struct file_id ph = {};
	ph.dev = ~0ULL; /* no real s_dev */
	ph.ino = bpf_get_current_pid_tgid();
	return ph;
}

/* ---- mounts outside the caller's namespace ----------------------------------
 * Path rules are written for the names a process sees in its own mount tree.
 * open_tree(OPEN_TREE_CLONE) hands a process a copy of a subtree that is never
 * attached anywhere (it lives in an anonymous mount namespace), and no mount
 * hook runs for it; a file reached through it resolves to a path relative to
 * the clone's root - "/f" for what the rule calls "/x/protected/f" - so a deny
 * on the real name does not match, and an allow on some unrelated name might.
 * The same holds for a mount of another namespace reached through
 * /proc/<pid>/root, and for a lazily detached mount. A name read off such a
 * mount is not a name the rules can judge, so a watched write or namespace
 * change through it is refused while any rule could depend on the name: a
 * path guard exists (a deny rule or a quiet path), or the write default is
 * deny. With writes default-allow and no path rule at all there is nothing a
 * name could decide, and it passes as before. The kernel's own internal mounts
 * (pipes, sockets, memfd) are in no namespace and are not affected. */
#define MNT_NS_ERR_MIN_ ((unsigned long)-4095)
static __always_inline int mnt_foreign(struct vfsmount *vm)
{
	if (!vm)
		return 1;
	__u64 off = bpf_core_field_offset(struct mount, mnt);
	struct mount *m = (struct mount *)((char *)vm - off);
	struct mnt_namespace *fns = BPF_CORE_READ(m, mnt_ns);
	if ((unsigned long)fns >= MNT_NS_ERR_MIN_)
		return 0; /* MNT_NS_INTERNAL: a kernel-internal mount */
	struct task_struct *t = (struct task_struct *)bpf_get_current_task_btf();
	struct mnt_namespace *tns = BPF_CORE_READ(t, nsproxy, mnt_ns);
	return !fns || fns != tns;
}

static __always_inline int foreign_mount_blocks(struct vfsmount *vm)
{
	if (!mnt_foreign(vm))
		return 0;
	if (path_guards_on())
		return 1;
	__u32 z = 0;
	__u8 *d = bpf_map_lookup_elem(&file_write_default, &z);
	return !(d && *d == 1);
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

	/* Deny is global and identity-keyed - on the RAW identity, so a denied
	 * file that was unlinked while held open is still denied through
	 * /proc/<pid>/fd. The event says what was being attempted: the open the
	 * kernel makes on behalf of execve carries __FMODE_EXEC and is reported
	 * as an exec (it never reaches bprm_check, having been refused here);
	 * any other open is reported as an open. The label is the resolved path
	 * when there is one. */
	struct file_id rid = file_identity_raw(file);
	if (id_verdict(rid) & ID_DENIED) {
		__u32 dk = (BPF_CORE_READ(file, f_flags) & FMODE_EXEC_FLAG_) ? EV_EXEC : EV_FILE_OPEN;
		struct file_scratch *ds = file_scratch();
		int dn = ds ? resolve_file_path(file, ds->p, sizeof(ds->p)) : 0;
		if (ds && dn > 0)
			emit(tgid, dk, rid, 0, ds->p, dn);
		else
			emit(tgid, dk, rid, 0, "(denied)", 8);
		return -EPERM;
	}
	/* A file just CREATED at a silently denied path, by any process: seal its
	 * inode now, so the deny follows it (see quiet_seal). FMODE_CREATED is set
	 * only on the open that made the file, so the common open pays one flag
	 * test, and only while the list has path entries. */
	if ((BPF_CORE_READ(file, f_mode) & FMODE_CREATED_) && listed_on()) {
		struct file_scratch *cs = file_scratch();
		if (cs) {
			int cn = resolve_file_path(file, cs->p, sizeof(cs->p));
			__u32 cb = cn > 0 ? listed_bits(cs, (__u32)cn) : 0;
			if (cb) {
				/* Give back the room path_mknod reserved, then take it
				 * for the real inode. If even that fails (another CPU
				 * took the slot in between) the open is refused and the
				 * failure counted: the file exists, unsealed, covered by
				 * its path entry alone until the loader re-applies. */
				struct file_id ph = quiet_placeholder();
				bpf_map_delete_elem(&verdict_by_id, &ph);
				cs->resv_bits = 0;
				if (seal_bits(id, cb))
					return -EPERM;
			}
		}
	}
	if (!watched_full(tgid)) {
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

	/* Seals on the raw identity (see file_identity_raw): unlinking a sealed
	 * file while holding a handle to it does not lift the seal. */
	__u32 idv = id_verdict(rid);

	/* Silent deny, inode half: off limits to a watched process through any
	 * name, hard in either posture, no event. */
	if (idv & ID_QUIET_DENIED)
		return -EPERM;

	/* Silent deny, path half. Only when a path entry exists does a watched
	 * open (read included) resolve its path here. An unresolvable path cannot
	 * be proven to be off the list, so it fails closed like C1 - recorded,
	 * because that refusal is the engine's, not the operator's quiet list. */
	struct file_scratch *s = 0;
	int n = 0;
	if (listed_on()) {
		s = file_scratch();
		if (!s)
			return -EPERM;
		n = resolve_file_path(file, s->p, sizeof(s->p));
		if (n <= 0) {
			emit(tgid, EV_FILE_OPEN, id, 0, "(unresolved)", 12);
			return -EPERM;
		}
		__u32 lb = listed_bits(s, (__u32)n);
		if (lb & ID_QUIET_DENIED) {
			quiet_seal(id); /* seen at a listed path: the inode is now sealed */
			return -EPERM;
		}
		/* A confidential NAME: whatever file is there now is the secret.
		 * Seal it, and judge this open as the read-sealed open it is. */
		if (lb & ID_READ_DENIED) {
			seal_bits(id, ID_READ_DENIED);
			idv |= ID_READ_DENIED;
		}
	}

	/* Read-confidentiality: a watched process may not open a read-sealed inode
	 * at all - read OR write - so the secret's contents never reach the agent.
	 * Posture-gated (observe records, enforce blocks), and scoped to watched
	 * processes so the daemon/operator keep their own access. Ranks below the
	 * global ID_DENIED check above. A scoped open approval (which an exec
	 * approval carries for its own binary) opens it, exactly as it does for a
	 * read through an already-open fd in file_permission. */
	if ((idv & ID_READ_DENIED) &&
	    !preauth_ok(tgid, EV_FILE_OPEN, 0, (const __u8 *)&id)) {
		__u8 o = observe_on();
		emit(tgid, EV_FILE_OPEN, id, o, "(confidential)", 14);
		if (!o)
			return -EPERM;
	}

	/* C1: fail closed on an unresolvable path for a watched write. */
	fmode_t mode = BPF_CORE_READ(file, f_mode);
	/* O_TRUNC is a write whatever the access mode: open(O_RDONLY|O_TRUNC)
	 * empties the file through an fd that has no FMODE_WRITE. The truncation
	 * happens right after this hook (and reaches only file_truncate, which
	 * checks inode seals, not path rules), so it is judged here as the write
	 * it is. */
	int writing = (mode & (FMODE_WRITE)) != 0 ||
		      (BPF_CORE_READ(file, f_flags) & O_TRUNC_) != 0;
	if (!writing)
		return 0; /* reads pass (except deny, handled above) */

	if (!s) {
		s = file_scratch();
		if (!s) {
			emit(tgid, EV_FILE_WRITE, id, 0, "(noscratch)", 11);
			return -EPERM;
		}
		n = resolve_file_path(file, s->p, sizeof(s->p));
		if (n <= 0) {
			emit(tgid, EV_FILE_WRITE, id, 0, "(unresolved)", 12);
			return -EPERM;
		}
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
	/* Outside the host mount namespace (when required) no path allow and no
	 * approval applies to a write. */
	if (foreign_ns_deny(tgid, EV_FILE_WRITE, id))
		return -EPERM;
	/* Reached through a mount outside this process's namespace (an
	 * open_tree clone, another namespace's tree): the name is not one the
	 * rules can judge. Refused like an unresolvable path. */
	if (foreign_mount_blocks(BPF_CORE_READ(file, f_path.mnt))) {
		emit(tgid, EV_FILE_WRITE, id, 0, "(foreign-mount)", 15);
		return -EPERM;
	}
	/* A sealed inode (write-sealed, exec-approved, or aliased by a watched
	 * hardlink) is not opened by anything keyed on a NAME - neither a path
	 * rule nor a path grant: a name can be given to any file by linking it.
	 * Only an approval of the inode itself (preauth) opens it. */
	int wdeny = (idv & (ID_WRITE_DENIED | ID_ALLOW_EXEC | ID_ALIASED)) != 0;
	if (file_path_verdict(s, (__u32)n) == 1 && !wdeny)
		return 0;
	if (preauth_ok(tgid, EV_FILE_WRITE, 0, (const __u8 *)&id))
		return 0;
	if (!wdeny && path_grant_ok(s, EV_FILE_WRITE))
		return 0;
	__u8 obs = observe_on();
	/* One action, one event: in observe posture a create that path_mknod
	 * already recorded as a would-deny (and let through) arrives here as the
	 * open of the file it just made. Where path_mknod judges by path (the
	 * kfunc is present) that record is the event; do not add a second. */
	if (obs && (mode & FMODE_CREATED_) && bpf_ksym_exists(bpf_path_d_path))
		return 0;
	emit(tgid, EV_FILE_WRITE, id, obs, s->p, n);
	/* Spelled as a branch on a value the compiler cannot fold: written as
	 * "obs ? 0 : -EPERM" it becomes a negation, whose result the verifier
	 * cannot bound at program exit. */
	int hold = obs ? 0 : 1;
	asm volatile("" : "+r"(hold));
	if (hold)
		return -EPERM;
	return 0;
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
	if (!watched_full(tgid))
		return 0;
	struct file_id id = file_identity(file);
	/* Seals and denies are looked up on the RAW identity: a file whose last
	 * name was removed while a handle to it is still open (an O_PATH fd
	 * re-opened through /proc/<pid>/fd) keeps its seal for as long as the
	 * inode lives. `id` (zero for such a file) stays the key for grants. */
	__u32 idv = id_verdict(file_identity_raw(file));

	/* Silent deny through an fd that never passed file_open as a watched
	 * process (opened before the watch, or before the seal): hard, no event.
	 * The read side rides the same armed flag as read-confidentiality, which
	 * the loader sets whenever it seals a quiet inode. */
	if (idv & ID_QUIET_DENIED)
		return -EPERM;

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
	if (!watched_full(tgid))
		return 0;
	struct file_id id = file_identity(file);
	/* Seals and denies are looked up on the RAW identity: a file whose last
	 * name was removed while a handle to it is still open (an O_PATH fd
	 * re-opened through /proc/<pid>/fd) keeps its seal for as long as the
	 * inode lives. `id` (zero for such a file) stays the key for grants. */
	__u32 idv = id_verdict(file_identity_raw(file));
	/* Silent deny: a writable fd held from before the rule must not shrink or
	 * zero the file either. Hard, no event. */
	if (idv & ID_QUIET_DENIED)
		return -EPERM;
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
	if (!watched_full(tgid))
		return 0;
	struct file_id id = file_identity(file);
	/* Seals and denies are looked up on the RAW identity: a file whose last
	 * name was removed while a handle to it is still open (an O_PATH fd
	 * re-opened through /proc/<pid>/fd) keeps its seal for as long as the
	 * inode lives. `id` (zero for such a file) stays the key for grants. */
	__u32 idv = id_verdict(file_identity_raw(file));
	if (idv & ID_QUIET_DENIED)
		return -EPERM; /* silent deny: not mappable either, no event */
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
	if (!watched_full(tgid))
		return 0;
	struct file_id id = file_identity(file);
	/* Seals and denies are looked up on the RAW identity: a file whose last
	 * name was removed while a handle to it is still open (an O_PATH fd
	 * re-opened through /proc/<pid>/fd) keeps its seal for as long as the
	 * inode lives. `id` (zero for such a file) stays the key for grants. */
	__u32 idv = id_verdict(file_identity_raw(file));
	if (idv & ID_QUIET_DENIED)
		return -EPERM; /* silent deny: no upgrade to a writable shared mapping */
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
	return inode_id(BPF_CORE_READ(d, d_inode));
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
	__u32 idv = id_verdict(id);
	/* Silent deny, both halves, for EVERY mutation that reaches here
	 * (truncate, unlink, rmdir, rename source and rename-over victim, chmod,
	 * chown, link, mkdir, mknod, symlink, a received write fd). An allowed
	 * subtree, an approval and observe posture all rank below it: the list
	 * means "off limits, period", and a file that can be truncated, removed
	 * or replaced is not off limits. Hard, no event. */
	if (idv & ID_QUIET_DENIED)
		return -EPERM;
	if (quiet_paths_on() && quiet_path_hit(s, len))
		return -EPERM;
	/* Outside the host mount namespace (when required) no path allow and no
	 * approval applies to a mutation. */
	if (foreign_ns_deny(tgid, kind, id))
		return -EPERM;
	/* As in core_file_open: nothing keyed on a name opens a sealed inode. */
	int wdeny = (idv & (ID_WRITE_DENIED | ID_ALLOW_EXEC | ID_ALIASED)) != 0;
	if (file_path_verdict(s, len) == 1 && !wdeny)
		return 0;
	if (preauth_ok(tgid, (__u16)kind, 0, (const __u8 *)&id))
		return 0;
	if (!wdeny && path_grant_ok(s, kind))
		return 0;
	__u8 obs = observe_on();
	emit(tgid, kind, id, obs, s->p, len);
	return obs ? 0 : -EPERM;
}

/* learn_mut_want: like learn_obj_want, for a mutation by name. A victim that
 * exists is keyed on its inode. One that does not exist yet (the new name of
 * a rename, a directory about to be made) has no inode, so it is keyed on the
 * parent directory and the hash of the name: two new names in one directory
 * are then two records, not one. */
static __always_inline int learn_mut_want(__u32 kind, struct file_id id,
					  struct path *dir, struct dentry *dentry)
{
	if (id.ino)
		return learn_obj_want(kind, id);
	__u64 cg = learn_cg();
	if (!cg)
		return 0;
	struct learn_key k = {};
	k.cgid = cg;
	k.a = (__u64)BPF_CORE_READ(dir, dentry, d_inode, i_ino);
	k.b = (__u64)BPF_CORE_READ(dentry, d_name.hash_len);
	k.kind = kind;
	return learn_fresh(&k);
}

/* learn_mutation_path / learn_mutation_at: the learn plane for mutations that
 * are not a write-open - a delete, a rename, a truncate by path, a mode or
 * owner change. They run only where the gate has already decided "not
 * watched". Nothing is decided here and every failure to resolve a path is
 * simply no record: these never return a verdict. */
static __always_inline void learn_mutation_path(struct path *victim, __u32 kind, __u32 tgid)
{
	struct dentry *d = BPF_CORE_READ(victim, dentry);
	struct file_id id = dentry_identity(d);
	if (!learn_obj_want(kind, id))
		return;
	struct file_scratch *s = file_scratch();
	if (!s)
		return;
	int n = bpf_d_path(victim, s->p, sizeof(s->p));
	if (n <= 0)
		return;
	emit_full(tgid, kind, id, learn_wd(), s->p, n, 0);
}

static __always_inline void learn_mutation_at(struct path *dir, struct dentry *dentry,
					      __u32 kind, __u32 tgid)
{
	struct file_id id = dentry_identity(dentry);
	if (!learn_mut_want(kind, id, dir, dentry))
		return;
	struct file_scratch *s = file_scratch();
	if (!s)
		return;
	int n = bpf_d_path(dir, s->p, sizeof(s->p));
	if (n <= 1)
		return;
	__u32 off = (__u32)n - 1; /* at the terminator */
	if (off >= 254)
		return;
	__u32 lo = off - 1;
	asm volatile("" : "+r"(lo));
	if (s->p[lo & 0xff] != '/') {
		__u32 wo = off;
		asm volatile("" : "+r"(wo));
		s->p[wo & 0xff] = '/';
		off++;
	}
	const char *dname = (const char *)BPF_CORE_READ(dentry, d_name.name);
	if (!dname)
		return;
	__u32 wo2 = off;
	asm volatile("" : "+r"(wo2));
	wo2 &= 0xff;
	if (wo2 > 254)
		return;
	long r = bpf_probe_read_kernel_str(s->p + wo2, sizeof(s->p) - wo2, dname);
	if (r <= 1)
		return;
	emit_full(tgid, kind, id, learn_wd(), s->p, wo2 + (__u32)r, 0);
}

/* gate_mutation_path: the hook hands us the victim's full struct path
 * (truncate/chmod/chown). */
static __always_inline int gate_mutation_path(struct path *victim, __u32 kind)
{
	__u32 tgid = bpf_get_current_pid_tgid() >> 32;
	if (!watched_full(tgid)) {
		learn_mutation_path(victim, kind, tgid);
		return 0;
	}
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
/* bpf_path_d_path (kernel 6.12+) resolves a path from ANY BPF-LSM hook; the
 * bpf_d_path helper is limited to the sleepable-hook allowlist, which
 * path_mknod is not on. Declared weak so the object still loads where the
 * kfunc is absent; core_path_mknod then keeps its path-less behaviour. */
/* (declared above, beside quiet_name_listed) */

/* via_kfunc is a compile-time constant at every call site: 0 resolves the
 * directory with the bpf_d_path helper, 1 with the bpf_path_d_path kfunc, and
 * the branch not taken is not in the program at all. Skipping the learn plane
 * (no_learn) is for the same caller, whose hook cannot run the helper the
 * learn path uses. */
static __always_inline int gate_mutation_at_impl(struct path *dir,
						 struct dentry *dentry, __u32 kind,
						 const int via_kfunc)
{
	__u32 tgid = bpf_get_current_pid_tgid() >> 32;
	if (!watched_full(tgid)) {
		if (!via_kfunc)
			learn_mutation_at(dir, dentry, kind, tgid);
		return 0;
	}
	struct file_id id = dentry_identity(dentry);
	if (id_verdict(id) & ID_DENIED) {
		emit(tgid, kind, id, 0, "(denied)", 8);
		return -EPERM;
	}
	struct file_scratch *s = file_scratch();
	if (!s)
		return -EPERM;
	int n;
	if (via_kfunc)
		n = bpf_path_d_path(dir, s->p, sizeof(s->p));
	else
		n = bpf_d_path(dir, s->p, sizeof(s->p));
	if (n <= 1 || n > (int)sizeof(s->p)) {
		emit(tgid, kind, id, 0, "(unresolved)", 12);
		return -EPERM;
	}
	/* A directory on a mount outside this process's namespace: see
	 * mnt_foreign. Its name is not one the rules can judge. */
	if (foreign_mount_blocks(BPF_CORE_READ(dir, mnt))) {
		emit(tgid, kind, id, 0, "(foreign-mount)", 15);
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

static __always_inline int gate_mutation_at(struct path *dir,
					    struct dentry *dentry, __u32 kind)
{
	return gate_mutation_at_impl(dir, dentry, kind, 0);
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

#define RENAME_EXCHANGE_ (1 << 1)
SEC("lsm/path_rename")
int BPF_PROG(core_path_rename, struct path *old_dir, struct dentry *old_dentry,
	     struct path *new_dir, struct dentry *new_dentry, unsigned int flags)
{
	__u32 tgid = bpf_get_current_pid_tgid() >> 32;
	/* Path guards (see path_guard): a fully watched process may not move a
	 * protected path or an ancestor of one, nor move or exchange anything
	 * onto such a name. Both names are checked, which covers a plain rename,
	 * a rename over an existing entry, and RENAME_EXCHANGE alike. */
	if (path_guards_on() && watched_full(tgid)) {
		struct file_scratch *gs = file_scratch();
		if (!gs)
			return -EPERM;
		__u32 glen = 0;
		int g = guard_name(gs, old_dir, old_dentry, &glen);
		if (!g)
			g = guard_name(gs, new_dir, new_dentry, &glen);
		if (g == 2)
			return -EPERM; /* guards a quiet path: hard, silent */
		if (g) {
			struct file_id gid = dentry_identity(old_dentry);
			__u8 obs = observe_on();
			if (glen)
				emit(tgid, EV_FILE_WRITE, gid, obs, gs->p, glen);
			else
				emit(tgid, EV_FILE_WRITE, gid, obs, "(unresolved)", 12);
			if (!obs)
				return -EPERM;
		}
	}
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
	/* Permitted here, by whoever: a file arriving at a silently denied path
	 * will be sealed - noted now, written in core_inode_rename. */
	quiet_note_arrival(new_dir, new_dentry, old_dentry);
	/* An exchange moves BOTH inodes: the one at the new name arrives at the
	 * old name as well. */
	if (flags & RENAME_EXCHANGE_)
		exchange_note_arrival(old_dir, old_dentry, new_dentry);
	/* Both permitted: the rename will proceed and free the victim inode (if the
	 * destination existed). Drop its grants, like a permitted unlink. The source
	 * inode keeps its number and content under a new name, so its grant stays. */
	return drop_grants_if_permitted(0, vid);
}

/* The kernel calls inode_rename / inode_link / inode_create after its own
 * permission checks (may_delete, may_create, the directory's write permission)
 * and before the filesystem does the work. This is where a noted quiet-path
 * arrival is acted on. If the seal cannot be written (the verdict map is
 * full) the operation is refused: fail closed. */
SEC("lsm/inode_rename")
int BPF_PROG(core_inode_rename, struct inode *old_dir, struct dentry *old_dentry,
	     struct inode *new_dir, struct dentry *new_dentry, int ret)
{
	if (ret != 0)
		return lsm_ret(ret);
	/* For RENAME_EXCHANGE the kernel calls this hook TWICE, first with the
	 * two names swapped, then as given; for a plain rename once. Each noted
	 * arrival is matched against the inode this call moves and consumed only
	 * when it matches, so the swapped call cannot throw a note away. */
	struct file_scratch *s = pend_peek();
	if (!s)
		return 0;
	struct file_id id = dentry_identity(old_dentry);
	if (!id.ino)
		return 0;
	if (s->pend_kind == PEND_SEAL && id.dev == s->pend_dev && id.ino == s->pend_ino) {
		__u32 b = s->pend_bits;
		s->pend_kind = 0;
		if (seal_bits(id, b))
			return -EPERM;
	}
	if (s->pend2_bits && id.dev == s->pend2_dev && id.ino == s->pend2_ino) {
		__u32 b = s->pend2_bits;
		s->pend2_bits = 0;
		if (seal_bits(id, b))
			return -EPERM;
	}
	return 0;
}

SEC("lsm/inode_link")
int BPF_PROG(core_inode_link, struct dentry *old_dentry, struct inode *dir,
	     struct dentry *new_dentry, int ret)
{
	if (ret != 0)
		return lsm_ret(ret);
	struct file_scratch *s = pend_take(PEND_ALIAS);
	if (s) {
		struct file_id aid = dentry_identity(old_dentry);
		if (aid.dev != s->pend_dev || aid.ino != s->pend_ino || !aid.ino)
			return 0;
		__u32 *cur = bpf_map_lookup_elem(&verdict_by_id, &aid);
		__u32 nv = ID_ALIASED | (cur ? *cur : 0);
		if (cur && (*cur & ID_ALIASED))
			return 0;
		/* No room for the mark: refuse the link rather than leave an
		 * unmarked second name (the unwatched caller gets EPERM). */
		if (bpf_map_update_elem(&verdict_by_id, &aid, &nv, BPF_ANY))
			return -EPERM;
		return 0;
	}
	s = pend_take(PEND_SEAL);
	if (!s)
		return 0;
	struct file_id id = dentry_identity(old_dentry);
	if (id.dev != s->pend_dev || id.ino != s->pend_ino)
		return 0;
	return seal_bits(id, s->pend_bits) ? -EPERM : 0;
}

SEC("lsm/inode_create")
int BPF_PROG(core_inode_create, struct inode *dir, struct dentry *dentry, umode_t mode, int ret)
{
	if (ret != 0)
		return lsm_ret(ret);
	if (!pend_take(PEND_RESERVE))
		return 0;
	/* Reserve the room the new file's seal will need (see quiet_placeholder);
	 * no room, no create. */
	struct file_id ph = quiet_placeholder();
	__u32 zero = 0;
	if (bpf_map_update_elem(&verdict_by_id, &ph, &zero, BPF_ANY)) {
		quiet_seal_failed();
		return -EPERM;
	}
	return 0;
}

/* path_post_mknod: mknod(2) of a regular file at a listed name made the file,
 * and no file_open follows (only open(O_CREAT) has one). Seal the new inode
 * here and give back the room core_inode_create reserved for it - without
 * this the file would sit unsealed at the listed name, and the placeholder
 * would stay in the verdict map for good. The file exists already, so a seal
 * that cannot be written is counted (quiet_seal_fail), not refused; the room
 * reserved for it is what makes that rare. */
SEC("lsm/path_post_mknod")
int BPF_PROG(core_path_post_mknod, struct mnt_idmap *idmap, struct dentry *dentry)
{
	struct file_scratch *s = pend_peek();
	if (!s || !s->resv_bits)
		return 0;
	__u32 b = s->resv_bits;
	s->resv_bits = 0;
	struct file_id ph = quiet_placeholder();
	bpf_map_delete_elem(&verdict_by_id, &ph);
	seal_bits(dentry_identity(dentry), b);
	return 0;
}

/* ---- links made by unwatched processes ------------------------------------
 * A write-deny rule protects a subtree by NAME. A hardlink gives a file a
 * second name, and core_path_link marks the inode ID_ALIASED when a WATCHED
 * process makes one, so the second name opens nothing. A link made by an
 * UNWATCHED process (an admin, a package manager, an accomplice) is not
 * refused - it is not ours to refuse - but it leaves the same hole: a file of
 * the protected subtree with a writable name outside it, or a file outside
 * with a name inside. So while path guards are on, a link by anyone whose
 * source file or target directory lies under a deny rule's root marks the
 * inode ID_ALIASED too (written in core_inode_link, once the kernel has agreed
 * to the link). The mark only stops a NAME-keyed rule from opening the inode
 * for a watched write; it changes nothing for unwatched processes. Links that
 * already existed when the rule was set are marked by the loader's scan.
 *
 * deny_roots holds the identity of every deny rule's root (written by the
 * loader from the rules). "Under" is decided by walking up the dentries - and
 * across mount points - from the source file and from the target directory,
 * and asking at each step whether that directory is a root. Inode identity
 * rather than a path: a bind mount or a renamed ancestor reaches the same
 * directory. A walk that does not reach the filesystem root within its bound
 * does not count (see under_deny_root). */
struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 16384);
	__type(key, struct file_id);
	__type(value, __u8);
} deny_roots SEC(".maps");

#define ROOT_WALK_MAX 128

struct root_walk {
	struct dentry *d;
	struct mount *m;
	int hit;
	int done;
};

static int root_walk_step(__u64 i, void *ctxp)
{
	struct root_walk *c = ctxp;
	struct dentry *d = c->d;
	if (!d) {
		c->done = 1;
		return 1;
	}
	struct file_id id = inode_id(BPF_CORE_READ(d, d_inode));
	if (id.ino && bpf_map_lookup_elem(&deny_roots, &id)) {
		c->hit = 1;
		c->done = 1;
		return 1;
	}
	struct mount *m = c->m;
	struct dentry *mroot = m ? BPF_CORE_READ(m, mnt.mnt_root) : 0;
	if (m && d == mroot) {
		/* the root of this mount: continue at its mount point */
		struct mount *pm = BPF_CORE_READ(m, mnt_parent);
		if (!pm || pm == m) {
			c->done = 1;
			return 1;
		}
		c->d = BPF_CORE_READ(m, mnt_mountpoint);
		c->m = pm;
		return 0;
	}
	struct dentry *p = BPF_CORE_READ(d, d_parent);
	if (!p || p == d) {
		c->done = 1; /* the root of a filesystem with no mount above it */
		return 1;
	}
	c->d = p;
	return 0;
}

/* under_deny_root: 1 when d (on mount mnt) is a deny rule's root or lies under
 * one. A walk that does not reach the top within the bound is NOT counted as
 * under: the only thing this decides is whether an UNWATCHED link writes an
 * ID_ALIASED mark into the verdict map, which is shared with policy, and any
 * user can nest a directory deeper than any bound and link files there - each
 * such link would add an entry the user keeps for as long as the file lives,
 * until the map is full and no policy can be programmed for a new inode. The
 * open edge left is a protected file nested more than ROOT_WALK_MAX levels
 * deep given a second name by an unwatched process; a watched process's links
 * are marked by core_path_link whatever their depth. */
static __always_inline int under_deny_root(struct dentry *d, struct vfsmount *mnt)
{
	struct root_walk c = {};
	c.d = d;
	if (mnt) {
		__u64 off = bpf_core_field_offset(struct mount, mnt);
		c.m = (struct mount *)((char *)mnt - off);
	}
	bpf_loop(ROOT_WALK_MAX, root_walk_step, &c, 0);
	return c.hit;
}

SEC("lsm/path_link")
int BPF_PROG(core_path_link, struct dentry *old_dentry, struct path *new_dir,
	     struct dentry *new_dentry)
{
	__u32 tgid = bpf_get_current_pid_tgid() >> 32;
	if (!watched_full(tgid)) {
		/* A hardlink that gives a file a silently denied NAME seals that
		 * inode, whoever makes it - noted here, written in
		 * core_inode_link once the kernel has agreed to the link. */
		quiet_note_arrival(new_dir, new_dentry, old_dentry);
		/* A link into or out of a deny rule's subtree marks the inode
		 * aliased (see deny_roots). The quiet seal, when it applies, is
		 * the stronger mark and takes the pending slot. */
		if (path_guards_on()) {
			struct file_scratch *s = file_scratch();
			/* PEND_SEAL counts only if quiet_note_arrival set it just
			 * now; with no quiet paths it never runs, and a stale note
			 * from a refused earlier link must not block the mark. */
			if (s && !(quiet_paths_on() && s->pend_kind == PEND_SEAL)) {
				struct vfsmount *mnt = BPF_CORE_READ(new_dir, mnt);
				if (under_deny_root(old_dentry, mnt) ||
				    under_deny_root(BPF_CORE_READ(new_dir, dentry), mnt)) {
					struct file_id oid = dentry_identity(old_dentry);
					if (oid.ino) {
						s->pend_dev = oid.dev;
						s->pend_ino = oid.ino;
						s->pend_kind = PEND_ALIAS;
					}
				}
			}
		}
		return 0;
	}
	/* A hardlink to a denied inode would alias it to a new name: deny
	 * regardless of where the new name lands. */
	struct file_id oid = dentry_identity(old_dentry);
	__u32 ov = id_verdict(oid);
	if (ov & ID_DENIED) {
		emit(tgid, EV_FILE_WRITE, oid, 0, "(denied)", 8);
		return -EPERM;
	}
	/* No new name for a quiet-denied file either (silent, hard). The inode
	 * seal would still follow the alias; refusing the link keeps the list's
	 * files from being re-homed at all. */
	if (ov & ID_QUIET_DENIED)
		return -EPERM;
	/* The write is the NEW name: gate it by path. (A watched link ONTO a
	 * listed quiet path is refused in there, so nothing arrives to seal.) */
	int r = gate_mutation_at(new_dir, new_dentry, EV_FILE_WRITE);
	if (r)
		return r;
	/* The link is permitted. Under write default-deny, mark the inode
	 * ALIASED (see ID_ALIASED): the new name may sit in an allowed directory,
	 * and without the mark that name would make the file writable whatever
	 * its own path said. If the mark cannot be written the link is refused -
	 * an unmarked alias is exactly the hole. */
	__u32 z = 0;
	__u8 *d = bpf_map_lookup_elem(&file_write_default, &z);
	/* With writes default-allow and no path-keyed protection at all there is
	 * nothing a second name could launder. As soon as a deny rule or a quiet
	 * path exists (path guards are on), a link OUT of a protected subtree
	 * would be writable under its new name, so the mark is needed again. */
	if (d && *d == 1 && !path_guards_on())
		return 0;
	if (!(ov & ID_ALIASED)) {
		__u32 nv = ov | ID_ALIASED;
		if (!oid.ino || bpf_map_update_elem(&verdict_by_id, &oid, &nv, BPF_ANY)) {
			emit(tgid, EV_FILE_WRITE, oid, 0, "(link-seal-full)", 16);
			return -EPERM;
		}
	}
	return 0;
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

/* path_mknod: creation of a name that is not a directory. This hook is on the
 * path of THREE different things: mknod(2); bind(2) of a pathname AF_UNIX
 * socket; and - the common one - open(2) with O_CREAT of a file that does not
 * exist yet (may_o_create calls it before the file is made, and file_open then
 * runs on the new file). So it has to be a real path decision, or a watched
 * process could create nothing at all under default-deny.
 *
 * The bpf_d_path helper is not callable here, so the directory is resolved
 * with the bpf_path_d_path kfunc and the new entry is judged by the SAME rules
 * as every other mutation (silent deny, mount namespace, path rules, preauth,
 * path grant; one event on a denial, and since the create is refused before
 * the file exists, file_open never runs and there is no second event).
 *
 * Two cases stay on the old, path-less rule - refused for a watched process
 * unless the file-write default is allow:
 *   - a character or block DEVICE node, whatever the path rules say: a device
 *     node is a handle on a device, not a file in a writable directory;
 *   - any mknod on a kernel without the kfunc (older than 6.12), where the
 *     path cannot be resolved: fail closed rather than guess. */
#define S_IFCHR_ 0x2000
#define S_IFBLK_ 0x6000
SEC("lsm/path_mknod")
int BPF_PROG(core_path_mknod, struct path *dir, struct dentry *dentry, umode_t mode,
	     unsigned int dev)
{
	__u32 tgid = bpf_get_current_pid_tgid() >> 32;
	if (!watched_full(tgid)) {
		/* Any process creating a file AT a silently denied path: the room its
		 * seal will need is reserved before the file exists - noted here,
		 * done in core_inode_create after the kernel's permission checks. */
		if (bpf_ksym_exists(bpf_path_d_path) && listed_on()) {
			struct file_scratch *ns = file_scratch();
			if (ns) {
				ns->pend_kind = 0;
				ns->resv_bits = 0;
				__u32 b = listed_name_bits(dir, dentry, 1);
				if (b) {
					ns->resv_bits = b;
					ns->pend_kind = PEND_RESERVE; /* acted on in core_inode_create */
				}
			}
		}
		return 0;
	}
	umode_t fmt = mode & S_IFMT_;
	if (bpf_ksym_exists(bpf_path_d_path) && fmt != S_IFCHR_ && fmt != S_IFBLK_)
		return gate_mutation_at_impl(dir, dentry, EV_FILE_WRITE, 1);
	struct file_id id = dentry_identity(dentry);
	if (foreign_ns_deny(tgid, EV_FILE_WRITE, id))
		return -EPERM;
	__u32 z = 0;
	__u8 *d = bpf_map_lookup_elem(&file_write_default, &z);
	if (d && *d == 1)
		return 0; /* write default-allow: not in containment */
	__u8 obs = observe_on();
	emit(tgid, EV_FILE_WRITE, id, obs, "(mknod)", 7);
	return obs ? 0 : -EPERM;
}

/* Mount and move_mount by a watched process, while the host-mount-namespace
 * requirement is on. A bind mount is the in-namespace way to alias a path: a
 * watched process with CAP_SYS_ADMIN in the HOST namespace could mount any
 * directory over an allowed prefix without ever leaving the namespace the
 * requirement checks. So with the requirement on, a fully watched process may
 * not mount at all (old API and new). Hard in either posture. With the
 * requirement off nothing changes. chroot and pivot_root are gated the same way
 * below. */
static __always_inline int mount_gate(const char *label, int len)
{
	__u32 i0 = 0;
	__u32 *on = bpf_map_lookup_elem(&mntns_cfg, &i0);
	/* Also while any path guard exists: mounting over or moving an ancestor
	 * of a protected path sheds the protection exactly as renaming it does. */
	if ((!on || !*on) && !path_guards_on())
		return 0;
	__u32 tgid = bpf_get_current_pid_tgid() >> 32;
	if (!watched_full(tgid))
		return 0;
	struct file_id z = {};
	emit(tgid, EV_FILE_WRITE, z, 0, label, len);
	return -EPERM;
}

SEC("lsm/sb_mount")
int BPF_PROG(core_sb_mount, const char *dev_name, struct path *path,
	     const char *type, unsigned long flags, void *data, int ret)
{
	if (ret != 0)
		return lsm_ret(ret);
	return mount_gate("(mount)", 7);
}

/* chroot and pivot_root change what "/" means for the caller, which aliases
 * every absolute path rule exactly as a private mount namespace does, without
 * changing the namespace the requirement compares. Same gate. */
SEC("lsm/path_chroot")
int BPF_PROG(core_path_chroot, struct path *path, int ret)
{
	if (ret != 0)
		return lsm_ret(ret);
	return mount_gate("(chroot)", 8);
}

SEC("lsm/sb_pivotroot")
int BPF_PROG(core_sb_pivotroot, struct path *old_path, struct path *new_path, int ret)
{
	if (ret != 0)
		return lsm_ret(ret);
	return mount_gate("(pivot-root)", 12);
}

SEC("lsm/move_mount")
int BPF_PROG(core_move_mount, struct path *from_path, struct path *to_path, int ret)
{
	if (ret != 0)
		return lsm_ret(ret);
	return mount_gate("(move-mount)", 12);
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
	__u32 rv = id_verdict(file_identity_raw(file)); /* seals: raw identity */
	if (rv & ID_DENIED) {
		emit(tgid, EV_FILE_OPEN, id, 0, "(denied)", 8);
		return -EPERM;
	}
	struct watch_val *w = watch_ptr(tgid);
	if (!w)
		return 0; /* unwatched: fd-passing is not gated */
	/* Someone else's polling ring (see sqpoll_gate in common.bpf.h): its
	 * operations would run as the ring's unwatched creator. Refused in
	 * enforce, egress-only included (the ring can connect). In observe it is
	 * let in, and its polling thread is gated as this tree from now on, so
	 * what it runs is judged and recorded like the holder's own work. */
	__u32 sqtid, sqtg;
	if (sqpoll_thread_of(file, &sqtid, &sqtg) && sqtg != tgid) {
		__u8 o = observe_on();
		emit(tgid, EV_FDPASS, id, o, "(foreign sqpoll ring)", 21);
		if (!o)
			return -EPERM;
		if (sqtid) {
			struct watch_val g = *w;
			if (bpf_map_update_elem(&sqpoll_gate, &sqtid, &g, BPF_ANY))
				return -EPERM; /* cannot gate it: do not let it in */
		}
	}
	if (w->mode == WATCH_EGRESS)
		return 0; /* egress-only: fd-passing is not otherwise gated */
	__u32 tree = w->tree;

	/* Silent deny: the inode is off limits through a handed-over fd too. */
	if (rv & ID_QUIET_DENIED)
		return -EPERM;

	/* A read-sealed inode must not reach a watched process through an fd handed
	 * over a unix socket either, read-only fds included - otherwise an unwatched
	 * accomplice could open the secret and pass the read fd across. */
	if (rv & ID_READ_DENIED) {
		__u8 o = observe_on();
		emit(tgid, EV_FDPASS, id, o, "(confidential)", 14);
		if (!o)
			return -EPERM;
	}

	/* Strict fd-passing (opt-in, fdpass_cfg): NO fd may arrive without the
	 * tree's fd-pass approval - not a read-only one, not one whose path is
	 * write-allowed. The approval opens the receive; it does not lift the
	 * inode denies above, nor the write-fd path judgment below, which still
	 * runs for an approved tree (an accomplice must not be able to hand over
	 * a write fd to a protected file under cover of an fd-pass approval). */
	if (fdpass_strict() && !preauth_tree_ok(tree, EV_FDPASS)) {
		/* hard in either posture: an integrity denial under the switch */
		emit(tgid, EV_FDPASS, id, 0, "(scm-recv)", 10);
		return -EPERM;
	}

	umode_t imode = BPF_CORE_READ(file, f_inode, i_mode);
	if ((imode & S_IFMT_) == S_IFSOCK_) {
		/* A tree-scoped fd-pass approval opens exactly this refusal: the
		 * watched tree may receive a socket for a bounded time. It opens
		 * nothing else here - a denied, quiet or read-sealed inode was
		 * already refused above, and a write fd is still judged below. */
		if (preauth_tree_ok(tree, EV_FDPASS))
			return 0;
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
