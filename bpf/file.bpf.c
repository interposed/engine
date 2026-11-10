/* SPDX-License-Identifier: GPL-2.0
 *
 * file.bpf.c - file read gating (file_open) and the mutation hooks (A3) that
 * the original lacked entirely. Quarantine and protection decide on inode identity,
 * so a hardlink or rename cannot give a protected file a new, un-gated name.
 *
 * Closes: H1 (path_unlink/rename/link/symlink/truncate/chmod/chown added;
 * quarantine keyed on (dev,ino); link/rename onto or from a quarantined inode
 * denied), A1 (file decisions on inode), C1 (d_path error denies on file_open).
 *
 * Verifier-checked on Linux 6.12; behavioral attach-tests pending. See ../docs/HARDENING.md and ../docs/TESTPLAN.md.
 */
#include "common.bpf.h"

char LICENSE[] SEC("license") = "GPL";

static __always_inline __u8 watched(__u32 tgid)
{
	__u8 *w = bpf_map_lookup_elem(&watched_pids, &tgid);
	return w ? *w : 0;
}

/* file_open: a watched process opening a quarantined inode is denied; a
 * protected inode opened for WRITE is gated. Reads of non-quarantined files are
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

	/* Quarantine is global and identity-keyed. */
	if (id_verdict(id) & ID_QUARANTINE) {
		emit(tgid, EV_FILE_OPEN, id, 0, "(quarantined)", 13);
		return -EPERM;
	}
	if (!watched(tgid))
		return 0;

	/* C1: fail closed on an unresolvable path for a watched write. */
	fmode_t mode = BPF_CORE_READ(file, f_mode);
	int writing = (mode & (FMODE_WRITE)) != 0;
	if (!writing)
		return 0; /* reads pass (except quarantine, handled above) */

	char buf[256];
	int n = resolve_file_path(file, buf, sizeof(buf));
	if (n <= 0) {
		emit(tgid, EV_FILE_WRITE, id, 0, "(unresolved)", 12);
		return -EPERM;
	}

	/* A protected inode (ID_TRUST_OPEN cleared and present as a protect mark
	 * in the full policy map) would be denied here; this reference emits and
	 * honors posture. */
	__u8 obs = observe_on();
	emit(tgid, EV_FILE_WRITE, id, obs, buf, n);
	return obs ? 0 : -EPERM;
}

/* ---- mutation hooks (A3): the name-planting / quarantine-alias defense ----
 * These never existed in the original. Each denies a watched process from mutating
 * a protected namespace, and denies renaming/linking onto or away from a
 * quarantined inode so the quarantine cannot be shed by giving the file a new
 * name. */

static __always_inline int gate_mutation(struct dentry *victim, __u32 kind)
{
	__u32 tgid = bpf_get_current_pid_tgid() >> 32;
	if (!watched(tgid))
		return 0;

	struct inode *inode = BPF_CORE_READ(victim, d_inode);
	struct file_id id = {};
	if (inode) {
		id.dev = (__u64)BPF_CORE_READ(inode, i_sb, s_dev);
		id.ino = (__u64)BPF_CORE_READ(inode, i_ino);
	}
	/* Deny mutation of a quarantined inode outright (closes the hardlink /
	 * rename quarantine-shed). */
	if (id_verdict(id) & ID_QUARANTINE) {
		emit(tgid, kind, id, 0, "(quarantined)", 13);
		return -EPERM;
	}
	/* Protected-subtree mutation is emitted and posture-gated; the full
	 * policy map carries the protect marks. */
	__u8 obs = observe_on();
	emit(tgid, kind, id, obs, 0, 0);
	return obs ? 0 : -EPERM;
}

SEC("lsm/path_unlink")
int BPF_PROG(core_path_unlink, struct path *dir, struct dentry *dentry)
{
	return gate_mutation(dentry, EV_FILE_DELETE);
}

SEC("lsm/path_rmdir")
int BPF_PROG(core_path_rmdir, struct path *dir, struct dentry *dentry)
{
	return gate_mutation(dentry, EV_FILE_DELETE);
}

SEC("lsm/path_truncate")
int BPF_PROG(core_path_truncate, struct path *path)
{
	struct dentry *d = BPF_CORE_READ(path, dentry);
	return gate_mutation(d, EV_FILE_WRITE);
}

SEC("lsm/path_rename")
int BPF_PROG(core_path_rename, struct path *old_dir, struct dentry *old_dentry,
	     struct path *new_dir, struct dentry *new_dentry)
{
	/* Deny if either the source or the destination is quarantined. */
	int r = gate_mutation(old_dentry, EV_FILE_WRITE);
	if (r)
		return r;
	return gate_mutation(new_dentry, EV_FILE_WRITE);
}

SEC("lsm/path_link")
int BPF_PROG(core_path_link, struct dentry *old_dentry, struct path *new_dir,
	     struct dentry *new_dentry)
{
	/* A hardlink to a quarantined inode would alias it to a new name: deny. */
	return gate_mutation(old_dentry, EV_FILE_WRITE);
}

SEC("lsm/path_symlink")
int BPF_PROG(core_path_symlink, struct path *dir, struct dentry *dentry,
	     const char *old_name)
{
	return gate_mutation(dentry, EV_FILE_WRITE);
}

SEC("lsm/path_chmod")
int BPF_PROG(core_path_chmod, struct path *path, umode_t mode)
{
	struct dentry *d = BPF_CORE_READ(path, dentry);
	return gate_mutation(d, EV_FILE_WRITE);
}

/* uid/gid arrive as kuid_t/kgid_t (small structs); read them as __u32 so the
 * BPF_PROG ctx cast works. We only gate on the target, not the new owner. */
SEC("lsm/path_chown")
int BPF_PROG(core_path_chown, struct path *path, __u32 uid, __u32 gid)
{
	struct dentry *d = BPF_CORE_READ(path, dentry);
	return gate_mutation(d, EV_FILE_WRITE);
}
