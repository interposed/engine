/* SPDX-License-Identifier: GPL-2.0
 *
 * exec.bpf.c - exec gating at bprm_check_security, keyed on inode identity.
 *
 * Closes: C1 (long-path d_path error now denies, before the watched check so a
 * denied binary is refused regardless of parent), A1 (decision on
 * (dev,ino), unlinked/memfd binaries denied), H5 seed (per-kind: an exec
 * allow bit, not a shared path allow).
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

SEC("lsm/bprm_check_security")
int BPF_PROG(core_bprm_check, struct linux_binprm *bprm, int ret)
{
	if (ret != 0)
		return lsm_ret(ret); /* respect a prior deny */

	/* Direct (trusted) access, not BPF_CORE_READ: bpf_d_path below needs a
	 * trusted file pointer, and vmlinux.h's preserve_access_index keeps the
	 * direct load CO-RE-relocatable. */
	struct file *file = bprm->file;
	if (!file)
		return -EPERM; /* no file to identify: deny */

	struct file_id id = file_identity(file);

	/* C1: resolve the path for the audit label AND to fail closed. A d_path
	 * error (path >= 256 bytes) must DENY, and the deny runs BEFORE the
	 * watched check so a denied binary cannot be laundered through a
	 * long path by an unwatched parent. */
	char buf[256];
	int n = resolve_file_path(file, buf, sizeof(buf));
	if (n <= 0) {
		/* unresolvable path: hard deny, record it. */
		emit(bpf_get_current_pid_tgid() >> 32, EV_EXEC, id, 0, "(unresolved)", 12);
		return -EPERM;
	}

	/* Deny is global: any process, watched or not, is denied exec of a
	 * denied inode. */
	if (id_verdict(id) & ID_DENIED) {
		emit(bpf_get_current_pid_tgid() >> 32, EV_EXEC, id, 0, buf, n);
		return -EPERM;
	}

	__u32 tgid = bpf_get_current_pid_tgid() >> 32;
	if (!watched(tgid)) {
		/* Fork propagation (guard.bpf.c) may have failed to record this child
		 * when watched_pids is full, leaving a watched tree's descendant
		 * untracked. watched_eff walks real_parent (when the set is degraded)
		 * to find a watched ancestor; if one exists this is such an escape:
		 * re-record the child, and if that insert also fails (the map is truly
		 * exhausted) deny the exec fail-closed rather than let an untrackable
		 * child of a watched process run. A child of an unwatched parent is a
		 * normal process and is allowed. */
		__u8 av = watched_eff(tgid);
		if (!av) {
			/* genuinely unwatched tree: only deny applies. Learn plane:
			 * a workload in a learn cgroup has the exec recorded; nothing
			 * is decided here. */
			if (learn_obj_want(EV_EXEC, id))
				emit_full(tgid, EV_EXEC, id, learn_wd(), buf, n, 0);
			return 0;
		}
		if (bpf_map_update_elem(&watched_pids, &tgid, &av, BPF_ANY)) {
			emit(tgid, EV_EXEC, id, 0, "(watch-full)", 12);
			return -EPERM; /* cannot track a watched tree's child: fail closed */
		}
		/* now tracked; fall through to the normal watched checks */
	}

	/* A1: an unlinked / memfd binary has no stable identity. Deny it for a
	 * watched process regardless of posture - there is nothing to allow. */
	if (id_is_zero(id)) {
		emit(tgid, EV_EXEC, id, 0, buf, n);
		return -EPERM;
	}

	/* Allowed-to-exec by identity: allow. */
	if (id_verdict(id) & ID_ALLOW_EXEC)
		return 0;

	/* Not explicitly allowed. A scoped approval (this tgid, this inode, not
	 * yet expired) opens it - preauth ranks below the ID_DENIED check above,
	 * so an approval can never override a written deny. */
	if (preauth_ok(tgid, EV_EXEC, 0, (const __u8 *)&id))
		return 0;

	/* Emit for the userspace policy/approval path. Under OBSERVE, record as
	 * would-deny and allow; under ENFORCE, deny (held, fail-closed). */
	__u8 obs = observe_on();
	emit(tgid, EV_EXEC, id, obs, buf, n);
	return obs ? 0 : -EPERM;
}
