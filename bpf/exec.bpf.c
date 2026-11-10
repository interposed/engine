/* SPDX-License-Identifier: GPL-2.0
 *
 * exec.bpf.c - exec gating at bprm_check_security, keyed on inode identity.
 *
 * Closes: C1 (long-path d_path error now denies, before the watched check so a
 * quarantined binary is refused regardless of parent), A1 (decision on
 * (dev,ino), unlinked/memfd binaries denied), H5 seed (per-kind trust: an exec
 * trust bit, not a shared path trust).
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
	 * watched check so a quarantined binary cannot be laundered through a
	 * long path by an unwatched parent. */
	char buf[256];
	int n = resolve_file_path(file, buf, sizeof(buf));
	if (n <= 0) {
		/* unresolvable path: hard deny, record it. */
		emit(bpf_get_current_pid_tgid() >> 32, EV_EXEC, id, 0, "(unresolved)", 12);
		return -EPERM;
	}

	/* Quarantine is global: any process, watched or not, is denied exec of a
	 * quarantined inode. */
	if (id_verdict(id) & ID_QUARANTINE) {
		emit(bpf_get_current_pid_tgid() >> 32, EV_EXEC, id, 0, buf, n);
		return -EPERM;
	}

	__u32 tgid = bpf_get_current_pid_tgid() >> 32;
	if (!watched(tgid))
		return 0; /* unwatched tree: only quarantine applies */

	/* A1: an unlinked / memfd binary has no stable identity. Deny it for a
	 * watched process regardless of posture - there is nothing to trust. */
	if (id_is_zero(id)) {
		emit(tgid, EV_EXEC, id, 0, buf, n);
		return -EPERM;
	}

	/* Trusted-to-exec by identity: allow. */
	if (id_verdict(id) & ID_TRUST_EXEC)
		return 0;

	/* Not explicitly trusted. Emit for the userspace policy/approval path.
	 * Under OBSERVE, record as would-deny and allow; under ENFORCE, deny.
	 * (The full build consults a per-pid preauth table here; this reference
	 * keeps the default fail-closed.) */
	__u8 obs = observe_on();
	emit(tgid, EV_EXEC, id, obs, buf, n);
	return obs ? 0 : -EPERM;
}
