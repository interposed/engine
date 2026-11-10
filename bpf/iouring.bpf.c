/* SPDX-License-Identifier: GPL-2.0
 *
 * iouring.bpf.c - io_uring LSM hooks.
 *
 * io_uring submits operations without issuing syscalls, so it bypasses seccomp
 * syscall filters and syscall auditing. It does NOT bypass LSM: io_uring network
 * and file ops re-enter the same VFS/LSM hooks (socket_connect, file_open,
 * bprm_check), so those are already covered by net.bpf.c / file.bpf.c. The one
 * gap is the io_uring command and credential surface, which has its own LSM
 * hooks. Hooking them is what makes "io_uring does not bypass us" actually true
 * rather than an assumption.
 *
 * For a watched agent:
 *   - uring_override_creds: deny running ops under a registered personality
 *     (IORING_REGISTER_PERSONALITY), which would run work with different creds.
 *   - uring_cmd: deny the passthrough command path (e.g. NVMe IORING_OP_URING_CMD),
 *     a raw device-command channel a governed agent has no business using.
 *   - uring_sqpoll: deny creating an SQPOLL kernel polling thread (it runs async
 *     submission off the agent's own task; disallow for a watched agent).
 *
 * NEEDS-LINUX-VERIFY note removed: compiled and verifier-checked on 6.12.
 */
#include "common.bpf.h"

char LICENSE[] SEC("license") = "GPL";

static __always_inline __u8 watched(__u32 tgid)
{
	__u8 *w = bpf_map_lookup_elem(&watched_pids, &tgid);
	return w ? *w : 0;
}

SEC("lsm/uring_override_creds")
int BPF_PROG(core_uring_override_creds, const struct cred *new, int ret)
{
	if (ret != 0)
		return lsm_ret(ret);
	__u32 tgid = bpf_get_current_pid_tgid() >> 32;
	if (watched(tgid)) {
		struct file_id z = {};
		emit(tgid, EV_BPF, z, observe_on(), "(uring_override_creds)", 22);
		return observe_on() ? 0 : -EPERM;
	}
	return 0;
}

SEC("lsm/uring_sqpoll")
int BPF_PROG(core_uring_sqpoll, int ret)
{
	if (ret != 0)
		return lsm_ret(ret);
	__u32 tgid = bpf_get_current_pid_tgid() >> 32;
	if (watched(tgid)) {
		struct file_id z = {};
		emit(tgid, EV_BPF, z, observe_on(), "(uring_sqpoll)", 14);
		return observe_on() ? 0 : -EPERM;
	}
	return 0;
}

SEC("lsm/uring_cmd")
int BPF_PROG(core_uring_cmd, struct io_uring_cmd *ioucmd, int ret)
{
	if (ret != 0)
		return lsm_ret(ret);
	__u32 tgid = bpf_get_current_pid_tgid() >> 32;
	if (watched(tgid)) {
		struct file_id z = {};
		emit(tgid, EV_BPF, z, observe_on(), "(uring_cmd passthrough)", 23);
		return observe_on() ? 0 : -EPERM;
	}
	return 0;
}
