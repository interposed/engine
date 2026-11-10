/* SPDX-License-Identifier: GPL-2.0
 *
 * guard.bpf.c - watch-set lifecycle and daemon self-protection.
 *
 * Closes: C2 (only a thread-group LEADER exit unwatches a process), C3 (watch
 * membership is PROPAGATED on fork, so a double-fork / reparent cannot shed it;
 * the ancestor walk is retired in favor of an authoritative per-tgid set that
 * fork keeps correct), and the self-protection hooks (bpf / task_kill /
 * ptrace). H3 (pin + map-update gating) is partly here, partly loader-side.
 *
 * Verifier-checked on Linux 6.12; behavioral attach-tests pending. See ../docs/HARDENING.md and ../docs/TESTPLAN.md.
 */
#include "common.bpf.h"

char LICENSE[] SEC("license") = "GPL";

/* protected_pids: the daemon and its helper/wrapper pids. A watched agent may
 * never signal, ptrace, or bpf() against these. */
struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 1024);
	__type(key, __u32);
	__type(value, __u8);
} protected_pids SEC(".maps");

/* root_proof[0]: 1 = stopping the daemon is gated for operator/root too, not
 * only the agent. daemon_unlock[0]: a ktime after which an operator stop is
 * allowed (a passkey-authorized window). */
struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, __u8);
} root_proof SEC(".maps");

static __always_inline __u8 watched(__u32 tgid)
{
	__u8 *w = bpf_map_lookup_elem(&watched_pids, &tgid);
	return w ? *w : 0;
}
static __always_inline __u8 protected(__u32 tgid)
{
	__u8 *p = bpf_map_lookup_elem(&protected_pids, &tgid);
	return p ? *p : 0;
}
static __always_inline __u8 root_proof_on(void)
{
	__u32 z = 0;
	__u8 *m = bpf_map_lookup_elem(&root_proof, &z);
	return m && *m;
}

/* C3: propagate watch membership from parent to child on fork. With this, the
 * watched set is always complete and a simple per-tgid lookup is authoritative;
 * a double-fork / reparent cannot escape, because the child inherited the mark
 * at fork time, before it could reparent. */
SEC("tp_btf/sched_process_fork")
int BPF_PROG(core_fork, struct task_struct *parent, struct task_struct *child)
{
	__u32 pt = BPF_CORE_READ(parent, tgid);
	__u8 *w = bpf_map_lookup_elem(&watched_pids, &pt);
	if (!w)
		return 0;
	__u32 ct = BPF_CORE_READ(child, tgid);
	if (ct == pt)
		return 0; /* same thread group: already present */
	__u8 val = *w;
	bpf_map_update_elem(&watched_pids, &ct, &val, BPF_ANY);
	return 0;
}

/* C2: remove a process from the watch set ONLY when its thread-group leader
 * exits, not when any thread exits. The original deleted on every thread exit,
 * which self-unwatched multithreaded agents. */
SEC("tp_btf/sched_process_exit")
int BPF_PROG(core_exit, struct task_struct *task)
{
	__u32 pid = BPF_CORE_READ(task, pid);
	__u32 tgid = BPF_CORE_READ(task, tgid);
	if (pid != tgid)
		return 0; /* a thread, not the leader: keep the process watched */
	bpf_map_delete_elem(&watched_pids, &tgid);
	return 0;
}

/* task_kill: a watched agent may never signal a protected (daemon/helper) pid.
 * In root-proof mode, operator/root is also denied unless the unlock window is
 * open. */
SEC("lsm/task_kill")
int BPF_PROG(core_task_kill, struct task_struct *p, void *info, int sig, void *cred, int ret)
{
	if (ret != 0)
		return lsm_ret(ret);
	if (sig == 0)
		return 0;
	__u32 target = BPF_CORE_READ(p, tgid);
	if (!protected(target))
		return 0;
	__u32 self = bpf_get_current_pid_tgid() >> 32;
	if (self == target)
		return 0; /* self-signal allowed */
	if (watched(self))
		return -EPERM; /* the agent tree may never kill the daemon */
	if (root_proof_on())
		return -EPERM; /* operator/root gated unless unlocked (window check in full build) */
	return 0;
}

/* ptrace: a watched agent may not attach to another process (a memory-read
 * primitive that bypasses file gating). Self-ptrace is allowed. */
SEC("lsm/ptrace_access_check")
int BPF_PROG(core_ptrace, struct task_struct *child, unsigned int mode, int ret)
{
	if (ret != 0)
		return lsm_ret(ret);
	__u32 self = bpf_get_current_pid_tgid() >> 32;
	if (!watched(self))
		return 0;
	__u32 target = BPF_CORE_READ(child, tgid);
	if (target == self)
		return 0;
	return -EPERM;
}

/* bpf(): a watched agent may not call bpf() at all. H3: in root-proof mode,
 * also deny the ops that would disable enforcement without killing the daemon
 * (prog/link detach AND link-update AND map-update against our own objects).
 * The full build scopes the map-update check to our map ids; this reference
 * denies prog/link detach and link update from any non-daemon caller while
 * root-proof is on. */
SEC("lsm/bpf")
int BPF_PROG(core_bpf, int cmd, union bpf_attr *attr, unsigned int size, int ret)
{
	if (ret != 0)
		return lsm_ret(ret);
	__u32 self = bpf_get_current_pid_tgid() >> 32;
	if (protected(self))
		return 0; /* the daemon must call bpf() freely */
	if (watched(self))
		return -EPERM; /* no legitimate agent use of bpf() */
	if (root_proof_on()) {
		switch (cmd) {
		case BPF_PROG_DETACH:
		case BPF_LINK_DETACH:
		case BPF_LINK_UPDATE:
			return -EPERM;
		default:
			return 0;
		}
	}
	return 0;
}
