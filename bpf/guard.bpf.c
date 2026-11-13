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
	/* The parent's effective mark: the fast-path map first, then its own
	 * task-local mark (so propagation continues from a descendant that was
	 * only ever recorded in task storage, e.g. after an overflow). */
	__u32 pt = BPF_CORE_READ(parent, tgid);
	__u8 val = 0;
	__u8 *w = bpf_map_lookup_elem(&watched_pids, &pt);
	if (w) {
		val = *w;
	} else {
		__u8 *pts = bpf_task_storage_get(&watched_task, parent, 0, 0);
		if (pts)
			val = *pts;
	}
	if (!val)
		return 0;
	__u32 ct = BPF_CORE_READ(child, tgid);

	/* Authoritative: mark the child's task-local storage. This runs for a new
	 * THREAD too (ct == pt), not only a new process: task storage is per-task,
	 * and watched_pids is tgid-keyed and may have overflowed, so a thread
	 * without its own mark would read as unwatched once the map is full. The
	 * mark has no fixed ceiling and is attached to the task, so it survives
	 * watched_pids overflow AND later reparenting (orphaning to init). */
	__u8 *cts = bpf_task_storage_get(&watched_task, child, &val,
					 BPF_LOCAL_STORAGE_GET_F_CREATE);

	/* A new process (not a thread) also wants a fast-path watched_pids entry.
	 * If the map is full the task-storage mark above still covers the child,
	 * so this is no longer a fail-open; flip the degraded flag only to keep the
	 * legacy walk and the operator signal alive. If even the task-storage mark
	 * failed to allocate (kernel memory exhaustion, in which the child could
	 * not have been cheaply created either), record a hard overflow so the
	 * degraded walk still applies. */
	__u8 new_process = (ct != pt);
	if ((new_process && bpf_map_update_elem(&watched_pids, &ct, &val, BPF_ANY)) || !cts) {
		__u32 z = 0;
		__u8 one = 1;
		bpf_map_update_elem(&watch_degraded, &z, &one, BPF_ANY);
		if (!cts) {
			struct file_id fz = {};
			emit(ct, EV_EXEC, fz, 0, "(watch-full)", 12);
		}
	}
	return 0;
}

/* C2: remove a process from the watch set ONLY when its thread-group leader
 * exits, not when any thread exits. The original deleted on every thread exit,
 * which self-unwatched multithreaded agents. */
SEC("tp_btf/sched_process_exit")
int BPF_PROG(core_exit, struct task_struct *task)
{
	/* Remove the watch only on real thread-GROUP death, not on leader-task
	 * exit. This tracepoint fires per task, after do_exit has decremented
	 * signal->live, so the last thread of the group sees live == 0. Keying on
	 * pid == tgid was wrong: a leader can pthread_exit while workers live, and
	 * an execve from a non-leader thread reaps the old leader (a pid == tgid
	 * exit) while the group lives on - both would have unwatched a running
	 * process. live reaching 0 is the only safe signal, and it holds whichever
	 * thread happens to be last. */
	__u32 tgid = BPF_CORE_READ(task, tgid);
	int live = BPF_CORE_READ(task, signal, live.counter);
	if (live > 0)
		return 0; /* other threads of this group are still running */
	bpf_map_delete_elem(&watched_pids, &tgid);
	/* Drop this process's scoped approvals (preauth) on exit, so a later
	 * process that receives the recycled tgid cannot inherit a still-unexpired
	 * grant. The table is small (4096) and group death is infrequent. */
	bpf_for_each_map_elem(&preauth, preauth_drop_tgid, &tgid, 0);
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
	if (watched_eff(self))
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
	if (!watched_eff(self))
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
	if (watched_eff(self))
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
