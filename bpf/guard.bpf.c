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
 * only the agent. */
struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, __u8);
} root_proof SEC(".maps");

/* daemon_unlock[0]: a CLOCK_MONOTONIC deadline in ns (the bpf_ktime_get_ns
 * clock). While now < deadline the root-proof restrictions on UNWATCHED callers
 * are lifted, so an operator can stop or update the daemon (a hardware-approved
 * unlock, or the daemon itself on a genuine shutdown). 0 = locked. It never
 * helps a watched process: the watched checks run first and do not consult it. */
struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, __u64);
} daemon_unlock SEC(".maps");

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
static __always_inline int operator_unlocked(void)
{
	__u32 z = 0;
	__u64 *until = bpf_map_lookup_elem(&daemon_unlock, &z);
	return until && *until && bpf_ktime_get_ns() < *until;
}
/* guard_emit: record a self-protection denial. These are integrity denials
 * (never softened by observe), so would_deny is always 0. The event carries no
 * file identity: the id fields stay zero so that nothing downstream can mistake
 * a signal number or a pid for an inode. The label says which rule fired. */
static __always_inline void guard_emit(__u32 pid, __u32 kind, const char *label, int len,
				       __u32 num, __u32 peer)
{
	/* num / peer are the event's own number fields (signal or bpf command,
	 * target tgid), not the file identity. */
	struct file_id none = {};
	emit_all(pid, kind, none, 0, label, len, 0, num, peer);
}

/* C3: propagate watch membership from parent to child on fork. With this, the
 * watched set is always complete and a simple per-tgid lookup is authoritative;
 * a double-fork / reparent cannot escape, because the child inherited the mark
 * at fork time, before it could reparent. */
static __always_inline int watch_propagate(struct task_struct *parent, struct task_struct *child)
{
	/* The parent's effective mark: the fast-path map first, then its own
	 * task-local mark (so propagation continues from a descendant that was
	 * only ever recorded in task storage, e.g. after an overflow). */
	__u32 pt = BPF_CORE_READ(parent, tgid);
	struct watch_val val = {};
	struct watch_val *w = bpf_map_lookup_elem(&watched_pids, &pt);
	if (w) {
		val = *w;
	} else {
		struct watch_val *pts = bpf_task_storage_get(&watched_task, parent, 0, 0);
		if (pts)
			val = *pts;
	}
	__u32 ct = BPF_CORE_READ(child, tgid);
	if (!val.mode) {
		/* A NEW process whose parent is not watched cannot be watched or
		 * protected yet: nobody has had the chance to name it. If the maps
		 * hold an entry under its tgid, that entry belongs to a DEAD process
		 * that used the number before (a mark written by userspace for a pid
		 * that had already exited is never removed by the exit hook, which
		 * had already run). Remove it here, so a recycled pid can never be
		 * born into someone else's watch tree or onto the protected list. */
		if (ct != pt) {
			bpf_map_delete_elem(&watched_pids, &ct);
			bpf_map_delete_elem(&protected_pids, &ct);
		}
		return 0;
	}

	/* Authoritative: mark the child's task-local storage with the WHOLE mark
	 * (mode, egress handle, tree id), so an egress-only child stays egress-only
	 * under its parent's handle and a tree-scoped approval follows the tree.
	 * This runs for a new THREAD too (ct == pt), not only a new process: task
	 * storage is per-task, and watched_pids is tgid-keyed and may have
	 * overflowed, so a thread without its own mark would read as unwatched once
	 * the map is full. The mark has no fixed ceiling and is attached to the
	 * task, so it survives watched_pids overflow AND later reparenting
	 * (orphaning to init). */
	struct watch_val *cts = bpf_task_storage_get(&watched_task, child, &val,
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

SEC("tp_btf/sched_process_fork")
int BPF_PROG(core_fork, struct task_struct *parent, struct task_struct *child)
{
	return watch_propagate(parent, child);
}

/* task_newtask: the same propagation for tasks that are NOT made by fork.
 * sched_process_fork is raised by kernel_clone(); a task the kernel creates
 * for a process by calling copy_process() directly - an io_uring io-wq worker
 * is the one that matters - never passes it. Such a worker shares the
 * process's tgid, so it is covered while the process has a watched_pids entry,
 * but a process covered only by its task-local mark (the fast-path map was
 * full at its fork) would get an UNMARKED worker, and every io_uring request
 * punted to it (connect, open, write) would run as if from an unwatched
 * process. task_newtask is raised inside copy_process itself, for every new
 * task, in the creating task's context; marking here closes that. For an
 * ordinary fork both tracepoints fire and the second is a no-op rewrite of
 * the same mark. */
SEC("tp_btf/task_newtask")
int BPF_PROG(core_newtask, struct task_struct *task, unsigned long clone_flags)
{
	struct task_struct *cur = (struct task_struct *)bpf_get_current_task_btf();
	if (!cur)
		return 0;
	return watch_propagate(cur, task);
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
	/* An io_uring polling thread that was gated for a ring's holder drops its
	 * gate when it exits, so its task id, once recycled, carries nothing. */
	if (BPF_CORE_READ(task, flags) & PF_IO_WORKER_) {
		__u32 tid = BPF_CORE_READ(task, pid);
		bpf_map_delete_elem(&sqpoll_gate, &tid);
	}
	/* The room a create at a listed (quiet or confidential) name reserved
	 * in the verdict map is keyed by the creating thread (file.bpf.c,
	 * quiet_placeholder). It is given back when the file is opened or
	 * mknod'ed; if the create failed after the reservation it would stay for
	 * good, one entry per thread id. The thread's end gives it back. */
	{
		struct file_id ph = {};
		ph.dev = ~0ULL;
		ph.ino = ((__u64)tgid << 32) | (__u32)BPF_CORE_READ(task, pid);
		bpf_map_delete_elem(&verdict_by_id, &ph);
	}
	int live = BPF_CORE_READ(task, signal, live.counter);
	if (live > 0)
		return 0; /* other threads of this group are still running */
	bpf_map_delete_elem(&watched_pids, &tgid);
	/* A protected pid stops being protected when its process dies. Otherwise
	 * the number, once recycled, would hand an unrelated process - possibly a
	 * watched one - the daemon's exemptions (bpf() freely, unsignalable). */
	bpf_map_delete_elem(&protected_pids, &tgid);
	/* Drop this process's scoped approvals (preauth) on exit, so a later
	 * process that receives the recycled tgid cannot inherit a still-unexpired
	 * grant. The table is small (4096) and group death is infrequent. */
	bpf_for_each_map_elem(&preauth, preauth_drop_tgid, &tgid, 0);
	return 0;
}

/* ---- work the kernel starts for a watched caller ----------------------------
 * request_key(2) for a key the kernel has to construct runs /sbin/request-key
 * as a usermode helper, and that runs a handler of the keyutils
 * configuration's choosing - key.dns_resolver resolves whatever name the
 * caller asked for and hands the answer back as the key's payload. The helper
 * is created by a kernel worker thread, not by the caller, so neither fork hook
 * gives it the caller's mark: it ran unwatched, and its egress was never
 * judged. A watched process could reach the network through it past its own
 * egress policy.
 *
 * The caller's mark is carried across instead. call_usermodehelper_exec runs
 * in the CALLER's context with the helper's subprocess_info, and waits;
 * call_usermodehelper_exec_async(info) is the first thing the new helper task
 * runs. The mark is parked under the info pointer in between, and the helper
 * takes it - it is then a member of the caller's watch tree (full or
 * egress-only, same handle), and so is everything it runs.
 *
 * Only the key upcall (/sbin/request-key, the kernel's fixed path for it):
 * module autoload and core dump helpers are the kernel's own machinery.
 *
 * fentry cannot refuse. If the mark cannot be parked (umh_owner full), the
 * count of such upcalls in flight (umh_unbound) is raised until the call
 * returns, and while it is non-zero an exec of /sbin/request-key by a process
 * with no mark is refused (core_umh_bprm): the closed direction. */
struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 4096);
	__type(key, __u64);			/* the struct subprocess_info pointer */
	__type(value, struct watch_val);
} umh_owner SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, __u64);
} umh_unbound SEC(".maps");

/* umh_lost: per caller task, set while its upcall's mark could not be parked. */
struct {
	__uint(type, BPF_MAP_TYPE_TASK_STORAGE);
	__uint(map_flags, BPF_F_NO_PREALLOC);
	__type(key, int);
	__type(value, __u8);
} umh_lost SEC(".maps");

#define REQUEST_KEY_PATH_ "/sbin/request-key"

static __always_inline int is_request_key_path(const char *path)
{
	char p[24] = {};
	if (!path)
		return 0;
	if (bpf_probe_read_kernel_str(p, sizeof(p), path) != sizeof(REQUEST_KEY_PATH_))
		return 0;
	return __builtin_memcmp(p, REQUEST_KEY_PATH_, sizeof(REQUEST_KEY_PATH_)) == 0;
}

SEC("fentry/call_usermodehelper_exec")
int BPF_PROG(core_umh_exec, struct subprocess_info *info, int wait)
{
	if (!info)
		return 0;
	__u32 tgid = bpf_get_current_pid_tgid() >> 32;
	struct watch_val *w = watch_ptr(tgid);
	if (!w)
		return 0;
	if (!is_request_key_path(BPF_CORE_READ(info, path)))
		return 0;
	__u64 k = (__u64)info;
	struct watch_val v = *w;
	if (!bpf_map_update_elem(&umh_owner, &k, &v, BPF_ANY))
		return 0;
	struct task_struct *cur = (struct task_struct *)bpf_get_current_task_btf();
	__u8 *lost = cur ? bpf_task_storage_get(&umh_lost, cur, 0, BPF_LOCAL_STORAGE_GET_F_CREATE) : 0;
	__u32 z = 0;
	__u64 *c = bpf_map_lookup_elem(&umh_unbound, &z);
	if (c)
		__sync_fetch_and_add(c, 1);
	if (lost)
		*lost = 1;
	return 0;
}

SEC("fexit/call_usermodehelper_exec")
int BPF_PROG(core_umh_exec_done, struct subprocess_info *info, int wait, int ret)
{
	__u64 k = (__u64)info;
	bpf_map_delete_elem(&umh_owner, &k);
	struct task_struct *cur = (struct task_struct *)bpf_get_current_task_btf();
	if (!cur)
		return 0;
	__u8 *lost = bpf_task_storage_get(&umh_lost, cur, 0, 0);
	if (lost && *lost) {
		*lost = 0;
		__u32 z = 0;
		__u64 *c = bpf_map_lookup_elem(&umh_unbound, &z);
		if (c && *c)
			__sync_fetch_and_sub(c, 1);
	}
	return 0;
}

SEC("fentry/call_usermodehelper_exec_async")
int BPF_PROG(core_umh_async, void *data)
{
	__u64 k = (__u64)data;
	struct watch_val *v = bpf_map_lookup_elem(&umh_owner, &k);
	if (!v)
		return 0;
	struct watch_val mark = *v;
	struct task_struct *cur = (struct task_struct *)bpf_get_current_task_btf();
	if (!cur)
		return 0;
	struct watch_val *ts = bpf_task_storage_get(&watched_task, cur, &mark,
						    BPF_LOCAL_STORAGE_GET_F_CREATE);
	if (ts)
		*ts = mark;
	return 0;
}

/* While an upcall's mark could not be parked, the key helper may not start
 * unmarked. */
SEC("lsm/bprm_check_security")
int BPF_PROG(core_umh_bprm, struct linux_binprm *bprm, int ret)
{
	if (ret != 0)
		return lsm_ret(ret);
	__u32 z = 0;
	__u64 *c = bpf_map_lookup_elem(&umh_unbound, &z);
	if (!c || !*c)
		return 0;
	__u32 tgid = bpf_get_current_pid_tgid() >> 32;
	if (watch_ptr(tgid))
		return 0;
	if (!is_request_key_path(BPF_CORE_READ(bprm, filename)))
		return 0;
	struct file_id none = {};
	emit_all(tgid, EV_EXEC, none, 0, "(umh-unbound)", 13, 0, 0, 0);
	return -EPERM;
}

/* task_kill: a watched agent may never signal a protected (daemon/helper) pid.
 * In root-proof mode, operator/root is also denied unless the unlock window
 * (daemon_unlock) is open. With root-proof off, an unwatched caller is never
 * restricted here. */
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
	/* The agent tree - fully watched or egress-only - may never signal the
	 * daemon, and the unlock window never helps it. */
	if (watched_eff(self)) {
		guard_emit(self, EV_SIGNAL, "(signal-daemon)", 15, (__u32)sig, target);
		return -EPERM;
	}
	/* Operator / root / systemd: free unless root-proof is on AND no unlock
	 * window is open. */
	if (root_proof_on() && !operator_unlocked()) {
		guard_emit(self, EV_SIGNAL, "(stop-protect)", 14, (__u32)sig, target);
		return -EPERM;
	}
	return 0;
}

/* ---- indirect ways to hurt a protected pid --------------------------------
 * task_kill is the hook for kill(2) and friends. It is not the only way to
 * deliver a fatal signal or to starve a process, and none of the routes below
 * passes through it:
 *   - an fd's owner signal: F_SETOWN to the daemon's pid + F_SETSIG + O_ASYNC
 *     makes the KERNEL send that signal to the daemon whenever the fd has I/O
 *     (file_send_sigiotask);
 *   - prlimit(2) on the daemon: a zero RLIMIT_CPU makes the kernel SIGKILL it,
 *     a zero RLIMIT_NOFILE or RLIMIT_AS cripples it (task_setrlimit);
 *   - sched_setscheduler / setpriority / ioprio on the daemon: starvation
 *     (task_setscheduler, task_setnice).
 * protect_gate applies task_kill's rule to all of them: a protected pid may do
 * it to itself; a watched process (any mode) never may; anyone else may unless
 * root-proof is on and no unlock window is open. */
static __always_inline int protect_gate(struct task_struct *p, __u32 kind, __u32 num,
					const char *label, int len)
{
	__u32 target = BPF_CORE_READ(p, tgid);
	if (!protected(target))
		return 0;
	__u32 self = bpf_get_current_pid_tgid() >> 32;
	if (self == target)
		return 0;
	if (watched_eff(self) || (root_proof_on() && !operator_unlocked())) {
		guard_emit(self, kind, label, len, num, target);
		return -EPERM;
	}
	return 0;
}

/* The owner signal is sent from whatever context the I/O happens in, so
 * "current" says nothing about who armed it. A protected pid therefore never
 * receives an fd-owner signal at all, except one raised by its own I/O: the
 * daemon has no use for being signalled through someone else's fd. */
SEC("lsm/file_send_sigiotask")
int BPF_PROG(core_file_send_sigiotask, struct task_struct *tsk, struct fown_struct *fown,
	     int sig, int ret)
{
	if (ret != 0)
		return lsm_ret(ret);
	__u32 target = BPF_CORE_READ(tsk, tgid);
	if (!protected(target))
		return 0;
	__u32 self = bpf_get_current_pid_tgid() >> 32;
	if (self == target)
		return 0;
	guard_emit(self, EV_SIGNAL, "(sigio-daemon)", 14, (__u32)sig, target);
	return -EPERM;
}

SEC("lsm/task_setrlimit")
int BPF_PROG(core_task_setrlimit, struct task_struct *p, unsigned int resource,
	     struct rlimit *new_rlim, int ret)
{
	if (ret != 0)
		return lsm_ret(ret);
	return protect_gate(p, EV_SIGNAL, resource, "(rlimit-daemon)", 15);
}

SEC("lsm/task_setscheduler")
int BPF_PROG(core_task_setscheduler, struct task_struct *p, int ret)
{
	if (ret != 0)
		return lsm_ret(ret);
	return protect_gate(p, EV_SIGNAL, 0, "(sched-daemon)", 14);
}

SEC("lsm/task_setioprio")
int BPF_PROG(core_task_setioprio, struct task_struct *p, int ioprio, int ret)
{
	if (ret != 0)
		return lsm_ret(ret);
	return protect_gate(p, EV_SIGNAL, 0, "(ioprio-daemon)", 15);
}

/* A perf event aimed at a protected pid. With attr.sigtrap the kernel sends
 * the target SIGTRAP on every overflow (fatal by default), and a root caller
 * passes perf's own permission check without any ptrace-style test, so
 * neither task_kill nor ptrace_access_check sees it; without sigtrap the
 * event still samples the daemon's registers and stacks. perf_event_alloc is
 * the hook that has the target task. Same rule as the others. */
SEC("lsm/perf_event_alloc")
int BPF_PROG(core_perf_event_alloc, struct perf_event *event, int ret)
{
	if (ret != 0)
		return lsm_ret(ret);
	struct task_struct *t = BPF_CORE_READ(event, hw.target);
	if (!t)
		return 0; /* a CPU-wide event: no target process */
	return protect_gate(t, EV_SIGNAL, 5 /* SIGTRAP */, "(perf-daemon)", 13);
}

SEC("lsm/task_setnice")
int BPF_PROG(core_task_setnice, struct task_struct *p, int nice, int ret)
{
	if (ret != 0)
		return lsm_ret(ret);
	return protect_gate(p, EV_SIGNAL, 0, "(nice-daemon)", 13);
}

/* inode_free_security: an inode is being destroyed. If its link count is zero
 * the FILE is gone (as opposed to an in-core inode being evicted while the
 * file lives on), and its number may be handed to the next file created on
 * that filesystem. Whatever verdict the dead file carried must not become the
 * new file's: an exec-allow would let a watched process run a file it wrote,
 * a deny or seal would pin an unrelated file. So the WHOLE entry is dropped -
 * allow bits, deny and seals alike. A deny that should outlive the file (a
 * quarantined path) is re-applied by the loader when something appears there
 * again; the silent deny list re-seals on arrival in the kernel. */
SEC("lsm/inode_free_security")
int BPF_PROG(core_inode_free, struct inode *inode)
{
	if (BPF_CORE_READ(inode, __i_nlink) != 0)
		return 0;
	struct file_id id = inode_id(inode);
	if (bpf_map_lookup_elem(&verdict_by_id, &id))
		bpf_map_delete_elem(&verdict_by_id, &id);
	return 0;
}

/* ptrace: a watched agent may not attach to another process (a memory-read
 * primitive that bypasses file gating). Self-ptrace is allowed.
 *
 *  - The daemon (a protected pid) is never a ptrace target for ANY watched
 *    process, egress-only included, and no approval opens that.
 *  - An egress-only process may attach only within its own watch tree (see
 *    the branch below for why that is an egress rule); otherwise ungated.
 *  - A fully watched process is denied every access mode, unless its tree holds
 *    an unexpired tree-scoped ptrace approval (preauth_tree_ok).
 * Only an ATTACH-mode denial is recorded: read-mode checks fire for every
 * /proc/<pid> a tool walks, and recording each would flood the ring. */
#define PTRACE_MODE_ATTACH_ 0x02
SEC("lsm/ptrace_access_check")
int BPF_PROG(core_ptrace, struct task_struct *child, unsigned int mode, int ret)
{
	if (ret != 0)
		return lsm_ret(ret);
	__u32 self = bpf_get_current_pid_tgid() >> 32;
	__u32 target = BPF_CORE_READ(child, tgid);
	if (target == self)
		return 0;
	struct watch_val *w = watch_ptr(self);
	if (!w) {
		/* Root-proof mode: an attach to the daemon is a way to stop it (or to
		 * run code as it) that task_kill never sees. While stop-protect is on
		 * and no unlock window is open, nobody but the daemon's own protected
		 * processes may attach to a protected pid. Read-mode access (ps,
		 * /proc) is left alone. */
		if ((mode & PTRACE_MODE_ATTACH_) && protected(target) && !protected(self) &&
		    root_proof_on() && !operator_unlocked()) {
			guard_emit(self, EV_PTRACE, "(stop-protect)", 14, 0, target);
			return -EPERM;
		}
		return 0;
	}
	__u8 wmode = w->mode;
	__u32 tree = w->tree;
	if (protected(target)) {
		if (mode & PTRACE_MODE_ATTACH_)
			guard_emit(self, EV_PTRACE, "(ptrace-daemon)", 15, 0, target);
		return -EPERM;
	}
	if (wmode == WATCH_EGRESS) {
		/* An egress-only process is governed on its egress alone, so ptrace
		 * is not gated for it - with one exception that IS an egress rule:
		 * attaching to a process OUTSIDE its own watch tree would let it
		 * make that process connect on its behalf, under that process's
		 * egress rules (none at all for an unwatched one) instead of its
		 * own handle. Read-mode access and attaching within its own tree
		 * stay free. A target not in the fast-path watch set reads as
		 * "outside": the closed direction. */
		if (!(mode & PTRACE_MODE_ATTACH_))
			return 0;
		struct watch_val *tw = bpf_map_lookup_elem(&watched_pids, &target);
		if (tw && tw->tree == tree && tree != 0)
			return 0;
		guard_emit(self, EV_PTRACE, "(ptrace-out-of-tree)", 20, 0, target);
		return -EPERM;
	}
	if (preauth_tree_ok(tree, EV_PTRACE))
		return 0;
	if (mode & PTRACE_MODE_ATTACH_)
		guard_emit(self, EV_PTRACE, "(ptrace)", 8, 0, target);
	return -EPERM;
}

/* bpf(): a watched agent may not call bpf() at all. H3: in root-proof mode,
 * also deny the ops that would disable enforcement without killing the daemon
 * (prog/link detach AND link-update AND map-update against our own objects).
 * The full build scopes the map-update check to our map ids; this reference
 * denies prog/link detach and link update from any non-daemon caller while
 * root-proof is on and no unlock window (daemon_unlock) is open. */
SEC("lsm/bpf")
int BPF_PROG(core_bpf, int cmd, union bpf_attr *attr, unsigned int size, int ret)
{
	if (ret != 0)
		return lsm_ret(ret);
	__u32 self = bpf_get_current_pid_tgid() >> 32;
	/* A map write by the engine itself is a policy change: bump the
	 * generation so a repeat after it is a new event (see policy_gen). It is
	 * bumped before the write lands; an event decided in that instant under
	 * the old policy can only share a window with the first post-change
	 * events, never fold them unless the whole burst falls in it. */
	switch (cmd) {
	case BPF_MAP_UPDATE_ELEM:
	case BPF_MAP_DELETE_ELEM:
	case BPF_MAP_LOOKUP_AND_DELETE_ELEM:
	case BPF_MAP_UPDATE_BATCH:
	case BPF_MAP_DELETE_BATCH:
	case BPF_MAP_LOOKUP_AND_DELETE_BATCH: {
		__u32 z = 0;
		__u32 *pw = bpf_map_lookup_elem(&policy_writer, &z);
		if (pw && *pw && *pw == self) {
			__u32 *g = bpf_map_lookup_elem(&policy_gen, &z);
			if (g)
				__sync_fetch_and_add(g, 1);
		}
		break;
	}
	default:
		break;
	}
	/* Watched is tested BEFORE protected: being on the protected list makes a
	 * process a non-target, it must never make a governed process exempt. A
	 * daemon never watches itself, so the order costs it nothing. */
	if (!watched_eff(self) && protected(self))
		return 0; /* the daemon must call bpf() freely */
	if (watched_eff(self)) {
		/* no legitimate agent use of bpf(); egress-only included */
		guard_emit(self, EV_BPF, "(bpf)", 5, (__u32)cmd, 0);
		return -EPERM;
	}
	if (root_proof_on() && !operator_unlocked()) {
		switch (cmd) {
		case BPF_PROG_DETACH:
		case BPF_LINK_DETACH:
		case BPF_LINK_UPDATE:
			guard_emit(self, EV_BPF, "(stop-protect)", 14, (__u32)cmd, 0);
			return -EPERM;
		default:
			return 0;
		}
	}
	return 0;
}
