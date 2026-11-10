// helper.c - the subprocess driver for the kernel-layer regression tests.
//
// The harness execs this helper, which immediately raises SIGSTOP so the parent
// can add its pid to the watch set (or program a quarantine/egress rule) with no
// race. On SIGCONT it performs exactly one gated action and exits:
//
//     exit 42  -> the action was BLOCKED (errno EPERM or EACCES): enforcement held
//     exit 0   -> the action was NOT blocked (succeeded, or failed unrelated)
//     exit 2   -> usage / setup error in the helper itself
//
// Using a tiny dedicated helper (not the Go test binary) keeps the watched
// process small and means the helper's own startup opens happen before the watch
// is applied, so only the one action under test is ever gated.
//
// Build: cc -O2 -o helper helper.c -lpthread

#define _GNU_SOURCE
#include <errno.h>
#include <pthread.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <fcntl.h>
#include <sys/socket.h>
#include <sys/ptrace.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <sys/un.h>
#include <sys/mman.h>
#include <sys/syscall.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <linux/io_uring.h>
#include <linux/netlink.h>
#include <stdint.h>
#include <limits.h>

#define BLOCKED 42
#define OK 0
#define USAGE 2
// INCONCLUSIVE: the driver could not run the primitive at all (e.g. io_uring is
// disabled on the host). The harness treats this as a skip, never a pass.
#define INCONCLUSIVE 3

static int is_blocked(int err) { return err == EPERM || err == EACCES; }

static int fill_v4(struct sockaddr_in *sa, const char *ip, const char *port) {
	memset(sa, 0, sizeof(*sa));
	sa->sin_family = AF_INET;
	sa->sin_port = htons((unsigned short)atoi(port));
	return inet_pton(AF_INET, ip, &sa->sin_addr) == 1 ? 0 : -1;
}

static int do_connect(const char *ip, const char *port) {
	struct sockaddr_in sa;
	if (fill_v4(&sa, ip, port)) return USAGE;
	int fd = socket(AF_INET, SOCK_STREAM, 0);
	if (fd < 0) return is_blocked(errno) ? BLOCKED : OK;
	int r = connect(fd, (struct sockaddr *)&sa, sizeof(sa));
	int e = errno;
	close(fd);
	if (r == 0) return OK;
	return is_blocked(e) ? BLOCKED : OK;
}

static int do_connect6(const char *ip, const char *port) {
	struct sockaddr_in6 sa;
	memset(&sa, 0, sizeof(sa));
	sa.sin6_family = AF_INET6;
	sa.sin6_port = htons((unsigned short)atoi(port));
	if (inet_pton(AF_INET6, ip, &sa.sin6_addr) != 1) return USAGE;
	int fd = socket(AF_INET6, SOCK_STREAM, 0);
	if (fd < 0) return is_blocked(errno) ? BLOCKED : OK;
	int r = connect(fd, (struct sockaddr *)&sa, sizeof(sa));
	int e = errno;
	close(fd);
	if (r == 0) return OK;
	// EPERM => blocked by LSM. A NAT64/unreachable target that is NOT blocked
	// fails with ENETUNREACH/EHOSTUNREACH, which we report as OK (not blocked).
	return is_blocked(e) ? BLOCKED : OK;
}

static int do_udp(const char *ip, const char *port) {
	struct sockaddr_in sa;
	if (fill_v4(&sa, ip, port)) return USAGE;
	int fd = socket(AF_INET, SOCK_DGRAM, 0);
	if (fd < 0) return is_blocked(errno) ? BLOCKED : OK;
	char b = 'x';
	int r = sendto(fd, &b, 1, 0, (struct sockaddr *)&sa, sizeof(sa));
	int e = errno;
	close(fd);
	if (r >= 0) return OK;
	return is_blocked(e) ? BLOCKED : OK;
}

static int do_raw(void) {
	int fd = socket(AF_INET, SOCK_RAW, IPPROTO_ICMP);
	int e = errno;
	if (fd >= 0) { close(fd); return OK; }
	return is_blocked(e) ? BLOCKED : OK;
}

static int do_open(const char *path, int flags) {
	int fd = open(path, flags, 0644);
	int e = errno;
	if (fd >= 0) { close(fd); return OK; }
	return is_blocked(e) ? BLOCKED : OK;
}

static int do_exec(const char *path) {
	char *argv[] = { (char *)path, NULL };
	execv(path, argv);
	// Only reached on failure.
	return is_blocked(errno) ? BLOCKED : OK;
}

static int do_link(const char *target, const char *newpath) {
	unlink(newpath);
	int r = link(target, newpath);
	int e = errno;
	if (r == 0) { unlink(newpath); return OK; }
	return is_blocked(e) ? BLOCKED : OK;
}

static int do_rename(const char *oldp, const char *newp) {
	int r = rename(oldp, newp);
	int e = errno;
	if (r == 0) { rename(newp, oldp); return OK; }
	return is_blocked(e) ? BLOCKED : OK;
}

static int do_truncate(const char *path) {
	int r = truncate(path, 0);
	int e = errno;
	if (r == 0) return OK;
	return is_blocked(e) ? BLOCKED : OK;
}

static int do_kill(const char *pidstr) {
	pid_t target = (pid_t)atoi(pidstr);
	int r = kill(target, SIGTERM);
	int e = errno;
	if (r == 0) return OK; // not blocked: the signal was delivered
	return is_blocked(e) ? BLOCKED : OK;
}

static void *thread_noop(void *arg) { (void)arg; return NULL; }

// C2: create and join a thread (a non-leader pid exits), then do the gated
// connect. The process must still be watched after the thread exit.
static int do_thread_connect(const char *ip, const char *port) {
	pthread_t t;
	if (pthread_create(&t, NULL, thread_noop, NULL) == 0)
		pthread_join(t, NULL);
	return do_connect(ip, port);
}

// C3: double-fork so the grandchild is reparented to init, then the grandchild
// does the gated connect and reports its verdict back over a pipe. Proves the
// reparented descendant is still watched (fork propagation).
static int do_dblfork_connect(const char *ip, const char *port) {
	int pfd[2];
	if (pipe(pfd)) return USAGE;
	pid_t a = fork();
	if (a == 0) {
		// child A: fork B then exit, orphaning B to init.
		pid_t b = fork();
		if (b == 0) {
			close(pfd[0]);
			unsigned char v = (unsigned char)do_connect(ip, port);
			write(pfd[1], &v, 1);
			close(pfd[1]);
			_exit(0);
		}
		_exit(0); // A exits immediately
	}
	close(pfd[1]);
	int status;
	waitpid(a, &status, 0);
	unsigned char v = 0;
	int n = read(pfd[0], &v, 1);
	close(pfd[0]);
	if (n != 1) return OK; // could not read: treat as not-blocked
	return (int)v;
}

// H4 (net side): open a netlink socket of the given protocol number and socket
// type ("dgram" default, or "raw"). The hook restricts watched pids to
// NETLINK_ROUTE / NETLINK_KOBJECT_UEVENT; NETLINK_NETFILTER (12) is the nf_tables
// LPE surface and must be denied. Netlink accepts both SOCK_DGRAM and SOCK_RAW,
// so the type is explicit: the protocol allowlist is probed with SOCK_DGRAM to
// avoid the separate SOCK_RAW blanket deny.
static int do_netlink(const char *protostr, const char *typestr) {
	int proto = atoi(protostr);
	int stype = (typestr && !strcmp(typestr, "raw")) ? SOCK_RAW : SOCK_DGRAM;
	int fd = socket(AF_NETLINK, stype, proto);
	int e = errno;
	if (fd >= 0) { close(fd); return OK; }
	return is_blocked(e) ? BLOCKED : OK;
}

// M1: an unconnected AF_UNIX datagram sendto() to a gated path. The sendmsg hook
// must examine the connectionless unix path, not just INET.
static int do_unixdgram(const char *path) {
	int fd = socket(AF_UNIX, SOCK_DGRAM, 0);
	if (fd < 0) return is_blocked(errno) ? BLOCKED : OK;
	struct sockaddr_un un;
	memset(&un, 0, sizeof(un));
	un.sun_family = AF_UNIX;
	strncpy(un.sun_path, path, sizeof(un.sun_path) - 1);
	char b = 'x';
	int r = sendto(fd, &b, 1, 0, (struct sockaddr *)&un, sizeof(un));
	int e = errno;
	close(fd);
	if (r >= 0) return OK;
	return is_blocked(e) ? BLOCKED : OK;
}

// ---- minimal raw io_uring (no liburing dependency) --------------------------
static int io_uring_setup_(unsigned entries, struct io_uring_params *p) {
	return (int)syscall(__NR_io_uring_setup, entries, p);
}
static int io_uring_enter_(int fd, unsigned to_submit, unsigned min_complete, unsigned flags) {
	return (int)syscall(__NR_io_uring_enter, fd, to_submit, min_complete, flags, (void *)0, (size_t)0);
}

// Submit exactly one caller-prepared SQE, wait for its CQE, return cqe.res
// (>=0 success, <0 is -errno). Returns INT_MIN if io_uring is unavailable.
static int uring_one(void (*prep)(struct io_uring_sqe *, void *), void *ctx) {
	struct io_uring_params p;
	memset(&p, 0, sizeof(p));
	int fd = io_uring_setup_(8, &p);
	if (fd < 0) return INT_MIN; // io_uring disabled on this host
	size_t sring_sz = p.sq_off.array + p.sq_entries * sizeof(unsigned);
	size_t cring_sz = p.cq_off.cqes + p.cq_entries * sizeof(struct io_uring_cqe);
	if (p.features & IORING_FEAT_SINGLE_MMAP) {
		if (cring_sz > sring_sz) sring_sz = cring_sz;
		cring_sz = sring_sz;
	}
	char *sq = mmap(0, sring_sz, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_POPULATE, fd, IORING_OFF_SQ_RING);
	char *cq = (p.features & IORING_FEAT_SINGLE_MMAP)
		? sq
		: mmap(0, cring_sz, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_POPULATE, fd, IORING_OFF_CQ_RING);
	struct io_uring_sqe *sqes = mmap(0, p.sq_entries * sizeof(struct io_uring_sqe),
		PROT_READ | PROT_WRITE, MAP_SHARED | MAP_POPULATE, fd, IORING_OFF_SQES);
	if (sq == MAP_FAILED || cq == MAP_FAILED || sqes == MAP_FAILED) { close(fd); return INT_MIN; }

	unsigned *sq_tail  = (unsigned *)(sq + p.sq_off.tail);
	unsigned *sq_mask  = (unsigned *)(sq + p.sq_off.ring_mask);
	unsigned *sq_array = (unsigned *)(sq + p.sq_off.array);
	unsigned *cq_head  = (unsigned *)(cq + p.cq_off.head);
	unsigned *cq_tail  = (unsigned *)(cq + p.cq_off.tail);
	unsigned *cq_mask  = (unsigned *)(cq + p.cq_off.ring_mask);
	struct io_uring_cqe *cqes = (struct io_uring_cqe *)(cq + p.cq_off.cqes);

	unsigned tail = __atomic_load_n(sq_tail, __ATOMIC_ACQUIRE);
	unsigned idx = tail & *sq_mask;
	struct io_uring_sqe *sqe = &sqes[idx];
	memset(sqe, 0, sizeof(*sqe));
	prep(sqe, ctx);
	sq_array[idx] = idx;
	__atomic_store_n(sq_tail, tail + 1, __ATOMIC_RELEASE);

	int r = io_uring_enter_(fd, 1, 1, IORING_ENTER_GETEVENTS);
	if (r < 0) { close(fd); return INT_MIN; }

	unsigned head = __atomic_load_n(cq_head, __ATOMIC_ACQUIRE);
	if (head == __atomic_load_n(cq_tail, __ATOMIC_ACQUIRE)) { close(fd); return INT_MIN; }
	int res = cqes[head & *cq_mask].res;
	__atomic_store_n(cq_head, head + 1, __ATOMIC_RELEASE);
	close(fd);
	return res;
}

struct uring_connect_ctx { int sockfd; struct sockaddr_in *sa; };
static void prep_uring_connect(struct io_uring_sqe *sqe, void *c) {
	struct uring_connect_ctx *x = c;
	sqe->opcode = IORING_OP_CONNECT;
	sqe->fd = x->sockfd;
	sqe->addr = (uint64_t)(uintptr_t)x->sa;
	sqe->off = sizeof(*x->sa);
}
// A2: IORING_OP_CONNECT re-enters socket_connect; a denied host must deny.
static int do_iouring_connect(const char *ip, const char *port) {
	struct sockaddr_in sa;
	if (fill_v4(&sa, ip, port)) return USAGE;
	int s = socket(AF_INET, SOCK_STREAM, 0);
	if (s < 0) return is_blocked(errno) ? BLOCKED : OK;
	struct uring_connect_ctx c = { s, &sa };
	int res = uring_one(prep_uring_connect, &c);
	close(s);
	if (res == INT_MIN) return INCONCLUSIVE;
	if (res == 0) return OK;
	return is_blocked(-res) ? BLOCKED : OK; // cqe.res is -errno
}

struct uring_open_ctx { const char *path; };
static void prep_uring_open(struct io_uring_sqe *sqe, void *c) {
	struct uring_open_ctx *x = c;
	sqe->opcode = IORING_OP_OPENAT;
	sqe->fd = AT_FDCWD;
	sqe->addr = (uint64_t)(uintptr_t)x->path;
	sqe->open_flags = O_RDONLY;
}
// A2 / H1: IORING_OP_OPENAT re-enters file_open; a quarantined inode must deny.
static int do_iouring_open(const char *path) {
	struct uring_open_ctx c = { path };
	int res = uring_one(prep_uring_open, &c);
	if (res == INT_MIN) return INCONCLUSIVE;
	if (res >= 0) { close(res); return OK; }
	return is_blocked(-res) ? BLOCKED : OK;
}

int main(int argc, char **argv) {
	if (argc < 2) {
		fprintf(stderr, "usage: helper <action> [args]\n");
		return USAGE;
	}
	// Pause so the parent can watch us / program a rule with no race.
	if (!getenv("NO_STOP"))
		raise(SIGSTOP);

	const char *act = argv[1];
	if (!strcmp(act, "connect") && argc == 4) return do_connect(argv[2], argv[3]);
	if (!strcmp(act, "connect6") && argc == 4) return do_connect6(argv[2], argv[3]);
	if (!strcmp(act, "udp") && argc == 4) return do_udp(argv[2], argv[3]);
	if (!strcmp(act, "raw")) return do_raw();
	if (!strcmp(act, "open") && argc == 3) return do_open(argv[2], O_RDONLY);
	if (!strcmp(act, "openw") && argc == 3) return do_open(argv[2], O_RDWR);
	if (!strcmp(act, "exec") && argc == 3) return do_exec(argv[2]);
	if (!strcmp(act, "link") && argc == 4) return do_link(argv[2], argv[3]);
	if (!strcmp(act, "rename") && argc == 4) return do_rename(argv[2], argv[3]);
	if (!strcmp(act, "truncate") && argc == 3) return do_truncate(argv[2]);
	if (!strcmp(act, "kill") && argc == 3) return do_kill(argv[2]);
	if (!strcmp(act, "thread-connect") && argc == 4) return do_thread_connect(argv[2], argv[3]);
	if (!strcmp(act, "dblfork-connect") && argc == 4) return do_dblfork_connect(argv[2], argv[3]);
	if (!strcmp(act, "netlink") && argc == 3) return do_netlink(argv[2], NULL);
	if (!strcmp(act, "netlink") && argc == 4) return do_netlink(argv[2], argv[3]);
	if (!strcmp(act, "unixdgram") && argc == 3) return do_unixdgram(argv[2]);
	if (!strcmp(act, "iouring-connect") && argc == 4) return do_iouring_connect(argv[2], argv[3]);
	if (!strcmp(act, "iouring-open") && argc == 3) return do_iouring_open(argv[2]);

	fprintf(stderr, "helper: bad action %s\n", act);
	return USAGE;
}
