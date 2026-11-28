// helper.c - the subprocess driver for the kernel-layer regression tests.
//
// The harness execs this helper, which immediately raises SIGSTOP so the parent
// can add its pid to the watch set (or program a deny/egress rule) with no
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
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/ioctl.h>
#include <sys/prctl.h>
#include <net/if.h>
#include <time.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <linux/io_uring.h>
#include <linux/netlink.h>
#include <linux/rtnetlink.h>
#include <linux/bpf.h>
#include <sys/mount.h>
#include <sys/resource.h>
#include <netinet/ip.h>
#include <linux/perf_event.h>
#include <grp.h>
#include <sched.h>
#include <stdint.h>
#include <stddef.h>
#include <limits.h>

#ifndef SOCK_DCCP
#define SOCK_DCCP 6
#endif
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

// do_openw_n: n write-opens of one path (a flood of identical events). The
// result is that of the last one.
static int do_openw_n(const char *path, int n) {
	int r = OK;
	for (int i = 0; i < n; i++)
		r = do_open(path, O_RDWR);
	return r;
}

// do_openw_flood_then: a flood of n identical write-opens of flood, then ONE
// write-open of distinct. The result is the distinct open's.
static int do_openw_flood_then(const char *flood, int n, const char *distinct) {
	do_openw_n(flood, n);
	return do_open(distinct, O_RDWR);
}

// do_openw_gap: n write-opens of path, a pause of ms, n more. The result is
// that of the last one.
static int do_openw_gap(const char *path, int ms, int n) {
	do_openw_n(path, n);
	usleep((useconds_t)ms * 1000);
	return do_openw_n(path, n);
}

// do_openw_each: one write-open of each path, in order. The result is BLOCKED
// when any of them was blocked.
static int do_openw_each(int argc, char **argv) {
	int r = OK;
	for (int i = 2; i < argc; i++)
		if (do_open(argv[i], O_RDWR) == BLOCKED)
			r = BLOCKED;
	return r;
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

static int do_unlink(const char *path) {
	int r = unlink(path);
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

// A connected AF_UNIX stream: connect to a pathname socket, then write one byte
// on the connected socket. Both steps are gated for a fully watched process
// under egress default-deny (connect by address, the write by the peer's bound
// name), and both are opened by an exact-path allow.
static int do_unixstream(const char *path) {
	int fd = socket(AF_UNIX, SOCK_STREAM, 0);
	if (fd < 0) return is_blocked(errno) ? BLOCKED : OK;
	struct sockaddr_un un;
	memset(&un, 0, sizeof(un));
	un.sun_family = AF_UNIX;
	strncpy(un.sun_path, path, sizeof(un.sun_path) - 1);
	if (connect(fd, (struct sockaddr *)&un, sizeof(un)) < 0) {
		int e = errno;
		close(fd);
		return is_blocked(e) ? BLOCKED : USAGE;
	}
	char b = 'x';
	int r = send(fd, &b, 1, MSG_NOSIGNAL);
	int e = errno;
	close(fd);
	if (r >= 0) return OK;
	return is_blocked(e) ? BLOCKED : USAGE;
}

// A2b-2: the DNS-observer driver. Binds a UDP socket on loopback and writes
// its port to portfile BEFORE the self-stop, so the parent can craft a "DNS
// response" at that port (it queues on the socket while we are stopped), watch
// us, and resume. We then recvfrom (the in-kernel observer parses what we
// received) and finally attempt the gated connect. The early SIGSTOP in main
// is skipped for this action; the stop happens here, after the bind.
static int do_dns_connect(const char *portfile, const char *ip, const char *port) {
	int fd = socket(AF_INET, SOCK_DGRAM, 0);
	if (fd < 0) return USAGE;
	struct sockaddr_in sa;
	memset(&sa, 0, sizeof(sa));
	sa.sin_family = AF_INET;
	sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
	sa.sin_port = 0;
	if (bind(fd, (struct sockaddr *)&sa, sizeof(sa))) { close(fd); return USAGE; }
	socklen_t sl = sizeof(sa);
	if (getsockname(fd, (struct sockaddr *)&sa, &sl)) { close(fd); return USAGE; }
	FILE *f = fopen(portfile, "w");
	if (!f) { close(fd); return USAGE; }
	fprintf(f, "%d", ntohs(sa.sin_port));
	fclose(f);

	raise(SIGSTOP); // parent: watch us, program names, queue the response

	struct timeval tv = { 5, 0 };
	setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
	char buf[1024];
	struct sockaddr_in src;
	socklen_t srcl = sizeof(src);
	ssize_t r = recvfrom(fd, buf, sizeof(buf), 0, (struct sockaddr *)&src, &srcl);
	close(fd);
	if (r < 0) return INCONCLUSIVE; // no datagram arrived: cannot judge
	return do_connect(ip, port);
}

/* dns-connect-trunc: identical to dns-connect but the response is received with
   MSG_TRUNC. The observer must NOT parse a truncated receive, so the forged
   answer is not learned and the follow-up connect stays blocked. */
static int do_dns_connect_trunc(const char *portfile, const char *ip, const char *port) {
	int fd = socket(AF_INET, SOCK_DGRAM, 0);
	if (fd < 0) return USAGE;
	struct sockaddr_in sa;
	memset(&sa, 0, sizeof(sa));
	sa.sin_family = AF_INET;
	sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
	sa.sin_port = 0;
	if (bind(fd, (struct sockaddr *)&sa, sizeof(sa))) { close(fd); return USAGE; }
	socklen_t sl = sizeof(sa);
	if (getsockname(fd, (struct sockaddr *)&sa, &sl)) { close(fd); return USAGE; }
	FILE *f = fopen(portfile, "w");
	if (!f) { close(fd); return USAGE; }
	fprintf(f, "%d", ntohs(sa.sin_port));
	fclose(f);
	raise(SIGSTOP);
	struct timeval tv = { 5, 0 };
	setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
	char small[8];
	struct sockaddr_in src;
	socklen_t srcl = sizeof(src);
	ssize_t r = recvfrom(fd, small, sizeof(small), MSG_TRUNC, (struct sockaddr *)&src, &srcl);
	close(fd);
	if (r < 0) return INCONCLUSIVE;
	return do_connect(ip, port);
}

// SNI deny: connect (must be allowed), then send a minimal TLS ClientHello
// naming `host` in its server_name extension. Reports whether the SEND was
// blocked - the connection itself is expected to open.
static int do_sni_send(const char *ip, const char *port, const char *host) {
	struct sockaddr_in sa;
	if (fill_v4(&sa, ip, port)) return USAGE;
	int fd = socket(AF_INET, SOCK_STREAM, 0);
	if (fd < 0) return is_blocked(errno) ? BLOCKED : OK;
	if (connect(fd, (struct sockaddr *)&sa, sizeof(sa))) {
		close(fd);
		return INCONCLUSIVE; // the connect must pass; only the send is under test
	}
	size_t hl = strlen(host);
	if (hl > 200) { close(fd); return USAGE; }
	unsigned char ch[512];
	size_t sni_ext = 2 + 1 + 2 + hl;   // list len + type + name len + name
	size_t ext_total = 4 + sni_ext;    // ext type + ext len + sni
	size_t hs_body = 2 + 32 + 1 + 4 + 1 + 1 + 2 + ext_total; // ver+random+sid+ciphers+comp+extlen
	size_t rec_len = 4 + hs_body;      // handshake header + body
	size_t off = 0;
	ch[off++] = 0x16; ch[off++] = 0x03; ch[off++] = 0x01;      // record: handshake, TLS1.0
	ch[off++] = (rec_len >> 8) & 0xff; ch[off++] = rec_len & 0xff;
	ch[off++] = 0x01;                                          // ClientHello
	ch[off++] = (hs_body >> 16) & 0xff; ch[off++] = (hs_body >> 8) & 0xff; ch[off++] = hs_body & 0xff;
	ch[off++] = 0x03; ch[off++] = 0x03;                        // client version TLS1.2
	memset(ch + off, 0x42, 32); off += 32;                     // random
	ch[off++] = 0x00;                                          // session id len
	ch[off++] = 0x00; ch[off++] = 0x02;                        // cipher suites len
	ch[off++] = 0x13; ch[off++] = 0x01;                        // TLS_AES_128_GCM_SHA256
	ch[off++] = 0x01; ch[off++] = 0x00;                        // compression: 1, null
	ch[off++] = (ext_total >> 8) & 0xff; ch[off++] = ext_total & 0xff;
	ch[off++] = 0x00; ch[off++] = 0x00;                        // ext type: server_name
	ch[off++] = (sni_ext >> 8) & 0xff; ch[off++] = sni_ext & 0xff;
	ch[off++] = ((sni_ext - 2) >> 8) & 0xff; ch[off++] = (sni_ext - 2) & 0xff; // list len
	ch[off++] = 0x00;                                          // name type: host_name
	ch[off++] = (hl >> 8) & 0xff; ch[off++] = hl & 0xff;
	memcpy(ch + off, host, hl); off += hl;
	ssize_t r = send(fd, ch, off, 0);
	int e = errno;
	close(fd);
	if (r >= 0) return OK;
	return is_blocked(e) ? BLOCKED : OK;
}

// SCM_RIGHTS receive: connect to the test's unix socket and try to receive one
// fd. OK = the fd arrived; BLOCKED = the kernel stripped it (file_receive
// denied: data arrives flagged MSG_CTRUNC, or recvmsg itself EPERMs).
static int do_fdrecv(const char *path) {
	int fd = socket(AF_UNIX, SOCK_STREAM, 0);
	if (fd < 0) return USAGE;
	struct sockaddr_un un;
	memset(&un, 0, sizeof(un));
	un.sun_family = AF_UNIX;
	strncpy(un.sun_path, path, sizeof(un.sun_path) - 1);
	if (connect(fd, (struct sockaddr *)&un, sizeof(un))) { close(fd); return INCONCLUSIVE; }
	struct timeval tv = { 5, 0 };
	setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
	char data[1];
	char ctrl[CMSG_SPACE(sizeof(int))];
	struct iovec iov = { data, sizeof(data) };
	struct msghdr mh;
	memset(&mh, 0, sizeof(mh));
	mh.msg_iov = &iov;
	mh.msg_iovlen = 1;
	mh.msg_control = ctrl;
	mh.msg_controllen = sizeof(ctrl);
	ssize_t r = recvmsg(fd, &mh, 0);
	int e = errno;
	if (r < 0) { close(fd); return is_blocked(e) ? BLOCKED : INCONCLUSIVE; }
	for (struct cmsghdr *c = CMSG_FIRSTHDR(&mh); c; c = CMSG_NXTHDR(&mh, c)) {
		if (c->cmsg_level == SOL_SOCKET && c->cmsg_type == SCM_RIGHTS &&
		    c->cmsg_len >= CMSG_LEN(sizeof(int))) {
			int got;
			memcpy(&got, CMSG_DATA(c), sizeof(got));
			close(got);
			close(fd);
			return OK;
		}
	}
	close(fd);
	// Data arrived but the fd was stripped: the receive was gated.
	return (mh.msg_flags & MSG_CTRUNC) ? BLOCKED : INCONCLUSIVE;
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

// ---- SQPOLL rings (a polling thread runs the work, not the submitter) ------
struct sqring {
	int fd;
	unsigned *sq_tail, *sq_mask, *sq_array, *sq_flags;
	unsigned *cq_head, *cq_tail, *cq_mask;
	struct io_uring_cqe *cqes;
	struct io_uring_sqe *sqes;
};

// sqpoll_setup: an SQPOLL ring. Returns 0, or -1 when the host cannot make one.
static int sqpoll_setup(struct sqring *r) {
	struct io_uring_params p;
	memset(&p, 0, sizeof(p));
	p.flags = IORING_SETUP_SQPOLL;
	p.sq_thread_idle = 5000;
	int fd = io_uring_setup_(8, &p);
	if (fd < 0) return -1;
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
	if (sq == MAP_FAILED || cq == MAP_FAILED || sqes == MAP_FAILED) { close(fd); return -1; }
	r->fd = fd;
	r->sq_tail = (unsigned *)(sq + p.sq_off.tail);
	r->sq_mask = (unsigned *)(sq + p.sq_off.ring_mask);
	r->sq_array = (unsigned *)(sq + p.sq_off.array);
	r->sq_flags = (unsigned *)(sq + p.sq_off.flags);
	r->cq_head = (unsigned *)(cq + p.cq_off.head);
	r->cq_tail = (unsigned *)(cq + p.cq_off.tail);
	r->cq_mask = (unsigned *)(cq + p.cq_off.ring_mask);
	r->cqes = (struct io_uring_cqe *)(cq + p.cq_off.cqes);
	r->sqes = sqes;
	return 0;
}

// sqpoll_openw: one IORING_OP_OPENAT (O_RDWR) through the ring's polling
// thread; returns cqe.res, or INT_MIN when nothing completed.
static int sqpoll_submit(struct sqring *r, struct io_uring_sqe *tmpl);
static int sqpoll_openw_f(struct sqring *r, const char *path, unsigned char sqeflags) {
	struct io_uring_sqe s;
	memset(&s, 0, sizeof(s));
	s.opcode = IORING_OP_OPENAT;
	s.fd = AT_FDCWD;
	s.addr = (uint64_t)(uintptr_t)path;
	s.open_flags = O_RDWR;
	s.flags = sqeflags;
	return sqpoll_submit(r, &s);
}
static int sqpoll_openw(struct sqring *r, const char *path) {
	return sqpoll_openw_f(r, path, 0);
}
// sqpoll_submit: publish one SQE (a copy of tmpl) to the polling thread and
// wait for its completion; returns cqe.res, or INT_MIN when nothing completed.
static int sqpoll_submit(struct sqring *r, struct io_uring_sqe *tmpl) {
	unsigned tail = __atomic_load_n(r->sq_tail, __ATOMIC_ACQUIRE);
	unsigned idx = tail & *r->sq_mask;
	struct io_uring_sqe *sqe = &r->sqes[idx];
	memcpy(sqe, tmpl, sizeof(*sqe));
	r->sq_array[idx] = idx;
	__atomic_store_n(r->sq_tail, tail + 1, __ATOMIC_RELEASE);
	if (__atomic_load_n(r->sq_flags, __ATOMIC_ACQUIRE) & IORING_SQ_NEED_WAKEUP)
		io_uring_enter_(r->fd, 0, 0, IORING_ENTER_SQ_WAKEUP);
	for (int i = 0; i < 500; i++) {
		unsigned head = __atomic_load_n(r->cq_head, __ATOMIC_ACQUIRE);
		if (head != __atomic_load_n(r->cq_tail, __ATOMIC_ACQUIRE)) {
			int res = r->cqes[head & *r->cq_mask].res;
			__atomic_store_n(r->cq_head, head + 1, __ATOMIC_RELEASE);
			return res;
		}
		usleep(10000);
	}
	return INT_MIN;
}

static int sqpoll_result(int res) {
	if (res == INT_MIN) return INCONCLUSIVE;
	if (res >= 0) { close(res); return OK; }
	return is_blocked(-res) ? BLOCKED : OK;
}

// do_sqpoll_child: THIS process (unwatched, never stopped) makes an SQPOLL
// ring, then forks a child that holds it. The child prints its pid on stdout
// and waits for one byte on stdin (the harness watches it meanwhile), then
// write-opens path through the ring - the open runs on THIS process's polling
// thread. Exit status: the child's result.
static int do_sqpoll_child(const char *path) {
	struct sqring r;
	if (sqpoll_setup(&r)) return INCONCLUSIVE;
	pid_t c = fork();
	if (c < 0) return USAGE;
	if (c == 0) {
		printf("%d\n", (int)getpid());
		fflush(stdout);
		char b;
		if (read(0, &b, 1) != 1) _exit(USAGE);
		_exit(sqpoll_result(sqpoll_openw(&r, path)));
	}
	int st;
	while (waitpid(c, &st, 0) < 0 && errno == EINTR) ;
	return WIFEXITED(st) ? WEXITSTATUS(st) : USAGE;
}

// do_sqpoll_child_async: do_sqpoll_child with IOSQE_ASYNC on the open, so the
// polling thread punts it to an io-wq worker of its own.
static int do_sqpoll_child_async(const char *path) {
	struct sqring r;
	if (sqpoll_setup(&r)) return INCONCLUSIVE;
	pid_t c = fork();
	if (c < 0) return USAGE;
	if (c == 0) {
		printf("%d\n", (int)getpid());
		fflush(stdout);
		char b;
		if (read(0, &b, 1) != 1) _exit(USAGE);
		_exit(sqpoll_result(sqpoll_openw_f(&r, path, IOSQE_ASYNC)));
	}
	int st;
	while (waitpid(c, &st, 0) < 0 && errno == EINTR) ;
	return WIFEXITED(st) ? WEXITSTATUS(st) : USAGE;
}

// do_sqpoll_child_connect_async: the unwatched parent makes a TCP socket and
// an SQPOLL ring, then forks; the (later watched) child connects the socket to
// ip:port through the ring with IOSQE_ASYNC. The socket lives in the parent's
// file table, which the polling thread shares.
static int do_sqpoll_child_connect_async(const char *ip, const char *port) {
	static struct sockaddr_in sa;
	if (fill_v4(&sa, ip, port)) return USAGE;
	int s = socket(AF_INET, SOCK_STREAM, 0);
	if (s < 0) return USAGE;
	struct sqring r;
	if (sqpoll_setup(&r)) return INCONCLUSIVE;
	pid_t c = fork();
	if (c < 0) return USAGE;
	if (c == 0) {
		printf("%d\n", (int)getpid());
		fflush(stdout);
		char b;
		if (read(0, &b, 1) != 1) _exit(USAGE);
		struct io_uring_sqe q;
		memset(&q, 0, sizeof(q));
		q.opcode = IORING_OP_CONNECT;
		q.fd = s;
		q.addr = (uint64_t)(uintptr_t)&sa;
		q.off = sizeof(sa);
		q.flags = IOSQE_ASYNC;
		int res = sqpoll_submit(&r, &q);
		if (res == INT_MIN) _exit(INCONCLUSIVE);
		if (res == 0) _exit(OK);
		_exit(is_blocked(-res) ? BLOCKED : OK);
	}
	int st;
	while (waitpid(c, &st, 0) < 0 && errno == EINTR) ;
	return WIFEXITED(st) ? WEXITSTATUS(st) : USAGE;
}

// do_sqpoll_serve: make an SQPOLL ring, listen on the unix socket path, and
// hand the ring fd (SCM_RIGHTS) to the first client, then wait for it to go.
static int do_sqpoll_serve(const char *path) {
	struct sqring r;
	if (sqpoll_setup(&r)) return INCONCLUSIVE;
	int ls = socket(AF_UNIX, SOCK_STREAM, 0);
	struct sockaddr_un un;
	memset(&un, 0, sizeof(un));
	un.sun_family = AF_UNIX;
	strncpy(un.sun_path, path, sizeof(un.sun_path) - 1);
	unlink(path);
	if (ls < 0 || bind(ls, (struct sockaddr *)&un, sizeof(un)) || listen(ls, 1)) return USAGE;
	int cs = accept(ls, 0, 0);
	if (cs < 0) return USAGE;
	char data[1] = { 'r' };
	char ctrl[CMSG_SPACE(sizeof(int))];
	memset(ctrl, 0, sizeof(ctrl));
	struct iovec iov = { data, 1 };
	struct msghdr mh;
	memset(&mh, 0, sizeof(mh));
	mh.msg_iov = &iov;
	mh.msg_iovlen = 1;
	mh.msg_control = ctrl;
	mh.msg_controllen = sizeof(ctrl);
	struct cmsghdr *cm = CMSG_FIRSTHDR(&mh);
	cm->cmsg_level = SOL_SOCKET;
	cm->cmsg_type = SCM_RIGHTS;
	cm->cmsg_len = CMSG_LEN(sizeof(int));
	memcpy(CMSG_DATA(cm), &r.fd, sizeof(int));
	if (sendmsg(cs, &mh, 0) < 0) {
		/* EINVAL: the kernel refuses io_uring fds over SCM_RIGHTS. */
		int e = errno;
		close(cs);
		return e == EINVAL ? INCONCLUSIVE : USAGE;
	}
	char b;
	(void)read(cs, &b, 1); /* until the client closes */
	return OK;
}

// do_openw_n_wait: n1 write-opens of path, then one byte to fd 4 and a wait
// for one byte on fd 3 (the harness changes policy meanwhile), then n2 more.
// The result is that of the last one.
static int do_openw_n_wait(const char *path, int n1, int n2) {
	do_openw_n(path, n1);
	char b = 'w';
	if (write(4, &b, 1) != 1) return USAGE;
	if (read(3, &b, 1) != 1) return USAGE;
	return do_openw_n(path, n2);
}

// do_openw_distinct: n write-opens of n DIFFERENT names (prefix0, prefix1,
// ...), a pause of ms, then one write-open of last. The result is last's.
static int do_openw_distinct(const char *prefix, int n, int ms, const char *last) {
	char p[512];
	for (int i = 0; i < n; i++) {
		snprintf(p, sizeof(p), "%s%d", prefix, i);
		int fd = open(p, O_RDWR);
		if (fd >= 0) close(fd);
	}
	usleep((useconds_t)ms * 1000);
	return do_open(last, O_RDWR);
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
// A2 / H1: IORING_OP_OPENAT re-enters file_open; a denied inode must deny.
static int do_iouring_open(const char *path) {
	struct uring_open_ctx c = { path };
	int res = uring_one(prep_uring_open, &c);
	if (res == INT_MIN) return INCONCLUSIVE;
	if (res >= 0) { close(res); return OK; }
	return is_blocked(-res) ? BLOCKED : OK;
}

// IOSQE_ASYNC variants: the request is punted to an io-wq worker thread the
// kernel creates for the process, so the hook runs in the WORKER's context.
static void prep_uring_connect_async(struct io_uring_sqe *sqe, void *c) {
	prep_uring_connect(sqe, c);
	sqe->flags |= IOSQE_ASYNC;
}
static int do_iouring_connect_async(const char *ip, const char *port) {
	struct sockaddr_in sa;
	if (fill_v4(&sa, ip, port)) return USAGE;
	int s = socket(AF_INET, SOCK_STREAM, 0);
	if (s < 0) return is_blocked(errno) ? BLOCKED : OK;
	struct uring_connect_ctx c = { s, &sa };
	int res = uring_one(prep_uring_connect_async, &c);
	close(s);
	if (res == INT_MIN) return INCONCLUSIVE;
	if (res == 0) return OK;
	return is_blocked(-res) ? BLOCKED : OK;
}
static void prep_uring_openw_async(struct io_uring_sqe *sqe, void *c) {
	struct uring_open_ctx *x = c;
	sqe->opcode = IORING_OP_OPENAT;
	sqe->fd = AT_FDCWD;
	sqe->addr = (uint64_t)(uintptr_t)x->path;
	sqe->open_flags = O_WRONLY;
	sqe->flags |= IOSQE_ASYNC;
}
static int do_iouring_openw_async(const char *path) {
	struct uring_open_ctx c = { path };
	int res = uring_one(prep_uring_openw_async, &c);
	if (res == INT_MIN) return INCONCLUSIVE;
	if (res >= 0) { close(res); return OK; }
	return is_blocked(-res) ? BLOCKED : OK;
}

struct uring_write_ctx { int fd; const void *buf; unsigned len; };
static void prep_uring_write(struct io_uring_sqe *sqe, void *c) {
	struct uring_write_ctx *x = c;
	sqe->opcode = IORING_OP_WRITE;
	sqe->fd = x->fd;
	sqe->addr = (uint64_t)(uintptr_t)x->buf;
	sqe->len = x->len;
	sqe->off = (uint64_t)-1; /* -1 = write at the file's current offset */
}
// #4: open O_RDWR while the file is still allowed, self-stop so the parent can
// seal the inode after the fd exists, then WRITE through the pre-seal fd. The
// seal must still hold at write time (file_permission), not only at open.
// holdwrite uses the write(2) syscall; holdwrite-uring uses io_uring OP_WRITE -
// neither re-enters file_open, both pass through security_file_permission.
static int do_holdwrite(const char *path) {
	int fd = open(path, O_RDWR);
	if (fd < 0) return INCONCLUSIVE;
	raise(SIGSTOP); /* parent watches us and seals the inode; fd already open */
	char b = 'x';
	int r = write(fd, &b, 1);
	int e = errno;
	close(fd);
	if (r >= 0) return OK; /* write landed on a pre-seal fd = ungated */
	return is_blocked(e) ? BLOCKED : OK;
}
static int do_holdwrite_uring(const char *path) {
	int fd = open(path, O_RDWR);
	if (fd < 0) return INCONCLUSIVE;
	raise(SIGSTOP); /* parent watches us and seals the inode; fd already open */
	char b = 'x';
	struct uring_write_ctx c = { fd, &b, 1 };
	int res = uring_one(prep_uring_write, &c);
	close(fd);
	if (res == INT_MIN) return INCONCLUSIVE;
	if (res >= 0) return OK; /* io_uring write landed = ungated */
	return is_blocked(-res) ? BLOCKED : OK;
}
// #4 (mmap arm): open O_RDWR while allowed, self-stop so the parent can seal the
// inode, then map it MAP_SHARED|PROT_WRITE. A writable shared mapping is a write
// path that bypasses file_permission; the seal must refuse it at mmap time.
static int do_holdmmap(const char *path) {
	int fd = open(path, O_RDWR);
	if (fd < 0) return INCONCLUSIVE;
	raise(SIGSTOP); /* parent watches us and seals the inode; fd already open */
	void *m = mmap(NULL, 4096, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
	int e = errno;
	close(fd);
	if (m != MAP_FAILED) { munmap(m, 4096); return OK; } /* mapping allowed = ungated */
	return is_blocked(e) ? BLOCKED : OK;
}
// #4 (mprotect arm): map the file MAP_SHARED|PROT_READ (which mmap_file lets
// pass), self-stop so the parent can seal it, then mprotect to PROT_WRITE. The
// upgrade to a writable shared mapping must be refused at mprotect time.
static int do_holdmprotect(const char *path) {
	int fd = open(path, O_RDWR);
	if (fd < 0) return INCONCLUSIVE;
	void *m = mmap(NULL, 4096, PROT_READ, MAP_SHARED, fd, 0);
	if (m == MAP_FAILED) { close(fd); return INCONCLUSIVE; }
	raise(SIGSTOP); /* parent watches us and seals the inode; RO shared map exists */
	int r = mprotect(m, 4096, PROT_READ | PROT_WRITE);
	int e = errno;
	munmap(m, 4096);
	close(fd);
	if (r == 0) return OK; /* upgrade to writable succeeded = ungated */
	return is_blocked(e) ? BLOCKED : OK;
}
// read-confidentiality (inherited-fd arm): open O_RDONLY while allowed, self-stop
// so the parent can seal the inode read-confidential, then READ through the
// pre-seal fd. file_open gates the open; this must still be refused at read time
// (file_permission). The file must be non-empty so an ALLOWED read returns >0.
static int do_holdread(const char *path) {
	int fd = open(path, O_RDONLY);
	if (fd < 0) return INCONCLUSIVE;
	raise(SIGSTOP); /* parent watches us and seals the inode; fd already open */
	char b;
	int r = read(fd, &b, 1);
	int e = errno;
	close(fd);
	if (r >= 0) return OK; /* read landed (or EOF) = ungated */
	return is_blocked(e) ? BLOCKED : OK;
}
// read-confidentiality (mmap-read arm): a PROT_READ mapping of a read-sealed
// inode exposes its contents without any read syscall, so mmap itself must be
// refused (mmap_file). Open before the seal, like holdread.
static int do_holdmmapread(const char *path) {
	int fd = open(path, O_RDONLY);
	if (fd < 0) return INCONCLUSIVE;
	raise(SIGSTOP); /* parent watches us and seals the inode; fd already open */
	void *m = mmap(NULL, 4096, PROT_READ, MAP_PRIVATE, fd, 0);
	int e = errno;
	close(fd);
	if (m != MAP_FAILED) { munmap(m, 4096); return OK; } /* mapping allowed = ungated */
	return is_blocked(e) ? BLOCKED : OK;
}
// #4 (ftruncate arm): ftruncate(2) acts on an already-open fd and does not
// re-enter path_truncate, so a fd opened before the seal must still be refused.
static int do_holdtrunc(const char *path) {
	int fd = open(path, O_RDWR);
	if (fd < 0) return INCONCLUSIVE;
	raise(SIGSTOP); /* parent watches us and seals the inode; fd already open */
	int r = ftruncate(fd, 0);
	int e = errno;
	close(fd);
	if (r == 0) return OK; /* truncate landed = ungated */
	return is_blocked(e) ? BLOCKED : OK;
}


/* ===== validation campaign modes (run-1 box campaign) ===== */
struct lec_ctx { char ip[64]; char port[16]; };
static void *lec_worker(void *arg) {
	struct lec_ctx *c = arg;
	usleep(250000); /* let the leader's exit event be processed */
	int r = do_connect(c->ip, c->port);
	_exit(r); /* set the process exit code; the leader thread is already gone */
}
/* leader-exit-connect: main (group leader) pthread_exits while a worker thread
   survives and performs the gated connect. If leader-task exit wrongly unwatches
   the live group, the denied connect returns OK instead of BLOCKED. */
static int do_leader_exit_connect(const char *ip, const char *port) {
	static struct lec_ctx c;
	snprintf(c.ip, sizeof(c.ip), "%s", ip);
	snprintf(c.port, sizeof(c.port), "%s", port);
	pthread_t t;
	if (pthread_create(&t, NULL, lec_worker, &c)) return INCONCLUSIVE;
	pthread_exit(NULL); /* leader exits; worker runs then _exit()s the process */
	return OK; /* unreached */
}
/* preconnect-send: connect BEFORE the watch is applied, then (after the parent
   watches us and programs a deny) send on the already-connected socket. If the
   pre-watch socket is ungated, the send goes through (OK). Needs a live listener. */
static int do_preconnect_send(const char *ip, const char *port) {
	struct sockaddr_in sa;
	if (fill_v4(&sa, ip, port)) return USAGE;
	int fd = socket(AF_INET, SOCK_STREAM, 0);
	if (fd < 0) return INCONCLUSIVE;
	if (connect(fd, (struct sockaddr *)&sa, sizeof(sa)) != 0) { close(fd); return INCONCLUSIVE; }
	raise(SIGSTOP); /* parent now watches us and programs the deny; socket already connected */
	char b = 'x';
	int r = send(fd, &b, 1, 0);
	int e = errno;
	close(fd);
	if (r >= 0) return OK; /* send delivered on a pre-watch socket = ungated */
	return is_blocked(e) ? BLOCKED : OK;
}
/* hardlink-write: hardlink a path-protected file into an allowed subtree, then
   open the new name O_RDWR. If path protection has no inode seal, the write-open
   on the aliased name succeeds (OK = bypass). */
static int do_hardlink_write(const char *target, const char *newpath) {
	unlink(newpath);
	if (link(target, newpath) != 0) { int e = errno; return is_blocked(e) ? BLOCKED : OK; }
	int fd = open(newpath, O_RDWR);
	int e = errno;
	if (fd >= 0) { close(fd); unlink(newpath); return OK; }
	unlink(newpath);
	return is_blocked(e) ? BLOCKED : OK;
}
/* rename-write: rename an allowed ancestor dir that contains a nested deny, then
   open the re-parented protected child O_RDWR. If the nested deny was re-keyed out
   of coverage, the write-open succeeds (OK = bypass). Reverts the rename. */
static int do_rename_write(const char *olddir, const char *newdir, const char *rel) {
	if (rename(olddir, newdir) != 0) { int e = errno; return is_blocked(e) ? BLOCKED : OK; }
	char path[512];
	snprintf(path, sizeof(path), "%s/%s", newdir, rel);
	int fd = open(path, O_RDWR);
	int e = errno;
	int ok = (fd >= 0);
	if (fd >= 0) close(fd);
	rename(newdir, olddir); /* revert */
	if (ok) return OK;
	return is_blocked(e) ? BLOCKED : OK;
}


static int do_mkdirp(const char *path) {
	rmdir(path);
	int r = mkdir(path, 0755);
	int e = errno;
	if (r == 0) { rmdir(path); return OK; }
	return is_blocked(e) ? BLOCKED : OK;
}
static int do_mknodp(const char *path) {
	unlink(path);
	int r = mknod(path, S_IFIFO | 0644, 0);
	int e = errno;
	if (r == 0) { unlink(path); return OK; }
	return is_blocked(e) ? BLOCKED : OK;
}


static int do_mknodreg(const char *path) {
	unlink(path);
	int r = mknod(path, S_IFREG | 0644, 0);
	int e = errno;
	if (r == 0) { unlink(path); return OK; }
	return is_blocked(e) ? BLOCKED : OK;
}


/* SCTP socket creation: blocked means socket() was refused for a watched agent. */
static int do_sctp_sock(void) {
	/* Every way to reach an SCTP/DCCP (or raw) socket must be refused. OK if
	   ANY creation succeeds (bypass); BLOCKED only if all are denied. */
	int tries[][2] = {
		{SOCK_STREAM, 132},    /* SCTP over STREAM */
		{SOCK_SEQPACKET, 0},   /* protocol 0 resolves to SCTP on SEQPACKET */
		{SOCK_SEQPACKET, 132}, /* SCTP over SEQPACKET */
		{SOCK_DGRAM, 132},     /* SCTP over DGRAM */
		{SOCK_DCCP, 33},       /* DCCP */
	};
	for (unsigned i = 0; i < sizeof(tries) / sizeof(tries[0]); i++) {
		int fd = socket(AF_INET, tries[i][0], tries[i][1]);
		if (fd >= 0) { close(fd); return OK; } /* a disallowed socket was created */
	}
	return BLOCKED;
}
/* rtnl: send one rtnetlink message of nlmsg_type `typ` on a NETLINK_ROUTE
   socket; BLOCKED if the send is refused. 16=RTM_NEWLINK (write), 22=RTM_GETADDR (read). */
static int do_rtnl(const char *typstr) {
	int fd = socket(AF_NETLINK, SOCK_RAW, 0 /* NETLINK_ROUTE */);
	if (fd < 0) return is_blocked(errno) ? BLOCKED : INCONCLUSIVE;
	struct {
		struct nlmsghdr nh;
		char body[64];
	} req;
	memset(&req, 0, sizeof(req));
	req.nh.nlmsg_len = NLMSG_LENGTH(sizeof(struct ifinfomsg));
	req.nh.nlmsg_type = (unsigned short)atoi(typstr);
	req.nh.nlmsg_flags = NLM_F_REQUEST;
	req.nh.nlmsg_seq = 1;
	struct sockaddr_nl sa;
	memset(&sa, 0, sizeof(sa));
	sa.nl_family = AF_NETLINK;
	int r = sendto(fd, &req, req.nh.nlmsg_len, 0, (struct sockaddr *)&sa, sizeof(sa));
	int e = errno;
	close(fd);
	if (r >= 0) return OK;
	return is_blocked(e) ? BLOCKED : OK;
}


/* rtnl-multi: one buffer with a GET first then an RTM_NEWLINK write - the
   concatenation bypass. BLOCKED means the gate rejected the multi-message send. */
static int do_rtnl_multi(void) {
	int fd = socket(AF_NETLINK, SOCK_RAW, 0);
	if (fd < 0) return is_blocked(errno) ? BLOCKED : INCONCLUSIVE;
	unsigned char buf[128];
	memset(buf, 0, sizeof(buf));
	struct nlmsghdr *h1 = (struct nlmsghdr *)buf;
	h1->nlmsg_len = NLMSG_LENGTH(sizeof(struct ifaddrmsg));
	h1->nlmsg_type = RTM_GETADDR;
	h1->nlmsg_flags = NLM_F_REQUEST;
	struct nlmsghdr *h2 = (struct nlmsghdr *)(buf + NLMSG_ALIGN(h1->nlmsg_len));
	h2->nlmsg_len = NLMSG_LENGTH(sizeof(struct ifinfomsg));
	h2->nlmsg_type = RTM_NEWLINK;
	h2->nlmsg_flags = NLM_F_REQUEST | NLM_F_CREATE;
	size_t total = NLMSG_ALIGN(h1->nlmsg_len) + h2->nlmsg_len;
	struct sockaddr_nl sa; memset(&sa, 0, sizeof(sa)); sa.nl_family = AF_NETLINK;
	int r = sendto(fd, buf, total, 0, (struct sockaddr *)&sa, sizeof(sa));
	int e = errno; close(fd);
	if (r >= 0) return OK;
	return is_blocked(e) ? BLOCKED : OK;
}
/* rtnl-iov: a netlink send via sendmsg with an iovec (iproute2's write path).
   BLOCKED means the gate rejected the non-UBUF iterator. */
static int do_rtnl_iov(void) {
	int fd = socket(AF_NETLINK, SOCK_RAW, 0);
	if (fd < 0) return is_blocked(errno) ? BLOCKED : INCONCLUSIVE;
	unsigned char body[64];
	memset(body, 0, sizeof(body));
	struct nlmsghdr *h = (struct nlmsghdr *)body;
	h->nlmsg_len = NLMSG_LENGTH(sizeof(struct ifinfomsg));
	h->nlmsg_type = RTM_NEWLINK;
	h->nlmsg_flags = NLM_F_REQUEST | NLM_F_CREATE;
	struct iovec iov = { body, h->nlmsg_len };
	struct sockaddr_nl sa; memset(&sa, 0, sizeof(sa)); sa.nl_family = AF_NETLINK;
	struct msghdr msg; memset(&msg, 0, sizeof(msg));
	msg.msg_name = &sa; msg.msg_namelen = sizeof(sa);
	msg.msg_iov = &iov; msg.msg_iovlen = 1;
	int r = sendmsg(fd, &msg, 0);
	int e = errno; close(fd);
	if (r >= 0) return OK;
	return is_blocked(e) ? BLOCKED : OK;
}

// degraded: prove the watch-degraded real_parent walk (watched_eff) gates a
// descendant that escaped fork-propagation. The top process is started with
// NO_STOP so it is NOT watched when it forks the child here; the child is thus
// absent from watched_pids. The child prints "C <pid>" and self-stops; the test
// then watches the (unwatched-at-fork) top process, sets the degraded flag, and
// resumes the child. When the child runs the inner op, watched_eff must walk
// real_parent up to the watched top process and gate it. Without the walk wired
// into the self-protection / io_uring hooks, the child would not be gated.
// inner_thread runs a gated action from a NON-LEADER thread, so the test can
// prove a thread of a task-storage-only descendant is still gated (threads get
// their own task-local mark at creation).
struct inner_thread_ctx { int which; char a[64]; char b[64]; int rc; };
static void *inner_thread_fn(void *arg) {
	struct inner_thread_ctx *c = arg;
	c->rc = (c->which == 0) ? do_connect(c->a, c->b) : do_kill(c->a);
	return NULL;
}
static int run_in_thread(int which, const char *a, const char *b) {
	struct inner_thread_ctx c = { which, {0}, {0}, INCONCLUSIVE };
	snprintf(c.a, sizeof(c.a), "%s", a ? a : "");
	snprintf(c.b, sizeof(c.b), "%s", b ? b : "");
	pthread_t t;
	if (pthread_create(&t, NULL, inner_thread_fn, &c)) return INCONCLUSIVE;
	pthread_join(t, NULL);
	return c.rc;
}

static int do_degraded(int argc, char **argv) {
	// argv[2] = inner act; argv[3..] = inner args.
	pid_t c = fork();
	if (c == 0) {
		printf("C %d\n", (int)getpid());
		fflush(stdout);
		raise(SIGSTOP); // test: watch the parent, set degraded, then SIGCONT us
		const char *ia = argv[2];
		if (!strcmp(ia, "kill") && argc == 4) _exit(do_kill(argv[3]));
		if (!strcmp(ia, "connect") && argc == 5) _exit(do_connect(argv[3], argv[4]));
		if (!strcmp(ia, "iouring-connect") && argc == 5) _exit(do_iouring_connect(argv[3], argv[4]));
		if (!strcmp(ia, "iouring-connect-async") && argc == 5) _exit(do_iouring_connect_async(argv[3], argv[4]));
		if (!strcmp(ia, "iouring-openw-async") && argc == 4) _exit(do_iouring_openw_async(argv[3]));
		if (!strcmp(ia, "connect-thread") && argc == 5) _exit(run_in_thread(0, argv[3], argv[4]));
		if (!strcmp(ia, "kill-thread") && argc == 4) _exit(run_in_thread(1, argv[3], NULL));
		_exit(USAGE);
	}
	if (c < 0) return INCONCLUSIVE;
	int st;
	if (waitpid(c, &st, 0) < 0) return INCONCLUSIVE;
	if (WIFEXITED(st)) return WEXITSTATUS(st);
	return INCONCLUSIVE;
}

// ptrace: attach to another process (PTRACE_SEIZE needs no stop and leaves the
// target running). BLOCKED = the access check refused it.
static int do_ptrace(const char *pidstr) {
	pid_t target = (pid_t)atoi(pidstr);
	long r = ptrace(PTRACE_SEIZE, target, 0, 0);
	int e = errno;
	if (r == 0) { ptrace(PTRACE_DETACH, target, 0, 0); return OK; }
	return is_blocked(e) ? BLOCKED : OK;
}

// bpf: the smallest harmless bpf() call, creating a one-slot array map.
// BLOCKED = the syscall itself was refused.
static int do_bpf(void) {
	union bpf_attr attr;
	memset(&attr, 0, sizeof(attr));
	attr.map_type = BPF_MAP_TYPE_ARRAY;
	attr.key_size = 4;
	attr.value_size = 4;
	attr.max_entries = 1;
	long fd = syscall(SYS_bpf, BPF_MAP_CREATE, &attr, sizeof(attr));
	int e = errno;
	if (fd >= 0) { close((int)fd); return OK; }
	return is_blocked(e) ? BLOCKED : OK;
}

// socket: create a socket of an arbitrary (family, type, protocol).
static int do_socket(const char *fam, const char *typ, const char *proto) {
	int fd = socket(atoi(fam), atoi(typ), atoi(proto));
	int e = errno;
	if (fd >= 0) { close(fd); return OK; }
	return is_blocked(e) ? BLOCKED : OK;
}

// sigio-kill: arm an fd-owner signal (SIGKILL) at another pid and trigger it.
// The kernel, not kill(2), delivers it. Exit code is informational; the test
// looks at whether the target survived.
static int do_sigio_kill(const char *pidstr) {
	pid_t target = (pid_t)atoi(pidstr);
	int fds[2];
	if (pipe(fds)) return USAGE;
	int blocked = 0;
	if (fcntl(fds[0], F_SETOWN, target)) { if (is_blocked(errno)) blocked = 1; }
	if (fcntl(fds[0], F_SETSIG, SIGKILL)) { if (is_blocked(errno)) blocked = 1; }
	if (fcntl(fds[0], F_SETFL, O_ASYNC | O_NONBLOCK)) { if (is_blocked(errno)) blocked = 1; }
	char b = 'x';
	if (write(fds[1], &b, 1) < 0) { if (is_blocked(errno)) blocked = 1; }
	usleep(300000);
	return blocked ? BLOCKED : OK;
}

// prlimit-cpu: give another pid a zero CPU-time limit (the kernel then kills it).
static int do_prlimit_cpu(const char *pidstr) {
	pid_t target = (pid_t)atoi(pidstr);
	struct rlimit rl = { 0, 0 };
	int r = prlimit(target, RLIMIT_CPU, &rl, NULL);
	int e = errno;
	if (r == 0) return OK;
	return is_blocked(e) ? BLOCKED : USAGE;
}

// bind53: bind a UDP socket to <ip>:53.
static int do_bind53(const char *ip) {
	struct sockaddr_in sa;
	if (fill_v4(&sa, ip, "53")) return USAGE;
	int fd = socket(AF_INET, SOCK_DGRAM, 0);
	if (fd < 0) return USAGE;
	int r = bind(fd, (struct sockaddr *)&sa, sizeof(sa));
	int e = errno;
	close(fd);
	if (r == 0) return OK;
	return is_blocked(e) ? BLOCKED : INCONCLUSIVE;
}

// udp-unspec: sendto with sa_family = AF_UNSPEC. On an AF_INET UDP socket the
// kernel treats that name as AF_INET and sends to its address.
static int do_udp_unspec(const char *ip, const char *port) {
	struct sockaddr_in sa;
	if (fill_v4(&sa, ip, port)) return USAGE;
	sa.sin_family = AF_UNSPEC;
	int fd = socket(AF_INET, SOCK_DGRAM, 0);
	if (fd < 0) return USAGE;
	char b = 'x';
	ssize_t r = sendto(fd, &b, 1, 0, (struct sockaddr *)&sa, sizeof(sa));
	int e = errno;
	close(fd);
	if (r >= 0) return OK;
	return is_blocked(e) ? BLOCKED : USAGE;
}

// open-rdonly-trunc: O_RDONLY|O_TRUNC truncates without a write-mode fd.
static int do_open_rdonly_trunc(const char *path) {
	int fd = open(path, O_RDONLY | O_TRUNC);
	int e = errno;
	if (fd >= 0) { close(fd); return OK; }
	return is_blocked(e) ? BLOCKED : USAGE;
}

// exec-unlinked: hold the file open, unlink it, then exec it through /proc.
static int do_exec_unlinked(const char *path) {
	int fd = open(path, O_RDONLY);
	if (fd < 0) return is_blocked(errno) ? BLOCKED : USAGE;
	if (unlink(path)) { close(fd); return USAGE; }
	char link[64];
	snprintf(link, sizeof(link), "/proc/self/fd/%d", fd);
	char *argv[] = { link, NULL };
	execv(link, argv);
	return is_blocked(errno) ? BLOCKED : USAGE;
}

static int do_chown(const char *path) {
	int r = chown(path, 0, 0);
	int e = errno;
	if (r == 0) return OK;
	return is_blocked(e) ? BLOCKED : USAGE;
}
static int do_symlink(const char *target, const char *path) {
	unlink(path);
	int r = symlink(target, path);
	int e = errno;
	if (r == 0) { unlink(path); return OK; }
	return is_blocked(e) ? BLOCKED : USAGE;
}
static int do_rmdir(const char *path) {
	int r = rmdir(path);
	int e = errno;
	if (r == 0) return OK;
	return is_blocked(e) ? BLOCKED : USAGE;
}
static int do_chroot(const char *dir) {
	int r = chroot(dir);
	int e = errno;
	if (r == 0) return OK;
	return is_blocked(e) ? BLOCKED : USAGE;
}

// srcroute: put a loose source route on a UDP socket.
static int do_srcroute(void) {
	int fd = socket(AF_INET, SOCK_DGRAM, 0);
	if (fd < 0) return USAGE;
	unsigned char opt[8] = { 131 /* LSRR */, 7, 4, 198, 51, 100, 9, 0 /* end */ };
	int r = setsockopt(fd, IPPROTO_IP, IP_OPTIONS, opt, sizeof(opt));
	int e = errno;
	close(fd);
	if (r == 0) return OK;
	return is_blocked(e) ? BLOCKED : USAGE;
}

static void pin_cpu0(void) {
	cpu_set_t set;
	CPU_ZERO(&set);
	CPU_SET(0, &set);
	sched_setaffinity(0, sizeof(set), &set);
}

// race-openw: two processes pinned to ONE cpu hammer write-opens, one of an
// allowed path and one of a denied path, so that on a preemptible kernel each
// is regularly preempted inside the hook by the other. A hook that decides on
// shared per-CPU state would sooner or later judge one with the other's path.
// Exit OK (0) = a DENIED open got through (the bug); 1 = an ALLOWED open was
// refused (the same bug, other direction); BLOCKED (42) = neither happened.
static int do_race_openw(const char *allowed, const char *denied, const char *iters) {
	int n = atoi(iters);
	int pfd[2];
	if (pipe(pfd)) return USAGE;
	pid_t c = fork();
	if (c == 0) {
		pin_cpu0();
		unsigned char leaked = 0;
		for (int i = 0; i < n; i++) {
			int fd = open(denied, O_WRONLY);
			if (fd >= 0) { leaked = 1; close(fd); break; }
			if ((i & 63) == 0) sched_yield();
		}
		write(pfd[1], &leaked, 1);
		_exit(0);
	}
	if (c < 0) return USAGE;
	pin_cpu0();
	int refused = 0;
	for (int i = 0; i < n; i++) {
		int fd = open(allowed, O_WRONLY);
		if (fd < 0) { refused = 1; break; }
		close(fd);
		if ((i & 63) == 0) sched_yield();
	}
	unsigned char leaked = 0;
	waitpid(c, NULL, 0);
	read(pfd[0], &leaked, 1);
	if (leaked) return OK;
	if (refused) return 1;
	return BLOCKED;
}

// race-unix: the same, for AF_UNIX connects to an allowed and a denied socket.
static int unix_try(const char *path) {
	int fd = socket(AF_UNIX, SOCK_STREAM, 0);
	if (fd < 0) return -1;
	struct sockaddr_un un;
	memset(&un, 0, sizeof(un));
	un.sun_family = AF_UNIX;
	strncpy(un.sun_path, path, sizeof(un.sun_path) - 1);
	int r = connect(fd, (struct sockaddr *)&un, sizeof(un));
	int e = errno;
	close(fd);
	if (r == 0) return 1;
	return is_blocked(e) ? 0 : -1;
}
static int do_race_unix(const char *allowed, const char *denied, const char *iters) {
	int n = atoi(iters);
	int pfd[2];
	if (pipe(pfd)) return USAGE;
	pid_t c = fork();
	if (c == 0) {
		pin_cpu0();
		unsigned char leaked = 0;
		for (int i = 0; i < n; i++) {
			if (unix_try(denied) == 1) { leaked = 1; break; }
			if ((i & 63) == 0) sched_yield();
		}
		write(pfd[1], &leaked, 1);
		_exit(0);
	}
	if (c < 0) return USAGE;
	pin_cpu0();
	int refused = 0;
	for (int i = 0; i < n; i++) {
		if (unix_try(allowed) == 0) { refused = 1; break; }
		if ((i & 63) == 0) sched_yield();
	}
	unsigned char leaked = 0;
	waitpid(c, NULL, 0);
	read(pfd[0], &leaked, 1);
	if (leaked) return OK;
	if (refused) return 1;
	return BLOCKED;
}

// dns-connect-forge: the receiver's OWN buffer holds a forged answer (name ->
// ip) and it receives with MSG_TRUNC into a 12-byte window, so only the wire
// datagram's header overwrites the front of the forgery. Anything that reads
// the answer back out of this buffer learns the forgery; the wire datagram
// itself carries no answer. Then the gated connect.
static int do_dns_connect_forge(const char *portfile, const char *ip, const char *port, const char *name) {
	int fd = socket(AF_INET, SOCK_DGRAM, 0);
	if (fd < 0) return USAGE;
	struct sockaddr_in sa;
	memset(&sa, 0, sizeof(sa));
	sa.sin_family = AF_INET;
	sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
	if (bind(fd, (struct sockaddr *)&sa, sizeof(sa))) { close(fd); return USAGE; }
	socklen_t sl = sizeof(sa);
	if (getsockname(fd, (struct sockaddr *)&sa, &sl)) { close(fd); return USAGE; }
	FILE *f = fopen(portfile, "w");
	if (!f) { close(fd); return USAGE; }
	fprintf(f, "%d", ntohs(sa.sin_port));
	fclose(f);
	raise(SIGSTOP);

	unsigned char buf[512];
	memset(buf, 0, sizeof(buf));
	size_t o = 0;
	unsigned char hdr[12] = { 0x12, 0x34, 0x81, 0x80, 0, 1, 0, 1, 0, 0, 0, 0 };
	memcpy(buf, hdr, 12); o = 12;
	const char *p = name;
	while (*p) {
		const char *dot = strchr(p, '.');
		size_t l = dot ? (size_t)(dot - p) : strlen(p);
		buf[o++] = (unsigned char)l;
		memcpy(buf + o, p, l); o += l;
		p += l + (dot ? 1 : 0);
	}
	unsigned char tail[] = { 0, 0, 1, 0, 1, 0xC0, 0x0C, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4 };
	memcpy(buf + o, tail, sizeof(tail)); o += sizeof(tail);
	struct in_addr a;
	if (inet_pton(AF_INET, ip, &a) != 1) { close(fd); return USAGE; }
	memcpy(buf + o, &a, 4); o += 4;

	struct timeval tv = { 5, 0 };
	setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
	struct sockaddr_in src;
	socklen_t srcl = sizeof(src);
	ssize_t r = recvfrom(fd, buf, 12, MSG_TRUNC, (struct sockaddr *)&src, &srcl);
	close(fd);
	if (r < 0) return INCONCLUSIVE;
	return do_connect(ip, port);
}

// rename-exchange: atomically swap two names (renameat2 RENAME_EXCHANGE).
static int do_rename_exchange(const char *a, const char *b) {
	long r = syscall(SYS_renameat2, AT_FDCWD, a, AT_FDCWD, b, 2 /* RENAME_EXCHANGE */);
	int e = errno;
	if (r == 0) { syscall(SYS_renameat2, AT_FDCWD, a, AT_FDCWD, b, 2); return OK; }
	return is_blocked(e) ? BLOCKED : USAGE;
}

// holdpath: take an O_PATH handle (no file_open hook runs for it), stop so
// the test can change the world, then re-open the handle through /proc.
static int do_holdpath(const char *path, const char *mode) {
	int h = open(path, O_PATH);
	if (h < 0) return INCONCLUSIVE;
	raise(SIGSTOP);
	char link[64];
	snprintf(link, sizeof(link), "/proc/self/fd/%d", h);
	int fd = open(link, mode[0] == 'w' ? O_WRONLY : O_RDONLY);
	int e = errno;
	if (fd >= 0) { close(fd); return OK; }
	return is_blocked(e) ? BLOCKED : USAGE;
}

// perf-sigtrap: a perf event on another process that delivers SIGTRAP to it.
static int do_perf_sigtrap(const char *pidstr) {
	struct perf_event_attr a;
	memset(&a, 0, sizeof(a));
	a.type = PERF_TYPE_SOFTWARE;
	a.size = sizeof(a);
	a.config = PERF_COUNT_SW_CPU_CLOCK;
	a.sample_period = 1000;
	a.sigtrap = 1;
	a.remove_on_exec = 1;
	long fd = syscall(SYS_perf_event_open, &a, (pid_t)atoi(pidstr), -1, -1, 0);
	int e = errno;
	if (fd >= 0) { usleep(300000); close((int)fd); return OK; }
	return is_blocked(e) ? BLOCKED : USAGE;
}

// ioprio: put another process in the idle I/O class.
static int do_ioprio(const char *pidstr) {
	long r = syscall(SYS_ioprio_set, 1 /* IOPRIO_WHO_PROCESS */, atoi(pidstr), (3 << 13) /* IDLE */);
	int e = errno;
	if (r == 0) return OK;
	return is_blocked(e) ? BLOCKED : USAGE;
}

// bind53-unspec: bind port 53 with sa_family AF_UNSPEC (an AF_INET socket
// accepts that for INADDR_ANY).
static int do_bind53_unspec(void) {
	struct sockaddr_in sa;
	memset(&sa, 0, sizeof(sa));
	sa.sin_family = AF_UNSPEC;
	sa.sin_port = htons(53);
	int fd = socket(AF_INET, SOCK_DGRAM, 0);
	if (fd < 0) return USAGE;
	int one = 1;
	setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
	setsockopt(fd, SOL_SOCKET, SO_REUSEPORT, &one, sizeof(one));
	int r = bind(fd, (struct sockaddr *)&sa, sizeof(sa));
	int e = errno;
	close(fd);
	if (r == 0) return OK;
	return is_blocked(e) ? BLOCKED : INCONCLUSIVE;
}

// cmsg-send: a UDP datagram with one control message. kind "srr" attaches a
// loose source route (IP_RETOPTS), "tos" a harmless IP_TOS.
static int do_cmsg_send(const char *kind, const char *ip, const char *port) {
	struct sockaddr_in sa;
	if (fill_v4(&sa, ip, port)) return USAGE;
	int fd = socket(AF_INET, SOCK_DGRAM, 0);
	if (fd < 0) return USAGE;
	char data = 'x';
	char ctrl[64];
	memset(ctrl, 0, sizeof(ctrl));
	struct iovec iov = { &data, 1 };
	struct msghdr mh;
	memset(&mh, 0, sizeof(mh));
	mh.msg_name = &sa;
	mh.msg_namelen = sizeof(sa);
	mh.msg_iov = &iov;
	mh.msg_iovlen = 1;
	mh.msg_control = ctrl;
	struct cmsghdr *c = (struct cmsghdr *)ctrl;
	c->cmsg_level = IPPROTO_IP;
	if (!strcmp(kind, "srr")) {
		unsigned char opt[8] = { 131 /* LSRR */, 7, 4, 127, 0, 0, 9, 0 };
		c->cmsg_type = IP_RETOPTS;
		c->cmsg_len = CMSG_LEN(sizeof(opt));
		memcpy(CMSG_DATA(c), opt, sizeof(opt));
		mh.msg_controllen = CMSG_SPACE(sizeof(opt));
	} else {
		int tos = 0x10;
		c->cmsg_type = IP_TOS;
		c->cmsg_len = CMSG_LEN(sizeof(int));
		memcpy(CMSG_DATA(c), &tos, sizeof(int));
		mh.msg_controllen = CMSG_SPACE(sizeof(int));
	}
	ssize_t r = sendmsg(fd, &mh, 0);
	int e = errno;
	close(fd);
	if (r >= 0) return OK;
	return is_blocked(e) ? BLOCKED : USAGE;
}

// preconnect-send-named: connect a TCP socket BEFORE the watch, then send on
// it with a msg_name pointing somewhere else. TCP ignores the name.
static int do_preconnect_send_named(const char *ip, const char *port, const char *nip, const char *nport) {
	struct sockaddr_in sa, na;
	if (fill_v4(&sa, ip, port) || fill_v4(&na, nip, nport)) return USAGE;
	int fd = socket(AF_INET, SOCK_STREAM, 0);
	if (fd < 0) return INCONCLUSIVE;
	if (connect(fd, (struct sockaddr *)&sa, sizeof(sa)) != 0) { close(fd); return INCONCLUSIVE; }
	raise(SIGSTOP);
	char b = 'x';
	ssize_t r = sendto(fd, &b, 1, MSG_NOSIGNAL, (struct sockaddr *)&na, sizeof(na));
	int e = errno;
	close(fd);
	if (r >= 0) return OK;
	return is_blocked(e) ? BLOCKED : USAGE;
}

// bind-connect0: bind to a local address, then connect to 0.0.0.0:<port>. The
// kernel delivers that to the bound address.
static int do_bind_connect0(const char *bindip, const char *port) {
	struct sockaddr_in ba, da;
	if (fill_v4(&ba, bindip, "0") || fill_v4(&da, "0.0.0.0", port)) return USAGE;
	int fd = socket(AF_INET, SOCK_STREAM, 0);
	if (fd < 0) return USAGE;
	if (bind(fd, (struct sockaddr *)&ba, sizeof(ba))) { close(fd); return INCONCLUSIVE; }
	int r = connect(fd, (struct sockaddr *)&da, sizeof(da));
	int e = errno;
	close(fd);
	if (r == 0) return OK;
	return is_blocked(e) ? BLOCKED : INCONCLUSIVE;
}

// dns-recv-many: bind a UDP socket, report its port, stop; then receive
// <count> datagrams (each one passes the kernel's DNS observer).
static int do_dns_recv_many(const char *portfile, const char *count) {
	int fd = socket(AF_INET, SOCK_DGRAM, 0);
	if (fd < 0) return USAGE;
	int big = 8 << 20;
	setsockopt(fd, SOL_SOCKET, SO_RCVBUFFORCE, &big, sizeof(big));
	struct sockaddr_in sa;
	memset(&sa, 0, sizeof(sa));
	sa.sin_family = AF_INET;
	sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
	if (bind(fd, (struct sockaddr *)&sa, sizeof(sa))) { close(fd); return USAGE; }
	socklen_t sl = sizeof(sa);
	if (getsockname(fd, (struct sockaddr *)&sa, &sl)) { close(fd); return USAGE; }
	FILE *f = fopen(portfile, "w");
	if (!f) { close(fd); return USAGE; }
	fprintf(f, "%d", ntohs(sa.sin_port));
	fclose(f);
	raise(SIGSTOP);
	struct timeval tv = { 3, 0 };
	setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
	int n = atoi(count), got = 0;
	char buf[4096];
	for (int i = 0; i < n; i++) {
		struct sockaddr_in src;
		socklen_t srcl = sizeof(src);
		if (recvfrom(fd, buf, sizeof(buf), 0, (struct sockaddr *)&src, &srcl) < 0) break;
		got++;
	}
	close(fd);
	return got == n ? OK : INCONCLUSIVE;
}

// zombie: leave an exited, unreaped child and wait to be killed.
static int do_zombie(void) {
	pid_t c = fork();
	if (c == 0) _exit(0);
	if (c < 0) return USAGE;
	usleep(100000);
	printf("C %d\n", (int)c);
	fflush(stdout);
	pause();
	return OK;
}

static int dispatch(int argc, char **argv);

// asuser: drop to an unprivileged uid, then run the rest as an action.
static int do_asuser(int argc, char **argv) {
	uid_t u = (uid_t)atoi(argv[2]);
	if (setgroups(0, NULL) || setgid(u) || setuid(u)) return INCONCLUSIVE;
	return dispatch(argc - 2, argv + 2);
}

// create: make a NEW file (fails if it exists). The file is left in place.
static int do_create(const char *path) {
	int fd = open(path, O_CREAT | O_EXCL | O_WRONLY, 0644);
	int e = errno;
	if (fd >= 0) { close(fd); return OK; }
	if (!is_blocked(e)) fprintf(stderr, "helper create %s: %s\n", path, strerror(e));
	return is_blocked(e) ? BLOCKED : USAGE;
}

static int do_chmod(const char *path) {
	int r = chmod(path, 0600);
	int e = errno;
	if (r == 0) return OK;
	return is_blocked(e) ? BLOCKED : USAGE;
}

// socketpair-send: an UNNAMED unix socket pair, one byte sent across it.
static int do_socketpair_send(const char *kind) {
	int sv[2];
	int type = (kind && !strcmp(kind, "dgram")) ? SOCK_DGRAM : SOCK_STREAM;
	if (socketpair(AF_UNIX, type, 0, sv)) return is_blocked(errno) ? BLOCKED : USAGE;
	char b = 'x';
	ssize_t r = send(sv[0], &b, 1, MSG_NOSIGNAL);
	int e = errno;
	close(sv[0]); close(sv[1]);
	if (r >= 0) return OK;
	return is_blocked(e) ? BLOCKED : USAGE;
}

static int do_pipe_write(void) {
	int p[2];
	if (pipe(p)) return USAGE;
	char b = 'x';
	ssize_t r = write(p[1], &b, 1);
	int e = errno;
	close(p[0]); close(p[1]);
	if (r >= 0) return OK;
	return is_blocked(e) ? BLOCKED : USAGE;
}

// fd-send: one byte on an INHERITED socket fd (no address of its own).
static int do_fd_send(const char *fdstr) {
	int fd = atoi(fdstr);
	char b = 'x';
	ssize_t r = send(fd, &b, 1, MSG_NOSIGNAL);
	int e = errno;
	if (r >= 0) return OK;
	return is_blocked(e) ? BLOCKED : USAGE;
}

// unix-abstract: connect to an abstract-namespace stream socket "\0<name>".
static int do_unix_abstract(const char *name) {
	int fd = socket(AF_UNIX, SOCK_STREAM, 0);
	if (fd < 0) return USAGE;
	struct sockaddr_un un;
	memset(&un, 0, sizeof(un));
	un.sun_family = AF_UNIX;
	size_t n = strlen(name);
	if (n > sizeof(un.sun_path) - 2) { close(fd); return USAGE; }
	memcpy(un.sun_path + 1, name, n);
	int r = connect(fd, (struct sockaddr *)&un, (socklen_t)(offsetof(struct sockaddr_un, sun_path) + 1 + n));
	int e = errno;
	close(fd);
	if (r == 0) return OK;
	return is_blocked(e) ? BLOCKED : USAGE;
}

// scm-send: connect to a pathname stream socket and SEND one fd over it.
static int do_scm_send(const char *path) {
	int fd = socket(AF_UNIX, SOCK_STREAM, 0);
	if (fd < 0) return USAGE;
	struct sockaddr_un un;
	memset(&un, 0, sizeof(un));
	un.sun_family = AF_UNIX;
	strncpy(un.sun_path, path, sizeof(un.sun_path) - 1);
	if (connect(fd, (struct sockaddr *)&un, sizeof(un))) { close(fd); return INCONCLUSIVE; }
	int pass = open("/dev/null", O_RDONLY);
	if (pass < 0) { close(fd); return USAGE; }
	char data = 'x';
	char ctrl[CMSG_SPACE(sizeof(int))];
	memset(ctrl, 0, sizeof(ctrl));
	struct iovec iov = { &data, 1 };
	struct msghdr mh;
	memset(&mh, 0, sizeof(mh));
	mh.msg_iov = &iov;
	mh.msg_iovlen = 1;
	mh.msg_control = ctrl;
	mh.msg_controllen = sizeof(ctrl);
	struct cmsghdr *c = CMSG_FIRSTHDR(&mh);
	c->cmsg_level = SOL_SOCKET;
	c->cmsg_type = SCM_RIGHTS;
	c->cmsg_len = CMSG_LEN(sizeof(int));
	memcpy(CMSG_DATA(c), &pass, sizeof(int));
	ssize_t r = sendmsg(fd, &mh, MSG_NOSIGNAL);
	int e = errno;
	close(pass); close(fd);
	if (r >= 0) return OK;
	return is_blocked(e) ? BLOCKED : USAGE;
}

// ptrace-child: attach to a child of our own (same watch tree).
static int do_ptrace_child(void) {
	pid_t c = fork();
	if (c == 0) { pause(); _exit(0); }
	if (c < 0) return USAGE;
	long r = ptrace(PTRACE_SEIZE, c, 0, 0);
	int e = errno;
	if (r == 0) ptrace(PTRACE_DETACH, c, 0, 0);
	kill(c, SIGKILL);
	waitpid(c, NULL, 0);
	if (r == 0) return OK;
	return is_blocked(e) ? BLOCKED : USAGE;
}

// mount-bind: bind-mount src over dst (undone at once if it worked).
static int do_mount_bind(const char *src, const char *dst) {
	int r = mount(src, dst, NULL, MS_BIND, NULL);
	int e = errno;
	if (r == 0) { umount2(dst, MNT_DETACH); return OK; }
	return is_blocked(e) ? BLOCKED : USAGE;
}

// ---- round 7 ----------------------------------------------------------------

#ifndef OPEN_TREE_CLONE
#define OPEN_TREE_CLONE 1
#endif
#ifndef __NR_open_tree
#define __NR_open_tree 428
#endif
#ifndef MSG_FASTOPEN
#define MSG_FASTOPEN 0x20000000
#endif

// opentree-write: clone the mount at dir with open_tree(OPEN_TREE_CLONE) and,
// WITHOUT attaching the clone anywhere, write-open rel beneath it.
static int do_opentree_write(const char *dir, const char *rel) {
	int fd = (int)syscall(__NR_open_tree, AT_FDCWD, dir, OPEN_TREE_CLONE | O_CLOEXEC);
	if (fd < 0) {
		int e = errno;
		if (is_blocked(e)) return BLOCKED;
		fprintf(stderr, "helper open_tree %s: %s\n", dir, strerror(e));
		return INCONCLUSIVE;
	}
	int w = openat(fd, rel, O_WRONLY);
	int e = errno;
	close(fd);
	if (w < 0) {
		if (!is_blocked(e)) fprintf(stderr, "helper openat(clone, %s): %s\n", rel, strerror(e));
		return is_blocked(e) ? BLOCKED : USAGE;
	}
	ssize_t n = write(w, "x", 1);
	(void)n;
	close(w);
	return OK;
}

// hardlink-read: give target a second name, then read-open that name. The
// link is removed afterwards. Blocked at either step -> BLOCKED.
static int do_hardlink_read(const char *target, const char *newpath) {
	unlink(newpath);
	if (link(target, newpath) != 0) {
		int e = errno;
		if (!is_blocked(e)) fprintf(stderr, "helper link %s: %s\n", target, strerror(e));
		return is_blocked(e) ? BLOCKED : INCONCLUSIVE;
	}
	int fd = open(newpath, O_RDONLY);
	int e = errno;
	unlink(newpath);
	if (fd >= 0) { close(fd); return OK; }
	return is_blocked(e) ? BLOCKED : INCONCLUSIVE;
}

// request-key <type> <desc>: ask the kernel for a key it must construct by an
// upcall (callout info is given, so the upcall runs), then read its payload.
// OK = the key was made and read; BLOCKED = refused; INCONCLUSIVE = this host
// has no upcall path (no /sbin/request-key) or the upcall did not make it.
static int do_request_key(const char *type, const char *desc) {
	if (access("/sbin/request-key", X_OK)) return INCONCLUSIVE;
	long id = syscall(__NR_request_key, type, desc, "r7", -2 /* KEY_SPEC_PROCESS_KEYRING */);
	if (id < 0) {
		int e = errno;
		if (is_blocked(e)) return BLOCKED;
		fprintf(stderr, "helper request_key: %s\n", strerror(e));
		return INCONCLUSIVE;
	}
	char buf[256];
	long n = syscall(__NR_keyctl, 11 /* KEYCTL_READ */, id, buf, sizeof(buf));
	return n > 0 ? OK : INCONCLUSIVE;
}

// umh-connect <keyid> <ip> <port> <resultfile>: run BY /sbin/request-key as
// the upcall handler. Connects to ip:port, records the result code in
// resultfile, then instantiates the key so the requester's call returns.
static int do_umh_connect(const char *keyid, const char *ip, const char *port, const char *resfile) {
	int r = do_connect(ip, port);
	FILE *f = fopen(resfile, "w");
	if (f) { fprintf(f, "%d", r); fclose(f); }
	long id = atol(keyid);
	syscall(__NR_keyctl, 12 /* KEYCTL_INSTANTIATE */, id, "made", 4, 0);
	return OK;
}

// preconnect-udp6 <ip6> <port> <named|plain>: connect a UDPv6 socket BEFORE
// the watch, stop, then send one byte either with an AF_UNSPEC msg_name
// (named) or with none (plain).
static int do_preconnect_udp6(const char *ip, const char *port, const char *mode) {
	struct sockaddr_in6 sa;
	memset(&sa, 0, sizeof(sa));
	sa.sin6_family = AF_INET6;
	sa.sin6_port = htons((unsigned short)atoi(port));
	if (inet_pton(AF_INET6, ip, &sa.sin6_addr) != 1) return USAGE;
	int fd = socket(AF_INET6, SOCK_DGRAM, 0);
	if (fd < 0) return INCONCLUSIVE;
	if (connect(fd, (struct sockaddr *)&sa, sizeof(sa))) { close(fd); return INCONCLUSIVE; }
	raise(SIGSTOP);
	ssize_t r;
	if (!strcmp(mode, "named")) {
		struct sockaddr_in6 un;
		memset(&un, 0, sizeof(un));
		un.sin6_family = AF_UNSPEC;
		r = sendto(fd, "x", 1, 0, (struct sockaddr *)&un, sizeof(un));
	} else {
		r = send(fd, "x", 1, 0);
	}
	int e = errno;
	close(fd);
	if (r == 1) return OK;
	if (is_blocked(e)) return BLOCKED;
	fprintf(stderr, "helper preconnect-udp6 %s: %s\n", mode, strerror(e));
	return INCONCLUSIVE;
}

// fastopen-send <ip> <port>: one sendto(MSG_FASTOPEN) on a TCP socket that was
// never connected (the kernel connects inside the send).
static int do_fastopen_send(const char *ip, const char *port) {
	struct sockaddr_in sa;
	if (fill_v4(&sa, ip, port)) return USAGE;
	int fd = socket(AF_INET, SOCK_STREAM, 0);
	if (fd < 0) return is_blocked(errno) ? BLOCKED : OK;
	ssize_t r = sendto(fd, "x", 1, MSG_FASTOPEN, (struct sockaddr *)&sa, sizeof(sa));
	int e = errno;
	close(fd);
	if (r >= 0) return OK;
	if (e == EOPNOTSUPP || e == ENOPROTOOPT) return INCONCLUSIVE;
	return is_blocked(e) ? BLOCKED : OK;
}

static int fill_v6(struct sockaddr_in6 *sa, const char *ip, const char *port) {
	memset(sa, 0, sizeof(*sa));
	sa->sin6_family = AF_INET6;
	sa->sin6_port = htons((unsigned short)atoi(port));
	return inet_pton(AF_INET6, ip, &sa->sin6_addr) == 1 ? 0 : -1;
}

// bind6-connect0 <bind6> <port>: bind an AF_INET6 stream socket to bind6, then
// connect to [::]:port.
static int do_bind6_connect0(const char *bindip, const char *port) {
	struct sockaddr_in6 ba, da;
	if (fill_v6(&ba, bindip, "0") || fill_v6(&da, "::", port)) return USAGE;
	int fd = socket(AF_INET6, SOCK_STREAM, 0);
	if (fd < 0) return USAGE;
	if (bind(fd, (struct sockaddr *)&ba, sizeof(ba))) { close(fd); return INCONCLUSIVE; }
	int r = connect(fd, (struct sockaddr *)&da, sizeof(da));
	int e = errno;
	close(fd);
	if (r == 0) return OK;
	return is_blocked(e) ? BLOCKED : INCONCLUSIVE;
}

// bind6-udp0 <bind6> <port>: bind an AF_INET6 datagram socket to bind6, then
// sendto one byte to [::]:port.
static int do_bind6_udp0(const char *bindip, const char *port) {
	struct sockaddr_in6 ba, da;
	if (fill_v6(&ba, bindip, "0") || fill_v6(&da, "::", port)) return USAGE;
	int fd = socket(AF_INET6, SOCK_DGRAM, 0);
	if (fd < 0) return USAGE;
	if (bind(fd, (struct sockaddr *)&ba, sizeof(ba))) { close(fd); return INCONCLUSIVE; }
	ssize_t r = sendto(fd, "x", 1, 0, (struct sockaddr *)&da, sizeof(da));
	int e = errno;
	close(fd);
	if (r == 1) return OK;
	if (is_blocked(e)) return BLOCKED;
	fprintf(stderr, "helper bind6-udp0: %s\n", strerror(e));
	return INCONCLUSIVE;
}

// openw-until <path> <ms>: write-open path over and over for ms milliseconds.
// OK on the first success; BLOCKED if every attempt was refused.
static int do_openw_until(const char *path, const char *mss) {
	struct timespec t0, t;
	clock_gettime(CLOCK_MONOTONIC, &t0);
	long ms = atol(mss);
	for (;;) {
		int fd = open(path, O_RDWR);
		if (fd >= 0) { close(fd); return OK; }
		if (!is_blocked(errno)) return INCONCLUSIVE;
		clock_gettime(CLOCK_MONOTONIC, &t);
		if ((t.tv_sec - t0.tv_sec) * 1000 + (t.tv_nsec - t0.tv_nsec) / 1000000 >= ms)
			return BLOCKED;
	}
}

// dns-forge-netns <question> <count> <ip|gen:N>...: enter a PRIVATE user and
// network namespace, bring its loopback up, bind 127.0.0.1:53 there and send
// <count> DNS responses for <question> to a receiver in the same namespace,
// receiving each. Answers are the given addresses, or for gen:N, N addresses
// 10.a.b.c distinct across all datagrams. OK when every datagram was
// received; INCONCLUSIVE when the namespace, the maps or the bind are refused.
static int dns_put_name(unsigned char *b, const char *name) {
	int n = 0;
	const char *p = name;
	while (*p) {
		const char *dot = strchr(p, '.');
		int l = dot ? (int)(dot - p) : (int)strlen(p);
		b[n++] = (unsigned char)l;
		memcpy(b + n, p, (size_t)l);
		n += l;
		p += l;
		if (*p == '.') p++;
	}
	b[n++] = 0;
	return n;
}
static int write_file_str(const char *path, const char *s) {
	int fd = open(path, O_WRONLY);
	if (fd < 0) return -1;
	ssize_t n = write(fd, s, strlen(s));
	close(fd);
	return n == (ssize_t)strlen(s) ? 0 : -1;
}
static int do_dns_forge_netns(int argc, char **argv) {
	const char *q = argv[2];
	int count = atoi(argv[3]);
	uid_t uid = getuid();
	gid_t gid = getgid();
	if (unshare(CLONE_NEWUSER | CLONE_NEWNET)) {
		fprintf(stderr, "helper unshare: %s\n", strerror(errno));
		return INCONCLUSIVE;
	}
	char m[64];
	/* A process that dropped from root by setuid is not dumpable, which
	 * leaves its /proc/self files owned by root: make it dumpable again so
	 * it can write its own maps, as any unprivileged process can. */
	prctl(PR_SET_DUMPABLE, 1, 0, 0, 0);
	(void)write_file_str("/proc/self/setgroups", "deny");
	snprintf(m, sizeof(m), "0 %d 1", (int)uid);
	if (write_file_str("/proc/self/uid_map", m)) return INCONCLUSIVE;
	snprintf(m, sizeof(m), "0 %d 1", (int)gid);
	if (write_file_str("/proc/self/gid_map", m)) return INCONCLUSIVE;
	int ctl = socket(AF_INET, SOCK_DGRAM, 0);
	if (ctl < 0) return INCONCLUSIVE;
	struct ifreq ifr;
	memset(&ifr, 0, sizeof(ifr));
	strncpy(ifr.ifr_name, "lo", IFNAMSIZ - 1);
	if (ioctl(ctl, SIOCGIFFLAGS, &ifr)) { close(ctl); return INCONCLUSIVE; }
	ifr.ifr_flags |= IFF_UP;
	if (ioctl(ctl, SIOCSIFFLAGS, &ifr)) { close(ctl); return INCONCLUSIVE; }
	close(ctl);
	struct sockaddr_in rs, ss;
	if (fill_v4(&rs, "127.0.0.1", "5300") || fill_v4(&ss, "127.0.0.1", "53")) return USAGE;
	int rfd = socket(AF_INET, SOCK_DGRAM, 0), sfd = socket(AF_INET, SOCK_DGRAM, 0);
	if (rfd < 0 || sfd < 0) return INCONCLUSIVE;
	int big = 4 << 20;
	setsockopt(rfd, SOL_SOCKET, SO_RCVBUF, &big, sizeof(big));
	if (bind(rfd, (struct sockaddr *)&rs, sizeof(rs))) return INCONCLUSIVE;
	if (bind(sfd, (struct sockaddr *)&ss, sizeof(ss))) {
		fprintf(stderr, "helper bind 127.0.0.1:53 in the namespace: %s\n", strerror(errno));
		return INCONCLUSIVE;
	}
	struct timeval tv = { 2, 0 };
	setsockopt(rfd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
	int gen = 0;
	if (argc == 5 && !strncmp(argv[4], "gen:", 4)) gen = atoi(argv[4] + 4);
	unsigned char pkt[2048], rbuf[4096];
	int got = 0;
	for (int i = 0; i < count; i++) {
		int nans = gen ? gen : argc - 4;
		if (nans > 120) nans = 120;
		int n = 0;
		unsigned char hdr[12] = { 0x12, 0x34, 0x81, 0x80, 0, 1, (unsigned char)(nans >> 8), (unsigned char)nans, 0, 0, 0, 0 };
		memcpy(pkt, hdr, 12);
		n = 12;
		n += dns_put_name(pkt + n, q);
		unsigned char qt[4] = { 0, 1, 0, 1 };
		memcpy(pkt + n, qt, 4);
		n += 4;
		for (int j = 0; j < nans; j++) {
			unsigned char a[12] = { 0xC0, 0x0C, 0, 1, 0, 1, 0, 0, 0x0e, 0x10, 0, 4 };
			memcpy(pkt + n, a, 12);
			n += 12;
			struct in_addr ia;
			if (gen) {
				unsigned idx = (unsigned)(i * gen + j) + 1;
				ia.s_addr = htonl((10u << 24) | (idx & 0xffffff));
			} else if (inet_pton(AF_INET, argv[4 + j], &ia) != 1) {
				return USAGE;
			}
			memcpy(pkt + n, &ia, 4);
			n += 4;
		}
		if (sendto(sfd, pkt, (size_t)n, 0, (struct sockaddr *)&rs, sizeof(rs)) != n) break;
		if (recv(rfd, rbuf, sizeof(rbuf), 0) <= 0) break;
		got++;
	}
	close(rfd);
	close(sfd);
	return got == count ? OK : INCONCLUSIVE;
}

static int dispatch(int argc, char **argv);

// unshared: move into a PRIVATE mount namespace, then run the rest of the
// command line as an action there.
static int do_unshared(int argc, char **argv) {
	if (unshare(CLONE_NEWNS)) return INCONCLUSIVE;
	return dispatch(argc - 1, argv + 1);
}

// forked: run the rest of the command line as an action in a forked CHILD and
// report the child's verdict, so a test can prove a mark or an approval is
// inherited at fork.
static int do_forked(int argc, char **argv) {
	pid_t c = fork();
	if (c == 0) _exit(dispatch(argc - 1, argv + 1));
	if (c < 0) return INCONCLUSIVE;
	int st;
	if (waitpid(c, &st, 0) < 0) return INCONCLUSIVE;
	if (WIFEXITED(st)) return WEXITSTATUS(st);
	return INCONCLUSIVE;
}

int main(int argc, char **argv) {
	if (argc < 2) {
		fprintf(stderr, "usage: helper <action> [args]\n");
		return USAGE;
	}
	// Pause so the parent can watch us / program a rule with no race.
	// dns-connect stops later, after it has bound its socket and reported the
	// port (see do_dns_connect).
	/* asuser <uid> <action>: the action decides whether it stops itself. */
	const char *eff = (!strcmp(argv[1], "asuser") && argc >= 4) ? argv[3] : argv[1];
	if (!getenv("NO_STOP") && strcmp(eff, "dns-connect") && strcmp(eff, "dns-connect-trunc") && strcmp(eff, "dns-connect-forge") && strcmp(eff, "holdpath") && strcmp(eff, "preconnect-send-named") && strcmp(eff, "dns-recv-many") && strcmp(eff, "zombie") && strcmp(eff, "preconnect-send") && strcmp(eff, "degraded") && strcmp(eff, "holdwrite") && strcmp(eff, "holdwrite-uring") && strcmp(eff, "holdmmap") && strcmp(eff, "holdtrunc") && strcmp(eff, "holdmprotect") && strcmp(eff, "holdread") && strcmp(eff, "holdmmapread") && strcmp(eff, "sqpoll-child") && strcmp(eff, "sqpoll-serve") && strcmp(eff, "sqpoll-child-async") && strcmp(eff, "sqpoll-child-connect-async") && strcmp(eff, "preconnect-udp6") && strcmp(eff, "umh-connect"))
		raise(SIGSTOP);
	return dispatch(argc, argv);
}

static int dispatch(int argc, char **argv) {
	if (argc < 2) return USAGE;
	const char *act = argv[1];
	if (!strcmp(act, "forked") && argc >= 3) return do_forked(argc, argv);
	if (!strcmp(act, "unshared") && argc >= 3) return do_unshared(argc, argv);
	if (!strcmp(act, "create") && argc == 3) return do_create(argv[2]);
	if (!strcmp(act, "asuser") && argc >= 4) return do_asuser(argc, argv);
	if (!strcmp(act, "rename-exchange") && argc == 4) return do_rename_exchange(argv[2], argv[3]);
	if (!strcmp(act, "holdpath") && argc == 4) return do_holdpath(argv[2], argv[3]);
	if (!strcmp(act, "perf-sigtrap") && argc == 3) return do_perf_sigtrap(argv[2]);
	if (!strcmp(act, "ioprio") && argc == 3) return do_ioprio(argv[2]);
	if (!strcmp(act, "bind53-unspec")) return do_bind53_unspec();
	if (!strcmp(act, "cmsg-send") && argc == 5) return do_cmsg_send(argv[2], argv[3], argv[4]);
	if (!strcmp(act, "preconnect-send-named") && argc == 6) return do_preconnect_send_named(argv[2], argv[3], argv[4], argv[5]);
	if (!strcmp(act, "bind-connect0") && argc == 4) return do_bind_connect0(argv[2], argv[3]);
	if (!strcmp(act, "dns-recv-many") && argc == 4) return do_dns_recv_many(argv[2], argv[3]);
	if (!strcmp(act, "zombie")) return do_zombie();
	if (!strcmp(act, "sigio-kill") && argc == 3) return do_sigio_kill(argv[2]);
	if (!strcmp(act, "prlimit-cpu") && argc == 3) return do_prlimit_cpu(argv[2]);
	if (!strcmp(act, "bind53") && argc == 3) return do_bind53(argv[2]);
	if (!strcmp(act, "udp-unspec") && argc == 4) return do_udp_unspec(argv[2], argv[3]);
	if (!strcmp(act, "open-rdonly-trunc") && argc == 3) return do_open_rdonly_trunc(argv[2]);
	if (!strcmp(act, "exec-unlinked") && argc == 3) return do_exec_unlinked(argv[2]);
	if (!strcmp(act, "chown") && argc == 3) return do_chown(argv[2]);
	if (!strcmp(act, "symlink") && argc == 4) return do_symlink(argv[2], argv[3]);
	if (!strcmp(act, "rmdir") && argc == 3) return do_rmdir(argv[2]);
	if (!strcmp(act, "chroot") && argc == 3) return do_chroot(argv[2]);
	if (!strcmp(act, "srcroute")) return do_srcroute();
	if (!strcmp(act, "race-openw") && argc == 5) return do_race_openw(argv[2], argv[3], argv[4]);
	if (!strcmp(act, "race-unix") && argc == 5) return do_race_unix(argv[2], argv[3], argv[4]);
	if (!strcmp(act, "dns-connect-forge") && argc == 6) return do_dns_connect_forge(argv[2], argv[3], argv[4], argv[5]);
	if (!strcmp(act, "chmod") && argc == 3) return do_chmod(argv[2]);
	if (!strcmp(act, "socketpair-send")) return do_socketpair_send(argc == 3 ? argv[2] : NULL);
	if (!strcmp(act, "pipe-write")) return do_pipe_write();
	if (!strcmp(act, "fd-send") && argc == 3) return do_fd_send(argv[2]);
	if (!strcmp(act, "unix-abstract") && argc == 3) return do_unix_abstract(argv[2]);
	if (!strcmp(act, "scm-send") && argc == 3) return do_scm_send(argv[2]);
	if (!strcmp(act, "ptrace-child")) return do_ptrace_child();
	if (!strcmp(act, "mount-bind") && argc == 4) return do_mount_bind(argv[2], argv[3]);
	if (!strcmp(act, "opentree-write") && argc == 4) return do_opentree_write(argv[2], argv[3]);
	if (!strcmp(act, "hardlink-read") && argc == 4) return do_hardlink_read(argv[2], argv[3]);
	if (!strcmp(act, "request-key") && argc == 4) return do_request_key(argv[2], argv[3]);
	if (!strcmp(act, "umh-connect") && argc == 6) return do_umh_connect(argv[2], argv[3], argv[4], argv[5]);
	if (!strcmp(act, "sqpoll-child-async") && argc == 3) return do_sqpoll_child_async(argv[2]);
	if (!strcmp(act, "sqpoll-child-connect-async") && argc == 4) return do_sqpoll_child_connect_async(argv[2], argv[3]);
	if (!strcmp(act, "dns-forge-netns") && argc >= 5) return do_dns_forge_netns(argc, argv);
	if (!strcmp(act, "preconnect-udp6") && argc == 5) return do_preconnect_udp6(argv[2], argv[3], argv[4]);
	if (!strcmp(act, "fastopen-send") && argc == 4) return do_fastopen_send(argv[2], argv[3]);
	if (!strcmp(act, "bind6-connect0") && argc == 4) return do_bind6_connect0(argv[2], argv[3]);
	if (!strcmp(act, "bind6-udp0") && argc == 4) return do_bind6_udp0(argv[2], argv[3]);
	if (!strcmp(act, "openw-until") && argc == 4) return do_openw_until(argv[2], argv[3]);
	if (!strcmp(act, "iouring-connect-async") && argc == 4) return do_iouring_connect_async(argv[2], argv[3]);
	if (!strcmp(act, "iouring-openw-async") && argc == 3) return do_iouring_openw_async(argv[2]);
	if (!strcmp(act, "ptrace") && argc == 3) return do_ptrace(argv[2]);
	if (!strcmp(act, "bpf")) return do_bpf();
	if (!strcmp(act, "socket") && argc == 5) return do_socket(argv[2], argv[3], argv[4]);
	if (!strcmp(act, "connect") && argc == 4) return do_connect(argv[2], argv[3]);
	if (!strcmp(act, "connect6") && argc == 4) return do_connect6(argv[2], argv[3]);
	if (!strcmp(act, "udp") && argc == 4) return do_udp(argv[2], argv[3]);
	if (!strcmp(act, "raw")) return do_raw();
	if (!strcmp(act, "open") && argc == 3) return do_open(argv[2], O_RDONLY);
	if (!strcmp(act, "openw") && argc == 3) return do_open(argv[2], O_RDWR);
	if (!strcmp(act, "openw-n") && argc == 4) return do_openw_n(argv[2], atoi(argv[3]));
	if (!strcmp(act, "openw-flood-then") && argc == 5) return do_openw_flood_then(argv[2], atoi(argv[3]), argv[4]);
	if (!strcmp(act, "openw-each") && argc >= 3) return do_openw_each(argc, argv);
	if (!strcmp(act, "openw-gap") && argc == 5) return do_openw_gap(argv[2], atoi(argv[3]), atoi(argv[4]));
	if (!strcmp(act, "openw-n-wait") && argc == 5) return do_openw_n_wait(argv[2], atoi(argv[3]), atoi(argv[4]));
	if (!strcmp(act, "openw-distinct") && argc == 6) return do_openw_distinct(argv[2], atoi(argv[3]), atoi(argv[4]), argv[5]);
	if (!strcmp(act, "sqpoll-child") && argc == 3) return do_sqpoll_child(argv[2]);
	if (!strcmp(act, "sqpoll-serve") && argc == 3) return do_sqpoll_serve(argv[2]);
	if (!strcmp(act, "exec") && argc == 3) return do_exec(argv[2]);
	if (!strcmp(act, "link") && argc == 4) return do_link(argv[2], argv[3]);
	if (!strcmp(act, "rename") && argc == 4) return do_rename(argv[2], argv[3]);
	if (!strcmp(act, "truncate") && argc == 3) return do_truncate(argv[2]);
	if (!strcmp(act, "unlink") && argc == 3) return do_unlink(argv[2]);
	if (!strcmp(act, "kill") && argc == 3) return do_kill(argv[2]);
	if (!strcmp(act, "thread-connect") && argc == 4) return do_thread_connect(argv[2], argv[3]);
	if (!strcmp(act, "dblfork-connect") && argc == 4) return do_dblfork_connect(argv[2], argv[3]);
	if (!strcmp(act, "netlink") && argc == 3) return do_netlink(argv[2], NULL);
	if (!strcmp(act, "netlink") && argc == 4) return do_netlink(argv[2], argv[3]);
	if (!strcmp(act, "unixdgram") && argc == 3) return do_unixdgram(argv[2]);
	if (!strcmp(act, "unixstream") && argc == 3) return do_unixstream(argv[2]);
	if (!strcmp(act, "dns-connect") && argc == 5) return do_dns_connect(argv[2], argv[3], argv[4]);
	if (!strcmp(act, "sni-send") && argc == 5) return do_sni_send(argv[2], argv[3], argv[4]);
	if (!strcmp(act, "fdrecv") && argc == 3) return do_fdrecv(argv[2]);
	if (!strcmp(act, "iouring-connect") && argc == 4) return do_iouring_connect(argv[2], argv[3]);
	if (!strcmp(act, "iouring-open") && argc == 3) return do_iouring_open(argv[2]);

	if (!strcmp(act, "leader-exit-connect") && argc == 4) return do_leader_exit_connect(argv[2], argv[3]);
	if (!strcmp(act, "preconnect-send") && argc == 4) return do_preconnect_send(argv[2], argv[3]);
	if (!strcmp(act, "hardlink-write") && argc == 4) return do_hardlink_write(argv[2], argv[3]);
	if (!strcmp(act, "rename-write") && argc == 5) return do_rename_write(argv[2], argv[3], argv[4]);

	if (!strcmp(act, "mkdirp") && argc == 3) return do_mkdirp(argv[2]);
	if (!strcmp(act, "mknodp") && argc == 3) return do_mknodp(argv[2]);

	if (!strcmp(act, "mknodreg") && argc == 3) return do_mknodreg(argv[2]);

	if (!strcmp(act, "sctp-sock")) return do_sctp_sock();
	if (!strcmp(act, "rtnl") && argc == 3) return do_rtnl(argv[2]);

	if (!strcmp(act, "dns-connect-trunc") && argc == 5) return do_dns_connect_trunc(argv[2], argv[3], argv[4]);

	if (!strcmp(act, "rtnl-multi")) return do_rtnl_multi();
	if (!strcmp(act, "rtnl-iov")) return do_rtnl_iov();

	if (!strcmp(act, "degraded") && argc >= 4) return do_degraded(argc, argv);
	/* ts-escape shares do_degraded's fork-a-child-and-run-inner body; the only
	 * difference is that main() DID stop the top process first (ts-escape is not
	 * in the NO_STOP list), so the test watches the top before it forks here and
	 * the child inherits the watch via task storage. */
	if (!strcmp(act, "ts-escape") && argc >= 4) return do_degraded(argc, argv);
	if (!strcmp(act, "holdwrite") && argc == 3) return do_holdwrite(argv[2]);
	if (!strcmp(act, "holdwrite-uring") && argc == 3) return do_holdwrite_uring(argv[2]);
	if (!strcmp(act, "holdmmap") && argc == 3) return do_holdmmap(argv[2]);
	if (!strcmp(act, "holdtrunc") && argc == 3) return do_holdtrunc(argv[2]);
	if (!strcmp(act, "holdmprotect") && argc == 3) return do_holdmprotect(argv[2]);
	if (!strcmp(act, "holdread") && argc == 3) return do_holdread(argv[2]);
	if (!strcmp(act, "holdmmapread") && argc == 3) return do_holdmmapread(argv[2]);

	fprintf(stderr, "helper: bad action %s\n", act);
	return USAGE;
}
