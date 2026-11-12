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

int main(int argc, char **argv) {
	if (argc < 2) {
		fprintf(stderr, "usage: helper <action> [args]\n");
		return USAGE;
	}
	// Pause so the parent can watch us / program a rule with no race.
	// dns-connect stops later, after it has bound its socket and reported the
	// port (see do_dns_connect).
	if (!getenv("NO_STOP") && strcmp(argv[1], "dns-connect"))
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
	if (!strcmp(act, "unlink") && argc == 3) return do_unlink(argv[2]);
	if (!strcmp(act, "kill") && argc == 3) return do_kill(argv[2]);
	if (!strcmp(act, "thread-connect") && argc == 4) return do_thread_connect(argv[2], argv[3]);
	if (!strcmp(act, "dblfork-connect") && argc == 4) return do_dblfork_connect(argv[2], argv[3]);
	if (!strcmp(act, "netlink") && argc == 3) return do_netlink(argv[2], NULL);
	if (!strcmp(act, "netlink") && argc == 4) return do_netlink(argv[2], argv[3]);
	if (!strcmp(act, "unixdgram") && argc == 3) return do_unixdgram(argv[2]);
	if (!strcmp(act, "dns-connect") && argc == 5) return do_dns_connect(argv[2], argv[3], argv[4]);
	if (!strcmp(act, "sni-send") && argc == 5) return do_sni_send(argv[2], argv[3], argv[4]);
	if (!strcmp(act, "fdrecv") && argc == 3) return do_fdrecv(argv[2]);
	if (!strcmp(act, "iouring-connect") && argc == 4) return do_iouring_connect(argv[2], argv[3]);
	if (!strcmp(act, "iouring-open") && argc == 3) return do_iouring_open(argv[2]);

	fprintf(stderr, "helper: bad action %s\n", act);
	return USAGE;
}
