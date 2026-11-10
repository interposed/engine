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
#include <netinet/in.h>
#include <arpa/inet.h>

#define BLOCKED 42
#define OK 0
#define USAGE 2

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

	fprintf(stderr, "helper: bad action %s\n", act);
	return USAGE;
}
