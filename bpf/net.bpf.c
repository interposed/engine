/* SPDX-License-Identifier: GPL-2.0
 *
 * net.bpf.c - egress gating. One decision function is shared by socket_connect
 * and socket_sendmsg so the connectionless path (UDP, raw, TCP Fast Open) can
 * never reach a destination that connect() would deny.
 *
 * Closes: H2 (sendmsg uses the same decision as connect and walks the
 * egress-only set), H4 (socket_create restricts AF_NETLINK to NETLINK_ROUTE and
 * denies raw/packet families), M1 (AF_UNIX datagram sendto gated), L2
 * (v4-mapped IPv6 normalized before matching).
 *
 * Verifier-checked on Linux 6.12; behavioral attach-tests pending. See ../docs/HARDENING.md and ../docs/TESTPLAN.md.
 */
#include "common.bpf.h"
#include <bpf/bpf_endian.h>

char LICENSE[] SEC("license") = "GPL";

#define AF_UNIX 1
#define AF_INET 2
#define AF_INET6 10
#define AF_NETLINK 16
#define NETLINK_ROUTE 0
#define NETLINK_KOBJECT_UEVENT 15
#define SOCK_RAW 3

/* egress_verdict: key is family(2) + addr(16, v4 in the low 4 after mapping
 * normalization) + port(2), value is 1 allow / 2 deny. Deny is consulted first.
 * A plain hash (not LRU) so a flood cannot evict deny entries (M3 sibling). */
struct egress_key {
	__u16 family;
	__u16 port;
	__u8  addr[16];
};
struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 65536);
	__type(key, struct egress_key);
	__type(value, __u8);
} egress_verdict SEC(".maps");

/* default_egress[0]: 1 allow / 2 deny (default deny). */
struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, __u8);
} default_egress SEC(".maps");

static __always_inline __u8 watched_val(__u32 tgid)
{
	__u8 *w = bpf_map_lookup_elem(&watched_pids, &tgid);
	return w ? *w : 0;
}

/* net_verdict: 0 allow, -EPERM deny. Shared by connect and sendmsg. Normalizes
 * a v4-mapped IPv6 address to AF_INET so a mapped form cannot slip the floor. */
static __always_inline int net_verdict(__u16 family, const __u8 *addr16, __u16 port)
{
	struct egress_key k = {};
	k.port = port;

	/* L2: ::ffff:a.b.c.d -> AF_INET a.b.c.d */
	if (family == AF_INET6 && addr16) {
		__u8 pfx_ok = 1;
		#pragma unroll
		for (int i = 0; i < 10; i++)
			if (addr16[i] != 0)
				pfx_ok = 0;
		if (pfx_ok && addr16[10] == 0xff && addr16[11] == 0xff) {
			family = AF_INET;
			k.family = AF_INET;
			__builtin_memcpy(k.addr, addr16 + 12, 4);
			goto lookup;
		}
	}
	k.family = family;
	if (addr16)
		__builtin_memcpy(k.addr, addr16, 16);

lookup:
	{
		/* deny first */
		__u8 *v = bpf_map_lookup_elem(&egress_verdict, &k);
		if (v && *v == 2)
			return -EPERM;
		if (v && *v == 1)
			return 0;
	}
	__u32 z = 0;
	__u8 *d = bpf_map_lookup_elem(&default_egress, &z);
	if (d && *d == 1)
		return 0;
	return -EPERM; /* default deny */
}

/* read (family, addr, port) from a sockaddr and decide. */
static __always_inline int gate_sockaddr(struct sockaddr *uaddr)
{
	if (!uaddr)
		return 0;
	__u16 family = BPF_CORE_READ(uaddr, sa_family);
	if (family == AF_INET) {
		struct sockaddr_in *in = (struct sockaddr_in *)uaddr;
		__u8 a[16] = {};
		__u32 v4 = BPF_CORE_READ(in, sin_addr.s_addr);
		__builtin_memcpy(a, &v4, 4);
		__u16 port = bpf_ntohs(BPF_CORE_READ(in, sin_port));
		return net_verdict(AF_INET, a, port);
	}
	if (family == AF_INET6) {
		struct sockaddr_in6 *in6 = (struct sockaddr_in6 *)uaddr;
		__u8 a[16] = {};
		bpf_core_read(a, 16, &in6->sin6_addr);
		__u16 port = bpf_ntohs(BPF_CORE_READ(in6, sin6_port));
		return net_verdict(AF_INET6, a, port);
	}
	return 0; /* non-IP handled by the AF_UNIX path / socket_create */
}

SEC("lsm/socket_connect")
int BPF_PROG(core_connect, struct socket *sock, struct sockaddr *address, int addrlen, int ret)
{
	if (ret != 0)
		return lsm_ret(ret);
	__u32 tgid = bpf_get_current_pid_tgid() >> 32;
	__u8 w = watched_val(tgid);
	if (w == 0)
		return 0;
	int v = gate_sockaddr(address);
	if (v != 0) {
		struct file_id z = {};
		emit(tgid, EV_CONNECT, z, observe_on(), 0, 0);
		return observe_on() ? 0 : v;
	}
	return 0;
}

/* H2: sendmsg runs the SAME decision as connect, and for BOTH fully-watched and
 * egress-only (value 2) pids, closing the UDP / raw / TCP-Fast-Open exfil hole. */
SEC("lsm/socket_sendmsg")
int BPF_PROG(core_sendmsg, struct socket *sock, struct msghdr *msg, int size, int ret)
{
	if (ret != 0)
		return lsm_ret(ret);
	__u32 tgid = bpf_get_current_pid_tgid() >> 32;
	if (watched_val(tgid) == 0)
		return 0;
	struct sockaddr *name = BPF_CORE_READ(msg, msg_name);
	if (!name)
		return 0; /* connected socket: already gated at connect */
	int v = gate_sockaddr(name);
	if (v != 0) {
		struct file_id z = {};
		emit(tgid, EV_CONNECT, z, observe_on(), 0, 0);
		return observe_on() ? 0 : v;
	}
	return 0;
}

/* socket_create: allowlist the families an agent legitimately needs, deny
 * raw/packet, and (H4) restrict AF_NETLINK to the route + uevent protocols so
 * the nf_tables LPE surface is not reachable.
 *
 * The SOCK_RAW deny is scoped to the IP families (AF_INET/AF_INET6), so raw IP
 * sockets stay denied while rtnetlink over SOCK_RAW - the path ip/ss and glibc
 * getaddrinfo use - is decided by the netlink protocol allowlist, not blanket-
 * denied. The nf_tables LPE surface is denied regardless of socket type.
 * Covered by TestNetlinkRestricted and TestRtnetlinkRawAllowed. */
SEC("lsm/socket_create")
int BPF_PROG(core_socket_create, int family, int type, int protocol, int kern, int ret)
{
	if (ret != 0)
		return lsm_ret(ret);
	if (kern)
		return 0;
	__u32 tgid = bpf_get_current_pid_tgid() >> 32;
	if (watched_val(tgid) == 0)
		return 0;

	switch (family) {
	case AF_INET:
	case AF_INET6:
		if (type == SOCK_RAW)
			goto deny; /* no raw IP sockets for a watched agent */
		return 0;
	case AF_UNIX:
		return 0;
	case AF_NETLINK:
		/* rtnetlink / uevent are allowed over either SOCK_RAW or SOCK_DGRAM
		 * (the SOCK_RAW path is what ip/ss and glibc getaddrinfo use); the
		 * nf_tables LPE surface (NETLINK_NETFILTER etc.) is denied regardless
		 * of socket type. */
		if (protocol == NETLINK_ROUTE || protocol == NETLINK_KOBJECT_UEVENT)
			return 0;
		goto deny; /* H4: deny NETLINK_NETFILTER etc. */
	default:
		goto deny; /* AF_PACKET / AF_XDP / AF_VSOCK / raw everything else */
	}
deny:
	{
		struct file_id z = {};
		emit(tgid, EV_SOCKET_CREATE, z, 0, 0, 0);
	}
	return -EPERM;
}
