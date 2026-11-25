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
#define SOCK_STREAM 1
#define SOCK_DGRAM 2
#define SOCK_TYPE_MASK 0xf
#define IPPROTO_TCP 6
#define IPPROTO_UDP 17

/* egress_verdict: key is family(2) + addr(16, v4 in the low 4 after mapping
 * normalization) + port(2), value is 1 allow / 2 deny / 3 quarantine (held:
 * denied unless a scoped preauth grant opens it). Deny is consulted first.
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

/* egress_cidr_deny / egress_cidr_allow: longest-prefix address-range rules,
 * split into a deny trie and an allow trie so a deny is always consulted before
 * any allow (deny-cannot-be-shadowed, matching policy DecideEgress) regardless
 * of which prefix is more specific. Keys live in v6 space: a v4 rule a.b.c.d/n
 * is stored as ::ffff:a.b.c.d/(96+n) (plus its 64:ff9b:: NAT64 form), so one
 * trie serves both families and reuses the v4-mapped normalization below. Port
 * is not part of the key - a CIDR rule matches the whole range on any port; a
 * port-specific rule is an exact host:<ip> entry in egress_verdict. The deny
 * trie holds both denies (2) and quarantines (3); within it, longest prefix
 * decides which of the two governs an address. */
struct cidr_key {
	__u32 prefixlen;
	__u8  addr[16];
};
struct {
	__uint(type, BPF_MAP_TYPE_LPM_TRIE);
	__uint(max_entries, 4096);
	__type(key, struct cidr_key);
	__type(value, __u8);
	__uint(map_flags, BPF_F_NO_PREALLOC);
} egress_cidr_deny SEC(".maps");
struct {
	__uint(type, BPF_MAP_TYPE_LPM_TRIE);
	__uint(max_entries, 4096);
	__type(key, struct cidr_key);
	__type(value, __u8);
	__uint(map_flags, BPF_F_NO_PREALLOC);
} egress_cidr_allow SEC(".maps");

/* egress_learned: the containment allow set - addresses a watched process may
 * reach because an allowed DNS name resolved to them. Keyed like egress_key but
 * with port 0: DNS answers an address, not a port, so a learned address is
 * reachable on any port (an exact port-specific rule stays in egress_verdict).
 * Populated at runtime - by the userspace resolver today (Loader.LearnIP) and,
 * in a platform build, by the in-kernel DNS-response observer that parses answers
 * for allowed names. Consulted as an allow source AFTER the static allow rules,
 * so an explicit exact or CIDR deny still wins (deny-first). A plain HASH (not
 * LRU) so an in-kernel writer can update it cheaply and a flood cannot evict
 * entries; the learned set's lifecycle (TTL expiry, flush on reload) is driven
 * from userspace. The real anti-exfil value appears with containment: run egress
 * default-deny and a watched agent can then reach only the addresses its own
 * allowed-name lookups returned, never a hardcoded exfil IP. */
struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 65536);
	__type(key, struct egress_key);
	__type(value, __u8);
} egress_learned SEC(".maps");

/* ---- in-kernel DNS-response observer (A2b-2) ----------------------------
 *
 * The piece that fills egress_learned automatically: watch the DNS responses a
 * watched process receives, and when the queried name matches an allowed name
 * pattern, learn the answer addresses. With egress default-deny this is
 * containment: the process reaches exactly the addresses its own allowed-name
 * lookups returned - wildcards (*.example.com) become enforceable, TTL churn
 * and round-robin pools follow automatically, and a hardcoded raw-IP exfil
 * address is never learnable.
 *
 * Hook choice: fexit on udp_recvmsg/udpv6_recvmsg, NOT cgroup_skb. The recvmsg
 * exit runs in the receiving task's own context, so the existing watched_pids
 * model applies unchanged (no cgroup composition in core), and the response
 * bytes are in the user buffer the kernel just filled. Only the single-buffer
 * iterator (ITER_UBUF: recvfrom/recv, what glibc, musl and Go resolvers use)
 * is parsed; any other shape simply learns nothing. Every bail-out in this
 * observer fails CLOSED: an unparsed response means the address is not
 * learned and the connection stays blocked, never the reverse.
 *
 * Trust & limits, stated honestly:
 *  - The datagram must come from source port 53 (msg_name, or the connected
 *    peer). An off-host attacker who can land a spoofed src-53 datagram on the
 *    resolver socket's 4-tuple can poison the learned set - the classic DNS
 *    spoofing bar (ephemeral port + txid guessing); this observer trusts the
 *    resolver path exactly as much as the resolution itself does. A local
 *    unprivileged process cannot bind port 53 to forge responses.
 *  - DNS over TCP, DoT and DoH are not observed. Their answers are simply not
 *    learned: under default-deny such a stack cannot open egress (fail
 *    closed), and the policy answer is the userspace resolve path or a proxy.
 *  - Answer addresses are learned when the QUESTION name matches; CNAME chain
 *    targets in the answer section are covered because their A/AAAA records
 *    ride in the same response. */

/* dns_allowed_names: name patterns whose resolved addresses may be learned.
 * Key data is the name lowercased and byte-reversed in an LPM trie - a
 * reversed prefix is a name suffix, which makes one trie serve both forms:
 *   exact "example.com"      -> "moc.elpmaxe\0"  (terminator inside the prefix,
 *                                so it matches the full name and nothing more)
 *   wildcard "*.example.com" -> "moc.elpmaxe."   (boundary dot, no terminator:
 *                                matches one-or-more leading labels, and does
 *                                NOT match the apex, mirroring policy hostMatch)
 * Queries append the terminator: reversed(name) + '\0'. Written by
 * Loader.AllowName / DisallowName. */
#define DNS_NAME_MAX 120
struct dns_name_key {
	__u32 prefixlen; /* in bits */
	__u8  name[DNS_NAME_MAX + 8];
};
struct {
	__uint(type, BPF_MAP_TYPE_LPM_TRIE);
	__uint(max_entries, 4096);
	__type(key, struct dns_name_key);
	__type(value, __u8);
	__uint(map_flags, BPF_F_NO_PREALLOC);
} dns_allowed_names SEC(".maps");

/* per-CPU scratch for the response bytes and the name work buffers. All of it
 * lives in map memory rather than on the BPF stack deliberately: the verifier
 * tracks stack bytes with per-byte precision, so name bytes on the stack make
 * every loop iteration a distinct verifier state and blow the 1M-instruction
 * budget; map-value memory is tracked coarsely and the loops verify linearly. */
#define DNS_SCRATCH 2048 /* power of two: offsets are masked for the verifier */
struct dns_scratch {
	__u8 b[DNS_SCRATCH];
	struct dns_name_key qk;      /* the LPM query being built */
	__u8 tmp[128];               /* the dotted name, forward order; padded to a
	                              * power of two so reads can be mask-bounded */
};
struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, struct dns_scratch);
} dns_scratch_buf SEC(".maps");

/* dns_seen: (cgroup, address) -> the name a DNS answer gave it, so userspace
 * can label a recorded connect with the host the workload actually asked for.
 * It is a LABEL only: nothing in the kernel decides on it, and it is filled
 * only in observe posture or for a learn-cgroup task.
 *
 * The key includes the cgroup that RECEIVED the answer, and userspace looks a
 * connect up under the cgroup that MADE it. A workload can therefore only ever
 * label its own connections: one unit resolving a hostile name to an address
 * another unit uses cannot relabel that other unit's traffic. The value is the
 * dotted, lowercased, NUL-terminated question name. */
struct dns_seen_key {
	__u64 cgid;
	struct egress_key a; /* port 0 */
	__u32 pad;
};
struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__uint(max_entries, 16384);
	__type(key, struct dns_seen_key);
	__type(value, __u8[128]);
} dns_seen SEC(".maps");

/* sni_denied_names: TLS server-name patterns a watched process may not send a
 * ClientHello for. Same reversed-name encoding as dns_allowed_names (exact
 * with terminator, wildcard with boundary dot), value 2 = deny. DENY-ONLY by
 * design: SNI is a client-asserted plaintext field, so denying by it is sound
 * best-effort hardening (an honest TLS stack names its real peer), while
 * allowing by it would let any process claim an allowed name - the allow
 * side of egress stays with addresses and DNS observation. Documented
 * bypasses: ECH (encrypted ClientHello) and QUIC are not parsed; the L4
 * deny-first floor (exact/CIDR denies, default-deny) remains the backstop. */
struct {
	__uint(type, BPF_MAP_TYPE_LPM_TRIE);
	__uint(max_entries, 4096);
	__type(key, struct dns_name_key);
	__type(value, __u8);
	__uint(map_flags, BPF_F_NO_PREALLOC);
} sni_denied_names SEC(".maps");

/* Separate scratch from the DNS observer's: BPF programs are preemptible, so
 * a sendmsg hook and a recvmsg fexit on the same CPU must not share a work
 * buffer mid-parse. */
struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, struct dns_scratch);
} sni_scratch_buf SEC(".maps");

#define DNS_MAX_LABELS 20
#define DNS_MAX_ANSWERS 16
#define DNS_TYPE_A 1
#define DNS_TYPE_AAAA 28
#define MSG_ERRQUEUE_FLAG 0x2000
#define MSG_TRUNC_FLAG 0x20

/* net_verdict: 0 allow, -EPERM deny. Shared by connect and sendmsg. Normalizes
 * a v4-mapped IPv6 address to AF_INET so a mapped form cannot slip the floor.
 * tgid is the acting task, for the scoped-approval (preauth) lookup. */
static __always_inline int net_verdict(__u32 tgid, __u16 family, const __u8 *addr16, __u16 port)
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
		/* Infra floor: a watched process may never reach the link-local range,
		 * regardless of the configured egress default OR an explicit allow rule.
		 *
		 * 169.254.169.254 is the cloud-metadata endpoint that AWS, GCP, Azure,
		 * OpenStack and DigitalOcean all expose at that one magic address;
		 * reaching it is how a server-side request forgery (SSRF) in an agent
		 * turns into theft of instance credentials / IAM tokens. We do NOT pin a
		 * single vendor IP: we deny the whole RFC 3927 link-local block
		 * 169.254.0.0/16 (v4) and fe80::/10 (v6). Neither is globally routable or
		 * DNS-assigned, so a governed agent has no legitimate reason to dial it,
		 * and the metadata address is only the most notorious member of the range.
		 *
		 * Checked before the configurable verdict so a loose default-allow policy
		 * cannot be a path to it. Deliberately NOT extended to RFC1918 / v6 ULA,
		 * which legitimate local traffic uses and which belong in explicit policy,
		 * not core's floor. The floor is an INTEGRITY denial: it returns the
		 * -EACCES sentinel, which the connect/sendmsg caller keeps hard in either
		 * posture (unlike a policy deny, which observe records and allows), so an
		 * observe rollout cannot be a window to the metadata endpoint. It also
		 * covers the v6 encodings of the v4 range that the rest of the stack
		 * (CIDR tries, DNS learner) twins into: NAT64 64:ff9b::/96 and 6to4
		 * 2002::/16 wrapping 169.254/16. */
		if (k.family == AF_INET && k.addr[0] == 169 && k.addr[1] == 254)
			return -EACCES;
		if (k.family == AF_INET6) {
			if (k.addr[0] == 0xfe && (k.addr[1] & 0xc0) == 0x80)
				return -EACCES; /* fe80::/10 */
			if (k.addr[0] == 0x00 && k.addr[1] == 0x64 && k.addr[2] == 0xff &&
			    k.addr[3] == 0x9b && k.addr[12] == 169 && k.addr[13] == 254)
				return -EACCES; /* NAT64 64:ff9b::169.254.x.x */
			if (k.addr[0] == 0x20 && k.addr[1] == 0x02 && k.addr[2] == 169 &&
			    k.addr[3] == 254)
				return -EACCES; /* 6to4 2002:a9fe::/32 */
		}

		/* Build the v6-space LPM query once: a v4 address is matched as its
		 * ::ffff:a.b.c.d form so one pair of tries covers both families. */
		struct cidr_key q = {};
		q.prefixlen = 128;
		if (k.family == AF_INET) {
			q.addr[10] = 0xff;
			q.addr[11] = 0xff;
			__builtin_memcpy(q.addr + 12, k.addr, 4);
		} else {
			__builtin_memcpy(q.addr, k.addr, 16);
		}

		/* Deny sources first (exact, then CIDR), so a deny can never be
		 * shadowed by a more specific or later allow. */
		__u8 *v = bpf_map_lookup_elem(&egress_verdict, &k);
		if (v && *v == 2)
			return -EPERM;
		__u8 *cd = bpf_map_lookup_elem(&egress_cidr_deny, &q);
		if (cd && *cd == 2)
			return -EPERM;

		/* Quarantine (3): held pending approval - a deny that only a scoped
		 * TTL grant (preauth) opens. Ranked below the written denies above
		 * (a deny is absolute) and above every allow source below, so an
		 * allow rule, the learned set, or a default-allow can never open a
		 * quarantined address. Quarantine CIDRs live in the deny trie;
		 * longest prefix decides between a 2 and a 3 there, mirroring the
		 * file-path LPM: a narrower quarantine is an approvable carve-out
		 * inside a broader deny, and a narrower deny is absolute inside a
		 * quarantined range. */
		if ((v && *v == 3) || (cd && *cd == 3)) {
			if (preauth_ok(tgid, EV_CONNECT, port, q.addr))
				return 0;
			if (port != 0 && preauth_ok(tgid, EV_CONNECT, 0, q.addr))
				return 0;
			return -EPERM;
		}

		/* Then allow sources (exact, then CIDR, then learned). */
		if (v && *v == 1)
			return 0;
		__u8 *ca = bpf_map_lookup_elem(&egress_cidr_allow, &q);
		if (ca && *ca == 1)
			return 0;
		/* The learned allow set (addresses an allowed DNS name resolved to),
		 * port-agnostic: same key as egress_verdict with port 0. Checked last
		 * among allows so every static deny has already had its say. */
		struct egress_key lk = {};
		lk.family = k.family;
		__builtin_memcpy(lk.addr, k.addr, 16);
		__u8 *le = bpf_map_lookup_elem(&egress_learned, &lk);
		if (le && *le == 1)
			return 0;
		/* Scoped approval (preauth): an allow source like the others, so it
		 * opens what the default closes but sits BELOW the floor and the
		 * explicit denies above. Keyed on the v6-space address; a port-0
		 * grant means any port (second lookup). */
		if (preauth_ok(tgid, EV_CONNECT, port, q.addr))
			return 0;
		if (port != 0 && preauth_ok(tgid, EV_CONNECT, 0, q.addr))
			return 0;
	}
	__u32 z = 0;
	__u8 *d = bpf_map_lookup_elem(&default_egress, &z);
	if (d && *d == 1)
		return 0;
	return -EPERM; /* default deny */
}

/* read_dst: copy an IP sockaddr's (family, addr, port) into dst. Returns 1
 * when uaddr was AF_INET / AF_INET6, 0 otherwise (dst left zeroed). */
static __always_inline int read_dst(struct sockaddr *uaddr, struct ev_dst *dst)
{
	__builtin_memset(dst, 0, sizeof(*dst));
	if (!uaddr)
		return 0;
	__u16 family = BPF_CORE_READ(uaddr, sa_family);
	if (family == AF_INET) {
		struct sockaddr_in *in = (struct sockaddr_in *)uaddr;
		__u32 v4 = BPF_CORE_READ(in, sin_addr.s_addr);
		__builtin_memcpy(dst->addr, &v4, 4);
		dst->port = bpf_ntohs(BPF_CORE_READ(in, sin_port));
		dst->family = AF_INET;
		return 1;
	}
	if (family == AF_INET6) {
		struct sockaddr_in6 *in6 = (struct sockaddr_in6 *)uaddr;
		bpf_core_read(dst->addr, 16, &in6->sin6_addr);
		dst->port = bpf_ntohs(BPF_CORE_READ(in6, sin6_port));
		dst->family = AF_INET6;
		return 1;
	}
	return 0;
}

/* read (family, addr, port) from a sockaddr and decide. dst receives the
 * destination for the event (zeroed for a non-IP family). */
static __always_inline int gate_sockaddr(__u32 tgid, struct sockaddr *uaddr,
					 struct ev_dst *dst)
{
	__builtin_memset(dst, 0, sizeof(*dst));
	if (!uaddr)
		return 0;
	__u16 family = BPF_CORE_READ(uaddr, sa_family);
	if (family == AF_INET) {
		struct sockaddr_in *in = (struct sockaddr_in *)uaddr;
		__u8 a[16] = {};
		__u32 v4 = BPF_CORE_READ(in, sin_addr.s_addr);
		__builtin_memcpy(a, &v4, 4);
		__u16 port = bpf_ntohs(BPF_CORE_READ(in, sin_port));
		dst->family = AF_INET;
		dst->port = port;
		__builtin_memcpy(dst->addr, a, 16);
		return net_verdict(tgid, AF_INET, a, port);
	}
	if (family == AF_INET6) {
		struct sockaddr_in6 *in6 = (struct sockaddr_in6 *)uaddr;
		__u8 a[16] = {};
		bpf_core_read(a, 16, &in6->sin6_addr);
		__u16 port = bpf_ntohs(BPF_CORE_READ(in6, sin6_port));
		dst->family = AF_INET6;
		dst->port = port;
		__builtin_memcpy(dst->addr, a, 16);
		return net_verdict(tgid, AF_INET6, a, port);
	}
	if (family == AF_UNIX) {
		/* M1: a watched process's AF_UNIX egress - connect or addressed
		 * sendto to a local socket such as a container control socket, a
		 * local proxy, or a logging socket - is a containment channel that
		 * can relay to the network. Gate it on the egress default: denied
		 * under default-deny (containment), allowed under default-allow.
		 * There is no address floor for a path, and no per-path policy
		 * surface yet, so the posture default is the decision; the caller
		 * routes a deny through observe_on() and emits it like any egress
		 * deny, so it is auditable and preauth-approvable. */
		__u32 z = 0;
		__u8 *d = bpf_map_lookup_elem(&default_egress, &z);
		if (d && *d == 1)
			return 0;
		return -EPERM;
	}
	return 0; /* other non-IP families are gated at socket_create */
}

SEC("lsm/socket_connect")
int BPF_PROG(core_connect, struct socket *sock, struct sockaddr *address, int addrlen, int ret)
{
	if (ret != 0)
		return lsm_ret(ret);
	__u32 tgid = bpf_get_current_pid_tgid() >> 32;
	__u8 w = watched_eff(tgid);
	if (w == 0) {
		/* Learn plane: an unwatched workload in a learn cgroup has its
		 * destination recorded. Nothing is decided and nothing is gated. */
		struct ev_dst ld;
		if (read_dst(address, &ld))
			learn_dst(tgid, &ld);
		return 0;
	}
	struct ev_dst dst;
	int v = gate_sockaddr(tgid, address, &dst);
	if (v != 0) {
		struct file_id z = {};
		int hard = (v == -EACCES); /* integrity floor: hard in either posture */
		emit_full(tgid, EV_CONNECT, z, hard ? 0 : observe_on(), 0, 0, &dst);
		return (hard || !observe_on()) ? -EPERM : 0;
	}
	return 0;
}

/* H2: sendmsg runs the SAME decision as connect, and for BOTH fully-watched and
 * egress-only (value 2) pids, closing the UDP / raw / TCP-Fast-Open exfil hole. */
/* netlink_write_denied: a watched process may use NETLINK_ROUTE to READ (ip/ss,
 * glibc getaddrinfo), but a WRITE op - creating a tunnel netdev, adding a route,
 * setting an address - lets it make the kernel emit traffic outside the socket
 * hooks (RTM_NEWLINK of a gre/ipip device whose encapsulation bypasses egress).
 * rtnetlink message types follow NEW/DEL/GET/SET = base+0/1/2/3, so a GET (the
 * reads an agent legitimately needs) is type%4==2; NEW/DEL/SET are writes. Only
 * the single-buffer send is parsed; others are allowed (documented gap). */
/* netlink_write_denied: a watched process may READ over NETLINK_ROUTE (glibc /
 * musl getaddrinfo, ss) but not WRITE (create a tunnel netdev, add a route) -
 * a write makes the kernel emit traffic outside the socket hooks. A write is
 * hard to classify from an unbounded, possibly multi-message or multi-iovec
 * send, so this ALLOWLISTS the one shape a legitimate read takes - a single
 * RTM_GET (or NLMSG control) request in a single user buffer, which is exactly
 * what getaddrinfo/ss send via sendto() - and DENIES everything else: a
 * non-GET type (write), more than one message in the buffer, a non-UBUF
 * iterator (the iovec path iproute2 uses for writes), or an unreadable buffer.
 * Fail-closed on anything it cannot prove is a single read. */
static __always_inline int netlink_write_denied(struct socket *sock, struct msghdr *msg)
{
	struct sock *sk = BPF_CORE_READ(sock, sk);
	if (!sk)
		return 0;
	if (BPF_CORE_READ(sk, __sk_common.skc_family) != AF_NETLINK)
		return 0;
	if (BPF_CORE_READ(sk, sk_protocol) != NETLINK_ROUTE)
		return 0;
	/* Only a single user buffer is parseable; iovec/other iterators (iproute2's
	 * write path) cannot be classified here, so deny them. */
	if (!bpf_core_enum_value_exists(enum iter_type, ITER_UBUF) ||
	    BPF_CORE_READ(msg, msg_iter.iter_type) !=
		    bpf_core_enum_value(enum iter_type, ITER_UBUF))
		return 1;
	void *ubuf = BPF_CORE_READ(msg, msg_iter.ubuf);
	__u64 count = BPF_CORE_READ(msg, msg_iter.count);
	if (!ubuf || count < 16)
		return 1;
	struct nlhdr {
		__u32 len;
		__u16 type;
	} h = {};
	if (bpf_probe_read_user(&h, sizeof(h), ubuf))
		return 1;
	if (h.type >= 16 && (h.type & 3) != 2)
		return 1; /* a non-GET rtnetlink type: a write */
	/* Reject a buffer that carries more than this one message (a GET up front
	 * hiding a write behind it): the single message must cover the buffer. */
	__u64 aligned = ((__u64)h.len + 3) & ~(__u64)3;
	if (h.len < 16 || aligned < count)
		return 1;
	return 0; /* a single RTM_GET / control request: a read, allowed */
}

SEC("lsm/socket_sendmsg")
int BPF_PROG(core_sendmsg, struct socket *sock, struct msghdr *msg, int size, int ret)
{
	if (ret != 0)
		return lsm_ret(ret);
	__u32 tgid = bpf_get_current_pid_tgid() >> 32;
	if (watched_eff(tgid) == 0) {
		/* Learn plane: an addressed send (sendto on an unconnected socket)
		 * is the only egress connect() did not already record. */
		struct sockaddr *lname = BPF_CORE_READ(msg, msg_name);
		if (lname) {
			struct ev_dst ld;
			if (read_dst(lname, &ld))
				learn_dst(tgid, &ld);
		}
		return 0;
	}
	if (netlink_write_denied(sock, msg)) {
		struct file_id z = {};
		__u8 obs = observe_on();
		emit(tgid, EV_CONNECT, z, obs, "(rtnetlink-write)", 17);
		return obs ? 0 : -EPERM;
	}
	struct sockaddr *name = BPF_CORE_READ(msg, msg_name);
	int v;
	struct ev_dst dst = {};
	if (!name) {
		/* Connected socket, no per-message destination. Do NOT assume connect
		 * gated it: a socket connected before this process was watched (the
		 * --pid attach case, or an fd inherited from an unwatched parent) was
		 * never evaluated. Re-judge the socket's actual peer here, so every
		 * send is checked against the policy regardless of when connect ran. */
		struct sock *sk = BPF_CORE_READ(sock, sk);
		if (!sk)
			return 0;
		__u16 fam = BPF_CORE_READ(sk, __sk_common.skc_family);
		if (fam == AF_UNIX) {
			/* A connected AF_UNIX socket (connected before the watch, inherited,
			 * or a socketpair that never called connect) never passed through
			 * gate_sockaddr, so apply the same egress-default gate here. */
			__u32 z = 0;
			__u8 *d = bpf_map_lookup_elem(&default_egress, &z);
			v = (d && *d == 1) ? 0 : -EPERM;
		} else if (fam == AF_INET) {
			__u32 d = BPF_CORE_READ(sk, __sk_common.skc_daddr);
			__u16 port = bpf_ntohs(BPF_CORE_READ(sk, __sk_common.skc_dport));
			if (d == 0 && port == 0)
				return 0; /* unconnected: nothing to judge */
			__u8 a[16] = {};
			__builtin_memcpy(a, &d, 4);
			dst.family = AF_INET;
			dst.port = port;
			__builtin_memcpy(dst.addr, a, 16);
			v = net_verdict(tgid, AF_INET, a, port);
		} else if (fam == AF_INET6) {
			__u8 a[16] = {};
			bpf_core_read(a, 16, &sk->__sk_common.skc_v6_daddr);
			__u16 port = bpf_ntohs(BPF_CORE_READ(sk, __sk_common.skc_dport));
			__u64 hi = *(__u64 *)a, lo = *(__u64 *)(a + 8);
			if (hi == 0 && lo == 0 && port == 0)
				return 0; /* unconnected */
			dst.family = AF_INET6;
			dst.port = port;
			__builtin_memcpy(dst.addr, a, 16);
			v = net_verdict(tgid, AF_INET6, a, port);
		} else {
			return 0;
		}
		if (v != 0) {
			struct file_id z = {};
			int hard = (v == -EACCES);
			emit_full(tgid, EV_CONNECT, z, hard ? 0 : observe_on(), 0, 0, &dst);
			return (hard || !observe_on()) ? -EPERM : 0;
		}
		return 0;
	}
	v = gate_sockaddr(tgid, name, &dst);
	if (v != 0) {
		struct file_id z = {};
		int hard = (v == -EACCES); /* integrity floor: hard in either posture */
		emit_full(tgid, EV_CONNECT, z, hard ? 0 : observe_on(), 0, 0, &dst);
		return (hard || !observe_on()) ? -EPERM : 0;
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
	if (watched_eff(tgid) == 0)
		return 0;

	switch (family) {
	case AF_INET:
	case AF_INET6:
		/* Allowlist by (type, protocol): a watched agent needs only TCP and
		 * UDP. Allow STREAM/DGRAM with the default protocol (0, which the
		 * kernel resolves to TCP/UDP) or the explicit TCP/UDP number; deny
		 * everything else. This structurally closes SOCK_RAW, SOCK_SEQPACKET,
		 * DCCP, and SCTP - which is reachable as SOCK_SEQPACKET AND as
		 * SOCK_STREAM/SOCK_DGRAM with an explicit IPPROTO_SCTP, so a type-only
		 * allowlist is not enough. Association setup for SCTP/DCCP bypasses
		 * socket_connect, so the socket must not be creatable at all. */
		{
			int t = type & SOCK_TYPE_MASK;
			if (t == SOCK_STREAM && (protocol == 0 || protocol == IPPROTO_TCP))
				return 0;
			if (t == SOCK_DGRAM && (protocol == 0 || protocol == IPPROTO_UDP))
				return 0;
			goto deny;
		}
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

/* ---- DNS observer body (design comment above dns_allowed_names) --------- */

static __always_inline void dns_learn_v4(const __u8 *a)
{
	__u8 one = 1;
	struct egress_key k = {};
	k.family = AF_INET;
	__builtin_memcpy(k.addr, a, 4);
	bpf_map_update_elem(&egress_learned, &k, &one, BPF_ANY);
	/* NAT64 64:ff9b::a.b.c.d form, mirroring the userspace writer (LearnIP) */
	struct egress_key k6 = {};
	k6.family = AF_INET6;
	k6.addr[1] = 0x64;
	k6.addr[2] = 0xff;
	k6.addr[3] = 0x9b;
	__builtin_memcpy(k6.addr + 12, a, 4);
	bpf_map_update_elem(&egress_learned, &k6, &one, BPF_ANY);
}

static __always_inline void dns_learn_v6(const __u8 *a)
{
	/* a v4-mapped AAAA (::ffff:a.b.c.d) learns the v4 form, since net_verdict
	 * normalizes v4-mapped destinations to AF_INET before the lookup. */
	__u8 mapped = 1;
	#pragma unroll
	for (int i = 0; i < 10; i++)
		if (a[i] != 0)
			mapped = 0;
	if (mapped && a[10] == 0xff && a[11] == 0xff) {
		dns_learn_v4(a + 12);
		return;
	}
	__u8 one = 1;
	struct egress_key k = {};
	k.family = AF_INET6;
	__builtin_memcpy(k.addr, a, 16);
	bpf_map_update_elem(&egress_learned, &k, &one, BPF_ANY);
}

/* The parse runs as bpf_loop callbacks: each callback body is verified ONCE
 * against symbolic loop state, instead of the verifier re-walking every
 * iteration (and every combination of iterations across phases), which is
 * what repeatedly exhausted the 1M-instruction budget for the open-coded
 * loops. State crosses iterations through this ctx. */
struct dns_parse_ctx {
	struct dns_scratch *s;
	__u32 n;       /* bytes available in s->b */
	__u32 m;       /* name chars written to s->tmp */
	__u32 off;     /* current wire offset */
	__u32 ancount; /* answers to parse */
	__u8 rem;      /* bytes left in the current label */
	__u8 done;     /* question name terminated cleanly */
	__u8 fail;     /* malformed: learn nothing */
	__u8 learn;    /* name is allowed: answers enter the learned allow set */
	__u8 seen;     /* record answers in dns_seen (a label, never a verdict) */
	__u64 cgid;    /* the cgroup receiving the answer: the dns_seen scope */
};

static __always_inline void dns_seen_put(struct dns_scratch *s, __u64 cgid,
					 __u16 family, const __u8 *a, int alen)
{
	struct dns_seen_key k = {};
	k.cgid = cgid;
	k.a.family = family;
	if (alen == 4)
		__builtin_memcpy(k.a.addr, a, 4);
	else
		__builtin_memcpy(k.a.addr, a, 16);
	bpf_map_update_elem(&dns_seen, &k, s->tmp, BPF_ANY);
}

/* One question-section wire byte per invocation: label lengths become dots,
 * characters are lowercased into s->tmp. */
static int dns_qname_byte(__u64 idx, void *ctxp)
{
	struct dns_parse_ctx *c = ctxp;
	struct dns_scratch *s = c->s;
	__u32 p = 12 + (__u32)idx;
	if (p >= c->n) {
		c->fail = 1;
		return 1;
	}
	__u32 pi = p;
	asm volatile("" : "+r"(pi));
	__u8 ch = s->b[pi & (DNS_SCRATCH - 1)];
	if (c->rem == 0) {
		if (ch == 0) {
			c->done = 1;
			c->off = p;
			return 1;
		}
		if (ch & 0xC0) {
			c->fail = 1; /* compression in the question: not a query echo */
			return 1;
		}
		c->rem = ch;
		if (c->m != 0) {
			if (c->m >= DNS_NAME_MAX) {
				c->fail = 1;
				return 1;
			}
			__u32 mi = c->m;
			asm volatile("" : "+r"(mi));
			s->tmp[mi & 0x7f] = '.';
			c->m++;
		}
		return 0;
	}
	c->rem--;
	if (ch >= 'A' && ch <= 'Z')
		ch += 32;
	if (c->m >= DNS_NAME_MAX) {
		c->fail = 1;
		return 1;
	}
	__u32 mi = c->m;
	asm volatile("" : "+r"(mi));
	s->tmp[mi & 0x7f] = ch;
	c->m++;
	return 0;
}

/* One reversed-name byte per invocation (see the dns_allowed_names comment
 * for the encoding). The masks are identities (m <= DNS_NAME_MAX < 128) that
 * the barrier keeps in the object code so the verifier sees bounded indices. */
static int dns_rev_byte(__u64 idx, void *ctxp)
{
	struct dns_parse_ctx *c = ctxp;
	__u32 i = (__u32)idx;
	if (i >= c->m)
		return 1;
	__u32 srci = c->m - 1 - i;
	asm volatile("" : "+r"(srci), "+r"(i));
	c->s->qk.name[i & 0x7f] = c->s->tmp[srci & 0x7f];
	return 0;
}

/* One answer record per invocation. Owner names are handled in the
 * compressed-pointer form (what every real resolver emits) plus the root
 * name; an uncompressed owner ends the parse - fail closed, the remaining
 * answers are simply not learned. */
static int dns_answer_one(__u64 idx, void *ctxp)
{
	struct dns_parse_ctx *c = ctxp;
	struct dns_scratch *s = c->s;
	__u32 n = c->n;
	if ((__u32)idx >= c->ancount)
		return 1;
	__u32 off = c->off;
	if (off >= n || n > DNS_SCRATCH)
		return 1;
	__u32 oi = off;
	asm volatile("" : "+r"(oi));
	__u8 c0 = s->b[oi & (DNS_SCRATCH - 1)];
	if ((c0 & 0xC0) == 0xC0)
		off += 2;
	else if (c0 == 0)
		off += 1;
	else
		return 1;
	if (off + 10 > n)
		return 1;
	__u32 o0 = off, o1 = off + 1, o8 = off + 8, o9 = off + 9;
	asm volatile("" : "+r"(o0), "+r"(o1), "+r"(o8), "+r"(o9));
	__u16 rtype = ((__u16)s->b[o0 & (DNS_SCRATCH - 1)] << 8) |
		      s->b[o1 & (DNS_SCRATCH - 1)];
	__u16 rdlen = ((__u16)s->b[o8 & (DNS_SCRATCH - 1)] << 8) |
		      s->b[o9 & (DNS_SCRATCH - 1)];
	off += 10;
	if (rdlen > DNS_SCRATCH)
		return 1;
	if (off + rdlen > n)
		return 1;
	__u32 ro = off;
	asm volatile("" : "+r"(ro));
	ro &= (DNS_SCRATCH - 1);
	if (rtype == DNS_TYPE_A && rdlen == 4 && ro <= DNS_SCRATCH - 4) {
		if (c->learn)
			dns_learn_v4(&s->b[ro]);
		if (c->seen)
			dns_seen_put(s, c->cgid, AF_INET, &s->b[ro], 4);
	} else if (rtype == DNS_TYPE_AAAA && rdlen == 16 && ro <= DNS_SCRATCH - 16) {
		if (c->learn)
			dns_learn_v6(&s->b[ro]);
		if (c->seen)
			dns_seen_put(s, c->cgid, AF_INET6, &s->b[ro], 16);
	}
	c->off = off + rdlen;
	return 0;
}

static __always_inline int dns_observe(struct sock *sk, struct msghdr *msg,
				       int flags, int ret)
{
	/* 12-byte header + the smallest possible question (1-char name). */
	if (ret < 17 || !msg)
		return 0;
	if (flags & MSG_ERRQUEUE_FLAG)
		return 0;
	/* MSG_TRUNC makes recvmsg return the full datagram length while copying only
	 * the (smaller) buffer length, so the return value no longer bounds the
	 * bytes actually in the user buffer: the tail past the copy is the process's
	 * own memory. Do not parse a truncated receive - a watched process could
	 * otherwise pre-fill the tail with a forged answer and self-inject into the
	 * learned set. A genuine resolver read never needs MSG_TRUNC. */
	if (flags & MSG_TRUNC_FLAG)
		return 0;
	__u32 tgid = bpf_get_current_pid_tgid() >> 32;
	/* A watched task learns answers for ALLOWED names into the egress allow set
	 * (the enforcement path, unchanged). Separately, in observe posture or for
	 * a learn-cgroup task, every answer is recorded in dns_seen as a label.
	 * A learn-cgroup task that is not watched never feeds the allow set. */
	__u8 is_watched = watched_eff(tgid) != 0;
	__u8 record = 0;
	if (is_watched)
		record = observe_on();
	else if (learn_cg())
		record = 1;
	if (!is_watched && !record)
		return 0;

	/* Only datagrams from a nameserver port (see the trust note above). The
	 * source is msg_name (filled by udp_recvmsg; sockaddr_in and sockaddr_in6
	 * share the family+port head) or, on a connected socket, the peer port. */
	__u16 sport = 0;
	void *mname = BPF_CORE_READ(msg, msg_name);
	if (mname) {
		struct {
			__u16 fam;
			__u16 port;
		} ahdr;
		if (bpf_probe_read_kernel(&ahdr, sizeof(ahdr), mname))
			return 0;
		sport = bpf_ntohs(ahdr.port);
	} else {
		sport = bpf_ntohs(BPF_CORE_READ(sk, __sk_common.skc_dport));
	}
	if (sport != 53)
		return 0;

	/* The response bytes are in the user buffer the kernel just filled. Only
	 * the single-buffer iterator is handled; anything else learns nothing. */
	if (!bpf_core_enum_value_exists(enum iter_type, ITER_UBUF))
		return 0;
	if (BPF_CORE_READ(msg, msg_iter.iter_type) !=
	    bpf_core_enum_value(enum iter_type, ITER_UBUF))
		return 0;
	void *ubuf = BPF_CORE_READ(msg, msg_iter.ubuf);
	if (!ubuf)
		return 0;

	__u32 z = 0;
	struct dns_scratch *s = bpf_map_lookup_elem(&dns_scratch_buf, &z);
	if (!s)
		return 0;
	__u32 n = (__u32)ret;
	if (n > DNS_SCRATCH)
		n = DNS_SCRATCH;
	if (bpf_probe_read_user(s->b, n, ubuf))
		return 0;

	/* A response to a single question: QR set, opcode QUERY, rcode NOERROR. */
	if ((s->b[2] & 0x80) == 0 || (s->b[2] & 0x78) != 0)
		return 0;
	if ((s->b[3] & 0x0f) != 0)
		return 0;
	if (s->b[4] != 0 || s->b[5] != 1)
		return 0;
	__u32 ancount = ((__u32)s->b[6] << 8) | s->b[7];
	if (ancount == 0)
		return 0;

	/* Extract the queried name (dotted, lowercased, bounded), build the
	 * reversed LPM query, match it, then learn the answers - each phase a
	 * bpf_loop (see dns_parse_ctx above for why). */
	struct dns_parse_ctx pc = {};
	pc.s = s;
	pc.n = n;
	bpf_loop(DNS_NAME_MAX + 2, dns_qname_byte, &pc, 0);
	if (pc.fail || !pc.done || pc.m == 0 || pc.m > DNS_NAME_MAX)
		return 0;

	if (is_watched) {
		__builtin_memset(&s->qk, 0, sizeof(s->qk));
		bpf_loop(128, dns_rev_byte, &pc, 0);
		s->qk.prefixlen = (pc.m + 1) * 8;
		__u8 *nv = bpf_map_lookup_elem(&dns_allowed_names, &s->qk);
		if (nv && *nv == 1)
			pc.learn = 1;
	}
	if (!pc.learn && !record)
		return 0;
	pc.seen = record;
	if (record) {
		/* the same cgroup id emit_full stamps on this task's events */
		pc.cgid = bpf_get_current_ancestor_cgroup_id(LEARN_CG_LEVEL);
		if (!pc.cgid)
			pc.cgid = bpf_get_current_cgroup_id();
		/* terminate the dotted name so the dns_seen value is a C string */
		__u32 ti = pc.m;
		asm volatile("" : "+r"(ti));
		s->tmp[ti & 0x7f] = 0;
	}

	/* pc.off sits at the question terminator: skip it + QTYPE + QCLASS. */
	pc.off += 5;
	pc.ancount = ancount;
	bpf_loop(DNS_MAX_ANSWERS, dns_answer_one, &pc, 0);
	return 0;
}

/* The return value is read with bpf_get_func_ret(), never as a positional
 * ctx slot: udp_recvmsg's arity differs across kernels (6.x takes an
 * addr_len parameter that 7.x dropped), so a hardcoded "arg after the last"
 * slot is rejected by the verifier on one side or the other. The arguments
 * we do read (sk, msg, flags) keep their low slots on both. */
SEC("fexit/udp_recvmsg")
int BPF_PROG(core_dns_udp4, struct sock *sk, struct msghdr *msg, size_t len,
	     int flags)
{
	__u64 r = 0;
	if (bpf_get_func_ret(ctx, &r))
		return 0; /* no return slot: nothing to observe, fail closed */
	return dns_observe(sk, msg, flags, (int)r);
}

SEC("fexit/udpv6_recvmsg")
int BPF_PROG(core_dns_udp6, struct sock *sk, struct msghdr *msg, size_t len,
	     int flags)
{
	__u64 r = 0;
	if (bpf_get_func_ret(ctx, &r))
		return 0;
	return dns_observe(sk, msg, flags, (int)r);
}

/* ---- TLS SNI deny (design comment above sni_denied_names) ---------------- */

struct sni_parse_ctx {
	struct dns_scratch *s;
	__u32 n;       /* bytes available */
	__u32 off;     /* extension walker position */
	__u32 end;     /* end of the extensions block */
	__u32 sni_off; /* found server_name bytes */
	__u32 sni_len;
	__u32 m;       /* chars copied to tmp */
};

/* One ClientHello extension per invocation; stops at server_name (type 0). */
static int sni_ext_one(__u64 idx, void *ctxp)
{
	struct sni_parse_ctx *c = ctxp;
	struct dns_scratch *s = c->s;
	__u32 off = c->off;
	if (off + 4 > c->end || off + 4 > c->n)
		return 1;
	__u32 o0 = off, o1 = off + 1, o2 = off + 2, o3 = off + 3;
	asm volatile("" : "+r"(o0), "+r"(o1), "+r"(o2), "+r"(o3));
	__u16 etype = ((__u16)s->b[o0 & (DNS_SCRATCH - 1)] << 8) |
		      s->b[o1 & (DNS_SCRATCH - 1)];
	__u16 elen = ((__u16)s->b[o2 & (DNS_SCRATCH - 1)] << 8) |
		     s->b[o3 & (DNS_SCRATCH - 1)];
	off += 4;
	if (etype == 0) {
		/* server_name: 2B list length, 1B name type (0 = host_name),
		 * 2B name length, then the name itself. */
		if (off + 5 > c->n)
			return 1;
		__u32 t2 = off + 2, l3 = off + 3, l4 = off + 4;
		asm volatile("" : "+r"(t2), "+r"(l3), "+r"(l4));
		if (s->b[t2 & (DNS_SCRATCH - 1)] != 0)
			return 1;
		c->sni_len = ((__u32)s->b[l3 & (DNS_SCRATCH - 1)] << 8) |
			     s->b[l4 & (DNS_SCRATCH - 1)];
		c->sni_off = off + 5;
		return 1;
	}
	c->off = off + elen;
	return 0;
}

/* One server-name byte per invocation: lowercased into s->tmp. */
static int sni_name_byte(__u64 idx, void *ctxp)
{
	struct sni_parse_ctx *c = ctxp;
	__u32 i = (__u32)idx;
	if (i >= c->sni_len || i >= DNS_NAME_MAX)
		return 1;
	__u32 p = c->sni_off + i;
	if (p >= c->n)
		return 1;
	asm volatile("" : "+r"(p));
	__u8 ch = c->s->b[p & (DNS_SCRATCH - 1)];
	if (ch >= 'A' && ch <= 'Z')
		ch += 32;
	__u32 mi = i;
	asm volatile("" : "+r"(mi));
	c->s->tmp[mi & 0x7f] = ch;
	c->m = i + 1;
	return 0;
}

/* sni_denied: -EPERM when msg's payload is a TLS ClientHello whose server
 * name matches the denied set; 0 otherwise. Every bail-out returns 0: this is
 * a deny-only deepening of the egress layer, so an unparseable send falls
 * through to the address-level verdicts that already ran. */
static __always_inline int sni_denied(struct msghdr *msg, int size)
{
	/* smallest conceivable ClientHello with an SNI is well past this */
	if (size < 47 || !msg)
		return 0;
	if (!bpf_core_enum_value_exists(enum iter_type, ITER_UBUF))
		return 0;
	if (BPF_CORE_READ(msg, msg_iter.iter_type) !=
	    bpf_core_enum_value(enum iter_type, ITER_UBUF))
		return 0;
	void *ubuf = BPF_CORE_READ(msg, msg_iter.ubuf);
	if (!ubuf)
		return 0;

	/* cheap magic check before pulling the whole buffer: TLS handshake
	 * record (0x16), TLS major version 3, handshake type ClientHello. */
	__u8 h6[6];
	if (bpf_probe_read_user(h6, sizeof(h6), ubuf))
		return 0;
	if (h6[0] != 0x16 || h6[1] != 0x03 || h6[5] != 0x01)
		return 0;

	__u32 z = 0;
	struct dns_scratch *s = bpf_map_lookup_elem(&sni_scratch_buf, &z);
	if (!s)
		return 0;
	__u32 n = (__u32)size;
	if (n > DNS_SCRATCH)
		n = DNS_SCRATCH;
	if (bpf_probe_read_user(s->b, n, ubuf))
		return 0;

	/* 5B record header + 4B handshake header + 2B version + 32B random */
	__u32 off = 43;
	if (off + 1 > n)
		return 0;
	__u32 so = off;
	asm volatile("" : "+r"(so));
	off += 1 + s->b[so & (DNS_SCRATCH - 1)]; /* session id */
	if (off + 2 > n)
		return 0;
	__u32 c0 = off, c1 = off + 1;
	asm volatile("" : "+r"(c0), "+r"(c1));
	__u32 cs = ((__u32)s->b[c0 & (DNS_SCRATCH - 1)] << 8) |
		   s->b[c1 & (DNS_SCRATCH - 1)];
	off += 2 + cs; /* cipher suites */
	if (off + 1 > n)
		return 0;
	__u32 po = off;
	asm volatile("" : "+r"(po));
	off += 1 + s->b[po & (DNS_SCRATCH - 1)]; /* compression methods */
	if (off + 2 > n)
		return 0;
	__u32 e0 = off, e1 = off + 1;
	asm volatile("" : "+r"(e0), "+r"(e1));
	__u32 extlen = ((__u32)s->b[e0 & (DNS_SCRATCH - 1)] << 8) |
		       s->b[e1 & (DNS_SCRATCH - 1)];
	off += 2;

	struct sni_parse_ctx sc = {};
	sc.s = s;
	sc.n = n;
	sc.off = off;
	sc.end = off + extlen;
	if (sc.end > n)
		sc.end = n;
	bpf_loop(32, sni_ext_one, &sc, 0);
	if (sc.sni_len == 0 || sc.sni_len > DNS_NAME_MAX)
		return 0;
	bpf_loop(DNS_NAME_MAX, sni_name_byte, &sc, 0);
	if (sc.m == 0 || sc.m != sc.sni_len)
		return 0;

	/* Reversed-name lookup, exactly like the DNS observer's. */
	struct dns_parse_ctx pc = {};
	pc.s = s;
	pc.m = sc.m;
	__builtin_memset(&s->qk, 0, sizeof(s->qk));
	bpf_loop(128, dns_rev_byte, &pc, 0);
	s->qk.prefixlen = (sc.m + 1) * 8;
	__u8 *dv = bpf_map_lookup_elem(&sni_denied_names, &s->qk);
	if (dv && *dv == 2)
		return -EPERM;
	return 0;
}

/* A second socket_sendmsg program (BPF-LSM programs stack: each may deny).
 * The address gate above already ran; this deepens it by the intended NAME. */
SEC("lsm/socket_sendmsg")
int BPF_PROG(core_sendmsg_sni, struct socket *sock, struct msghdr *msg, int size, int ret)
{
	if (ret != 0)
		return lsm_ret(ret);
	__u32 tgid = bpf_get_current_pid_tgid() >> 32;
	if (watched_eff(tgid) == 0)
		return 0;
	int v = sni_denied(msg, size);
	if (v != 0) {
		struct file_id zid = {};
		emit(tgid, EV_CONNECT, zid, observe_on(), 0, 0);
		return observe_on() ? 0 : v;
	}
	return 0;
}
