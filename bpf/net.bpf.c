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

/* ---- per-handle egress ----------------------------------------------------
 * egress_handle_allow: the allow-list of one egress HANDLE. An egress-only
 * process tagged with a handle (watch_val.handle >= 2, inherited at fork)
 * resolves its IP egress against the entries carrying its own handle and
 * default-denies everything else; it never consults the machine-global allow
 * sources (egress_verdict allows, the allow trie, the learned set, the egress
 * default, a per-pid preauth). The machine-global DENY sources and both floors
 * still run first, so a handle's list can never open what the box denies.
 * port 0 in the key means any port (second lookup). A plain hash, written only
 * by userspace (Loader.AllowEgressFor / ClearEgressHandle). */
struct handle_key {
	__u32 handle;
	__u16 family;
	__u16 port;
	__u8  addr[16];
};
struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 65536);
	__type(key, struct handle_key);
	__type(value, __u8);
} egress_handle_allow SEC(".maps");

/* ---- AF_UNIX exact-path allow ----------------------------------------------
 * unix_allow: pathname sockets a FULLY watched process may reach even under
 * egress default-deny. The key is the socket path exactly as bound, zero padded
 * to the fixed sun_path size; there is no prefix or subtree form, so allowing
 * /run/dbus/system_bus_socket opens that one socket and nothing beside it.
 * Abstract sockets (leading NUL) and unnamed sockets can never match. It is an
 * allow source only: it is consulted where the AF_UNIX default would deny, and
 * an empty map (the unprogrammed state) changes nothing. Written only by
 * userspace (Loader.AllowUnixPath / ForgetUnixPath). */
#define UNIX_PATH_LEN 108
struct unix_key {
	char path[UNIX_PATH_LEN];
};
struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 1024);
	__type(key, struct unix_key);
	__type(value, __u8);
} unix_allow SEC(".maps");
/* Per-TASK scratch for the path being judged and the grant key built from
 * it. It is task-local storage, not a per-CPU slot, on purpose: a BPF-LSM
 * program can be preempted (it is, on a fully preemptible kernel), and a
 * second task running the same hook on that CPU would overwrite a per-CPU
 * slot between the moment this task fills it and the moment it is looked up -
 * the decision would then be made on the OTHER task's path. A task's own
 * storage cannot be touched by another task, and a task is never inside two
 * of these hooks at once. It doubles as the label of the deny event. */
struct unix_grant_key {
	__u32 tree;
	char  path[UNIX_PATH_LEN];
};
struct unix_scratch {
	struct unix_key k;
	struct unix_grant_key g;
};
struct {
	__uint(type, BPF_MAP_TYPE_TASK_STORAGE);
	__uint(map_flags, BPF_F_NO_PREALLOC);
	__type(key, int);
	__type(value, struct unix_scratch);
} unix_task_scratch SEC(".maps");

static __always_inline struct unix_scratch *unix_scr(void)
{
	struct task_struct *t = (struct task_struct *)bpf_get_current_task_btf();
	if (!t)
		return 0;
	return bpf_task_storage_get(&unix_task_scratch, t, 0, BPF_LOCAL_STORAGE_GET_F_CREATE);
}

/* unix_path_load: copy the pathname of a kernel-side sockaddr_un (sun_path at
 * src, alen the full address length including the 2-byte family) into the
 * scratch, cut at the first NUL and zero padded. Returns the scratch, or NULL
 * when there is no pathname to judge: an unreadable address, an unnamed or
 * autobind socket, or an abstract name. The copy is bounded by alen, so bytes
 * past the caller's address are never read into the key. */
static __always_inline struct unix_key *unix_path_load(const void *src, int alen)
{
	struct unix_scratch *us = unix_scr();
	if (!us)
		return 0; /* no scratch: no name, so no allow - the closed direction */
	struct unix_key *k = &us->k;
	__builtin_memset(k, 0, sizeof(*k));
	if (!src || alen <= 2 || alen > 128)
		return 0; /* no name, or longer than any socket address can be */
	__u32 n = (__u32)(alen - 2);
	n &= 0x7f; /* a no-op for alen <= 128; gives the verifier the bound */
	if (n > UNIX_PATH_LEN)
		n = UNIX_PATH_LEN;
	if (n == 0)
		return 0;
	if (bpf_probe_read_kernel(k->path, n, src))
		return 0;
	if (k->path[0] == 0)
		return 0; /* abstract namespace: never on the list */
	__u8 ended = 0;
	for (int i = 0; i < UNIX_PATH_LEN; i++) {
		if (k->path[i] == 0)
			ended = 1;
		if (ended)
			k->path[i] = 0;
	}
	return k;
}

/* unix_grant: an expiring approval for one watch TREE to reach one pathname
 * socket - the per-session counterpart of unix_allow, written when an operator
 * approves a denied connect. Keyed on the never-reused tree id and the exact
 * socket path (same encoding as unix_key); the value is a CLOCK_MONOTONIC
 * deadline compared at every lookup. Abstract and unnamed sockets cannot be
 * granted, as they cannot be allowed. Written only by userspace
 * (Loader.PreAuthorizeTree with a connect target that is an absolute path). */
struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 1024);
	__type(key, struct unix_grant_key);
	__type(value, __u64);
} unix_grant SEC(".maps");

/* unix_path_allowed: the static exact-path allow, then the tree's grant. */
static __always_inline int unix_path_allowed(struct unix_key *k)
{
	if (!k)
		return 0;
	/* A socket path is as alias-able as a file path: outside the host mount
	 * namespace the same string can name a different socket. Where the host
	 * namespace is required, no path allow or grant applies there. */
	if (foreign_mntns())
		return 0;
	__u8 *v = bpf_map_lookup_elem(&unix_allow, k);
	if (v && *v == 1)
		return 1;
	struct watch_val *w = watch_mark_fast();
	if (!w || !w->tree)
		return 0;
	__u32 tree = w->tree;
	struct unix_scratch *us = unix_scr();
	if (!us)
		return 0;
	struct unix_grant_key *g = &us->g;
	g->tree = tree;
	__builtin_memcpy(g->path, k->path, UNIX_PATH_LEN);
	__u64 *dl = bpf_map_lookup_elem(&unix_grant, g);
	return dl && *dl > bpf_ktime_get_ns();
}

/* unix_deny_emit: record an AF_UNIX egress denial. The label is the socket
 * path when there is one (the scratch still holds it), else "(unix)". */
static __always_inline void unix_deny_emit(__u32 tgid, __u8 wd)
{
	struct file_id z = {};
	struct unix_scratch *us = unix_scr();
	struct unix_key *k = us ? &us->k : 0;
	if (k && k->path[0])
		emit(tgid, EV_CONNECT, z, wd, k->path, UNIX_PATH_LEN);
	else
		emit(tgid, EV_CONNECT, z, wd, "(unix)", 6);
}

/* ---- deny by name ----------------------------------------------------------
 * The deny side of the DNS observer. dns_denied_names holds name patterns
 * (same reversed-name encoding as dns_allowed_names, value 2); when a watched
 * process receives a DNS answer whose QUESTION matches one, the observer
 * writes each answer address into egress_name_deny_obs with an expiry, and
 * net_verdict refuses a connect to it until that expiry passes. A name that is
 * both denied and allowed is denied: nothing is learned from its answers.
 *
 * Two address maps, so a flood cannot unseat what the operator wrote:
 *   egress_name_deny     - HASH, written only by userspace: the eagerly
 *                          resolved addresses of concrete denied names and the
 *                          public encrypted-DNS resolvers under containment.
 *   egress_name_deny_obs - written only by the observer, from DNS answers -
 *                          that is, from data an outsider can influence. It
 *                          therefore ranks BELOW every explicit allow (see
 *                          net_verdict): an answer can stop a watched process
 *                          from using the egress default for an address, it
 *                          cannot take away an address the policy names.
 * Both are keyed like egress_learned (egress_key, port 0) and hold a
 * CLOCK_MONOTONIC deadline in ns; 0 means "until removed". Expiry is exact: the
 * hook compares the deadline on every lookup, and userspace sweeps lazily.
 *
 * dns_deny_cfg[0] = armed: at least one denied name or static address exists,
 *                   so the connect path consults the two maps at all.
 * dns_deny_cfg[1] = containment: a watched process may not use DNS-over-TLS
 *                   (destination port 853), so it cannot resolve out of band
 *                   past the observer. A policy deny: observe records it. */
struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 65536);
	__type(key, struct egress_key);
	__type(value, __u64);
} egress_name_deny SEC(".maps");
/* A plain HASH, not an LRU. An LRU can be made to forget: whoever can cause
 * many observed denies (a governed process resolving names in a zone it
 * controls is enough) could push a real entry out and then dial the address.
 * A full hash refuses the insert instead, and that is turned into a closed
 * state: dns_deny_cfg[2] (overflow) is set, and while it is set the egress
 * DEFAULT stops allowing for watched processes (explicit allows still work).
 * Userspace clears it once it has made room (expired entries swept). */
struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 65536);
	__type(key, struct egress_key);
	__type(value, __u64);
} egress_name_deny_obs SEC(".maps");
struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 3);
	__type(key, __u32);
	__type(value, __u8);
} dns_deny_cfg SEC(".maps");

static __always_inline void name_deny_obs_put(const struct egress_key *k, __u64 *until)
{
	if (bpf_map_update_elem(&egress_name_deny_obs, k, until, BPF_ANY)) {
		__u32 two = 2;
		__u8 one = 1;
		bpf_map_update_elem(&dns_deny_cfg, &two, &one, BPF_ANY);
	}
}

/* dns_trusted_src: when non-empty (dns_src_cfg[0] == 1), the observer acts
 * only on a datagram whose SOURCE ADDRESS is in this set - the box's own
 * resolvers, written by the loader - as well as coming from port 53. Empty
 * keeps the port-only trust. name_deny_exempt: addresses the observer must
 * never write a deny for, whatever a DNS answer says (the box's resolvers, a
 * daemon's own endpoints): an answer is attacker-influenced data, and it must
 * not be able to cut the box off from the things it needs. Both are keyed like
 * egress_learned (egress_key, port 0) and written only by userspace. */
struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 256);
	__type(key, struct egress_key);
	__type(value, __u8);
} dns_trusted_src SEC(".maps");
struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 1024);
	__type(key, struct egress_key);
	__type(value, __u8);
} name_deny_exempt SEC(".maps");
struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, __u8);
} dns_src_cfg SEC(".maps");
/* dns_netns[0]: the inode number of the engine's own network namespace (the
 * one the box's resolvers answer in), written by the loader at load. A
 * datagram received in any OTHER namespace was not sent by the box's
 * resolvers, whatever its source address says: a process that owns a private
 * user + network namespace holds CAP_NET_BIND_SERVICE there and can bind
 * 127.0.0.1:53 on that namespace's loopback. 0 = unknown, no check. */
struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, __u32);
} dns_netns SEC(".maps");

static __always_inline __u8 dns_deny_flag(__u32 idx)
{
	__u8 *v = bpf_map_lookup_elem(&dns_deny_cfg, &idx);
	return v ? *v : 0;
}

#define DNS_DENY_TTL_FLOOR 300ULL  /* seconds: a tiny TTL cannot open a re-resolve gap */
#define DNS_DENY_TTL_CEIL  3600ULL /* seconds: a huge TTL cannot pin a stale entry */
#define DOT_PORT 853
#define SOL_IP_ 0
#define SOL_IPV6_ 41
#define IP_OPTIONS_ 4
#define IPV6_2292RTHDR_ 5
#define IPV6_2292PKTOPTIONS_ 6 /* sets sticky options, a routing header among them */
#define IP_RETOPTS_ 7
#define IPV6_RTHDR_ 57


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
/* name_allow: the value of an allowed-name pattern. nports == 0 keeps the
 * original meaning - the name's addresses are learned for ANY port. With
 * nports 1..NAME_ALLOW_PORTS the addresses are learned for exactly those
 * destination ports, so "allow api.example.com" can mean 443 and 80 rather
 * than every service that happens to share the host. */
#define NAME_ALLOW_PORTS 4
struct name_allow {
	__u8  on; /* 1 = allowed */
	__u8  nports;
	__u16 ports[NAME_ALLOW_PORTS];
};
struct dns_name_key {
	__u32 prefixlen; /* in bits */
	__u8  name[DNS_NAME_MAX + 8];
};
struct {
	__uint(type, BPF_MAP_TYPE_LPM_TRIE);
	__uint(max_entries, 4096);
	__type(key, struct dns_name_key);
	__type(value, struct name_allow);
	__uint(map_flags, BPF_F_NO_PREALLOC);
} dns_allowed_names SEC(".maps");
struct {
	__uint(type, BPF_MAP_TYPE_LPM_TRIE);
	__uint(max_entries, 4096);
	__type(key, struct dns_name_key);
	__type(value, __u8);
	__uint(map_flags, BPF_F_NO_PREALLOC);
} dns_denied_names SEC(".maps");

/* per-CPU scratch for the response bytes and the name work buffers. All of it
 * lives in map memory rather than on the BPF stack deliberately: the verifier
 * tracks stack bytes with per-byte precision, so name bytes on the stack make
 * every loop iteration a distinct verifier state and blow the 1M-instruction
 * budget; map-value memory is tracked coarsely and the loops verify linearly. */
#define DNS_SCRATCH 2048 /* power of two: offsets are masked for the verifier */
struct dns_scratch {
	/* Twice DNS_SCRATCH: the message is at most DNS_SCRATCH bytes, but it is
	 * assembled from several pieces (see scr_append), and the verifier bounds
	 * "offset < DNS_SCRATCH plus size <= DNS_SCRATCH" as their sum. */
	__u8 b[2 * DNS_SCRATCH];
	struct dns_name_key qk;      /* the LPM query being built */
	__u8 tmp[128];               /* the dotted name, forward order; padded to a
	                              * power of two so reads can be mask-bounded */
};
/* Task-local, not per-CPU, for the reason given at unix_task_scratch: these
 * programs can be preempted, and a parse that another task's parse overwrote
 * half way would learn or deny the wrong addresses. One buffer per task serves
 * both the DNS observer and the SNI gate: a task is never in both at once. */
struct {
	__uint(type, BPF_MAP_TYPE_TASK_STORAGE);
	__uint(map_flags, BPF_F_NO_PREALLOC);
	__type(key, int);
	__type(value, struct dns_scratch);
} net_task_scratch SEC(".maps");

static __always_inline struct dns_scratch *net_scr(void)
{
	struct task_struct *t = (struct task_struct *)bpf_get_current_task_btf();
	if (!t)
		return 0;
	return bpf_task_storage_get(&net_task_scratch, t, 0, BPF_LOCAL_STORAGE_GET_F_CREATE);
}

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



#define DNS_MAX_LABELS 20
/* The answer walk is bounded by what fits in the scratch, not by a small
 * count: for a DENIED name every answer the walk skips is an address left
 * reachable, so the bound is the number of A records 2048 bytes can hold. A
 * response larger than the scratch is still only parsed up to it (stated
 * limit; default-deny egress is what bounds that case). */
#define DNS_MAX_ANSWERS 128
#define DNS_TYPE_A 1
#define DNS_TYPE_AAAA 28
#define MSG_ERRQUEUE_FLAG 0x2000
#define MSG_TRUNC_FLAG 0x20

/* nv_in: one egress question. mode and handle come from the acting task's
 * watch mark; family/addr/port are the destination as the caller read it. */
struct nv_in {
	__u32 tgid;   /* the acting task, for the scoped-approval (preauth) lookup */
	__u32 handle; /* egress handle, 0 = machine-global tables */
	__u8  addr[16]; /* kept 8-aligned: the hooks read it as two u64s */
	__u16 family;
	__u16 port;
	__u8  mode;   /* WATCH_FULL / WATCH_EGRESS */
};

/* name_denied: 1 when the address is on a live STATIC deny-by-name entry (the
 * loader's own writes: eager resolution, containment). Absolute, like any
 * written deny. */
static __always_inline int name_denied(const struct egress_key *lk)
{
	__u64 now = bpf_ktime_get_ns();
	__u64 *st = bpf_map_lookup_elem(&egress_name_deny, lk);
	return st && (*st == 0 || now < *st);
}

/* name_denied_observed: 1 when a DNS answer for a denied name carried this
 * address and the entry has not expired. Consulted only where the egress
 * default is about to decide - see net_verdict. */
static __always_inline int name_denied_observed(const struct egress_key *lk)
{
	__u64 now = bpf_ktime_get_ns();
	__u64 *ob = bpf_map_lookup_elem(&egress_name_deny_obs, lk);
	return ob && (*ob == 0 || now < *ob);
}

/* net_verdict: 0 allow, -EPERM policy deny (observe records it), -EACCES
 * integrity floor (hard in either posture). Shared by connect and sendmsg.
 * Normalizes a v4-mapped IPv6 address to AF_INET so a mapped form cannot slip
 * the floor. One out-of-line copy serves every call site. */
static __noinline int net_verdict(struct nv_in *in)
{
	struct egress_key k = {};
	__u16 family = in->family;
	__u16 port = in->port;
	__u32 tgid = in->tgid;
	const __u8 *addr16 = in->addr;
	k.port = port;

	/* L2: ::ffff:a.b.c.d -> AF_INET a.b.c.d */
	if (family == AF_INET6) {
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
	__builtin_memcpy(k.addr, addr16, 16);

lookup:
	{
		/* The unspecified address is not a destination of its own: Linux
		 * delivers a connect or send to 0.0.0.0 (or ::) to THIS host, as if
		 * loopback had been named. Judge it as loopback, or a deny written
		 * for 127.0.0.1 (or ::1) could be walked around by dialling 0. */
		if (k.family == AF_INET && k.addr[0] == 0 && k.addr[1] == 0 &&
		    k.addr[2] == 0 && k.addr[3] == 0) {
			k.addr[0] = 127;
			k.addr[3] = 1;
		} else if (k.family == AF_INET6) {
			__u8 allz = 1;
			#pragma unroll
			for (int i = 0; i < 16; i++)
				if (k.addr[i] != 0)
					allz = 0;
			if (allz)
				k.addr[15] = 1;
		}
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

		/* Private floor, EGRESS-ONLY processes: a sandbox cell governed only on
		 * its egress must not reach RFC 1918 private space or v6 unique-local
		 * addresses - that is how a tenant would reach the box's own infra or
		 * another tenant. It is mandatory for every egress-only process, with
		 * or without a handle, and runs before any allow source, so no
		 * allow-list (machine or per-handle) can punch through it. Loopback is
		 * deliberately NOT covered: a cell's own per-session shim lives on
		 * 127.0.0.1 and is opened per handle. Unlike the link-local floor above
		 * this is a POLICY deny (-EPERM): observe records it and lets it
		 * through, matching the layer this mode stands in for. A fully watched
		 * process is not subject to it (private ranges are explicit policy
		 * there, as before). The NAT64 form of the v4 ranges is covered too. */
		if (in->mode == WATCH_EGRESS) {
			__u8 has4 = 0, b0 = 0, b1 = 0;
			if (k.family == AF_INET) {
				has4 = 1;
				b0 = k.addr[0];
				b1 = k.addr[1];
			} else if (k.addr[0] == 0x00 && k.addr[1] == 0x64 &&
				   k.addr[2] == 0xff && k.addr[3] == 0x9b) {
				has4 = 1; /* 64:ff9b::a.b.c.d */
				b0 = k.addr[12];
				b1 = k.addr[13];
			}
			if (has4) {
				if (b0 == 10)
					return -EPERM; /* 10.0.0.0/8 */
				if (b0 == 172 && (b1 & 0xf0) == 16)
					return -EPERM; /* 172.16.0.0/12 */
				if (b0 == 192 && b1 == 168)
					return -EPERM; /* 192.168.0.0/16 */
			}
			if (k.family == AF_INET6 && (k.addr[0] & 0xfe) == 0xfc)
				return -EPERM; /* fc00::/7 unique-local */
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

		/* Deny by name, and encrypted-DNS containment. Both are written denies:
		 * they rank with the deny sources above, so no allow source (a
		 * handle's list included) and no approval opens them. Skipped
		 * entirely while nothing is armed. */
		struct egress_key lk = {};
		lk.family = k.family;
		__builtin_memcpy(lk.addr, k.addr, 16);
		if (dns_deny_flag(0)) {
			if (name_denied(&lk))
				return -EPERM;
			/* An observed deny from a TRUSTED resolver (key port 1) is a
			 * written deny like the loader's own: it beats every allow. */
			struct egress_key tk = lk;
			tk.port = 1;
			if (name_denied_observed(&tk))
				return -EPERM;
		}
		if (port == DOT_PORT && dns_deny_flag(1))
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

		/* A handle-tagged egress-only process: its OWN allow-list is the only
		 * allow source, and everything else is denied. The machine denies,
		 * both floors and the quarantine hold above have already had their
		 * say. Exact port first, then the any-port (0) entry. */
		if (in->mode == WATCH_EGRESS && in->handle >= 2) {
			struct handle_key hk = {};
			hk.handle = in->handle;
			hk.family = k.family;
			hk.port = port;
			__builtin_memcpy(hk.addr, k.addr, 16);
			__u8 *ha = bpf_map_lookup_elem(&egress_handle_allow, &hk);
			if (ha && *ha == 1)
				return 0;
			if (port != 0) {
				hk.port = 0;
				ha = bpf_map_lookup_elem(&egress_handle_allow, &hk);
				if (ha && *ha == 1)
					return 0;
			}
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
		__u8 *le = bpf_map_lookup_elem(&egress_learned, &lk);
		if (le && *le == 1)
			return 0;
		/* ...and the port-scoped form: an address learned for this exact
		 * destination port only (a name allowed with a port set). k is the
		 * same address with the real port. */
		if (port != 0) {
			le = bpf_map_lookup_elem(&egress_learned, &k);
			if (le && *le == 1)
				return 0;
		}
		/* Scoped approval (preauth): an allow source like the others, so it
		 * opens what the default closes but sits BELOW the floor and the
		 * explicit denies above. Keyed on the v6-space address; a port-0
		 * grant means any port (second lookup). */
		if (preauth_ok(tgid, EV_CONNECT, port, q.addr))
			return 0;
		if (port != 0 && preauth_ok(tgid, EV_CONNECT, 0, q.addr))
			return 0;
	}
	/* Only the egress DEFAULT is left to decide. Two things can take it away:
	 *  - an observed name deny from an UNVOUCHED source (key port 0: no
	 *    resolver set is programmed, so the answer was trusted by its port
	 *    alone). It ranks here, below every explicit allow and approval
	 *    above: anyone who can get a port-53 datagram to any process on the
	 *    box could otherwise deny an address the policy explicitly allows.
	 *    (An answer from a programmed resolver was already applied above,
	 *    with the written denies.)
	 *  - the observed table having overflowed: entries that should be here
	 *    are not, so the default is not trusted until userspace makes room. */
	{
		struct egress_key ok = {};
		ok.family = k.family;
		__builtin_memcpy(ok.addr, k.addr, 16);
		if (dns_deny_flag(0) && name_denied_observed(&ok))
			return -EPERM;
		if (dns_deny_flag(2))
			return -EPERM;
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
 * destination for the event (zeroed for a non-IP family). mode/handle are the
 * acting task's watch mark. */
static __always_inline int gate_sockaddr(__u32 tgid, __u8 mode, __u32 handle,
					 struct sockaddr *uaddr, int addrlen,
					 struct ev_dst *dst, int *is_unix, __u16 sk_family,
					 struct sock *sk)
{
	__builtin_memset(dst, 0, sizeof(*dst));
	*is_unix = 0;
	if (!uaddr)
		return 0;
	__u16 family = BPF_CORE_READ(uaddr, sa_family);
	/* The address is judged the way the PROTOCOL will read it, not by the
	 * family the caller wrote. udp_sendmsg and raw sendmsg on an AF_INET
	 * socket accept a msg_name whose sa_family is AF_UNSPEC (0) and use its
	 * sin_addr / sin_port as the destination; judged by the written family
	 * that send would have matched no branch here and gone out unexamined.
	 * sk_family is the socket's family for a sendmsg, 0 for a connect (where
	 * AF_UNSPEC means "disconnect" and names no destination). */
	if (family == 0 && sk_family == AF_INET)
		family = AF_INET;
	if (family == AF_INET || family == AF_INET6) {
		struct nv_in in = {};
		in.tgid = tgid;
		in.handle = handle;
		in.mode = mode;
		in.family = family;
		if (family == AF_INET) {
			struct sockaddr_in *sin = (struct sockaddr_in *)uaddr;
			__u32 v4 = BPF_CORE_READ(sin, sin_addr.s_addr);
			/* An unspecified destination goes to the socket's own bound
			 * source address when it has one (and to loopback when it
			 * has none, which net_verdict handles). Judge where it
			 * will actually be delivered. */
			if (v4 == 0 && sk)
				v4 = BPF_CORE_READ(sk, __sk_common.skc_rcv_saddr);
			__builtin_memcpy(in.addr, &v4, 4);
			in.port = bpf_ntohs(BPF_CORE_READ(sin, sin_port));
		} else {
			struct sockaddr_in6 *in6 = (struct sockaddr_in6 *)uaddr;
			bpf_core_read(in.addr, 16, &in6->sin6_addr);
			__u64 dhi = *(__u64 *)in.addr, dlo = *(__u64 *)(in.addr + 8);
			/* IPv6 is not IPv4 here: tcp_v6_connect and udpv6_sendmsg
			 * send an unspecified destination to LOOPBACK, never to the
			 * bound source - to ::ffff:127.0.0.1 when the socket is bound
			 * to a v4-mapped address, to ::1 otherwise. Judging the bound
			 * source instead would let a socket bound to one address
			 * reach a service denied on loopback. */
			if (dhi == 0 && dlo == 0 && sk) {
				__u8 src[16] = {};
				bpf_core_read(src, 16, &sk->__sk_common.skc_v6_rcv_saddr);
				__builtin_memset(in.addr, 0, 16);
				if (*(__u64 *)src == 0 && *(__u32 *)(src + 8) == bpf_htonl(0xffff)) {
					in.addr[10] = 0xff;
					in.addr[11] = 0xff;
					in.addr[12] = 127;
					in.addr[15] = 1;
				} else {
					in.addr[15] = 1;
				}
			}
			in.port = bpf_ntohs(BPF_CORE_READ(in6, sin6_port));
		}
		dst->family = family;
		dst->port = in.port;
		__builtin_memcpy(dst->addr, in.addr, 16);
		return net_verdict(&in);
	}
	if (family == AF_UNIX) {
		/* An egress-only process is governed on IP egress alone: its local
		 * IPC (the resolver socket, a runtime's own sockets) is not gated. */
		if (mode == WATCH_EGRESS)
			return 0;
		/* A named AF_UNIX destination is NOT judged here, on the string the
		 * caller passed: that string is resolved by the kernel afterwards,
		 * and a symlink at an allowed path would lead to a different
		 * socket. It is judged in core_unix_stream_connect and
		 * core_unix_may_send, which are handed the socket that was
		 * actually found, by the name THAT socket is bound to. */
		return 0;
	}
	return 0; /* other non-IP families are gated at socket_create */
}

SEC("lsm/socket_connect")
int BPF_PROG(core_connect, struct socket *sock, struct sockaddr *address, int addrlen, int ret)
{
	if (ret != 0)
		return lsm_ret(ret);
	__u32 tgid = bpf_get_current_pid_tgid() >> 32;
	struct watch_val *w = watch_ptr(tgid);
	if (!w) {
		/* Learn plane: an unwatched workload in a learn cgroup has its
		 * destination recorded. Nothing is decided and nothing is gated. */
		struct ev_dst ld;
		if (read_dst(address, &ld))
			learn_dst(tgid, &ld);
		return 0;
	}
	__u8 wmode = w->mode;
	__u32 whandle = w->handle;
	struct ev_dst dst;
	int is_unix = 0;
	int v = gate_sockaddr(tgid, wmode, whandle, address, addrlen, &dst, &is_unix, 0,
			      BPF_CORE_READ(sock, sk));
	if (v != 0) {
		struct file_id z = {};
		int hard = (v == -EACCES); /* integrity floor: hard in either posture */
		if (is_unix)
			unix_deny_emit(tgid, observe_on());
		else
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

/* stream_has_peer: 1 when the TCP socket has a destination (connected, or a
 * connect in progress), 0 when nobody has connected it yet. */
static __always_inline int stream_has_peer(struct sock *sk, __u16 fam)
{
	if (!sk)
		return 1;
	if (BPF_CORE_READ(sk, __sk_common.skc_dport))
		return 1;
	if (fam == AF_INET)
		return BPF_CORE_READ(sk, __sk_common.skc_daddr) != 0;
	__u8 d[16] = {};
	bpf_core_read(d, 16, &sk->__sk_common.skc_v6_daddr);
	return (*(__u64 *)d | *(__u64 *)(d + 8)) != 0;
}

SEC("lsm/socket_sendmsg")
int BPF_PROG(core_sendmsg, struct socket *sock, struct msghdr *msg, int size, int ret)
{
	if (ret != 0)
		return lsm_ret(ret);
	__u32 tgid = bpf_get_current_pid_tgid() >> 32;
	struct watch_val *w = watch_ptr(tgid);
	if (!w) {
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
	__u8 wmode = w->mode;
	__u32 whandle = w->handle;
	__u32 wtree = w->tree;
	/* The rtnetlink write gate is not an IP-egress rule, so it does not apply
	 * to an egress-only process. */
	if (wmode != WATCH_EGRESS && netlink_write_denied(sock, msg)) {
		struct file_id z = {};
		__u8 obs = observe_on();
		emit(tgid, EV_CONNECT, z, obs, "(rtnetlink-write)", 17);
		return obs ? 0 : -EPERM;
	}
	/* fd-pass, SEND side. A watched process that may open a file can hand the
	 * fd to an unwatched accomplice over a unix socket, which then reads or
	 * writes it ungoverned. Any ancillary data on an AF_UNIX send is refused
	 * unless the tree holds an fd-pass approval. It is deliberately the whole
	 * control message and not "only SCM_RIGHTS": at this hook the control
	 * buffer is still in USER memory, so a check of its contents could be
	 * raced by rewriting it after the check; its presence cannot. Only under the strict fd-pass switch
	 * (fdpass_cfg): off by default, because sending ancillary data is routine
	 * for ordinary session tooling and this gate was never part of the
	 * engine's default surface. */
	if (wmode != WATCH_EGRESS && fdpass_strict() &&
	    BPF_CORE_READ(msg, msg_controllen) > 0) {
		struct sock *csk = BPF_CORE_READ(sock, sk);
		if (csk && BPF_CORE_READ(csk, __sk_common.skc_family) == AF_UNIX &&
		    !preauth_tree_ok(wtree, EV_FDPASS)) {
			/* Hard in either posture: under the strict switch an fd-pass
			 * refusal is an integrity denial, not a policy one. */
			struct file_id z = {};
			emit(tgid, EV_FDPASS, z, 0, "(scm-send)", 10);
			return -EPERM;
		}
	}
	struct sockaddr *name = BPF_CORE_READ(msg, msg_name);
	struct sock *ssk = BPF_CORE_READ(sock, sk);
	__u16 sfam = ssk ? BPF_CORE_READ(ssk, __sk_common.skc_family) : 0;
	__u16 stype = ssk ? BPF_CORE_READ(ssk, sk_type) : 0;
	/* A stream socket sends to its connected peer whatever msg_name says (TCP
	 * ignores the name). Judging the name would let a send on a socket that
	 * was connected before the watch - never judged at connect - go out under
	 * any allowed address the caller cares to write. So for a stream socket
	 * the name is dropped and the real peer is judged below. */
	/* ...but only once it HAS a peer. On a stream socket nobody connected,
	 * the name is the destination: sendto(MSG_FASTOPEN) connects to it inside
	 * the send (tcp_sendmsg_fastopen), with no socket_connect hook on the way.
	 * Judged here like the connect it is. */
	if (name && stype == SOCK_STREAM && (sfam == AF_INET || sfam == AF_INET6) &&
	    stream_has_peer(ssk, sfam))
		name = 0;
	/* An AF_UNSPEC name on a UDPv6 socket is no name at all: udpv6_sendmsg
	 * clears it and sends to the connected peer. Judged as the peer, below;
	 * judged as a name it would match no family and pass unexamined. (On an
	 * AF_INET socket the kernel USES an AF_UNSPEC name's address, which
	 * gate_sockaddr judges.) */
	if (name && sfam == AF_INET6 && stype == SOCK_DGRAM &&
	    BPF_CORE_READ(name, sa_family) == 0)
		name = 0;
	/* A per-message source route. sendmsg(2) and io_uring hand this hook a
	 * KERNEL copy of the control buffer, so it can be read without a race. A
	 * watched process may not attach IP options or an IPv6 routing header to
	 * a message (the on-wire destination becomes the first hop in the
	 * option). Anything that cannot be read as a short, well-formed list of
	 * control messages is refused: fail closed. Hard in either posture. */
	if ((sfam == AF_INET || sfam == AF_INET6) && BPF_CORE_READ(msg, msg_controllen) > 0) {
		int bad = 0;
		__u64 clen = BPF_CORE_READ(msg, msg_controllen);
		void *ctl = BPF_CORE_READ(msg, msg_control);
		if (BPF_CORE_READ_BITFIELD_PROBED(msg, msg_control_is_user) || !ctl) {
			bad = 1; /* still in user memory: cannot be judged */
		} else {
			__u64 coff = 0;
			int done = 0;
			#pragma unroll
			for (int ci = 0; ci < 8; ci++) {
				if (done || bad)
					break;
				if (coff + 16 > clen) {
					done = 1;
					break;
				}
				struct {
					__u64 len;
					int level;
					int type;
				} ch = {};
				if (bpf_probe_read_kernel(&ch, sizeof(ch), ctl + coff)) {
					bad = 1;
					break;
				}
				if (ch.len < 16) {
					bad = 1;
					break;
				}
				if ((ch.level == SOL_IP_ && ch.type == IP_RETOPTS_) ||
				    (ch.level == SOL_IPV6_ &&
				     (ch.type == IPV6_RTHDR_ || ch.type == IPV6_2292RTHDR_ ||
				      ch.type == IPV6_2292PKTOPTIONS_))) {
					bad = 1;
					break;
				}
				coff += (ch.len + 7) & ~7ULL;
			}
			if (!done && !bad && coff + 16 <= clen)
				bad = 1; /* more control messages than are walked */
		}
		if (bad) {
			struct file_id z = {};
			emit(tgid, EV_CONNECT, z, 0, "(ip-options)", 12);
			return -EPERM;
		}
	}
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
			 * gate_sockaddr, so apply the same egress-default gate here. Not
			 * for an egress-only process: its local IPC is not gated. */
			if (wmode == WATCH_EGRESS)
				return 0;
			__u32 z = 0;
			__u8 *d = bpf_map_lookup_elem(&default_egress, &z);
			v = (d && *d == 1) ? 0 : -EPERM;
			if (v != 0) {
				/* What is gated is reaching a NAMED endpoint. This send has
				 * no address of its own, so the question is what the socket
				 * is connected to:
				 *  - no peer at all: nothing is being reached (the kernel
				 *    fails the send itself);
				 *  - a peer with NO bound name - a socketpair, or the
				 *    client end of a connection this process accepted:
				 *    local plumbing between processes that already share
				 *    the fd, which shells and language runtimes do
				 *    constantly. Not egress; allowed.
				 *  - a peer bound to a pathname or an abstract name: a
				 *    connection to a named service (made before the
				 *    watch, or inherited). Judged by that name exactly as
				 *    connect() would have been; an abstract name can
				 *    never be on the allow list, so it stays on the
				 *    default.
				 * This opens no addressed send: one with a destination goes
				 * through gate_sockaddr below, and a watched process cannot
				 * be handed a connected socket (file_receive refuses it). */
				struct unix_sock *us = (struct unix_sock *)sk;
				struct sock *peer = BPF_CORE_READ(us, peer);
				if (!peer)
					return 0;
				struct unix_address *ua = BPF_CORE_READ((struct unix_sock *)peer, addr);
				if (!ua)
					return 0;
				int ualen = BPF_CORE_READ(ua, len);
				if (ualen <= 2)
					return 0; /* an address with no name in it */
				struct unix_key *uk = unix_path_load(&ua->name[0].sun_path, ualen);
				if (unix_path_allowed(uk))
					return 0;
				unix_deny_emit(tgid, observe_on());
				return observe_on() ? 0 : -EPERM;
			}
		} else if (fam == AF_INET) {
			__u32 d = BPF_CORE_READ(sk, __sk_common.skc_daddr);
			__u16 port = bpf_ntohs(BPF_CORE_READ(sk, __sk_common.skc_dport));
			if (d == 0 && port == 0)
				return 0; /* unconnected: nothing to judge */
			struct nv_in in = {};
			in.tgid = tgid;
			in.handle = whandle;
			in.mode = wmode;
			in.family = AF_INET;
			in.port = port;
			__builtin_memcpy(in.addr, &d, 4);
			dst.family = AF_INET;
			dst.port = port;
			__builtin_memcpy(dst.addr, in.addr, 16);
			v = net_verdict(&in);
		} else if (fam == AF_INET6) {
			struct nv_in in = {};
			in.tgid = tgid;
			in.handle = whandle;
			in.mode = wmode;
			in.family = AF_INET6;
			bpf_core_read(in.addr, 16, &sk->__sk_common.skc_v6_daddr);
			__u16 port = bpf_ntohs(BPF_CORE_READ(sk, __sk_common.skc_dport));
			__u64 hi = *(__u64 *)in.addr, lo = *(__u64 *)(in.addr + 8);
			if (hi == 0 && lo == 0 && port == 0)
				return 0; /* unconnected */
			in.port = port;
			dst.family = AF_INET6;
			dst.port = port;
			__builtin_memcpy(dst.addr, in.addr, 16);
			v = net_verdict(&in);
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
	int is_unix = 0;
	v = gate_sockaddr(tgid, wmode, whandle, name, BPF_CORE_READ(msg, msg_namelen),
			  &dst, &is_unix, sfam, ssk);
	if (v != 0) {
		struct file_id z = {};
		int hard = (v == -EACCES); /* integrity floor: hard in either posture */
		if (is_unix)
			unix_deny_emit(tgid, observe_on());
		else
			emit_full(tgid, EV_CONNECT, z, hard ? 0 : observe_on(), 0, 0, &dst);
		return (hard || !observe_on()) ? -EPERM : 0;
	}
	return 0;
}

/* ---- AF_UNIX, judged on the socket that was found ---------------------------
 * unix_stream_connect (stream and seqpacket connect) and unix_may_send (every
 * datagram send, and a datagram connect) run after the kernel has resolved the
 * destination and hand over the peer socket itself. A fully watched process
 * under egress default-deny may reach it only if the name THE PEER IS BOUND TO
 * is on the exact-path allow list or granted to its tree:
 *   - a peer with no bound name (a socketpair end, an unbound client) is local
 *     plumbing, not egress: allowed;
 *   - a pathname peer is judged by its bound path, so whatever string, symlink
 *     or relative path the caller used to find it makes no difference;
 *   - an abstract-namespace peer can never be allowed.
 * Posture-gated like any egress deny; the event names the peer's bound path. */
static __always_inline int unix_peer_gate(struct sock *other)
{
	__u32 tgid = bpf_get_current_pid_tgid() >> 32;
	struct watch_val *w = watch_ptr(tgid);
	if (!w || w->mode == WATCH_EGRESS)
		return 0;
	__u32 z = 0;
	__u8 *d = bpf_map_lookup_elem(&default_egress, &z);
	if (d && *d == 1)
		return 0;
	if (!other)
		return 0;
	struct unix_address *ua = BPF_CORE_READ((struct unix_sock *)other, addr);
	if (!ua)
		return 0;
	int ualen = BPF_CORE_READ(ua, len);
	if (ualen <= 2)
		return 0;
	struct unix_key *uk = unix_path_load(&ua->name[0].sun_path, ualen);
	if (unix_path_allowed(uk))
		return 0;
	__u8 obs = observe_on();
	unix_deny_emit(tgid, obs);
	return obs ? 0 : -EPERM;
}

SEC("lsm/unix_stream_connect")
int BPF_PROG(core_unix_stream_connect, struct sock *sock, struct sock *other,
	     struct sock *newsk, int ret)
{
	if (ret != 0)
		return lsm_ret(ret);
	return unix_peer_gate(other);
}

SEC("lsm/unix_may_send")
int BPF_PROG(core_unix_may_send, struct socket *sock, struct socket *other, int ret)
{
	if (ret != 0)
		return lsm_ret(ret);
	return unix_peer_gate(BPF_CORE_READ(other, sk));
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
	struct watch_val *w = watch_ptr(tgid);
	if (!w)
		return 0;
	/* An egress-only process is held to the family limits that are egress
	 * rules: it gets plain TCP and UDP over IP, AF_UNIX and AF_NETLINK (any
	 * protocol - the netlink protocol allowlist is not an egress rule), and
	 * nothing else. */
	__u8 eg = (w->mode == WATCH_EGRESS);
	__u32 tree = w->tree;
	if (eg && family != AF_INET && family != AF_INET6) {
		/* An ALLOWLIST, because the alternative cannot be kept true: many
		 * address families carry IP traffic that connect() and sendmsg()
		 * never show to the egress decision (AF_PACKET, AF_XDP, AF_RXRPC,
		 * AF_SMC, AF_RDS, AF_TIPC, AF_KCM, L2TP...), and new ones appear.
		 * Local IPC and netlink are the egress-only process's own. */
		if (family == AF_UNIX || family == AF_NETLINK)
			return 0;
		goto deny;
	}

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
	/* A tree-scoped socket-create approval opens the family allowlist for this
	 * watched tree until it expires. It is an explicit, bounded grant: a raw or
	 * packet socket it lets through is NOT judged by the address gates that
	 * only see connect/sendmsg destinations, which is what the approver is
	 * agreeing to. Without a grant nothing changes. */
	if (!eg && preauth_tree_ok(tree, EV_SOCKET_CREATE))
		return 0;
	{
		/* the refused family rides in the event's number field */
		struct file_id z = {};
		emit_all(tgid, EV_SOCKET_CREATE, z, 0, "(socket)", 8, 0, (__u32)family, 0);
	}
	return -EPERM;
}

/* ---- DNS observer body (design comment above dns_allowed_names) --------- */

/* The learners take the port the entry is for: 0 = any port (the key
 * net_verdict looks up first), else that one destination port. Out of line so
 * the per-port calls in dns_answer_one do not multiply the program text. */
static __noinline void dns_learn_v4(const __u8 *a, __u16 port)
{
	__u8 one = 1;
	struct egress_key k = {};
	k.port = port;
	k.family = AF_INET;
	__builtin_memcpy(k.addr, a, 4);
	bpf_map_update_elem(&egress_learned, &k, &one, BPF_ANY);
	/* NAT64 64:ff9b::a.b.c.d form, mirroring the userspace writer (LearnIP) */
	struct egress_key k6 = {};
	k6.port = port;
	k6.family = AF_INET6;
	k6.addr[1] = 0x64;
	k6.addr[2] = 0xff;
	k6.addr[3] = 0x9b;
	__builtin_memcpy(k6.addr + 12, a, 4);
	bpf_map_update_elem(&egress_learned, &k6, &one, BPF_ANY);
}

static __noinline void dns_learn_v6(const __u8 *a, __u16 port)
{
	/* a v4-mapped AAAA (::ffff:a.b.c.d) learns the v4 form, since net_verdict
	 * normalizes v4-mapped destinations to AF_INET before the lookup. */
	__u8 mapped = 1;
	#pragma unroll
	for (int i = 0; i < 10; i++)
		if (a[i] != 0)
			mapped = 0;
	if (mapped && a[10] == 0xff && a[11] == 0xff) {
		dns_learn_v4(a + 12, port);
		return;
	}
	__u8 one = 1;
	struct egress_key k = {};
	k.port = port;
	k.family = AF_INET6;
	__builtin_memcpy(k.addr, a, 16);
	bpf_map_update_elem(&egress_learned, &k, &one, BPF_ANY);
}

/* dns_deny_put: record one answer address of a DENIED name, expiring after
 * the record's TTL clamped to [DNS_DENY_TTL_FLOOR, DNS_DENY_TTL_CEIL]. A v4
 * address also gets its NAT64 form, and a v4-mapped AAAA is stored as v4,
 * mirroring the learner, so every encoding net_verdict can see is covered. */
/* `trusted` records WHERE the answer came from, in the key's port field (an
 * observed entry is about an address, so the field is otherwise unused):
 *   1 = from one of the programmed resolvers (dns_trusted_src). Such an entry
 *       is as good as a deny the loader wrote itself, and ranks with the
 *       written denies in net_verdict - it beats an explicit allow.
 *   0 = from port 53 of an address nobody vouched for (no resolver set is
 *       programmed: port-only trust). Such an entry only takes away the
 *       egress default; it never overrides an explicit allow.
 * With a resolver set programmed, an answer from any OTHER address never gets
 * here at all (dns_observe drops it), so nobody outside the trusted resolvers
 * can deny an address the policy allows. The exempt set is absolute in both. */
static __always_inline void dns_deny_v4(const __u8 *a, __u64 until, __u8 trusted)
{
	struct egress_key k = {};
	k.family = AF_INET;
	__builtin_memcpy(k.addr, a, 4);
	if (bpf_map_lookup_elem(&name_deny_exempt, &k))
		return; /* never deniable by an answer */
	k.port = trusted;
	name_deny_obs_put(&k, &until);
	struct egress_key k6 = {};
	k6.port = trusted;
	k6.family = AF_INET6;
	k6.addr[1] = 0x64;
	k6.addr[2] = 0xff;
	k6.addr[3] = 0x9b;
	__builtin_memcpy(k6.addr + 12, a, 4);
	name_deny_obs_put(&k6, &until);
}

static __always_inline void dns_deny_v6(const __u8 *a, __u64 until, __u8 trusted)
{
	__u8 mapped = 1;
	#pragma unroll
	for (int i = 0; i < 10; i++)
		if (a[i] != 0)
			mapped = 0;
	if (mapped && a[10] == 0xff && a[11] == 0xff) {
		dns_deny_v4(a + 12, until, trusted);
		return;
	}
	struct egress_key k = {};
	k.family = AF_INET6;
	__builtin_memcpy(k.addr, a, 16);
	if (bpf_map_lookup_elem(&name_deny_exempt, &k))
		return;
	k.port = trusted;
	name_deny_obs_put(&k, &until);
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
	__u8 nports;   /* 0 = learn for any port, else learn for ports[0..nports) */
	__u16 ports[NAME_ALLOW_PORTS];
	__u8 deny;     /* name is denied: answers enter the name-deny set, with expiry */
	__u8 trusted;  /* the answer came from a programmed resolver (see dns_deny_v4) */
	__u64 now;     /* bpf_ktime_get_ns at parse time, the base of a deny expiry */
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
	/* s->tmp is written as a RING of 128: a name longer than DNS_NAME_MAX is
	 * not abandoned (that would let a denied wildcard be escaped by padding
	 * the name with labels); its last 128 characters stay in the ring and the
	 * caller matches its trailing suffix against the DENIED set only. c->m is
	 * the true length. Nothing is ever learned (allowed) from such a name. */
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
	/* at most DNS_NAME_MAX characters, taken from the END of the name (the
	 * ring index is the true position modulo 128) */
	if (i >= c->m || i >= DNS_NAME_MAX)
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
	__u64 until = 0;
	if (c->deny) {
		/* the record TTL (bytes 4..7 of the fixed part), clamped */
		__u32 t4 = off + 4, t5 = off + 5, t6 = off + 6, t7 = off + 7;
		asm volatile("" : "+r"(t4), "+r"(t5), "+r"(t6), "+r"(t7));
		__u64 ttl = ((__u64)s->b[t4 & (DNS_SCRATCH - 1)] << 24) |
			    ((__u64)s->b[t5 & (DNS_SCRATCH - 1)] << 16) |
			    ((__u64)s->b[t6 & (DNS_SCRATCH - 1)] << 8) |
			    (__u64)s->b[t7 & (DNS_SCRATCH - 1)];
		if (ttl < DNS_DENY_TTL_FLOOR)
			ttl = DNS_DENY_TTL_FLOOR;
		if (ttl > DNS_DENY_TTL_CEIL)
			ttl = DNS_DENY_TTL_CEIL;
		until = c->now + ttl * 1000000000ULL;
	}
	off += 10;
	if (rdlen > DNS_SCRATCH)
		return 1;
	if (off + rdlen > n)
		return 1;
	__u32 ro = off;
	asm volatile("" : "+r"(ro));
	ro &= (DNS_SCRATCH - 1);
	if (rtype == DNS_TYPE_A && rdlen == 4 && ro <= DNS_SCRATCH - 4) {
		if (c->deny)
			dns_deny_v4(&s->b[ro], until, c->trusted);
		if (c->learn) {
			if (c->nports == 0)
				dns_learn_v4(&s->b[ro], 0);
			for (int pi = 0; pi < NAME_ALLOW_PORTS; pi++)
				if (pi < c->nports && c->ports[pi] != 0)
					dns_learn_v4(&s->b[ro], c->ports[pi]);
		}
		if (c->seen)
			dns_seen_put(s, c->cgid, AF_INET, &s->b[ro], 4);
	} else if (rtype == DNS_TYPE_AAAA && rdlen == 16 && ro <= DNS_SCRATCH - 16) {
		if (c->deny)
			dns_deny_v6(&s->b[ro], until, c->trusted);
		if (c->learn) {
			if (c->nports == 0)
				dns_learn_v6(&s->b[ro], 0);
			for (int pi = 0; pi < NAME_ALLOW_PORTS; pi++)
				if (pi < c->nports && c->ports[pi] != 0)
					dns_learn_v6(&s->b[ro], c->ports[pi]);
		}
		if (c->seen)
			dns_seen_put(s, c->cgid, AF_INET6, &s->b[ro], 16);
	}
	c->off = off + rdlen;
	return 0;
}

/* ---- reading a datagram that is not one flat buffer ------------------------
 * mm_syms: the ADDRESSES of the kernel variables vmemmap_base and
 * page_offset_base, written by the loader from /proc/kallsyms. A page
 * fragment is named by its struct page; turning that into the address of its
 * bytes is page_offset_base + (page - vmemmap_base) / sizeof(struct page) *
 * PAGE_SIZE on x86-64, whose two bases are randomized at boot. Unset (0)
 * means fragments cannot be read here: the gather then stops at the linear
 * part, which is the closed direction for learning and the stated limit for
 * deny. */
struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 2);
	__type(key, __u32);
	__type(value, __u64);
} mm_syms SEC(".maps");

#define SKB_FRAGS_READ 6
#define SKB_FRAGLIST_READ 3

/* scr_append: copy len bytes at src to s->b[n..], bounded by the scratch.
 * Returns the new fill, or the old one when nothing could be copied. */
static __always_inline __u32 scr_append(struct dns_scratch *s, __u32 n, const void *src, __u32 len)
{
	if (!src || len == 0 || n >= DNS_SCRATCH)
		return n;
	if (len > DNS_SCRATCH - n)
		len = DNS_SCRATCH - n;
	__u32 off = n, sz = len - 1;
	asm volatile("" : "+r"(off), "+r"(sz));
	off &= (DNS_SCRATCH - 1);
	sz &= (DNS_SCRATCH - 1);
	sz += 1;
	if (bpf_probe_read_kernel(&s->b[off], sz, src))
		return n;
	return n + len;
}

/* The walk over fragments runs as bpf_loop callbacks (each body verified
 * once), like the DNS parse: open-coded, the combinations of fragments and
 * frag_list members exhaust the verifier's budget. */
struct gather_ctx {
	struct dns_scratch *s;
	__u32 n;        /* bytes gathered so far */
	__u32 nr;       /* nr_frags of the skb being read */
	__u64 vmemmap;  /* value of vmemmap_base, 0 = fragments unreadable */
	__u64 pobase;   /* value of page_offset_base */
	__u64 psz;      /* sizeof(struct page) */
	void *frags;    /* &skb_shinfo(skb)->frags[0] */
	struct sk_buff *fl; /* next frag_list member */
};

/* One page fragment per invocation. */
static int gather_frag(__u64 i, void *ctxp)
{
	struct gather_ctx *c = ctxp;
	if (i >= c->nr || i >= SKB_FRAGS_READ)
		return 1;
	struct {
		__u64 netmem;
		__u32 len;
		__u32 off;
	} f = {};
	if (bpf_probe_read_kernel(&f, sizeof(f),
				  c->frags + i * bpf_core_type_size(struct skb_frag)))
		return 1;
	if (!f.netmem || (f.netmem & 1) || f.netmem < c->vmemmap)
		return 1; /* not ordinary page memory: stop, do not guess */
	__u64 addr = c->pobase + ((f.netmem - c->vmemmap) / c->psz) * 4096 + f.off;
	__u32 before = c->n;
	c->n = scr_append(c->s, c->n, (const void *)addr, f.len);
	return c->n == before; /* no progress: stop */
}

static __always_inline void gather_skb(struct gather_ctx *c, struct sk_buff *skb)
{
	unsigned char *data = BPF_CORE_READ(skb, data);
	__u32 len = BPF_CORE_READ(skb, len);
	__u32 dlen = BPF_CORE_READ(skb, data_len);
	if (len > dlen)
		c->n = scr_append(c->s, c->n, data, len - dlen);
	if (!dlen || !c->vmemmap || !c->pobase || !c->psz)
		return;
	unsigned char *head = BPF_CORE_READ(skb, head);
	__u32 end = BPF_CORE_READ(skb, end);
	struct skb_shared_info *si = (struct skb_shared_info *)(head + end);
	c->nr = BPF_CORE_READ(si, nr_frags);
	c->frags = (void *)si + bpf_core_field_offset(struct skb_shared_info, frags);
	bpf_loop(SKB_FRAGS_READ, gather_frag, c, 0);
}

/* One frag_list member per invocation (the later pieces of a reassembled
 * datagram). */
static int gather_fl(__u64 j, void *ctxp)
{
	struct gather_ctx *c = ctxp;
	struct sk_buff *fl = c->fl;
	if (!fl || c->n >= DNS_SCRATCH)
		return 1;
	gather_skb(c, fl);
	c->fl = BPF_CORE_READ(fl, next);
	return 0;
}

/* skb_gather: the datagram's payload, flattened into s->b. Returns its length
 * there (at most DNS_SCRATCH). */
static __always_inline __u32 skb_gather(struct dns_scratch *s, struct sk_buff *skb)
{
	struct gather_ctx c = {};
	c.s = s;
	c.psz = bpf_core_type_size(struct page);
	__u32 i0 = 0, i1 = 1;
	__u64 *a0 = bpf_map_lookup_elem(&mm_syms, &i0);
	__u64 *a1 = bpf_map_lookup_elem(&mm_syms, &i1);
	if (a0 && *a0 && a1 && *a1) {
		bpf_probe_read_kernel(&c.vmemmap, sizeof(c.vmemmap), (const void *)*a0);
		bpf_probe_read_kernel(&c.pobase, sizeof(c.pobase), (const void *)*a1);
	}
	gather_skb(&c, skb);
	unsigned char *head = BPF_CORE_READ(skb, head);
	__u32 end = BPF_CORE_READ(skb, end);
	struct skb_shared_info *si = (struct skb_shared_info *)(head + end);
	c.fl = BPF_CORE_READ(si, frag_list);
	bpf_loop(SKB_FRAGLIST_READ, gather_fl, &c, 0);
	return c.n;
}

/* dns_observe reads the answer from the KERNEL's copy of the datagram (the
 * skb), in the receiving task's context, at the moment udp_recvmsg consumes it.
 * It used to read the bytes back out of the receiver's own buffer after the
 * copy; a second thread of that process could rewrite the buffer in between
 * and so choose what was learned. The skb is not writable by the process, so
 * what is judged here is what the network delivered - which also means a
 * truncated receive (MSG_TRUNC, a short buffer) is judged on the whole
 * datagram, exactly like any other.
 *
 * Who is observed:
 *  - ALLOW side (learning into egress_learned): only a WATCHED task's own
 *    receives, as before.
 *  - DENY side: EVERY task's receives while a name deny is armed. A denied
 *    name's addresses are denied for watched processes whoever resolved the
 *    name (a watched process that never resolves, because it was handed the
 *    address, is still held).
 *  - the dns_seen label: observe posture or a learn-cgroup task, as before.
 *
 * What makes an answer trustworthy, and what a forged one can do:
 *  - it must come from port 53, and - when the loader has programmed the
 *    box's resolvers (dns_trusted_src) - from one of THOSE addresses;
 *  - a watched process cannot bind port 53 (core_socket_bind) and cannot
 *    create a raw socket, so it cannot originate such a datagram itself;
 *  - an answer can never write a deny for an address in name_deny_exempt;
 *  - it must be received in the engine's own network namespace (dns_netns):
 *    the owner of a private user + network namespace CAN bind port 53 on
 *    that namespace's loopback, so an address alone proves nothing there;
 *  - so the most a forged answer does is deny an address for watched
 *    processes for at most an hour. It can never allow anything. */
static __always_inline int dns_observe(struct sock *sk, struct sk_buff *skb)
{
	if (!skb)
		return 0;
	__u32 tgid = bpf_get_current_pid_tgid() >> 32;
	__u8 is_watched = watched_eff(tgid) != 0;
	__u8 deny_armed = dns_deny_flag(0);
	__u8 record = 0;
	if (is_watched)
		record = observe_on();
	else if (learn_cg())
		record = 1;
	if (!is_watched && !record && !deny_armed)
		return 0;
	if (!sk)
		return 0;

	/* Source port and address, from the packet's own headers. */
	unsigned char *head = BPF_CORE_READ(skb, head);
	__u16 th = BPF_CORE_READ(skb, transport_header);
	__u16 nh = BPF_CORE_READ(skb, network_header);
	if (!head || th == (__u16)~0U || nh == (__u16)~0U)
		return 0;
	__u16 sport_be = 0;
	if (bpf_probe_read_kernel(&sport_be, 2, head + th))
		return 0;
	if (bpf_ntohs(sport_be) != 53)
		return 0;
	__u32 z = 0;
	/* Received outside the engine's network namespace (see dns_netns): never
	 * an answer from the box's resolvers. It writes no deny (a deny written
	 * from it would refuse explicitly allowed addresses, or fill the table and
	 * close the egress default, for every watched process), and where the
	 * resolvers are programmed it is not an answer at all. */
	__u8 foreign_net = 0;
	__u32 *hostnet = bpf_map_lookup_elem(&dns_netns, &z);
	if (hostnet && *hostnet) {
		__u32 inum = sk ? BPF_CORE_READ(sk, __sk_common.skc_net.net, ns.inum) : 0;
		foreign_net = inum != *hostnet;
	}
	__u8 src_trusted = 0;
	__u8 *src_on = bpf_map_lookup_elem(&dns_src_cfg, &z);
	if (src_on && *src_on && foreign_net)
		return 0;
	if (src_on && *src_on) {
		struct egress_key sk_key = {};
		__u8 ver = 0;
		if (bpf_probe_read_kernel(&ver, 1, head + nh))
			return 0;
		if ((ver >> 4) == 4) {
			sk_key.family = AF_INET;
			if (bpf_probe_read_kernel(sk_key.addr, 4, head + nh + 12))
				return 0;
		} else if ((ver >> 4) == 6) {
			sk_key.family = AF_INET6;
			if (bpf_probe_read_kernel(sk_key.addr, 16, head + nh + 8))
				return 0;
		} else {
			return 0;
		}
		if (!bpf_map_lookup_elem(&dns_trusted_src, &sk_key))
			return 0; /* not one of the box's resolvers: not an answer */
		src_trusted = 1;
	}

	/* The payload: udp_queue_rcv pulled the UDP header, so data is the DNS
	 * message. A datagram is often NOT one flat buffer: a NIC driver leaves
	 * the payload in page fragments, and a reassembled IP datagram hangs its
	 * later pieces on frag_list. All of it is gathered, in order, up to the
	 * scratch size - an answer split across fragments (which the owner of a
	 * denied zone can arrange by making the answer large) is read whole. */
	struct dns_scratch *s = net_scr();
	if (!s)
		return 0;
	__u32 n = skb_gather(s, skb);
	/* 12-byte header + the smallest possible question (1-char name). */
	if (n < 17)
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

	/* Extract the queried name (dotted, lowercased), build the reversed LPM
	 * query, match it, then walk the answers - each phase a bpf_loop (see
	 * dns_parse_ctx above for why). A wire name is at most 255 bytes. */
	struct dns_parse_ctx pc = {};
	pc.s = s;
	pc.n = n;
	bpf_loop(258, dns_qname_byte, &pc, 0);
	if (pc.fail || !pc.done || pc.m == 0 || pc.m > 255)
		return 0;
	__u8 over = pc.m > DNS_NAME_MAX; /* too long to be an exact or allowed name */

	__builtin_memset(&s->qk, 0, sizeof(s->qk));
	bpf_loop(128, dns_rev_byte, &pc, 0);
	if (over)
		/* the trailing DNS_NAME_MAX characters, no terminator: only a
		 * WILDCARD (suffix) pattern can match, never an exact name */
		s->qk.prefixlen = DNS_NAME_MAX * 8;
	else
		s->qk.prefixlen = (pc.m + 1) * 8;

	if (is_watched && !over) {
		struct name_allow *nv = bpf_map_lookup_elem(&dns_allowed_names, &s->qk);
		if (nv && nv->on == 1) {
			pc.learn = 1;
			pc.nports = nv->nports;
			__builtin_memcpy(pc.ports, nv->ports, sizeof(pc.ports));
		}
	}
	/* The deny side, for any task: a denied name's answers are written to
	 * the name-deny set, and a name that is both allowed and denied learns
	 * nothing (deny first). */
	if (deny_armed && !foreign_net) {
		__u8 *dn = bpf_map_lookup_elem(&dns_denied_names, &s->qk);
		if (dn && *dn == 2) {
			pc.deny = 1;
			pc.trusted = src_trusted;
			pc.learn = 0;
			pc.now = bpf_ktime_get_ns();
		}
	}
	if (over)
		record = 0; /* the ring does not hold the whole name: no label */
	if (!pc.learn && !pc.deny && !record)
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

/* skb_consume_udp is what udp_recvmsg and udpv6_recvmsg both call, in the
 * receiving task's context, once the datagram has been handed to the caller. */
SEC("fentry/skb_consume_udp")
int BPF_PROG(core_dns_udp, struct sock *sk, struct sk_buff *skb, int len)
{
	return dns_observe(sk, skb);
}

/* A watched process may not bind the DNS port. The observer trusts a datagram
 * by its source port (and, when programmed, its source address); a process
 * that could bind port 53 on any local address could send itself or another
 * process "answers" - learning an address of its choosing into the allow set.
 * Hard in either posture: it protects the observer, it is not policy. */
SEC("lsm/socket_bind")
int BPF_PROG(core_socket_bind, struct socket *sock, struct sockaddr *address, int addrlen, int ret)
{
	if (ret != 0)
		return lsm_ret(ret);
	__u32 tgid = bpf_get_current_pid_tgid() >> 32;
	if (!watched_eff(tgid))
		return 0;
	if (!address || addrlen < 4)
		return 0;
	/* By the SOCKET's family, not the sa_family the caller wrote: an AF_INET
	 * socket accepts a bind whose sa_family is AF_UNSPEC and takes its port. */
	struct sock *bsk = BPF_CORE_READ(sock, sk);
	__u16 family = bsk ? BPF_CORE_READ(bsk, __sk_common.skc_family) : 0;
	if (family != AF_INET && family != AF_INET6)
		return 0;
	/* sin_port and sin6_port sit at the same offset */
	__u16 port = bpf_ntohs(BPF_CORE_READ((struct sockaddr_in *)address, sin_port));
	if (port != 53)
		return 0;
	struct file_id zid = {};
	emit(tgid, EV_CONNECT, zid, 0, "(bind-dns)", 10);
	return -EPERM;
}

/* A watched process may not attach an IP source route to a socket. A source
 * route (IPv4 LSRR/SSRR options, an IPv6 routing header) makes the packet's
 * on-wire destination the FIRST HOP in the option, while connect() and
 * sendmsg() - and therefore every egress decision here - see the final
 * address. Hard in either posture. The per-message form (a control message)
 * is refused in core_sendmsg. */
SEC("lsm/socket_setsockopt")
int BPF_PROG(core_socket_setsockopt, struct socket *sock, int level, int optname, int ret)
{
	if (ret != 0)
		return lsm_ret(ret);
	if (!((level == SOL_IP_ && optname == IP_OPTIONS_) ||
	      (level == SOL_IPV6_ && (optname == IPV6_RTHDR_ || optname == IPV6_2292RTHDR_ ||
				      optname == IPV6_2292PKTOPTIONS_))))
		return 0;
	__u32 tgid = bpf_get_current_pid_tgid() >> 32;
	if (!watched_eff(tgid))
		return 0;
	struct file_id zid = {};
	emit(tgid, EV_CONNECT, zid, 0, "(ip-options)", 12);
	return -EPERM;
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

	struct dns_scratch *s = net_scr();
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
		emit(tgid, EV_CONNECT, zid, observe_on(), "(sni)", 5);
		return observe_on() ? 0 : v;
	}
	return 0;
}
