/* SPDX-License-Identifier: GPL-2.0
 *
 * sni.bpf.c - the MACHINE-WIDE server-name deny (opt-in).
 *
 * net.bpf.c denies a TLS ClientHello by server name for WATCHED processes, at
 * socket_sendmsg, where the sender is known. This object is the other half: a
 * cgroup_skb/egress program attached at the cgroup v2 root that judges the
 * ClientHello of EVERY process on the box against the same table
 * (sni_denied_names - the loader hands this object the very map net.bpf.o
 * uses, so there is one deny list). It is a separate object, loaded only when
 * the loader's SetMachineSNI(true) is called, so a kernel that will not take
 * it costs the rest of the engine nothing: New() never loads it.
 *
 * What it is and is not:
 *  - DENY-ONLY, like the per-process gate: a server name is client-asserted
 *    plaintext, sound to deny by and unsound to allow by. Every bail-out
 *    passes the packet; the address-level gates are untouched by this file.
 *  - Posture: a policy deny. Enforce drops the packet (the TLS connection then
 *    stalls and times out; there is no errno to hand a sender from here);
 *    observe passes it and records a would-deny.
 *  - There is no reliable sending process at this hook (a segment is often
 *    transmitted from softirq), so the event carries pid 0, the label "(sni)"
 *    and the destination address and port.
 *  - Limits, the same ones the per-process gate states: the name must be in
 *    the first segment and within the first 2048 payload bytes; ECH and QUIC
 *    are not parsed; IPv6 extension headers are not walked (such a packet
 *    passes). Default-deny egress remains the backstop.
 *
 * The parse below mirrors sni_denied() in net.bpf.c step for step (it is a
 * copy that reads from the packet instead of the sender's buffer). KEEP THE
 * TWO IN SYNC: a parsing difference between them would be a name one gate
 * denies and the other does not.
 */
#include "common.bpf.h"
#include <bpf/bpf_endian.h>

char LICENSE[] SEC("license") = "GPL";

#define AF_INET 2
#define AF_INET6 10
#define IPPROTO_TCP 6

/* Same key and map definition as net.bpf.c; the loader replaces this map with
 * net.bpf.o's by name at load time. */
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
} sni_denied_names SEC(".maps");

/* Per-CPU work area, in map memory for the same verifier reason net.bpf.c
 * gives. Unlike an LSM hook, this program can be re-entered on the same CPU:
 * a transmit from process context can be interrupted by a softirq that
 * transmits too. `busy` makes the area single-owner; see the busy branch in
 * the program for what the loser does. */
#define MSNI_SCRATCH 2048 /* power of two: offsets are masked for the verifier */
struct msni_scratch {
	__u64 busy; /* 64-bit: the only width the BPF atomic exchange takes here */
	__u8 b[MSNI_SCRATCH];
	struct dns_name_key qk;
	__u8 tmp[128];
};
struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, struct msni_scratch);
} msni_scratch_buf SEC(".maps");

struct msni_ctx {
	struct msni_scratch *s;
	__u32 n;       /* bytes available */
	__u32 off;     /* extension walker position */
	__u32 end;     /* end of the extensions block */
	__u32 sni_off; /* found server_name bytes */
	__u32 sni_len;
	__u32 m;       /* chars copied to tmp */
};

/* One ClientHello extension per invocation; stops at server_name (type 0). */
static int msni_ext_one(__u64 idx, void *ctxp)
{
	struct msni_ctx *c = ctxp;
	struct msni_scratch *s = c->s;
	__u32 off = c->off;
	if (off + 4 > c->end || off + 4 > c->n)
		return 1;
	__u32 o0 = off, o1 = off + 1, o2 = off + 2, o3 = off + 3;
	asm volatile("" : "+r"(o0), "+r"(o1), "+r"(o2), "+r"(o3));
	__u16 etype = ((__u16)s->b[o0 & (MSNI_SCRATCH - 1)] << 8) |
		      s->b[o1 & (MSNI_SCRATCH - 1)];
	__u16 elen = ((__u16)s->b[o2 & (MSNI_SCRATCH - 1)] << 8) |
		     s->b[o3 & (MSNI_SCRATCH - 1)];
	off += 4;
	if (etype == 0) {
		if (off + 5 > c->n)
			return 1;
		__u32 t2 = off + 2, l3 = off + 3, l4 = off + 4;
		asm volatile("" : "+r"(t2), "+r"(l3), "+r"(l4));
		if (s->b[t2 & (MSNI_SCRATCH - 1)] != 0)
			return 1;
		c->sni_len = ((__u32)s->b[l3 & (MSNI_SCRATCH - 1)] << 8) |
			     s->b[l4 & (MSNI_SCRATCH - 1)];
		c->sni_off = off + 5;
		return 1;
	}
	c->off = off + elen;
	return 0;
}

/* One server-name byte per invocation: lowercased into s->tmp. */
static int msni_name_byte(__u64 idx, void *ctxp)
{
	struct msni_ctx *c = ctxp;
	__u32 i = (__u32)idx;
	if (i >= c->sni_len || i >= DNS_NAME_MAX)
		return 1;
	__u32 p = c->sni_off + i;
	if (p >= c->n)
		return 1;
	asm volatile("" : "+r"(p));
	__u8 ch = c->s->b[p & (MSNI_SCRATCH - 1)];
	if (ch >= 'A' && ch <= 'Z')
		ch += 32;
	__u32 mi = i;
	asm volatile("" : "+r"(mi));
	c->s->tmp[mi & 0x7f] = ch;
	c->m = i + 1;
	return 0;
}

/* One reversed-name byte per invocation (the LPM key is the name reversed). */
static int msni_rev_byte(__u64 idx, void *ctxp)
{
	struct msni_ctx *c = ctxp;
	__u32 i = (__u32)idx;
	if (i >= c->m)
		return 1;
	__u32 srci = c->m - 1 - i;
	asm volatile("" : "+r"(srci), "+r"(i));
	c->s->qk.name[i & 0x7f] = c->s->tmp[srci & 0x7f];
	return 0;
}

/* msni_name_denied: 1 when the n payload bytes in s->b are a ClientHello
 * naming a denied server. */
static __always_inline int msni_name_denied(struct msni_scratch *s, __u32 n)
{
	/* 5B record header + 4B handshake header + 2B version + 32B random */
	__u32 off = 43;
	if (off + 1 > n)
		return 0;
	__u32 so = off;
	asm volatile("" : "+r"(so));
	off += 1 + s->b[so & (MSNI_SCRATCH - 1)]; /* session id */
	if (off + 2 > n)
		return 0;
	__u32 c0 = off, c1 = off + 1;
	asm volatile("" : "+r"(c0), "+r"(c1));
	__u32 cs = ((__u32)s->b[c0 & (MSNI_SCRATCH - 1)] << 8) |
		   s->b[c1 & (MSNI_SCRATCH - 1)];
	off += 2 + cs; /* cipher suites */
	if (off + 1 > n)
		return 0;
	__u32 po = off;
	asm volatile("" : "+r"(po));
	off += 1 + s->b[po & (MSNI_SCRATCH - 1)]; /* compression methods */
	if (off + 2 > n)
		return 0;
	__u32 e0 = off, e1 = off + 1;
	asm volatile("" : "+r"(e0), "+r"(e1));
	__u32 extlen = ((__u32)s->b[e0 & (MSNI_SCRATCH - 1)] << 8) |
		       s->b[e1 & (MSNI_SCRATCH - 1)];
	off += 2;

	struct msni_ctx sc = {};
	sc.s = s;
	sc.n = n;
	sc.off = off;
	sc.end = off + extlen;
	if (sc.end > n)
		sc.end = n;
	bpf_loop(32, msni_ext_one, &sc, 0);
	if (sc.sni_len == 0 || sc.sni_len > DNS_NAME_MAX)
		return 0;
	bpf_loop(DNS_NAME_MAX, msni_name_byte, &sc, 0);
	if (sc.m == 0 || sc.m != sc.sni_len)
		return 0;
	__builtin_memset(&s->qk, 0, sizeof(s->qk));
	bpf_loop(128, msni_rev_byte, &sc, 0);
	s->qk.prefixlen = (sc.m + 1) * 8;
	__u8 *dv = bpf_map_lookup_elem(&sni_denied_names, &s->qk);
	return dv && *dv == 2;
}

/* msni_emit: one net.connect event for a matched ClientHello. Written by hand
 * rather than through emit(): the current-task helpers emit() uses are not
 * available to (or meaningful in) a cgroup_skb program. */
static __always_inline void msni_emit(__u8 would_deny, __u8 family, const __u8 *addr, __u16 port)
{
	struct event *e = bpf_ringbuf_reserve(&events, sizeof(*e), 0);
	if (!e) {
		__u32 dz = 0;
		__u64 *dc = bpf_map_lookup_elem(&ev_dropped, &dz);
		if (dc)
			__sync_fetch_and_add(dc, 1);
		return;
	}
	__builtin_memset(e, 0, sizeof(*e));
	e->kind = EV_CONNECT;
	e->would_deny = would_deny;
	e->dfamily = family;
	e->dport = port;
	__builtin_memcpy(e->daddr, addr, 16);
	__builtin_memcpy(e->path, "(sni)", 6);
	__builtin_memcpy(e->comm, "(machine)", 10);
	bpf_ringbuf_submit(e, 0);
}

SEC("cgroup_skb/egress")
int core_machine_sni(struct __sk_buff *skb)
{
	/* cgroup_skb sees the packet from the network header (no L2 header). */
	__u8 vb;
	if (bpf_skb_load_bytes(skb, 0, &vb, 1) < 0)
		return 1;
	__u8 ipver = vb >> 4;
	__u32 l4off;
	__u8 family, proto;
	__u8 daddr[16] = {};
	if (ipver == 4) {
		if (bpf_skb_load_bytes(skb, 9, &proto, 1) < 0 || proto != IPPROTO_TCP)
			return 1;
		l4off = (__u32)(vb & 0x0f) * 4;
		if (l4off < 20)
			return 1;
		family = AF_INET;
		if (bpf_skb_load_bytes(skb, 16, daddr, 4) < 0)
			return 1;
	} else if (ipver == 6) {
		if (bpf_skb_load_bytes(skb, 6, &proto, 1) < 0 || proto != IPPROTO_TCP)
			return 1; /* an extension header chain is not walked: passes */
		l4off = 40;
		family = AF_INET6;
		if (bpf_skb_load_bytes(skb, 24, daddr, 16) < 0)
			return 1;
	} else {
		return 1;
	}
	__u16 dport_be;
	__u8 doff;
	if (bpf_skb_load_bytes(skb, l4off + 2, &dport_be, 2) < 0 ||
	    bpf_skb_load_bytes(skb, l4off + 12, &doff, 1) < 0)
		return 1;
	__u32 off = l4off + (__u32)(doff >> 4) * 4; /* start of the TCP payload */

	/* Cheap magic check on the stack before touching the work area: TLS
	 * handshake record (0x16), major version 3, handshake type ClientHello.
	 * Every other TCP segment on the box leaves here. */
	__u8 h6[6];
	if (bpf_skb_load_bytes(skb, off, h6, sizeof(h6)) < 0)
		return 1;
	if (h6[0] != 0x16 || h6[1] != 0x03 || h6[5] != 0x01)
		return 1;

	__u32 z = 0;
	__u8 *mp = bpf_map_lookup_elem(&enforcement_mode, &z);
	__u8 observe = mp && *mp == 1;

	struct msni_scratch *s = bpf_map_lookup_elem(&msni_scratch_buf, &z);
	if (!s)
		return 1;
	/* Re-entry on this CPU while another transmit is mid-parse. The area
	 * cannot be shared, and passing an unjudged ClientHello would be a hole,
	 * so in enforce posture this segment is DROPPED: TCP retransmits it and
	 * the retransmission is judged. (Observe never drops.) */
	if (__sync_lock_test_and_set(&s->busy, 1))
		return observe ? 1 : 0;

	int verdict = 1;
	__u32 len = skb->len;
	if (len > off) {
		__u32 n = len - off;
		if (n > MSNI_SCRATCH)
			n = MSNI_SCRATCH;
		if (n >= 47) {
			/* (n-1)&mask+1 is the identity on 1..2048; it is there so the
			 * verifier sees a size that is never zero and never past the
			 * buffer, whatever the compiler did with the checks above. */
			__u32 sz = n - 1;
			asm volatile("" : "+r"(sz));
			sz &= (MSNI_SCRATCH - 1);
			sz += 1;
			n = sz;
		} else {
			n = 0;
		}
		if (n != 0 &&
		    bpf_skb_load_bytes(skb, off, s->b, n) == 0 &&
		    msni_name_denied(s, n)) {
			msni_emit(observe, family, daddr, bpf_ntohs(dport_be));
			verdict = observe ? 1 : 0;
		}
	}
	s->busy = 0;
	return verdict;
}
