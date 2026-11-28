// Package loader's host-egress resolution. This file is platform-independent so
// the planning logic (which address becomes which map entry, deny-first,
// wildcard handling) is unit-tested on the development machine; the actual map
// writes live in loader_linux.go behind ResolveAndProgram.
//
// A policy host rule names a DNS name rather than a literal IP, so Program defers
// it: the kernel maps key on addresses, not names. This is the userspace
// resolve-at-load path that turns those names into addresses. It is point-in-
// time: a platform build adds TTL-aware refresh and in-kernel DNS-response
// containment, which is also the only way to enforce a wildcard host (see
// planHostEgress), so a wildcard is reported here, never silently dropped.
package loader

import (
	"context"
	"encoding/binary"
	"fmt"
	"net"
	gopath "path"
	"strconv"
	"strings"
	"time"

	"github.com/interposed/engine/enforcer"
	"github.com/interposed/engine/policy"
)

// HostResolver resolves a DNS name to its current address set. The default uses
// the host's stub resolver; tests inject a static map so they never touch the
// network.
type HostResolver func(host string) ([]net.IP, error)

// DefaultHostResolver resolves via the system stub resolver with a short timeout
// so a slow or dead DNS server cannot hang policy programming.
func DefaultHostResolver(host string) ([]net.IP, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	return net.DefaultResolver.LookupIP(ctx, "ip", host)
}

// hostAction is one resolved rule to program. A rule naming a port becomes an
// exact ip:port entry in egress_verdict; a rule naming any port (port 0) becomes
// a host-route (/32 or /128) in the CIDR trie, because egress_verdict is keyed
// on an exact port and so cannot express "this address on any port".
type hostAction struct {
	ip      net.IP
	port    uint16
	verdict uint8 // 1 allow, 2 deny
	route   bool  // true: host-route CIDR (any port); false: exact ip:port
}

// planHostEgress resolves deferred host rules into concrete programming actions.
//
// Deny actions are ordered after allow actions so a deny overwrites a colliding
// allow in the single-valued egress_verdict map, mirroring the kernel floor and
// policy.DecideEgress: a deny can never be shadowed by an allow. (Host-route
// denies and allows land in separate tries that the kernel already consults
// deny-first, so the ordering only has to settle exact-key collisions.)
//
// A wildcard host ("*.example.com") cannot be enumerated by a resolver, so it is
// returned in unresolvable rather than silently dropped: only in-kernel DNS-
// response observation can contain a wildcard. A host that fails to resolve (or
// resolves to nothing) is returned in failed. The caller decides whether an
// unenforceable host rule is fatal for its posture; the planner does not guess.
func planHostEgress(deferred []policy.EgressRule, resolve HostResolver) (actions []hostAction, unresolvable, failed []policy.EgressRule) {
	var allow, quar, deny []hostAction
	for _, r := range deferred {
		if strings.HasPrefix(r.Host, "*.") {
			unresolvable = append(unresolvable, r)
			continue
		}
		ips, err := resolve(r.Host)
		if err != nil || len(ips) == 0 {
			failed = append(failed, r)
			continue
		}
		verdict := uint8(1)
		switch r.Action {
		case policy.Deny:
			verdict = 2
		case policy.Quarantine:
			verdict = 3 // held: denied unless a scoped preauth grant opens it
		}
		for _, ip := range ips {
			a := hostAction{ip: ip, port: uint16(r.Port), verdict: verdict, route: r.Port == 0}
			switch verdict {
			case 2:
				deny = append(deny, a)
			case 3:
				quar = append(quar, a)
			default:
				allow = append(allow, a)
			}
		}
	}
	// Rank order: allows first, quarantines over them, denies last, so on an
	// address collision the strongest verdict is the one that lands.
	return append(append(allow, quar...), deny...), unresolvable, failed
}

// hostRoute makes a single-address IPNet (/32 for v4, /128 for v6) so a resolved
// host with no port becomes a port-agnostic rule in the CIDR trie.
func hostRoute(ip net.IP) *net.IPNet {
	if v4 := ip.To4(); v4 != nil {
		return &net.IPNet{IP: v4, Mask: net.CIDRMask(32, 32)}
	}
	if v6 := ip.To16(); v6 != nil {
		return &net.IPNet{IP: v6, Mask: net.CIDRMask(128, 128)}
	}
	return nil
}

// ---- DNS name patterns (in-kernel observer, A2b-2) --------------------------

// dnsNameMax mirrors DNS_NAME_MAX in net.bpf.c: the longest queried name the
// in-kernel observer extracts and matches. Longer names are never learned.
const dnsNameMax = 120

// dnsNameKeyBytes encodes host as a dns_allowed_names LPM entry, mirroring the
// kernel's matcher exactly: the name lowercased and byte-reversed, so a
// reversed prefix is a name suffix.
//
//	exact "example.com"      -> "moc.elpmaxe\0" (terminator inside the prefix:
//	                            matches the full name and nothing more)
//	wildcard "*.example.com" -> "moc.elpmaxe."  (boundary dot, no terminator:
//	                            one-or-more leading labels, never the apex,
//	                            mirroring policy hostMatch)
//
// bits is the LPM prefix length in bits. The data array is sized to the kernel
// key (dnsNameMax + 8).
func dnsNameKeyBytes(host string) (bits uint32, data [dnsNameMax + 8]byte, err error) {
	h := strings.ToLower(strings.TrimSuffix(host, "."))
	wild := strings.HasPrefix(h, "*.")
	if wild {
		h = h[1:] // keep the boundary dot: ".example.com"
	}
	if h == "" || h == "." {
		return 0, data, fmt.Errorf("loader: empty dns name pattern %q", host)
	}
	if strings.ContainsAny(h, "*/ ") {
		return 0, data, fmt.Errorf("loader: bad dns name pattern %q (\"*\" only as a leading \"*.\")", host)
	}
	if len(h) > dnsNameMax {
		return 0, data, fmt.Errorf("loader: dns name pattern %q longer than %d (the in-kernel matcher's cap)", host, dnsNameMax)
	}
	for i := 0; i < len(h); i++ {
		data[i] = h[len(h)-1-i]
	}
	if wild {
		return uint32(len(h)) * 8, data, nil
	}
	// Exact: include the (already zero) terminator byte in the prefix.
	return uint32(len(h)+1) * 8, data, nil
}

// ---- file path rules (B) ----------------------------------------------------

// filePathEntry is one encoded file_paths LPM entry (prefix length in bits +
// the path bytes, mirroring struct file_path_key in file.bpf.c).
type filePathEntry struct {
	bits uint32
	data [256]byte
}

// filePathKeys encodes a file-rule path as its LPM entries, mirroring the
// kernel's matcher: a rule /a/b becomes TWO entries - exact "/a/b\x00" (the
// terminator inside the prefix, so /a/bc never matches) and subtree "/a/b/"
// (everything beneath). The kernel queries with the resolved path including
// its terminator, and the longest prefix wins, so deny /work/.git/ composes
// inside allow /work/. The root "/" is a single subtree entry covering
// everything.
func filePathKeys(path string) ([]filePathEntry, error) {
	p := gopath.Clean(path)
	if !strings.HasPrefix(p, "/") {
		return nil, fmt.Errorf("loader: file rule path %q is not absolute", path)
	}
	if p == "/" {
		var e filePathEntry
		e.data[0] = '/'
		e.bits = 8
		return []filePathEntry{e}, nil
	}
	if len(p) > 254 {
		return nil, fmt.Errorf("loader: file rule path %q longer than 254", path)
	}
	var exact, sub filePathEntry
	copy(exact.data[:], p)
	exact.bits = uint32(len(p)+1) * 8 // the zero terminator is part of the prefix
	copy(sub.data[:], p)
	sub.data[len(p)] = '/'
	sub.bits = uint32(len(p)+1) * 8
	return []filePathEntry{exact, sub}, nil
}

// ---- scoped approvals (preauth) ----------------------------------------------

// preauthTarget is one encoded kernel preauth entry (mirrors struct
// preauth_key in common.bpf.h minus the tgid, which the caller adds).
type preauthTarget struct {
	kind uint16
	port uint16
	tgt  [16]byte
}

// Kernel event kinds (enum event_kind in common.bpf.h). The portable
// enforcer.EventKind numbers agree with the wire for every kind except the last
// two, which are swapped (the wire has EV_BPF = 9, EV_FDPASS = 10), so a kind
// is always translated before it is written into a kernel key.
const (
	wireFileOpen     uint16 = 2
	wirePtrace       uint16 = 7
	wireSocketCreate uint16 = 8
	wireBPF          uint16 = 9
	wireFDPass       uint16 = 10
)

// wireKind translates a portable event kind to the kernel's number.
func wireKind(k enforcer.EventKind) uint16 {
	switch k {
	case enforcer.KindFDPass:
		return wireFDPass
	case enforcer.KindBPF:
		return wireBPF
	}
	return uint16(k)
}

// preauthIsTree reports whether a kind's approval is scoped to a watch TREE
// rather than to one pid and one target: socket-create, ptrace and fd-pass have
// no target an approver could name ahead of time, and each attempt comes from a
// fresh child, so the approval covers the whole watched tree for its lifetime.
func preauthIsTree(k enforcer.EventKind) bool {
	return k == enforcer.KindSocketCreate || k == enforcer.KindPtrace || k == enforcer.KindFDPass
}

// preauthWireIsTree is preauthIsTree for a kind already in wire form.
func preauthWireIsTree(kind uint16) bool {
	return kind == wireSocketCreate || kind == wirePtrace || kind == wireFDPass
}

// preauthTargets encodes a PreAuth's kind-specific target:
//
//   - exec / file-open / file-write / file-delete: the target path's inode
//     identity (dev+ino, the bytes of struct file_id) - resolved NOW, so an
//     approval names the binary or file as it exists at approval time, and a
//     later swap at the same path is not covered. An EXEC approval yields a
//     second entry, a file-open approval for the same inode: the process that
//     may run the binary may open and read it (which matters when the inode is
//     read-sealed). It does not yield a write approval;
//   - connect: "ip:port" or a bare "ip" (any port), as the v6-space address
//     the egress maps use - a v4 address also gets its NAT64-form twin;
//   - socket-create / ptrace / fd-pass: no target at all (Target is ignored).
//     The entry is scoped to a watch tree; the caller puts the tree id where
//     the other kinds carry a tgid.
//
// Expiry is the caller's (the loader turns ExpiresAt into a kernel monotonic
// deadline); this is pure encoding, unit-tested cross-platform.
func preauthTargets(p enforcer.PreAuth, stat func(string) (enforcer.FileID, error)) ([]preauthTarget, error) {
	switch p.Kind {
	case enforcer.KindSocketCreate, enforcer.KindPtrace, enforcer.KindFDPass:
		return []preauthTarget{{kind: wireKind(p.Kind)}}, nil
	case enforcer.KindExec, enforcer.KindFileOpen, enforcer.KindFileWrite, enforcer.KindFileDelete:
		id, err := stat(p.Target)
		if err != nil {
			return nil, fmt.Errorf("loader: preauth target %q: %w", p.Target, err)
		}
		if id.Zero() {
			return nil, fmt.Errorf("loader: preauth target %q has no stable identity (missing or unlinked)", p.Target)
		}
		var t preauthTarget
		t.kind = wireKind(p.Kind)
		binary.LittleEndian.PutUint64(t.tgt[0:8], id.Dev)
		binary.LittleEndian.PutUint64(t.tgt[8:16], id.Ino)
		out := []preauthTarget{t}
		if p.Kind == enforcer.KindExec {
			o := t
			o.kind = wireFileOpen
			out = append(out, o)
		}
		return out, nil
	case enforcer.KindConnect:
		host, port := p.Target, 0
		if h, ps, err := net.SplitHostPort(p.Target); err == nil {
			pn, perr := strconv.Atoi(ps)
			if perr != nil || pn < 0 || pn > 65535 {
				return nil, fmt.Errorf("loader: preauth target %q: bad port", p.Target)
			}
			host, port = h, pn
		}
		ip := net.ParseIP(host)
		if ip == nil {
			return nil, fmt.Errorf("loader: preauth connect target %q is not an IP (a name belongs in the DNS observer's allow set)", p.Target)
		}
		if v4 := ip.To4(); v4 != nil {
			var a, b preauthTarget
			a.kind, a.port = uint16(enforcer.KindConnect), uint16(port)
			a.tgt[10], a.tgt[11] = 0xff, 0xff // v6-space ::ffff:a.b.c.d
			copy(a.tgt[12:16], v4)
			b.kind, b.port = uint16(enforcer.KindConnect), uint16(port)
			b.tgt[1], b.tgt[2], b.tgt[3] = 0x64, 0xff, 0x9b // NAT64 64:ff9b::
			copy(b.tgt[12:16], v4)
			return []preauthTarget{a, b}, nil
		}
		v6 := ip.To16()
		if v6 == nil {
			return nil, fmt.Errorf("loader: preauth connect target %q: bad address", p.Target)
		}
		var t preauthTarget
		t.kind, t.port = uint16(enforcer.KindConnect), uint16(port)
		copy(t.tgt[:], v6)
		return []preauthTarget{t}, nil
	default:
		return nil, fmt.Errorf("loader: preauth kind %v is not kernel-enforceable", p.Kind)
	}
}
