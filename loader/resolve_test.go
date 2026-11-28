package loader

import (
	"fmt"
	"net"
	"strings"
	"testing"

	"github.com/interposed/engine/enforcer"
	"github.com/interposed/engine/policy"
)

// staticResolver answers from a fixed table so the planner never touches DNS.
func staticResolver(table map[string][]string) HostResolver {
	return func(host string) ([]net.IP, error) {
		ips, ok := table[host]
		if !ok {
			return nil, fmt.Errorf("no such host %q", host)
		}
		out := make([]net.IP, 0, len(ips))
		for _, s := range ips {
			out = append(out, net.ParseIP(s))
		}
		return out, nil
	}
}

// TestPlanHostEgressPortMakesExactPortlessMakesRoute pins the port split: a host
// rule with a port becomes an exact egress_verdict entry, one without a port
// becomes a port-agnostic host-route (the exact map is keyed on a real port and
// cannot mean "any port").
func TestPlanHostEgressPortMakesExactPortlessMakesRoute(t *testing.T) {
	resolve := staticResolver(map[string][]string{
		"api.example.com": {"203.0.113.10"},
		"cdn.example.com": {"203.0.113.20"},
	})
	rules := []policy.EgressRule{
		{Action: policy.Allow, Host: "api.example.com", Port: 443},
		{Action: policy.Allow, Host: "cdn.example.com"}, // any port
	}
	actions, unresolvable, failed := planHostEgress(rules, resolve)
	if len(unresolvable) != 0 || len(failed) != 0 {
		t.Fatalf("unresolvable=%v failed=%v, want none", unresolvable, failed)
	}
	byIP := map[string]hostAction{}
	for _, a := range actions {
		byIP[a.ip.String()] = a
	}
	if a := byIP["203.0.113.10"]; a.route || a.port != 443 {
		t.Errorf("api rule = %+v, want exact entry on port 443", a)
	}
	if a := byIP["203.0.113.20"]; !a.route {
		t.Errorf("cdn rule = %+v, want host-route (any port)", a)
	}
}

// TestPlanHostEgressDenyOrderedAfterAllow pins deny-first for a collision: when
// an allowed and a denied host resolve to the SAME exact ip:port, the deny must
// be programmed last so it wins the single-valued egress_verdict slot.
func TestPlanHostEgressDenyOrderedAfterAllow(t *testing.T) {
	resolve := staticResolver(map[string][]string{
		"good.example.com": {"198.51.100.5"},
		"evil.example.com": {"198.51.100.5"}, // same shared-CDN address
	})
	rules := []policy.EgressRule{
		{Action: policy.Deny, Host: "evil.example.com", Port: 443},
		{Action: policy.Allow, Host: "good.example.com", Port: 443},
	}
	actions, _, _ := planHostEgress(rules, resolve)
	if len(actions) != 2 {
		t.Fatalf("got %d actions, want 2", len(actions))
	}
	// Allow first, deny last: programming in order leaves the deny in the slot.
	if actions[0].verdict != 1 || actions[1].verdict != 2 {
		t.Errorf("order = [%d,%d], want allow(1) then deny(2) so the deny wins the collision", actions[0].verdict, actions[1].verdict)
	}
}

// TestPlanHostEgressWildcardUnresolvable pins that a wildcard host is reported,
// not dropped and not sent to a resolver: a resolver cannot enumerate it, and
// only in-kernel DNS observation can contain it.
func TestPlanHostEgressWildcardUnresolvable(t *testing.T) {
	called := false
	resolve := func(host string) ([]net.IP, error) {
		called = true
		return []net.IP{net.ParseIP("203.0.113.1")}, nil
	}
	rules := []policy.EgressRule{{Action: policy.Allow, Host: "*.example.com", Port: 443}}
	actions, unresolvable, failed := planHostEgress(rules, resolve)
	if called {
		t.Error("resolver was called for a wildcard; it must not be")
	}
	if len(actions) != 0 || len(failed) != 0 {
		t.Errorf("actions=%v failed=%v, want none", actions, failed)
	}
	if len(unresolvable) != 1 || unresolvable[0].Host != "*.example.com" {
		t.Errorf("unresolvable=%v, want the one wildcard", unresolvable)
	}
}

// TestPlanHostEgressResolveFailureReported pins that a host which fails to
// resolve (or resolves to nothing) is surfaced in failed, so the caller can
// fail closed rather than silently permit it.
func TestPlanHostEgressResolveFailureReported(t *testing.T) {
	resolve := staticResolver(map[string][]string{}) // every lookup misses
	rules := []policy.EgressRule{{Action: policy.Allow, Host: "gone.example.com", Port: 443}}
	actions, _, failed := planHostEgress(rules, resolve)
	if len(actions) != 0 {
		t.Errorf("actions=%v, want none", actions)
	}
	if len(failed) != 1 || failed[0].Host != "gone.example.com" {
		t.Errorf("failed=%v, want the one host", failed)
	}
}

// TestPlanHostEgressMultipleAddresses pins that every address a host resolves to
// is programmed (A and AAAA, round-robin pools), not just the first.
func TestPlanHostEgressMultipleAddresses(t *testing.T) {
	resolve := staticResolver(map[string][]string{
		"multi.example.com": {"203.0.113.30", "203.0.113.31", "2001:db8::1"},
	})
	rules := []policy.EgressRule{{Action: policy.Allow, Host: "multi.example.com", Port: 443}}
	actions, _, _ := planHostEgress(rules, resolve)
	if len(actions) != 3 {
		t.Fatalf("got %d actions, want 3 (all resolved addresses)", len(actions))
	}
}

// TestHostRouteMaskWidth pins a /32 for v4 and /128 for v6 so a host-route
// matches exactly the resolved address and nothing wider.
func TestHostRouteMaskWidth(t *testing.T) {
	n4 := hostRoute(net.ParseIP("203.0.113.9"))
	if ones, bits := n4.Mask.Size(); ones != 32 || bits != 32 {
		t.Errorf("v4 host-route = /%d (bits %d), want /32", ones, bits)
	}
	n6 := hostRoute(net.ParseIP("2001:db8::1"))
	if ones, bits := n6.Mask.Size(); ones != 128 || bits != 128 {
		t.Errorf("v6 host-route = /%d (bits %d), want /128", ones, bits)
	}
}

// TestDNSNameKeyExactVsWildcard pins the LPM encoding the kernel matcher
// depends on: reversed lowercase bytes; an exact name includes the zero
// terminator in its prefix (full-name match only), a wildcard ends at the
// boundary dot (suffix match, never the apex).
func TestDNSNameKeyExactVsWildcard(t *testing.T) {
	bits, data, err := dnsNameKeyBytes("Example.COM")
	if err != nil {
		t.Fatal(err)
	}
	if want := "moc.elpmaxe"; string(data[:len(want)]) != want {
		t.Errorf("exact data = %q, want %q (reversed, lowercased)", data[:len(want)], want)
	}
	if bits != uint32(len("example.com")+1)*8 {
		t.Errorf("exact bits = %d, want %d (terminator included)", bits, (len("example.com")+1)*8)
	}
	wbits, wdata, err := dnsNameKeyBytes("*.example.com")
	if err != nil {
		t.Fatal(err)
	}
	if want := "moc.elpmaxe."; string(wdata[:len(want)]) != want {
		t.Errorf("wildcard data = %q, want %q (boundary dot kept)", wdata[:len(want)], want)
	}
	if wbits != uint32(len(".example.com"))*8 {
		t.Errorf("wildcard bits = %d, want %d (no terminator)", wbits, len(".example.com")*8)
	}
	// The wildcard prefix must be a strict prefix of a subdomain's query key
	// and NOT of the apex's: that is the whole wildcard semantics in one check.
	_, sub, _ := dnsNameKeyBytes("a.example.com") // query form = exact form
	if string(sub[:12]) != "moc.elpmaxe." {
		t.Errorf("subdomain key %q does not extend the wildcard prefix", sub[:12])
	}
	_, apex, _ := dnsNameKeyBytes("example.com")
	if apex[11] != 0 {
		t.Errorf("apex key byte 11 = %q, want the terminator (so the wildcard's dot cannot match)", apex[11])
	}
}

// TestDNSNameKeyRejectsBadPatterns pins that malformed patterns are refused
// rather than silently encoded into something that matches the wrong names.
func TestDNSNameKeyRejectsBadPatterns(t *testing.T) {
	for _, bad := range []string{"", ".", "*.", "a*b.com", "a/b.com", "*.ex*.com"} {
		if _, _, err := dnsNameKeyBytes(bad); err == nil {
			t.Errorf("pattern %q: want an error, got nil", bad)
		}
	}
	long := strings.Repeat("a", 121)
	if _, _, err := dnsNameKeyBytes(long); err == nil {
		t.Error("over-long name: want an error, got nil")
	}
}

// TestFilePathKeysExactAndSubtree pins the dual-entry encoding the kernel
// matcher depends on: an exact entry with the terminator inside the prefix
// (so /a/bc never matches /a/b) and a subtree entry with the trailing slash,
// both at the same prefix length; "/" is the single whole-tree entry.
func TestFilePathKeysExactAndSubtree(t *testing.T) {
	entries, err := filePathKeys("/work/")
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 2 {
		t.Fatalf("got %d entries, want 2 (exact + subtree)", len(entries))
	}
	exact, sub := entries[0], entries[1]
	if string(exact.data[:5]) != "/work" || exact.data[5] != 0 {
		t.Errorf("exact entry = %q, want /work with terminator", exact.data[:6])
	}
	if string(sub.data[:6]) != "/work/" {
		t.Errorf("subtree entry = %q, want /work/", sub.data[:6])
	}
	if exact.bits != 6*8 || sub.bits != 6*8 {
		t.Errorf("bits = %d/%d, want %d both", exact.bits, sub.bits, 6*8)
	}
	root, err := filePathKeys("/")
	if err != nil {
		t.Fatal(err)
	}
	if len(root) != 1 || root[0].bits != 8 || root[0].data[0] != '/' {
		t.Errorf("root = %+v, want the single whole-tree entry", root)
	}
	if _, err := filePathKeys("relative/path"); err == nil {
		t.Error("relative path: want an error, got nil")
	}
}

// TestPreauthTargetsEncoding pins the kernel key encodings for scoped
// approvals: file kinds carry the inode identity resolved at approval time, a
// v4 connect target carries both its v6-space form and its NAT64 twin, a bare
// IP means any port, and a DNS name is refused (names belong to the DNS
// observer, not preauth).
func TestPreauthTargetsEncoding(t *testing.T) {
	stat := func(path string) (enforcer.FileID, error) {
		if path == "/bin/tool" {
			return enforcer.FileID{Dev: 0x11, Ino: 0x2233}, nil
		}
		return enforcer.FileID{}, nil
	}

	ts, err := preauthTargets(enforcer.PreAuth{Kind: enforcer.KindExec, Target: "/bin/tool"}, stat)
	// exec + the open approval it carries for the same inode
	if err != nil || len(ts) != 2 {
		t.Fatalf("exec: %v / %d targets", err, len(ts))
	}
	if ts[0].kind != uint16(enforcer.KindExec) || ts[0].port != 0 {
		t.Errorf("exec target = %+v, want kind=exec port=0", ts[0])
	}
	if ts[0].tgt[0] != 0x11 || ts[0].tgt[8] != 0x33 || ts[0].tgt[9] != 0x22 {
		t.Errorf("exec tgt bytes = %v, want LE dev+ino", ts[0].tgt)
	}
	if _, err := preauthTargets(enforcer.PreAuth{Kind: enforcer.KindExec, Target: "/gone"}, stat); err == nil {
		t.Error("exec of an identity-less path: want an error")
	}

	ts, err = preauthTargets(enforcer.PreAuth{Kind: enforcer.KindConnect, Target: "203.0.113.9:443"}, stat)
	if err != nil || len(ts) != 2 {
		t.Fatalf("v4 connect: %v / %d targets (want v6-space + NAT64)", err, len(ts))
	}
	if ts[0].port != 443 || ts[0].tgt[10] != 0xff || ts[0].tgt[11] != 0xff || ts[0].tgt[12] != 203 {
		t.Errorf("v4 target = %+v, want ::ffff:203.0.113.9 port 443", ts[0])
	}
	if ts[1].tgt[1] != 0x64 || ts[1].tgt[2] != 0xff || ts[1].tgt[3] != 0x9b || ts[1].tgt[12] != 203 {
		t.Errorf("NAT64 twin = %+v, want 64:ff9b::203.0.113.9", ts[1])
	}

	ts, err = preauthTargets(enforcer.PreAuth{Kind: enforcer.KindConnect, Target: "2001:db8::1"}, stat)
	if err != nil || len(ts) != 1 || ts[0].port != 0 {
		t.Fatalf("bare v6: %v / %+v, want one any-port target", err, ts)
	}

	if _, err := preauthTargets(enforcer.PreAuth{Kind: enforcer.KindConnect, Target: "evil.example.com:443"}, stat); err == nil {
		t.Error("connect preauth of a DNS name: want an error")
	}
	if _, err := preauthTargets(enforcer.PreAuth{Kind: enforcer.KindSignal, Target: "x"}, stat); err == nil {
		t.Error("unenforceable kind: want an error")
	}
}

// TestPlanHostEgressQuarantineRankedBetweenAllowAndDeny pins verdict 3 and its
// place in the programming order: when an allowed, a quarantined, and a denied
// host all resolve to the SAME address, the writes land allow, then
// quarantine, then deny, so the single-valued slot ends up holding the
// strongest verdict.
func TestPlanHostEgressQuarantineRankedBetweenAllowAndDeny(t *testing.T) {
	resolve := staticResolver(map[string][]string{
		"good.example.com": {"198.51.100.7"},
		"held.example.com": {"198.51.100.7"},
		"evil.example.com": {"198.51.100.7"}, // same shared-CDN address
	})
	rules := []policy.EgressRule{
		{Action: policy.Quarantine, Host: "held.example.com", Port: 443},
		{Action: policy.Deny, Host: "evil.example.com", Port: 443},
		{Action: policy.Allow, Host: "good.example.com", Port: 443},
	}
	actions, unresolvable, failed := planHostEgress(rules, resolve)
	if len(unresolvable) != 0 || len(failed) != 0 {
		t.Fatalf("unresolvable=%v failed=%v, want none", unresolvable, failed)
	}
	if len(actions) != 3 {
		t.Fatalf("got %d actions, want 3", len(actions))
	}
	got := []uint8{actions[0].verdict, actions[1].verdict, actions[2].verdict}
	if got[0] != 1 || got[1] != 3 || got[2] != 2 {
		t.Errorf("order = %v, want allow(1), quarantine(3), deny(2)", got)
	}
}
