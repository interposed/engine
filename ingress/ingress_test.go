package ingress

import (
	"net/netip"
	"testing"
)

func a(s string) netip.Addr { return netip.MustParseAddr(s) }

var profile = []Rule{
	{Action: Allow, Port: 443, Proto: "tcp", From: FromAny, To: "unit:payments-api.service"},
	{Action: Allow, Port: 5432, From: FromPrivate, To: "unit:postgresql.service"},
	{Action: Allow, Port: 9100, From: "10.4.0.0/16"},
	{Action: Deny, Port: 22, From: FromPublic},
	{Action: Allow, Port: 22},
}

func TestIngressDenyRanksOverAllow(t *testing.T) {
	// Port 22 has an allow for everyone and a deny for public sources. The
	// deny must win whichever order they are written in.
	v := Decide(profile, 22, a("203.0.113.7"), "ssh.service")
	if !v.Matched || v.Allow {
		t.Fatalf("public source on 22: %+v, want a deny", v)
	}
	if v := Decide(profile, 22, a("10.0.0.5"), "ssh.service"); !v.Covered() {
		t.Fatalf("private source on 22 is allowed by the open rule: %+v", v)
	}
	flipped := []Rule{profile[4], profile[3]}
	if v := Decide(flipped, 22, a("203.0.113.7"), "ssh.service"); v.Allow {
		t.Fatal("deny must win even when the allow is listed first")
	}
}

func TestIngressRuleMatchesPortSourceAndWorkload(t *testing.T) {
	cases := []struct {
		port int
		peer string
		unit string
		want bool
		why  string
	}{
		{443, "198.51.100.9", "payments-api.service", true, "any source, right unit"},
		{443, "198.51.100.9", "other.service", false, "the rule names a different unit"},
		{443, "198.51.100.9", "", false, "an unknown workload is not covered by a unit rule"},
		{5432, "10.1.2.3", "postgresql.service", true, "private source"},
		{5432, "198.51.100.9", "postgresql.service", false, "public source on a private-only port"},
		{9100, "10.4.9.9", "node-exporter.service", true, "inside the CIDR"},
		{9100, "10.5.0.1", "node-exporter.service", false, "outside the CIDR"},
		{8080, "10.4.9.9", "x.service", false, "no rule names the port"},
	}
	for _, c := range cases {
		if got := Decide(profile, c.port, a(c.peer), c.unit).Covered(); got != c.want {
			t.Errorf("%s: port %d from %s to %q covered=%v, want %v", c.why, c.port, c.peer, c.unit, got, c.want)
		}
	}
}

func TestIngressNoRuleMeansNotMatched(t *testing.T) {
	if v := Decide(nil, 80, a("10.0.0.1"), "x.service"); v.Matched || v.Covered() {
		t.Fatalf("with no rules nothing is matched, so the default decides: %+v", v)
	}
}

func TestIngressMappedPeerIsItsIPv4Address(t *testing.T) {
	if !Decide(profile, 9100, a("::ffff:10.4.0.7"), "x").Covered() {
		t.Fatal("a v6-mapped v4 peer must match a v4 range")
	}
	if Class(a("::ffff:127.0.0.1")) != FromLoopback {
		t.Fatal("a mapped loopback address is loopback")
	}
}

func TestClassOfSource(t *testing.T) {
	for addr, want := range map[string]string{
		"127.0.0.1": FromLoopback, "::1": FromLoopback,
		"169.254.1.1": FromLinkLocal, "fe80::1": FromLinkLocal,
		"10.0.0.1": FromPrivate, "192.168.1.1": FromPrivate, "100.64.0.9": FromPrivate, "fd00::1": FromPrivate,
		"8.8.8.8": FromPublic, "2001:db8::1": FromPublic,
	} {
		if got := Class(a(addr)); got != want {
			t.Errorf("Class(%s) = %s, want %s", addr, got, want)
		}
	}
}

func TestDecideClassNeedsEverySampledPeerCovered(t *testing.T) {
	rules := []Rule{{Action: Allow, Port: 9100, From: "10.4.0.0/16"}}
	in := []netip.Addr{a("10.4.0.1"), a("10.4.200.9")}
	if !DecideClass(rules, 9100, FromPrivate, in, "x").Covered() {
		t.Fatal("every peer is inside the range")
	}
	mixed := append(in, a("10.9.0.1"))
	if DecideClass(rules, 9100, FromPrivate, mixed, "x").Covered() {
		t.Fatal("one peer outside the range means the group is not covered")
	}
	// With no sample a CIDR rule cannot be shown to cover; a class rule can.
	if DecideClass(rules, 9100, FromPrivate, nil, "x").Covered() {
		t.Fatal("a CIDR rule must not cover a group with no known peers")
	}
	byClass := []Rule{{Action: Allow, Port: 9100, From: FromPrivate}}
	if !DecideClass(byClass, 9100, FromPrivate, nil, "x").Covered() {
		t.Fatal("a class rule covers the class with no sample")
	}
}

func TestDecideClassDenyOnAnyPeerWins(t *testing.T) {
	rules := []Rule{{Action: Allow, Port: 80}, {Action: Deny, Port: 80, From: "203.0.113.0/24"}}
	v := DecideClass(rules, 80, FromPublic, []netip.Addr{a("198.51.100.1"), a("203.0.113.5")}, "x")
	if !v.Matched || v.Allow {
		t.Fatalf("one denied peer makes the group denied: %+v", v)
	}
}

func TestPortCoveredIgnoresTheSource(t *testing.T) {
	if !PortCovered(profile, 5432, "postgresql.service") {
		t.Fatal("a listener on a port the profile allows from somewhere is inside the profile")
	}
	if PortCovered(profile, 5432, "rogue.service") {
		t.Fatal("the same port held by another workload is not")
	}
	if PortCovered([]Rule{{Action: Deny, Port: 23}}, 23, "x") {
		t.Fatal("a deny does not put a listener inside the profile")
	}
}

func TestCoveringNeverDerivesARangeFromPublicPeers(t *testing.T) {
	if _, err := Covering(FromPublic, []netip.Addr{a("8.8.8.8")}); err == nil {
		t.Fatal("public peers must never become a range")
	}
	got, _ := Covering(FromPrivate, []netip.Addr{a("10.4.0.1"), a("10.4.9.9")})
	if got != "10.4.0.0/16" {
		t.Fatalf("peers in one /16: %q, want 10.4.0.0/16", got)
	}
	got, _ = Covering(FromPrivate, []netip.Addr{a("10.4.0.1"), a("10.5.0.1")})
	if got != FromPrivate {
		t.Fatalf("peers in two /16s fall back to the class: %q", got)
	}
	got, _ = Covering(FromPrivate, nil)
	if got != FromPrivate {
		t.Fatalf("no peers: %q, want the class", got)
	}
}

func TestRuleValidation(t *testing.T) {
	bad := []Rule{
		{Action: "quarantine", Port: 80},
		{Action: Allow, Port: 70000},
		{Action: Allow, Port: 80, Proto: "udp"},
		{Action: Allow, Port: 80, From: "everywhere"},
		{Action: Allow, Port: 80, To: "payments-api.service"},
		{Action: Allow, Port: 80, To: "unit:"},
	}
	for _, r := range bad {
		if r.Validate() == nil {
			t.Errorf("%+v must fail validation", r)
		}
	}
	for _, r := range profile {
		if err := r.Validate(); err != nil {
			t.Errorf("%+v: %v", r, err)
		}
	}
	if ValidateAll(make([]Rule, MaxRules+1)) == nil {
		t.Fatal("one past the rule limit must be refused")
	}
}
