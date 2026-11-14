package policy

import (
	"net"
	"testing"

	"github.com/interposed/engine/enforcer"
)

// TestNormalizeNeverAllows pins that an empty policy fills to safe defaults, not
// allow. A terse or partial file must still deny by default.
func TestNormalizeNeverAllows(t *testing.T) {
	p := &Policy{}
	p.Normalize()
	if p.Posture != Enforce {
		t.Errorf("posture = %q, want enforce", p.Posture)
	}
	if p.Defaults.Egress != Deny {
		t.Errorf("default egress = %q, want deny", p.Defaults.Egress)
	}
	if p.Defaults.FileWrite != Deny {
		t.Errorf("default file_write = %q, want deny", p.Defaults.FileWrite)
	}
	if p.Defaults.Exec != Quarantine {
		t.Errorf("default exec = %q, want quarantine", p.Defaults.Exec)
	}
}

// TestDecideEgressDenyBeforeAllow pins that a deny rule cannot be shadowed by a
// later allow, mirroring the kernel floor.
func TestDecideEgressDenyBeforeAllow(t *testing.T) {
	p := &Policy{
		Egress: []EgressRule{
			{Action: Allow, CIDR: "10.0.0.0/8"},
			{Action: Deny, CIDR: "10.1.2.3/32"},
		},
	}
	p.Normalize()
	if a, _ := p.DecideEgress(net.ParseIP("10.1.2.3"), 443, ""); a != Deny {
		t.Errorf("10.1.2.3 = %q, want deny (deny must win over the broader allow)", a)
	}
	if a, _ := p.DecideEgress(net.ParseIP("10.9.9.9"), 443, ""); a != Allow {
		t.Errorf("10.9.9.9 = %q, want allow", a)
	}
	if a, _ := p.DecideEgress(net.ParseIP("8.8.8.8"), 443, ""); a != Deny {
		t.Errorf("8.8.8.8 = %q, want deny (default)", a)
	}
}

// TestEgressMetadataDeny pins the cloud metadata address stays denied even with
// a broad allow, the classic SSRF floor.
func TestEgressMetadataDeny(t *testing.T) {
	p := &Policy{Defaults: Defaults{Egress: Allow}, Egress: []EgressRule{
		{Action: Deny, CIDR: "169.254.169.254/32"},
	}}
	p.Normalize()
	if a, _ := p.DecideEgress(net.ParseIP("169.254.169.254"), 80, "metadata"); a != Deny {
		t.Fatalf("metadata = %q, want deny", a)
	}
}

func TestCIDRWithPortRejected(t *testing.T) {
	// A cidr rule keys on the address range only; a port on it would be silently
	// ignored by the kernel, so Validate must reject it rather than lie.
	p := &Policy{Egress: []EgressRule{{Action: Deny, CIDR: "10.0.0.0/8", Port: 443}}}
	p.Normalize()
	if err := p.Validate(); err == nil {
		t.Fatal("cidr + port: want a validation error, got nil")
	}
	// The same cidr without a port is fine.
	ok := &Policy{Egress: []EgressRule{{Action: Deny, CIDR: "10.0.0.0/8"}}}
	ok.Normalize()
	if err := ok.Validate(); err != nil {
		t.Fatalf("cidr without port: unexpected error %v", err)
	}
}

func TestEgressHostWildcard(t *testing.T) {
	p := &Policy{Egress: []EgressRule{{Action: Allow, Host: "*.anthropic.com"}}}
	p.Normalize()
	cases := map[string]Action{
		"api.anthropic.com": Allow,
		"anthropic.com":     Deny, // "*." requires at least one leading label
		"evil.com":          Deny,
		"xanthropic.com":    Deny,
	}
	for host, want := range cases {
		if a, _ := p.DecideEgress(nil, 443, host); a != want {
			t.Errorf("host %q = %q, want %q", host, a, want)
		}
	}
}

// TestDecideExecInodeWins pins A1: an inode rule authoritatively matches
// regardless of the path label, and an inode allow beats a path deny.
func TestDecideExecInodeWins(t *testing.T) {
	p := &Policy{Exec: []ExecRule{
		{Action: Deny, Path: "/usr/bin/git"},
		{Action: Allow, Dev: 42, Ino: 1001}, // same binary by identity
	}}
	p.Normalize()
	id := enforcer.FileID{Dev: 42, Ino: 1001}
	if a, _ := p.DecideExec(id, "/usr/bin/git"); a != Allow {
		t.Errorf("inode allow should win over path deny, got %q", a)
	}
	// A different inode at the same path falls to the path rule.
	other := enforcer.FileID{Dev: 42, Ino: 2002}
	if a, _ := p.DecideExec(other, "/usr/bin/git"); a != Deny {
		t.Errorf("path deny should apply to a different inode, got %q", a)
	}
}

// TestDecideExecUnlinkedDenied pins A1: a binary with no stable on-disk identity
// (memfd / deleted) is denied unless its path is explicitly allowed.
func TestDecideExecUnlinkedDenied(t *testing.T) {
	p := &Policy{Defaults: Defaults{Exec: Allow}} // even with a permissive default
	p.Normalize()
	if a, _ := p.DecideExec(enforcer.FileID{}, "/proc/self/fd/3"); a != Deny {
		t.Errorf("unlinked exec = %q, want deny even under allow-default", a)
	}
	p2 := &Policy{Exec: []ExecRule{{Action: Allow, Path: "/memfd:x"}}}
	p2.Normalize()
	if a, _ := p2.DecideExec(enforcer.FileID{}, "/memfd:x"); a != Allow {
		t.Errorf("explicit unlinked-path allow = %q, want allow", a)
	}
}

func TestDecideFileWriteProtectedSubtree(t *testing.T) {
	p := &Policy{File: []FileRule{{Action: Deny, Path: "/etc"}}}
	p.Normalize()
	if a, _ := p.DecideFileWrite("/etc/shadow"); a != Deny {
		t.Errorf("/etc/shadow = %q, want deny", a)
	}
	if a, _ := p.DecideFileWrite("/etcother"); a != Deny {
		// not under /etc/, falls to default (deny) — but must NOT match the subtree
		if a != p.Defaults.FileWrite {
			t.Errorf("/etcother matched subtree incorrectly")
		}
	}
	if a, _ := p.DecideFileWrite("/home/u/x"); a != p.Defaults.FileWrite {
		t.Errorf("/home/u/x = %q, want default", a)
	}
}

func TestValidateRejects(t *testing.T) {
	bad := []*Policy{
		{Posture: "sometimes"},
		{Egress: []EgressRule{{Action: Allow, Host: "x", CIDR: "1.2.3.0/24"}}},
		{Egress: []EgressRule{{Action: "maybe", CIDR: "1.2.3.0/24"}}},
		{Exec: []ExecRule{{Action: Allow}}}, // matches nothing
		{File: []FileRule{{Action: Deny}}},  // empty path
	}
	for i, p := range bad {
		p.Posture = cmp(p.Posture, Enforce)
		if err := p.Validate(); err == nil {
			t.Errorf("case %d: expected validation error", i)
		}
	}
}

// TestRoundTrip pins that a policy survives Marshal→Parse unchanged in verdicts.
func TestRoundTrip(t *testing.T) {
	src := `
version: 1
name: agent-default
posture: enforce
defaults:
  exec: quarantine
  egress: deny
egress:
  - {action: allow, host: "*.anthropic.com", port: 443}
  - {action: deny, cidr: "169.254.169.254/32"}
exec:
  - {action: allow, path: /usr/bin/git}
`
	p, err := Parse([]byte(src))
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	out, err := Marshal(p)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	p2, err := Parse(out)
	if err != nil {
		t.Fatalf("reparse: %v", err)
	}
	if a, _ := p2.DecideEgress(net.ParseIP("169.254.169.254"), 80, "x"); a != Deny {
		t.Errorf("round-trip lost the metadata deny")
	}
	if a, _ := p2.DecideEgress(nil, 443, "api.anthropic.com"); a != Allow {
		t.Errorf("round-trip lost the host allow")
	}
}

func cmp[T comparable](v, dflt T) T {
	var zero T
	if v == zero {
		return dflt
	}
	return v
}

// TestInvalidDefaultActionRejected pins a bug the policy fuzzer found: a
// non-empty but invalid defaults action (e.g. `exec: 0`) passed Normalize
// (which only fills empties) and Validate, so the enforcer would compile a
// nonsense fall-through verdict. Validate must reject it.
func TestInvalidDefaultActionRejected(t *testing.T) {
	for _, src := range []string{
		"defaults:\n  exec: 0\n",
		"defaults:\n  file_write: maybe\n",
		"defaults:\n  egress: sometimes\n",
	} {
		if _, err := Parse([]byte(src)); err == nil {
			t.Errorf("Parse(%q) = nil error, want rejection of the invalid default", src)
		}
	}
}

// TestNilProfileRejectedNotPanic pins a crash the fuzzer found: a profile key
// with no body (`profiles:\n foo:`) yielded a nil sub-policy that Normalize
// dereferenced, panicking the loader before Validate could run. It must be a
// clean error, never a panic.
func TestNilProfileRejectedNotPanic(t *testing.T) {
	if _, err := Parse([]byte("profiles:\n  empty:\n")); err == nil {
		t.Fatal("Parse of a nil-bodied profile = nil error, want rejection")
	}
}

// TestEgressHostPathSpellingSplits pins that the natural spelling
// "example.com/v0/*" in the host field normalizes into Host + Path, and that
// an any-path spelling collapses to a plain host rule.
func TestEgressHostPathSpellingSplits(t *testing.T) {
	p := &Policy{Egress: []EgressRule{
		{Action: Allow, Host: "example.com/v0/*"},
		{Action: Deny, Host: "evil.com/*"},
	}}
	p.Normalize()
	if r := p.Egress[0]; r.Host != "example.com" || r.Path != "/v0/*" {
		t.Errorf("rule 0 = host %q path %q, want example.com + /v0/*", r.Host, r.Path)
	}
	if r := p.Egress[1]; r.Host != "evil.com" || r.Path != "" {
		t.Errorf("rule 1 = host %q path %q, want evil.com with empty path (any-path collapses)", r.Host, r.Path)
	}
	if err := p.Validate(); err != nil {
		t.Fatalf("unexpected validation error: %v", err)
	}
}

// TestDecideURLPathPrefixAllowsSiblings pins the one-approval-covers-the-batch
// behaviour: with hacker-news.firebaseio.com/v0/* allowed once, every item
// endpoint under it passes without another ask, while paths outside the prefix
// and other hosts still fall to the default deny.
func TestDecideURLPathPrefixAllowsSiblings(t *testing.T) {
	p := &Policy{Egress: []EgressRule{
		{Action: Allow, Host: "hacker-news.firebaseio.com/v0/*"},
	}}
	p.Normalize()
	cases := map[string]Action{
		"https://hacker-news.firebaseio.com/v0/topstories.json":  Allow,
		"https://hacker-news.firebaseio.com/v0/item/1.json":      Allow,
		"https://hacker-news.firebaseio.com/v0/item/2.json":      Allow,
		"hacker-news.firebaseio.com/v0/item/3.json":              Allow, // scheme-less spelling
		"https://hacker-news.firebaseio.com/v0":                  Allow, // the prefix itself
		"https://hacker-news.firebaseio.com/admin":               Deny,
		"https://hacker-news.firebaseio.com/":                    Deny,
		"https://evil.example/v0/item/1.json":                    Deny,
	}
	for rawurl, want := range cases {
		if a, _ := p.DecideURL(rawurl); a != want {
			t.Errorf("%s = %q, want %q", rawurl, a, want)
		}
	}
}

// TestDecideURLDenyBeforeAllow pins that a path-scoped deny wins over a
// broader allow of the same host, mirroring the connection-level ordering.
func TestDecideURLDenyBeforeAllow(t *testing.T) {
	p := &Policy{Egress: []EgressRule{
		{Action: Allow, Host: "api.example.com"},
		{Action: Deny, Host: "api.example.com", Path: "/admin/*"},
	}}
	p.Normalize()
	if a, _ := p.DecideURL("https://api.example.com/admin/users"); a != Deny {
		t.Errorf("admin path = %q, want deny (deny must win)", a)
	}
	if a, _ := p.DecideURL("https://api.example.com/v1/data"); a != Allow {
		t.Errorf("sibling path = %q, want allow", a)
	}
}

// TestDecideURLDotSegmentsCleaned pins that "/v0/../admin" is judged as
// "/admin": the server resolves dot segments, so the matcher must too, or a
// prefix allow becomes a bypass.
func TestDecideURLDotSegmentsCleaned(t *testing.T) {
	p := &Policy{Egress: []EgressRule{
		{Action: Allow, Host: "api.example.com", Path: "/v0/*"},
	}}
	p.Normalize()
	if a, _ := p.DecideURL("https://api.example.com/v0/../admin"); a != Deny {
		t.Errorf("dot-segment escape = %q, want deny", a)
	}
	if a, _ := p.DecideURL("https://api.example.com/v0/x/../y.json"); a != Allow {
		t.Errorf("dot segment inside the prefix = %q, want allow (resolves to /v0/y.json)", a)
	}
}

// TestDecideURLWildcardHostWithPath pins that a "*." host wildcard composes
// with a path prefix, and that port rules apply to the URL's effective port
// (explicit, or the scheme default).
func TestDecideURLWildcardHostWithPath(t *testing.T) {
	p := &Policy{Egress: []EgressRule{
		{Action: Allow, Host: "*.firebaseio.com", Path: "/v0/*", Port: 443},
	}}
	p.Normalize()
	if a, _ := p.DecideURL("https://hacker-news.firebaseio.com/v0/item/1.json"); a != Allow {
		t.Errorf("wildcard host + path = %q, want allow", a)
	}
	if a, _ := p.DecideURL("http://hacker-news.firebaseio.com/v0/item/1.json"); a != Deny {
		t.Errorf("http (port 80) = %q, want deny (rule is port 443)", a)
	}
	if a, _ := p.DecideURL("https://firebaseio.com/v0/item/1.json"); a != Deny {
		t.Errorf("apex host = %q, want deny (\"*.\" needs a leading label)", a)
	}
}

// TestDecideURLUnparseableFailsClosed pins that a target the matcher cannot
// read is denied, never defaulted open.
func TestDecideURLUnparseableFailsClosed(t *testing.T) {
	p := &Policy{Defaults: Defaults{Egress: Allow}}
	p.Normalize()
	if a, reason := p.DecideURL("https://%zz/"); a != Deny {
		t.Errorf("unparseable url = %q (%s), want deny", a, reason)
	}
	if a, _ := p.DecideURL(""); a != Deny {
		t.Errorf("empty url = %q, want deny", a)
	}
}

// TestPartialPathDenyDoesNotCloseHost pins the connection-level translation: a
// deny scoped to a path must not deny the host's connections (the sibling
// paths may be allowed; the deny is enforced in DecideURL where paths are
// visible).
func TestPartialPathDenyDoesNotCloseHost(t *testing.T) {
	p := &Policy{Egress: []EgressRule{
		{Action: Allow, Host: "api.example.com"},
		{Action: Deny, Host: "api.example.com", Path: "/admin/*"},
	}}
	p.Normalize()
	if a, _ := p.DecideEgress(nil, 443, "api.example.com"); a != Allow {
		t.Errorf("connection = %q, want allow (a partial-path deny must not close the host)", a)
	}
	// And a path-scoped ALLOW does open the host at connection level - its
	// paths are unreachable otherwise.
	q := &Policy{Egress: []EgressRule{
		{Action: Allow, Host: "api.example.com", Path: "/v0/*"},
	}}
	q.Normalize()
	if a, _ := q.DecideEgress(nil, 443, "api.example.com"); a != Allow {
		t.Errorf("connection under path allow = %q, want allow", a)
	}
}

// TestValidatePathRules pins the structural rules for paths: a path needs a
// host, never a cidr, and "*" is only a trailing "/*".
func TestValidatePathRules(t *testing.T) {
	bad := []Policy{
		{Egress: []EgressRule{{Action: Allow, CIDR: "10.0.0.0/8", Path: "/v0/*"}}},
		{Egress: []EgressRule{{Action: Allow, Path: "/v0/*"}}},
		{Egress: []EgressRule{{Action: Allow, Host: "example.com", Path: "/v0/*.json"}}},
	}
	for i := range bad {
		bad[i].Normalize()
		if err := bad[i].Validate(); err == nil {
			t.Errorf("bad[%d]: want a validation error, got nil", i)
		}
	}
}

// TestDecideFileWriteMostSpecificWins pins the LPM-mirroring semantics: the
// longest matching subtree rule decides, so a deny nested inside an allowed
// workspace protects its corner regardless of rule order, and a deny wins a
// same-path tie.
func TestDecideFileWriteMostSpecificWins(t *testing.T) {
	p := &Policy{File: []FileRule{
		{Action: Deny, Path: "/work/.git"},
		{Action: Allow, Path: "/work"},
	}}
	p.Normalize()
	if a, _ := p.DecideFileWrite("/work/src/main.go"); a != Allow {
		t.Errorf("workspace file = %q, want allow", a)
	}
	if a, _ := p.DecideFileWrite("/work/.git/HEAD"); a != Deny {
		t.Errorf("nested protected file = %q, want deny (more specific rule)", a)
	}
	if a, _ := p.DecideFileWrite("/etc/passwd"); a != Deny {
		t.Errorf("unlisted path = %q, want deny (default)", a)
	}
	// Same-specificity tie: deny wins whatever the order.
	q := &Policy{File: []FileRule{
		{Action: Allow, Path: "/data"},
		{Action: Deny, Path: "/data/"},
	}}
	q.Normalize()
	if a, _ := q.DecideFileWrite("/data/x"); a != Deny {
		t.Errorf("tied rules = %q, want deny", a)
	}
}

// TestDecideEgressQuarantineRank pins the rank deny > quarantine > allow: a
// quarantine (held pending approval) cannot be shadowed by an allow of the
// same address, and a written deny cannot be weakened to a quarantine.
func TestDecideEgressQuarantineRank(t *testing.T) {
	p := &Policy{Defaults: Defaults{Egress: Allow}, Egress: []EgressRule{
		{Action: Allow, CIDR: "10.0.0.0/8"},
		{Action: Quarantine, CIDR: "10.1.0.0/16"},
		{Action: Deny, CIDR: "10.1.2.0/24"},
	}}
	p.Normalize()
	if err := p.Validate(); err != nil {
		t.Fatalf("Validate: %v", err)
	}
	if a, _ := p.DecideEgress(net.ParseIP("10.1.9.9"), 443, ""); a != Quarantine {
		t.Errorf("10.1.9.9 = %q, want quarantine (must outrank the broader allow)", a)
	}
	if a, _ := p.DecideEgress(net.ParseIP("10.1.2.3"), 443, ""); a != Deny {
		t.Errorf("10.1.2.3 = %q, want deny (a deny is absolute, quarantine never weakens it)", a)
	}
	if a, _ := p.DecideEgress(net.ParseIP("10.9.9.9"), 443, ""); a != Allow {
		t.Errorf("10.9.9.9 = %q, want allow", a)
	}
}

// TestDecideURLQuarantinePathScoped pins that a path-scoped quarantine holds
// its own paths at the URL layer, leaves the host's sibling paths to the host
// allow, and does not gate the connection level, where paths are invisible -
// mirroring how a path-scoped deny behaves.
func TestDecideURLQuarantinePathScoped(t *testing.T) {
	p := &Policy{Egress: []EgressRule{
		{Action: Allow, Host: "api.example.com"},
		{Action: Quarantine, Host: "api.example.com", Path: "/admin/*"},
	}}
	p.Normalize()
	if a, _ := p.DecideURL("https://api.example.com/admin/users"); a != Quarantine {
		t.Errorf("admin path = %q, want quarantine (held for approval)", a)
	}
	if a, _ := p.DecideURL("https://api.example.com/v1/data"); a != Allow {
		t.Errorf("sibling path = %q, want allow", a)
	}
	if a, _ := p.DecideEgress(nil, 443, "api.example.com"); a != Allow {
		t.Errorf("connection level = %q, want allow (the hold lives at the URL layer)", a)
	}
}

// TestParseRejectsUnknownKey pins the YAML strict-decode fix: an unknown or
// misspelled key is an error, not a silent drop that erases protections.
func TestParseRejectsUnknownKey(t *testing.T) {
	for _, y := range []string{
		"version: 1\nname: t\ndefaults: {egress: allow}\neggress:\n  - {action: deny, host: evil.com}\n",
		"version: 1\nname: t\negress:\n  - {action: deny, hosts: evil.com}\n",
	} {
		if _, err := Parse([]byte(y)); err == nil {
			t.Errorf("Parse accepted an unknown key (silent drop):\n%s", y)
		}
	}
}

// TestValidateRejectsMatcherlessEgress pins that an egress rule with no host,
// cidr, or port is refused rather than silently matching nothing.
func TestValidateRejectsMatcherlessEgress(t *testing.T) {
	p := &Policy{Egress: []EgressRule{{Action: Deny}}}
	p.Normalize()
	if err := p.Validate(); err == nil {
		t.Error("Validate accepted a matcher-less egress rule")
	}
}
