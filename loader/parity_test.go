package loader

import (
	"errors"
	"fmt"
	"net"
	"strings"
	"testing"

	"github.com/interposed/engine/enforcer"
	"github.com/interposed/engine/policy"
)

func ipStrings(ips []net.IP) string {
	out := make([]string, 0, len(ips))
	for _, ip := range ips {
		out = append(out, ip.String())
	}
	return strings.Join(out, ",")
}

// ---- egress handles ---------------------------------------------------------

func TestHandleBelowTheMinimumIsRefused(t *testing.T) {
	var s handleSet
	for _, h := range []uint32{0, 1} {
		if err := s.usable(h); err == nil {
			t.Errorf("handle %d accepted; 0 means no handle and 1 is reserved", h)
		}
	}
	if err := s.usable(MinEgressHandle); err != nil {
		t.Errorf("handle %d refused: %v", MinEgressHandle, err)
	}
}

func TestClearedHandleIsNeverUsableAgain(t *testing.T) {
	var s handleSet
	if err := s.usable(7); err != nil {
		t.Fatalf("fresh handle refused: %v", err)
	}
	s.retire(7)
	if err := s.usable(7); !errors.Is(err, ErrHandleRetired) {
		t.Fatalf("retired handle: %v, want ErrHandleRetired", err)
	}
	if err := s.usable(8); err != nil {
		t.Errorf("retiring 7 made 8 unusable: %v", err)
	}
	s.retire(7) // idempotent
	if err := s.usable(7); !errors.Is(err, ErrHandleRetired) {
		t.Errorf("retired handle came back after a second retire: %v", err)
	}
}

// ---- containment ------------------------------------------------------------

func TestContainmentPlanNeverDeniesAnExemptResolver(t *testing.T) {
	cands := []net.IP{net.ParseIP("1.1.1.1"), net.ParseIP("8.8.8.8"), net.ParseIP("2606:4700:4700::1111")}
	exempt := []net.IP{net.ParseIP("8.8.8.8"), net.ParseIP("2606:4700:4700::1111"), net.ParseIP("127.0.0.53")}
	if got := ipStrings(containmentPlan(true, cands, exempt)); got != "1.1.1.1" {
		t.Errorf("deny = %q, want only 1.1.1.1 (the box's own resolvers are never blocked)", got)
	}
	// The 4-in-6 form of an exempt v4 address is the same address.
	if got := ipStrings(containmentPlan(true, []net.IP{net.ParseIP("8.8.8.8")}, []net.IP{net.ParseIP("::ffff:8.8.8.8")})); got != "" {
		t.Errorf("deny = %q, want none: a v4-mapped exemption covers the v4 address", got)
	}
}

func TestContainmentPlanOffDeniesNothing(t *testing.T) {
	if got := containmentPlan(false, PublicDNSResolvers(), nil); len(got) != 0 {
		t.Errorf("containment off still denies %d addresses", len(got))
	}
}

func TestContainmentPlanWithNoExemptionsDeniesEveryPublicResolver(t *testing.T) {
	all := PublicDNSResolvers()
	if len(all) == 0 {
		t.Fatal("no public resolvers listed")
	}
	for _, ip := range all {
		if ip == nil {
			t.Fatal("an unparseable address is in the public resolver list")
		}
	}
	if got := containmentPlan(true, all, nil); len(got) != len(all) {
		t.Errorf("denied %d of %d resolvers with no exemptions", len(got), len(all))
	}
}

func TestBoxResolversAreTheStubsPlusEveryNameserverLine(t *testing.T) {
	body := "# comment\nsearch example.com\nnameserver 1.1.1.1\nnameserver   2606:4700:4700::1111 \n" +
		"nameserver fe80::1%eth0\nnameserver not-an-ip\noptions edns0\nnameserver 1.1.1.1\n"
	got := ipStrings(boxResolversFrom(body, "nameserver 9.9.9.9\n"))
	want := "127.0.0.53,127.0.0.1,::1,1.1.1.1,2606:4700:4700::1111,fe80::1,9.9.9.9"
	if got != want {
		t.Errorf("box resolvers = %q\n                want %q", got, want)
	}
	// An unreadable resolv.conf still leaves the local stubs exempt.
	if got := ipStrings(boxResolversFrom()); got != "127.0.0.53,127.0.0.1,::1" {
		t.Errorf("with no resolv.conf: %q, want the three local stubs", got)
	}
}

func TestUniqueNamesNormalizesAndDeduplicates(t *testing.T) {
	got := strings.Join(uniqueNames([]string{" API.Example.com. ", "api.example.com", "", "*.B.test", "  "}), "|")
	if got != "*.b.test|api.example.com" {
		t.Errorf("uniqueNames = %q", got)
	}
}

// ---- preflight --------------------------------------------------------------

func goodEnv() preflightEnv {
	return preflightEnv{
		goos: "linux", goarch: "amd64", release: "6.12.74+deb13-amd64",
		lsmList: "lockdown,capability,landlock,yama,apparmor,bpf,ima,evm\n", lsmReadable: true,
		haveBTF: true, haveObjects: true,
	}
}

func TestPreflightAcceptsTheTestedKernels(t *testing.T) {
	for _, rel := range []string{"6.12.74+deb13-amd64", "6.12.0", "6.13.1-arch1", "7.0.0-27-generic", "10.1.0"} {
		e := goodEnv()
		e.release = rel
		if err := preflight(e); err != nil {
			t.Errorf("release %q refused: %v", rel, err)
		}
	}
}

func TestPreflightRefusesAKernelBelowTheFloor(t *testing.T) {
	for _, rel := range []string{"6.11.9-generic", "6.1.0-18-amd64", "5.15.0-100-generic", "4.19.0"} {
		e := goodEnv()
		e.release = rel
		if err := preflight(e); !errors.Is(err, ErrKernelTooOld) {
			t.Errorf("release %q: %v, want ErrKernelTooOld", rel, err)
		}
	}
}

func TestPreflightRefusesAReleaseItCannotRead(t *testing.T) {
	for _, rel := range []string{"", "garbage", "six.twelve", "6", "6.x"} {
		e := goodEnv()
		e.release = rel
		if err := preflight(e); !errors.Is(err, ErrKernelTooOld) {
			t.Errorf("release %q: %v, want a refusal (an unreadable version cannot meet the floor)", rel, err)
		}
	}
}

func TestPreflightRefusesAnArchitectureWithNoObjects(t *testing.T) {
	for _, arch := range []string{"arm64", "riscv64", "386"} {
		e := goodEnv()
		e.goarch = arch
		if err := preflight(e); !errors.Is(err, ErrArchUnsupported) {
			t.Errorf("arch %q: %v, want ErrArchUnsupported", arch, err)
		}
	}
}

func TestPreflightRefusesWhenBPFLSMIsNotActive(t *testing.T) {
	e := goodEnv()
	e.lsmList = "lockdown,capability,landlock,yama,apparmor,ima,evm\n"
	if err := preflight(e); !errors.Is(err, ErrBPFLSMInactive) {
		t.Errorf("no bpf in the lsm list: %v, want ErrBPFLSMInactive", err)
	}
	// An unreadable list cannot show the hooks would run: Preflight refuses
	// (New does not; Preflight is the stricter gate).
	e = goodEnv()
	e.lsmReadable = false
	if err := preflight(e); !errors.Is(err, ErrLSMListUnreadable) {
		t.Errorf("unreadable lsm list: %v, want ErrLSMListUnreadable", err)
	}
}

func TestPreflightRefusesWithoutBTFOrObjects(t *testing.T) {
	e := goodEnv()
	e.haveBTF = false
	if err := preflight(e); !errors.Is(err, ErrNoBTF) {
		t.Errorf("no BTF: %v, want ErrNoBTF", err)
	}
	e = goodEnv()
	e.haveObjects = false
	if err := preflight(e); !errors.Is(err, ErrObjectsMissing) {
		t.Errorf("no objects: %v, want ErrObjectsMissing", err)
	}
}

func TestPreflightRefusesOffLinux(t *testing.T) {
	e := goodEnv()
	e.goos = "darwin"
	if err := preflight(e); !errors.Is(err, ErrUnsupported) {
		t.Errorf("darwin: %v, want ErrUnsupported", err)
	}
}

func TestParseKernelReleaseReadsMajorAndMinor(t *testing.T) {
	cases := []struct {
		rel          string
		major, minor int
	}{
		{"6.12.74+deb13-amd64", 6, 12},
		{"7.0.0-27-generic", 7, 0},
		{"6.12-rc3", 6, 12},
		{" 6.8.0-45-generic\n", 6, 8},
	}
	for _, c := range cases {
		ma, mi, err := parseKernelRelease(c.rel)
		if err != nil || ma != c.major || mi != c.minor {
			t.Errorf("parseKernelRelease(%q) = %d.%d, %v; want %d.%d", c.rel, ma, mi, err, c.major, c.minor)
		}
	}
}

// ---- approvals --------------------------------------------------------------

func TestTreeKindsEncodeWithNoTargetAndTheKernelKindNumber(t *testing.T) {
	stat := func(string) (enforcer.FileID, error) {
		t.Fatal("a tree-scoped approval must not stat anything")
		return enforcer.FileID{}, nil
	}
	want := map[enforcer.EventKind]uint16{
		enforcer.KindPtrace:       7,
		enforcer.KindSocketCreate: 8,
		enforcer.KindFDPass:       10, // the wire swaps fd-pass and bpf
	}
	for kind, wire := range want {
		ts, err := preauthTargets(enforcer.PreAuth{Kind: kind, Target: "ignored"}, stat)
		if err != nil || len(ts) != 1 {
			t.Fatalf("%v: %v / %d targets", kind, err, len(ts))
		}
		if ts[0].kind != wire || ts[0].port != 0 || ts[0].tgt != [16]byte{} {
			t.Errorf("%v encoded as %+v, want kind %d with a zero target", kind, ts[0], wire)
		}
		if !preauthIsTree(kind) || !preauthWireIsTree(wire) {
			t.Errorf("%v is not classified as tree-scoped", kind)
		}
	}
	for _, kind := range []enforcer.EventKind{enforcer.KindExec, enforcer.KindFileOpen, enforcer.KindFileWrite, enforcer.KindFileDelete, enforcer.KindConnect, enforcer.KindBPF, enforcer.KindSignal} {
		if preauthIsTree(kind) || preauthWireIsTree(wireKind(kind)) {
			t.Errorf("%v is classified as tree-scoped", kind)
		}
	}
}

func TestExecApprovalCarriesAnOpenApprovalAndNoWrite(t *testing.T) {
	stat := func(string) (enforcer.FileID, error) { return enforcer.FileID{Dev: 3, Ino: 9}, nil }
	ts, err := preauthTargets(enforcer.PreAuth{Kind: enforcer.KindExec, Target: "/bin/tool"}, stat)
	if err != nil {
		t.Fatal(err)
	}
	kinds := map[uint16]bool{}
	for _, x := range ts {
		kinds[x.kind] = true
		if x.tgt != ts[0].tgt {
			t.Errorf("the paired approval names a different inode")
		}
	}
	if !kinds[uint16(enforcer.KindExec)] || !kinds[wireFileOpen] || len(ts) != 2 {
		t.Errorf("exec approval kinds = %v, want exactly exec + file-open", kinds)
	}
	if kinds[uint16(enforcer.KindFileWrite)] {
		t.Errorf("an exec approval must not carry a write approval")
	}
	// The other file kinds stay single.
	for _, kind := range []enforcer.EventKind{enforcer.KindFileOpen, enforcer.KindFileWrite, enforcer.KindFileDelete} {
		ts, err := preauthTargets(enforcer.PreAuth{Kind: kind, Target: "/f"}, stat)
		if err != nil || len(ts) != 1 || ts[0].kind != uint16(kind) {
			t.Errorf("%v: %v / %+v, want one target of its own kind", kind, err, ts)
		}
	}
}

func TestKindsNoKernelHookCanHonourAreRefused(t *testing.T) {
	stat := func(string) (enforcer.FileID, error) { return enforcer.FileID{Dev: 1, Ino: 1}, nil }
	for _, kind := range []enforcer.EventKind{enforcer.KindSignal, enforcer.KindBPF, enforcer.KindUnknown} {
		if _, err := preauthTargets(enforcer.PreAuth{Kind: kind, Target: "x"}, stat); err == nil {
			t.Errorf("%v was accepted: the daemon's self-protection is never approvable", kind)
		}
	}
}

// The unix allow key is the path exactly as bound, zero padded: a sibling whose
// name merely starts with an allowed path must produce a different key.
func TestUnixAllowKeyIsAnExactPathNotAPrefix(t *testing.T) {
	a, err := unixAllowKey("/run/dbus/system_bus_socket")
	if err != nil {
		t.Fatal(err)
	}
	if got := string(a[:27]); got != "/run/dbus/system_bus_socket" || a[27] != 0 {
		t.Fatalf("key = %q, want the path followed by zero padding", a[:30])
	}
	b, err := unixAllowKey("/run/dbus/system_bus_socket2")
	if err != nil {
		t.Fatal(err)
	}
	if a == b {
		t.Fatal("a longer sibling path must not share the allowed path's key")
	}
}

// A path the kernel could not hold with its terminator, a relative path and an
// embedded NUL are refused rather than silently truncated into another name.
func TestUnixAllowKeyRefusesWhatTheKernelCannotMatch(t *testing.T) {
	long := "/" + string(make([]byte, 0, 0))
	for len(long) < unixPathLen {
		long += "a"
	}
	for _, p := range []string{"", "relative/sock", "/a\x00b", long} {
		if _, err := unixAllowKey(p); err == nil {
			t.Errorf("unixAllowKey(%q) accepted, want an error", p)
		}
	}
	if _, err := unixAllowKey(long[:unixPathLen-1]); err != nil {
		t.Errorf("a %d-byte path fits with its terminator and must be accepted: %v", unixPathLen-1, err)
	}
}

// ---- round 2: path grants, port sets -----------------------------------------

func TestPathGrantTargetIsExactCleanAndWriteClassOnly(t *testing.T) {
	k, data, err := pathGrantTarget(enforcer.PreAuth{Kind: enforcer.KindFileWrite, Target: "/home/u/proj/./sub/../new.txt"})
	if err != nil {
		t.Fatal(err)
	}
	if k != 3 {
		t.Errorf("file-write kind = %d, want the kernel's 3", k)
	}
	if got := strings.TrimRight(string(data[:]), "\x00"); got != "/home/u/proj/new.txt" {
		t.Errorf("path key = %q, want the cleaned path", got)
	}
	if k, _, err := pathGrantTarget(enforcer.PreAuth{Kind: enforcer.KindFileDelete, Target: "/a"}); err != nil || k != 4 {
		t.Errorf("file-delete: kind %d, err %v; want 4, nil", k, err)
	}
	bad := []enforcer.PreAuth{
		{Kind: enforcer.KindExec, Target: "/bin/x"},             // exec is by inode, never by path
		{Kind: enforcer.KindFileOpen, Target: "/a"},             // reads are not path-grantable
		{Kind: enforcer.KindConnect, Target: "/run/x.sock"},     // a socket path is a tree grant, not this
		{Kind: enforcer.KindFileWrite, Target: "relative/path"}, // must be absolute
		{Kind: enforcer.KindFileWrite, Target: "/"},             // the root is not an entry
		{Kind: enforcer.KindFileWrite, Target: "/a/.."},         // cleans to the root
		{Kind: enforcer.KindFileWrite, Target: "/a\x00b"},
		{Kind: enforcer.KindFileWrite, Target: "/" + strings.Repeat("x", 255)}, // one past the ceiling
	}
	for _, p := range bad {
		if _, _, err := pathGrantTarget(p); err == nil {
			t.Errorf("path grant accepted for %v %q", p.Kind, p.Target)
		}
	}
	if _, _, err := pathGrantTarget(enforcer.PreAuth{Kind: enforcer.KindFileWrite, Target: "/" + strings.Repeat("x", 254)}); err != nil {
		t.Errorf("a 255-byte path (the ceiling) was refused: %v", err)
	}
}

func TestNameAllowPortSetIsCappedAndNeverSilentlyAnyPort(t *testing.T) {
	v, err := nameAllowFor(nil)
	if err != nil || v.n != 0 {
		t.Errorf("no ports = %+v, %v; want any-port (n 0)", v, err)
	}
	v, err = nameAllowFor([]uint16{443, 80, 443})
	if err != nil || v.n != 2 || v.ports[0] != 443 || v.ports[1] != 80 {
		t.Errorf("443,80,443 = %+v, %v; want two distinct ports", v, err)
	}
	if _, err := nameAllowFor([]uint16{443, 0}); err == nil {
		t.Errorf("port 0 inside a set was accepted; in the kernel key it would mean any port")
	}
	if _, err := nameAllowFor([]uint16{1, 2, 3, 4}); err != nil {
		t.Errorf("four ports (the cap) refused: %v", err)
	}
	if _, err := nameAllowFor([]uint16{1, 2, 3, 4, 5}); err == nil {
		t.Errorf("five ports accepted; truncating would silently close one the caller asked for")
	}
}

func TestTreeFlagNeverCollidesWithAKernelKind(t *testing.T) {
	for _, k := range []enforcer.EventKind{enforcer.KindExec, enforcer.KindFileOpen, enforcer.KindFileWrite,
		enforcer.KindFileDelete, enforcer.KindConnect, enforcer.KindPtrace, enforcer.KindSocketCreate, enforcer.KindFDPass, enforcer.KindBPF} {
		if wireKind(k)&preauthTreeFlag != 0 {
			t.Errorf("kind %v already has the tree flag bit set", k)
		}
	}
}

// ---- round 3: adopting descendants ------------------------------------------

func TestParsePPIDSurvivesACommandNameWithSpacesAndParens(t *testing.T) {
	for stat, want := range map[string]uint32{
		"1234 (bash) S 77 1234 1234 0 -1":   77,
		"1234 (my (weird) prog) R 4242 1 1": 4242,
		"9 (a) b) S 5 9 9":                  5,
		"55 (kworker/0:1-events) I 2 0 0":   2,
	} {
		if got, ok := parsePPID(stat); !ok || got != want {
			t.Errorf("parsePPID(%q) = %d, %v; want %d", stat, got, ok, want)
		}
	}
	for _, bad := range []string{"", "1234 bash S 1", "1 (x)", "1 (x) S notanumber"} {
		if _, ok := parsePPID(bad); ok {
			t.Errorf("parsePPID(%q) accepted", bad)
		}
	}
}

func TestAdoptionCandidatesAreExactlyTheUnmarkedDescendants(t *testing.T) {
	// 1 -> 100 (root) -> 101 -> 102 ; 100 -> 103 (already a member) -> 104
	// 1 -> 200 -> 201 (unrelated) ; 300 -> 300 (loop) ; 400 -> 999 (parent gone)
	ppid := map[uint32]uint32{100: 1, 101: 100, 102: 101, 103: 100, 104: 103,
		200: 1, 201: 200, 300: 300, 400: 999, 1: 0}
	got := adoptionCandidates(ppid, map[uint32]bool{100: true, 103: true})
	want := []uint32{101, 102, 104}
	if len(got) != len(want) {
		t.Fatalf("candidates = %v, want %v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("candidates = %v, want %v", got, want)
		}
	}
	// Nothing to adopt once they are members: the pass that ends the loop.
	if got := adoptionCandidates(ppid, map[uint32]bool{100: true, 101: true, 102: true, 103: true, 104: true}); len(got) != 0 {
		t.Errorf("a settled tree still has candidates: %v", got)
	}
	// pid 1 is never a member's descendant-by-default, and init's children
	// are not swept in because init is not a member.
	if got := adoptionCandidates(ppid, map[uint32]bool{}); len(got) != 0 {
		t.Errorf("an empty tree adopted %v", got)
	}
}

// ---- round 4 -----------------------------------------------------------------

func TestGuardSetCoversEveryAncestorAndQuietWins(t *testing.T) {
	g := guardSet([]string{"/work/proj/.git", "/work/proj/.git/"}, []string{"/work/conf/token"})
	want := map[string]uint8{"/work/proj/.git": 1, "/work/proj": 1, "/work": 2, "/work/conf": 2, "/work/conf/token": 2}
	if len(g) != len(want) {
		t.Fatalf("guards = %v, want %v", g, want)
	}
	for p, v := range want {
		if g[p] != v {
			t.Errorf("guard[%s] = %d, want %d", p, g[p], v)
		}
	}
	if _, root := g["/"]; root {
		t.Errorf("the root is guarded; it cannot be renamed and would only cost a lookup")
	}
	if len(guardSet(nil, nil)) != 0 || len(guardSet([]string{"relative"}, nil)) != 0 {
		t.Errorf("an empty or relative rule produced guards")
	}
}

func TestCollapsedFileRulesAreDenyFirstRegardlessOfOrder(t *testing.T) {
	a := collapseFileRules([]policy.FileRule{
		{Action: policy.Allow, Path: "/w"}, {Action: policy.Deny, Path: "/w/x"},
		{Action: policy.Allow, Path: "/w/x/"}, {Action: policy.Quarantine, Path: "/q"}, {Action: policy.Allow, Path: "/q"},
	})
	got := map[string]bool{}
	for _, r := range a {
		if _, dup := got[r.path]; dup {
			t.Errorf("path %s written twice", r.path)
		}
		got[r.path] = r.deny
	}
	if len(got) != 3 || got["/w"] || !got["/w/x"] || !got["/q"] {
		t.Errorf("collapsed = %v, want /w allow, /w/x deny, /q deny", got)
	}
	// denies come before allows
	seenAllow := false
	for _, r := range a {
		if !r.deny {
			seenAllow = true
		} else if seenAllow {
			t.Errorf("a deny follows an allow in %v", a)
		}
	}
}

// A replace that narrows an ancestor deny to a nested one ("deny /a" becomes
// "allow /a, deny /a/x") must write the nested deny before the ancestor allow,
// whatever the policy's order and however many allows lie in between.
func TestCollapsedFileRulesNeverAllowAnAncestorBeforeADescendantDeny(t *testing.T) {
	rules := []policy.FileRule{{Action: policy.Allow, Path: "/a"}}
	for i := 0; i < 50; i++ {
		rules = append(rules, policy.FileRule{Action: policy.Allow, Path: fmt.Sprintf("/b%d", i)})
	}
	rules = append(rules, policy.FileRule{Action: policy.Deny, Path: "/a/x"}, policy.FileRule{Action: policy.Quarantine, Path: "/b7/y/z"})
	got := collapseFileRules(rules)
	pos := map[string]int{}
	for i, r := range got {
		pos[r.path] = i
	}
	for _, d := range got {
		if !d.deny {
			continue
		}
		for _, a := range got {
			if a.deny || !strings.HasPrefix(d.path, a.path+"/") {
				continue
			}
			if pos[a.path] < pos[d.path] {
				t.Errorf("allow %s (ancestor) is written at %d, before deny %s at %d", a.path, pos[a.path], d.path, pos[d.path])
			}
		}
	}
}

func TestEgressRankIsDenyOverQuarantineOverAllow(t *testing.T) {
	if !(egressRank(2) > egressRank(3) && egressRank(3) > egressRank(1) && egressRank(1) > egressRank(0)) {
		t.Errorf("rank order wrong: deny %d quarantine %d allow %d none %d", egressRank(2), egressRank(3), egressRank(1), egressRank(0))
	}
}

func TestParseStatReadsTheStateOfAZombie(t *testing.T) {
	pp, st, ok := parseStat("4242 (my (odd) name) Z 77 4242 4242 0 -1")
	if !ok || pp != 77 || st != 'Z' {
		t.Errorf("parseStat = %d %c %v, want 77 Z true", pp, st, ok)
	}
	if _, _, ok := parseStat("garbage"); ok {
		t.Errorf("garbage parsed")
	}
}

func TestKallsymAddrFindsOnlyTheExactSymbol(t *testing.T) {
	ks := "ffffffff97fea598 D vmemmap_base\nffffffff97fea5a8 D page_offset_base\nffffffff00000001 t not_vmemmap_base\n0000000000000000 D hidden\n"
	if got := kallsymAddr(ks, "vmemmap_base"); got != 0xffffffff97fea598 {
		t.Errorf("vmemmap_base = %#x", got)
	}
	if got := kallsymAddr(ks, "hidden"); got != 0 {
		t.Errorf("a hidden (zero) address read as %#x", got)
	}
	if got := kallsymAddr(ks, "absent"); got != 0 {
		t.Errorf("an absent symbol read as %#x", got)
	}
}

// The start time is what tells the requester from the next process given its
// pid; it must be read past a command name that holds spaces and parentheses.
func TestParseStartTimeReadsField22PastAnyCommandName(t *testing.T) {
	stat := "4242 (a) b (c)) S 1 4242 4242 0 -1 4194560 100 0 0 0 1 2 0 0 20 0 1 0 987654 1234 56 18446744073709551615 0 0"
	got, ok := parseStartTime(stat)
	if !ok || got != 987654 {
		t.Fatalf("parseStartTime = %d, %v; want 987654, true", got, ok)
	}
	if _, ok := parseStartTime("4242 (x) S 1 2"); ok {
		t.Fatalf("a truncated stat line yielded a start time")
	}
	if _, ok := parseStartTime("no paren here"); ok {
		t.Fatalf("a malformed stat line yielded a start time")
	}
}
