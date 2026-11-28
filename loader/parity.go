// Portable (no kernel) logic behind the loader's platform-extension surface:
// egress handles, the encrypted-DNS containment plan, and the start-up
// preflight. It lives outside the linux build tag so the decisions are
// unit-tested on the development machine; the map writes that act on them are
// in parity_linux.go.
package loader

import (
	"bufio"
	"errors"
	"fmt"
	"net"
	gopath "path"
	"sort"
	"strconv"
	"strings"

	"github.com/interposed/engine/enforcer"
	"github.com/interposed/engine/policy"
)

// ---- egress handles ---------------------------------------------------------

// MinEgressHandle is the lowest usable egress handle. 0 means "no handle" (the
// machine-global egress tables) and 1 is reserved, mirroring the layer this
// surface stands in for.
const MinEgressHandle uint32 = 2

// ErrHandleRetired means the handle was cleared earlier in this loader's
// lifetime. A handle is never reused: a process orphaned from a torn-down
// session still carries the old handle in its watch mark, and re-issuing the
// number would hand that orphan the new session's allow-list.
var ErrHandleRetired = errors.New("loader: egress handle was cleared and is never reused")

// handleSet tracks which handles have been retired.
type handleSet struct {
	retired map[uint32]struct{}
}

// usable reports whether h may be watched under or programmed.
func (s *handleSet) usable(h uint32) error {
	if h < MinEgressHandle {
		return fmt.Errorf("loader: egress handle %d is not usable (handles start at %d)", h, MinEgressHandle)
	}
	if _, gone := s.retired[h]; gone {
		return fmt.Errorf("%w (handle %d)", ErrHandleRetired, h)
	}
	return nil
}

// retire marks h as cleared for good.
func (s *handleSet) retire(h uint32) {
	if s.retired == nil {
		s.retired = map[uint32]struct{}{}
	}
	s.retired[h] = struct{}{}
}

// DefaultHandlePorts are the ports AllowEgressHostsFor opens when the caller
// names none: the two a web-facing allow-list means.
var DefaultHandlePorts = []uint16{443, 80}

// ---- encrypted-DNS containment ---------------------------------------------

// publicDNSResolvers are the well-known public DoH/DoT endpoints. Under
// containment they are denied for watched processes, so a library-default
// encrypted resolver cannot be used to resolve past the DNS observer. A
// self-hosted DoH endpoint is not on this list: against that, default-deny
// egress is the real containment, and this list is best-effort hardening.
var publicDNSResolvers = []string{
	"1.1.1.1", "1.0.0.1", "2606:4700:4700::1111", "2606:4700:4700::1001", // Cloudflare
	"8.8.8.8", "8.8.4.4", "2001:4860:4860::8888", "2001:4860:4860::8844", // Google
	"9.9.9.9", "149.112.112.112", "2620:fe::fe", "2620:fe::9", // Quad9
	"208.67.222.222", "208.67.220.220", // OpenDNS
	"94.140.14.14", "94.140.15.15", // AdGuard
}

// PublicDNSResolvers returns the addresses containment denies (before the
// exemption for the box's own resolvers is applied).
func PublicDNSResolvers() []net.IP {
	out := make([]net.IP, 0, len(publicDNSResolvers))
	for _, s := range publicDNSResolvers {
		out = append(out, net.ParseIP(s))
	}
	return out
}

// containmentPlan decides which resolver addresses containment denies: every
// candidate except the exempt ones. The exemption is absolute - an address the
// box itself resolves through is never denied, even when it is a public
// resolver (many hosts point resolv.conf straight at 1.1.1.1), because denying
// it would break ALL name resolution for a watched process, allowed names
// included. With containment off, nothing is denied.
func containmentPlan(on bool, candidates, exempt []net.IP) (deny []net.IP) {
	if !on {
		return nil
	}
	ex := map[string]bool{}
	for _, ip := range exempt {
		if ip != nil {
			ex[ip.String()] = true
		}
	}
	for _, ip := range candidates {
		if ip == nil || ex[ip.String()] {
			continue
		}
		deny = append(deny, ip)
	}
	return deny
}

// parseResolvConf returns the nameserver addresses in a resolv.conf body.
// Anything that is not a literal address (a zone-scoped v6 address keeps its
// address part) is ignored.
func parseResolvConf(body string) []net.IP {
	var out []net.IP
	sc := bufio.NewScanner(strings.NewReader(body))
	for sc.Scan() {
		f := strings.Fields(sc.Text())
		if len(f) < 2 || f[0] != "nameserver" {
			continue
		}
		addr := f[1]
		if i := strings.IndexByte(addr, '%'); i >= 0 {
			addr = addr[:i]
		}
		if ip := net.ParseIP(addr); ip != nil {
			out = append(out, ip)
		}
	}
	return out
}

// boxResolversFrom is the box's own resolver set: the local stub addresses
// plus every nameserver the given resolv.conf bodies name.
func boxResolversFrom(resolvConfs ...string) []net.IP {
	seen := map[string]bool{}
	var out []net.IP
	add := func(ip net.IP) {
		if ip == nil || seen[ip.String()] {
			return
		}
		seen[ip.String()] = true
		out = append(out, ip)
	}
	for _, s := range []string{"127.0.0.53", "127.0.0.1", "::1"} {
		add(net.ParseIP(s))
	}
	for _, body := range resolvConfs {
		for _, ip := range parseResolvConf(body) {
			add(ip)
		}
	}
	return out
}

// uniqueNames lowercases, trims and de-duplicates name patterns, dropping
// empties, and returns them sorted so a replace is deterministic.
func uniqueNames(hosts []string) []string {
	seen := map[string]bool{}
	var out []string
	for _, h := range hosts {
		h = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(h), "."))
		if h == "" || seen[h] {
			continue
		}
		seen[h] = true
		out = append(out, h)
	}
	sort.Strings(out)
	return out
}

// ---- start-up preflight -----------------------------------------------------

// MinKernelMajor / MinKernelMinor are the tested kernel floor: the oldest
// kernel the integration suite is run on. The objects are CO-RE and may well
// load on something older, but nothing below this has been shown to enforce,
// so Preflight refuses rather than report a tier that was never proven.
const (
	MinKernelMajor = 6
	MinKernelMinor = 12
)

// ErrUnsupported means the platform has no BPF-LSM enforcer at all (anything
// that is not Linux).
var ErrUnsupported = errors.New("loader: the BPF-LSM enforcer requires Linux")

// Preflight refusals. Each is a distinct sentinel so a caller can say exactly
// why the kernel tier is unavailable.
var (
	// ErrKernelTooOld: the running kernel is below the tested floor.
	ErrKernelTooOld = errors.New("loader: kernel is older than the tested floor")
	// ErrArchUnsupported: no BPF objects are built and tested for this CPU
	// architecture.
	ErrArchUnsupported = errors.New("loader: no tested BPF objects for this architecture")
	// ErrObjectsMissing: the embedded BPF objects are absent (the binary was
	// built without `make bpf`).
	ErrObjectsMissing = errors.New("loader: embedded BPF objects are missing")
	// ErrLSMListUnreadable: the active LSM list cannot be read, so BPF-LSM
	// cannot be shown to be active.
	ErrLSMListUnreadable = errors.New("loader: the kernel's active LSM list cannot be read")
	// ErrNoBTF: the kernel exposes no BTF, so the CO-RE objects cannot be
	// relocated.
	ErrNoBTF = errors.New("loader: kernel BTF is not available")
)

// testedArchs are the architectures the embedded objects are built and run on.
// arm64 objects do not exist yet; when they do, add it here in the same change
// that adds them to the kernel test matrix.
var testedArchs = map[string]bool{"amd64": true}

// preflightEnv is everything Preflight reads from the machine, gathered up
// front so the decision is a pure function.
type preflightEnv struct {
	goos        string
	goarch      string
	release     string // uname -r
	lsmList     string // /sys/kernel/security/lsm
	lsmReadable bool
	haveBTF     bool
	haveObjects bool
}

// parseKernelRelease reads the major and minor from a uname release such as
// "6.12.74+deb13-amd64" or "7.0.0-27-generic".
func parseKernelRelease(rel string) (major, minor int, err error) {
	parts := strings.SplitN(strings.TrimSpace(rel), ".", 3)
	if len(parts) < 2 {
		return 0, 0, fmt.Errorf("loader: cannot read a kernel version from %q", rel)
	}
	major, err = strconv.Atoi(parts[0])
	if err != nil {
		return 0, 0, fmt.Errorf("loader: cannot read a kernel version from %q", rel)
	}
	mi := parts[1]
	end := 0
	for end < len(mi) && mi[end] >= '0' && mi[end] <= '9' {
		end++
	}
	if end == 0 {
		return 0, 0, fmt.Errorf("loader: cannot read a kernel version from %q", rel)
	}
	minor, _ = strconv.Atoi(mi[:end])
	return major, minor, nil
}

// kernelAtLeast reports whether major.minor meets the floor.
func kernelAtLeast(major, minor, wantMajor, wantMinor int) bool {
	if major != wantMajor {
		return major > wantMajor
	}
	return minor >= wantMinor
}

// preflight decides whether the kernel tier can be offered on this machine.
// It fails on the first thing that is missing, most fundamental first, with an
// error that names what to change. An unreadable LSM list is a refusal here
// (stricter than New, which lets the attach stand as its evidence). An unparseable
// kernel release is a refusal - a version that cannot be read cannot be shown
// to meet the floor.
func preflight(e preflightEnv) error {
	if e.goos != "linux" {
		return fmt.Errorf("%w, not %s", ErrUnsupported, e.goos)
	}
	if !testedArchs[e.goarch] {
		return fmt.Errorf("%w: %s (objects are built and tested for amd64 only)", ErrArchUnsupported, e.goarch)
	}
	major, minor, err := parseKernelRelease(e.release)
	if err != nil {
		return fmt.Errorf("%w: %v", ErrKernelTooOld, err)
	}
	if !kernelAtLeast(major, minor, MinKernelMajor, MinKernelMinor) {
		return fmt.Errorf("%w: running %s, need %d.%d or newer", ErrKernelTooOld,
			strings.TrimSpace(e.release), MinKernelMajor, MinKernelMinor)
	}
	if !e.lsmReadable {
		// New tolerates an unreadable list (the attach is then its only
		// evidence), but an LSM program attaches without error on a kernel
		// where bpf is not an active LSM and is then never called. Preflight
		// exists to refuse what cannot be shown, so here unknown is a refusal.
		return fmt.Errorf("%w: %s is unreadable (is securityfs mounted?), so nothing shows the hooks would ever run",
			ErrLSMListUnreadable, lsmListPath)
	}
	if !bpfLSMActive(e.lsmList) {
		return fmt.Errorf("%w (active: %s); the hooks would attach and never run - add bpf to the lsm= kernel parameter and reboot",
			ErrBPFLSMInactive, strings.TrimSpace(e.lsmList))
	}
	if !e.haveBTF {
		return fmt.Errorf("%w (/sys/kernel/btf/vmlinux is missing; the kernel needs CONFIG_DEBUG_INFO_BTF)", ErrNoBTF)
	}
	if !e.haveObjects {
		return fmt.Errorf("%w (run `make bpf` before building)", ErrObjectsMissing)
	}
	return nil
}

// ---- AF_UNIX exact-path allow -----------------------------------------------

// unixPathLen mirrors UNIX_PATH_LEN in net.bpf.c: the fixed sun_path size, and
// the size of a unix_allow key.
const unixPathLen = 108

// ErrNoUnixAllow means the loaded BPF objects predate the AF_UNIX exact-path
// allow (no unix_allow map). Nothing was opened; the caller's socket stays on
// the egress default.
var ErrNoUnixAllow = errors.New("loader: the loaded BPF objects have no unix_allow map (rebuild the objects)")

// unixAllowKey encodes a pathname socket as its unix_allow key: the path bytes
// exactly as the socket is bound, zero padded. It is an exact match by
// construction - no prefix, no subtree, no cleaning - so the caller names the
// one socket it means. A path that would not fit with its terminator, a
// relative path and a path with an embedded NUL (which would be an abstract or
// truncated name in the kernel) are refused.
func unixAllowKey(path string) (key [unixPathLen]byte, err error) {
	if !strings.HasPrefix(path, "/") {
		return key, fmt.Errorf("loader: unix socket path %q is not absolute", path)
	}
	if strings.IndexByte(path, 0) >= 0 {
		return key, fmt.Errorf("loader: unix socket path %q contains a NUL", path)
	}
	if len(path) > unixPathLen-1 {
		return key, fmt.Errorf("loader: unix socket path %q is longer than %d", path, unixPathLen-1)
	}
	copy(key[:], path)
	return key, nil
}

// ---- tree-scoped and path-keyed approvals ------------------------------------

// preauthTreeFlag mirrors PREAUTH_TREE_FLAG in common.bpf.h: set in a preauth
// key's kind when the entry is a target grant scoped to a watch tree, with the
// tree id where a per-process entry carries a tgid.
const preauthTreeFlag uint16 = 0x8000

// pathGrantTarget encodes a path-keyed approval: the kernel kind and the path
// bytes of a path_grant key. Only the two write-class kinds have a path form.
// The path is cleaned (the kernel compares against a resolved path, which
// never has "." or ".." or a trailing slash) and must be absolute and fit the
// kernel's 256-byte path buffer with its terminator. The root is refused: a
// grant names one entry, and "/" is not something to create or delete.
func pathGrantTarget(p enforcer.PreAuth) (kind uint32, data [256]byte, err error) {
	switch p.Kind {
	case enforcer.KindFileWrite, enforcer.KindFileDelete:
		kind = uint32(wireKind(p.Kind))
	default:
		return 0, data, fmt.Errorf("loader: a path preauth is for file-write or file-delete, not %v", p.Kind)
	}
	if !strings.HasPrefix(p.Target, "/") {
		return 0, data, fmt.Errorf("loader: path preauth target %q is not absolute", p.Target)
	}
	if strings.IndexByte(p.Target, 0) >= 0 {
		return 0, data, fmt.Errorf("loader: path preauth target %q contains a NUL", p.Target)
	}
	clean := gopath.Clean(p.Target)
	if clean == "/" {
		return 0, data, errors.New("loader: refusing a path preauth for the filesystem root")
	}
	if len(clean) > 255 {
		return 0, data, fmt.Errorf("loader: path preauth target %q is longer than 255", p.Target)
	}
	copy(data[:], clean)
	return kind, data, nil
}

// ---- port-scoped name allow --------------------------------------------------

// nameAllowPorts mirrors NAME_ALLOW_PORTS in net.bpf.c.
const nameAllowPorts = 4

// MaxNamePorts is the most ports one allowed name pattern can carry.
const MaxNamePorts = nameAllowPorts

type nameAllowPortSet struct {
	n     uint8
	ports [nameAllowPorts]uint16
}

// nameAllowFor validates a port set for an allowed name. No ports means any
// port (the original AllowName meaning). Port 0 is refused inside a set - it
// would silently mean "any port" in the kernel key - and so are duplicates
// beyond the cap; a set larger than the cap is refused rather than truncated,
// since truncating would quietly close ports the caller asked for.
func nameAllowFor(ports []uint16) (nameAllowPortSet, error) {
	var out nameAllowPortSet
	seen := map[uint16]bool{}
	for _, p := range ports {
		if p == 0 {
			return nameAllowPortSet{}, errors.New("loader: port 0 is not a port (pass no ports for any-port)")
		}
		if seen[p] {
			continue
		}
		seen[p] = true
		if int(out.n) == nameAllowPorts {
			return nameAllowPortSet{}, fmt.Errorf("loader: an allowed name takes at most %d ports", nameAllowPorts)
		}
		out.ports[out.n] = p
		out.n++
	}
	return out, nil
}

// ---- adopting existing descendants ---------------------------------------------

// parsePPID reads the parent pid from a /proc/<pid>/stat line. The command
// name (field 2) is in parentheses and may itself contain spaces and
// parentheses, so the fields are counted from the LAST ")".
func parsePPID(stat string) (uint32, bool) {
	i := strings.LastIndexByte(stat, ')')
	if i < 0 {
		return 0, false
	}
	f := strings.Fields(stat[i+1:])
	if len(f) < 2 {
		return 0, false
	}
	n, err := strconv.ParseUint(f[1], 10, 32)
	if err != nil {
		return 0, false
	}
	return uint32(n), true
}

// adoptionCandidates returns the processes that are not yet members of the
// tree but whose ancestry (by parent pid) reaches a member. A chain that
// reaches pid 1 or 0, loops, or runs past any sane depth is not a descendant.
func adoptionCandidates(ppid map[uint32]uint32, member map[uint32]bool) []uint32 {
	var out []uint32
	for pid := range ppid {
		if member[pid] {
			continue
		}
		cur := pid
		for depth := 0; depth < 4096; depth++ {
			parent, ok := ppid[cur]
			if !ok || parent <= 1 || parent == cur {
				break
			}
			if member[parent] {
				out = append(out, pid)
				break
			}
			cur = parent
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i] < out[j] })
	return out
}

// ---- round 4: path guards, rule collapse, process state ----------------------------

// ErrProcessGone means the pid names a process that has already exited
// (including one that exited and was not reaped yet).
var ErrProcessGone = errors.New("loader: the process has exited")

// guardSet is the path_guard content for a set of write-deny rule paths and
// quiet paths: each path and every ancestor directory of it (never "/", which
// cannot be renamed). Value 1 guards a deny rule, 2 guards a quiet path; a
// path that is both, or an ancestor shared by both kinds, takes 2 (the
// stricter: hard and silent).
func guardSet(denys, quiet []string) map[string]uint8 {
	out := map[string]uint8{}
	add := func(p string, val uint8) {
		p = gopath.Clean(p)
		for p != "/" && p != "." && p != "" {
			if out[p] < val {
				out[p] = val
			}
			p = gopath.Dir(p)
		}
	}
	for _, p := range denys {
		if strings.HasPrefix(p, "/") {
			add(p, 1)
		}
	}
	for _, p := range quiet {
		if strings.HasPrefix(p, "/") {
			add(p, 2)
		}
	}
	return out
}

type fileRuleFinal struct {
	path string
	deny bool
}

// collapseFileRules settles a policy's file rules to one verdict per path: a
// deny or quarantine beats an allow for the same path, whatever their order.
// Denies come first in the result and allows last, in a stable order: a
// replace writes over the live policy's slots one at a time, and an allow on an
// ancestor ("allow /a") written before a deny on a descendant ("deny /a/x")
// would open the descendant for as long as the writes in between take, even
// when the old policy and the new one both protect it. With every deny in
// place first, a slot only loosens once nothing the new policy denies can
// still be reached through it.
func collapseFileRules(rules []policy.FileRule) []fileRuleFinal {
	deny := map[string]bool{}
	var order []string
	for _, r := range rules {
		p := gopath.Clean(r.Path)
		if _, seen := deny[p]; !seen {
			order = append(order, p)
			deny[p] = false
		}
		if r.Action != policy.Allow {
			deny[p] = true
		}
	}
	var allows, denies []fileRuleFinal
	for _, p := range order {
		if deny[p] {
			denies = append(denies, fileRuleFinal{p, true})
		} else {
			allows = append(allows, fileRuleFinal{p, false})
		}
	}
	return append(denies, allows...)
}

// egressRank orders exact egress verdicts by strength: deny (2) over
// quarantine (3) over allow (1) over nothing.
func egressRank(v uint8) int {
	switch v {
	case 2:
		return 3
	case 3:
		return 2
	case 1:
		return 1
	}
	return 0
}

// parseStat reads the parent pid and the state letter from /proc/<pid>/stat.
func parseStat(stat string) (ppid uint32, state byte, ok bool) {
	i := strings.LastIndexByte(stat, ')')
	if i < 0 {
		return 0, 0, false
	}
	f := strings.Fields(stat[i+1:])
	if len(f) < 2 || len(f[0]) != 1 {
		return 0, 0, false
	}
	n, err := strconv.ParseUint(f[1], 10, 32)
	if err != nil {
		return 0, 0, false
	}
	return uint32(n), f[0][0], true
}

// parseStartTime reads field 22 (starttime, clock ticks since boot) from the
// text of /proc/<pid>/stat. Together with the pid it names one process: a
// later process given the same pid starts at a different time.
func parseStartTime(stat string) (uint64, bool) {
	i := strings.LastIndexByte(stat, ')')
	if i < 0 {
		return 0, false
	}
	f := strings.Fields(stat[i+1:])
	// f[0] is field 3 (state), so field 22 is f[19].
	if len(f) < 20 {
		return 0, false
	}
	n, err := strconv.ParseUint(f[19], 10, 64)
	if err != nil {
		return 0, false
	}
	return n, true
}

// kallsymAddr finds a symbol's address in the text of /proc/kallsyms (0 when
// absent or hidden).
func kallsymAddr(kallsyms, name string) uint64 {
	suffix := " " + name
	for _, line := range strings.Split(kallsyms, "\n") {
		if !strings.HasSuffix(line, suffix) {
			continue
		}
		f := strings.Fields(line)
		if len(f) != 3 || f[2] != name {
			continue
		}
		v, err := strconv.ParseUint(f[0], 16, 64)
		if err != nil {
			return 0
		}
		return v
	}
	return 0
}

// parseSqThread reads an fdinfo. isRing is true for an io_uring set up with
// SQPOLL (it has an SqThread line); ok is true when that line names a thread.
func parseSqThread(fdinfo string) (tid uint32, isRing, ok bool) {
	for _, line := range strings.Split(fdinfo, "\n") {
		v, found := strings.CutPrefix(line, "SqThread:")
		if !found {
			continue
		}
		v = strings.TrimSpace(v)
		n, err := strconv.ParseInt(v, 10, 64)
		if err != nil || n <= 0 || n > 1<<31 {
			return 0, true, false
		}
		return uint32(n), true, true
	}
	return 0, false, false
}
