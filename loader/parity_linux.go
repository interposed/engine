//go:build linux

// The platform-extension surface of the loader: what a daemon that used to
// drive its own BPF-LSM layer needs in order to stand on this engine instead.
//
//   - egress handles: a per-session allow-list for an egress-only tree
//   - silent path deny: off-limits files, refused without an event
//   - deny by name, and encrypted-DNS containment
//   - policy replace: Reset and Reprogram
//   - Preflight: an explicit start-up refusal
//
// Everything here is additive. The pure decisions live in parity.go.
package loader

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"io/fs"
	"net"
	"os"
	gopath "path"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"time"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
	"golang.org/x/sys/unix"

	"github.com/interposed/engine/compile"
	"github.com/interposed/engine/enforcer"
	"github.com/interposed/engine/policy"
)

// ---- Preflight ---------------------------------------------------------------

// Preflight reports, without loading anything, whether New can offer a real
// kernel tier on this machine. It returns nil when it can, or an error that
// wraps one of ErrUnsupported, ErrArchUnsupported, ErrKernelTooOld,
// ErrBPFLSMInactive, ErrNoBTF or ErrObjectsMissing and says what to change.
// New itself is unchanged: it still performs only its own BPF-LSM check, so a
// caller that wants the stricter refusal calls Preflight first.
func Preflight() error {
	e := preflightEnv{goos: runtime.GOOS, goarch: runtime.GOARCH}
	var u unix.Utsname
	if err := unix.Uname(&u); err == nil {
		e.release = unix.ByteSliceToString(u.Release[:])
	}
	if b, err := os.ReadFile(lsmListPath); err == nil {
		e.lsmList, e.lsmReadable = string(b), true
	}
	if _, err := os.Stat("/sys/kernel/btf/vmlinux"); err == nil {
		e.haveBTF = true
	}
	e.haveObjects = true
	for _, name := range objectNames {
		if _, err := objects.ReadFile("objs/" + name); err != nil {
			e.haveObjects = false
		}
	}
	return preflight(e)
}

// ---- generation recorder (Reprogram) ----------------------------------------

// keyBytes is the kernel byte form of a map key struct (the targets are
// little-endian), used as the recorder's map key.
func keyBytes(key any) string {
	var b bytes.Buffer
	_ = binary.Write(&b, binary.LittleEndian, key)
	return b.String()
}

// note records that key was written to mapName in the current generation.
// Caller holds l.mu. A no-op outside a Reprogram.
func (l *Loader) note(mapName string, key any) {
	if l.rec == nil {
		return
	}
	set := l.rec[mapName]
	if set == nil {
		set = map[string]bool{}
		l.rec[mapName] = set
	}
	set[keyBytes(key)] = true
}

// noted reports whether key was already written this generation. Caller holds
// l.mu.
func (l *Loader) noted(mapName string, key any) bool {
	return l.rec != nil && l.rec[mapName][keyBytes(key)]
}

// noteLocked is note for callers that do not hold l.mu.
func (l *Loader) noteLocked(mapName string, key any) {
	l.mu.Lock()
	l.note(mapName, key)
	l.mu.Unlock()
}

// keptBits are the verdict bits on id that are NOT policy and so survive a
// policy replace: a DenyBinary deny and a quiet-deny seal. Caller holds l.mu.
func (l *Loader) keptBits(id enforcer.FileID) uint32 {
	// The quiet seal always survives: besides the inodes the loader sealed
	// itself, the kernel seals an inode that arrives at a listed path, and the
	// loader has no record of those. Only UnquietDenyPath lifts a quiet seal.
	keep := idQuietDenied | idAliased // both set by the kernel, neither is policy
	if l.binDenyHolds(id) {
		keep |= idDenied
	}
	return keep
}

// policyMaps are the maps a compiled policy (Program / ResolveAndProgram) and
// the individual policy setters write. Reset and Reprogram replace exactly
// these. Not in the set, and so untouched by a replace: the watch set and
// egress handles with their allow-lists, preauth grants, protected pids, the
// learn plane, posture (observe, stop-protect, the unlock window), the
// DenyBinary denies, the quiet-deny list, and the name-deny set with
// containment (which has its own replace, SetNameDenies).
var policyMaps = []string{
	"verdict_by_id",
	"file_paths",
	"egress_verdict",
	"egress_cidr_deny",
	"egress_cidr_allow",
	"egress_learned",
	"dns_allowed_names",
	"sni_denied_names",
	"unix_allow",
	"conf_paths",
}

// mapKeys returns every key currently in m, in kernel byte form.
func mapKeys(m *ebpf.Map) ([]string, error) {
	var out []string
	var k, v []byte
	it := m.Iterate()
	for it.Next(&k, &v) {
		out = append(out, string(k))
	}
	return out, it.Err()
}

// snapshotPolicy captures the keys of every policy map.
func (l *Loader) snapshotPolicy() (map[string][]string, error) {
	snap := map[string][]string{}
	for _, name := range policyMaps {
		m := l.maps[name]
		if m == nil {
			return nil, fmt.Errorf("loader: %s missing", name)
		}
		keys, err := mapKeys(m)
		if err != nil {
			return nil, fmt.Errorf("loader: read %s: %w", name, err)
		}
		snap[name] = keys
	}
	return snap, nil
}

// dropStale removes every key in before that the current generation did not
// write. An inode that carries non-policy bits (DenyBinary, quiet-deny) keeps
// exactly those. It then re-derives the read-seal fast-path flag from what is
// left. Caller holds l.progMu, and l.rec is the generation to keep.
func (l *Loader) dropStale(before map[string][]string) error {
	l.mu.Lock()
	// Two passes: every stale ALLOW goes before any stale DENY. Removing a
	// stale deny while a stale allow for the same thing is still in a map
	// would, for a moment, allow what the old policy denied and the new one
	// does not allow either.
	for pass := 0; pass < 2; pass++ {
		if err := l.dropStalePass(before, pass); err != nil {
			l.mu.Unlock()
			return err
		}
	}
	err := l.rearmReadSealLocked()
	if err == nil {
		err = l.rearmConfLocked()
	}
	l.mu.Unlock()
	if err != nil {
		return err
	}
	return l.syncGuards()
}

// staleIsDeny classifies a stale entry: true = it denies (removed in the
// second pass), false = it allows.
func staleIsDeny(mapName string, value []byte) bool {
	switch mapName {
	case "egress_cidr_deny", "sni_denied_names", "conf_paths":
		return true
	case "egress_verdict", "file_paths":
		return len(value) > 0 && value[0] != 1
	}
	return false
}

func (l *Loader) dropStalePass(before map[string][]string, pass int) error {
	// Order matters for the learned set. The kernel's DNS observer keeps
	// writing egress_learned for as long as a name is in dns_allowed_names, so
	// the names are trimmed FIRST and the learned set is then read afresh
	// (not taken from the snapshot made before programming): an address
	// learned for an old name while the replace was running is trimmed too.
	order := append([]string{"dns_allowed_names"}, policyMaps...)
	done := map[string]bool{}
	for _, name := range order {
		if done[name] {
			continue
		}
		done[name] = true
		m := l.maps[name]
		written := l.rec[name]
		keys := before[name]
		if name == "egress_learned" {
			fresh, err := mapKeys(m)
			if err != nil {
				return fmt.Errorf("loader: read %s: %w", name, err)
			}
			keys = fresh
		}
		for _, k := range keys {
			if written[k] {
				continue
			}
			kb := []byte(k)
			if name == "verdict_by_id" {
				id := enforcer.FileID{
					Dev: binary.LittleEndian.Uint64(kb[0:8]),
					Ino: binary.LittleEndian.Uint64(kb[8:16]),
				}
				var cur uint32
				if err := m.Lookup(kb, &cur); err != nil {
					continue
				}
				keep := cur & l.keptBits(id)
				if pass == 0 {
					// first pass: only the allow bits go
					keep = cur &^ (idAllowExec | idAllowOpen)
				}
				if keep == cur {
					continue
				}
				if keep != 0 {
					if err := m.Update(kb, keep, ebpf.UpdateAny); err != nil {
						return fmt.Errorf("loader: trim %s: %w", name, err)
					}
					continue
				}
			} else {
				var val []byte
				if err := m.Lookup(kb, &val); err != nil {
					continue // already gone
				}
				if staleIsDeny(name, val) != (pass == 1) {
					continue
				}
			}
			if err := m.Delete(kb); err != nil && !errors.Is(err, ebpf.ErrKeyNotExist) {
				return fmt.Errorf("loader: clear %s: %w", name, err)
			}
		}
	}
	return nil
}

// rearmReadSealLocked sets have_read_denied from the verdict map as it stands:
// armed while any inode is read-sealed or quiet-denied. Caller holds l.mu.
func (l *Loader) rearmReadSealLocked() error {
	m := l.maps["verdict_by_id"]
	if m == nil {
		return errors.New("loader: verdict_by_id missing")
	}
	var (
		k   fileID
		v   uint32
		any bool
	)
	it := m.Iterate()
	for it.Next(&k, &v) {
		if v&(idReadDenied|idQuietDenied) != 0 {
			any = true
			break
		}
	}
	if err := it.Err(); err != nil {
		return err
	}
	return l.setHaveReadDenied(any)
}

// Reset clears the programmed policy: every inode allow / deny / seal a policy
// wrote, the file path rules, the exact and CIDR egress rules, the learned
// address set, the allowed DNS names and the SNI denies; and it returns both
// defaults (egress, file write) to their unprogrammed state, which is DENY.
// After Reset a watched process is held fail-closed until a policy is
// programmed again.
//
// It keeps everything that is not policy: watched processes stay watched (with
// their egress handles and those handles' allow-lists), preauth grants,
// protected pids, learn state, posture, DenyBinary denies, quiet-deny paths and
// the name-deny set. Reset then Program is a replace with a closed gap in
// between; Reprogram is the gapless form.
func (l *Loader) Reset() error {
	l.progMu.Lock()
	defer l.progMu.Unlock()
	// Close the defaults first, so nothing the clear removes can fall through
	// to a default-allow on the way.
	for _, name := range []string{"default_egress", "file_write_default"} {
		m := l.maps[name]
		if m == nil {
			return fmt.Errorf("loader: %s missing", name)
		}
		if err := m.Update(uint32(0), uint8(0), ebpf.UpdateAny); err != nil {
			return err
		}
	}
	before, err := l.snapshotPolicy()
	if err != nil {
		return err
	}
	l.mu.Lock()
	l.rec = map[string]map[string]bool{} // an empty generation: everything is stale
	l.mu.Unlock()
	defer func() {
		l.mu.Lock()
		l.rec = nil
		l.mu.Unlock()
	}()
	return l.dropStale(before)
}

// Reprogram replaces the programmed policy with me, without a window in which
// a rule that is in BOTH the old and the new policy is absent. It programs the
// new policy over the old one (a rule whose verdict changed flips in place),
// resolves the deferred host rules exactly as Program + ResolveAndProgram
// would, and only then removes what the new policy did not write. A rule that
// was dropped therefore stays in force until the new policy is fully in - the
// replace is not atomic, but it never passes through a state weaker than both
// policies' union on the deny side or stricter than their union on the allow
// side.
//
// It replaces the same state Reset clears and keeps the same state Reset keeps.
// On an error the old policy has not been trimmed: the maps hold the old policy
// plus whatever part of the new one was written. A nil resolve uses
// DefaultHostResolver. The returns are ResolveAndProgram's.
func (l *Loader) Reprogram(me *compile.MapEntries, resolve HostResolver) (unresolvable, failed []policy.EgressRule, err error) {
	if me == nil {
		return nil, nil, errors.New("loader: nil map entries")
	}
	l.progMu.Lock()
	defer l.progMu.Unlock()
	before, err := l.snapshotPolicy()
	if err != nil {
		return nil, nil, err
	}
	l.mu.Lock()
	l.rec = map[string]map[string]bool{}
	l.mu.Unlock()
	defer func() {
		l.mu.Lock()
		l.rec = nil
		l.mu.Unlock()
	}()
	// Tighten, write every rule (literal, then resolved hosts), and only then
	// loosen: a destination both policies deny is never reachable in between.
	deferred, err := l.program(me, false)
	if err != nil {
		return nil, nil, err
	}
	unresolvable, failed, err = l.ResolveAndProgram(deferred, resolve)
	if err != nil {
		return unresolvable, failed, err
	}
	if err := l.applyPendingDowngrades(); err != nil {
		return unresolvable, failed, err
	}
	if err := l.loosen(me); err != nil {
		return unresolvable, failed, err
	}
	return unresolvable, failed, l.dropStale(before)
}

// ---- egress handles ----------------------------------------------------------

// handleKey mirrors struct handle_key in net.bpf.c.
type handleKey struct {
	Handle uint32
	Family uint16
	Port   uint16
	Addr   [16]byte
}

// handleKeys expands ip:port under handle into its map keys: one for a v6
// address, two for a v4 address (the AF_INET key and its NAT64 form), like
// egress().
func handleKeys(handle uint32, ip net.IP, port uint16) ([]handleKey, error) {
	if v4 := ip.To4(); v4 != nil {
		a := handleKey{Handle: handle, Family: afINET, Port: port}
		copy(a.Addr[:4], v4)
		b := handleKey{Handle: handle, Family: afINET6, Port: port}
		copy(b.Addr[:12], nat64Prefix[:])
		copy(b.Addr[12:16], v4)
		return []handleKey{a, b}, nil
	}
	v6 := ip.To16()
	if v6 == nil {
		return nil, fmt.Errorf("loader: bad ip %v", ip)
	}
	k := handleKey{Handle: handle, Family: afINET6, Port: port}
	copy(k.Addr[:], v6)
	return []handleKey{k}, nil
}

// WatchEgressHandle marks pid and its descendants EGRESS-ONLY under an egress
// handle (>= MinEgressHandle): their IP egress is resolved against that
// handle's own allow-list (AllowEgressFor) and everything else is denied. The
// machine-global allow sources - allow rules, the learned set, the egress
// default, per-pid preauth - are NOT consulted for them. The machine-global
// denies (exact, CIDR, by name, containment, quarantine) and both floors
// (link-local, hard; private ranges, posture-gated) still apply first. The
// handle is inherited at fork exactly like the watch mark. A handle that was
// cleared is refused with ErrHandleRetired.
func (l *Loader) WatchEgressHandle(pid, handle uint32) error {
	if pid == 0 {
		return errors.New("loader: watch-egress-handle needs a pid")
	}
	l.mu.Lock()
	err := l.handles.usable(handle)
	l.mu.Unlock()
	if err != nil {
		return err
	}
	return l.setWatch(pid, watchEgress, handle)
}

// AllowEgressFor adds ip:port to handle's allow-list. port 0 means any port.
// The caller passes an already-clamped set: the kernel still ranks every
// machine deny and both floors above this list, so an address the box denies,
// a link-local address or (for the egress-only processes a handle tags) a
// private-range address stays unreachable whatever is listed here.
func (l *Loader) AllowEgressFor(handle uint32, ip net.IP, port uint16) error {
	m := l.maps["egress_handle_allow"]
	if m == nil {
		return errors.New("loader: egress_handle_allow missing")
	}
	keys, err := handleKeys(handle, ip, port)
	if err != nil {
		return err
	}
	// The usable-check and the writes are one critical section with
	// ClearEgressHandle's retire-and-sweep: an allow can never land under a
	// handle after it was retired and swept (an orphan still tagged with the
	// handle would otherwise regain an address).
	l.mu.Lock()
	defer l.mu.Unlock()
	if err := l.handles.usable(handle); err != nil {
		return err
	}
	for _, k := range keys {
		if err := m.Update(k, uint8(1), ebpf.UpdateAny); err != nil {
			return err
		}
	}
	return nil
}

// ForgetEgressFor removes one ip:port from handle's allow-list. Removing an
// absent entry is a no-op.
func (l *Loader) ForgetEgressFor(handle uint32, ip net.IP, port uint16) error {
	m := l.maps["egress_handle_allow"]
	if m == nil {
		return errors.New("loader: egress_handle_allow missing")
	}
	keys, err := handleKeys(handle, ip, port)
	if err != nil {
		return err
	}
	for _, k := range keys {
		if err := m.Delete(k); err != nil && !errors.Is(err, ebpf.ErrKeyNotExist) {
			return err
		}
	}
	return nil
}

// AllowEgressHostsFor resolves each host (a DNS name or a literal IP) and adds
// its addresses to handle's allow-list on each of ports (DefaultHandlePorts
// when ports is empty). It returns the hosts that did not resolve; those are
// simply not reachable (default-deny), which is the safe direction. A nil
// resolve uses DefaultHostResolver. Resolution is point-in-time.
func (l *Loader) AllowEgressHostsFor(handle uint32, hosts []string, ports []uint16, resolve HostResolver) (failed []string, err error) {
	if resolve == nil {
		resolve = DefaultHostResolver
	}
	if len(ports) == 0 {
		ports = DefaultHandlePorts
	}
	for _, host := range hosts {
		host = strings.TrimSpace(host)
		if host == "" {
			continue
		}
		var ips []net.IP
		if ip := net.ParseIP(host); ip != nil {
			ips = []net.IP{ip}
		} else {
			ips, _ = resolve(host)
		}
		if len(ips) == 0 {
			failed = append(failed, host)
			continue
		}
		for _, ip := range ips {
			for _, port := range ports {
				if err := l.AllowEgressFor(handle, ip, port); err != nil {
					return failed, err
				}
			}
		}
	}
	return failed, nil
}

// ClearEgressHandle evicts handle's whole allow-list and RETIRES the handle:
// it can no longer be watched under or programmed. A process still tagged with
// it (an orphan of the torn-down session) is left with an empty allow-list, so
// all of its egress is denied.
func (l *Loader) ClearEgressHandle(handle uint32) error {
	m := l.maps["egress_handle_allow"]
	if m == nil {
		return errors.New("loader: egress_handle_allow missing")
	}
	if handle < MinEgressHandle {
		return fmt.Errorf("loader: egress handle %d is not usable (handles start at %d)", handle, MinEgressHandle)
	}
	// Retire and sweep under the lock AllowEgressFor writes under.
	l.mu.Lock()
	defer l.mu.Unlock()
	l.handles.retire(handle)
	var (
		k    handleKey
		v    uint8
		gone []handleKey
	)
	it := m.Iterate()
	for it.Next(&k, &v) {
		if k.Handle == handle {
			gone = append(gone, k)
		}
	}
	if err := it.Err(); err != nil {
		return err
	}
	for _, kk := range gone {
		if err := m.Delete(kk); err != nil && !errors.Is(err, ebpf.ErrKeyNotExist) {
			return err
		}
	}
	return nil
}

// EgressHandleOf returns the egress handle pid is tagged with (0 = none).
func (l *Loader) EgressHandleOf(pid uint32) (handle uint32, ok bool) {
	v, present, err := l.watchOf(pid)
	if err != nil || !present || v.Mode != watchEgress {
		return 0, false
	}
	return v.Handle, true
}

// ---- silent path deny ---------------------------------------------------------

// QuietDenyPath puts path on the silent deny list: a fully watched process may
// not open it (read or write), receive an fd to it, map it, or use an fd it
// already holds, and the refusal emits NO event. It is hard in either posture.
// Unwatched processes are untouched.
//
// Two things are written. The path itself (exact match, not a subtree) goes
// into quiet_paths, which covers a file that does not exist yet or is later
// re-created under the same name. And whatever inode the path names NOW is
// sealed, so the file stays off limits through a rename or a hardlink alias.
// A missing file is not an error: only the path half is written.
func (l *Loader) QuietDenyPath(path string) error {
	m := l.maps["quiet_paths"]
	if m == nil {
		return errors.New("loader: quiet_paths missing")
	}
	k, clean, err := quietPathKey(path)
	if err != nil {
		return err
	}
	id, serr := statID(clean)
	if serr != nil || id.Zero() {
		id = enforcer.FileID{}
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if prev, ok := l.quiet[clean]; ok && !prev.Zero() && prev != id {
		delete(l.quiet, clean)
		if err := l.unsealQuietLocked(prev); err != nil {
			return err
		}
	}
	if err := m.Update(k, uint8(1), ebpf.UpdateAny); err != nil {
		return err
	}
	if l.quiet == nil {
		l.quiet = map[string]enforcer.FileID{}
	}
	l.quiet[clean] = id
	if !id.Zero() {
		if err := l.setVerdictRaw(id, idQuietDenied); err != nil {
			return err
		}
		// The per-read hooks only look at an inode while this flag is armed.
		if err := l.setHaveReadDenied(true); err != nil {
			return err
		}
	}
	if err := l.setFlag("have_quiet_paths", true); err != nil {
		return err
	}
	return l.syncGuardsLocked()
}

// UnquietDenyPath takes path off the silent deny list: the path entry, and the
// seal on the inode that was recorded when it was added (even if the file has
// since moved).
func (l *Loader) UnquietDenyPath(path string) error {
	m := l.maps["quiet_paths"]
	if m == nil {
		return errors.New("loader: quiet_paths missing")
	}
	k, clean, err := quietPathKey(path)
	if err != nil {
		return err
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if err := m.Delete(k); err != nil && !errors.Is(err, ebpf.ErrKeyNotExist) {
		return err
	}
	prev, ok := l.quiet[clean]
	delete(l.quiet, clean)
	if ok && !prev.Zero() {
		if err := l.unsealQuietLocked(prev); err != nil {
			return err
		}
	}
	// The kernel seals an inode that arrives at a listed path after the rule
	// was added (see quiet_seal in file.bpf.c); lift that one too, if the path
	// names a different file now.
	if cur, serr := statID(clean); serr == nil && !cur.Zero() && cur != prev {
		if err := l.unsealQuietLocked(cur); err != nil {
			return err
		}
	}
	if len(l.quiet) == 0 {
		if err := l.setFlag("have_quiet_paths", false); err != nil {
			return err
		}
	}
	return l.syncGuardsLocked()
}

// ConfidentialPath makes path read-confidential by NAME as well as by inode:
// besides sealing the file the path names now (ID_READ_DENIED, as
// ReadDenyInode does), it lists the path, so a file that ARRIVES there later -
// created, renamed or exchanged over it, hardlinked to it, by any process -
// is sealed by the kernel, and a watched open of the path is judged as a
// read-sealed open whatever file it finds. That is what keeps a secret that
// is rotated the usual way (write a temp file and rename it over, or delete
// and re-create) out of reach. It is policy: Program writes it for every file
// rule marked Confidential, and Reset and Reprogram replace it.
func (l *Loader) ConfidentialPath(path string) error {
	m := l.maps["conf_paths"]
	if m == nil {
		return errors.New("loader: conf_paths missing")
	}
	k, clean, err := quietPathKey(path)
	if err != nil {
		return err
	}
	l.mu.Lock()
	if err := m.Update(k, uint8(2), ebpf.UpdateAny); err != nil {
		l.mu.Unlock()
		return err
	}
	l.note("conf_paths", k)
	if err := l.setFlag("have_conf_paths", true); err != nil {
		l.mu.Unlock()
		return err
	}
	l.mu.Unlock()
	// The file there now. A directory is never sealed (that would hide the
	// directory itself); its name entry is enough.
	if fi, lerr := os.Lstat(clean); lerr == nil && fi.Mode().IsRegular() {
		if id, serr := statID(clean); serr == nil && !id.Zero() {
			if err := l.setVerdict(id, idReadDenied); err != nil {
				return err
			}
			return l.setHaveReadDenied(true)
		}
	}
	return nil
}

// ForgetConfidentialPath takes path off the confidential name list. The seal
// on whatever inode it named stays until the policy that wrote it is replaced
// (Reset, Reprogram) or ReadDenyInode's counterpart lifts it.
func (l *Loader) ForgetConfidentialPath(path string) error {
	m := l.maps["conf_paths"]
	if m == nil {
		return errors.New("loader: conf_paths missing")
	}
	k, _, err := quietPathKey(path)
	if err != nil {
		return err
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if err := m.Delete(k); err != nil && !errors.Is(err, ebpf.ErrKeyNotExist) {
		return err
	}
	return l.rearmConfLocked()
}

// rearmConfLocked sets have_conf_paths from what conf_paths holds. Caller holds
// l.mu.
func (l *Loader) rearmConfLocked() error {
	m := l.maps["conf_paths"]
	if m == nil {
		return nil
	}
	var k, v []byte
	it := m.Iterate()
	any := it.Next(&k, &v)
	if err := it.Err(); err != nil {
		return err
	}
	return l.setFlag("have_conf_paths", any)
}

// QuietDeniedPaths lists the paths on the silent deny list.
func (l *Loader) QuietDeniedPaths() []string {
	l.mu.Lock()
	defer l.mu.Unlock()
	out := make([]string, 0, len(l.quiet))
	for p := range l.quiet {
		out = append(out, p)
	}
	return out
}

// unsealQuietLocked clears the quiet seal on id unless another listed path
// still names it. Caller holds l.mu.
func (l *Loader) unsealQuietLocked(id enforcer.FileID) error {
	for _, q := range l.quiet {
		if q == id {
			return nil
		}
	}
	return l.clearVerdict(fileID{Dev: id.Dev, Ino: id.Ino}, idQuietDenied)
}

// quietPathKey encodes path as its exact quiet_paths entry.
func quietPathKey(path string) (filePathKey, string, error) {
	clean := gopath.Clean(path)
	if clean == "/" {
		return filePathKey{}, "", errors.New("loader: refusing to quiet-deny the filesystem root")
	}
	entries, err := filePathKeys(clean)
	if err != nil {
		return filePathKey{}, "", err
	}
	// filePathKeys returns the exact entry first, then the subtree entry.
	return filePathKey{PrefixLen: entries[0].bits, Path: entries[0].data}, clean, nil
}

// setFlag writes a one-slot u8 flag map.
func (l *Loader) setFlag(mapName string, on bool) error {
	m := l.maps[mapName]
	if m == nil {
		return fmt.Errorf("loader: %s missing", mapName)
	}
	v := uint8(0)
	if on {
		v = 1
	}
	return m.Update(uint32(0), v, ebpf.UpdateAny)
}

// ---- deny by name, and containment ---------------------------------------------

// nameDenyKeys are the egress_name_deny keys for ip: the address, plus the
// NAT64 form of a v4 address. Port is 0 (a name denies an address, not a port).
func nameDenyKeys(ip net.IP) ([]egressKey, error) {
	if v4 := ip.To4(); v4 != nil {
		var a, b egressKey
		a.Family = afINET
		copy(a.Addr[:4], v4)
		b.Family = afINET6
		copy(b.Addr[:12], nat64Prefix[:])
		copy(b.Addr[12:16], v4)
		return []egressKey{a, b}, nil
	}
	v6 := ip.To16()
	if v6 == nil {
		return nil, fmt.Errorf("loader: bad ip %v", ip)
	}
	var k egressKey
	k.Family = afINET6
	copy(k.Addr[:], v6)
	return []egressKey{k}, nil
}

// staticDenyAdd / staticDenyDel reference-count a never-expiring address deny
// in egress_name_deny, so an address two sources deny (a denied name that
// resolves to a contained resolver, two names on one CDN address) is only
// lifted when the last of them goes. Caller holds l.mu.
func (l *Loader) staticDenyAdd(ip net.IP) error {
	m := l.maps["egress_name_deny"]
	if m == nil {
		return errors.New("loader: egress_name_deny missing")
	}
	keys, err := nameDenyKeys(ip)
	if err != nil {
		return err
	}
	if l.static == nil {
		l.static = map[string]int{}
	}
	l.static[ip.String()]++
	for _, k := range keys {
		if err := m.Update(k, uint64(0), ebpf.UpdateAny); err != nil {
			return err
		}
	}
	return nil
}

func (l *Loader) staticDenyDel(ip net.IP) error {
	m := l.maps["egress_name_deny"]
	if m == nil {
		return errors.New("loader: egress_name_deny missing")
	}
	s := ip.String()
	if l.static[s] > 1 {
		l.static[s]--
		return nil
	}
	delete(l.static, s)
	keys, err := nameDenyKeys(ip)
	if err != nil {
		return err
	}
	for _, k := range keys {
		if err := m.Delete(k); err != nil && !errors.Is(err, ebpf.ErrKeyNotExist) {
			return err
		}
	}
	return nil
}

// armNameDenyLocked sets dns_deny_cfg[0]: armed while any denied name or
// static address exists. Disarming also empties the observed set, so entries
// the observer wrote for a deny set that no longer exists cannot come back to
// life if denies are added again later. Caller holds l.mu.
func (l *Loader) armNameDenyLocked() error {
	m := l.maps["dns_deny_cfg"]
	if m == nil {
		return errors.New("loader: dns_deny_cfg missing")
	}
	on := len(l.nameDeny) > 0 || len(l.static) > 0
	v := uint8(0)
	if on {
		v = 1
		if err := l.defaultResolversLocked(); err != nil {
			return err
		}
	}
	if err := m.Update(uint32(0), v, ebpf.UpdateAny); err != nil {
		return err
	}
	if !on {
		return l.flushObservedNameDenies()
	}
	return nil
}

// NameDenyOverflow reports whether the observed name-deny table filled up.
// While it is set, the egress DEFAULT allows nothing for watched processes
// (explicit allows still work): entries that should be in the table are not.
// SweepNameDenies clears it once expired entries have made room;
// FlushObservedNameDenies clears it at once.
func (l *Loader) NameDenyOverflow() bool {
	m := l.maps["dns_deny_cfg"]
	if m == nil {
		return false
	}
	var v uint8
	_ = m.Lookup(uint32(2), &v)
	return v == 1
}

// FlushObservedNameDenies empties the observed name-deny table (the entries
// the kernel wrote from DNS answers) and clears the overflow state. Static
// denies (eager resolution, containment) are untouched.
func (l *Loader) FlushObservedNameDenies() error {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.flushObservedNameDenies()
}

func (l *Loader) flushObservedNameDenies() error {
	if cfg := l.maps["dns_deny_cfg"]; cfg != nil {
		defer func() { _ = cfg.Update(uint32(2), uint8(0), ebpf.UpdateAny) }()
	}
	m := l.maps["egress_name_deny_obs"]
	if m == nil {
		return errors.New("loader: egress_name_deny_obs missing")
	}
	var (
		k    egressKey
		v    uint64
		keys []egressKey
	)
	it := m.Iterate()
	for it.Next(&k, &v) {
		keys = append(keys, k)
	}
	for _, kk := range keys {
		_ = m.Delete(kk)
	}
	return nil
}

// DenyName adds a DNS name pattern to the deny set: exact ("api.example.com")
// or a leading wildcard ("*.example.com": one or more leading labels, never
// the apex). From then on, when a watched process receives a DNS answer whose
// question matches, the kernel denies each answer address for the record's TTL
// clamped to 300..3600 seconds, and learns nothing from that answer even if
// the name is also allowed. With a resolver, a CONCRETE name is also resolved
// now and its current addresses denied until the name is removed, so the deny
// bites immediately rather than at the process's next lookup; resolve may be
// nil to skip that (a wildcard is never resolved). DenyName does not turn on
// containment - SetNameDenies does both, SetDNSContainment is the switch.
func (l *Loader) DenyName(host string, resolve HostResolver) error {
	names := uniqueNames([]string{host})
	if len(names) != 1 {
		return fmt.Errorf("loader: empty dns name pattern %q", host)
	}
	name := names[0]
	if err := l.nameEntry("dns_denied_names", name, uint8(2), false); err != nil {
		return err
	}
	var ips []net.IP
	if resolve != nil && !strings.HasPrefix(name, "*.") {
		ips, _ = resolve(name) // a failed resolve leaves the name to the observer
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	// Replace this name's eager addresses: add the new set before dropping the
	// old one, so an address in both is never briefly reachable.
	old := l.nameDeny[name]
	for _, ip := range ips {
		if err := l.staticDenyAdd(ip); err != nil {
			return err
		}
	}
	for _, ip := range old {
		if err := l.staticDenyDel(ip); err != nil {
			return err
		}
	}
	if l.nameDeny == nil {
		l.nameDeny = map[string][]net.IP{}
	}
	l.nameDeny[name] = ips
	return l.armNameDenyLocked()
}

// UndenyName removes a name pattern from the deny set and lifts the addresses
// DenyName resolved for it. Addresses the OBSERVER denied for it are keyed by
// address alone and run out on their own expiry (at most an hour);
// ForgetNameDeny lifts one at once.
func (l *Loader) UndenyName(host string) error {
	names := uniqueNames([]string{host})
	if len(names) != 1 {
		return fmt.Errorf("loader: empty dns name pattern %q", host)
	}
	name := names[0]
	if err := l.nameEntry("dns_denied_names", name, uint8(2), true); err != nil {
		return err
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	for _, ip := range l.nameDeny[name] {
		if err := l.staticDenyDel(ip); err != nil {
			return err
		}
	}
	delete(l.nameDeny, name)
	return l.armNameDenyLocked()
}

// DeniedNames lists the name patterns in the deny set.
func (l *Loader) DeniedNames() []string {
	l.mu.Lock()
	defer l.mu.Unlock()
	out := make([]string, 0, len(l.nameDeny))
	for n := range l.nameDeny {
		out = append(out, n)
	}
	return uniqueNames(out)
}

// SetNameDenies REPLACES the deny-by-name set with hosts: names no longer
// listed are removed (with their eager addresses), every listed name is added
// and - when it is concrete - re-resolved, and containment is turned on exactly
// when the set is non-empty, exempting the box's own resolvers. It returns the
// concrete names that did not resolve; they are still denied by name, through
// the observer. A nil resolve uses DefaultHostResolver.
func (l *Loader) SetNameDenies(hosts []string, resolve HostResolver) (unresolved []string, err error) {
	if resolve == nil {
		resolve = DefaultHostResolver
	}
	want := uniqueNames(hosts)
	wantSet := map[string]bool{}
	for _, n := range want {
		wantSet[n] = true
	}
	for _, n := range l.DeniedNames() {
		if !wantSet[n] {
			if err := l.UndenyName(n); err != nil {
				return nil, err
			}
		}
	}
	for _, n := range want {
		if err := l.DenyName(n, resolve); err != nil {
			return unresolved, err
		}
		if !strings.HasPrefix(n, "*.") {
			l.mu.Lock()
			none := len(l.nameDeny[n]) == 0
			l.mu.Unlock()
			if none {
				unresolved = append(unresolved, n)
			}
		}
	}
	return unresolved, l.SetDNSContainment(len(want) > 0, nil)
}

// ForgetNameDeny lifts the OBSERVED deny on one address (and its NAT64 form):
// the entry the kernel wrote when a denied name resolved to it. It is what a
// name moving from denied to allowed needs, since an observed entry would
// otherwise keep the now-allowed host blocked until its expiry. A static deny
// on the same address (a still-denied name, a contained resolver) is not
// touched.
func (l *Loader) ForgetNameDeny(ip net.IP) error {
	m := l.maps["egress_name_deny_obs"]
	if m == nil {
		return errors.New("loader: egress_name_deny_obs missing")
	}
	keys, err := nameDenyKeys(ip)
	if err != nil {
		return err
	}
	for _, k := range keys {
		// both forms: from an unvouched source (port 0) and from a trusted
		// resolver (port 1), see dns_deny_v4 in net.bpf.c
		for _, src := range []uint16{0, 1} {
			k.Port = src
			if err := m.Delete(k); err != nil && !errors.Is(err, ebpf.ErrKeyNotExist) {
				return err
			}
		}
	}
	return nil
}

// NameDenied reports whether ip is on a live deny-by-name entry right now
// (static or observed), and when an observed entry runs out (zero for a static
// one). For tests and diagnostics.
func (l *Loader) NameDenied(ip net.IP) (denied bool, expiresInNs uint64) {
	keys, err := nameDenyKeys(ip)
	if err != nil {
		return false, 0
	}
	now := monotonicNow()
	if m := l.maps["egress_name_deny"]; m != nil {
		var dl uint64
		if err := m.Lookup(keys[0], &dl); err == nil && (dl == 0 || now < dl) {
			return true, 0
		}
	}
	if m := l.maps["egress_name_deny_obs"]; m != nil {
		for _, src := range []uint16{1, 0} {
			k := keys[0]
			k.Port = src
			var dl uint64
			if err := m.Lookup(k, &dl); err == nil && (dl == 0 || now < dl) {
				if dl == 0 {
					return true, 0
				}
				return true, dl - now
			}
		}
	}
	return false, 0
}

// SweepNameDenies deletes the observed name-deny entries whose expiry has
// passed and returns how many it removed. Correctness never depends on it: the
// kernel compares the deadline on every connect, so an expired entry already
// denies nothing. It only keeps the table small; call it on a slow timer.
func (l *Loader) SweepNameDenies() (int, error) {
	m := l.maps["egress_name_deny_obs"]
	if m == nil {
		return 0, errors.New("loader: egress_name_deny_obs missing")
	}
	now := monotonicNow()
	var (
		k       egressKey
		dl      uint64
		expired []egressKey
	)
	it := m.Iterate()
	for it.Next(&k, &dl) {
		if dl != 0 && dl <= now {
			expired = append(expired, k)
		}
	}
	n := 0
	for _, kk := range expired {
		if err := m.Delete(kk); err == nil {
			n++
		}
	}
	if n > 0 {
		// room again: the default may be trusted once more
		if cfg := l.maps["dns_deny_cfg"]; cfg != nil {
			_ = cfg.Update(uint32(2), uint8(0), ebpf.UpdateAny)
		}
	}
	return n, it.Err()
}

// BoxResolvers returns the box's own DNS resolver addresses: the local stub
// addresses (127.0.0.53, 127.0.0.1, ::1) and every nameserver in
// /etc/resolv.conf and systemd-resolved's upstream list. These are what
// containment must never deny.
func BoxResolvers() []net.IP {
	var bodies []string
	for _, p := range []string{"/etc/resolv.conf", "/run/systemd/resolve/resolv.conf"} {
		if b, err := os.ReadFile(p); err == nil {
			bodies = append(bodies, string(b))
		}
	}
	return boxResolversFrom(bodies...)
}

// SetDNSContainment turns encrypted-DNS containment on or off. On: a watched
// process is denied DNS-over-TLS (any destination on port 853) and the known
// public DoH/DoT resolver addresses, so it cannot resolve out of band past the
// DNS observer. The addresses in exempt are NEVER denied - pass the box's own
// resolvers; nil means BoxResolvers(). Off: both are lifted. Idempotent, and
// safe to call again with a different exempt set (the deny set is rebuilt).
// These are policy denies: observe posture records them and lets them through.
func (l *Loader) SetDNSContainment(on bool, exempt []net.IP) error {
	cfg := l.maps["dns_deny_cfg"]
	if cfg == nil {
		return errors.New("loader: dns_deny_cfg missing")
	}
	if exempt == nil {
		exempt = BoxResolvers()
	}
	deny := containmentPlan(on, PublicDNSResolvers(), exempt)
	l.mu.Lock()
	defer l.mu.Unlock()
	// Add the new set before dropping the old one (an address in both is never
	// briefly reachable), then set the port switch.
	for _, ip := range deny {
		if err := l.staticDenyAdd(ip); err != nil {
			return err
		}
	}
	for _, ip := range l.contain {
		if err := l.staticDenyDel(ip); err != nil {
			return err
		}
	}
	l.contain = deny
	v := uint8(0)
	if on {
		v = 1
	}
	if err := cfg.Update(uint32(1), v, ebpf.UpdateAny); err != nil {
		return err
	}
	return l.armNameDenyLocked()
}

// DNSContainment reports whether containment is on.
func (l *Loader) DNSContainment() bool {
	m := l.maps["dns_deny_cfg"]
	if m == nil {
		return false
	}
	var v uint8
	if err := m.Lookup(uint32(1), &v); err != nil {
		return false
	}
	return v == 1
}

// ---- exact / subtree path rules, AF_UNIX exact-path allow, map sizes -----------

// pathPart writes or removes ONE of the two entries a path rule is made of:
// part 0 is the exact entry ("/a/b" and nothing else), part 1 the subtree entry
// (everything beneath "/a/b/", not "/a/b" itself). AllowPathWrites writes both.
func (l *Loader) pathPart(path string, part int, val uint8, del bool) error {
	m := l.maps["file_paths"]
	if m == nil {
		return errors.New("loader: file_paths missing")
	}
	entries, err := filePathKeys(path)
	if err != nil {
		return err
	}
	if len(entries) != 2 {
		return fmt.Errorf("loader: %q has no separate exact and subtree entries", path)
	}
	e := entries[part]
	k := filePathKey{PrefixLen: e.bits, Path: e.data}
	if del {
		if err := m.Delete(k); err != nil && !errors.Is(err, ebpf.ErrKeyNotExist) {
			return err
		}
		return l.syncGuards()
	}
	l.noteLocked("file_paths", k)
	if err := m.Update(k, val, ebpf.UpdateAny); err != nil {
		return err
	}
	return l.syncGuards()
}

// AllowPathWriteExact allows watched writes and mutations of exactly path - not
// of anything beneath it. The rule is by name, so it also covers a file that
// does not exist yet. ForgetPathExact removes it.
func (l *Loader) AllowPathWriteExact(path string) error { return l.pathPart(path, 0, 1, false) }
func (l *Loader) ForgetPathExact(path string) error     { return l.pathPart(path, 0, 0, true) }

// AllowPathWriteSubtree allows watched writes and mutations of everything
// beneath path, and not of path itself. ForgetPathSubtree removes it.
func (l *Loader) AllowPathWriteSubtree(path string) error { return l.pathPart(path, 1, 1, false) }
func (l *Loader) ForgetPathSubtree(path string) error     { return l.pathPart(path, 1, 0, true) }

// AllowUnixPath lets a fully watched process reach the pathname socket bound at
// exactly path (connect, addressed send, and sends on a socket connected to it)
// even under egress default-deny. Exact match only. It returns ErrNoUnixAllow
// when the loaded objects predate the feature.
func (l *Loader) AllowUnixPath(path string) error {
	m := l.maps["unix_allow"]
	if m == nil {
		return ErrNoUnixAllow
	}
	k, err := unixAllowKey(path)
	if err != nil {
		return err
	}
	l.noteLocked("unix_allow", k) // an allow source: part of what a policy replace replaces
	return m.Update(k, uint8(1), ebpf.UpdateAny)
}

// ForgetUnixPath removes an AllowUnixPath entry. Removing an absent entry, or
// calling it on objects without the feature, is a no-op.
func (l *Loader) ForgetUnixPath(path string) error {
	m := l.maps["unix_allow"]
	if m == nil {
		return nil
	}
	k, err := unixAllowKey(path)
	if err != nil {
		return err
	}
	if err := m.Delete(k); err != nil && !errors.Is(err, ebpf.ErrKeyNotExist) {
		return err
	}
	return nil
}

// MapCapacity returns the max_entries of a loaded map, so a caller that fills
// one in bulk (an exec allow set built from a directory scan) can budget
// against it instead of finding the ceiling by a failed write.
func (l *Loader) MapCapacity(name string) (uint32, bool) {
	m := l.maps[name]
	if m == nil {
		return 0, false
	}
	return m.MaxEntries(), true
}

// VerdictCount returns how many inodes currently carry a verdict.
func (l *Loader) VerdictCount() (int, error) {
	m := l.maps["verdict_by_id"]
	if m == nil {
		return 0, errors.New("loader: verdict_by_id missing")
	}
	var (
		k fileID
		v uint32
		n int
	)
	it := m.Iterate()
	for it.Next(&k, &v) {
		n++
	}
	return n, it.Err()
}

// ---- tree-scoped and path-keyed approvals -------------------------------------

// treeOfAny is TreeOf without the egress-only exclusion: a tree-scoped TARGET
// grant (a connect, say) is meaningful for an egress-only tree too.
func (l *Loader) treeOfAny(pid uint32) (uint32, bool) {
	v, present, err := l.watchOf(pid)
	if err != nil || !present || v.Tree == 0 {
		return 0, false
	}
	return v.Tree, true
}

// TreeRootOf returns the watch-tree id pid belongs to and the pid that was
// watched to start that tree. Events carry both (Event.Tree, Event.TreeRoot),
// so this is only needed for a pid that did not come from an event.
func (l *Loader) TreeRootOf(pid uint32) (tree, root uint32, ok bool) {
	v, present, err := l.watchOf(pid)
	if err != nil || !present || v.Tree == 0 {
		return 0, 0, false
	}
	return v.Tree, v.Root, true
}

// PreAuthorizeTree is PreAuthorize scoped to the WATCH TREE p.PID belongs to
// instead of to that one process: every process in the tree, including ones
// forked after the approval, is covered until ExpiresAt. It is what lets an
// agent that was refused, asked, and was approved retry the same action from a
// NEW child process and pass. p.PID may be any pid in the tree, or
// PreAuthorizeTreeID can name the tree directly from an event.
//
// Kinds: exec, file-open, file-write, file-delete (Target is a path, resolved
// to its inode now, so the file must exist - use PreAuthorizePath for a file
// that does not); connect (Target is "ip:port", a bare ip for any port, or an
// absolute path naming a pathname AF_UNIX socket). The tree kinds
// (socket-create, ptrace, fd-pass) are tree-scoped already and are accepted
// here unchanged. An exec approval carries the open approval for the same
// inode, as the per-process form does.
//
// Rank and expiry are exactly PreAuthorize's: an allow source below every
// written deny and floor, with a deadline the kernel compares on every lookup.
// Grants are never reused across trees because tree ids are never reused.
//
// The pid must name a live process (ErrProcessGone otherwise): the tree is
// read off whatever process holds the pid NOW. When p.Tree is set it must be
// that process's tree, which is what stops an approval for a requester that
// has exited from landing on the tree of the next process given its pid.
func (l *Loader) PreAuthorizeTree(p enforcer.PreAuth) error {
	if p.PID <= 0 {
		return fmt.Errorf("loader: tree preauth %v: needs a pid", p.Kind)
	}
	if _, err := l.pinRequester(p); err != nil {
		return err
	}
	tree, ok := l.treeOfAny(uint32(p.PID))
	if !ok {
		return fmt.Errorf("loader: tree preauth %v: pid %d is not in a watch tree", p.Kind, p.PID)
	}
	return l.PreAuthorizeTreeID(tree, p)
}

// PreAuthorizeTreeID is PreAuthorizeTree for a tree named by its id (the Tree
// field of an event), so an approval can be installed for a process that has
// already exited. p.PID is ignored. A tree id that was never issued is refused.
func (l *Loader) PreAuthorizeTreeID(tree uint32, p enforcer.PreAuth) error {
	ttl := time.Until(p.ExpiresAt)
	if ttl <= 0 {
		return fmt.Errorf("loader: preauth for %q already expired (ExpiresAt is the scope's end)", p.Target)
	}
	if err := l.knownTree(tree); err != nil {
		return err
	}
	deadline := monotonicNow() + uint64(ttl)
	return l.treeGrant(tree, p, deadline, false)
}

// RevokePreAuthTree removes a PreAuthorizeTree approval before it expires.
// It needs the tree id rather than a live pid, so it works after every process
// of the tree has exited. Revoking an absent approval is a no-op.
func (l *Loader) RevokePreAuthTree(tree uint32, p enforcer.PreAuth) error {
	return l.treeGrant(tree, p, 0, true)
}

// knownTree refuses a tree id this loader never handed out, so a stray or
// stale number cannot plant a grant that a FUTURE tree would inherit.
func (l *Loader) knownTree(tree uint32) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	if tree == 0 || tree > l.nextTree {
		return fmt.Errorf("loader: %d is not a watch-tree id this loader issued", tree)
	}
	return nil
}

// treeGrant writes or deletes the tree-scoped entries for p.
func (l *Loader) treeGrant(tree uint32, p enforcer.PreAuth, deadline uint64, del bool) error {
	if p.Kind == enforcer.KindConnect && strings.HasPrefix(p.Target, "/") {
		return l.unixGrant(tree, p.Target, deadline, del)
	}
	m := l.maps["preauth"]
	if m == nil {
		return errors.New("loader: preauth missing")
	}
	ref := grantRef(tree, true, p)
	var keys []preauthKey
	remembered := false
	if del {
		// the keys the approval wrote, not what the target resolves to now
		keys, remembered = l.forgetGrant(ref)
	}
	if !remembered {
		targets, err := preauthTargets(p, compile.StatResolver)
		if err != nil {
			return err
		}
		for _, t := range targets {
			kind := t.kind
			if !preauthWireIsTree(kind) {
				kind |= preauthTreeFlag
			}
			keys = append(keys, preauthKey{Tgid: tree, Kind: kind, Port: t.port, Tgt: t.tgt})
		}
	}
	for _, k := range keys {
		if del {
			if err := m.Delete(k); err != nil && !errors.Is(err, ebpf.ErrKeyNotExist) {
				return err
			}
			continue
		}
		if err := m.Update(k, deadline, ebpf.UpdateAny); err != nil {
			return err
		}
	}
	if !del {
		l.rememberGrant(ref, keys)
		l.sweepPreauth(m)
	}
	return nil
}

// unixGrantKey mirrors struct unix_grant_key in net.bpf.c.
type unixGrantKey struct {
	Tree uint32
	Path [unixPathLen]byte
}

func (l *Loader) unixGrant(tree uint32, path string, deadline uint64, del bool) error {
	m := l.maps["unix_grant"]
	if m == nil {
		return ErrNoUnixAllow
	}
	pk, err := unixAllowKey(path)
	if err != nil {
		return err
	}
	k := unixGrantKey{Tree: tree, Path: pk}
	if del {
		if err := m.Delete(k); err != nil && !errors.Is(err, ebpf.ErrKeyNotExist) {
			return err
		}
		return nil
	}
	sweepDeadlines[unixGrantKey](m)
	return m.Update(k, deadline, ebpf.UpdateAny)
}

// pathGrantKey mirrors struct path_grant_key in file.bpf.c.
type pathGrantKey struct {
	Tree uint32
	Kind uint32
	Path [256]byte
}

// PreAuthorizePath approves, for the watch tree p.PID belongs to and until
// ExpiresAt, one write-class kind on exactly the PATH p.Target - by name, so
// the file need not exist yet (this is the approval for "create this file").
// Nothing beneath the path is covered.
//
//   - KindFileWrite opens: open for write (create included), truncate, mkdir,
//     mknod of a regular file / FIFO / socket, symlink, the new name of a
//     hardlink, chmod, chown, and either end of a rename. A rename needs BOTH
//     ends permitted, each by a path rule or its own grant.
//   - KindFileDelete opens: unlink and rmdir.
//
// The path is compared with the path the kernel resolves (symlinks followed,
// no "." or ".."), so pass the real path; it is cleaned but not resolved here,
// because the file may not exist. Rank: an allow source like PreAuthorize -
// below a denied inode, the silent deny list and the mount-namespace
// requirement. A path grant is as alias-able as a path rule; turn on
// SetRequireHostMountNS where that matters.
func (l *Loader) PreAuthorizePath(p enforcer.PreAuth) error {
	if p.PID <= 0 {
		return fmt.Errorf("loader: path preauth %v: needs a pid", p.Kind)
	}
	// As PreAuthorizeTree: the pid is read now, so it must be the requester.
	if _, err := l.pinRequester(p); err != nil {
		return err
	}
	tree, ok := l.treeOfAny(uint32(p.PID))
	if !ok {
		return fmt.Errorf("loader: path preauth %v: pid %d is not in a watch tree", p.Kind, p.PID)
	}
	return l.PreAuthorizePathTreeID(tree, p)
}

// PreAuthorizePathTreeID is PreAuthorizePath for a tree named by its id.
func (l *Loader) PreAuthorizePathTreeID(tree uint32, p enforcer.PreAuth) error {
	ttl := time.Until(p.ExpiresAt)
	if ttl <= 0 {
		return fmt.Errorf("loader: preauth for %q already expired (ExpiresAt is the scope's end)", p.Target)
	}
	if err := l.knownTree(tree); err != nil {
		return err
	}
	return l.pathGrant(tree, p, monotonicNow()+uint64(ttl), false)
}

// RevokePreAuthPath removes a PreAuthorizePath approval before it expires.
func (l *Loader) RevokePreAuthPath(tree uint32, p enforcer.PreAuth) error {
	return l.pathGrant(tree, p, 0, true)
}

func (l *Loader) pathGrant(tree uint32, p enforcer.PreAuth, deadline uint64, del bool) error {
	m := l.maps["path_grant"]
	if m == nil {
		return errors.New("loader: path_grant missing")
	}
	kind, data, err := pathGrantTarget(p)
	if err != nil {
		return err
	}
	k := pathGrantKey{Tree: tree, Kind: kind, Path: data}
	if del {
		if err := m.Delete(k); err != nil && !errors.Is(err, ebpf.ErrKeyNotExist) {
			return err
		}
		return nil
	}
	sweepDeadlines[pathGrantKey](m)
	return m.Update(k, deadline, ebpf.UpdateAny)
}

// sweepDeadlines deletes the entries of a deadline-valued grant map whose
// deadline has passed. Correctness never depends on it (the hooks compare the
// deadline on every lookup); it keeps a small table from filling with dead
// grants.
func sweepDeadlines[K any](m *ebpf.Map) {
	now := monotonicNow()
	var (
		k    K
		dl   uint64
		gone []K
	)
	it := m.Iterate()
	for it.Next(&k, &dl) {
		if dl <= now {
			gone = append(gone, k)
		}
	}
	for _, kk := range gone {
		_ = m.Delete(kk)
	}
}

// ---- host mount namespace requirement ------------------------------------------

// hostMountNSPath is the mount namespace of PID 1: the host's, as long as the
// loader itself runs on the host.
const hostMountNSPath = "/proc/1/ns/mnt"

// SetRequireHostMountNS turns the host-mount-namespace requirement on or off
// (off by default, so the engine can still govern containers). On: a fully
// watched process that is NOT in the host mount namespace is refused every
// exec and every write-class file operation, with an event labelled
// "(foreign-mntns)" - no path allow, preauth or path grant applies there,
// because a private mount namespace can alias any path. A fully watched
// process is also refused mount(2) and move_mount(2), the in-namespace way to
// alias a path. Reads, inode denies and seals, and egress are unaffected.
// Egress-only and unwatched processes are unaffected.
//
// The host namespace is read from /proc/1/ns/mnt. If it cannot be read while
// turning the requirement ON, the switch is still set and the error returned:
// the kernel then treats EVERY watched process as foreign (fail closed) until
// a later call succeeds.
func (l *Loader) SetRequireHostMountNS(on bool) error {
	m := l.maps["mntns_cfg"]
	if m == nil {
		return errors.New("loader: mntns_cfg missing")
	}
	if !on {
		return m.Update(uint32(0), uint32(0), ebpf.UpdateAny)
	}
	var st unix.Stat_t
	serr := unix.Stat(hostMountNSPath, &st)
	inum := uint32(0)
	if serr == nil {
		inum = uint32(st.Ino)
	}
	// Inum first, then the switch: the kernel never sees "on" with a stale id.
	if err := m.Update(uint32(1), inum, ebpf.UpdateAny); err != nil {
		return err
	}
	if err := m.Update(uint32(0), uint32(1), ebpf.UpdateAny); err != nil {
		return err
	}
	if serr != nil {
		return fmt.Errorf("loader: host mount namespace unreadable (%v); the requirement is ON and treats every watched process as foreign", serr)
	}
	return nil
}

// SetHostMountNS overrides the mount namespace inum the requirement compares
// against, for a loader that does not itself run where /proc/1 is the host's
// init (it passes the inum of the namespace it governs). 0 means unknown, and
// unknown while the requirement is on makes every watched process foreign.
// SetRequireHostMountNS(true) re-reads /proc/1/ns/mnt, so call this after it.
func (l *Loader) SetHostMountNS(inum uint32) error {
	m := l.maps["mntns_cfg"]
	if m == nil {
		return errors.New("loader: mntns_cfg missing")
	}
	return m.Update(uint32(1), inum, ebpf.UpdateAny)
}

// RequireHostMountNS reports whether the requirement is on and the host
// namespace inum it compares against (0 = unknown, everything foreign).
func (l *Loader) RequireHostMountNS() (on bool, hostInum uint32) {
	m := l.maps["mntns_cfg"]
	if m == nil {
		return false, 0
	}
	var v uint32
	_ = m.Lookup(uint32(0), &v)
	_ = m.Lookup(uint32(1), &hostInum)
	return v == 1, hostInum
}

// ---- port-scoped name allow ------------------------------------------------------

// AllowNamePorts is AllowName limited to a set of destination ports (at most
// MaxNamePorts): the addresses a matching DNS answer carries are learned for
// exactly those ports instead of for every port. With no ports it is AllowName.
// Calling it again for the same pattern replaces the port set; addresses
// already learned under the old set stay until ForgetIP / ForgetIPPort /
// FlushLearned. DisallowName removes the pattern either way.
func (l *Loader) AllowNamePorts(host string, ports ...uint16) error {
	v, err := nameAllowFor(ports)
	if err != nil {
		return err
	}
	return l.nameEntry("dns_allowed_names", host, nameAllowVal{On: 1, NPorts: v.n, Ports: v.ports}, false)
}

// ForgetIPPort removes ip (and its NAT64 form) from the learned allow set for
// one port: the entry AllowNamePorts learning writes. ForgetIP removes the
// any-port entry.
func (l *Loader) ForgetIPPort(ip net.IP, port uint16) error {
	m := l.maps["egress_learned"]
	if m == nil {
		return errors.New("loader: egress_learned missing")
	}
	keys, err := nameDenyKeys(ip) // same address encoding, port 0
	if err != nil {
		return err
	}
	for _, k := range keys {
		k.Port = port
		if err := m.Delete(k); err != nil && !errors.Is(err, ebpf.ErrKeyNotExist) {
			return err
		}
	}
	return nil
}

// ---- strict fd-passing -----------------------------------------------------------

// SetStrictFdPass turns strict fd-passing on or off (off by default). On: a
// fully watched process may neither RECEIVE any fd over a unix socket nor SEND
// any ancillary data on one, unless its tree holds an fd-pass approval
// (PreAuthorize with KindFDPass). The refusals are fd.pass events labelled
// "(scm-recv)" and "(scm-send)", posture-gated. Off: the engine's narrower
// default applies - a received socket is refused, a received write fd is
// judged by the path rules, a read-only fd passes, sending is not gated.
//
// With an approval a received write fd is STILL judged by the path rules, and
// a denied, quiet-denied or read-sealed inode is still refused: the approval
// opens fd-passing, not the files. Sending is refused on the presence of any
// control data, not only SCM_RIGHTS, because the control buffer is still in
// user memory at the hook and its contents could be changed after a check.
func (l *Loader) SetStrictFdPass(on bool) error { return l.setFlag("fdpass_cfg", on) }

// ---- machine-wide SNI deny, and optional capabilities ----------------------------

// cgroupV2Root is where the unified cgroup hierarchy is mounted on the
// distributions this is run on.
const cgroupV2Root = "/sys/fs/cgroup"

// machineSNIObject is the separate object holding the cgroup_skb program.
const machineSNIObject = "sni.bpf.o"

// ErrMachineSNIUnavailable wraps every reason the machine-wide SNI deny could
// not be turned on. It is never fatal to the rest of the loader: the
// per-process SNI deny and every other gate are unaffected.
var ErrMachineSNIUnavailable = errors.New("loader: machine-wide SNI deny is unavailable")

// Capabilities are the OPTIONAL things this machine can or cannot offer on top
// of the kernel tier Preflight vouches for. None of them is an error: a false
// field means one named feature is off the table here, nothing more.
type Capabilities struct {
	// CgroupV2 is true when a cgroup v2 hierarchy is mounted at CgroupV2Root.
	// The machine-wide SNI deny (SetMachineSNI) needs it.
	CgroupV2 bool
	// CgroupV2Root is the mount point probed.
	CgroupV2Root string
	// MachineSNIObject is true when the object for the machine-wide SNI deny
	// is embedded in this binary.
	MachineSNIObject bool
	// PathKfunc is true when the kernel exports bpf_path_d_path, which lets
	// file creation (open O_CREAT, mknod, a unix socket bind) be judged by its
	// path. Without it a watched process may create such entries only when
	// the file-write default is allow.
	PathKfunc bool
}

// MachineSNI reports whether SetMachineSNI(true) has what it needs.
func (c Capabilities) MachineSNI() bool { return c.CgroupV2 && c.MachineSNIObject }

// ProbeCapabilities reports the optional capabilities of this machine and
// binary. It loads nothing and never fails; call it beside Preflight.
func ProbeCapabilities() Capabilities {
	c := Capabilities{CgroupV2Root: cgroupV2Root}
	var st unix.Statfs_t
	if err := unix.Statfs(cgroupV2Root, &st); err == nil && st.Type == unix.CGROUP2_SUPER_MAGIC {
		c.CgroupV2 = true
	}
	if _, err := objects.ReadFile("objs/" + machineSNIObject); err == nil {
		c.MachineSNIObject = true
	}
	if b, err := os.ReadFile("/proc/kallsyms"); err == nil {
		c.PathKfunc = bytes.Contains(b, []byte(" bpf_path_d_path\n"))
	}
	return c
}

// SetMachineSNI turns the machine-wide server-name deny on or off (off by
// default). On: a cgroup_skb/egress program is loaded and attached at the
// cgroup v2 root, and a TLS ClientHello whose server name is on the DenySNI
// list is dropped for EVERY process on the box, watched or not - in enforce
// posture; observe passes it and records a would-deny. It uses the same
// denied-names table as the per-process gate, so DenySNI / UndenySNI drive
// both. Events from it carry pid 0, the label "(sni)" and the destination.
//
// A failure (no cgroup v2, the object not embedded, the kernel refusing the
// program or the attach) is returned wrapped in ErrMachineSNIUnavailable and
// changes nothing else: the loader, and the per-process SNI deny, keep
// working. Idempotent. Close turns it off.
func (l *Loader) SetMachineSNI(on bool) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	if !on {
		l.closeMachineSNILocked()
		return nil
	}
	if l.sniLink != nil {
		return nil
	}
	caps := ProbeCapabilities()
	if !caps.CgroupV2 {
		return fmt.Errorf("%w: no cgroup v2 hierarchy at %s", ErrMachineSNIUnavailable, cgroupV2Root)
	}
	b, err := objects.ReadFile("objs/" + machineSNIObject)
	if err != nil {
		return fmt.Errorf("%w: %s is not embedded (run `make bpf`)", ErrMachineSNIUnavailable, machineSNIObject)
	}
	spec, err := ebpf.LoadCollectionSpecFromReader(bytes.NewReader(b))
	if err != nil {
		return fmt.Errorf("%w: parse %s: %v", ErrMachineSNIUnavailable, machineSNIObject, err)
	}
	// Share every map the loader already holds - the events ring, the posture
	// flag, and above all sni_denied_names, so there is ONE deny list.
	repl := map[string]*ebpf.Map{}
	for name := range spec.Maps {
		if m, ok := l.maps[name]; ok {
			repl[name] = m
		}
	}
	if repl["sni_denied_names"] == nil {
		return fmt.Errorf("%w: the loader has no sni_denied_names map to share", ErrMachineSNIUnavailable)
	}
	coll, err := ebpf.NewCollectionWithOptions(spec, ebpf.CollectionOptions{MapReplacements: repl})
	if err != nil {
		return fmt.Errorf("%w: load: %v", ErrMachineSNIUnavailable, err)
	}
	prog := coll.Programs["core_machine_sni"]
	if prog == nil {
		coll.Close()
		return fmt.Errorf("%w: program missing from %s", ErrMachineSNIUnavailable, machineSNIObject)
	}
	lk, err := link.AttachCgroup(link.CgroupOptions{
		Path:    cgroupV2Root,
		Attach:  ebpf.AttachCGroupInetEgress,
		Program: prog,
	})
	if err != nil {
		coll.Close()
		return fmt.Errorf("%w: attach at %s: %v", ErrMachineSNIUnavailable, cgroupV2Root, err)
	}
	l.sniColl, l.sniLink = coll, lk
	return nil
}

// MachineSNI reports whether the machine-wide SNI deny is attached.
func (l *Loader) MachineSNI() bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.sniLink != nil
}

func (l *Loader) closeMachineSNI() {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.closeMachineSNILocked()
}

func (l *Loader) closeMachineSNILocked() {
	if l.sniLink != nil {
		_ = l.sniLink.Close()
		l.sniLink = nil
	}
	if l.sniColl != nil {
		l.sniColl.Close()
		l.sniColl = nil
	}
}

// ---- joining an existing tree ------------------------------------------------------

// WatchInto marks pid FULLY watched as a member of an existing watch tree (the
// id from TreeOf / TreeRootOf / an event), instead of making it the root of a
// new one. It is for processes that already existed when their ancestor was
// watched: the kernel propagates the mark at fork, so only what was forked
// BEFORE the watch needs this. A pid already in that tree is left as it is; a
// pid in a different tree is refused (a process is in one tree).
func (l *Loader) WatchInto(pid, tree uint32) error {
	m := l.maps["watched_pids"]
	if m == nil {
		return errors.New("loader: watched_pids missing")
	}
	if pid == 0 {
		return errors.New("loader: watch-into needs a pid")
	}
	// A process that has exited but was not reaped yet (a zombie) still has a
	// /proc entry, and the kernel's exit hook - the only thing that removes a
	// mark - has already run for it. Marking it would leave a mark for a dead
	// pid, to be inherited by whatever process is given that number next.
	if !procAlive("/proc", pid) {
		return fmt.Errorf("%w: pid %d", ErrProcessGone, pid)
	}
	l.mu.Lock()
	mark, ok := l.treeMarks[tree]
	if !ok {
		l.mu.Unlock()
		return fmt.Errorf("loader: %d is not a watch-tree id this loader issued", tree)
	}
	var cur watchVal
	if err := m.Lookup(pid, &cur); err == nil && cur.Tree != 0 {
		l.mu.Unlock()
		if cur.Tree == tree {
			return nil
		}
		return fmt.Errorf("loader: pid %d is already in watch tree %d", pid, cur.Tree)
	}
	// The member carries the tree's own mark: an egress-only tree's handle and
	// mode, not a full watch with no handle (which would judge it by the
	// machine tables instead of the tree's allow-list).
	err := m.Update(pid, mark, ebpf.UpdateAny)
	l.mu.Unlock()
	if err != nil {
		return err
	}
	// It may have exited between the check and the write.
	if !procAlive("/proc", pid) {
		_ = l.delWatch(pid)
		return fmt.Errorf("%w: pid %d", ErrProcessGone, pid)
	}
	return l.gateForeignRings("/proc", pid, mark)
}

// ---- io_uring polling rings held by a watched process ------------------------------

// gateForeignRings finds every io_uring ring pid holds whose polling thread
// (SQPOLL) belongs to another process, and gates that thread as a member of
// pid's tree: sqpoll_gate[thread] = mark. Without it the ring's work - opens,
// connects, writes, submitted through shared memory with no syscall - would be
// judged as the unwatched creator's. The kernel refuses such a ring arriving
// over a socket later (core_file_receive); this covers the rings a process
// already had when it was watched. A ring whose thread is not running yet
// cannot be gated here; the thread then still belongs to its creator, which is
// reported by ForeignRingsUngated. An error reading /proc for a process that
// has gone is not an error.
func (l *Loader) gateForeignRings(procRoot string, pid uint32, mark watchVal) error {
	m := l.maps["sqpoll_gate"]
	if m == nil {
		return nil // objects without the feature
	}
	threads, unknown := foreignSQThreads(procRoot, pid)
	if unknown > 0 {
		l.ringsUngated.Add(uint64(unknown))
	}
	for _, tid := range threads {
		if err := m.Update(tid, mark, ebpf.UpdateAny); err != nil {
			return fmt.Errorf("loader: gate polling thread %d of a ring pid %d holds: %w", tid, pid, err)
		}
	}
	return nil
}

// ForeignRingsUngated counts SQPOLL rings, held by a process when it was
// watched and made by another process, whose polling thread could not be
// found to gate (not started, or /proc unreadable).
func (l *Loader) ForeignRingsUngated() uint64 { return l.ringsUngated.Load() }

// foreignSQThreads lists the polling threads (task ids) of the SQPOLL rings
// pid holds that are not pid's own threads, and how many such rings named no
// usable thread. It reads /proc/<pid>/fdinfo: an io_uring fd's fdinfo carries
// "SqThread:\t<tid>" (-1 when there is none); that thread's Tgid in
// /proc/<tid>/status says whose it is.
func foreignSQThreads(procRoot string, pid uint32) (threads []uint32, unknown int) {
	dir := fmt.Sprintf("%s/%d/fdinfo", procRoot, pid)
	ents, err := os.ReadDir(dir)
	if err != nil {
		return nil, 0
	}
	seen := map[uint32]bool{}
	for _, e := range ents {
		b, err := os.ReadFile(dir + "/" + e.Name())
		if err != nil {
			continue
		}
		tid, isRing, ok := parseSqThread(string(b))
		if !isRing {
			continue
		}
		if !ok {
			unknown++
			continue
		}
		tg, ok := procTgid(procRoot, tid)
		if !ok {
			unknown++
			continue
		}
		if tg == pid || seen[tid] {
			continue
		}
		seen[tid] = true
		threads = append(threads, tid)
	}
	return threads, unknown
}

// procTgid reads the thread-group id of task tid from /proc/<tid>/status.
func procTgid(procRoot string, tid uint32) (uint32, bool) {
	b, err := os.ReadFile(fmt.Sprintf("%s/%d/status", procRoot, tid))
	if err != nil {
		return 0, false
	}
	for _, line := range strings.Split(string(b), "\n") {
		if v, found := strings.CutPrefix(line, "Tgid:"); found {
			n, err := strconv.ParseUint(strings.TrimSpace(v), 10, 32)
			if err != nil {
				return 0, false
			}
			return uint32(n), true
		}
	}
	return 0, false
}

// AdoptDescendants brings every existing descendant of a watched root into the
// root's tree, and returns the pids it marked. Use it right after Watch on a
// process that already has children.
//
// The race it closes: a descendant can fork while /proc is being read, and a
// child of a not-yet-marked parent is not marked by the kernel. So it runs in
// passes - read every process's parent, mark each unmarked process whose
// ancestry reaches a member of the tree - until a whole pass finds nothing to
// mark. That terminates and is complete because marking is monotonic: once a
// process is marked the kernel marks everything it forks from then on, so an
// unmarked descendant can only be the child of a parent that was itself still
// unmarked, and that parent is visible to (and marked by) the same or the next
// pass. A pass that marks nothing therefore saw no unmarked parent left.
//
// What it cannot find: a descendant whose parent died before the watch and was
// re-parented to init (its ancestry no longer leads to the root).
func (l *Loader) AdoptDescendants(root uint32) ([]uint32, error) {
	tree, _, ok := l.TreeRootOf(root)
	if !ok {
		return nil, fmt.Errorf("loader: pid %d is not watched", root)
	}
	var adopted []uint32
	for pass := 0; pass < 256; pass++ {
		ppid, err := procParents("/proc")
		if err != nil {
			return adopted, err
		}
		member := map[uint32]bool{}
		for pid := range ppid {
			if v, present, _ := l.watchOf(pid); present && v.Tree == tree {
				member[pid] = true
			}
		}
		member[root] = true
		todo := adoptionCandidates(ppid, member)
		if len(todo) == 0 {
			return adopted, nil
		}
		for _, pid := range todo {
			if err := l.WatchInto(pid, tree); err != nil {
				continue // gone, or it joined another tree meanwhile
			}
			adopted = append(adopted, pid)
		}
	}
	return adopted, errors.New("loader: descendants kept appearing; the tree did not settle")
}

// procParents reads pid -> parent pid for every process under root (/proc).
func procParents(root string) (map[uint32]uint32, error) {
	ents, err := os.ReadDir(root)
	if err != nil {
		return nil, err
	}
	out := map[uint32]uint32{}
	for _, e := range ents {
		var pid uint32
		if _, err := fmt.Sscanf(e.Name(), "%d", &pid); err != nil || pid == 0 {
			continue
		}
		b, err := os.ReadFile(root + "/" + e.Name() + "/stat")
		if err != nil {
			continue // gone already
		}
		// A zombie has a /proc entry but is dead: it is not a candidate.
		if pp, state, ok := parseStat(string(b)); ok && state != 'Z' && state != 'X' {
			out[pid] = pp
		}
	}
	return out, nil
}

// ---- DNS observer trust -------------------------------------------------------------

// ipKeys is the egress_key (port 0) form of each address, with the NAT64 twin
// of a v4 address.
func ipKeys(ips []net.IP) []egressKey {
	var out []egressKey
	for _, ip := range ips {
		if ks, err := nameDenyKeys(ip); err == nil {
			out = append(out, ks...)
		}
	}
	return out
}

// replaceIPSet makes the map hold exactly keys.
func replaceIPSet(m *ebpf.Map, keys []egressKey) error {
	want := map[egressKey]bool{}
	for _, k := range keys {
		want[k] = true
		if err := m.Update(k, uint8(1), ebpf.UpdateAny); err != nil {
			return err
		}
	}
	var (
		k    egressKey
		v    uint8
		gone []egressKey
	)
	it := m.Iterate()
	for it.Next(&k, &v) {
		if !want[k] {
			gone = append(gone, k)
		}
	}
	for _, g := range gone {
		_ = m.Delete(g)
	}
	return it.Err()
}

// SetDNSResolvers tells the DNS observer which SOURCE ADDRESSES an answer may
// come from: with a non-empty set, a datagram from port 53 is acted on (for
// learning and for deny-by-name) only when it also comes from one of these
// addresses - pass BoxResolvers(). An empty set returns to trusting the port
// alone. The same addresses are made exempt from deny-by-name (see
// SetNameDenyExempt): no DNS answer can cut the box off from its own resolver.
func (l *Loader) SetDNSResolvers(ips []net.IP) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.resolversSet = true
	return l.setDNSResolversLocked(ips)
}

// defaultResolversLocked makes the safe configuration the default: the first
// time a name deny or containment is turned on, and the caller has not said
// which resolvers to trust, the box's own resolvers are trusted and nothing
// else is. A caller that wants port-only trust says so with
// SetDNSResolvers(nil). Caller holds l.mu.
func (l *Loader) defaultResolversLocked() error {
	if l.resolversSet {
		return nil
	}
	l.resolversSet = true
	return l.setDNSResolversLocked(BoxResolvers())
}

func (l *Loader) setDNSResolversLocked(ips []net.IP) error {
	src, cfg := l.maps["dns_trusted_src"], l.maps["dns_src_cfg"]
	if src == nil || cfg == nil {
		return errors.New("loader: dns_trusted_src missing")
	}
	// Fill the set before arming the check, clear the check before emptying.
	if len(ips) == 0 {
		if err := cfg.Update(uint32(0), uint8(0), ebpf.UpdateAny); err != nil {
			return err
		}
	}
	// Only the address itself is a source; a NAT64 twin is harmless here.
	if err := replaceIPSet(src, ipKeys(ips)); err != nil {
		return err
	}
	if len(ips) > 0 {
		if err := cfg.Update(uint32(0), uint8(1), ebpf.UpdateAny); err != nil {
			return err
		}
	}
	l.resolvers = ips
	return l.writeExemptLocked()
}

// SetNameDenyExempt replaces the set of addresses the DNS observer may never
// write a deny for, whatever an answer for a denied name says (a daemon's own
// control endpoint, a shim on loopback). The DNS resolvers set with
// SetDNSResolvers are always exempt as well. Static denies (DenyName's eager
// resolution, containment) are the caller's own writes and are not filtered.
func (l *Loader) SetNameDenyExempt(ips []net.IP) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.exempt = ips
	return l.writeExemptLocked()
}

func (l *Loader) writeExemptLocked() error {
	m := l.maps["name_deny_exempt"]
	if m == nil {
		return errors.New("loader: name_deny_exempt missing")
	}
	all := append(append([]net.IP{}, l.resolvers...), l.exempt...)
	if err := replaceIPSet(m, ipKeys(all)); err != nil {
		return err
	}
	// An address that is exempt now may have been denied by an answer before.
	if obs := l.maps["egress_name_deny_obs"]; obs != nil {
		for _, k := range ipKeys(all) {
			_ = obs.Delete(k)
			k.Port = 1
			_ = obs.Delete(k)
		}
	}
	return nil
}

// QuietSealFailures is how many times the kernel could not seal an inode that
// arrived at a silently denied path because the verdict map was full. Where
// the arrival could still be refused it was; a non-zero count means the map
// needs room and the quiet list re-applying.
func (l *Loader) QuietSealFailures() uint64 {
	m := l.maps["quiet_seal_fail"]
	if m == nil {
		return 0
	}
	var n uint64
	_ = m.Lookup(uint32(0), &n)
	return n
}

// EgressHandleEntries counts the allow-list entries under handle (diagnostics).
func (l *Loader) EgressHandleEntries(handle uint32) int {
	m := l.maps["egress_handle_allow"]
	if m == nil {
		return 0
	}
	var (
		k handleKey
		v uint8
		n int
	)
	it := m.Iterate()
	for it.Next(&k, &v) {
		if k.Handle == handle {
			n++
		}
	}
	return n
}

// procAlive reports whether pid is a live process: it has a /proc entry and is
// not a zombie.
// procStart is pid's start time (clock ticks since boot) when pid names a
// live process, ok false when it has exited (or is a zombie).
func procStart(root string, pid uint32) (uint64, bool) {
	b, err := os.ReadFile(fmt.Sprintf("%s/%d/stat", root, pid))
	if err != nil {
		return 0, false
	}
	_, state, ok := parseStat(string(b))
	if !ok || state == 'Z' || state == 'X' {
		return 0, false
	}
	return parseStartTime(string(b))
}

// pinRequester checks that a pid-addressed approval names a live process -
// and, when p.Tree is set, a process of the tree whose request it answers -
// and returns that process's start time, so the caller can verify after the
// write that the same process still holds the pid. A pid whose process has
// exited is refused: the kernel's exit sweep, the only thing that removes a
// per-process grant early, has already run for it, and the grant would be
// inherited by whatever process is given that number next.
func (l *Loader) pinRequester(p enforcer.PreAuth) (uint64, error) {
	pid := uint32(p.PID)
	start, ok := procStart("/proc", pid)
	if !ok {
		return 0, fmt.Errorf("%w: pid %d (an approval for it would reach the next process given that number)", ErrProcessGone, pid)
	}
	if p.Tree != 0 {
		tree, in := l.treeOfAny(pid)
		if !in || tree != p.Tree {
			return 0, fmt.Errorf("%w: pid %d is no longer the process of watch tree %d that asked", ErrProcessGone, pid, p.Tree)
		}
	}
	return start, nil
}

// samePinned reports whether pid is still the process pinRequester saw.
func samePinned(pid uint32, start uint64) bool {
	now, ok := procStart("/proc", pid)
	return ok && now == start
}

func procAlive(root string, pid uint32) bool {
	b, err := os.ReadFile(fmt.Sprintf("%s/%d/stat", root, pid))
	if err != nil {
		return false
	}
	_, state, ok := parseStat(string(b))
	return ok && state != 'Z' && state != 'X'
}

// ---- path guards ---------------------------------------------------------------------

// syncGuards rebuilds the kernel's path_guard list from the rules as they
// stand: every write-deny path in file_paths and every quiet path, plus every
// ancestor directory of each. It is derived, never edited piecemeal, so it
// cannot drift from the rules whichever call changed them.
func (l *Loader) syncGuards() error {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.syncGuardsLocked()
}

func (l *Loader) syncGuardsLocked() error {
	if l.guardHold {
		return nil // program() rebuilds once, after its last rule
	}
	fp, g := l.maps["file_paths"], l.maps["path_guard"]
	if fp == nil || g == nil {
		return nil // objects without the feature
	}
	var (
		k     filePathKey
		v     uint8
		denys []string
	)
	it := fp.Iterate()
	for it.Next(&k, &v) {
		if v == 1 {
			continue
		}
		n := int(k.PrefixLen / 8)
		if n < 1 || n > len(k.Path) {
			continue
		}
		denys = append(denys, strings.TrimRight(string(k.Path[:n]), "\x00"))
	}
	if err := it.Err(); err != nil {
		return err
	}
	quiet := make([]string, 0, len(l.quiet))
	for p := range l.quiet {
		quiet = append(quiet, p)
	}
	want := map[filePathKey]uint8{}
	for path, val := range guardSet(denys, quiet) {
		entries, err := filePathKeys(path)
		if err != nil || len(entries) != 2 {
			continue
		}
		want[filePathKey{PrefixLen: entries[0].bits, Path: entries[0].data}] = val
	}
	// Add before removing, and raise the flag before the first entry matters.
	for key, val := range want {
		if err := g.Update(key, val, ebpf.UpdateAny); err != nil {
			return fmt.Errorf("loader: path guard: %w", err)
		}
	}
	if err := l.setFlag("have_path_guard", len(want) > 0); err != nil {
		return err
	}
	var gone []filePathKey
	git := g.Iterate()
	for git.Next(&k, &v) {
		if _, ok := want[k]; !ok {
			gone = append(gone, k)
		}
	}
	for _, kk := range gone {
		_ = g.Delete(kk)
	}
	if err := git.Err(); err != nil {
		return err
	}
	return l.syncDenyRootsLocked(denys)
}

// ---- hardlinks into and out of a deny rule's subtree -------------------------------

// Bounds of the link scan a new deny rule triggers: entries visited per rule,
// and inodes marked per rule. Past either the scan stops and the rest is
// counted in AliasScanSkipped.
const (
	aliasScanMaxEntries = 200000
	aliasScanMaxMarks   = 8192
)

// syncDenyRootsLocked keeps two things in step with the write-deny rules.
//
// deny_roots: the identity of each rule's root, which the kernel walks up to
// when an UNWATCHED process makes a hardlink, to decide whether the link goes
// into or out of a protected subtree (see deny_roots in file.bpf.c).
//
// The link scan: a file under a new rule that already has more than one name
// (st_nlink > 1) may have a name outside the subtree, made before the rule
// existed. Each such inode is marked ID_ALIASED, the mark the kernel gives a
// watched process's hardlink: no name-keyed rule opens it for a watched write
// after that, only an approval of the inode itself. Each rule is scanned once,
// when it appears; when a rule goes, the marks only its scan made are lifted.
// Caller holds l.mu.
func (l *Loader) syncDenyRootsLocked(denys []string) error {
	dr := l.maps["deny_roots"]
	if dr == nil {
		return nil // objects without the feature
	}
	want := map[string]bool{}
	for _, p := range denys {
		p = gopath.Clean(p)
		if strings.HasPrefix(p, "/") {
			want[p] = true
		}
	}
	ids := map[fileID]bool{}
	for p := range want {
		if id, err := statID(p); err == nil && !id.Zero() {
			ids[fileID{Dev: id.Dev, Ino: id.Ino}] = true
		}
	}
	for k := range ids {
		if err := dr.Update(k, uint8(1), ebpf.UpdateAny); err != nil {
			return fmt.Errorf("loader: deny root: %w", err)
		}
	}
	var (
		k    fileID
		v    uint8
		gone []fileID
	)
	it := dr.Iterate()
	for it.Next(&k, &v) {
		if !ids[k] {
			gone = append(gone, k)
		}
	}
	if err := it.Err(); err != nil {
		return err
	}
	for _, kk := range gone {
		_ = dr.Delete(kk)
	}

	if l.aliasBy == nil {
		l.aliasBy = map[string][]enforcer.FileID{}
		l.aliasRef = map[enforcer.FileID]int{}
	}
	for p, marked := range l.aliasBy {
		if want[p] {
			continue
		}
		for _, id := range marked {
			l.aliasRef[id]--
			if l.aliasRef[id] > 0 {
				continue
			}
			delete(l.aliasRef, id)
			if err := l.clearVerdict(fileID{Dev: id.Dev, Ino: id.Ino}, idAliased); err != nil {
				return err
			}
		}
		delete(l.aliasBy, p)
	}
	for p := range want {
		if _, done := l.aliasBy[p]; done {
			continue
		}
		cands, skipped := linkedFilesUnder(p, aliasScanMaxEntries, aliasScanMaxMarks)
		l.aliasOver += uint64(skipped)
		marked := []enforcer.FileID{}
		for _, id := range cands {
			if l.aliasRef[id] > 0 {
				l.aliasRef[id]++
				marked = append(marked, id)
				continue
			}
			var cur uint32
			_ = l.maps["verdict_by_id"].Lookup(fileID{Dev: id.Dev, Ino: id.Ino}, &cur)
			if cur&idAliased != 0 {
				continue // the kernel's own mark: not this scan's to lift
			}
			if err := l.setVerdictRaw(id, idAliased); err != nil {
				return fmt.Errorf("loader: mark linked file under %s: %w", p, err)
			}
			l.aliasRef[id] = 1
			marked = append(marked, id)
		}
		l.aliasBy[p] = marked
	}
	return nil
}

// AliasScanSkipped counts files under write-deny rules that the link scan
// could not consider: past its bounds, or with no resolvable identity.
func (l *Loader) AliasScanSkipped() uint64 {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.aliasOver
}

// linkedFilesUnder walks root (not following symlinks) and returns the
// identity of every regular file with more than one name, and how many
// entries it could not consider. A missing root is an empty scan. Pseudo
// filesystems (proc, sysfs and the like) hold no hardlinked regular files and
// are not entered.
func linkedFilesUnder(root string, maxEntries, maxMarks int) (ids []enforcer.FileID, skipped int) {
	seen := map[enforcer.FileID]bool{}
	visited := 0
	stopped := false
	_ = filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			skipped++
			if d != nil && d.IsDir() {
				return fs.SkipDir
			}
			return nil
		}
		visited++
		if visited > maxEntries || len(ids) >= maxMarks {
			stopped = true
			return fs.SkipAll
		}
		if d.IsDir() {
			if pseudoFS(path) {
				return fs.SkipDir
			}
			return nil
		}
		if !d.Type().IsRegular() {
			return nil
		}
		var st unix.Stat_t
		if err := unix.Lstat(path, &st); err != nil || st.Nlink < 2 {
			return nil
		}
		id, err := statID(path)
		if err != nil || id.Zero() {
			skipped++
			return nil
		}
		if !seen[id] {
			seen[id] = true
			ids = append(ids, id)
		}
		return nil
	})
	if stopped {
		skipped++ // at least the entry that hit the bound
	}
	return ids, skipped
}

// pseudoFS reports whether dir is the root of a pseudo filesystem the link
// scan has no reason to walk.
func pseudoFS(dir string) bool {
	var st unix.Statfs_t
	if err := unix.Statfs(dir, &st); err != nil {
		return false
	}
	switch uint32(st.Type) {
	case unix.PROC_SUPER_MAGIC, unix.SYSFS_MAGIC, unix.CGROUP2_SUPER_MAGIC, unix.CGROUP_SUPER_MAGIC,
		unix.DEBUGFS_MAGIC, unix.TRACEFS_MAGIC, unix.SECURITYFS_MAGIC, unix.BPF_FS_MAGIC:
		return true
	}
	return false
}

// ---- reading paged datagrams -----------------------------------------------------------

// initMMSyms gives the DNS observer the addresses of the kernel variables it
// needs to turn a page fragment into readable memory. If /proc/kallsyms hides
// addresses (kptr_restrict) the map stays zero and the observer reads only the
// linear part of a datagram.
func (l *Loader) initMMSyms() {
	m := l.maps["mm_syms"]
	if m == nil {
		return
	}
	b, err := os.ReadFile("/proc/kallsyms")
	if err != nil {
		return
	}
	vm, po := kallsymAddr(string(b), "vmemmap_base"), kallsymAddr(string(b), "page_offset_base")
	if vm == 0 || po == 0 {
		return
	}
	_ = m.Update(uint32(0), vm, ebpf.UpdateAny)
	_ = m.Update(uint32(1), po, ebpf.UpdateAny)
}

// PagedDNS reports whether the DNS observer can read datagrams delivered in
// page fragments (it can when the kernel's memory-layout symbols were found).
func (l *Loader) PagedDNS() bool {
	m := l.maps["mm_syms"]
	if m == nil {
		return false
	}
	var v uint64
	_ = m.Lookup(uint32(0), &v)
	return v != 0
}
