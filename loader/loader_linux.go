//go:build linux

// Package loader loads the verifier-checked BPF objects in bpf/, shares the
// common maps across the separately-compiled programs, attaches the LSM and
// BTF-tracepoint hooks, and exposes the result as an enforcer.Enforcer. It is
// the "attach eBPF easily" piece: New() returns a live, attached enforcer whose
// maps can be driven immediately (Watch, QuarantineBinary, egress rules), and
// Start() pumps the ring buffer of events to a channel.
//
// The programs are built as five independent objects (exec/file/net/guard/
// iouring) so each stays small and individually verifiable. They each declare
// the four common maps from bpf/common.bpf.h; the loader creates those maps ONCE
// and reuses them across every object via MapReplacements, so a pid written to
// watched_pids is seen by exec, net, guard and iouring at the same instant.
// Per-object maps (egress_verdict, default_egress, protected_pids, root_proof)
// and compiler-internal maps (.rodata, .bss) are left to each collection.
package loader

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"os"
	"strings"
	"time"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
	"github.com/cilium/ebpf/ringbuf"
	"github.com/cilium/ebpf/rlimit"

	"github.com/interposed/core/compile"
	"github.com/interposed/core/enforcer"
	"github.com/interposed/core/policy"
)

// Verdict bits mirror enum id_verdict in bpf/common.bpf.h.
const (
	idTrustExec  uint32 = 1 << 0
	idTrustOpen  uint32 = 1 << 1
	idQuarantine uint32 = 1 << 2
)

// watch-set values mirror watched_pids values in bpf/common.bpf.h.
const (
	watchFull   uint8 = 1 // exec + file + net + ptrace gated
	watchEgress uint8 = 2 // network-only
)

// Address families and NAT64 prefix, mirrored from net.bpf.c for key building.
const (
	afINET  uint16 = 2
	afINET6 uint16 = 10
)

// nat64Prefix is the well-known 64:ff9b::/96 translation prefix. A v4 deny rule
// is also programmed as its NAT64 v6 form, matching TESTPLAN #nat64.
var nat64Prefix = [12]byte{0x00, 0x64, 0xff, 0x9b}

// fileID mirrors struct file_id {__u64 dev; __u64 ino;}.
type fileID struct{ Dev, Ino uint64 }

// egressKey mirrors struct egress_key {__u16 family; __u16 port; __u8 addr[16];}.
type egressKey struct {
	Family uint16
	Port   uint16
	Addr   [16]byte
}

// bpfEvent mirrors struct event in bpf/common.bpf.h (packed, little-endian on
// the amd64/arm64 targets). binary.Read consumes the fields in order; the C
// struct has no interior padding (comm follows would_deny directly).
type bpfEvent struct {
	PID       uint32
	Kind      uint32
	Dev       uint64
	Ino       uint64
	WouldDeny uint8
	Comm      [16]byte
	Path      [256]byte
}

// objectNames is the fixed load order of the embedded objects. Order does not
// affect correctness (the shared maps are identical across objects), but a fixed
// order keeps failures reproducible.
var objectNames = []string{
	"exec.bpf.o",
	"file.bpf.o",
	"net.bpf.o",
	"guard.bpf.o",
	"iouring.bpf.o",
}

// sharedMaps are the maps declared in common.bpf.h that every object references
// and the loader must therefore create once and share.
var sharedMaps = map[string]bool{
	"trust_by_id":      true,
	"watched_pids":     true,
	"enforcement_mode": true,
	"events":           true,
}

// Loader is a live, attached BPF-LSM enforcer. It implements enforcer.Enforcer.
type Loader struct {
	maps  map[string]*ebpf.Map
	colls []*ebpf.Collection
	links []link.Link
	rb    *ringbuf.Reader
	self  uint32
}

var _ enforcer.Enforcer = (*Loader)(nil)

// New loads the embedded objects, shares the common maps, attaches every hook,
// and marks the loader's own process protected so a watched child cannot signal
// or ptrace it. The returned Loader is ready to drive before Start is called.
func New() (*Loader, error) {
	if err := rlimit.RemoveMemlock(); err != nil {
		return nil, fmt.Errorf("loader: remove memlock: %w", err)
	}

	specs := make([]*ebpf.CollectionSpec, 0, len(objectNames))
	for _, name := range objectNames {
		b, err := objects.ReadFile("objs/" + name)
		if err != nil {
			return nil, fmt.Errorf("loader: read embedded %s: %w (run `make bpf` to build the objects)", name, err)
		}
		spec, err := ebpf.LoadCollectionSpecFromReader(bytes.NewReader(b))
		if err != nil {
			return nil, fmt.Errorf("loader: parse %s: %w", name, err)
		}
		specs = append(specs, spec)
	}

	l := &Loader{maps: map[string]*ebpf.Map{}, self: uint32(os.Getpid())}

	// 1. Create the shared maps once, from whichever spec first declares them.
	for _, spec := range specs {
		for name, ms := range spec.Maps {
			if !sharedMaps[name] {
				continue
			}
			if _, ok := l.maps[name]; ok {
				continue
			}
			m, err := ebpf.NewMap(ms)
			if err != nil {
				l.Close()
				return nil, fmt.Errorf("loader: create shared map %s: %w", name, err)
			}
			l.maps[name] = m
		}
	}

	// 2. Load every collection, reusing the shared maps; keep per-object maps.
	for i, spec := range specs {
		repl := map[string]*ebpf.Map{}
		for name := range spec.Maps {
			if m, ok := l.maps[name]; ok {
				repl[name] = m
			}
		}
		coll, err := ebpf.NewCollectionWithOptions(spec, ebpf.CollectionOptions{
			MapReplacements: repl,
		})
		if err != nil {
			var ve *ebpf.VerifierError
			if errors.As(err, &ve) {
				l.Close()
				return nil, fmt.Errorf("loader: load %s: verifier: %+v", objectNames[i], ve)
			}
			l.Close()
			return nil, fmt.Errorf("loader: load %s: %w", objectNames[i], err)
		}
		l.colls = append(l.colls, coll)
		// Record this object's own (non-internal) maps so callers can reach
		// egress_verdict / default_egress / protected_pids / root_proof.
		for name, m := range coll.Maps {
			if strings.HasPrefix(name, ".") {
				continue
			}
			if _, ok := l.maps[name]; !ok {
				l.maps[name] = m
			}
		}
	}

	// 3. Attach every program by its type: LSM hooks and BTF tracepoints.
	for i, coll := range l.colls {
		for pname, prog := range coll.Programs {
			var (
				lk  link.Link
				err error
			)
			switch prog.Type() {
			case ebpf.LSM:
				lk, err = link.AttachLSM(link.LSMOptions{Program: prog})
			case ebpf.Tracing:
				lk, err = link.AttachTracing(link.TracingOptions{Program: prog})
			default:
				continue
			}
			if err != nil {
				l.Close()
				return nil, fmt.Errorf("loader: attach %s/%s: %w", objectNames[i], pname, err)
			}
			l.links = append(l.links, lk)
		}
	}

	// 4. Protect the loader's own process (daemon self-protection baseline).
	if pp := l.maps["protected_pids"]; pp != nil {
		one := uint8(1)
		_ = pp.Update(l.self, one, ebpf.UpdateAny)
	}

	return l, nil
}

// Start opens the ring-buffer reader and pumps decoded events to ch until ctx is
// cancelled or Close is called. Attachment already happened in New, so this
// returns once the pump goroutine is running.
func (l *Loader) Start(ctx context.Context, ch chan<- *enforcer.Event) error {
	evMap := l.maps["events"]
	if evMap == nil {
		return errors.New("loader: events map missing")
	}
	rb, err := ringbuf.NewReader(evMap)
	if err != nil {
		return fmt.Errorf("loader: ringbuf reader: %w", err)
	}
	l.rb = rb

	go func() {
		<-ctx.Done()
		_ = rb.Close() // unblocks Read with ErrClosed
	}()

	go func() {
		for {
			rec, err := rb.Read()
			if err != nil {
				if errors.Is(err, ringbuf.ErrClosed) {
					return
				}
				continue
			}
			var be bpfEvent
			if err := binary.Read(bytes.NewReader(rec.RawSample), binary.LittleEndian, &be); err != nil {
				continue
			}
			ev := decodeEvent(&be)
			select {
			case ch <- ev:
			case <-ctx.Done():
				return
			}
		}
	}()
	return nil
}

func decodeEvent(be *bpfEvent) *enforcer.Event {
	return &enforcer.Event{
		Kind:      kindFromWire(be.Kind),
		PID:       int(be.PID),
		Process:   cstr(be.Comm[:]),
		Target:    cstr(be.Path[:]),
		FileID:    enforcer.FileID{Dev: be.Dev, Ino: be.Ino},
		WouldDeny: be.WouldDeny != 0,
		At:        time.Now(),
		Raw:       be,
	}
}

func cstr(b []byte) string {
	if i := bytes.IndexByte(b, 0); i >= 0 {
		return string(b[:i])
	}
	return string(b)
}

// kindFromWire maps the kernel enum event_kind to the portable EventKind.
func kindFromWire(k uint32) enforcer.EventKind {
	switch k {
	case 1: // EV_EXEC
		return enforcer.KindExec
	case 2: // EV_FILE_OPEN
		return enforcer.KindFileOpen
	case 3: // EV_FILE_WRITE
		return enforcer.KindFileWrite
	case 4: // EV_FILE_DELETE
		return enforcer.KindFileDelete
	case 5: // EV_CONNECT
		return enforcer.KindConnect
	case 6: // EV_SIGNAL
		return enforcer.KindSignal
	case 7: // EV_PTRACE
		return enforcer.KindPtrace
	case 8: // EV_SOCKET_CREATE
		return enforcer.KindSocketCreate
	case 9: // EV_BPF
		return enforcer.KindBPF
	}
	return enforcer.KindUnknown
}

// ---- Enforcer: watch set -------------------------------------------------

func (l *Loader) Watch(pid uint32) error         { return l.setWatch(pid, watchFull) }
func (l *Loader) WatchEgress(pid uint32) error   { return l.setWatch(pid, watchEgress) }
func (l *Loader) Unwatch(pid uint32) error       { return l.delWatch(pid) }
func (l *Loader) UnwatchEgress(pid uint32) error { return l.delWatch(pid) }

func (l *Loader) setWatch(pid uint32, val uint8) error {
	m := l.maps["watched_pids"]
	if m == nil {
		return errors.New("loader: watched_pids missing")
	}
	return m.Update(pid, val, ebpf.UpdateAny)
}

func (l *Loader) delWatch(pid uint32) error {
	m := l.maps["watched_pids"]
	if m == nil {
		return errors.New("loader: watched_pids missing")
	}
	if err := m.Delete(pid); err != nil && !errors.Is(err, ebpf.ErrKeyNotExist) {
		return err
	}
	return nil
}

// ---- Enforcer: posture ---------------------------------------------------

func (l *Loader) SetObserveMode(observe bool) error {
	m := l.maps["enforcement_mode"]
	if m == nil {
		return errors.New("loader: enforcement_mode missing")
	}
	v := uint8(0)
	if observe {
		v = 1
	}
	return m.Update(uint32(0), v, ebpf.UpdateAny)
}

func (l *Loader) SetStopProtect(on bool) error {
	m := l.maps["root_proof"]
	if m == nil {
		return errors.New("loader: root_proof missing")
	}
	v := uint8(0)
	if on {
		v = 1
	}
	return m.Update(uint32(0), v, ebpf.UpdateAny)
}

// Unlock is a documented no-op in the open reference: the timed operator-stop
// window is a platform extension (guard.bpf.c notes the window check lives in
// the full build). Kept to satisfy the interface.
func (l *Loader) Unlock(time.Duration) error { return nil }

// PreAuthorize is a documented no-op in the open reference: there is no kernel
// preauth table here (exec.bpf.c keeps the default fail-closed). A platform
// build adds a per-pid preauth map and consults it at the hook.
func (l *Loader) PreAuthorize(enforcer.PreAuth) error { return nil }

// ---- Enforcer: quarantine ------------------------------------------------

func (l *Loader) QuarantineBinary(path string) error {
	id, err := statID(path)
	if err != nil {
		return err
	}
	if id.Zero() {
		return fmt.Errorf("loader: %s has no stable identity (unlinked/memfd)", path)
	}
	return l.orTrust(id, idQuarantine)
}

func (l *Loader) UnquarantineBinary(path string) error {
	id, err := statID(path)
	if err != nil {
		return err
	}
	if id.Zero() {
		return nil
	}
	return l.clearTrust(fileID{Dev: id.Dev, Ino: id.Ino}, idQuarantine)
}

func statID(path string) (enforcer.FileID, error) {
	return compile.StatResolver(path)
}

func (l *Loader) orTrust(id enforcer.FileID, bits uint32) error {
	m := l.maps["trust_by_id"]
	if m == nil {
		return errors.New("loader: trust_by_id missing")
	}
	k := fileID{Dev: id.Dev, Ino: id.Ino}
	var cur uint32
	_ = m.Lookup(k, &cur) // absent -> 0
	return m.Update(k, cur|bits, ebpf.UpdateAny)
}

func (l *Loader) clearTrust(k fileID, bits uint32) error {
	m := l.maps["trust_by_id"]
	if m == nil {
		return errors.New("loader: trust_by_id missing")
	}
	var cur uint32
	if err := m.Lookup(k, &cur); err != nil {
		return nil // nothing to clear
	}
	cur &^= bits
	if cur == 0 {
		if err := m.Delete(k); err != nil && !errors.Is(err, ebpf.ErrKeyNotExist) {
			return err
		}
		return nil
	}
	return m.Update(k, cur, ebpf.UpdateAny)
}

// TrustExec marks an inode exec-trusted (used when programming a policy).
func (l *Loader) TrustExec(id enforcer.FileID) error { return l.orTrust(id, idTrustExec) }

// DumpTrust reads back the trust_by_id map (diagnostics/tests).
func (l *Loader) DumpTrust() map[enforcer.FileID]uint32 {
	out := map[enforcer.FileID]uint32{}
	m := l.maps["trust_by_id"]
	if m == nil {
		return out
	}
	var k fileID
	var v uint32
	it := m.Iterate()
	for it.Next(&k, &v) {
		out[enforcer.FileID{Dev: k.Dev, Ino: k.Ino}] = v
	}
	return out
}

// ---- egress --------------------------------------------------------------

// DefaultEgress sets default_egress[0]: true = allow unmatched, false = deny.
func (l *Loader) DefaultEgress(allow bool) error {
	m := l.maps["default_egress"]
	if m == nil {
		return errors.New("loader: default_egress missing")
	}
	v := uint8(2) // deny
	if allow {
		v = 1
	}
	return m.Update(uint32(0), v, ebpf.UpdateAny)
}

// DenyEgress programs a deny for ip:port. A v4 address is programmed both as its
// AF_INET key and as its NAT64 (64:ff9b::/96) AF_INET6 form, so a translated
// destination cannot slip the floor (TESTPLAN #nat64). A v6 address is
// programmed as-is (a v4-mapped ::ffff: form is normalized to v4 in-kernel, so
// deny its v4 form).
func (l *Loader) DenyEgress(ip net.IP, port uint16) error { return l.egress(ip, port, 2) }

// AllowEgress programs an explicit allow (consulted before the default).
func (l *Loader) AllowEgress(ip net.IP, port uint16) error { return l.egress(ip, port, 1) }

func (l *Loader) egress(ip net.IP, port uint16, verdict uint8) error {
	m := l.maps["egress_verdict"]
	if m == nil {
		return errors.New("loader: egress_verdict missing")
	}
	if v4 := ip.To4(); v4 != nil {
		var k egressKey
		k.Family = afINET
		k.Port = port
		copy(k.Addr[:4], v4)
		if err := m.Update(k, verdict, ebpf.UpdateAny); err != nil {
			return err
		}
		// NAT64 v6 form.
		var k6 egressKey
		k6.Family = afINET6
		k6.Port = port
		copy(k6.Addr[:12], nat64Prefix[:])
		copy(k6.Addr[12:16], v4)
		return m.Update(k6, verdict, ebpf.UpdateAny)
	}
	v6 := ip.To16()
	if v6 == nil {
		return fmt.Errorf("loader: bad ip %v", ip)
	}
	var k egressKey
	k.Family = afINET6
	k.Port = port
	copy(k.Addr[:], v6)
	return m.Update(k, verdict, ebpf.UpdateAny)
}

// ---- protect -------------------------------------------------------------

// Protect adds pid to protected_pids (a watched agent may not signal/ptrace/bpf
// against it). The loader protects its own pid in New.
func (l *Loader) Protect(pid uint32) error {
	m := l.maps["protected_pids"]
	if m == nil {
		return errors.New("loader: protected_pids missing")
	}
	return m.Update(pid, uint8(1), ebpf.UpdateAny)
}

// ---- policy programming --------------------------------------------------

// Program writes a compiled policy into the maps: inode trust/quarantine, the
// egress default, and any egress rules that carry a literal IP. Host and CIDR
// rules (which need DNS resolution and an LPM trie) are returned as deferred so
// the caller can resolve them; the open reference programs literal IPs only.
func (l *Loader) Program(me *compile.MapEntries) (deferred []policy.EgressRule, err error) {
	if me == nil {
		return nil, errors.New("loader: nil map entries")
	}
	if err := l.SetObserveMode(me.Observe); err != nil {
		return nil, err
	}
	if err := l.DefaultEgress(me.DefaultEgress == 1); err != nil {
		return nil, err
	}
	for id, bits := range me.TrustByID {
		if err := l.orTrust(id, bits); err != nil {
			return nil, err
		}
	}
	for _, r := range me.EgressRules {
		if ip := net.ParseIP(r.Host); ip != nil {
			verdict := uint8(1)
			if r.Action == policy.Deny {
				verdict = 2
			}
			if err := l.egress(ip, uint16(r.Port), verdict); err != nil {
				return nil, err
			}
			continue
		}
		deferred = append(deferred, r) // host/CIDR: needs runtime resolution
	}
	return deferred, nil
}

// ---- teardown ------------------------------------------------------------

// Close detaches every program and releases every map. Idempotent. Because no
// program or link is pinned, Close fully reverses the attach: the box returns to
// its prior state.
func (l *Loader) Close() error {
	if l == nil {
		return nil
	}
	if l.rb != nil {
		_ = l.rb.Close()
		l.rb = nil
	}
	for _, lk := range l.links {
		_ = lk.Close()
	}
	l.links = nil
	for _, c := range l.colls {
		c.Close()
	}
	l.colls = nil
	for _, m := range l.maps {
		_ = m.Close()
	}
	l.maps = map[string]*ebpf.Map{}
	return nil
}
