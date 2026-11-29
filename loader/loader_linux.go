//go:build linux

// Package loader loads the verifier-checked BPF objects in bpf/, shares the
// common maps across the separately-compiled programs, attaches the LSM and
// BTF-tracepoint hooks, and exposes the result as an enforcer.Enforcer. It is
// the "attach eBPF easily" piece: New() returns a live, attached enforcer whose
// maps can be driven immediately (Watch, DenyBinary, egress rules), and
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
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/btf"
	"github.com/cilium/ebpf/link"
	"github.com/cilium/ebpf/ringbuf"
	"github.com/cilium/ebpf/rlimit"

	"golang.org/x/sys/unix"

	"github.com/interposed/engine/compile"
	"github.com/interposed/engine/enforcer"
	"github.com/interposed/engine/policy"
)

// Verdict bits mirror enum id_verdict in bpf/common.bpf.h.
const (
	idAllowExec   uint32 = 1 << 0
	idAllowOpen   uint32 = 1 << 1
	idDenied      uint32 = 1 << 2
	idWriteDenied uint32 = 1 << 3
	idReadDenied  uint32 = 1 << 4
	idQuietDenied uint32 = 1 << 5
	idAliased     uint32 = 1 << 6 // set by the kernel on a watched hardlink; never policy
)

// watch-set values mirror watched_pids values in bpf/common.bpf.h.
const (
	watchFull   uint8 = 1 // exec + file + net + ptrace gated
	watchEgress uint8 = 2 // IP egress only (plus self-protection)
)

// watchVal mirrors struct watch_val in bpf/common.bpf.h: the value of
// watched_pids and of the watched_task task storage.
type watchVal struct {
	Mode   uint8
	Pad    [3]uint8
	Handle uint32 // egress handle for an egress-only tree, 0 = machine-global
	Tree   uint32 // watch-tree id, assigned at Watch and inherited at fork
	Root   uint32 // pid watched to start the tree: an event label, never a key
}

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

// cidrKey mirrors struct cidr_key {__u32 prefixlen; __u8 addr[16];}, the LPM-trie
// key for egress_cidr_deny / egress_cidr_allow. Addr is in v6 space (a v4 rule is
// stored as its ::ffff: and NAT64 forms); prefixlen is bits over Addr.
type cidrKey struct {
	PrefixLen uint32
	Addr      [16]byte
}

// bpfEvent mirrors struct event in bpf/common.bpf.h (packed, little-endian on
// the amd64/arm64 targets). binary.Read consumes the fields in order; the C
// struct has no interior padding (comm follows would_deny directly).
type bpfEvent struct {
	PID       uint32
	Kind      uint32
	Dev       uint64
	Ino       uint64
	CgroupID  uint64
	UID       uint32
	DPort     uint16
	DFamily   uint8
	WouldDeny uint8 // 0 denied, 1 observe would-deny, 2 learned, 3 learned in a foreign mount namespace
	DAddr     [16]byte
	Comm      [16]byte
	Path      [256]byte
	Tree      uint32 // acting task's watch-tree id, 0 = none
	Root      uint32 // pid watched to start that tree (a label)
	Num       uint32 // signal number / socket family / bpf command
	Peer      uint32 // target tgid of a signal or ptrace
}

// would_deny wire values (enum in common.bpf.h).
const (
	wdDeny    = 0
	wdObserve = 1
	wdLearned = 2
	// wdLearnedNS: learned, by a task whose mount namespace is not the host's.
	// Its paths are relative to that namespace, not host paths.
	wdLearnedNS = 3
)

// address families on the wire (Linux AF_INET / AF_INET6).
const (
	afInet  = 2
	afInet6 = 10
)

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
	"verdict_by_id":     true,
	"watched_pids":      true,
	"enforcement_mode":  true,
	"events":            true,
	"preauth":           true,
	"watch_degraded":    true,
	"watched_task":      true,
	"learn_mode":        true,
	"learn_cgroups":     true,
	"learn_seen":        true,
	"learn_hostns":      true,
	"learn_rate":        true,
	"ev_dropped":        true,
	"ev_suppressed":     true,
	"ev_repeat":         true,
	"ev_repeat_cfg":     true,
	"mntns_cfg":         true,
	"fdpass_cfg":        true,
	"policy_gen":        true,
	"policy_writer":     true,
	"ev_budget":         true,
	"ev_budget_cfg":     true,
	"ev_throttled":      true,
	"sqpoll_gate":       true,
	"iouring_fops_addr": true,
}

// Loader is a live, attached BPF-LSM enforcer. It implements enforcer.Enforcer.
type Loader struct {
	maps  map[string]*ebpf.Map
	colls []*ebpf.Collection
	links []link.Link
	rb    *ringbuf.Reader
	self  uint32

	// mu guards the userspace bookkeeping below. The maps themselves are
	// kernel objects and need no lock; this state exists so that removals
	// evict exactly what an add wrote and a policy replace keeps what is not
	// policy.
	mu       sync.Mutex
	nextTree uint32                     // last watch-tree id handed out
	handles  handleSet                  // retired egress handles
	binDeny  map[string]enforcer.FileID // DenyBinary path -> the inode it sealed
	quiet    map[string]enforcer.FileID // QuietDenyPath path -> the inode it sealed (zero if none)
	nameDeny map[string][]net.IP        // denied name pattern -> its eagerly denied addresses
	static   map[string]int             // static name-deny address -> reference count
	contain  []net.IP                   // resolver addresses containment currently denies
	rec      map[string]map[string]bool // Reprogram: map name -> keys written this generation

	treeRoots    map[uint32]uint32            // tree id -> the pid watched to start it
	treeMarks    map[uint32]watchVal          // tree id -> the mark its members carry (mode, handle)
	pendDown     map[egressKey]uint8          // Reprogram: verdicts weaker than the old generation's, applied last
	guardHold    bool                         // program(): path guards are rebuilt once, at the end
	resolversSet bool                         // SetDNSResolvers was called (even with an empty set)
	grants       map[string][]preauthKey      // approval -> the exact kernel keys it wrote
	resolvers    []net.IP                     // SetDNSResolvers: trusted answer sources
	exempt       []net.IP                     // SetNameDenyExempt: never deniable by an answer
	btrfs        bool                         // btrfs types were relocatable at load (BtrfsIdentity)
	aliasBy      map[string][]enforcer.FileID // deny root -> inodes its link scan marked aliased
	aliasRef     map[enforcer.FileID]int      // inode -> how many deny roots' scans marked it
	aliasOver    uint64                       // link-scan entries skipped (bounds, unresolvable)
	ringsUngated atomic.Uint64                // foreign SQPOLL rings whose thread could not be gated

	// progMu serializes whole-policy replaces (Reset / Reprogram).
	progMu sync.Mutex

	// The machine-wide SNI program: a separate object, loaded and attached to
	// the cgroup v2 root only by SetMachineSNI(true). Guarded by mu.
	sniColl *ebpf.Collection
	sniLink link.Link
}

var _ enforcer.Enforcer = (*Loader)(nil)

// New loads the embedded objects, shares the common maps, attaches every hook,
// and marks the loader's own process protected so a watched child cannot signal
// or ptrace it. The returned Loader is ready to drive before Start is called.
func New() (*Loader, error) {
	if err := checkBPFLSM(lsmListPath); err != nil {
		return nil, err
	}
	l, err := loadObjects()
	if err != nil {
		return nil, err
	}
	return l.attach()
}

// Verify loads every embedded object into the kernel and unloads it again. It
// attaches nothing and changes nothing on the machine, so it does not need
// BPF-LSM in the active LSM list, only root. Loading is the step where the
// kernel verifier accepts or refuses each program, so this answers one
// question: does the kernel accept the objects this binary was built with.
//
// The verifier judges what the compiler emitted, not the C source, so the
// answer can differ between compiler versions for the same source. CI runs this
// once per supported clang.
func Verify() error {
	l, err := loadObjects()
	if err != nil {
		return err
	}
	return l.Close()
}

// loadObjects parses the embedded objects, creates the shared maps and loads
// every collection. Nothing is attached.
func loadObjects() (*Loader, error) {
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
	// btrfs identity is computed in-kernel only if btrfs's types can be
	// relocated now (see inode_dev in common.bpf.h); say so to the resolver
	// before anything is resolved.
	l.btrfs = btrfsTypesPresent()
	compile.SetBtrfsIdentity(l.btrfs)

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
	return l, nil
}

// attach configures a loaded Loader and attaches every hook. On failure the
// Loader is closed.
func (l *Loader) attach() (*Loader, error) {
	// 2b. Turn on repeat suppression with the default window before any hook
	// is attached, so it holds from the first event.
	if err := l.SetEventRepeatWindow(DefaultEventRepeatWindow); err != nil {
		l.Close()
		return nil, err
	}
	// 2c. The event budget, and the engine's own tgid as the writer whose
	// map writes start a new policy generation (see policy_gen).
	if err := l.SetEventBudget(DefaultEventBudgetBurst, DefaultEventBudgetRate); err != nil {
		l.Close()
		return nil, err
	}
	if m := l.maps["iouring_fops_addr"]; m != nil {
		if b, err := os.ReadFile("/proc/kallsyms"); err == nil {
			if a := kallsymAddr(string(b), "io_uring_fops"); a != 0 {
				_ = m.Update(uint32(0), a, ebpf.UpdateAny)
			}
		}
	}
	// The network namespace the box's resolvers answer in: the engine's own.
	// The DNS observer trusts an answer only when it was received there; an
	// answer a process sends itself inside a private namespace is not the
	// box's resolver, whatever source address it carries.
	if m := l.maps["dns_netns"]; m != nil {
		var st unix.Stat_t
		if err := unix.Stat("/proc/self/ns/net", &st); err == nil {
			_ = m.Update(uint32(0), uint32(st.Ino), ebpf.UpdateAny)
		}
	}
	if m := l.maps["policy_writer"]; m != nil {
		if err := m.Update(uint32(0), l.self, ebpf.UpdateAny); err != nil {
			l.Close()
			return nil, fmt.Errorf("loader: policy writer: %w", err)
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

	// 3b. Tell the DNS observer where the kernel keeps the two bases it needs
	// to read a datagram's page fragments. Best effort: without them it reads
	// only the linear part of a datagram.
	l.initMMSyms()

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
			if ev.Dest != nil {
				// Label the destination with the name a DNS answer gave it,
				// when one was seen. A label only: nothing decides on it.
				ev.Host = l.seenName(ev.CgroupID, ev.Dest.IP)
			}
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
	ev := &enforcer.Event{
		Kind:      kindFromWire(be.Kind),
		PID:       int(be.PID),
		UID:       int(be.UID),
		Process:   cstr(be.Comm[:]),
		Target:    cstr(be.Path[:]),
		FileID:    enforcer.FileID{Dev: be.Dev, Ino: be.Ino},
		CgroupID:  be.CgroupID,
		Tree:      be.Tree,
		TreeRoot:  int(be.Root),
		Num:       be.Num,
		TargetPID: int(be.Peer),
		WouldDeny: be.WouldDeny == wdObserve,
		Learned:   be.WouldDeny == wdLearned || be.WouldDeny == wdLearnedNS,
		ForeignNS: be.WouldDeny == wdLearnedNS,
		At:        time.Now(),
		Raw:       be,
	}
	if d := decodeDest(be); d != nil {
		ev.Dest = d
		// A connect event carries no path; its target is the destination.
		if ev.Target == "" {
			ev.Target = net.JoinHostPort(d.IP.String(), strconv.Itoa(int(d.Port)))
		}
	}
	return ev
}

// decodeDest reads the destination of a net.connect event, or nil when the
// event carries none (a non-IP family, or a non-connect kind).
func decodeDest(be *bpfEvent) *enforcer.Dest {
	switch be.DFamily {
	case afInet:
		ip := make(net.IP, 4)
		copy(ip, be.DAddr[:4])
		return &enforcer.Dest{IP: ip, Port: be.DPort}
	case afInet6:
		ip := make(net.IP, 16)
		copy(ip, be.DAddr[:])
		if v4 := ip.To4(); v4 != nil {
			ip = v4 // ::ffff:a.b.c.d reads as the v4 address
		}
		return &enforcer.Dest{IP: ip, Port: be.DPort}
	}
	return nil
}

// ---- learn plane ---------------------------------------------------------

// SetLearnMode turns the kernel learn plane on or off. Learning is passive: it
// records what unwatched workloads in the learn cgroups do and never gates
// them. The daemon turns it on only in observe posture.
func (l *Loader) SetLearnMode(on bool) error {
	m := l.maps["learn_mode"]
	if m == nil {
		return errors.New("loader: learn_mode missing")
	}
	v := uint8(0)
	if on {
		v = 1
	}
	return m.Update(uint32(0), v, ebpf.UpdateAny)
}

// SetLearnCgroups replaces the set of level-2 cgroup ids the learn plane
// records from. Ids no longer present are removed, so a unit that goes away or
// is excluded stops being learned on the next call.
func (l *Loader) SetLearnCgroups(ids []uint64) error {
	m := l.maps["learn_cgroups"]
	if m == nil {
		return errors.New("loader: learn_cgroups missing")
	}
	want := make(map[uint64]bool, len(ids))
	for _, id := range ids {
		want[id] = true
	}
	var (
		k    uint64
		v    uint8
		gone []uint64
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
	one := uint8(1)
	for id := range want {
		if err := m.Update(id, one, ebpf.UpdateAny); err != nil {
			return fmt.Errorf("loader: learn cgroup %d: %w", id, err)
		}
	}
	return nil
}

// Dropped returns how many events the kernel has lost to a full ring buffer
// since load. A deny still held for each of them; only the record is missing.
func (l *Loader) Dropped() uint64 {
	m := l.maps["ev_dropped"]
	if m == nil {
		return 0
	}
	var n uint64
	if err := m.Lookup(uint32(0), &n); err != nil {
		return 0
	}
	return n
}

// Suppressed returns how many events the kernel did not write to the ring
// because the same task had already emitted EventRepeatBurst identical ones in
// the current repeat window (see SetEventRepeatWindow). Unlike Dropped these
// are not gaps: identical records were delivered in that window before each.
func (l *Loader) Suppressed() uint64 {
	m := l.maps["ev_suppressed"]
	if m == nil {
		return 0
	}
	var n uint64
	if err := m.Lookup(uint32(0), &n); err != nil {
		return 0
	}
	return n
}

// Throttled is how many events were not written because their source (a
// watch tree, or an unwatched process's cgroup) was over its event budget.
// Each run of them is reported in the stream by one KindGap event before that
// source's next recorded event.
func (l *Loader) Throttled() uint64 {
	m := l.maps["ev_throttled"]
	if m == nil {
		return 0
	}
	var n uint64
	if err := m.Lookup(uint32(0), &n); err != nil {
		return 0
	}
	return n
}

// PolicyGeneration is the kernel's policy generation: it counts the map
// writes this process has made. A repeat of an event across a change of it is
// never folded (see SetEventRepeatWindow).
func (l *Loader) PolicyGeneration() uint32 {
	m := l.maps["policy_gen"]
	if m == nil {
		return 0
	}
	var n uint32
	if err := m.Lookup(uint32(0), &n); err != nil {
		return 0
	}
	return n
}

// SetEventBudget sets the per-source event budget: burst events at once,
// refilled at rate per second; past it a source's events are counted instead
// of written (Throttled) and reported by a KindGap event. Either value 0 turns
// the budget off. Verdicts are never affected. The default, set at load, is
// DefaultEventBudgetBurst / DefaultEventBudgetRate.
func (l *Loader) SetEventBudget(burst, rate uint64) error {
	if err := validEventBudget(burst, rate); err != nil {
		return err
	}
	m := l.maps["ev_budget_cfg"]
	if m == nil {
		return errors.New("loader: ev_budget_cfg missing")
	}
	// rate first when turning on, burst first when turning off: the kernel
	// reads "off" whenever either is 0, so no half-written state is "on".
	if burst == 0 || rate == 0 {
		if err := m.Update(uint32(0), uint64(0), ebpf.UpdateAny); err != nil {
			return fmt.Errorf("loader: set event budget: %w", err)
		}
		return nil
	}
	if err := m.Update(uint32(1), rate, ebpf.UpdateAny); err != nil {
		return fmt.Errorf("loader: set event budget: %w", err)
	}
	if err := m.Update(uint32(0), burst, ebpf.UpdateAny); err != nil {
		return fmt.Errorf("loader: set event budget: %w", err)
	}
	return nil
}

// BtrfsIdentity reports whether files on btrfs get their per-subvolume
// identity in-kernel. It is true when btrfs's types could be relocated when
// the engine loaded (btrfs built in, or its module loaded then). When false,
// inode rules for a file on btrfs are refused (compile.ErrBtrfsIdentity)
// rather than keyed on an identity the kernel would not use; reload the
// engine after loading the btrfs module.
func (l *Loader) BtrfsIdentity() bool { return l.btrfs }

// SetEventRepeatWindow sets the repeat window: per window a task emits at most
// EventRepeatBurst identical events and the rest are suppressed. 0 turns
// suppression off (every event is
// written to the ring, as before); a negative window is refused. The default,
// set at load, is DefaultEventRepeatWindow. Verdicts are never affected: only
// whether a repeated record reaches userspace.
func (l *Loader) SetEventRepeatWindow(d time.Duration) error {
	ns, err := repeatWindowNS(d)
	if err != nil {
		return err
	}
	m := l.maps["ev_repeat_cfg"]
	if m == nil {
		return errors.New("loader: ev_repeat_cfg missing")
	}
	if err := m.Update(uint32(0), ns, ebpf.UpdateAny); err != nil {
		return fmt.Errorf("loader: set event repeat window: %w", err)
	}
	return nil
}

// SetLearnHostNS tells the kernel which mount namespace is the host's, so a
// learned path from any other namespace (a container, a private mount tree) is
// tagged as foreign rather than read as a host path. Called once at start with
// the daemon's own mount namespace; until it is called every learned path is
// treated as foreign.
func (l *Loader) SetLearnHostNS(inum uint32) error {
	m := l.maps["learn_hostns"]
	if m == nil {
		return errors.New("loader: learn_hostns missing")
	}
	return m.Update(uint32(0), inum, ebpf.UpdateAny)
}

// dnsSeenKey mirrors struct dns_seen_key {__u64 cgid; struct egress_key a; __u32 pad;}.
type dnsSeenKey struct {
	CgroupID uint64
	A        egressKey
	Pad      uint32
}

// seenName returns the name a DNS answer most recently gave ip WITHIN the
// cgroup cg, or "" when none was observed there. Labels are scoped to the
// cgroup that received the answer, so a workload can only label its own
// connections. The kernel fills dns_seen only in observe posture or for a
// learn-cgroup task; it is a label for the record, never a decision input.
func (l *Loader) seenName(cg uint64, ip net.IP) string {
	m := l.maps["dns_seen"]
	if m == nil || ip == nil {
		return ""
	}
	var k dnsSeenKey
	k.CgroupID = cg
	if v4 := ip.To4(); v4 != nil {
		k.A.Family = afInet
		copy(k.A.Addr[:], v4)
	} else {
		k.A.Family = afInet6
		copy(k.A.Addr[:], ip.To16())
	}
	var name [128]byte
	if err := m.Lookup(&k, &name); err != nil {
		return ""
	}
	return cstr(name[:])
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
	case 10: // EV_FDPASS
		return enforcer.KindFDPass
	case 11: // EV_GAP
		return enforcer.KindGap
	}
	return enforcer.KindUnknown
}

// ---- Enforcer: watch set -------------------------------------------------

// Watch marks pid FULLY watched: every hook gates it and its descendants.
func (l *Loader) Watch(pid uint32) error { return l.setWatch(pid, watchFull, 0) }

// WatchEgress marks pid and its descendants EGRESS-ONLY against the
// machine-global egress tables: only their IP egress is gated (connect, and
// sendmsg to an address), plus the self-protection rules (no signalling or
// ptracing the daemon, no bpf()). No file, exec, mutation, ptrace, socket
// family, AF_UNIX, fd-pass or io_uring rule applies to them. They are also
// held to the private-range floor (RFC 1918, fc00::/7) on top of the
// link-local floor every watched process has.
func (l *Loader) WatchEgress(pid uint32) error { return l.setWatch(pid, watchEgress, 0) }

func (l *Loader) Unwatch(pid uint32) error       { return l.delWatch(pid) }
func (l *Loader) UnwatchEgress(pid uint32) error { return l.delWatch(pid) }

// setWatch writes pid's watch mark. A pid that is already in a watch tree (it
// was forked from a watched parent, or watched before) keeps that tree's id, so
// a tree-scoped approval granted to the session root still covers it; a pid
// seen for the first time becomes the root of a new tree with a fresh id.
func (l *Loader) setWatch(pid uint32, mode uint8, handle uint32) error {
	m := l.maps["watched_pids"]
	if m == nil {
		return errors.New("loader: watched_pids missing")
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	v := watchVal{Mode: mode, Handle: handle}
	var cur watchVal
	if err := m.Lookup(pid, &cur); err == nil && cur.Tree != 0 {
		v.Tree, v.Root = cur.Tree, cur.Root
	} else {
		l.nextTree++
		v.Tree, v.Root = l.nextTree, pid
		if l.treeRoots == nil {
			l.treeRoots = map[uint32]uint32{}
		}
		l.treeRoots[v.Tree] = pid
	}
	if l.treeMarks == nil {
		l.treeMarks = map[uint32]watchVal{}
	}
	if pid == v.Root {
		// what a process adopted into this tree later must carry
		l.treeMarks[v.Tree] = watchVal{Mode: mode, Handle: handle, Tree: v.Tree, Root: v.Root}
	}
	if err := m.Update(pid, v, ebpf.UpdateAny); err != nil {
		return err
	}
	// A polling ring it already holds, made by someone else, would run its
	// work as that someone (see sqpoll_gate in common.bpf.h).
	return l.gateForeignRings("/proc", pid, v)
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

// watchOf reads pid's watched_pids entry.
func (l *Loader) watchOf(pid uint32) (watchVal, bool, error) {
	m := l.maps["watched_pids"]
	if m == nil {
		return watchVal{}, false, errors.New("loader: watched_pids missing")
	}
	var v watchVal
	e := m.Lookup(pid, &v)
	if errors.Is(e, ebpf.ErrKeyNotExist) {
		return watchVal{}, false, nil
	}
	if e != nil {
		return watchVal{}, false, e
	}
	return v, true, nil
}

// WatchedValue reports the raw watch mode in the watched_pids entry for a tgid,
// if present (1 fully watched, 2 egress-only). For tests and diagnostics:
// present=false means the tgid is not in the watch set (so any gating of it
// must come from the task-local mark or the degraded real_parent walk).
func (l *Loader) WatchedValue(pid uint32) (val uint8, present bool, err error) {
	v, ok, err := l.watchOf(pid)
	return v.Mode, ok, err
}

// SetWatchDegraded sets the degraded flag. In the degraded state, enforcement
// hooks fall back to a bounded real_parent walk (watched_eff) so a descendant
// of a watched process that escaped fork-propagation under watch-set exhaustion
// is still gated. The kernel sets this itself on a fork-propagation overflow;
// this setter exists for operator recovery and for tests.
func (l *Loader) SetWatchDegraded(on bool) error {
	m := l.maps["watch_degraded"]
	if m == nil {
		return errors.New("loader: watch_degraded missing")
	}
	v := uint8(0)
	if on {
		v = 1
	}
	return m.Update(uint32(0), v, ebpf.UpdateAny)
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

// Unlock opens a window of duration d during which the root-proof
// restrictions on UNWATCHED callers are lifted: an operator (or the daemon
// itself, on a genuine shutdown) can signal the daemon and detach its
// programs. The deadline is CLOCK_MONOTONIC, compared in-kernel on every check,
// so the window closes exactly on time with no userspace timer. It never helps
// a watched process - the watched checks run first and do not consult it. A
// non-positive d opens the minimum window of one second. With stop-protect off
// there is nothing to unlock and the window is simply unused.
func (l *Loader) Unlock(d time.Duration) error {
	m := l.maps["daemon_unlock"]
	if m == nil {
		return errors.New("loader: daemon_unlock missing")
	}
	if d <= 0 {
		d = time.Second
	}
	now := monotonicNow()
	if now == 0 {
		return errors.New("loader: cannot read the monotonic clock; refusing to open an unlock window")
	}
	return m.Update(uint32(0), now+uint64(d), ebpf.UpdateAny)
}

// Lock closes the unlock window immediately, before it would expire.
func (l *Loader) Lock() error {
	m := l.maps["daemon_unlock"]
	if m == nil {
		return errors.New("loader: daemon_unlock missing")
	}
	return m.Update(uint32(0), uint64(0), ebpf.UpdateAny)
}

// Unlocked reports whether an unlock window is open right now.
func (l *Loader) Unlocked() bool {
	m := l.maps["daemon_unlock"]
	if m == nil {
		return false
	}
	var until uint64
	if err := m.Lookup(uint32(0), &until); err != nil {
		return false
	}
	return until != 0 && monotonicNow() < until
}

// preauthKey mirrors struct preauth_key in common.bpf.h.
type preauthKey struct {
	Tgid uint32
	Kind uint16
	Port uint16
	Tgt  [16]byte
}

// PreAuthorize installs a scoped, expiring approval the kernel hooks consult.
//
// Target kinds - exec, file-open, file-write, file-delete, connect - are scoped
// to this pid (not its descendants), this kind, this target, until ExpiresAt.
// Exec and file kinds name a path, resolved to its inode NOW (a later swap at
// the same path is not covered); connect names "ip:port" or a bare ip (any
// port). An exec approval also carries an OPEN approval for the same inode, so
// the approved binary can be opened and read by that process even when the
// inode is read-sealed; it does not carry a write approval (an approved binary
// stays write-protected).
//
// Tree kinds - socket-create, ptrace, fd-pass - have no target (Target is
// ignored) and are scoped to the WATCH TREE that PID belongs to: any pid in the
// tree may be named, and every process in that tree is covered until
// ExpiresAt. PID must be watched (fully) when the approval is installed.
//
// PID must name a live process: an approval for one that has exited is
// refused with ErrProcessGone, because the number would reach the next
// process given it. Set p.Tree (the refused event's Tree) to also refuse a pid
// that has already been given to a process of another tree; or use the
// TreeID forms, which need no pid.
//
// In the kernel a preauth ranks as an ALLOW SOURCE - it opens what the default
// closes and what quarantine holds, but never overrides a written deny, a
// floor, or the daemon's self-protection. Expiry is exact (the hook compares a
// monotonic deadline on every lookup); expired entries are swept lazily on the
// next PreAuthorize call.
func (l *Loader) PreAuthorize(p enforcer.PreAuth) error {
	m := l.maps["preauth"]
	if m == nil {
		return errors.New("loader: preauth missing")
	}
	if p.PID <= 0 {
		return fmt.Errorf("loader: preauth needs a pid (scope is one process, or the watch tree it is in)")
	}
	ttl := time.Until(p.ExpiresAt)
	if ttl <= 0 {
		return fmt.Errorf("loader: preauth for %q already expired (ExpiresAt is the scope's end)", p.Target)
	}
	// The grant is keyed on the bare tgid, so it must go to the process that
	// asked and to no other: refuse a pid whose process has exited (the
	// kernel's exit sweep has already run for it), and after the write make
	// sure the same process still holds the pid - if it exited in between,
	// take the grant back.
	start, err := l.pinRequester(p)
	if err != nil {
		return err
	}
	keys, err := l.preauthKeys(p)
	if err != nil {
		return err
	}
	deadline := monotonicNow() + uint64(ttl)
	for _, k := range keys {
		if err := m.Update(k, deadline, ebpf.UpdateAny); err != nil {
			return err
		}
	}
	if !samePinned(uint32(p.PID), start) {
		for _, k := range keys {
			_ = m.Delete(k)
		}
		return fmt.Errorf("%w: pid %d exited while its approval was written", ErrProcessGone, p.PID)
	}
	l.rememberGrant(grantRef(uint32(p.PID), false, p), keys)
	l.sweepPreauth(m)
	return nil
}

// RevokePreAuth removes an approval PreAuthorize installed, before it expires.
// It takes the same PID, Kind and Target; ExpiresAt is ignored. Revoking an
// absent approval is a no-op.
func (l *Loader) RevokePreAuth(p enforcer.PreAuth) error {
	m := l.maps["preauth"]
	if m == nil {
		return errors.New("loader: preauth missing")
	}
	if p.PID <= 0 {
		return fmt.Errorf("loader: preauth needs a pid")
	}
	// Revoke the keys the approval WROTE, not the keys its target resolves to
	// now: the approved file may have been renamed or replaced since, and a
	// fresh stat would then name a different inode (or none) and leave the
	// real grant in place.
	keys, remembered := l.forgetGrant(grantRef(uint32(p.PID), false, p))
	if !remembered {
		var err error
		if keys, err = l.preauthKeys(p); err != nil {
			return err
		}
	}
	for _, k := range keys {
		if err := m.Delete(k); err != nil && !errors.Is(err, ebpf.ErrKeyNotExist) {
			return err
		}
	}
	return nil
}

// grantRef names an approval the way its caller does (scope, kind, target),
// so a revoke with the same arguments finds the keys the approval wrote.
func grantRef(scope uint32, tree bool, p enforcer.PreAuth) string {
	return fmt.Sprintf("%d|%v|%d|%s", scope, tree, p.Kind, p.Target)
}

func (l *Loader) rememberGrant(ref string, keys []preauthKey) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.grants == nil {
		l.grants = map[string][]preauthKey{}
	}
	if len(l.grants) > 8192 {
		// Bound the table by dropping records whose grant is DEAD in the
		// kernel (expired or already revoked) - never a live one: a live
		// grant that lost its record would be revoked by re-stat-ing its
		// target, which is the weakness the record exists to remove.
		m := l.maps["preauth"]
		now := monotonicNow()
		for r, ks := range l.grants {
			live := false
			for _, k := range ks {
				var dl uint64
				if m != nil && m.Lookup(k, &dl) == nil && dl > now {
					live = true
					break
				}
			}
			if !live {
				delete(l.grants, r)
			}
		}
	}
	l.grants[ref] = keys
}

func (l *Loader) forgetGrant(ref string) ([]preauthKey, bool) {
	l.mu.Lock()
	defer l.mu.Unlock()
	keys, ok := l.grants[ref]
	delete(l.grants, ref)
	return keys, ok
}

// preauthKeys builds the kernel keys for p: tgid-scoped for target kinds,
// tree-scoped (the key's tgid field carries the tree id) for tree kinds.
func (l *Loader) preauthKeys(p enforcer.PreAuth) ([]preauthKey, error) {
	targets, err := preauthTargets(p, compile.StatResolver)
	if err != nil {
		return nil, err
	}
	scope := uint32(p.PID)
	if preauthIsTree(p.Kind) {
		tree, ok := l.TreeOf(uint32(p.PID))
		if !ok {
			return nil, fmt.Errorf("loader: preauth %v: pid %d is not in a watch tree (the approval is scoped to a watched tree)", p.Kind, p.PID)
		}
		scope = tree
	}
	keys := make([]preauthKey, 0, len(targets))
	for _, t := range targets {
		keys = append(keys, preauthKey{Tgid: scope, Kind: t.kind, Port: t.port, Tgt: t.tgt})
	}
	return keys, nil
}

// TreeOf returns the watch-tree id of pid: the id assigned when the tree's root
// was watched and inherited by every descendant at fork. ok is false when pid
// is not in the watch set, or is egress-only (tree-scoped approvals gate
// nothing for an egress-only process).
func (l *Loader) TreeOf(pid uint32) (tree uint32, ok bool) {
	v, present, err := l.watchOf(pid)
	if err != nil || !present || v.Tree == 0 || v.Mode == watchEgress {
		return 0, false
	}
	return v.Tree, true
}

// PreAuthCountForInode counts the live (unexpired) file/exec grants whose
// target inode is (id.Dev, id.Ino), across all tgids. For tests and
// diagnostics: it is how the inode-invalidation on unlink/rename is observed
// (a grant that outlived its inode would still be counted here). EV_CONNECT
// grants carry an address in the target, not an inode, and are excluded.
func (l *Loader) PreAuthCountForInode(id enforcer.FileID) (int, error) {
	m := l.maps["preauth"]
	if m == nil {
		return 0, errors.New("loader: preauth missing")
	}
	var tgt [16]byte
	binary.LittleEndian.PutUint64(tgt[0:8], id.Dev)
	binary.LittleEndian.PutUint64(tgt[8:16], id.Ino)
	const kindConnect = 5 // EV_CONNECT in the kernel enum
	now := monotonicNow()
	var (
		k  preauthKey
		dl uint64
		n  int
	)
	it := m.Iterate()
	for it.Next(&k, &dl) {
		base := k.Kind &^ preauthTreeFlag // a tree-scoped inode grant counts too
		if dl <= now || base == kindConnect || preauthWireIsTree(base) {
			continue
		}
		if k.Tgt == tgt {
			n++
		}
	}
	return n, it.Err()
}

// sweepPreauth removes expired entries. Correctness never depends on it (the
// hook checks the deadline on every lookup); it only keeps the table small.
func (l *Loader) sweepPreauth(m *ebpf.Map) {
	now := monotonicNow()
	var (
		k       preauthKey
		dl      uint64
		expired []preauthKey
	)
	it := m.Iterate()
	for it.Next(&k, &dl) {
		if dl <= now {
			expired = append(expired, k)
		}
	}
	for _, kk := range expired {
		_ = m.Delete(kk)
	}
}

// monotonicNow is CLOCK_MONOTONIC in ns - the same clock bpf_ktime_get_ns
// reads, so userspace deadlines and the in-kernel comparison agree.
func monotonicNow() uint64 {
	var ts unix.Timespec
	if err := unix.ClockGettime(unix.CLOCK_MONOTONIC, &ts); err != nil {
		return 0 // lookup then sees an already-expired entry: fail closed
	}
	return uint64(ts.Sec)*1e9 + uint64(ts.Nsec)
}

// ---- Enforcer: deny ------------------------------------------------

// DenyBinary denies the inode at path for EVERY process on the box, watched or
// not: bprm_check refuses its exec before it looks at who is asking, and
// file_open refuses any open of it. The deny follows the inode, so a rename or
// a hardlink does not shed it. The inode is remembered so UndenyBinary can lift
// the deny even after the file has been moved or deleted.
func (l *Loader) DenyBinary(path string) error {
	id, err := statID(path)
	if err != nil {
		return err
	}
	if id.Zero() {
		return fmt.Errorf("loader: %s has no stable identity (unlinked/memfd)", path)
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if prev, ok := l.binDeny[path]; ok && prev != id {
		// The path now names a different file: lift the deny on the one it
		// named before (unless another denied path still names it).
		delete(l.binDeny, path)
		if !l.binDenyHolds(prev) {
			if err := l.clearVerdict(fileID{Dev: prev.Dev, Ino: prev.Ino}, idDenied); err != nil {
				return err
			}
		}
	}
	if err := l.setVerdictRaw(id, idDenied); err != nil {
		return err
	}
	if l.binDeny == nil {
		l.binDeny = map[string]enforcer.FileID{}
	}
	l.binDeny[path] = id
	return nil
}

// UndenyBinary lifts a DenyBinary. It clears the inode the deny was recorded
// against, and the inode path names now if that differs, so it works whether or
// not the file is still where it was.
func (l *Loader) UndenyBinary(path string) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	var ids []enforcer.FileID
	if prev, ok := l.binDeny[path]; ok {
		delete(l.binDeny, path)
		ids = append(ids, prev)
	}
	if id, err := statID(path); err == nil && !id.Zero() {
		if len(ids) == 0 || ids[0] != id {
			ids = append(ids, id)
		}
	} else if len(ids) == 0 {
		return err // nothing recorded and nothing resolvable (nil when the file is simply unlinked)
	}
	for _, id := range ids {
		if l.binDenyHolds(id) {
			continue // another denied path still names this inode
		}
		if err := l.clearVerdict(fileID{Dev: id.Dev, Ino: id.Ino}, idDenied); err != nil {
			return err
		}
	}
	return nil
}

// binDenyHolds reports whether any recorded DenyBinary still names id. Caller
// holds l.mu.
func (l *Loader) binDenyHolds(id enforcer.FileID) bool {
	for _, v := range l.binDeny {
		if v == id {
			return true
		}
	}
	return false
}

func statID(path string) (enforcer.FileID, error) {
	return compile.StatResolver(path)
}

// setVerdict ORs policy bits into an inode's verdict. During a Reprogram the
// FIRST write to an inode replaces whatever policy bits the previous generation
// left there (keeping only the bits that are not policy: a DenyBinary deny and
// a quiet-deny seal), so a rule that was dropped from the policy does not
// survive on an inode the new policy still mentions.
func (l *Loader) setVerdict(id enforcer.FileID, bits uint32) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.rec != nil {
		k := fileID{Dev: id.Dev, Ino: id.Ino}
		if !l.noted("verdict_by_id", k) {
			m := l.maps["verdict_by_id"]
			if m == nil {
				return errors.New("loader: verdict_by_id missing")
			}
			var cur uint32
			_ = m.Lookup(k, &cur)
			l.note("verdict_by_id", k)
			return m.Update(k, bits|(cur&l.keptBits(id)), ebpf.UpdateAny)
		}
	}
	return l.setVerdictRaw(id, bits)
}

// setVerdictRaw ORs bits into an inode's verdict with no generation logic.
// Caller holds l.mu.
func (l *Loader) setVerdictRaw(id enforcer.FileID, bits uint32) error {
	m := l.maps["verdict_by_id"]
	if m == nil {
		return errors.New("loader: verdict_by_id missing")
	}
	k := fileID{Dev: id.Dev, Ino: id.Ino}
	var cur uint32
	_ = m.Lookup(k, &cur) // absent -> 0
	l.note("verdict_by_id", k)
	return m.Update(k, cur|bits, ebpf.UpdateAny)
}

func (l *Loader) clearVerdict(k fileID, bits uint32) error {
	m := l.maps["verdict_by_id"]
	if m == nil {
		return errors.New("loader: verdict_by_id missing")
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

// AllowExec marks an inode exec-allowed (used when programming a policy).
func (l *Loader) AllowExec(id enforcer.FileID) error { return l.setVerdict(id, idAllowExec) }

// WriteDenyInode seals an inode write-protected: a watched write-open of it is
// refused through any name, so a concrete protected file's protection follows
// the inode and cannot be shed by a hardlink alias or an ancestor rename. The
// compiler sets this for concrete file-deny rules; Program applies it.
func (l *Loader) WriteDenyInode(id enforcer.FileID) error { return l.setVerdict(id, idWriteDenied) }

// UnWriteDenyInode clears the inode write-deny seal.
func (l *Loader) UnWriteDenyInode(id enforcer.FileID) error {
	return l.clearVerdict(fileID{Dev: id.Dev, Ino: id.Ino}, idWriteDenied)
}

// UnAllowExec clears the inode exec-allow bit.
func (l *Loader) UnAllowExec(id enforcer.FileID) error {
	return l.clearVerdict(fileID{Dev: id.Dev, Ino: id.Ino}, idAllowExec)
}

// ReadDenyInode seals an inode read-confidential: a watched process may not open
// it (read or write), receive an fd to it, map it, or read through an already-
// open fd. Scoped to watched processes and posture-gated, so the daemon and the
// operator keep their own access. The compiler sets this for file rules marked
// confidential; Program applies it. Setting it also arms the per-read fast-path
// flag so the read hot path does work only while confidentiality is in use.
func (l *Loader) ReadDenyInode(id enforcer.FileID) error {
	if err := l.setVerdict(id, idReadDenied); err != nil {
		return err
	}
	return l.setHaveReadDenied(true)
}

// UnReadDenyInode clears the inode read-confidential seal. It does NOT disarm
// the fast-path flag: clearing it precisely would need a live count of sealed
// inodes, and leaving the flag armed only keeps a cheap per-read identity check
// running (fail-safe), which a fresh policy load resets.
func (l *Loader) UnReadDenyInode(id enforcer.FileID) error {
	return l.clearVerdict(fileID{Dev: id.Dev, Ino: id.Ino}, idReadDenied)
}

// setHaveReadDenied arms (or clears) the have_read_denied fast-path flag.
func (l *Loader) setHaveReadDenied(on bool) error {
	m := l.maps["have_read_denied"]
	if m == nil {
		return errors.New("loader: have_read_denied missing")
	}
	v := uint8(0)
	if on {
		v = 1
	}
	return m.Update(uint32(0), v, ebpf.UpdateAny)
}

// DumpVerdicts reads back the verdict_by_id map (diagnostics/tests).
func (l *Loader) DumpVerdicts() map[enforcer.FileID]uint32 {
	out := map[enforcer.FileID]uint32{}
	m := l.maps["verdict_by_id"]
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

// QuarantineEgress programs a hold (verdict 3) for ip:port: denied like an
// explicit deny, emitting the same event, but openable by a scoped TTL grant
// (PreAuthorize) for the granted pid - and by nothing else. It ranks below a
// written deny and above every allow source. Like DenyEgress/AllowEgress this
// writes the key unconditionally; rank across rules is the programmer's job
// (Program and ResolveAndProgram order writes allow < quarantine < deny).
func (l *Loader) QuarantineEgress(ip net.IP, port uint16) error { return l.egress(ip, port, 3) }

// ForgetEgress removes the exact egress entry for ip:port (and the NAT64 twin
// a v4 address was programmed with), whatever its verdict. Removing an absent
// entry is a no-op.
func (l *Loader) ForgetEgress(ip net.IP, port uint16) error { return l.egressDel(ip, port) }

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
		if err := l.egressPut(m, k, verdict); err != nil {
			return err
		}
		// NAT64 v6 form.
		var k6 egressKey
		k6.Family = afINET6
		k6.Port = port
		copy(k6.Addr[:12], nat64Prefix[:])
		copy(k6.Addr[12:16], v4)
		return l.egressPut(m, k6, verdict)
	}
	v6 := ip.To16()
	if v6 == nil {
		return fmt.Errorf("loader: bad ip %v", ip)
	}
	var k egressKey
	k.Family = afINET6
	k.Port = port
	copy(k.Addr[:], v6)
	return l.egressPut(m, k, verdict)
}

// egressPut writes one exact egress verdict. Outside a Reprogram it is a plain
// write. Inside one, a verdict WEAKER than the value the previous generation
// left in the slot is not written yet: the new policy may also carry a deny
// for the same key (a literal allow and a host deny that resolve together),
// and writing the allow first would open, for a moment, an address both
// policies deny. The weaker verdict is held in pendDown, raised if a stronger
// one arrives for the key, and written once at the end of the replace.
func (l *Loader) egressPut(m *ebpf.Map, k egressKey, verdict uint8) error {
	l.mu.Lock()
	if l.rec != nil {
		if pv, held := l.pendDown[k]; held {
			if egressRank(verdict) > egressRank(pv) {
				l.pendDown[k] = verdict
			}
			l.mu.Unlock()
			return nil
		}
		if !l.noted("egress_verdict", k) {
			var cur uint8
			if m.Lookup(k, &cur) == nil && egressRank(cur) > egressRank(verdict) {
				if l.pendDown == nil {
					l.pendDown = map[egressKey]uint8{}
				}
				l.pendDown[k] = verdict
				l.note("egress_verdict", k)
				l.mu.Unlock()
				return nil
			}
		}
		l.note("egress_verdict", k)
	}
	l.mu.Unlock()
	return m.Update(k, verdict, ebpf.UpdateAny)
}

// applyPendingDowngrades writes the verdicts egressPut held back. Called at the
// very end of a Reprogram, with the loosening switches.
func (l *Loader) applyPendingDowngrades() error {
	m := l.maps["egress_verdict"]
	l.mu.Lock()
	pend := l.pendDown
	l.pendDown = nil
	l.mu.Unlock()
	for k, v := range pend {
		if err := m.Update(k, v, ebpf.UpdateAny); err != nil {
			return err
		}
	}
	return nil
}

// egressDel deletes the exact key(s) egress() writes for ip:port. A missing
// key is not an error (cleanup paths need not track what was programmed).
func (l *Loader) egressDel(ip net.IP, port uint16) error {
	m := l.maps["egress_verdict"]
	if m == nil {
		return errors.New("loader: egress_verdict missing")
	}
	del := func(k egressKey) error {
		if err := m.Delete(k); err != nil && !errors.Is(err, ebpf.ErrKeyNotExist) {
			return err
		}
		return nil
	}
	if v4 := ip.To4(); v4 != nil {
		var k egressKey
		k.Family = afINET
		k.Port = port
		copy(k.Addr[:4], v4)
		if err := del(k); err != nil {
			return err
		}
		var k6 egressKey
		k6.Family = afINET6
		k6.Port = port
		copy(k6.Addr[:12], nat64Prefix[:])
		copy(k6.Addr[12:16], v4)
		return del(k6)
	}
	v6 := ip.To16()
	if v6 == nil {
		return fmt.Errorf("loader: bad ip %v", ip)
	}
	var k egressKey
	k.Family = afINET6
	k.Port = port
	copy(k.Addr[:], v6)
	return del(k)
}

// LearnIP adds ip to the containment allow set (egress_learned): a watched
// process may reach it because an allowed DNS name resolved to it. Port-
// agnostic (DNS answers an address, not a port). A v4 address is also written
// in its NAT64 form, mirroring egress(). Checked in-kernel after every static
// deny, so learning an address can never undo a deny. The learned set's
// lifecycle is the caller's: ForgetIP on TTL expiry, FlushLearned on reload.
func (l *Loader) LearnIP(ip net.IP) error { return l.learned(ip, false) }

// ForgetIP removes ip (and its NAT64 form) from the learned allow set.
func (l *Loader) ForgetIP(ip net.IP) error { return l.learned(ip, true) }

func (l *Loader) learned(ip net.IP, del bool) error {
	m := l.maps["egress_learned"]
	if m == nil {
		return errors.New("loader: egress_learned missing")
	}
	write := func(k egressKey) error {
		if del {
			if err := m.Delete(k); err != nil && !errors.Is(err, ebpf.ErrKeyNotExist) {
				return err
			}
			return nil
		}
		l.noteLocked("egress_learned", k)
		return m.Update(k, uint8(1), ebpf.UpdateAny)
	}
	if v4 := ip.To4(); v4 != nil {
		var k egressKey
		k.Family = afINET
		copy(k.Addr[:4], v4)
		if err := write(k); err != nil {
			return err
		}
		var k6 egressKey
		k6.Family = afINET6
		copy(k6.Addr[:12], nat64Prefix[:])
		copy(k6.Addr[12:16], v4)
		return write(k6)
	}
	v6 := ip.To16()
	if v6 == nil {
		return fmt.Errorf("loader: bad ip %v", ip)
	}
	var k egressKey
	k.Family = afINET6
	copy(k.Addr[:], v6)
	return write(k)
}

// dnsNameKey mirrors struct dns_name_key in net.bpf.c (LPM trie key: prefix
// length in bits + the reversed, lowercased name bytes).
type dnsNameKey struct {
	PrefixLen uint32
	Name      [dnsNameMax + 8]byte
}

// AllowName adds a DNS name pattern to the in-kernel observer's allow set
// (dns_allowed_names): when a watched process receives a DNS response whose
// QUESTION matches the pattern, the answer addresses are written into
// egress_learned by the kernel itself. An exact name ("api.example.com")
// matches only itself; a wildcard ("*.example.com") matches one-or-more
// leading labels and never the apex, mirroring policy hostMatch. This is the
// path that makes a wildcard host rule enforceable and keeps a containment
// run (DefaultEgress(false)) following TTL churn without userspace in the
// loop. Learned addresses are still consulted AFTER every static deny.
func (l *Loader) AllowName(host string) error { return l.allowedName(host, false) }

// DisallowName removes a DNS name pattern from the observer's allow set.
// Addresses already learned from it stay in egress_learned until ForgetIP or
// FlushLearned; a policy reload should flush.
func (l *Loader) DisallowName(host string) error { return l.allowedName(host, true) }

func (l *Loader) allowedName(host string, del bool) error {
	return l.nameEntry("dns_allowed_names", host, nameAllowVal{On: 1}, del)
}

// nameAllowVal mirrors struct name_allow in net.bpf.c.
type nameAllowVal struct {
	On     uint8
	NPorts uint8
	Ports  [nameAllowPorts]uint16
}

// DenySNI adds a TLS server-name pattern to the in-kernel SNI deny set: a
// watched process sending a ClientHello whose server_name matches (exact, or
// "*.suffix" wildcard) is denied at sendmsg. Deny-only by design - SNI is
// client-asserted, sound to deny by, unsound to allow by. ECH and QUIC are
// documented bypasses; the address-level deny floor remains the backstop.
func (l *Loader) DenySNI(host string) error {
	return l.nameEntry("sni_denied_names", host, uint8(2), false)
}

// UndenySNI removes a server-name pattern from the SNI deny set.
func (l *Loader) UndenySNI(host string) error {
	return l.nameEntry("sni_denied_names", host, uint8(2), true)
}

func (l *Loader) nameEntry(mapName, host string, val any, del bool) error {
	m := l.maps[mapName]
	if m == nil {
		return fmt.Errorf("loader: %s missing", mapName)
	}
	bits, data, err := dnsNameKeyBytes(host)
	if err != nil {
		return err
	}
	k := dnsNameKey{PrefixLen: bits, Name: data}
	if del {
		if err := m.Delete(k); err != nil && !errors.Is(err, ebpf.ErrKeyNotExist) {
			return err
		}
		return nil
	}
	l.noteLocked(mapName, k)
	return m.Update(k, val, ebpf.UpdateAny)
}

// filePathKey mirrors struct file_path_key in file.bpf.c.
type filePathKey struct {
	PrefixLen uint32
	Path      [256]byte
}

// AllowPathWrites / DenyPathWrites program a file-rule subtree (both its
// exact and its subtree LPM entries): writes and mutations by a watched
// process inside it are allowed (1) or denied (2). Longest prefix wins in
// kernel, so a deny nested inside an allow protects its corner. A policy
// quarantine compiles as a deny - held fail-closed, the emitted event is the
// approval plane's signal.
func (l *Loader) AllowPathWrites(path string) error { return l.pathEntry(path, 1, false) }
func (l *Loader) DenyPathWrites(path string) error  { return l.pathEntry(path, 2, false) }

// ForgetPath removes a path rule's entries (absent entries are a no-op).
func (l *Loader) ForgetPath(path string) error { return l.pathEntry(path, 0, true) }

func (l *Loader) pathEntry(path string, val uint8, del bool) error {
	m := l.maps["file_paths"]
	if m == nil {
		return errors.New("loader: file_paths missing")
	}
	entries, err := filePathKeys(path)
	if err != nil {
		return err
	}
	for _, e := range entries {
		k := filePathKey{PrefixLen: e.bits, Path: e.data}
		if del {
			if err := m.Delete(k); err != nil && !errors.Is(err, ebpf.ErrKeyNotExist) {
				return err
			}
			continue
		}
		l.noteLocked("file_paths", k)
		if err := m.Update(k, val, ebpf.UpdateAny); err != nil {
			return err
		}
	}
	// A deny rule is only as good as the names above it: keep the path guards
	// in step with the rules (see path_guard in file.bpf.c).
	return l.syncGuards()
}

// DefaultFileWrite sets the fall-through verdict for watched writes on paths
// no rule covers: allow(true) or deny(false). The map's unprogrammed state
// (0) is also a deny, so a loader with no policy keeps the blanket-deny
// posture rather than falling open.
func (l *Loader) DefaultFileWrite(allow bool) error {
	m := l.maps["file_write_default"]
	if m == nil {
		return errors.New("loader: file_write_default missing")
	}
	v := uint8(2)
	if allow {
		v = 1
	}
	return m.Update(uint32(0), v, ebpf.UpdateAny)
}

// FlushLearned clears the whole learned allow set (policy reload: nothing an
// old policy's names resolved to survives into the new one).
func (l *Loader) FlushLearned() error {
	m := l.maps["egress_learned"]
	if m == nil {
		return errors.New("loader: egress_learned missing")
	}
	var (
		k    egressKey
		v    uint8
		keys []egressKey
	)
	it := m.Iterate()
	for it.Next(&k, &v) {
		keys = append(keys, k)
	}
	if err := it.Err(); err != nil {
		return err
	}
	for _, kk := range keys {
		if err := m.Delete(kk); err != nil && !errors.Is(err, ebpf.ErrKeyNotExist) {
			return err
		}
	}
	return nil
}

// DenyCIDR programs an address-range deny; AllowCIDR an address-range allow. The
// deny trie is consulted before the allow trie in-kernel, so a deny cannot be
// shadowed by a more specific allow (deny-first, matching policy DecideEgress).
func (l *Loader) DenyCIDR(n *net.IPNet) error  { return l.cidr(n, 2) }
func (l *Loader) AllowCIDR(n *net.IPNet) error { return l.cidr(n, 1) }

// QuarantineCIDR programs a held range (verdict 3, in the deny trie): denied
// unless a scoped preauth grant opens the address for the granted pid. Within
// the deny trie, longest prefix decides between a deny and a quarantine.
// UndenyCIDR removes it (same trie).
func (l *Loader) QuarantineCIDR(n *net.IPNet) error { return l.cidr(n, 3) }

// UndenyCIDR / UnallowCIDR remove a previously programmed CIDR rule from its
// trie (both the ::ffff: and NAT64 forms for a v4 prefix). Removing an absent
// rule is a no-op, so cleanup paths need not track what was programmed.
func (l *Loader) UndenyCIDR(n *net.IPNet) error  { return l.cidrDel(n, "egress_cidr_deny") }
func (l *Loader) UnallowCIDR(n *net.IPNet) error { return l.cidrDel(n, "egress_cidr_allow") }

// cidr programs one CIDR rule into the allow (1) LPM trie, or the deny trie
// for a deny (2) or quarantine (3). A v4 prefix a.b.c.d/n is stored in v6
// space as ::ffff:a.b.c.d/(96+n) AND as its 64:ff9b:: NAT64 form, so an
// inbound v4, v4-mapped, or NAT64-translated destination all match the one
// rule (mirrors egress() for exact IPs).
func (l *Loader) cidr(n *net.IPNet, verdict uint8) error {
	mapName := "egress_cidr_allow"
	if verdict == 2 || verdict == 3 {
		mapName = "egress_cidr_deny"
	}
	m := l.maps[mapName]
	if m == nil {
		return fmt.Errorf("loader: %s missing", mapName)
	}
	keys, err := cidrTrieKeys(n)
	if err != nil {
		return err
	}
	for _, k := range keys {
		l.noteLocked(mapName, k)
		if err := m.Update(k, verdict, ebpf.UpdateAny); err != nil {
			return err
		}
	}
	return nil
}

func (l *Loader) cidrDel(n *net.IPNet, mapName string) error {
	m := l.maps[mapName]
	if m == nil {
		return fmt.Errorf("loader: %s missing", mapName)
	}
	keys, err := cidrTrieKeys(n)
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

// cidrTrieKeys expands a prefix into its v6-space trie keys: one for a v6
// prefix, two for a v4 prefix (the ::ffff: form and the 64:ff9b:: NAT64 form).
func cidrTrieKeys(n *net.IPNet) ([]cidrKey, error) {
	ones, bits := n.Mask.Size()
	if bits == 0 {
		return nil, fmt.Errorf("loader: non-contiguous cidr mask %v", n)
	}
	if v4 := n.IP.To4(); v4 != nil && bits == 32 {
		var k cidrKey
		k.PrefixLen = uint32(96 + ones)
		k.Addr[10], k.Addr[11] = 0xff, 0xff
		copy(k.Addr[12:16], v4)
		var k64 cidrKey
		k64.PrefixLen = uint32(96 + ones)
		copy(k64.Addr[:12], nat64Prefix[:])
		copy(k64.Addr[12:16], v4)
		return []cidrKey{k, k64}, nil
	}
	v6 := n.IP.To16()
	if v6 == nil {
		return nil, fmt.Errorf("loader: bad cidr ip %v", n.IP)
	}
	var k cidrKey
	k.PrefixLen = uint32(ones)
	copy(k.Addr[:], v6)
	return []cidrKey{k}, nil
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

// Unprotect removes pid from protected_pids (a helper that has exited, so a
// recycled pid does not inherit the protection). The loader's own pid cannot
// be unprotected.
func (l *Loader) Unprotect(pid uint32) error {
	m := l.maps["protected_pids"]
	if m == nil {
		return errors.New("loader: protected_pids missing")
	}
	if pid == l.self {
		return errors.New("loader: refusing to unprotect the loader's own process")
	}
	if err := m.Delete(pid); err != nil && !errors.Is(err, ebpf.ErrKeyNotExist) {
		return err
	}
	return nil
}

// ---- policy programming --------------------------------------------------

// Program writes a compiled policy into the maps: inode allow/deny, the egress
// default, egress rules that carry a literal IP, and CIDR rules (into the LPM
// tries). Only host rules naming a DNS name (which need resolution) are returned
// as deferred so the caller can resolve them.
//
// Program is ADDITIVE: it never removes what an earlier call wrote. To replace
// the programmed policy use Reprogram (or Reset then Program).
func (l *Loader) Program(me *compile.MapEntries) (deferred []policy.EgressRule, err error) {
	return l.program(me, true)
}

// program is Program; with finish false it stops short of the loosening
// switches, for Reprogram, which applies them only after the deferred host
// rules have been resolved and programmed as well.
func (l *Loader) program(me *compile.MapEntries, finish bool) (deferred []policy.EgressRule, err error) {
	if me == nil {
		return nil, errors.New("loader: nil map entries")
	}
	// Order of the three switches (posture and the two defaults): a change
	// that TIGHTENS is applied before any rule is written, a change that
	// LOOSENS only after all of them are. Otherwise a policy that moves to
	// default-allow with a deny list would, between the default and the last
	// deny, expose destinations both the old and the new policy deny.
	if err := l.tighten(me); err != nil {
		return nil, err
	}
	// File rules: one write per path, with the path's FINAL verdict. Two rules
	// for the same path are settled here (a deny or quarantine beats an allow,
	// whatever their order in the policy), so the slot never passes through
	// the weaker one - neither within this call nor, in a Reprogram, on its
	// way from the old policy's deny back to a deny.
	l.mu.Lock()
	l.guardHold = true
	l.mu.Unlock()
	for _, fr := range collapseFileRules(me.FileRules) {
		var err error
		if fr.deny {
			err = l.DenyPathWrites(fr.path)
		} else {
			err = l.AllowPathWrites(fr.path)
		}
		if err != nil {
			l.mu.Lock()
			l.guardHold = false
			l.mu.Unlock()
			_ = l.syncGuards()
			return nil, err
		}
	}
	l.mu.Lock()
	l.guardHold = false
	l.mu.Unlock()
	if err := l.syncGuards(); err != nil {
		return nil, err
	}
	// A file rule marked Confidential protects the NAME too, so a secret
	// rotated by replacing the file stays sealed (see ConfidentialPath). The
	// path is re-read now, so the inode sealed is the one there at Program
	// time, not at compile time.
	for _, fr := range me.FileRules {
		if !fr.Confidential {
			continue
		}
		if err := l.ConfidentialPath(fr.Path); err != nil {
			return nil, err
		}
	}
	var anyReadDenied bool
	for id, bits := range me.Verdicts {
		if err := l.setVerdict(id, bits); err != nil {
			return nil, err
		}
		if bits&idReadDenied != 0 {
			anyReadDenied = true
		}
	}
	if anyReadDenied {
		if err := l.setHaveReadDenied(true); err != nil {
			return nil, err
		}
	}
	// Exact entries share one map slot per key and deny-trie prefixes one per
	// prefix, so rules are programmed in rank order - allow, then quarantine,
	// then deny - and on a collision the strongest verdict is the one that
	// lands. (Host rules naming a DNS name get the same ordering when they are
	// resolved, in ResolveAndProgram.)
	var byRank [3][]policy.EgressRule // 0 allow, 1 quarantine, 2 deny
	for _, r := range me.EgressRules {
		if r.CIDR == "" && net.ParseIP(r.Host) == nil {
			deferred = append(deferred, r) // host naming a DNS name: needs resolution
			continue
		}
		switch r.Action {
		case policy.Deny:
			byRank[2] = append(byRank[2], r)
		case policy.Quarantine:
			byRank[1] = append(byRank[1], r)
		default:
			byRank[0] = append(byRank[0], r)
		}
	}
	verdicts := [3]uint8{1, 3, 2}
	for rank, rules := range byRank {
		for _, r := range rules {
			if r.CIDR != "" {
				_, n, err := net.ParseCIDR(r.CIDR)
				if err != nil {
					return nil, fmt.Errorf("loader: bad cidr %q: %w", r.CIDR, err)
				}
				if err := l.cidr(n, verdicts[rank]); err != nil {
					return nil, err
				}
				continue
			}
			ip := net.ParseIP(r.Host)
			if r.Port == 0 {
				// A portless rule means "this address on any port". The exact
				// egress_verdict map is keyed on a real destination port and is
				// only ever looked up with one, so a port-0 exact entry would
				// never match - the rule would be a silent no-op. Program it as
				// a host-route in the port-agnostic CIDR trie, exactly as the
				// resolved-hostname path does (ResolveAndProgram / hostRoute).
				n := hostRoute(ip)
				if n == nil {
					return nil, fmt.Errorf("loader: bad ip %q", r.Host)
				}
				if err := l.cidr(n, verdicts[rank]); err != nil {
					return nil, err
				}
				continue
			}
			if err := l.egress(ip, uint16(r.Port), verdicts[rank]); err != nil {
				return nil, err
			}
		}
	}
	if finish {
		if err := l.loosen(me); err != nil {
			return deferred, err
		}
	}
	return deferred, nil
}

// tighten applies the posture and default changes of me that close things.
func (l *Loader) tighten(me *compile.MapEntries) error {
	if !me.Observe {
		if err := l.SetObserveMode(false); err != nil {
			return err
		}
	}
	if me.DefaultEgress != 1 {
		if err := l.DefaultEgress(false); err != nil {
			return err
		}
	}
	if me.DefaultFileWrite != 1 {
		if err := l.DefaultFileWrite(false); err != nil {
			return err
		}
	}
	return nil
}

// loosen applies the posture and default changes of me that open things. It
// runs last: after every rule of the policy is in the maps.
func (l *Loader) loosen(me *compile.MapEntries) error {
	if me.DefaultEgress == 1 {
		if err := l.DefaultEgress(true); err != nil {
			return err
		}
	}
	if me.DefaultFileWrite == 1 {
		if err := l.DefaultFileWrite(true); err != nil {
			return err
		}
	}
	if me.Observe {
		if err := l.SetObserveMode(true); err != nil {
			return err
		}
	}
	return nil
}

// ResolveAndProgram resolves the host rules Program deferred (DNS names) and
// programs their current addresses into the egress maps. It is the userspace
// resolve-at-load path: a host naming a port becomes an exact egress_verdict
// entry; a host naming any port becomes a host-route in the CIDR trie (that map
// is port-agnostic). Deny rules are applied so they cannot be shadowed by an
// allow - including an allow that resolves onto an address an earlier deny (a
// literal rule, or a denied host sharing a CDN address) already covers.
//
// It returns the rules it could not enforce: unresolvable wildcards, which need
// the in-kernel DNS-observation path, and hosts that failed to resolve. The
// caller decides whether an unenforceable host rule is fatal (fail-closed) for
// its posture; this method does not guess. A nil resolve uses DefaultHostResolver.
func (l *Loader) ResolveAndProgram(deferred []policy.EgressRule, resolve HostResolver) (unresolvable, failed []policy.EgressRule, err error) {
	if resolve == nil {
		resolve = DefaultHostResolver
	}
	actions, unresolvable, failed := planHostEgress(deferred, resolve)
	for _, a := range actions {
		switch {
		case a.route:
			n := hostRoute(a.ip)
			if n == nil {
				return unresolvable, failed, fmt.Errorf("loader: bad resolved ip %v", a.ip)
			}
			if err := l.cidr(n, a.verdict); err != nil {
				return unresolvable, failed, err
			}
		case a.verdict == 1:
			// An allow must never clobber a deny or quarantine already
			// programmed for this exact key (rank across call order, not just
			// within this batch).
			if v := l.exactVerdict(a.ip, a.port); v == 2 || v == 3 {
				continue
			}
			if err := l.egress(a.ip, a.port, 1); err != nil {
				return unresolvable, failed, err
			}
		case a.verdict == 3:
			// A quarantine holds what was undecided; it never weakens a deny.
			if l.exactVerdict(a.ip, a.port) == 2 {
				continue
			}
			if err := l.egress(a.ip, a.port, 3); err != nil {
				return unresolvable, failed, err
			}
		default: // exact deny
			if err := l.egress(a.ip, a.port, 2); err != nil {
				return unresolvable, failed, err
			}
		}
	}
	return unresolvable, failed, nil
}

// exactVerdict returns the verdict egress_verdict currently holds for this
// exact ip:port (0 if absent), checked on the canonical key (v4 address or raw
// v6) that egress() writes first. Used to keep rank across call order: an
// allow never clobbers a deny (2) or quarantine (3), a quarantine never
// weakens a deny.
//
// During a Reprogram only a value written in THIS generation counts: a deny
// left by the old policy must not make the new policy's quarantine or allow
// for the same key be skipped (it would then be un-noted, trimmed as stale,
// and the address left with no rule at all).
func (l *Loader) exactVerdict(ip net.IP, port uint16) uint8 {
	m := l.maps["egress_verdict"]
	if m == nil {
		return 0
	}
	var k egressKey
	k.Port = port
	if v4 := ip.To4(); v4 != nil {
		k.Family = afINET
		copy(k.Addr[:4], v4)
	} else if v6 := ip.To16(); v6 != nil {
		k.Family = afINET6
		copy(k.Addr[:], v6)
	} else {
		return 0
	}
	l.mu.Lock()
	stale := l.rec != nil && !l.noted("egress_verdict", k)
	pv, held := l.pendDown[k]
	l.mu.Unlock()
	if held {
		return pv // this generation's verdict so far, not yet in the map
	}
	if stale {
		return 0 // the previous generation's value: not a rank to respect
	}
	var v uint8
	if err := m.Lookup(k, &v); err != nil {
		return 0
	}
	return v
}

// Protected reports whether pid is on the protected list.
func (l *Loader) Protected(pid uint32) bool {
	m := l.maps["protected_pids"]
	if m == nil {
		return false
	}
	var v uint8
	return m.Lookup(pid, &v) == nil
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
	l.closeMachineSNI()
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

// btrfsTypesPresent reports whether btrfs's inode and root types are in the
// kernel BTF now - built in, or in the btrfs module's BTF if it is loaded -
// which is what lets the CO-RE relocation in inode_dev resolve them.
func btrfsTypesPresent() bool {
	has := func(spec *btf.Spec) bool {
		if spec == nil {
			return false
		}
		_, e1 := spec.AnyTypeByName("btrfs_inode")
		_, e2 := spec.AnyTypeByName("btrfs_root")
		return e1 == nil && e2 == nil
	}
	if spec, err := btf.LoadKernelSpec(); err == nil && has(spec) {
		return true
	}
	if spec, err := btf.LoadKernelModuleSpec("btrfs"); err == nil && has(spec) {
		return true
	}
	return false
}
