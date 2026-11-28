// Package enforcer defines the portable enforcement contract for interposed
// core: the event and decision types a kernel (or cooperative) enforcer emits,
// and the Enforcer interface every backend implements. It carries no platform
// code and no product code, so it builds and tests on any OS. The Linux
// BPF-LSM backend lives under a build-tagged subpackage; a no-op backend ships
// here for tests and for composition on platforms without a kernel gate.
package enforcer

import (
	"context"
	"net"
	"time"
)

// EventKind is the class of action the enforcer observed or gated.
type EventKind uint8

const (
	KindUnknown EventKind = iota
	KindExec
	KindFileOpen
	KindFileWrite
	KindFileDelete
	KindConnect
	KindSignal
	KindPtrace
	KindSocketCreate
	KindFDPass // SCM_RIGHTS fd-passing on a Unix-domain socket
	KindBPF    // bpf() syscall from a watched process (anti-tamper)
	// KindGap is not an action: it says that Num events of one watch tree (or,
	// for an unwatched process, one cgroup) were NOT recorded because that
	// source went over its event budget. PID, Process, Tree and TreeRoot name
	// the source. Every verdict was still applied; only the records are lost.
	KindGap
)

// String returns the stable, dotted wire name for the kind. These names are
// part of the audit contract; do not rename without versioning the sink.
func (k EventKind) String() string {
	switch k {
	case KindExec:
		return "exec"
	case KindFileOpen:
		return "file.open"
	case KindFileWrite:
		return "file.write"
	case KindFileDelete:
		return "file.delete"
	case KindConnect:
		return "net.connect"
	case KindSignal:
		return "signal"
	case KindPtrace:
		return "ptrace"
	case KindSocketCreate:
		return "socket.create"
	case KindFDPass:
		return "fd.pass"
	case KindBPF:
		return "bpf"
	case KindGap:
		return "event.gap"
	}
	return "unknown"
}

// Mutating reports whether the kind can change the machine's state (as opposed
// to a read). The ApprovalGate seam is consulted only for mutating kinds that
// policy routes to "ask"; read-class kinds are decided by policy alone.
func (k EventKind) Mutating() bool {
	switch k {
	case KindExec, KindFileWrite, KindFileDelete, KindConnect,
		KindPtrace, KindSocketCreate, KindFDPass, KindBPF:
		return true
	default:
		return false
	}
}

// Disposition is how the runtime treated an action. It is set on the Event by
// the runtime (the kernel floor having already enforced it) so the audit says
// plainly what happened. Empty means the backend did not classify it; a sink
// then falls back to the WouldDeny flag.
//
// allow/deny/quarantine/observe are what the enforcement runtime records.
// escalate is a RESOLUTION outcome: when an actor (human or, later, an agent)
// resolves a quarantined item by delegating it to another decision-maker. That
// resolution layer rides the identity plane and is not in the open core; the
// constant is defined so the audit vocabulary is complete.
type Disposition string

const (
	DispAllow      Disposition = "allow"      // permitted by the policy allow list
	DispDeny       Disposition = "deny"       // refused by the policy deny list (deny-by-identity)
	DispQuarantine Disposition = "quarantine" // not in allow or deny: blocked fail-closed, held pending resolution
	DispObserve    Disposition = "observe"    // observe posture: computed verdict recorded, allowed through
	DispEscalate   Disposition = "escalate"   // resolution: a quarantined item delegated to another decision-maker (never mutates policy)
	// DispLearned marks a learn-plane event: an unwatched workload did this, the
	// kernel computed no verdict and gated nothing. It is recorded, never
	// resolved: no hold, no approval, no grant can come from it.
	DispLearned Disposition = "learned"
)

// Event is one observed or gated action. It is what an AuditSink receives and
// what an IdentityResolver is handed (via Subject) to name the actor.
type Event struct {
	ID       string
	Kind     EventKind
	PID      int
	PPID     int
	Process  string
	ProcArgs []string
	UID, GID int
	// Disposition is how the runtime treated this action (allow/deny/escalate/
	// observe). Set by the runner; empty on a raw backend event.
	Disposition Disposition
	// Target is the object of the action: an absolute path (exec/file), a
	// "host:port" (connect), or a kind-specific token. For inode-identified
	// decisions it is the human-readable label; FileID carries the match key.
	Target string
	// FileID is the stable filesystem identity of Target when known: superblock
	// device + inode. Zero value means "no stable on-disk identity" (for
	// example a memfd or a deleted file), which the enforcer may treat as a
	// deny per profile. See Workstream A1.
	FileID FileID
	Cwd    string
	At     time.Time
	// WouldDeny is set when the enforcer was in OBSERVE posture and this event
	// was computed as a deny but allowed through, recorded rather than blocked.
	WouldDeny bool
	// Learned is set when the event came from the learn plane: an UNWATCHED
	// workload in a learn cgroup did this. The kernel computed no verdict and
	// gated nothing; userspace evaluates it against policy to say what enforce
	// would have done.
	Learned bool
	// ForeignNS is set on a learned exec or file event whose task does not see
	// the host's mount tree. Target is then a path inside a container or a
	// private mount namespace and must not be read as a host path.
	ForeignNS bool
	// CgroupID is the level-2 ancestor cgroup id of the acting task (the
	// systemd unit's cgroup), 0 when unknown. It is the workload identity the
	// record resolves to a unit name.
	CgroupID uint64
	// Tree is the watch-tree id of the acting process, 0 when it has none (an
	// unwatched process, a learn-plane event). It is assigned when the tree's
	// root is watched, inherited at fork, and never reused within a backend's
	// lifetime; tree-scoped approvals are keyed on it.
	Tree uint32
	// TreeRoot is the pid of the process that was watched to start that tree.
	// A label for naming the tree (the process may have exited and the number
	// may since have been reused); approvals key on Tree, never on this.
	TreeRoot int
	// Num is a kind-specific number the backend read in the hook: the signal
	// number (signal), the socket address family (socket.create), the bpf()
	// command (bpf). 0 for every other kind.
	Num uint32
	// TargetPID is the pid a signal or a ptrace was aimed at; 0 otherwise.
	TargetPID int
	// Dest is the destination of a net.connect event, nil otherwise.
	Dest *Dest
	// Host is the name a DNS answer gave Dest.IP, when one was observed. It is a
	// label for the record and for proposals, never a decision input.
	Host string
	// Raw is the backend-specific record (for example the BPF ring-buffer
	// struct) for sinks that want the unabridged event. Never relied on by the
	// portable path.
	Raw any
}

// Dest is the destination of a connect: the address and port the process
// asked for, as read in-kernel.
type Dest struct {
	IP   net.IP
	Port uint16
}

// FileID is a filesystem object's stable identity: the superblock device and
// inode number, as read in-kernel at decision time. It is the match key the
// hardened enforcer uses for exec and file decisions, so that a bind-mount,
// rename, or symlink swap cannot re-point a allowed path at a different file.
// The resolved path is kept only as a human label on the Event.
type FileID struct {
	Dev uint64 // superblock device (s_dev)
	Ino uint64 // inode number (i_ino)
}

// Zero reports whether the FileID is unset, i.e. the object had no stable
// on-disk identity at decision time (memfd, anonymous inode, unlinked file).
func (f FileID) Zero() bool { return f.Dev == 0 && f.Ino == 0 }

// Decision is the verdict for an action.
type Decision uint8

const (
	DecisionUndecided Decision = iota
	DecisionAllow
	DecisionDeny
)

func (d Decision) String() string {
	switch d {
	case DecisionAllow:
		return "allow"
	case DecisionDeny:
		return "deny"
	}
	return "undecided"
}

// PreAuth is the cross-platform pre-authorization primitive. An ApprovalGate
// (or any identity/consent layer) writes one before an agent acts; the
// enforcer's kernel-side table consults it at syscall time. It is how consent
// reaches the kernel without the kernel knowing anything about humans.
type PreAuth struct {
	PID       int
	Kind      EventKind
	Target    string
	ExpiresAt time.Time
	Reason    string
	// Tree, when non-zero, is the watch tree of the request this approval
	// answers (the Event.Tree of the refused action). A pid is only a number:
	// once its process has exited it names whatever process is given that
	// number next, possibly in another tree. With Tree set, a pid-addressed
	// approval is refused unless PID is still a live process of that tree.
	// The TreeID forms of the backend need no pid at all and are preferred.
	Tree uint32
}

// Enforcer is the portable contract implemented by the Linux BPF-LSM backend
// and the no-op backend. It is deliberately the stable SUBSET needed to run,
// watch, and set posture; product-specific controls (per-handle agent egress,
// loopback shim allow) are an extension the platform adds on top and are not
// part of the open core's surface.
type Enforcer interface {
	// Start begins delivering events on ch until ctx is cancelled or Close is
	// called. It returns once the enforcer is attached (or has failed to
	// attach); event delivery continues in the background.
	Start(ctx context.Context, ch chan<- *Event) error

	// PreAuthorize installs a PreAuth the kernel path will consult.
	PreAuthorize(p PreAuth) error

	// Watch marks pid for coercive enforcement: exec, network, and ptrace are
	// gated; file_open is not, so the process can still read its own libraries.
	Watch(pid uint32) error
	// Unwatch removes pid from watch state. Safe on an unwatched pid.
	Unwatch(pid uint32) error
	// WatchEgress marks pid and its descendants for NETWORK-ONLY enforcement:
	// its IP egress is gated while file and exec are left untouched.
	WatchEgress(pid uint32) error
	// UnwatchEgress removes pid from egress-only watch.
	UnwatchEgress(pid uint32) error

	// SetObserveMode toggles OBSERVE posture for policy gating: a would-be
	// policy deny is recorded as a would-deny and allowed through instead of
	// blocked. Integrity denials (self-protection, deny, namespace and
	// truncation failures) stay hard in either mode.
	SetObserveMode(observe bool) error
	// SetStopProtect toggles root-proof mode: when on, stopping the daemon
	// (fatal signals and BPF-detach of its programs) is gated for the operator
	// and root too, not only watched agents, and needs an Unlock window.
	SetStopProtect(on bool) error
	// Unlock opens a window of duration d during which an operator stop is
	// permitted while root-proof mode is on.
	Unlock(d time.Duration) error

	// DenyBinary denies every future exec of the binary at path at the
	// bprm_check hook, regardless of parent. Idempotent.
	DenyBinary(path string) error
	// UndenyBinary removes a deny. Idempotent.
	UndenyBinary(path string) error

	// Close detaches programs and releases resources. Idempotent.
	Close() error
}
