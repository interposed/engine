// Package observe defines the observation record: the one durable line every
// sensor writes and the only thing the learn loop and a detector read.
//
// The engine's reference sink writes a minimal OCSF-style line that cannot
// answer the two questions learning asks - who did this, and to what. A Record
// names the subject (the verified principal, else the workload unit, else the
// process), the object (a file, an executable, a destination), and what the
// runtime did about it. Records are written as JSON lines and hash-chained
// (seq + prev), so a removed or edited line is detectable.
//
// The record carries decision facts only: no file contents, no payloads, no
// command output.
package observe

import (
	"strconv"
	"time"

	"github.com/interposed/engine/enforcer"
)

// Version is the record format version written to every line.
const Version = 1

// Sources name which sensor produced a record.
const (
	SourceLSM      = "engine.lsm"   // the kernel BPF-LSM enforcer (a verdict)
	SourceLearn    = "engine.learn" // the kernel learn plane (no verdict computed in-kernel)
	SourceGuardian = "guardian.acs" // the cooperative plane
	SourceADR      = "adr.ingress"  // the ADR addon's inbound sensor (a separate process)
	SourceDaemon   = "daemon"       // the daemon itself: link state, gaps it accounts for
)

// Verdicts are what the runtime did. They match the enforcer dispositions, plus
// "learned" for a learn-plane record, where nothing was decided or gated.
const (
	VerdictAllow      = "allow"
	VerdictDeny       = "deny"
	VerdictQuarantine = "quarantine"
	VerdictObserve    = "observe"
	VerdictLearned    = "learned"
	// VerdictSeen marks a record from a sensor that only watches: nothing was
	// decided, gated, or judged against policy. The ADR ingress sensor writes
	// it. The learn loop does not fold it.
	VerdictSeen = "seen"
)

// Kinds written by sensors outside the enforcer. The enforcer's own kinds come
// from enforcer.EventKind.String().
const (
	KindAccept   = "net.accept" // inbound connections accepted on a local port
	KindListen   = "net.listen" // a listening socket and the workload that owns it
	KindADRState = "adr.state"  // the ADR link changed state (attached, lost, refused)
)

// Source classes for an inbound peer. An accept is keyed on the class, not on
// the peer address, so a profile does not have to list the internet.
const (
	SrcLoopback  = "loopback"
	SrcPrivate   = "private"    // RFC 1918, RFC 6598, unique-local v6
	SrcLinkLocal = "link-local" // 169.254/16, fe80::/10
	SrcPublic    = "public"
)

// NSForeign marks an object path seen outside the host's mount namespace.
const NSForeign = "foreign"

// KindGap marks a record that stands for records that were NOT written (a
// dropped ring buffer, a rate limit). It lets a proposal say how much of its
// window it actually saw.
const KindGap = "gap"

// ID is a file's stable identity (superblock device + inode).
type ID struct {
	Dev uint64 `json:"dev"`
	Ino uint64 `json:"ino"`
}

// Subject is who acted.
type Subject struct {
	// Principal is the resolved actor id: "agent:<id>" when verified, else
	// "pid:<n>". A bare pid is never a stable identity; see Key.
	Principal string `json:"principal,omitempty"`
	Verified  bool   `json:"verified,omitempty"`
	// Unit is the workload the process belongs to, from its cgroup: a systemd
	// unit ("payments-api.service") or a container scope.
	Unit string `json:"unit,omitempty"`
	// Exe is the process name the kernel reported (comm), a label.
	Exe string `json:"exe,omitempty"`
	UID int    `json:"uid"`
	PID int    `json:"pid,omitempty"`
}

// Key is the stable identity a fact is keyed on: the verified principal when
// there is one, else the unit, else the process name. A bare pid is never a
// key - it does not survive a restart, so a profile learned against it would
// mean nothing.
func (s Subject) Key() string {
	if s.Verified && s.Principal != "" {
		return s.Principal
	}
	if s.Unit != "" {
		return "unit:" + s.Unit
	}
	if s.Exe != "" {
		return "proc:" + s.Exe
	}
	return "unknown"
}

// Stable reports whether the subject key names something that persists across
// restarts (a verified principal or a unit), as opposed to a process name.
func (s Subject) Stable() bool {
	return (s.Verified && s.Principal != "") || s.Unit != ""
}

// Object is what was acted on. Which fields are set depends on the kind.
type Object struct {
	// exec, file.*
	Path string `json:"path,omitempty"`
	ID   *ID    `json:"id,omitempty"`
	// NS is "foreign" when Path was seen by a task outside the host's mount
	// namespace (a container, or a mount tree a process built for itself). The
	// path is then relative to that namespace: it is evidence of what the
	// workload did, never a host path a rule can be written from.
	NS string `json:"ns,omitempty"`
	// net.connect
	Host  string `json:"host,omitempty"`
	IP    string `json:"ip,omitempty"`
	Port  int    `json:"port,omitempty"`
	Proto string `json:"proto,omitempty"`
	// net.accept: Port is the LOCAL port. Src is the source class of the peers
	// and Peers is a bounded sample of their addresses (evidence, not the key).
	Src   string   `json:"src,omitempty"`
	Peers []string `json:"peers,omitempty"`
	// PeersN is how many DISTINCT peers the record aggregates. Peers is only a
	// sample of them, so this is what tells a handful from many.
	PeersN int `json:"peers_n,omitempty"`
}

// Key is the normalised target a fact is keyed on.
//
//	exec, file.*  -> the path (the inode is evidence, not the key: it changes
//	                 on every package upgrade)
//	net.connect   -> host:port when a name was seen, else ip:port
//	net.accept    -> ":port<-class" (the local port and the source class)
func (o Object) Key() string {
	if o.Src != "" {
		return ":" + strconv.Itoa(o.Port) + "<-" + o.Src
	}
	if o.Host != "" {
		return o.Host + ":" + strconv.Itoa(o.Port)
	}
	if o.IP != "" {
		return o.IP + ":" + strconv.Itoa(o.Port)
	}
	if o.Path != "" {
		if o.NS != "" {
			return o.NS + "-ns:" + o.Path
		}
		return o.Path
	}
	if o.ID != nil {
		return "id:" + strconv.FormatUint(o.ID.Dev, 10) + ":" + strconv.FormatUint(o.ID.Ino, 10)
	}
	return ""
}

// Gap describes records that were not written.
type Gap struct {
	Reason string `json:"reason"`
	Count  uint64 `json:"count"`
}

// Detection is the block that turns an observation into a detection: the same
// record, plus which rule judged it and how often it has fired.
type Detection struct {
	Class    string `json:"class"`
	Severity string `json:"severity"` // low | medium | high
	Rule     string `json:"rule"`
	// BaselineGen is the generation of the rule set the record was judged
	// against. 0 means the built-in rules, which need no rule set.
	BaselineGen     uint64 `json:"baseline_gen,omitempty"`
	Count           uint64 `json:"count"`
	FirstForSubject bool   `json:"first_for_subject,omitempty"`
}

// Record is one observation.
type Record struct {
	V    int       `json:"v"`
	Seq  uint64    `json:"seq"`
	Prev string    `json:"prev"` // "sha256:<hex>" of the previous line, "" for the first
	At   time.Time `json:"at"`
	Node string    `json:"node,omitempty"`

	Source  string  `json:"source"`
	Kind    string  `json:"kind"`
	Subject Subject `json:"subject"`
	Object  Object  `json:"object"`

	Verdict string `json:"verdict"`
	// Would is what enforce posture would have done: "deny" or "quarantine"
	// when the action is outside policy, "allow" when policy covers it. It is
	// what makes an observe or learned record useful to the learn loop.
	Would string `json:"would,omitempty"`
	// Rule is the policy rule or default that produced Would.
	Rule string `json:"rule,omitempty"`

	Gap *Gap `json:"gap,omitempty"`

	// Count is how many events this one record stands for, when a sensor
	// aggregates (accepts per port and source class per second). 0 means one.
	Count uint64 `json:"count,omitempty"`
	// Detection is set when the record is a detection.
	Detection *Detection `json:"detection,omitempty"`
	// Origin names where a record came from when it was not produced in this
	// process: "adr:<instance>#<seq>" for a record streamed over the attach
	// link. The seq is the sender's own; Seq above is this chain's.
	Origin string `json:"origin,omitempty"`
}

// FactKey is "subject key | kind | object key": one fact key is one line in a
// proposal and one entry in a baseline.
func (r *Record) FactKey() string {
	return r.Subject.Key() + "|" + r.Kind + "|" + r.Object.Key()
}

// Meta is what the caller knows that the kernel event does not carry.
type Meta struct {
	Node      string
	Unit      string // resolved from the event's cgroup id
	Principal string
	Verified  bool
	Would     string
	Rule      string
}

// FromEvent builds the record for an enforcer event. It sets neither Seq nor
// Prev; the Writer assigns those when the record is appended.
func FromEvent(ev *enforcer.Event, m Meta) *Record {
	r := &Record{
		V:      Version,
		At:     ev.At,
		Node:   m.Node,
		Source: SourceLSM,
		Kind:   ev.Kind.String(),
		Subject: Subject{
			Principal: m.Principal,
			Verified:  m.Verified,
			Unit:      m.Unit,
			Exe:       ev.Process,
			UID:       ev.UID,
			PID:       ev.PID,
		},
		Would: m.Would,
		Rule:  m.Rule,
	}
	if r.At.IsZero() {
		r.At = time.Now()
	}
	if r.Subject.Principal == "" && ev.PID > 0 {
		r.Subject.Principal = "pid:" + strconv.Itoa(ev.PID)
	}
	switch {
	case ev.Learned:
		r.Source = SourceLearn
		r.Verdict = VerdictLearned
	case ev.Disposition != "":
		r.Verdict = string(ev.Disposition)
	case ev.WouldDeny:
		r.Verdict = VerdictObserve
	default:
		r.Verdict = VerdictDeny
	}
	if ev.Dest != nil {
		r.Object.IP = ev.Dest.IP.String()
		r.Object.Port = int(ev.Dest.Port)
		r.Object.Host = ev.Host
		r.Object.Proto = "ip"
	} else {
		r.Object.Path = ev.Target
		if ev.ForeignNS {
			r.Object.NS = NSForeign
		}
		if !ev.FileID.Zero() {
			r.Object.ID = &ID{Dev: ev.FileID.Dev, Ino: ev.FileID.Ino}
		}
	}
	return r
}
