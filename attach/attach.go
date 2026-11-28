// Package attach is the contract between the daemon and an addon process that
// attaches to it over a local socket (ADR today).
//
// The addon is a separate process because it parses attacker-controlled input.
// The contract is written so that a compromised addon gains nothing over this
// link: authority flows one way. That is a statement about the link only. The
// addon may hold privileges of its own (ADR runs as root to load its probe),
// and the contract does not sandbox it. The addon sends facts (observations, detections) and
// acknowledgements. The daemon sends rule sets. There is no message an addon
// can send that changes what the daemon enforces, and the daemon treats every
// frame as untrusted: length-capped before it is read, decoded strictly,
// direction-checked, and budgeted.
//
// Frames are a 4-byte big-endian length followed by that many bytes of JSON:
//
//	{"t":"hello","d":{...}}
//
// This package holds only the wire types and the pure rules (negotiation, the
// generation rule, the stream budget). The socket, the peer check and the
// session loops live with each side.
package attach

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"time"

	"github.com/interposed/engine/ingress"
	"github.com/interposed/engine/observe"
)

// MaxFrame caps one frame's JSON body. A longer frame is rejected from its
// length prefix alone, before any of it is read or decoded.
const MaxFrame = 64 << 10

// Protocol versions this build speaks, inclusive.
const (
	ProtoMin = 1
	ProtoMax = 1
)

// Heartbeats: each side sends one every HeartbeatEvery. A side that hears
// nothing for MissedLimit intervals treats the link as lost.
const (
	HeartbeatEvery = 5 * time.Second
	MissedLimit    = 3
)

// MaxViolations is how many contract violations a session survives. The frame
// that carries a violation is always discarded whole; this bounds how long a
// misbehaving peer is listened to at all.
const MaxViolations = 3

// MaxGenAhead is how far past its own clock, in milliseconds, an addon lets a
// rule set's generation be. Generations are the daemon's clock in
// milliseconds, so a real one is never far ahead. Without the bound, whoever
// sent one enormous generation would make every later rule set look old.
const MaxGenAhead = 24 * 60 * 60 * 1000

// MaxPeersN is the most distinct peers one record may claim: the size of the
// sensor's kernel table, which is all it can have seen in one drain.
const MaxPeersN = 16384

// MaxDenySources caps the deny-source list in one rule set.
const MaxDenySources = 4096

// Type is a frame's message type.
type Type string

const (
	// addon -> daemon
	THello       Type = "hello"
	TAck         Type = "ack"
	TObservation Type = "observation"
	TDetection   Type = "detection"
	// daemon -> addon
	TWelcome   Type = "welcome"
	TRefuse    Type = "refuse"
	TRuleset   Type = "ruleset"
	TStandDown Type = "standdown"
	// both
	THeartbeat Type = "heartbeat"
	TBye       Type = "bye"
)

// FromAddon reports whether an addon may send t. Nothing in this set changes
// what the daemon enforces.
func FromAddon(t Type) bool {
	switch t {
	case THello, TAck, TObservation, TDetection, THeartbeat, TBye:
		return true
	}
	return false
}

// FromDaemon reports whether the daemon may send t.
func FromDaemon(t Type) bool {
	switch t {
	case TWelcome, TRefuse, TRuleset, TStandDown, THeartbeat, TBye:
		return true
	}
	return false
}

// Refusal codes.
const (
	RefuseIdentity = "identity"  // the peer is not an acceptable addon process
	RefuseVersion  = "version"   // no protocol version in common
	RefuseNoAddon  = "no-addon"  // the entitlement does not carry the addon
	RefuseContract = "contract"  // the hello itself broke the contract
	RefuseDisabled = "disabled"  // the daemon has the attach socket turned off
	RefuseInternal = "internal"  // the daemon could not set the session up
	RefuseBusy     = "busy"      // too many attach attempts; try again later
	AddonADR       = "adr"       // the addon name the entitlement carries
	ModeAttached   = "attached"  // welcome: full attach
	ModeStoodDown  = "stooddown" // welcome/standdown: attached, addon features off
)

// Hello opens a session.
type Hello struct {
	// Proto is the inclusive range of protocol versions the addon speaks.
	Proto [2]int `json:"proto"`
	Build string `json:"build"`
	// Instance is the addon's stable id, minted once and persisted. The daemon
	// keys the stream cursor on it so a replay after a lost link is exact.
	Instance string   `json:"instance"`
	Sensors  []string `json:"sensors,omitempty"`
	Nonce    string   `json:"nonce"`
	// Gen is the generation of the rule set the addon holds, 0 for none.
	Gen uint64 `json:"gen,omitempty"`
}

// Welcome accepts a hello.
type Welcome struct {
	Proto   int    `json:"proto"`
	Session string `json:"session"`
	Mode    string `json:"mode"`
	Nonce   string `json:"nonce"` // echoes the hello
	// LastSeq is the highest addon seq the daemon has durably taken for this
	// instance. The addon streams from LastSeq+1.
	LastSeq uint64 `json:"last_seq"`
}

// Refuse declines a hello. The addon stays in whatever state it was in.
type Refuse struct {
	Code   string `json:"code"`
	Reason string `json:"reason"`
}

// Rules is what the daemon tells the addon to judge against. Sprint 2 carries
// one list; the baseline arrives with the join.
type Rules struct {
	// DenySources are CIDRs the owner never expects an inbound connection from.
	DenySources []string `json:"deny_sources,omitempty"`

	// Profile is true when the owner has applied a learned profile to the
	// node's policy. Only then is "not covered by Ingress" a detection; with
	// no profile, the addon's built-in listener detections stand in.
	Profile bool `json:"profile,omitempty"`
	// Ingress is the inbound rule family of the owner-signed policy: what is
	// inside the profile. The daemon derives it from the policy; the owner
	// never sends it to the addon directly.
	Ingress []ingress.Rule `json:"ingress,omitempty"`
	// BaselineGen is the generation of the baseline those rules belong to. It
	// goes up with every signed policy apply, and each detection records the
	// one it was judged against.
	BaselineGen uint64 `json:"baseline_gen,omitempty"`
}

// OwnerSettable reports whether a rule set carries only what the owner sets
// directly (the deny-source list). The profile fields come from the signed
// policy and must never be accepted from the rule-set API.
func (r Rules) OwnerSettable() bool {
	return !r.Profile && len(r.Ingress) == 0 && r.BaselineGen == 0
}

// Validate checks a rule set's content. Both sides call it: the daemon before
// it stores one, the addon before it applies one.
func (r Rules) Validate() error {
	if len(r.DenySources) > MaxDenySources {
		return fmt.Errorf("attach: %d deny sources, the limit is %d", len(r.DenySources), MaxDenySources)
	}
	for _, c := range r.DenySources {
		if _, err := ParseSource(c); err != nil {
			return err
		}
	}
	if err := ingress.ValidateAll(r.Ingress); err != nil {
		return fmt.Errorf("attach: %w", err)
	}
	return nil
}

// ParseSource parses one deny-source entry: a CIDR, or a bare address meaning
// that one host.
func ParseSource(s string) (netip.Prefix, error) {
	if p, err := netip.ParsePrefix(s); err == nil {
		// Peers are compared in their plain form, so a v4 range written in its
		// v6-mapped form (::ffff:a.b.c.d/N) is stored as the v4 range it means.
		// Left mapped it would be accepted and then never match anything.
		if a := p.Addr(); a.Is4In6() && p.Bits() >= 96 {
			p = netip.PrefixFrom(a.Unmap(), p.Bits()-96)
		}
		return p.Masked(), nil
	}
	if a, err := netip.ParseAddr(s); err == nil {
		return netip.PrefixFrom(a.Unmap(), a.Unmap().BitLen()), nil
	}
	return netip.Prefix{}, fmt.Errorf("attach: %q is not a CIDR or an address", s)
}

// Ruleset carries a rule set and its generation.
type Ruleset struct {
	Gen   uint64 `json:"gen"`
	Rules Rules  `json:"rules"`
	// Baseline is reserved for the learned profile (Sprint 3). A daemon that
	// has none sends null.
	Baseline json.RawMessage `json:"baseline,omitempty"`
}

// Ack answers a rule set.
type Ack struct {
	Gen    uint64 `json:"gen"`
	OK     bool   `json:"ok"`
	Reason string `json:"reason,omitempty"`
}

// Item is one streamed record. Observations and detections share the shape;
// the frame type says which the addon claims it is.
type Item struct {
	Seq    uint64         `json:"seq"` // the addon's own sequence
	Record observe.Record `json:"record"`
}

// Heartbeat keeps the link alive and carries stream progress.
type Heartbeat struct {
	At time.Time `json:"at"`
	// Seq is, from the addon, the last seq it has written locally; from the
	// daemon, the last addon seq it has taken.
	Seq uint64 `json:"seq"`
}

// StandDown tells the addon to stop its addon features and keep recording. It
// is a licence decision by the daemon, not a failure.
type StandDown struct {
	Reason string `json:"reason"`
}

// Bye ends a session cleanly.
type Bye struct {
	Reason string `json:"reason,omitempty"`
}

// Errors a reader can act on.
var (
	// ErrOversized: the length prefix exceeds MaxFrame. Nothing of the body was
	// read into memory.
	ErrOversized = errors.New("attach: frame exceeds the size limit")
	// ErrMalformed: the body is not a strict frame of a known type.
	ErrMalformed = errors.New("attach: malformed frame")
)

type envelope struct {
	T Type            `json:"t"`
	D json.RawMessage `json:"d"`
}

// Frame is one decoded message.
type Frame struct {
	T Type
	V any // *Hello, *Welcome, ... matching T
}

// Write encodes v as a frame of type t and writes it.
func Write(w io.Writer, t Type, v any) error {
	d, err := json.Marshal(v)
	if err != nil {
		return err
	}
	body, err := json.Marshal(envelope{T: t, D: d})
	if err != nil {
		return err
	}
	if len(body) > MaxFrame {
		return ErrOversized
	}
	buf := make([]byte, 4+len(body))
	binary.BigEndian.PutUint32(buf, uint32(len(body)))
	copy(buf[4:], body)
	_, err = w.Write(buf)
	return err
}

// skipLimit is the largest oversized body Read will skip to stay in sync. Past
// it the stream is abandoned: the caller must end the session.
const skipLimit = 1 << 20

// Read reads one frame. An oversized frame returns ErrOversized without its
// body ever being buffered: the body is skipped (when it is small enough to be
// worth skipping) so the next frame can be read, and resync reports whether
// that worked. A body that is not a strict known frame returns ErrMalformed
// and the stream is still in sync.
func Read(r io.Reader) (f Frame, resync bool, err error) {
	var hdr [4]byte
	if _, err = io.ReadFull(r, hdr[:]); err != nil {
		return Frame{}, false, err
	}
	n := binary.BigEndian.Uint32(hdr[:])
	if n > MaxFrame {
		if n <= skipLimit {
			if _, cerr := io.CopyN(io.Discard, r, int64(n)); cerr == nil {
				return Frame{}, true, ErrOversized
			}
		}
		return Frame{}, false, ErrOversized
	}
	body := make([]byte, n)
	if _, err = io.ReadFull(r, body); err != nil {
		return Frame{}, false, err
	}
	f, err = Decode(body)
	return f, true, err
}

// Decode strictly decodes one frame body: a known type, a payload with no
// unknown fields and nothing after it.
func Decode(body []byte) (Frame, error) {
	var env envelope
	if err := strict(body, &env); err != nil {
		return Frame{}, fmt.Errorf("%w: %v", ErrMalformed, err)
	}
	var v any
	switch env.T {
	case THello:
		v = &Hello{}
	case TWelcome:
		v = &Welcome{}
	case TRefuse:
		v = &Refuse{}
	case TRuleset:
		v = &Ruleset{}
	case TAck:
		v = &Ack{}
	case TObservation, TDetection:
		v = &Item{}
	case THeartbeat:
		v = &Heartbeat{}
	case TStandDown:
		v = &StandDown{}
	case TBye:
		v = &Bye{}
	default:
		return Frame{}, fmt.Errorf("%w: unknown type %q", ErrMalformed, env.T)
	}
	if len(env.D) == 0 {
		return Frame{}, fmt.Errorf("%w: %s has no payload", ErrMalformed, env.T)
	}
	if err := strict(env.D, v); err != nil {
		return Frame{}, fmt.Errorf("%w: %s: %v", ErrMalformed, env.T, err)
	}
	return Frame{T: env.T, V: v}, nil
}

func strict(b []byte, v any) error {
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		return err
	}
	if dec.More() {
		return errors.New("trailing data")
	}
	return nil
}

// ValidInstance reports whether s is an acceptable instance id: 1 to 64
// characters of letters, digits, '-' and '_'. The id ends up inside record
// origins and in file contents, so it is kept to characters that mean nothing
// to anything that parses those.
func ValidInstance(s string) bool {
	if len(s) == 0 || len(s) > 64 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9', c == '-', c == '_':
		default:
			return false
		}
	}
	return true
}

// Negotiate picks the highest protocol version both ranges contain. ok is
// false when they share none, or when either range is not a range.
func Negotiate(a, b [2]int) (v int, ok bool) {
	if a[0] > a[1] || b[0] > b[1] || a[0] < 1 || b[0] < 1 {
		return 0, false
	}
	hi := min(a[1], b[1])
	lo := max(a[0], b[0])
	if hi < lo {
		return 0, false
	}
	return hi, true
}

// AcceptGeneration is the generation rule: a rule set is applied only when its
// generation is higher than the one held. An equal generation is the same rule
// set arriving again (a re-attach) and is acknowledged without being
// re-applied; a lower one is a replay or a rollback and is refused.
func AcceptGeneration(held, offered uint64) (apply bool, err error) {
	switch {
	case offered == 0:
		return false, errors.New("attach: a rule set must carry a generation above 0")
	case offered < held:
		return false, fmt.Errorf("attach: rule set generation %d is lower than the %d already held", offered, held)
	case offered == held:
		return false, nil
	}
	return true, nil
}

// Bucket is a token bucket: Rate tokens a second, up to Burst. The daemon
// holds one per session so a flood from the addon costs the addon its records
// and nothing else. It is not safe for concurrent use.
type Bucket struct {
	Rate  float64
	Burst float64

	tokens float64
	last   time.Time
}

// NewBucket returns a full bucket.
func NewBucket(rate, burst float64) *Bucket {
	return &Bucket{Rate: rate, Burst: burst, tokens: burst}
}

// Take spends one token if there is one.
func (b *Bucket) Take(now time.Time) bool {
	if !b.last.IsZero() {
		if dt := now.Sub(b.last).Seconds(); dt > 0 {
			b.tokens = min(b.Burst, b.tokens+dt*b.Rate)
		}
	}
	b.last = now
	if b.tokens < 1 {
		return false
	}
	b.tokens--
	return true
}

// Limits on what an addon may put in a record. They bound what a compromised
// addon can write into the daemon's chain.
const (
	maxStr   = 512
	maxPeers = 16
)

// CheckRecord validates a record an addon streamed, as the daemon sees it:
// only the addon's own source and kinds, only the "seen" verdict, bounded
// strings. It never trusts Seq, Prev, Node or Origin; the daemon sets those.
func CheckRecord(t Type, r *observe.Record) error {
	if r.V != observe.Version {
		return fmt.Errorf("attach: record version %d", r.V)
	}
	if r.Source != observe.SourceADR {
		return fmt.Errorf("attach: source %q is not the addon's", r.Source)
	}
	switch r.Kind {
	case observe.KindAccept, observe.KindListen, observe.KindADRState, observe.KindGap:
	default:
		return fmt.Errorf("attach: kind %q is not one the addon may write", r.Kind)
	}
	if r.Verdict != observe.VerdictSeen {
		return fmt.Errorf("attach: verdict %q: the addon decides nothing", r.Verdict)
	}
	if r.Would != "" {
		return errors.New("attach: the addon may not state a would-verdict")
	}
	if r.At.IsZero() {
		return errors.New("attach: record has no time")
	}
	if (t == TDetection) != (r.Detection != nil) {
		return errors.New("attach: frame type and detection block disagree")
	}
	if (r.Kind == observe.KindGap) != (r.Gap != nil) {
		return errors.New("attach: gap kind and gap block disagree")
	}
	if d := r.Detection; d != nil {
		switch d.Severity {
		case "low", "medium", "high":
		default:
			return fmt.Errorf("attach: severity %q", d.Severity)
		}
		if d.Class == "" || tooLong(d.Class, d.Rule) {
			return errors.New("attach: detection class or rule")
		}
	}
	if len(r.Object.Peers) > maxPeers {
		return errors.New("attach: too many peers in one record")
	}
	// The distinct-peer count is a claim the learn loop reads. It cannot be
	// less than the sample that proves it, nor more than the sensor can hold.
	if r.Object.PeersN != 0 && (r.Object.PeersN < len(r.Object.Peers) || r.Object.PeersN > MaxPeersN) {
		return errors.New("attach: distinct peer count out of range")
	}
	if tooLong(r.Subject.Principal, r.Subject.Unit, r.Subject.Exe, r.Object.Path, r.Object.Host,
		r.Object.IP, r.Object.Proto, r.Object.Src, r.Object.NS, r.Rule) || tooLong(r.Object.Peers...) {
		return errors.New("attach: a field exceeds the length limit")
	}
	if r.Subject.Verified {
		return errors.New("attach: the addon cannot vouch for a principal")
	}
	if r.Gap != nil && tooLong(r.Gap.Reason) {
		return errors.New("attach: gap reason")
	}
	return nil
}

func tooLong(ss ...string) bool {
	for _, s := range ss {
		if len(s) > maxStr {
			return true
		}
	}
	return false
}
