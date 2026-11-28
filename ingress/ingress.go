// Package ingress is the inbound rule family: who may connect to which local
// port. It is a leaf package with no dependencies so the policy, the learn
// loop, the daemon and the ADR addon all judge an inbound connection with the
// same code.
//
// In this version the family is DETECT-ONLY. A rule here never blocks a
// connection: it says what is inside the owner's profile, and everything
// outside it is flagged.
package ingress

import (
	"errors"
	"fmt"
	"net/netip"
	"strings"
)

// Source classes. A rule's From is one of these, "any", or a CIDR.
const (
	FromAny       = "any"
	FromLoopback  = "loopback"
	FromLinkLocal = "link-local"
	FromPrivate   = "private"
	FromPublic    = "public"

	Allow = "allow"
	Deny  = "deny"

	// MaxRules bounds the family, so the rule set built from it fits one
	// frame of the attach contract with room to spare.
	MaxRules = 256

	unitPrefix = "unit:"
)

// Rule is one inbound rule. A rule matches a connection when every field it
// sets matches.
type Rule struct {
	Action string `yaml:"action" json:"action"`                   // allow | deny
	Port   int    `yaml:"port,omitempty" json:"port,omitempty"`   // the LOCAL port; 0 = every port
	Proto  string `yaml:"proto,omitempty" json:"proto,omitempty"` // tcp (the only one seen today); empty = tcp
	From   string `yaml:"from,omitempty" json:"from,omitempty"`   // any | loopback | link-local | private | public | a CIDR; empty = any
	To     string `yaml:"to,omitempty" json:"to,omitempty"`       // unit:<systemd unit>; empty = any workload
}

var cgnat = netip.MustParsePrefix("100.64.0.0/10")

// Class puts a peer address in a source class. A profile says "public clients
// on 443", never a list of the internet.
func Class(a netip.Addr) string {
	a = a.Unmap()
	switch {
	case a.IsLoopback():
		return FromLoopback
	case a.IsLinkLocalUnicast():
		return FromLinkLocal
	case a.IsPrivate(), cgnat.Contains(a):
		return FromPrivate
	}
	return FromPublic
}

func isClass(s string) bool {
	switch s {
	case FromLoopback, FromLinkLocal, FromPrivate, FromPublic:
		return true
	}
	return false
}

// prefix returns From as a range when it is a CIDR.
func (r Rule) prefix() (netip.Prefix, bool) {
	if r.From == "" || r.From == FromAny || isClass(r.From) {
		return netip.Prefix{}, false
	}
	p, err := netip.ParsePrefix(r.From)
	if err != nil {
		return netip.Prefix{}, false
	}
	if a := p.Addr(); a.Is4In6() && p.Bits() >= 96 {
		p = netip.PrefixFrom(a.Unmap(), p.Bits()-96)
	}
	return p.Masked(), true
}

// Validate checks one rule.
func (r Rule) Validate() error {
	if r.Action != Allow && r.Action != Deny {
		return fmt.Errorf("ingress: action %q must be allow or deny", r.Action)
	}
	if r.Port < 0 || r.Port > 65535 {
		return fmt.Errorf("ingress: port %d", r.Port)
	}
	if r.Proto != "" && r.Proto != "tcp" {
		return fmt.Errorf("ingress: proto %q: only tcp is seen in this version", r.Proto)
	}
	if r.From != "" && r.From != FromAny && !isClass(r.From) {
		if _, err := netip.ParsePrefix(r.From); err != nil {
			return fmt.Errorf("ingress: from %q must be any, loopback, link-local, private, public or a CIDR", r.From)
		}
	}
	if r.To != "" {
		u := strings.TrimPrefix(r.To, unitPrefix)
		if u == r.To || u == "" || len(u) > 255 || strings.ContainsAny(u, " /\x00") {
			return fmt.Errorf("ingress: to %q must be unit:<systemd unit name>", r.To)
		}
	}
	return nil
}

// ValidateAll checks a rule list and its size.
func ValidateAll(rules []Rule) error {
	if len(rules) > MaxRules {
		return fmt.Errorf("ingress: %d rules, the limit is %d", len(rules), MaxRules)
	}
	for i, r := range rules {
		if err := r.Validate(); err != nil {
			return fmt.Errorf("rule %d: %w", i+1, err)
		}
	}
	return nil
}

func (r Rule) portMatches(port int) bool { return r.Port == 0 || r.Port == port }

// unitMatches: a rule with no To covers every workload. A rule that names a
// unit covers only that unit; a connection whose workload is not known is not
// covered by it.
func (r Rule) unitMatches(unit string) bool {
	return r.To == "" || (unit != "" && r.To == unitPrefix+unit)
}

func (r Rule) fromMatches(a netip.Addr) bool {
	if r.From == "" || r.From == FromAny {
		return true
	}
	a = a.Unmap()
	if isClass(r.From) {
		return Class(a) == r.From
	}
	p, ok := r.prefix()
	return ok && p.Contains(a)
}

// String is the rule in the short form used in records and messages.
func (r Rule) String() string {
	var b strings.Builder
	b.WriteString(r.Action)
	if r.Port != 0 {
		fmt.Fprintf(&b, " port %d", r.Port)
	} else {
		b.WriteString(" any port")
	}
	from := r.From
	if from == "" {
		from = FromAny
	}
	b.WriteString(" from " + from)
	if r.To != "" {
		b.WriteString(" to " + r.To)
	}
	return b.String()
}

// Verdict is what the rules say about one connection.
type Verdict struct {
	// Matched is false when no rule matched: the connection is outside the
	// rule list, and the default decides.
	Matched bool
	// Allow is true when an allow matched and no deny did.
	Allow bool
	// Rule is the rule that decided, in its short form.
	Rule string
}

// Covered reports whether the connection is inside the profile: an explicit
// allow matched and no deny did.
func (v Verdict) Covered() bool { return v.Matched && v.Allow }

// Decide judges one inbound connection: the local port, the peer's address and
// the workload that accepted it. A matching deny wins over any allow, the same
// ranking the egress rules use.
func Decide(rules []Rule, port int, peer netip.Addr, unit string) Verdict {
	var allow *Rule
	for i := range rules {
		r := &rules[i]
		if !r.portMatches(port) || !r.unitMatches(unit) || !r.fromMatches(peer) {
			continue
		}
		if r.Action == Deny {
			return Verdict{Matched: true, Rule: r.String()}
		}
		if allow == nil {
			allow = r
		}
	}
	if allow != nil {
		return Verdict{Matched: true, Allow: true, Rule: allow.String()}
	}
	return Verdict{}
}

// DecideClass judges a group of connections that share a local port and a
// source class, given a sample of their peer addresses (the form a learned
// fact and an aggregated record have). It is covered only if every sampled
// peer is; with no sample, only a rule that needs no address can cover it. A
// deny that matches any sampled peer, or the whole class, wins.
func DecideClass(rules []Rule, port int, class string, peers []netip.Addr, unit string) Verdict {
	if len(peers) == 0 {
		var allow *Rule
		for i := range rules {
			r := &rules[i]
			if !r.portMatches(port) || !r.unitMatches(unit) {
				continue
			}
			whole := r.From == "" || r.From == FromAny || r.From == class
			if !whole {
				continue
			}
			if r.Action == Deny {
				return Verdict{Matched: true, Rule: r.String()}
			}
			if allow == nil {
				allow = r
			}
		}
		if allow != nil {
			return Verdict{Matched: true, Allow: true, Rule: allow.String()}
		}
		return Verdict{}
	}
	out := Verdict{Matched: true, Allow: true}
	for _, p := range peers {
		v := Decide(rules, port, p, unit)
		if v.Matched && !v.Allow {
			return v
		}
		if !v.Matched {
			out = Verdict{}
		} else if out.Matched && out.Rule == "" {
			out.Rule = v.Rule
		}
	}
	return out
}

// PortCovered reports whether a listener on port, held by unit, is inside the
// profile: some allow rule names the port (or every port) for that workload,
// from any source. It is how a listener nobody has connected to yet is judged.
func PortCovered(rules []Rule, port int, unit string) bool {
	for i := range rules {
		r := &rules[i]
		if r.Action == Allow && r.portMatches(port) && r.unitMatches(unit) {
			return true
		}
	}
	return false
}

// Covering returns the narrowest From that covers a set of non-public peers of
// one class: the /16 they all share when they are IPv4 and share one, else the
// class itself. It never returns a range for public peers.
func Covering(class string, peers []netip.Addr) (string, error) {
	if class == FromPublic {
		return "", errors.New("ingress: a range is never derived from public peers")
	}
	if class != FromPrivate || len(peers) == 0 {
		return class, nil
	}
	var first netip.Prefix
	for i, p := range peers {
		p = p.Unmap()
		if !p.Is4() {
			return class, nil
		}
		n, err := p.Prefix(16)
		if err != nil {
			return class, nil
		}
		if i == 0 {
			first = n
		} else if n != first {
			return class, nil
		}
	}
	return first.String(), nil
}
