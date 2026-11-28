package policy

import (
	"net/netip"
	"strings"
	"testing"
)

const noIngress = `version: 1
name: old
posture: enforce
defaults:
  exec: quarantine
  file_write: deny
  egress: deny
egress:
  - {action: allow, host: api.example.com, port: 443}
`

func TestPolicyWithoutIngressBehavesAsBefore(t *testing.T) {
	p, err := Parse([]byte(noIngress))
	if err != nil {
		t.Fatal(err)
	}
	// Nothing names any inbound connection, and the fall-through is allow.
	act, why := p.DecideIngress(8080, netip.MustParseAddr("203.0.113.7"), "x.service")
	if act != Allow || !strings.HasSuffix(why, "default") {
		t.Fatalf("an older policy must allow inbound by default: %s (%s)", act, why)
	}
	if p.HasProfile() {
		t.Fatal("an older policy is not a baseline")
	}
	// And it must serialise without growing an ingress key, so re-marshalling
	// an untouched policy does not change what the owner signed.
	out, err := Marshal(p)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(out), "ingress") || strings.Contains(string(out), "learn") {
		t.Fatalf("an older policy grew new keys when re-marshalled:\n%s", out)
	}
}

func TestPolicyIngressDenyRanksOverAllowAndDefaultCanBeDeny(t *testing.T) {
	p, err := Parse([]byte(noIngress + `ingress:
  - {action: allow, port: 22}
  - {action: deny, port: 22, from: public}
  - {action: allow, port: 443, proto: tcp, from: any, to: "unit:web.service"}
`))
	if err != nil {
		t.Fatal(err)
	}
	if act, _ := p.DecideIngress(22, netip.MustParseAddr("203.0.113.7"), "ssh.service"); act != Deny {
		t.Fatalf("public on 22 = %s, want deny (deny ranks over allow)", act)
	}
	if act, why := p.DecideIngress(443, netip.MustParseAddr("203.0.113.7"), "web.service"); act != Allow || strings.HasSuffix(why, "default") {
		t.Fatalf("443 to web.service = %s (%s), want an explicit allow", act, why)
	}
	p.Defaults.Ingress = Deny
	if act, why := p.DecideIngress(9999, netip.MustParseAddr("10.0.0.1"), "x"); act != Deny || !strings.HasSuffix(why, "default") {
		t.Fatalf("with defaults.ingress deny, an unnamed port = %s (%s)", act, why)
	}
}

func TestPolicyRejectsABadIngressRuleOrDefault(t *testing.T) {
	for _, tail := range []string{
		"ingress:\n  - {action: allow, port: 80, from: everywhere}\n",
		"ingress:\n  - {action: hold, port: 80}\n",
		"ingress:\n  - {action: allow, port: 80, to: web.service}\n",
	} {
		p, err := Parse([]byte(noIngress + tail))
		if err == nil {
			err = p.Validate()
		}
		if err == nil {
			t.Errorf("must be refused:\n%s", tail)
		}
	}
	p, _ := Parse([]byte(noIngress))
	p.Defaults.Ingress = Quarantine
	if p.Validate() == nil {
		t.Fatal("defaults.ingress quarantine is not a thing: a connection cannot wait for a person")
	}
}
