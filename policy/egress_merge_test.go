package policy

import "net"

import "testing"

func TestMergeEgressAllowAddsAndIsIdempotent(t *testing.T) {
	p := &Policy{Defaults: Defaults{Egress: Deny}}
	n := MergeEgressAllow(p, []string{"kms.eu-north-1.amazonaws.com", "cloudkms.googleapis.com"})
	if n != 2 || len(p.Egress) != 2 {
		t.Fatalf("expected 2 rules added, got %d / %d", n, len(p.Egress))
	}
	// The endpoints are now reachable where the default was deny.
	if act, _ := p.decideEgress(nil, 443, "kms.eu-north-1.amazonaws.com"); act != Allow {
		t.Fatalf("kms host should be allowed, got %v", act)
	}
	// Re-merging the same hosts adds nothing.
	if n2 := MergeEgressAllow(p, []string{"kms.eu-north-1.amazonaws.com", "CLOUDKMS.googleapis.com"}); n2 != 0 {
		t.Fatalf("re-merge should be idempotent, added %d", n2)
	}
}

func TestMergeEgressAllowDoesNotOverrideExplicitDeny(t *testing.T) {
	p := &Policy{Defaults: Defaults{Egress: Allow}, Egress: []EgressRule{{Action: Deny, Host: "kms.eu-north-1.amazonaws.com"}}}
	MergeEgressAllow(p, []string{"kms.eu-north-1.amazonaws.com"})
	// deny ranks above the merged allow, so an intentional block still wins.
	if act, _ := p.decideEgress(net.ParseIP("1.2.3.4"), 443, "kms.eu-north-1.amazonaws.com"); act != Deny {
		t.Fatalf("explicit deny must win over merged allow, got %v", act)
	}
}

func TestMergeEgressAllowWildcardCovers(t *testing.T) {
	p := &Policy{Defaults: Defaults{Egress: Deny}, Egress: []EgressRule{{Action: Allow, Host: "*.amazonaws.com"}}}
	if n := MergeEgressAllow(p, []string{"kms.eu-north-1.amazonaws.com"}); n != 0 {
		t.Fatalf("wildcard should already cover the host, added %d", n)
	}
}
