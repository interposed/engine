package policy

import "strings"

// MergeEgressAllow adds an allow egress rule for each host not already covered by
// an allow rule, and returns how many it added. It is how the credential plane's
// own endpoints (a KMS region host, a Vault/OpenBao URL, ...) are permitted
// through the kernel egress floor: the operator derives them from the connected
// credential sources and the daemon overlays them on the signed policy at load,
// so the floor still defaults to deny for everything else.
//
// The rules are appended, which is safe because DecideEgress ranks deny over
// allow: an operator's explicit deny for a host still wins, so this never
// silently overrides an intentional block. Hosts are matched case-insensitively
// and a leading "*." wildcard already covering a host suppresses the add.
func MergeEgressAllow(p *Policy, hosts []string) int {
	if p == nil {
		return 0
	}
	added := 0
	for _, h := range hosts {
		h = strings.TrimSpace(strings.ToLower(h))
		if h == "" || egressAllowsHost(p, h) {
			continue
		}
		p.Egress = append(p.Egress, EgressRule{Action: Allow, Host: h})
		added++
	}
	return added
}

// egressAllowsHost reports whether an allow rule (exact or "*." wildcard) already
// covers host, so the merge stays idempotent across reloads.
func egressAllowsHost(p *Policy, host string) bool {
	for _, r := range p.Egress {
		if r.Action == Deny || r.Action == Quarantine || r.Host == "" {
			continue
		}
		if hostMatch(r.Host, host) {
			return true
		}
	}
	return false
}
