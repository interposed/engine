package policy

import (
	"net"
	"testing"

	"github.com/interposed/engine/enforcer"
)

// validAction reports whether a is one of the three defined verdicts. Every
// Decide* result and every normalized default must satisfy this.
func validAction(a Action) bool { return a == Allow || a == Deny || a == Quarantine }

// FuzzParse throws arbitrary bytes at the YAML parser and the whole decision
// surface. The invariants, for ANY input:
//   - Parse never panics (it returns an error or a *Policy).
//   - A returned policy survives Normalize + Validate without panicking.
//   - Every Decide* method returns a defined Action (never ""/garbage) and never
//     panics -- including on adversarial paths, hosts, and addresses.
//
// This is the A4 fuzz coverage on the policy layer: the part that turns an
// untrusted file into kernel map entries must never be the thing that crashes
// the enforcer.
func FuzzParse(f *testing.F) {
	f.Add([]byte(""))
	f.Add([]byte("version: 1\nname: x\n"))
	f.Add([]byte("posture: enforce\ndefaults:\n  exec: quarantine\n"))
	f.Add([]byte("exec:\n  - {action: allow, path: /bin/sh}\n  - {action: deny, ino: 10, dev: 1}\n"))
	f.Add([]byte("egress:\n  - {action: allow, host: '*.example.com', port: 443}\n  - {action: deny, cidr: 10.0.0.0/8}\n"))
	f.Add([]byte("egress:\n  - {action: allow, host: 'example.com/v0/*'}\n  - {action: deny, host: api.example.com, path: '/admin/*'}\n"))
	f.Add([]byte("file:\n  - {action: deny, path: /etc}\n"))
	f.Add([]byte("profiles:\n  strict:\n    defaults: {exec: deny}\n"))
	f.Add([]byte(":\n:\n::\n- - -\n"))

	f.Fuzz(func(t *testing.T, data []byte) {
		p, err := Parse(data) // must not panic
		if err != nil {
			return // a rejected policy is a fine outcome
		}
		if p == nil {
			t.Fatal("Parse returned nil policy and nil error")
		}
		p.Normalize()
		_ = p.Validate() // may report invalid; must not panic

		// The decision surface must be total: a defined Action for any input.
		ids := []enforcer.FileID{{}, {Dev: 1, Ino: 10}, {Dev: 0, Ino: 99}}
		paths := []string{"", "/", "/bin/sh", "../../etc/shadow", "relative", string([]byte{0})}
		for _, id := range ids {
			for _, path := range paths {
				if a, _ := p.DecideExec(id, path); !validAction(a) {
					t.Fatalf("DecideExec returned invalid action %q", a)
				}
			}
		}
		for _, path := range paths {
			if a, _ := p.DecideFileWrite(path); !validAction(a) {
				t.Fatalf("DecideFileWrite returned invalid action %q", a)
			}
		}
		hosts := []string{"", "example.com", "*.example.com", "..", "a.b.c.d.e"}
		ips := []net.IP{nil, net.IPv4(10, 0, 0, 1), net.ParseIP("64:ff9b::1.2.3.4"), net.IP{1, 2, 3}}
		for _, ip := range ips {
			for _, h := range hosts {
				for _, port := range []int{-1, 0, 80, 65536} {
					if a, _ := p.DecideEgress(ip, port, h); !validAction(a) {
						t.Fatalf("DecideEgress returned invalid action %q", a)
					}
				}
			}
		}

		urls := []string{
			"", "https://example.com/v0/item/1.json", "example.com/x",
			"http://[::1]:8080/a/../b", "https://%zz/", "://", "a b c",
			"https://example.com:99999/", string([]byte{0}),
		}
		for _, u := range urls {
			if a, _ := p.DecideURL(u); !validAction(a) {
				t.Fatalf("DecideURL returned invalid action %q for %q", a, u)
			}
		}

		// Profiles must resolve or fall back without panicking.
		for name := range p.Profiles {
			if sub := p.Profile(name); sub != nil {
				_, _ = sub.DecideExec(enforcer.FileID{}, "/bin/sh")
			}
		}
	})
}
