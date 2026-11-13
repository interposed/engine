package policy

import "testing"

func fileWorld() *Policy {
	p := &Policy{
		Posture: Enforce,
		File: []FileRule{
			{Action: Allow, Path: "/work"},
			{Action: Deny, Path: "/work/.git"},
			{Action: Deny, Path: "/etc"},
			{Action: Deny, Path: "/sealed/secret.txt", Confidential: true},
		},
	}
	p.Normalize()
	return p
}

// Run-4 audit finding enforcer/policy:DecideFileWrite:no-lexical-normalization-
// traversal: a dot-dot spelling must be judged by its resolved form, exactly as
// splitURL already Cleans URL paths.
func TestDecideFileWriteTraversalIntoDeniedSubtreeDenied(t *testing.T) {
	p := fileWorld()
	for _, path := range []string{
		"/work/../etc/cron.d/x",
		"/work/a/../../etc/cron.d/x",
	} {
		if act, rule := p.DecideFileWrite(path); act != Deny {
			t.Errorf("DecideFileWrite(%q) = %v (%s), want deny", path, act, rule)
		}
	}
}

func TestDecideFileWriteTraversalCannotEvadeDenyCarveOut(t *testing.T) {
	p := fileWorld()
	if act, rule := p.DecideFileWrite("/work/x/../.git/config"); act != Deny {
		t.Errorf("deny /work/.git evaded via traversal: %v (%s)", act, rule)
	}
	// The straight allow stays an allow.
	if act, _ := p.DecideFileWrite("/work/notes.md"); act != Allow {
		t.Errorf("plain allowed write broke: %v", act)
	}
}

func TestDecideFileWriteNonAbsolutePathHeldFailClosed(t *testing.T) {
	p := fileWorld()
	if act, _ := p.DecideFileWrite("work/notes.md"); act == Allow {
		t.Error("relative path must never be allowed by subtree match")
	}
}

// Run-4 audit finding core/guardian:classifyFile:read-suffix-allows-without-
// consulting-confidential-seal: the logic layer must honor the read seal.
func TestDecideFileReadDeniesConfidentialSealedFile(t *testing.T) {
	p := fileWorld()
	if act, rule := p.DecideFileRead("/sealed/secret.txt"); act != Deny {
		t.Errorf("read of Confidential-sealed file = %v (%s), want deny", act, rule)
	}
	// Traversal spelling of the sealed file is judged the same.
	if act, _ := p.DecideFileRead("/sealed/x/../secret.txt"); act != Deny {
		t.Error("traversal spelling of sealed file not denied")
	}
}

func TestDecideFileReadPlainDenySubtreeStaysReadable(t *testing.T) {
	// Kernel parity: plain deny subtrees gate writes/deletes only; reads are
	// sealed exclusively by Confidential.
	p := fileWorld()
	if act, _ := p.DecideFileRead("/etc/passwd"); act != Allow {
		t.Error("plain deny subtree must not gate reads (kernel parity)")
	}
	if act, _ := p.DecideFileRead("/anywhere/else"); act != Allow {
		t.Error("unruled read must stay allowed")
	}
}
