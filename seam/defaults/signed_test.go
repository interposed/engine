package defaults

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/interposed/engine/policy"
)

// A SignedFilePolicySource loads a policy whose detached signature verifies, and
// refuses one whose file was altered after signing.
func TestSignedFilePolicySource(t *testing.T) {
	dir := t.TempDir()
	polPath := filepath.Join(dir, "p.yaml")
	body := []byte("name: demo\nposture: enforce\n")
	if err := os.WriteFile(polPath, body, 0o644); err != nil {
		t.Fatal(err)
	}
	priv, pub, err := policy.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	sig, err := policy.Sign(body, priv)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(polPath+".sig", sig, 0o644); err != nil {
		t.Fatal(err)
	}

	src := SignedFilePolicySource{Path: polPath, PubPEM: pub}
	p, err := src.Load(context.Background())
	if err != nil {
		t.Fatalf("Load of a correctly signed policy failed: %v", err)
	}
	if p.Name != "demo" {
		t.Errorf("loaded policy name = %q, want demo", p.Name)
	}

	// Alter the file after signing: Load must refuse.
	if err := os.WriteFile(polPath, append(body, []byte("# tamper\n")...), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := src.Load(context.Background()); err == nil {
		t.Error("Load accepted a policy altered after signing; must refuse")
	}
}
