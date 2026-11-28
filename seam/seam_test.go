package seam_test

import (
	"context"
	"reflect"
	"testing"

	"github.com/interposed/engine/seam"
	"github.com/interposed/engine/seam/defaults"
)

// A resolver written before Subject.Binding existed must resolve a subject the
// same way whether or not a caller attaches a transport binding: the field is
// optional and opaque to the engine, and a resolver that does not read it can
// never be pushed into claiming Verified by it.
func TestSubjectBindingIsOptionalForExistingResolvers(t *testing.T) {
	bare := seam.Subject{PID: 31, BinaryPath: "/usr/bin/agent"}
	bound := bare
	bound.SignedToken = []byte("eyJ.token.sig")
	bound.Binding = struct{ Proof string }{Proof: "a signed request the engine never inspects"}

	var r seam.IdentityResolver = defaults.AnonymousIdentity{}
	want, err := r.Resolve(context.Background(), bare)
	if err != nil {
		t.Fatalf("Resolve(bare): %v", err)
	}
	got, err := r.Resolve(context.Background(), bound)
	if err != nil {
		t.Fatalf("Resolve(bound): %v", err)
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("a binding changed what an existing resolver returns: got %+v, want %+v", got, want)
	}
	if got.Verified {
		t.Fatal("a binding alone must never make a principal Verified")
	}
	if (seam.Subject{}).Binding != nil {
		t.Fatal("the zero Subject must carry no binding")
	}
}
