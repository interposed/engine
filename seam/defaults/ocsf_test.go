package defaults

import (
	"bytes"
	"context"
	"strings"
	"testing"
	"time"

	"github.com/interposed/engine/enforcer"
)

// An unclassified backend event exists only because the backend refused (or,
// under observe, would have refused) the action: the serialized decision must
// never claim "allow" (run-4 audit finding
// core:audit-stream:nonexec-deny-labeled-allow).
func TestOCSFUnlabeledEventNeverSerializesAllow(t *testing.T) {
	var buf bytes.Buffer
	s := NewOCSFSink(&buf)
	if err := s.Emit(context.Background(), &enforcer.Event{
		Kind: enforcer.KindFileDelete, PID: 4242, Process: "rm",
		Target: "/tmp/acs-victim/precious", At: time.UnixMilli(1700000000000),
	}); err != nil {
		t.Fatal(err)
	}
	line := buf.String()
	if strings.Contains(line, `"decision":"allow"`) {
		t.Fatalf("unlabeled denied event serialized as allow: %s", line)
	}
	if !strings.Contains(line, `"decision":"deny"`) {
		t.Fatalf("unlabeled event decision not deny: %s", line)
	}
}

func TestOCSFUnlabeledWouldDenySerializesWouldDeny(t *testing.T) {
	var buf bytes.Buffer
	s := NewOCSFSink(&buf)
	_ = s.Emit(context.Background(), &enforcer.Event{
		Kind: enforcer.KindFileDelete, WouldDeny: true, At: time.UnixMilli(1700000000000),
	})
	if !strings.Contains(buf.String(), `"decision":"would-deny"`) {
		t.Fatalf("observe would-deny not serialized: %s", buf.String())
	}
}

func TestOCSFExplicitDispositionPreserved(t *testing.T) {
	var buf bytes.Buffer
	s := NewOCSFSink(&buf)
	_ = s.Emit(context.Background(), &enforcer.Event{
		Kind: enforcer.KindFileOpen, Disposition: enforcer.DispAllow, At: time.UnixMilli(1700000000000),
	})
	if !strings.Contains(buf.String(), `"decision":"allow"`) {
		t.Fatalf("explicit allow not preserved: %s", buf.String())
	}
}
