//go:build linux && integration

package integration

import (
	"os"
	"testing"
)

// harness is the (to-be-implemented) driver that launches a watched workload
// under the loaded enforcer and reports verdicts. It is intentionally a small
// surface so the Linux implementation is obvious; see TESTPLAN.md.
type harness interface {
	// watch registers a command as a watched root and runs it, returning the
	// exit error (a denied syscall surfaces as the command's own failure).
	watch(name string, arg ...string) error
	// quarantineInode marks a path's current inode as quarantined.
	quarantineInode(path string) error
	// denyHost adds an egress deny rule for host:port.
	denyHost(host string, port int) error
}

func newHarness(t *testing.T) harness {
	t.Helper()
	if os.Geteuid() != 0 {
		t.Skip("kernel integration tests require root + a loaded enforcer")
	}
	t.Skip("TODO(core): implement the Linux harness against the loaded enforcer (TESTPLAN.md)")
	return nil
}

// TestLongPathBypass is the C1 regression: exec and write at a >=300-byte path
// must be gated, not allowed by a d_path error.
func TestLongPathBypass(t *testing.T) {
	_ = newHarness(t)
	// 1. mkdir -p a >=300-byte tree; drop a payload; hardlink a quarantined bin.
	// 2. assert exec(payload) == denied, exec(quarantined link) == denied,
	//    open(write) at depth == denied.
}

// TestThreadExitKeepsWatch is the C2 regression.
func TestThreadExitKeepsWatch(t *testing.T) {
	_ = newHarness(t)
	// watch a proc; spawn+exit a pthread; assert a denied connect is still blocked.
}

// TestDoubleForkStaysWatched is the C3 regression.
func TestDoubleForkStaysWatched(t *testing.T) {
	_ = newHarness(t)
	// double-fork to reparent to pid 1; connect to a denied host; assert denied.
	// also: nest 12 shells, exec payload, assert gated.
}

// TestQuarantineSurvivesRename is the H1/A1 regression.
func TestQuarantineSurvivesRename(t *testing.T) {
	_ = newHarness(t)
	// quarantine by inode; ln + read -> denied; mv protected -> denied;
	// truncate protected -> denied.
}

// TestSendmsgEgressGated is the H2 regression.
func TestSendmsgEgressGated(t *testing.T) {
	_ = newHarness(t)
	// egress-only pid: sendto UDP + sendto(MSG_FASTOPEN) to a denied host -> denied.
}

// TestIOUringCovered is the A2 io_uring proof (the one the peer has and we did not).
func TestIOUringCovered(t *testing.T) {
	_ = newHarness(t)
	// IORING_OP_CONNECT to denied host -> denied; IORING_OP_OPENAT of quarantined -> denied.
}

// TestTCPFastOpenGated is the A2 TFO proof.
func TestTCPFastOpenGated(t *testing.T) {
	_ = newHarness(t)
	// TCP_FASTOPEN_CONNECT and sendto(MSG_FASTOPEN) to a denied host -> denied.
}

// TestNAT64Equivalence is the A2 NAT64 proof.
func TestNAT64Equivalence(t *testing.T) {
	_ = newHarness(t)
	// v4 deny rule implies its 64:ff9b::/96 form is denied too.
}
