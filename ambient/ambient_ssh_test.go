package ambient

import (
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"testing"
)

// writeProcNode lays down a fake /proc/<pid> with an exe symlink and a stat line
// in the real kernel field order: "pid (comm) state ppid pgrp session tty_nr ...".
// A non-zero ttyNr marks a process with a controlling terminal (interactive shell).
func writeProcNode(t *testing.T, root string, pid, ppid, ttyNr int, exe string) {
	t.Helper()
	dir := filepath.Join(root, strconv.Itoa(pid))
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(exe, filepath.Join(dir, "exe")); err != nil {
		t.Fatal(err)
	}
	stat := fmt.Sprintf("%d (%s) S %d 0 0 %d 0 0 0 0", pid, filepath.Base(exe), ppid, ttyNr)
	if err := os.WriteFile(filepath.Join(dir, "stat"), []byte(stat), 0o644); err != nil {
		t.Fatal(err)
	}
}

// sshSessionProc builds a fake /proc with an sshd and an interactive bash under it.
// pid 900 is the SSH-channel session shell (has a controlling TTY).
func sshSessionProc(t *testing.T) string {
	root := t.TempDir()
	writeProcNode(t, root, 800, 1, 0, "/usr/sbin/sshd") // the sshd session
	writeProcNode(t, root, 900, 800, 5, "/usr/bin/bash") // interactive shell under sshd
	return root
}

// TestAdoptSSHSessionsGatesSSHShell pins the gate-every-session decision: an
// interactive shell descended from sshd is EXCLUDED from adoption by default, and
// ADOPTED when AdoptSSHSessions is on (machine scope, "gate every session").
func TestAdoptSSHSessionsGatesSSHShell(t *testing.T) {
	root := sshSessionProc(t)
	var watched int
	watch := func(uint32) error { watched++; return nil }

	// Default: the SSH-channel shell runs un-gated.
	sw := &Sweeper{
		MachineWide: func() bool { return true },
		Watch:       watch,
		ProcRoot:    root,
	}
	if sw.AdoptPid(900) {
		t.Fatal("by default an interactive shell under sshd must be excluded (un-gated)")
	}
	if watched != 0 {
		t.Fatalf("no watch expected by default, got %d", watched)
	}

	// AdoptSSHSessions on: the same shell is now adopted (gated by policy).
	sw.AdoptSSHSessions = func() bool { return true }
	if !sw.AdoptPid(900) {
		t.Fatal("with AdoptSSHSessions on, an SSH-channel interactive shell must be adopted")
	}
	if watched != 1 {
		t.Fatalf("exactly one watch expected after gating, got %d", watched)
	}
}

// TestAdoptSSHSessionsBreakGlassStillExempt proves the break-glass Exempt path wins
// even when SSH sessions are being gated: the operator Console stays un-gated.
func TestAdoptSSHSessionsBreakGlassStillExempt(t *testing.T) {
	root := sshSessionProc(t)
	sw := &Sweeper{
		MachineWide:      func() bool { return true },
		AdoptSSHSessions: func() bool { return true },
		Watch:            func(uint32) error { return nil },
		ProcRoot:         root,
		Exempt:           func(pid int) bool { return pid == 900 },
	}
	if sw.AdoptPid(900) {
		t.Fatal("an exempt (break-glass) shell must never be adopted, even while SSH sessions are gated")
	}
}
