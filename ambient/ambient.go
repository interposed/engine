// Package ambient implements always-on agent enforcement (the "agent
// auto-watch" RFC, docs/ambient-enforcement-rfc.md). It turns "this running
// process is an agent" into a Watch(pid) call, so agents are enforced without an
// `interpose run` prefix.
//
// This file is the §5.B feeder: the adopt-running sweep (the "ps aux" path). It
// enumerates /proc, matches each process's executable against a configured
// AgentSet, and calls the existing adopt primitive (Enforcer.Watch) on matches.
// Watch is a pure BPF-map insert and the kernel ancestor walk then gates the
// whole subtree, so no ptrace is involved and re-watching an already-watched pid
// is a harmless no-op. The §5.A feeder (bprm auto-watch of new execs) is a
// separate, kernel-side addition.
package ambient

import (
	"crypto/sha256"
	"encoding/hex"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

// AgentSet is the set of binaries treated as agents for auto-watch. Each spec is
// either an absolute executable path or a "sha256:<hex>" content hash. A content
// hash defeats rename/copy evasion (RFC §7.1 anti-escape); a path is cheaper (no
// hashing per process).
type AgentSet struct {
	paths  map[string]struct{}
	hashes map[string]struct{}
}

// NewAgentSet parses specs into an AgentSet. Blank specs are ignored; a
// "sha256:" prefix marks a content hash (compared case-insensitively), anything
// else is treated as an absolute exe path.
func NewAgentSet(specs []string) *AgentSet {
	s := &AgentSet{paths: map[string]struct{}{}, hashes: map[string]struct{}{}}
	for _, spec := range specs {
		spec = strings.TrimSpace(spec)
		if spec == "" {
			continue
		}
		if h, ok := strings.CutPrefix(spec, "sha256:"); ok {
			if h = strings.ToLower(strings.TrimSpace(h)); h != "" {
				s.hashes[h] = struct{}{}
			}
			continue
		}
		s.paths[spec] = struct{}{}
	}
	return s
}

// Empty reports whether the set matches nothing.
func (s *AgentSet) Empty() bool { return len(s.paths) == 0 && len(s.hashes) == 0 }

// HasHashes reports whether any content-hash specs are configured (so the sweep
// knows whether it must hash executables at all).
func (s *AgentSet) HasHashes() bool { return len(s.hashes) > 0 }

// MatchesPath reports whether exe is a configured agent path.
func (s *AgentSet) MatchesPath(exe string) bool { _, ok := s.paths[exe]; return ok }

// MatchesHash reports whether hexSum is a configured agent content hash.
func (s *AgentSet) MatchesHash(hexSum string) bool {
	_, ok := s.hashes[strings.ToLower(hexSum)]
	return ok
}

// defaultShells are the interactive/login-shell basenames machine mode adopts.
// The shell is the root of a human's terminal session; adopting it (plus the
// kernel ancestor walk) gates every command typed there and every script or
// binary launched from it. Scripts with a shell shebang also land here — their
// /proc/<pid>/exe resolves to the interpreter, e.g. /usr/bin/bash.
var defaultShells = map[string]struct{}{
	"bash": {}, "sh": {}, "zsh": {}, "dash": {}, "fish": {},
	"ksh": {}, "ash": {}, "tcsh": {}, "csh": {},
}

// Sweeper adopts already-running agent processes into enforcement.
type Sweeper struct {
	// Set is the agent binaries to adopt. A nil/empty set makes the agent match
	// a no-op, but machine-wide shell adoption (below) can still run.
	Set *AgentSet
	// MachineWide, when non-nil and returning true, extends adoption from named
	// agent binaries to interactive/login shells (enforcement level "machine").
	// It is a func so an admin can flip the level on the live daemon (via the
	// EnforcementLevel.Set RPC) and the next sweep observes it — a captured bool
	// would freeze at startup. nil means agents-only (the default level).
	MachineWide func() bool
	// Shells overrides the interactive-shell basenames adopted in machine mode.
	// nil uses defaultShells.
	Shells map[string]struct{}
	// Watch is the adopt primitive (Enforcer.Watch). Required.
	Watch func(pid uint32) error
	// ProcRoot is the proc filesystem root; empty means "/proc". Overridable so
	// the sweep is testable without a real /proc.
	ProcRoot string
	// Self is this process's pid, skipped so the daemon never adopts itself.
	Self int
	// Log is optional.
	Log *slog.Logger
	// HashFile hashes a file's contents; nil uses a sha256 reader. Only called
	// when the AgentSet carries content-hash specs.
	HashFile func(path string) (string, error)
	// AdoptTTYless, in machine mode, also adopts shell roots that have NO
	// controlling terminal - the cron/systemd `sh -c` and non-interactive
	// `ssh host 'cmd'` roots that plain machine mode leaves alone (the honest
	// gap). Opt-in for high-assurance boxes because it broadens what machine mode
	// holds; off preserves the terminal-sessions-only behaviour.
	AdoptTTYless bool
	// Exempt, when set and returning true for a pid, keeps that process OUT of
	// adoption no matter what - the break-glass path. The daemon marks the shells
	// it spawns for an AUTHENTICATED operator terminal (OpPtyOpen over Noise, admin
	// only) exempt, so an admin always has one un-gated management channel even when
	// everything else (including SSH sessions, held on purpose against a stolen
	// key) is adopted. A stolen SSH key cannot reach this path: it needs the
	// operator's Noise identity, not shell access.
	Exempt func(pid int) bool
	// AdoptSSHSessions, when set and returning true, LIFTS the SSH/login-channel
	// exclusion so interactive SSH and local-console sessions are adopted and held
	// by policy like any other shell - the machine plane then governs every
	// unidentified session, not only non-login shells. The posture decides the
	// disposition of an unknown call in those sessions (enforce holds it for
	// approval, guard silently denies/allows). The break-glass Exempt path is still
	// honoured, so the operator Console stays the one guaranteed un-gated way in.
	// nil/false preserves the default (SSH/console sessions run un-gated). Named
	// agents are held regardless, either way.
	AdoptSSHSessions func() bool
}

// sshAncestorBasenames name the remote/interactive login channel: a shell whose
// ancestry passes through one of these is an SSH-channel session.
var sshAncestorBasenames = map[string]struct{}{"sshd": {}, "login": {}, "dropbear": {}}

// machineWide reports whether machine-wide shell adoption is currently on.
func (s *Sweeper) machineWide() bool { return s.MachineWide != nil && s.MachineWide() }

// adoptSSHSessions reports whether the SSH/login-channel exclusion is currently
// lifted, so interactive SSH and console sessions are adopted like any other shell.
func (s *Sweeper) adoptSSHSessions() bool {
	return s.AdoptSSHSessions != nil && s.AdoptSSHSessions()
}

// isShell reports whether exe's basename is an adopted interactive shell.
func (s *Sweeper) isShell(exe string) bool {
	shells := s.Shells
	if shells == nil {
		shells = defaultShells
	}
	_, ok := shells[filepath.Base(exe)]
	return ok
}

func (s *Sweeper) procRoot() string {
	if s.ProcRoot != "" {
		return s.ProcRoot
	}
	return "/proc"
}

// adoptReason decides whether a single process should be adopted into ambient
// enforcement, and why - or "" for "leave it alone". It is the ONE place the
// adoption policy lives, split out from the /proc scan so it is unit-testable
// without a real /proc and so the real-time exec feeder (proc-connector) and the
// backstop Sweep make the IDENTICAL decision. All I/O (hashing the exe, reading
// the controlling TTY) is done by the caller and passed in, keeping this pure.
//
//	"agent"    - exe is a named agent binary (path or content-hash match)
//	"shell"    - machine mode + an interactive/login shell with a controlling TTY
//	"workload" - machine mode + AdoptTTYless: a shell root with no TTY
//	             (cron/systemd/non-interactive ssh), the on-exec-arm gap
func (s *Sweeper) adoptReason(exe string, hasTTY, machine bool, hashFn func(string) (string, error)) string {
	if s.Set != nil && !s.Set.Empty() {
		if s.Set.MatchesPath(exe) {
			return "agent"
		}
		if s.Set.HasHashes() {
			if sum, err := hashFn(exe); err == nil && s.Set.MatchesHash(sum) {
				return "agent"
			}
		}
	}
	if machine && s.isShell(exe) {
		if hasTTY {
			return "shell"
		}
		if s.AdoptTTYless {
			return "workload"
		}
	}
	return ""
}

// Sweep runs one adoption pass: for every process whose executable matches the
// AgentSet, it calls Watch(pid). Returns how many processes it adopted this pass
// (Watch is idempotent, so a process already watched still counts as a match but
// its Watch is a no-op at the kernel). A read error on the proc root (e.g. no
// /proc on a non-Linux host) is returned so the caller can decide severity.
func (s *Sweeper) Sweep() (int, error) {
	machine := s.machineWide()
	agentSet := s.Set != nil && !s.Set.Empty()
	if s.Watch == nil || (!agentSet && !machine) {
		return 0, nil
	}
	entries, err := os.ReadDir(s.procRoot())
	if err != nil {
		return 0, err
	}
	adopted := 0
	for _, e := range entries {
		pid, err := strconv.Atoi(e.Name())
		if err != nil {
			continue // not a pid dir
		}
		if s.AdoptPid(pid) {
			adopted++
		}
	}
	return adopted, nil
}

// AdoptPid evaluates ONE process and adopts it into enforcement when policy says
// so, returning whether it did. It is the shared entry point for both the backstop
// /proc sweep (called per pid dir) and the real-time exec feeder (called on each
// PROC_EVENT_EXEC), so both make the identical decision - the feeder just makes it
// milliseconds after exec instead of on the next 30s sweep. Watch is idempotent,
// so re-adopting an already-watched pid is a harmless no-op that still returns true.
func (s *Sweeper) AdoptPid(pid int) bool {
	if pid <= 0 || pid == s.Self || s.Watch == nil {
		return false
	}
	// Break-glass: never adopt an exempt process (the authenticated operator
	// terminal), so an admin keeps one un-gated management channel.
	if s.Exempt != nil && s.Exempt(pid) {
		return false
	}
	pidStr := strconv.Itoa(pid)
	exe, err := os.Readlink(filepath.Join(s.procRoot(), pidStr, "exe"))
	if err != nil || exe == "" {
		return false // process gone, kernel thread, or not readable by us
	}
	machine := s.machineWide()
	hashFn := s.HashFile
	if hashFn == nil {
		hashFn = sha256OfFile
	}
	// The controlling-TTY read only matters for the machine-mode shell branch;
	// skip the /proc/stat read otherwise.
	hasTTY := machine && s.isShell(exe) && hasControllingTTY(s.procRoot(), pidStr)
	reason := s.adoptReason(exe, hasTTY, machine, hashFn)
	if reason == "" {
		return false
	}
	// SSH is special: by default EXCLUDE the remote/interactive admin channel
	// (sshd/login descendants) from shell/workload adoption so an admin's SSH
	// session runs un-gated. When AdoptSSHSessions is on (machine scope, "gate every
	// session"), the exclusion is lifted and these sessions are adopted too - the
	// break-glass Console (Exempt, checked above) remains the guaranteed un-gated way
	// in. Named agents are always held (reason "agent"), however launched.
	if reason != "agent" && !s.adoptSSHSessions() && s.hasSSHChannelAncestor(pid) {
		return false
	}
	if err := s.Watch(uint32(pid)); err != nil {
		if s.Log != nil {
			s.Log.Warn("ambient adopt: watch failed", "pid", pid, "exe", exe, "err", err)
		}
		return false
	}
	if s.Log != nil {
		s.Log.Info("ambient adopt: watched", "pid", pid, "exe", exe, "kind", reason)
	}
	return true
}

// hasControllingTTY reports whether pid has a controlling terminal, read from
// field 7 (tty_nr) of /proc/<pid>/stat. comm (field 2) can contain spaces and
// parentheses, so we parse the fields AFTER the last ')': [state ppid pgrp
// session tty_nr ...], making tty_nr index 4. A non-zero tty_nr means the
// process is attached to a terminal — the signature of an interactive shell.
func hasControllingTTY(procRoot, pidDir string) bool {
	raw, err := os.ReadFile(filepath.Join(procRoot, pidDir, "stat"))
	if err != nil {
		return false
	}
	stat := string(raw)
	rparen := strings.LastIndexByte(stat, ')')
	if rparen < 0 || rparen+1 >= len(stat) {
		return false
	}
	fields := strings.Fields(stat[rparen+1:])
	if len(fields) < 5 {
		return false
	}
	ttyNr, err := strconv.Atoi(fields[4])
	return err == nil && ttyNr != 0
}

// hasSSHChannelAncestor reports whether pid descends from an sshd/login process -
// the remote/interactive admin channel. Bounded walk up /proc via ppid.
func (s *Sweeper) hasSSHChannelAncestor(pid int) bool {
	root := s.procRoot()
	for depth := 0; pid > 1 && depth < 24; depth++ {
		if exe, err := os.Readlink(filepath.Join(root, strconv.Itoa(pid), "exe")); err == nil {
			if _, ok := sshAncestorBasenames[filepath.Base(exe)]; ok {
				return true
			}
		}
		ppid := procParent(root, pid)
		if ppid <= 0 || ppid == pid {
			break
		}
		pid = ppid
	}
	return false
}

// procParent reads the parent pid from /proc/<pid>/stat (fields after the last
// ')': state, ppid, ...).
func procParent(root string, pid int) int {
	raw, err := os.ReadFile(filepath.Join(root, strconv.Itoa(pid), "stat"))
	if err != nil {
		return 0
	}
	str := string(raw)
	rp := strings.LastIndexByte(str, ')')
	if rp < 0 || rp+1 >= len(str) {
		return 0
	}
	f := strings.Fields(str[rp+1:])
	if len(f) < 2 {
		return 0
	}
	ppid, err := strconv.Atoi(f[1])
	if err != nil {
		return 0
	}
	return ppid
}

func sha256OfFile(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}
