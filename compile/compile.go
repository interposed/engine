//go:build unix

// Package compile turns a policy.Policy into the concrete entries the kernel
// backend programs into its BPF maps: inode-keyed exec/deny verdict, and the
// structured egress rules the loader resolves. It is the bridge between the
// portable policy model and the maps in bpf/common.bpf.h.
//
// Path-to-inode resolution (A1) is a filesystem stat and works on any unix,
// including the darwin dev machine, so this bridge is unit-tested without a
// kernel. Egress host and CIDR rules are NOT resolved here: a host needs DNS and
// a CIDR needs an LPM trie, both of which belong at load/runtime, so they pass
// through as structured rules for the loader.
package compile

import (
	"errors"
	"fmt"
	"os"
	"sync/atomic"
	"syscall"

	"github.com/interposed/engine/enforcer"
	"github.com/interposed/engine/policy"
)

// Verdict bits mirror enum id_verdict in bpf/common.bpf.h.
const (
	AllowExec   uint32 = 1 << 0
	AllowOpen   uint32 = 1 << 1
	Denied      uint32 = 1 << 2
	WriteDenied uint32 = 1 << 3
	ReadDenied  uint32 = 1 << 4
)

// MapEntries is the compiled, loadable form of a policy.
type MapEntries struct {
	// Verdicts is the verdict_by_id map: inode identity -> verdict bitmask.
	Verdicts map[enforcer.FileID]uint32
	// EgressRules are the host/CIDR/port rules for the loader to resolve and
	// program (DNS for hosts, an LPM trie for CIDRs). Order is preserved;
	// denies are first so the loader can keep deny-before-allow.
	EgressRules []policy.EgressRule
	// DefaultEgress is 1 (allow) or 2 (deny), matching default_egress[0].
	DefaultEgress uint8
	// FileRules are the path subtree rules for the loader's file_paths LPM
	// (allow = writable subtree, deny/quarantine = protected; longest prefix
	// wins in kernel).
	FileRules []policy.FileRule
	// DefaultFileWrite is 1 (allow) or 2 (deny) for watched writes on paths
	// no rule covers, matching file_write_default[0].
	DefaultFileWrite uint8
	// Observe is true when posture is OBSERVE.
	Observe bool
	// UnenforcedEgress lists path-scoped deny/quarantine rules that only a
	// URL-decision surface (policy.DecideURL) can enforce, never the kernel.
	// A runtime with no such surface wired should warn that they are inert.
	UnenforcedEgress []policy.EgressRule
	// Unresolved lists exec rule paths that could not be stat'd (missing file).
	// They are reported, not silently dropped, so a typo in a profile is loud.
	Unresolved []string
}

// Resolver maps a path to its filesystem identity. StatResolver is the default.
type Resolver func(path string) (enforcer.FileID, error)

// StatResolver reads (dev, ino) for a path. A path with no stable identity (it
// does not exist, or has nlink 0) returns a zero FileID and no error, so the
// caller can decide (exec of such a path is denied per A1).
func StatResolver(path string) (enforcer.FileID, error) {
	if !btrfsResolvable(path) {
		return enforcer.FileID{}, fmt.Errorf("%w: %s", ErrBtrfsIdentity, path)
	}
	var st syscall.Stat_t
	if err := syscall.Stat(path, &st); err != nil {
		if os.IsNotExist(err) {
			return enforcer.FileID{}, nil
		}
		return enforcer.FileID{}, err
	}
	if st.Nlink == 0 {
		return enforcer.FileID{}, nil
	}
	// st.Dev from stat(2) is in new_encode_dev form; the BPF programs key on the
	// raw kernel dev_t read from inode->i_sb->s_dev (MKDEV form). Convert, or the
	// inode allow/deny keys never match. See kernelDev.
	return enforcer.FileID{Dev: kernelDev(uint64(st.Dev)), Ino: uint64(st.Ino)}, nil
}

// ErrBtrfsIdentity is returned for a file on btrfs when the engine cannot key
// btrfs files the way stat(2) identifies them: btrfs's types could not be
// relocated when the engine loaded (its module was not loaded). Each btrfs
// subvolume has its own inode-number space, so keying such a file on the
// filesystem's device would match the wrong file or none.
var ErrBtrfsIdentity = errors.New("compile: btrfs identity unavailable (load the btrfs module before the engine)")

var btrfsOK atomic.Bool

// SetBtrfsIdentity tells the resolver whether the loaded engine computes
// per-subvolume identity for btrfs files. The loader calls it at load.
func SetBtrfsIdentity(on bool) { btrfsOK.Store(on) }

// Compile resolves a policy into map entries using resolve (StatResolver when
// nil). Exec rules with a path are resolved to an inode allow entry; exec rules
// that already carry an inode are used directly. Allow -> AllowExec; Deny on a
// path is recorded as Denied of that inode (deny-by-identity); Quarantine is
// left to the runtime gate (held pending approval, fail-closed) and produces no
// static entry.
func Compile(p *policy.Policy, resolve Resolver) (*MapEntries, error) {
	if p == nil {
		return nil, fmt.Errorf("compile: nil policy")
	}
	if resolve == nil {
		resolve = StatResolver
	}
	me := &MapEntries{Verdicts: map[enforcer.FileID]uint32{}}
	me.Observe = p.Posture == policy.Observe
	if p.Defaults.Egress == policy.Allow {
		me.DefaultEgress = 1
	} else {
		me.DefaultEgress = 2
	}
	if p.Defaults.FileWrite == policy.Allow {
		me.DefaultFileWrite = 1
	} else {
		me.DefaultFileWrite = 2
	}
	// File rules pass through for the loader's path LPM; a quarantine subtree
	// compiles as protected (deny in kernel, held fail-closed - the emitted
	// event is what an approval plane acts on). Under GUARD posture the
	// quarantine is hardened to a written deny first: guard promises no held
	// state and no approval path, so nothing it programs may be openable by a
	// preauth grant (run-5 finding: guard-quarantine-compiles-to-grant-
	// openable-kernel-hold).
	for _, r := range p.File {
		r.Action = p.Effective(r.Action)
		me.FileRules = append(me.FileRules, r)
	}
	// A concrete protected FILE is also sealed by inode (ID_WRITE_DENIED), so
	// its write-protection follows the inode and cannot be shed by a hardlink
	// into an allowed subtree or by renaming an allowed ancestor. Only a rule
	// whose path is an existing regular file is sealed; a directory/subtree
	// rule stays path-keyed (sealing a directory inode would over-protect it).
	for _, r := range p.File {
		// Write-protection applies to deny/quarantine; read-confidentiality
		// applies whenever the rule is marked confidential, independent of its
		// Action (a file may be readable-denied without being write-denied).
		if r.Action == policy.Allow && !r.Confidential {
			continue
		}
		fi, err := os.Lstat(r.Path)
		if err != nil || !fi.Mode().IsRegular() {
			continue // not a concrete regular file (dir, subtree, symlink, absent)
		}
		id, err := resolve(r.Path)
		if err != nil || id.Zero() {
			continue
		}
		if r.Action != policy.Allow {
			me.Verdicts[id] |= WriteDenied
		}
		if r.Confidential {
			me.Verdicts[id] |= ReadDenied
		}
	}

	for _, r := range p.Exec {
		var id enforcer.FileID
		switch {
		case r.Dev != 0 || r.Ino != 0:
			id = enforcer.FileID{Dev: r.Dev, Ino: r.Ino}
		case r.Path != "":
			got, err := resolve(r.Path)
			if err != nil {
				return nil, fmt.Errorf("compile: stat %s: %w", r.Path, err)
			}
			if got.Zero() {
				me.Unresolved = append(me.Unresolved, r.Path)
				continue
			}
			id = got
		default:
			continue
		}
		switch p.Effective(r.Action) { // guard: quarantine is a written deny
		case policy.Allow:
			me.Verdicts[id] |= AllowExec
		case policy.Deny:
			me.Verdicts[id] |= Denied
		}
	}

	// Egress: denies first, then the rest (the loader re-orders writes by rank
	// anyway: allow < quarantine < deny, so a key collision lands the
	// strongest verdict). A quarantine rule compiles to kernel verdict 3:
	// held - denied, event emitted, openable only by a scoped preauth grant.
	// A path-scoped deny or quarantine stays out of the kernel maps: the
	// kernel sees only the connection, so programming it would close (or
	// hold) the whole host and with it the sibling paths an allow may cover.
	// Both are enforced where paths are visible (policy.DecideURL). A
	// path-scoped allow IS programmed - as the host allow it implies, since
	// its paths are unreachable otherwise.
	for _, r := range p.Egress {
		r.Action = p.Effective(r.Action) // guard: quarantine is a written deny
		if r.Action == policy.Deny && r.Path == "" {
			me.EgressRules = append(me.EgressRules, r)
		}
	}
	for _, r := range p.Egress {
		r.Action = p.Effective(r.Action) // guard: quarantine is a written deny
		// A path-scoped deny or quarantine is enforced only by policy.DecideURL,
		// which a broker/approval surface consults - the kernel never sees it.
		// Report it instead of silently dropping it, so a runtime with no URL
		// gate wired can warn the operator that the rule is inert (the host
		// stays open), mirroring how an unresolved exec rule is reported.
		if (r.Action == policy.Deny || r.Action == policy.Quarantine) && r.Path != "" {
			me.UnenforcedEgress = append(me.UnenforcedEgress, r)
			continue
		}
		if r.Action == policy.Deny {
			continue
		}
		me.EgressRules = append(me.EgressRules, r)
	}
	return me, nil
}
