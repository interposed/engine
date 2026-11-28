package observe

import (
	"os"
	"path/filepath"
	"strings"
	"syscall"
)

// A workload's identity is its cgroup. On a systemd host every service runs in
// /sys/fs/cgroup/<slice>/<unit>, two levels below the root; the kernel sensors
// report that level-2 cgroup's id (the directory inode) on every event. Units
// maps those ids to names, and picks which of them the learn plane records.

// DefaultCgroupRoot is where cgroup v2 is mounted.
const DefaultCgroupRoot = "/sys/fs/cgroup"

// learnSlices are the slices whose units are workloads worth learning from:
// system services and containers/VMs. user.slice is deliberately absent - a
// person's login session is not a workload, and an admin's shell would only be
// noise in a profile.
var learnSlices = map[string]bool{"system.slice": true, "machine.slice": true}

// neverLearn are units that are never recorded even inside a learn slice: the
// remote-login daemons (their children are login sessions, not a workload).
var neverLearn = map[string]bool{"ssh.service": true, "sshd.service": true, "dropbear.service": true}

// Unit is one level-2 cgroup.
type Unit struct {
	ID    uint64 // cgroup id: the directory's inode
	Slice string // "system.slice"
	Name  string // "payments-api.service"
}

// ScanUnits lists every level-2 cgroup under root. It reports whether cgroup v2
// is present at all; without it there is no unit identity and no learn plane.
func ScanUnits(root string) (units []Unit, v2 bool) {
	if root == "" {
		root = DefaultCgroupRoot
	}
	if _, err := os.Stat(filepath.Join(root, "cgroup.controllers")); err != nil {
		return nil, false
	}
	slices, err := os.ReadDir(root)
	if err != nil {
		return nil, true
	}
	for _, s := range slices {
		if !s.IsDir() {
			continue
		}
		ents, err := os.ReadDir(filepath.Join(root, s.Name()))
		if err != nil {
			continue
		}
		for _, e := range ents {
			if !e.IsDir() {
				continue
			}
			var st syscall.Stat_t
			if err := syscall.Stat(filepath.Join(root, s.Name(), e.Name()), &st); err != nil {
				continue
			}
			units = append(units, Unit{ID: uint64(st.Ino), Slice: s.Name(), Name: e.Name()})
		}
	}
	return units, true
}

// Learnable reports whether a unit is a workload the learn plane records:
// a service or scope in a learn slice, not on the never-learn list, and not one
// of the excluded names (the daemon's own unit).
func (u Unit) Learnable(exclude map[string]bool) bool {
	if !learnSlices[u.Slice] {
		return false
	}
	if !strings.HasSuffix(u.Name, ".service") && !strings.HasSuffix(u.Name, ".scope") {
		return false
	}
	if neverLearn[u.Name] || exclude[u.Name] {
		return false
	}
	// Socket-activated login daemons run as template instances
	// ("sshd@12-10.0.0.1:22-10.0.0.9:5122.service").
	for _, p := range []string{"sshd@", "ssh@", "dropbear@"} {
		if strings.HasPrefix(u.Name, p) {
			return false
		}
	}
	return true
}

// IsSessionUnit reports whether name is a per-user login slice
// ("user-1000.slice"): the level-2 cgroup that holds a person's SSH and
// console sessions. Its activity is an admin at work, not a workload.
func IsSessionUnit(name string) bool {
	if !strings.HasPrefix(name, "user-") || !strings.HasSuffix(name, ".slice") {
		return false
	}
	uid := name[len("user-") : len(name)-len(".slice")]
	if uid == "" {
		return false
	}
	for _, c := range uid {
		if c < '0' || c > '9' {
			return false
		}
	}
	return true
}

// Session reports whether the unit is a login slice under user.slice.
func (u Unit) Session() bool { return u.Slice == "user.slice" && IsSessionUnit(u.Name) }

// UnitIndex resolves a cgroup id to a unit name.
type UnitIndex map[uint64]string

// IndexUnits builds the id -> name index and the list of learnable ids.
// Login sessions are left out; see IndexUnitsWithSessions.
func IndexUnits(units []Unit, exclude map[string]bool) (UnitIndex, []uint64) {
	return indexUnits(units, exclude, false)
}

// IndexUnitsWithSessions is IndexUnits plus the login slices, for a caller
// that wants to SEE what people do in their sessions (an install, a build).
// The synthesizer never proposes a rule from a session; it holds them back.
func IndexUnitsWithSessions(units []Unit, exclude map[string]bool) (UnitIndex, []uint64) {
	return indexUnits(units, exclude, true)
}

func indexUnits(units []Unit, exclude map[string]bool, sessions bool) (UnitIndex, []uint64) {
	idx := make(UnitIndex, len(units))
	var learn []uint64
	for _, u := range units {
		idx[u.ID] = u.Name
		if u.Learnable(exclude) || (sessions && u.Session() && !exclude[u.Name]) {
			learn = append(learn, u.ID)
		}
	}
	return idx, learn
}
