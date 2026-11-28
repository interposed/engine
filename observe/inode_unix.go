//go:build !windows

package observe

import "syscall"

// dirInode returns a directory's inode number, which is the cgroup id the
// kernel reports for a unit.
func dirInode(path string) (uint64, bool) {
	var st syscall.Stat_t
	if err := syscall.Stat(path, &st); err != nil {
		return 0, false
	}
	return uint64(st.Ino), true
}
