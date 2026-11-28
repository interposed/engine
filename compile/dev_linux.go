//go:build linux

package compile

import "syscall"

// kernelDev converts a userspace st_dev (the new_encode_dev form that stat(2)
// returns) into the raw kernel dev_t that the BPF programs read from
// inode->i_sb->s_dev (the MKDEV form, minor in the low 20 bits). The two
// encodings differ, so without this conversion every inode-keyed exec/file
// decision silently fails to match - a bug the verifier cannot see and the
// kernel-layer tests do. This mirrors the kernel's new_decode_dev + MKDEV.
func kernelDev(stDev uint64) uint64 {
	major := (stDev & 0x00000000000fff00) >> 8
	major |= (stDev & 0xfffff00000000000) >> 32
	minor := stDev & 0x00000000000000ff
	minor |= (stDev & 0x00000ffffff00000) >> 12
	return (major << 20) | minor
}

// btrfsMagic is BTRFS_SUPER_MAGIC (statfs f_type).
const btrfsMagic = 0x9123683E

// btrfsResolvable reports whether path may be given an inode identity here.
// On btrfs it may only when the engine computes btrfs identity in-kernel the
// way stat(2) reports it (SetBtrfsIdentity); otherwise the identity this
// resolver would return is not the one the kernel uses.
func btrfsResolvable(path string) bool {
	if btrfsOK.Load() {
		return true
	}
	var st syscall.Statfs_t
	if err := syscall.Statfs(path, &st); err != nil {
		return true // stat itself will report the problem
	}
	return uint32(st.Type) != btrfsMagic
}
