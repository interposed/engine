//go:build !linux

package compile

// kernelDev is an identity on non-Linux: there is no kernel s_dev to match
// (the BPF enforcer is Linux-only), and StatResolver's identity is used off
// Linux only by the unit tests. Keeping the signature lets compile.go stay
// platform-independent.
func kernelDev(stDev uint64) uint64 { return stDev }

// btrfsResolvable: no kernel identity to disagree with off Linux.
func btrfsResolvable(string) bool { return true }
