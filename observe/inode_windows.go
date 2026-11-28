//go:build windows

package observe

// dirInode has no meaning on Windows: there are no cgroups to map. The package
// still compiles there because consoles that only read records import it.
func dirInode(string) (uint64, bool) { return 0, false }
