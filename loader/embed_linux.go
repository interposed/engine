//go:build linux

package loader

import "embed"

// objects holds the verifier-checked BPF ELF objects, built from bpf/*.bpf.c by
// `make bpf` (which writes them here). They are CO-RE objects: one build loads
// on any BPF-LSM kernel (6.1+) without a per-kernel recompile. They are not
// checked into git (see .gitignore).
//
// The directory is embedded whole, with a tracked .keep, so the package still
// compiles on a fresh clone where no object has been built. A binary built that
// way holds no kernel program: New reports the missing object and names the fix
// (run `make bpf`), and Parity reports ErrObjectsMissing.
//
//go:embed all:objs
var objects embed.FS
