//go:build linux

package loader

import "embed"

// objects holds the verifier-checked BPF ELF objects, built from bpf/*.bpf.c by
// `make bpf` (which writes them here). They are CO-RE objects: one build loads
// on any BPF-LSM kernel (6.1+) without a per-kernel recompile. They are not
// checked into git (see .gitignore); run `make bpf` before building the loader
// on Linux.
//
//go:embed objs/*.bpf.o
var objects embed.FS
