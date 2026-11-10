// Package integration holds the kernel-layer regression tests described in
// ../../docs/TESTPLAN.md. Every file here carries the build tag `integration`
// (and most also `linux`), so the default `go test ./...` on any machine skips
// them; they run only under `go test -tags 'linux integration' ./test/...` on a
// VM in the kernel matrix with BPF-LSM enabled and the enforcer loaded.
//
// These are the "tests we missed" (Workstream A2) plus the regressions for the
// red-team findings (C1-C3, H1-H5). Each is written to FAIL on the pre-fix
// behavior and PASS on the fix, so a green run is evidence, not decoration.
package integration
