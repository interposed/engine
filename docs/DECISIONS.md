# Decisions and open questions

Design decisions taken while scaffolding the core, and the ones that need owner
sign-off before the first public tag. Nothing here is irreversible; it is all
local.

## Taken

- **Config format: YAML.** The stack already uses YAML (10 files, 0 TOML); the
  peer uses TOML. Kept YAML for consistency with the daemon the core is extracted
  from.
- **The `Enforcer` contract is the stable subset.** Product-specific methods on
  the daemon's interface (per-handle agent egress, loopback-shim trust) are left
  out of the open core; they are a platform extension. The core exposes
  lifecycle, watch, posture, pre-auth, and quarantine.
- **Identity is a first-class seam, resolved to a `Principal`.** Driven by the
  aauth-usage finding: today the kernel path never consults aauth. The core makes
  `IdentityResolver` the join point so aauth-go becomes the real identity, with
  `Verified` set only on a checked signature.
- **Composition ladder: core / duo / trio / quattro.** Duo is enforcer +
  identity (not enforcer + gate), because consent needs identity.
- **Fail-closed defaults everywhere**, including the standalone `core` tier,
  whose `ApprovalGate` is `AutoDeny` (no human present → deny the "ask").
- **Inode identity (A1) is the match key**, path is a label; unlinked/memfd
  binaries are denied for a watched process.

## Needs owner sign-off

- **License split.** Proposed: BPF objects **GPL-2.0** (forced — BPF-LSM and the
  helpers used are GPL-only; `SEC("license")="GPL"`), Go userspace **Apache-2.0**
  (permissive, so the private daemon can link it without copyleft reaching the
  platform). The peer uses GPL-2.0 OR MIT. Decision needed before a `LICENSE`
  file is finalized. (No `LICENSE` file is committed yet, on purpose.)
- **Repo name.** Working name is `core` (remote `interposed/core`). The plan doc
  used `interpose-core`. Pick one before anything is public.
- **Public-readiness gate.** The red-team verdict is "do not open-source as is":
  C1/C2/C3 must be fixed **with passing kernel regression tests** first. The
  fixes are drafted in `bpf/`; they are not verified. Confirm the gate: no public
  tag until TESTPLAN's kernel layer is green on the VM matrix.
- **CFP coupling.** If the eBPF Summit talk is submitted (CFP 24 Nov), the core
  must be public by 13 Jan (recordings due). That is the real deadline for the
  compile + verify + test pass above.

## Explicitly out of scope tonight (constraints honored)

- No change to the interpose daemon or the operator.
- No change to aauth-go.
- human-gate work, if any, stays local.
- Nothing pushed. All commits are local to this repo.
