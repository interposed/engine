# Hardening

What the kernel tests prove, which early defects are closed, and where the
limits are. The threat model and what the engine does not defend are in
[SECURITY.md](SECURITY.md); the per-kernel results are in
[TESTMATRIX.md](TESTMATRIX.md).

An item counts as closed only when a behavioural test passes on a live kernel.
A program that compiles and passes the verifier is necessary, not sufficient.

## Claim and evidence

| Claim | Test that proves it |
|---|---|
| Exec decides on inode identity and denies unlinked binaries | `policy.TestDecideExecInodeWins`, `TestDecideExecUnlinkedDenied`, and the long-path kernel case |
| Egress denies before it allows; the metadata floor holds | `policy.TestDecideEgressDenyBeforeAllow`, `TestEgressMetadataDeny`, and the sendmsg kernel case |
| The default is fail-closed | `policy.TestNormalizeNeverAllows`, `compose.TestCoreIsFailClosed` |
| A deny survives rename, hardlink and truncate | `DeniedInodeMutationBlocked/{hardlink,rename,truncate}` (kernel, 6.12 and 7.0) |
| A watch survives thread exit and double-fork | `ThreadExitKeepsWatch`, `DoubleForkStaysWatched` (kernel, 6.12 and 7.0) |
| An egress-only process is gated on sendmsg; v4-mapped and NAT64 forms are denied | `EgressOnlyGated`, `V4MappedNormalized`, `NAT64FormDenied` (kernel) |
| The shipped profiles are valid | `policy.TestShippedProfilesValid` |

## Closed defects

The enforcer was extracted from an earlier daemon. An adversarial review of that
source found the defects below. Each was fixed here and is pinned by a kernel
regression test that reproduces the original behaviour and asserts it is gone.
The IDs are the ones `bpf/README.md` and `TESTPLAN.md` refer to.

| ID | Defect | Now |
|---|---|---|
| C1 | A path too long to resolve was treated as allowed | An unresolvable path is a hard deny, on exec and on a watched write (`TestLongPathEnforced`) |
| C2 | Any thread exiting removed the whole process from the watch | Only the thread-group leader's exit does |
| C3 | Watch membership was a bounded walk up the parents, so a double-fork or deep nesting escaped it | Membership is copied to the child at fork and survives reparenting |
| H1 | Only `open` was hooked, so a rename or hardlink gave a denied file a new name | The mutation hooks are in place and identity is `(device, inode)`; the io_uring paths are covered |
| H2 | `sendmsg` skipped egress-only processes and the address floor | `connect` and `sendmsg` share one decision |
| H4 (network side) | Netlink was open to families that have been used for privilege escalation | Restricted to the routing and uevent protocols; raw IP sockets stay denied |
| L2 | A v4-mapped IPv6 address slipped past the metadata floor | Normalised before matching |

## Limits

These are properties to design around, stated at the level you need to make that
decision. See [SECURITY.md](SECURITY.md) for the full threat model.

- **Exec allow is not a boundary on its own.** A program that is allowed to run
  can run code it is handed: an allowed interpreter runs scripts. Enforcement
  rests on effects, the files a process may change and the destinations it may
  reach, not on which binary started.
- **TLS server-name matching is best-effort.** The name is a field the client
  asserts. Rules on addresses are the floor; name rules narrow further for an
  honest client.
- **A hostile root on the host is out of scope.** Root can unload kernel
  programs. The engine raises the cost and protects itself from the processes it
  watches, and does not claim more.
- **Enforcement follows the loader.** Run it under a supervisor that restarts
  it, and treat a stopped loader as an unenforced machine.
- **Kernel coverage.** The behavioural suite passes on 6.12, 7.0 and 7.1. The
  6.1 and 6.6 LTS kernels are not in the matrix yet.

## Reporting a problem

See the Reporting section of [SECURITY.md](SECURITY.md).
