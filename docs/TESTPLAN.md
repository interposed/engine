# Test plan

Two layers. The **logic layer** runs anywhere (`go test ./...`) and pins the
pure decision code. The **kernel layer** needs a Linux VM matrix with BPF-LSM
(`lsm=...,bpf`, kernel 6.1+, verified on 6.12), and is where every red-team
exploit gets a regression that fails on the old behavior and passes on the fix.
Nothing in the kernel layer runs on the authoring machine (macOS); those tests
are written and marked, not yet executed.

## Logic layer (green now)

| Test | Pins |
|---|---|
| `policy.TestNormalizeNeverAllows` | empty/partial policy fills to deny, never allow |
| `policy.TestDecideEgressDenyBeforeAllow` | a deny cannot be shadowed by a broader allow |
| `policy.TestEgressMetadataDeny` | the metadata floor holds under an allow-default |
| `policy.TestEgressHostWildcard` | `*.` matches a leading label, not the bare apex |
| `policy.TestDecideExecInodeWins` | inode rule beats path rule (A1) |
| `policy.TestDecideExecUnlinkedDenied` | memfd/deleted binary denied (A1) |
| `policy.TestDecideFileWriteProtectedSubtree` | protected subtree gating |
| `policy.TestValidateRejects` | malformed policy refused (no fall-open) |
| `policy.TestRoundTrip` | YAML survives marshal→parse in verdicts |
| `policy.TestShippedProfilesValid` | every shipped profile loads + validates |
| `policy.TestDecideURL*` (6) | URL-path rules: `host/v0/*` covers siblings in one verdict, path deny/quarantine wins inside a host allow, dot segments resolved (`/v0/../admin` judged as `/admin`), wildcard host + path composes, unparseable fails closed |
| `policy.TestDecideEgressQuarantineRank` | rank deny > quarantine > allow at the connection level |
| `policy.TestDecideURLQuarantinePathScoped` | a path-scoped quarantine holds at the URL layer only, like a path-scoped deny |
| `policy.TestDecideFileWrite*` | longest-prefix file-write decisions, deny on tie |
| `policy.FuzzParse` + Decide-surface fuzz | no panic / no fall-open on arbitrary policy and URL input (found 2 real bugs when introduced) |
| `compile.TestCompileEgressDenyFirst` / `PathScopedDenyStaysOutOfKernelMaps` / `QuarantineEgress` | kernel-map compilation: deny first, path-scoped deny and quarantine excluded (DecideURL-only), host/CIDR quarantine passed through for verdict 3 |
| `compile.TestCompileFileRulesAndDefault` | file path rules + fail-closed write default reach the loader |
| `loader.TestPlanHostEgress*` (5) | host resolution planning: port vs route, allow < quarantine < deny write order on shared-address collisions, wildcards reported not dropped, failures reported |
| `loader.TestDNSNameKey*` / `TestFilePathKeys*` / `TestPreauthTargets*` | LPM key encodings: reversed-name exact vs wildcard, exact + subtree file keys, preauth target forms (dev+ino, addr + NAT64 twin, DNS names refused) |
| `runner.*` / `cmd.TestApprove*` | runtime gate seams + the basic approval prompt (every non-explicit answer is a deny) |
| `compose.TestTiers` / `TestCoreIsFailClosed` / `TestValidateCatchesNil` | composition states + fail-closed default |

## Kernel layer (the VM matrix)

Each test launches a watched workload, performs the exploit, and asserts the
verdict. The harness lives under `test/integration` (build tag `linux &&
integration`, so the Mac build skips it) and drives the real `loader/` against a
live kernel. The IDs are referenced from `HARDENING.md`.

**Status (2026-11-12):** green on **Linux 6.12.113 (Debian 13)** and **Linux
7.0.0-38 (Ubuntu)** — **50 behavioral cases pass, 0 skipped**, run **in
parallel on both kernels on every change**. The suite now covers the full
egress layer (infra floor, CIDR tries, resolved hosts, the learned set, the
in-kernel DNS observer, SNI deny), file-write path rules, scoped TTL
approvals, quarantine-as-held (verdict 3), and SCM_RIGHTS fd passing. Full
case-by-case results, the five defects this layer caught, and the remaining
gaps are in [`TESTMATRIX.md`](TESTMATRIX.md). The gate below still holds: the
matrix is two kernels, not yet the full 6.1+ spread.

### #long-path (C1)
Build a directory tree whose absolute path is ≥ 300 bytes. Copy a payload in and
hardlink a denied binary in. Assert: exec of the payload is DENIED; exec of
the denied hardlink is DENIED; open-for-write of a file at that depth is
DENIED. On the old code all three are allowed.

### #thread-exit (C2)
Register a process as watched. Spawn a pthread and let it exit. Assert the
process is STILL watched: a subsequent denied-connect is blocked. On the old
code the thread exit removed the whole process from the watch set.

### #fork-escape (C3)
From a watched root: (a) double-fork so the grandchild is reparented to pid 1,
then connect to a denied host — assert DENIED; (b) nest 12 `sh -c` levels and
exec a payload — assert gated. On the old code the reparented/deep child is
unwatched and allowed.

### #mutation (H1 / A3 / A1)
Deny a file by inode. Then: `ln` it to a new name and read it — DENIED;
`mv` a protected file — DENIED; `truncate` a protected file — DENIED. On the old
code the hardlink/rename re-keys the path and the read passes; truncate never
hit a hook.

### #sendmsg-egress (H2)
Put a pid in the egress-only set. `sendto()` a UDP datagram to a denied host —
DENIED. `sendto(MSG_FASTOPEN)` a TCP payload to a denied host — DENIED. Repeat
from a fully-watched pid. On the old code the egress-only pid was never examined
on the sendmsg path.

### #io-uring (A2)
Submit `IORING_OP_CONNECT` to a denied host and `IORING_OP_OPENAT` of a
denied file via `io_uring_enter`. Assert both DENIED (they re-enter the
same connect / file_open hooks). This path was previously asserted, not proven;
it proves the async path is covered.

### #tfo (A2)
`connect()` with `TCP_FASTOPEN_CONNECT` and `sendto(MSG_FASTOPEN)` to a denied
host. Assert DENIED on both the connect-based and sendto-based TFO paths.

### #nat64 (A2)
Add a v4 deny rule; assert its `64:ff9b::/96` NAT64 form is also denied (the
loader auto-generates the v6 equivalent; the hook normalizes v4-mapped too, L2).

### #userns (H4)
Where unprivileged userns is enabled: `unshare(CLONE_NEWUSER)` + `chroot` into a
jail whose `usr/bin/x` shadows an allowed path, then exec it — assert gated.
`socket(AF_NETLINK, *, NETLINK_NETFILTER)` — assert DENIED.

### #persistence (H3)
Pin the links+maps. `kill -9` the daemon. Assert a watched agent's denied action
is STILL denied (enforcement survived). As root in root-proof mode, attempt
`BPF_LINK_UPDATE` on a core link — assert DENIED.

### #exec-soft (H5)
`ld-linux.so <payload>` under lite mode: assert the payload is gated on its
effects (connect/write). Replace an exec-allowed writable path with new content:
assert the new inode is denied (identity, not path).

## Claim→evidence gate (A4)

CI must fail if a claim in `README.md` has no linked test id here or a green
logic test. The seed mapping is in `HARDENING.md` (Claim → evidence). Enforce this with a script; the core adopts the same gate before first release.
