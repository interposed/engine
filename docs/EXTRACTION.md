# Extraction boundary

What opens in this repo, what stays in the private platform, and how the private
daemon consumes the core as a dependency without giving away what it sells.

## The split

| Component | Where it lives | Note |
|---|---|---|
| Enforcer (BPF-LSM programs, loader, policy compile) | **core (open)** | the floor |
| Policy model + decision logic | **core (open)** | YAML; pure Go |
| The four seam interfaces | **core (open)** | the contract |
| Default seam impls (file policy, OCSF sink, anon identity, fail-closed gate) | **core (open)** | runs standalone |
| `IdentityResolver` reference (aauth-go) | **open, separate module** | aauth-go is already open |
| `ApprovalGate` reference (human gate) | **open, separate module** | carve the interface + a reference |
| Agent memory / continuity | **later, optional** | the optional memory seam |
| Org, signed grants, entitlement | **private** | plugs a signed-roster `PolicySource` |
| Fleet console, approvals inbox, enrollment | **private** | the product |
| Vault, hosted plane, sandbox + microVM tiers | **private** | the product |

The rule: the core is the *mechanism*; the platform is the *policy source,
identity authority, approval authority, and audit destination*, plus everything
above the daemon. An enforcer opened on its own has nothing above it to protect;
our advantage is that we can open the floor and keep the platform, because the
platform plugs into the same seams the open defaults do.

## How the private daemon consumes core (Workstream B4)

1. The daemon imports `github.com/interposed/engine` and its seam types.
2. It provides platform implementations of the four seams:
   - `PolicySource` → the signed-roster source with revocation-aware reads
     (`ActiveRules(now)`), closing the stack's P2 finding at the boundary.
   - `AuditSink` → the hash-chained, Ed25519-signed SIEM stream.
   - `IdentityResolver` → the org resolver over aauth-go + the roster.
   - `ApprovalGate` → the fleet approval ceremony (hardware key).
3. It composes with `compose.Core(...)` (optionally `.WithMemory(...)`) and runs the enforcer.
4. The core stays honest because the product runs on it, not beside it.

## Sequencing (from the plan, adjusted for "work only in core")

- **Done tonight in core:** the seams, the composition tiers, the policy model,
  the hardened BPF reference (A1 inode identity + A3 mutation hooks + the three
  critical fixes), the test plan, the hardening ledger.
- **Needs a Linux box next:** compile + verifier + the kernel regression tests
  (TESTPLAN.md). Until those are green, no public tag.
- **Then:** wire aauth-go as the `IdentityResolver` reference and the human gate
  as the `ApprovalGate` reference (separate modules).
- **Then:** repoint the private daemon at the core (B4). This is the only step
  that touches the private repos, and it is deliberately last.

Nothing in this repo touches the interpose daemon, the operator, or aauth-go.
