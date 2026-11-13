# Policy signing

Signing gives a policy **provenance**: a detached ed25519 signature over the
exact policy file bytes proves the policy came from the holder of the signing
key, unaltered. Any change to the file invalidates the signature.

> **Provenance is not tamper-resistance.** The signature is verified in
> userspace, which a hostile root controls. A root who owns the machine can
> ignore a signed policy entirely: run a patched loader that skips the check,
> edit the kernel maps directly, reboot without `lsm=...,bpf`, or simply not
> enforce. Signing stops policy *forgery and alteration*; it does not stop a
> *bypass*. What makes a signature bite is anchoring it where root cannot
> sidestep it - a locked/attested boot, runtime map-write protection, or an
> access floor that cuts off a machine which cannot attest it is running the
> signed policy. Those are platform concerns. The core carries the provenance
> primitive and states this limit plainly.

## What it is good for

- Confirming a policy on a machine is the one your authority published, byte for
  byte, before you trust it.
- A release/CI gate: sign the policy at publish time, verify it on the box.
- The foundation the platform builds on. When the platform lands map-write
  protection, root-proof-by-default, and attestation, the *same* signed policy
  becomes actually enforced - you harden the anchor underneath the signature,
  you never re-do the signing.

## Commands

All of these need no privilege and run on any OS (they are in the `policy`
inspection family).

```
# Generate an ed25519 key pair: k.key (private, 0600) and k.pub (public).
interposed policy keygen --out k

# Sign a policy. The policy must parse first, so an invalid one is never signed.
# Writes <policy>.sig by default.
interposed policy sign --key k.key policy.yaml

# Verify a policy's signature. Prints VERIFIED (exit 0) or FAILED (exit 1).
interposed policy verify --pubkey k.pub policy.yaml
```

Enforce only a verified policy:

```
interposed run --policy-key k.pub policy.yaml -- <command>
```

With `--policy-key`, `run` reads `<policy>.sig`, verifies it against the public
key, and **refuses to start** if the signature is missing, wrong, or the policy
was altered after signing. Without `--policy-key`, the policy is a trusted local
file (the open-core default).

## Format

- **Keys** are standard PEM: PKCS#8 for the private key, PKIX for the public key,
  so they interoperate with `openssl` and other tooling.
- **The signature** is a detached PEM block (`INTERPOSED POLICY SIGNATURE`) over
  the exact policy file bytes. Detached (rather than an inline `signature:` field)
  keeps the policy YAML unchanged and still strict-decoded, and means reformatting
  the file invalidates the signature - which is the point.
- **`--method`** on `sign` is the extension point: `ed25519` in the open core; a
  hardware-key / PIN ceremony (binding *who may author a policy* to a human
  presence) rides the same command shape in the platform.

## The signing key, and a PIN

`policy keygen` produces a software key. Keeping that key off disk and behind a
human presence - a hardware token plus a PIN, so no new signed policy can be
minted without the token and the PIN - is the natural next step, and it binds
*authorship*. Note what that does and does not buy: it protects *who can define
a policy*, not *whether a machine honors it*. The second half is the platform's
job (see the limitation above).
