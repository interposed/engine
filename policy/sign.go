package policy

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
)

// Signing gives a policy PROVENANCE: a detached ed25519 signature over the exact
// policy file bytes proves the policy came from the holder of the signing key,
// unaltered. Any change to the bytes invalidates the signature.
//
// Provenance is NOT tamper-resistance. Verification runs in userspace, so a
// hostile root can ignore a signed policy entirely: run a patched loader that
// skips the check, edit the kernel maps directly, or simply not enforce. What
// makes a signature bite is anchoring it where root cannot bypass it - a
// locked/attested boot, or an access floor that cuts off a machine which cannot
// attest it is running the signed policy. Those are platform concerns. The core
// carries the provenance primitive and states this limit plainly.
//
// Keys are standard PEM (PKCS#8 private, PKIX public), so they interoperate with
// openssl and other tooling. The signature is a self-describing PEM block.

const (
	pemPrivate   = "PRIVATE KEY"
	pemPublic    = "PUBLIC KEY"
	pemSignature = "INTERPOSED POLICY SIGNATURE"
)

// GenerateKey returns a fresh ed25519 key pair as PEM (PKCS#8 private, PKIX
// public). The private PEM signs policies; the public PEM is distributed to the
// machines that must verify them.
func GenerateKey() (privPEM, pubPEM []byte, err error) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, nil, fmt.Errorf("policy: generate key: %w", err)
	}
	privDER, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		return nil, nil, fmt.Errorf("policy: marshal private key: %w", err)
	}
	pubDER, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		return nil, nil, fmt.Errorf("policy: marshal public key: %w", err)
	}
	privPEM = pem.EncodeToMemory(&pem.Block{Type: pemPrivate, Bytes: privDER})
	pubPEM = pem.EncodeToMemory(&pem.Block{Type: pemPublic, Bytes: pubDER})
	return privPEM, pubPEM, nil
}

// Sign returns a detached PEM signature over data, using a PEM PKCS#8 ed25519
// private key.
func Sign(data, privPEM []byte) ([]byte, error) {
	priv, err := parsePrivateKey(privPEM)
	if err != nil {
		return nil, err
	}
	sig := ed25519.Sign(priv, data)
	return pem.EncodeToMemory(&pem.Block{Type: pemSignature, Bytes: sig}), nil
}

// Verify checks a detached PEM signature over data against a PEM PKIX ed25519
// public key. It returns nil only when the signature is valid for exactly these
// bytes and this key; any other outcome (bad key, bad signature block, altered
// data) is an error. A caller must treat a non-nil error as "do not trust this
// policy" and refuse to load it.
func Verify(data, sigPEM, pubPEM []byte) error {
	pub, err := parsePublicKey(pubPEM)
	if err != nil {
		return err
	}
	block, _ := pem.Decode(sigPEM)
	if block == nil || block.Type != pemSignature {
		return errors.New("policy: signature is not a valid INTERPOSED POLICY SIGNATURE PEM block")
	}
	if len(block.Bytes) != ed25519.SignatureSize {
		return fmt.Errorf("policy: signature is %d bytes, want %d", len(block.Bytes), ed25519.SignatureSize)
	}
	if !ed25519.Verify(pub, data, block.Bytes) {
		return errors.New("policy: signature does not verify (wrong key, or the policy was altered after signing)")
	}
	return nil
}

func parsePrivateKey(privPEM []byte) (ed25519.PrivateKey, error) {
	block, _ := pem.Decode(privPEM)
	if block == nil {
		return nil, errors.New("policy: private key is not PEM")
	}
	key, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("policy: parse private key: %w", err)
	}
	priv, ok := key.(ed25519.PrivateKey)
	if !ok {
		return nil, fmt.Errorf("policy: private key is %T, want ed25519", key)
	}
	return priv, nil
}

func parsePublicKey(pubPEM []byte) (ed25519.PublicKey, error) {
	block, _ := pem.Decode(pubPEM)
	if block == nil {
		return nil, errors.New("policy: public key is not PEM")
	}
	key, err := x509.ParsePKIXPublicKey(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("policy: parse public key: %w", err)
	}
	pub, ok := key.(ed25519.PublicKey)
	if !ok {
		return nil, fmt.Errorf("policy: public key is %T, want ed25519", key)
	}
	return pub, nil
}
