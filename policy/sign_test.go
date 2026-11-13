package policy

import (
	"bytes"
	"testing"
)

func TestSignVerifyRoundTrip(t *testing.T) {
	priv, pub, err := GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	data := []byte("name: demo\nposture: enforce\n")
	sig, err := Sign(data, priv)
	if err != nil {
		t.Fatalf("Sign: %v", err)
	}
	if err := Verify(data, sig, pub); err != nil {
		t.Errorf("Verify of a correctly signed policy failed: %v", err)
	}
}

func TestVerifyRejectsAlteredPolicy(t *testing.T) {
	priv, pub, err := GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	data := []byte("name: demo\nposture: enforce\n")
	sig, err := Sign(data, priv)
	if err != nil {
		t.Fatal(err)
	}
	// Flip one byte: a tampered policy must not verify.
	altered := bytes.Replace(data, []byte("enforce"), []byte("observe"), 1)
	if err := Verify(altered, sig, pub); err == nil {
		t.Error("Verify accepted a policy altered after signing; must reject")
	}
}

func TestVerifyRejectsWrongKey(t *testing.T) {
	priv, _, err := GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	_, otherPub, err := GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	data := []byte("name: demo\n")
	sig, err := Sign(data, priv)
	if err != nil {
		t.Fatal(err)
	}
	if err := Verify(data, sig, otherPub); err == nil {
		t.Error("Verify accepted a signature from a different key; must reject")
	}
}

func TestVerifyRejectsGarbageSignature(t *testing.T) {
	_, pub, err := GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	if err := Verify([]byte("x"), []byte("not a pem block"), pub); err == nil {
		t.Error("Verify accepted a non-PEM signature; must reject")
	}
}
