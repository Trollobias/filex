package secretbox

import (
	"bytes"
	"encoding/base64"
	"errors"
	"testing"
)

func TestKeyRingEnvelopeRoundTripAndDEKUniqueness(t *testing.T) {
	k1 := base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{0x11}, 32))
	k2 := base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{0x22}, 32))
	ring, err := NewKeyRing("k1:"+k1+",k2:"+k2, "k1", "")
	if err != nil {
		t.Fatalf("NewKeyRing: %v", err)
	}
	if !ring.Enabled() || ring.ActiveKeyID() != "k1" {
		t.Fatalf("unexpected ring state: enabled=%v active=%q", ring.Enabled(), ring.ActiveKeyID())
	}

	aad := []byte("user_smb_credentials:42")
	env1, err := ring.SealEnvelope([]byte("s3cr3t-pass"), aad)
	if err != nil {
		t.Fatalf("SealEnvelope 1: %v", err)
	}
	env2, err := ring.SealEnvelope([]byte("s3cr3t-pass"), aad)
	if err != nil {
		t.Fatalf("SealEnvelope 2: %v", err)
	}
	if env1.EncryptedDEK == env2.EncryptedDEK || env1.Ciphertext == env2.Ciphertext || env1.Nonce == env2.Nonce {
		t.Fatalf("expected fresh random DEK and nonce per envelope")
	}
	if env1.KeyID != "k1" {
		t.Fatalf("expected kid k1, got %q", env1.KeyID)
	}

	pt, err := ring.OpenEnvelope(env1, aad)
	if err != nil {
		t.Fatalf("OpenEnvelope: %v", err)
	}
	if string(pt) != "s3cr3t-pass" {
		t.Fatalf("got %q, want %q", string(pt), "s3cr3t-pass")
	}

	// Wrong AAD (e.g. swapped across users) must fail closed.
	if _, err := ring.OpenEnvelope(env1, []byte("user_smb_credentials:99")); !errors.Is(err, ErrCorrupt) {
		t.Fatalf("expected ErrCorrupt on wrong AAD, got %v", err)
	}

	// Rotate to k2 while keeping k1 for decryption.
	ringRotated, err := NewKeyRing("k1:"+k1+",k2:"+k2, "k2", "")
	if err != nil {
		t.Fatalf("NewKeyRing rotated: %v", err)
	}
	envRot, changed, err := ringRotated.RotateEnvelope(env1, aad)
	if err != nil {
		t.Fatalf("RotateEnvelope: %v", err)
	}
	if !changed {
		t.Fatalf("expected RotateEnvelope to report changed=true")
	}
	if envRot.KeyID != "k2" {
		t.Fatalf("expected rotated kid k2, got %q", envRot.KeyID)
	}

	// Ring containing only k2 must still decrypt rotated envelope, and reject old k1 envelope.
	ringK2Only, err := NewKeyRing("k2:"+k2, "k2", "")
	if err != nil {
		t.Fatalf("NewKeyRing k2 only: %v", err)
	}
	ptRot, err := ringK2Only.OpenEnvelope(envRot, aad)
	if err != nil {
		t.Fatalf("OpenEnvelope rotated: %v", err)
	}
	if string(ptRot) != "s3cr3t-pass" {
		t.Fatalf("rotated plaintext mismatch: %q", string(ptRot))
	}
	if _, err := ringK2Only.OpenEnvelope(env1, aad); !errors.Is(err, ErrCorrupt) {
		t.Fatalf("expected ErrCorrupt for unknown kid k1, got %v", err)
	}
}

func TestKeyRingDisabledAndFallback(t *testing.T) {
	empty, err := NewKeyRing("", "", "")
	if err != nil {
		t.Fatalf("empty NewKeyRing: %v", err)
	}
	if empty.Enabled() {
		t.Fatalf("expected empty ring to be disabled")
	}
	if _, err := empty.SealEnvelope([]byte("pw"), []byte("aad")); !errors.Is(err, ErrNoKey) {
		t.Fatalf("expected ErrNoKey when disabled, got %v", err)
	}

	fb, err := NewKeyRing("", "", "fallback-secret-key-material")
	if err != nil {
		t.Fatalf("fallback NewKeyRing: %v", err)
	}
	if !fb.Enabled() || fb.ActiveKeyID() != DefaultKeyID {
		t.Fatalf("unexpected fallback ring: enabled=%v active=%q", fb.Enabled(), fb.ActiveKeyID())
	}
	env, err := fb.SealEnvelope([]byte("hello"), []byte("aad"))
	if err != nil {
		t.Fatalf("fallback SealEnvelope: %v", err)
	}
	pt, err := fb.OpenEnvelope(env, []byte("aad"))
	if err != nil || string(pt) != "hello" {
		t.Fatalf("fallback OpenEnvelope failed: pt=%q err=%v", string(pt), err)
	}

	if _, err := NewKeyRing("k1:abc", "missing", ""); err == nil {
		t.Fatalf("expected error for active kid missing from ring")
	}
}

func TestKeyRingEnvelopeTamperDetection(t *testing.T) {
	k := base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{0x33}, 32))
	ring, err := NewKeyRing("k1:"+k, "k1", "")
	if err != nil {
		t.Fatalf("NewKeyRing: %v", err)
	}
	aad := []byte("user_smb_credentials:7")
	env, err := ring.SealEnvelope([]byte("smb-secret-value"), aad)
	if err != nil {
		t.Fatalf("SealEnvelope: %v", err)
	}

	// Flip one byte in wrapped DEK.
	rawDEK, err := base64.RawStdEncoding.DecodeString(env.EncryptedDEK)
	if err != nil {
		t.Fatalf("decode DEK: %v", err)
	}
	rawDEK[len(rawDEK)-1] ^= 0x01
	tamperedDEK := env
	tamperedDEK.EncryptedDEK = base64.RawStdEncoding.EncodeToString(rawDEK)
	if _, err := ring.OpenEnvelope(tamperedDEK, aad); !errors.Is(err, ErrCorrupt) {
		t.Fatalf("expected ErrCorrupt for tampered DEK, got %v", err)
	}

	// Flip one byte in ciphertext.
	rawCT, err := base64.RawStdEncoding.DecodeString(env.Ciphertext)
	if err != nil {
		t.Fatalf("decode CT: %v", err)
	}
	rawCT[0] ^= 0x80
	tamperedCT := env
	tamperedCT.Ciphertext = base64.RawStdEncoding.EncodeToString(rawCT)
	if _, err := ring.OpenEnvelope(tamperedCT, aad); !errors.Is(err, ErrCorrupt) {
		t.Fatalf("expected ErrCorrupt for tampered ciphertext, got %v", err)
	}

	// Flip one byte in nonce.
	rawNonce, err := base64.RawStdEncoding.DecodeString(env.Nonce)
	if err != nil {
		t.Fatalf("decode nonce: %v", err)
	}
	rawNonce[0] ^= 0x40
	tamperedNonce := env
	tamperedNonce.Nonce = base64.RawStdEncoding.EncodeToString(rawNonce)
	if _, err := ring.OpenEnvelope(tamperedNonce, aad); !errors.Is(err, ErrCorrupt) {
		t.Fatalf("expected ErrCorrupt for tampered nonce, got %v", err)
	}
}
