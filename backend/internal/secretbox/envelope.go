package secretbox

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"strings"
)

const (
	// DEKSize is the per-record AES-256 data encryption key length in bytes.
	DEKSize = 32
	// gcmNonceSize is the standard AES-GCM 96-bit nonce length.
	gcmNonceSize = 12
	// DefaultKeyID is the kid assigned to a single FILEX_SECRET_KEY when
	// FILEX_SECRET_KEYS is not provided.
	DefaultKeyID = "default"
)

// Envelope holds an AES-256-GCM encrypted payload paired with a KEK-wrapped
// per-record 32-byte DEK tagged by key ID (kid).
type Envelope struct {
	KeyID        string
	EncryptedDEK string // base64(wrapNonce || wrapCiphertextWithTag)
	Ciphertext   string // base64(dataCiphertextWithTag)
	Nonce        string // base64(dataNonce)
}

// KeyRing manages a kid-keyed set of AES-256-GCM Key Encryption Keys (KEKs)
// for envelope encryption and zero-downtime key rotation.
type KeyRing struct {
	keys     map[string]cipher.AEAD
	activeID string
}

// NewKeyRing parses FILEX_SECRET_KEYS ("kid1:key1,kid2:key2"), optional
// FILEX_SECRET_KEY_ACTIVE, and optional fallback FILEX_SECRET_KEY.
//
// Each key material value accepts either a base64-encoded 32-byte key or a
// high-entropy passphrase (hashed via SHA-256 to 32 bytes).
//
// If no keys are provided at all, an empty (disabled) KeyRing is returned so
// callers that do not require encryption continue to run; callers that require
// vault encryption must check Enabled() and fail closed.
func NewKeyRing(keysEnv, activeID, fallbackKey string) (*KeyRing, error) {
	ring := &KeyRing{keys: map[string]cipher.AEAD{}}
	keysEnv = strings.TrimSpace(keysEnv)
	activeID = strings.TrimSpace(activeID)
	fallbackKey = strings.TrimSpace(fallbackKey)

	firstKID := ""
	if keysEnv != "" {
		for _, part := range strings.Split(keysEnv, ",") {
			part = strings.TrimSpace(part)
			if part == "" {
				continue
			}
			kid, raw, ok := strings.Cut(part, ":")
			if !ok {
				return nil, fmt.Errorf("secretbox: invalid FILEX_SECRET_KEYS entry (expected kid:key)")
			}
			kid = strings.TrimSpace(kid)
			raw = strings.TrimSpace(raw)
			if kid == "" || raw == "" {
				return nil, fmt.Errorf("secretbox: empty kid or key in FILEX_SECRET_KEYS")
			}
			if _, dup := ring.keys[kid]; dup {
				return nil, fmt.Errorf("secretbox: duplicate key id %q in FILEX_SECRET_KEYS", kid)
			}
			aead, err := deriveKEK(raw)
			if err != nil {
				return nil, fmt.Errorf("secretbox: key %q: %w", kid, err)
			}
			ring.keys[kid] = aead
			if firstKID == "" {
				firstKID = kid
			}
		}
	}

	if fallbackKey != "" {
		if _, exists := ring.keys[DefaultKeyID]; !exists {
			aead, err := deriveKEK(fallbackKey)
			if err != nil {
				return nil, fmt.Errorf("secretbox: fallback key: %w", err)
			}
			ring.keys[DefaultKeyID] = aead
			if firstKID == "" {
				firstKID = DefaultKeyID
			}
		}
	}

	if len(ring.keys) == 0 {
		return ring, nil
	}

	if activeID != "" {
		if _, ok := ring.keys[activeID]; !ok {
			return nil, fmt.Errorf("secretbox: active key id %q not present in key ring", activeID)
		}
		ring.activeID = activeID
	} else {
		ring.activeID = firstKID
	}
	return ring, nil
}

func deriveKEK(raw string) (cipher.AEAD, error) {
	var keyBytes []byte
	if decoded, err := decodeBase64Key(raw); err == nil && len(decoded) == DEKSize {
		keyBytes = decoded
	} else {
		sum := sha256.Sum256([]byte(raw))
		keyBytes = sum[:]
	}
	defer clear(keyBytes)
	block, err := aes.NewCipher(keyBytes)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}

func decodeBase64Key(s string) ([]byte, error) {
	if b, err := base64.StdEncoding.DecodeString(s); err == nil {
		return b, nil
	}
	if b, err := base64.RawStdEncoding.DecodeString(s); err == nil {
		return b, nil
	}
	if b, err := base64.RawURLEncoding.DecodeString(s); err == nil {
		return b, nil
	}
	return base64.URLEncoding.DecodeString(s)
}

// Enabled reports whether at least one KEK is loaded.
func (r *KeyRing) Enabled() bool { return r != nil && len(r.keys) > 0 && r.activeID != "" }

// ActiveKeyID returns the kid used for new envelopes.
func (r *KeyRing) ActiveKeyID() string {
	if r == nil {
		return ""
	}
	return r.activeID
}

// HasKey reports whether kid is loaded in the ring.
func (r *KeyRing) HasKey(kid string) bool {
	if r == nil {
		return false
	}
	_, ok := r.keys[kid]
	return ok
}

// KeyIDs returns the loaded key IDs (for diagnostics/logging; never secret bytes).
func (r *KeyRing) KeyIDs() []string {
	if r == nil {
		return nil
	}
	out := make([]string, 0, len(r.keys))
	for k := range r.keys {
		out = append(out, k)
	}
	return out
}

// SealEnvelope generates a fresh 32-byte random DEK, encrypts plaintext with
// AES-256-GCM bound to aad, wraps the DEK with the active KEK bound to aad,
// and zeroizes the plaintext DEK before returning.
func (r *KeyRing) SealEnvelope(plaintext, aad []byte) (Envelope, error) {
	if !r.Enabled() {
		return Envelope{}, ErrNoKey
	}
	kek := r.keys[r.activeID]
	dek := make([]byte, DEKSize)
	if _, err := io.ReadFull(rand.Reader, dek); err != nil {
		return Envelope{}, fmt.Errorf("secretbox: generate dek: %w", err)
	}
	defer clear(dek)

	dekBlock, err := aes.NewCipher(dek)
	if err != nil {
		return Envelope{}, fmt.Errorf("secretbox: dek cipher: %w", err)
	}
	dekGCM, err := cipher.NewGCM(dekBlock)
	if err != nil {
		return Envelope{}, fmt.Errorf("secretbox: dek gcm: %w", err)
	}
	dataNonce := make([]byte, gcmNonceSize)
	if _, err := io.ReadFull(rand.Reader, dataNonce); err != nil {
		return Envelope{}, fmt.Errorf("secretbox: data nonce: %w", err)
	}
	ct := dekGCM.Seal(nil, dataNonce, plaintext, aad)

	wrappedDEK, err := wrapDEK(kek, dek, aad)
	if err != nil {
		clear(ct)
		return Envelope{}, err
	}
	return Envelope{
		KeyID:        r.activeID,
		EncryptedDEK: base64.RawStdEncoding.EncodeToString(wrappedDEK),
		Ciphertext:   base64.RawStdEncoding.EncodeToString(ct),
		Nonce:        base64.RawStdEncoding.EncodeToString(dataNonce),
	}, nil
}

// OpenEnvelope unwraps the DEK using the KEK identified by env.KeyID, decrypts
// env.Ciphertext with aad, and zeroizes the unwrapped DEK before returning.
// The caller should clear() the returned plaintext slice when finished.
func (r *KeyRing) OpenEnvelope(env Envelope, aad []byte) ([]byte, error) {
	if !r.Enabled() {
		return nil, ErrNoKey
	}
	kek, ok := r.keys[env.KeyID]
	if !ok {
		return nil, ErrCorrupt
	}
	dek, err := unwrapDEK(kek, env.EncryptedDEK, aad)
	if err != nil {
		return nil, ErrCorrupt
	}
	defer clear(dek)

	nonce, err := base64.RawStdEncoding.DecodeString(env.Nonce)
	if err != nil || len(nonce) != gcmNonceSize {
		return nil, ErrCorrupt
	}
	ct, err := base64.RawStdEncoding.DecodeString(env.Ciphertext)
	if err != nil {
		return nil, ErrCorrupt
	}
	block, err := aes.NewCipher(dek)
	if err != nil {
		return nil, ErrCorrupt
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, ErrCorrupt
	}
	pt, err := gcm.Open(nil, nonce, ct, aad)
	if err != nil {
		return nil, ErrCorrupt
	}
	return pt, nil
}

// RotateEnvelope re-wraps an envelope's DEK under the ring's active KEK
// without re-encrypting the payload ciphertext. Returns (rotated, changed, err).
func (r *KeyRing) RotateEnvelope(env Envelope, aad []byte) (Envelope, bool, error) {
	if !r.Enabled() {
		return Envelope{}, false, ErrNoKey
	}
	if env.KeyID == r.activeID {
		return env, false, nil
	}
	oldKEK, ok := r.keys[env.KeyID]
	if !ok {
		return Envelope{}, false, errors.New("secretbox: unknown envelope key id")
	}
	dek, err := unwrapDEK(oldKEK, env.EncryptedDEK, aad)
	if err != nil {
		return Envelope{}, false, ErrCorrupt
	}
	defer clear(dek)

	newWrapped, err := wrapDEK(r.keys[r.activeID], dek, aad)
	if err != nil {
		return Envelope{}, false, err
	}
	out := env
	out.KeyID = r.activeID
	out.EncryptedDEK = base64.RawStdEncoding.EncodeToString(newWrapped)
	return out, true, nil
}

func wrapDEK(kek cipher.AEAD, dek, aad []byte) ([]byte, error) {
	wrapNonce := make([]byte, gcmNonceSize)
	if _, err := io.ReadFull(rand.Reader, wrapNonce); err != nil {
		return nil, fmt.Errorf("secretbox: wrap nonce: %w", err)
	}
	return kek.Seal(wrapNonce, wrapNonce, dek, aad), nil
}

func unwrapDEK(kek cipher.AEAD, encoded string, aad []byte) ([]byte, error) {
	raw, err := base64.RawStdEncoding.DecodeString(encoded)
	if err != nil || len(raw) < gcmNonceSize {
		return nil, ErrCorrupt
	}
	dek, err := kek.Open(nil, raw[:gcmNonceSize], raw[gcmNonceSize:], aad)
	if err != nil || len(dek) != DEKSize {
		clear(dek)
		return nil, ErrCorrupt
	}
	return dek, nil
}
