package smbvault

import (
	"context"
	"encoding/base64"
	"errors"
	"testing"
	"time"

	"github.com/brf-tech/filex/backend/internal/model"
	"github.com/brf-tech/filex/backend/internal/secretbox"
	"github.com/brf-tech/filex/backend/internal/testutil/dbtest"
)

func TestSessionCacheZeroizationAndOIDCExclusion(t *testing.T) {
	sc, err := NewSessionCache()
	if err != nil {
		t.Fatalf("NewSessionCache: %v", err)
	}
	now := time.Now()
	sc.now = func() time.Time { return now }

	// Local session stores encrypted password.
	if err := sc.Put("tok-local", 1, "alice", []byte("local-pw"), AuthMethodLocal, time.Minute); err != nil {
		t.Fatalf("Put local: %v", err)
	}
	u, pw, ok := sc.Get("tok-local", 1)
	if !ok || u != "alice" || string(pw) != "local-pw" {
		t.Fatalf("Get local mismatch: ok=%v u=%q pw=%q", ok, u, string(pw))
	}

	// Verify ciphertext bytes are zeroed when Delete runs.
	h := tokenDigest("tok-local")
	sc.mu.Lock()
	entry := sc.entries[h]
	ctAlias := entry.ciphertext
	sc.mu.Unlock()
	sc.Delete("tok-local")
	for i, b := range ctAlias {
		if b != 0 {
			t.Fatalf("ciphertext byte %d not zeroized on Delete: %x", i, b)
		}
	}
	if _, _, ok := sc.Get("tok-local", 1); ok {
		t.Fatalf("expected deleted token to miss")
	}

	// LDAP session expires on TTL.
	if err := sc.Put("tok-ldap", 2, "bob", []byte("ldap-pw"), AuthMethodLDAP, 10*time.Second); err != nil {
		t.Fatalf("Put ldap: %v", err)
	}
	now = now.Add(11 * time.Second)
	if _, _, ok := sc.Get("tok-ldap", 2); ok {
		t.Fatalf("expected expired LDAP token to miss")
	}

	// OIDC session never caches password even if caller passed bytes.
	if err := sc.Put("tok-oidc", 3, "carol", []byte("must-not-be-stored"), AuthMethodOIDC, time.Minute); err != nil {
		t.Fatalf("Put oidc: %v", err)
	}
	if sc.AuthMethod("tok-oidc") != AuthMethodOIDC {
		t.Fatalf("expected oidc auth method recorded")
	}
	if _, _, ok := sc.Get("tok-oidc", 3); ok {
		t.Fatalf("OIDC session must never return password from RAM cache")
	}
}

func TestResolverPriorityMigrationAndOIDCHardFail(t *testing.T) {
	ctx := context.Background()
	_, store := dbtest.NewTestDB(t)

	k := base64.StdEncoding.EncodeToString([]byte("0123456789abcdef0123456789abcdef"))
	ring, err := secretbox.NewKeyRing("k1:"+k, "k1", "")
	if err != nil {
		t.Fatalf("NewKeyRing: %v", err)
	}
	sc, err := NewSessionCache()
	if err != nil {
		t.Fatalf("NewSessionCache: %v", err)
	}
	res := NewResolver(store, ring, sc)

	// Create two users in SQLite (migration 00152 runs via dbtest.NewTestDB).
	uLocal, err := store.CreateUser(ctx, "alice@example.com", "hash", model.RoleUser, "en", "UTC")
	if err != nil {
		t.Fatalf("CreateUser alice: %v", err)
	}
	uOIDC, err := store.CreateUser(ctx, "carol@example.com", "hash", model.RoleUser, "en", "UTC")
	if err != nil {
		t.Fatalf("CreateUser carol: %v", err)
	}

	if err := sc.Put("local-tok", uLocal.ID, "alice", []byte("ram-pw"), AuthMethodLocal, time.Minute); err != nil {
		t.Fatalf("Put local: %v", err)
	}
	if err := sc.Put("oidc-tok", uOIDC.ID, "carol", nil, AuthMethodOIDC, time.Minute); err != nil {
		t.Fatalf("Put oidc: %v", err)
	}

	// Tier 2: local login with no vault entry uses encrypted session RAM.
	c, err := res.Resolve(ctx, uLocal, "local-tok")
	if err != nil {
		t.Fatalf("expected session_ram resolution, got %v", err)
	}
	if c.Source != "session_ram" || string(c.Password) != "ram-pw" || c.Generation != 0 {
		t.Fatalf("unexpected tier-2 result: %+v", c)
	}
	c.Zeroize()

	// Tier 3: OIDC login with no vault entry MUST fail explicitly with ErrVaultRequired.
	if _, err := res.Resolve(ctx, uOIDC, "oidc-tok"); !errors.Is(err, ErrVaultRequired) {
		t.Fatalf("expected ErrVaultRequired for OIDC without vault entry, got %v", err)
	}

	// Tier 1: upsert vault credentials (generation 1 -> 2) overrides session RAM and unlocks OIDC.
	env1, err := ring.SealEnvelope([]byte("vault-pw-1"), AAD(uLocal.ID))
	if err != nil {
		t.Fatalf("SealEnvelope: %v", err)
	}
	saved1, err := store.UpsertUserSMBCredential(ctx, &model.UserSMBCredential{
		UserID:       uLocal.ID,
		SMBUsername:  "nas_alice",
		EncryptedDEK: env1.EncryptedDEK,
		DEKKeyID:     env1.KeyID,
		Ciphertext:   env1.Ciphertext,
		Nonce:        env1.Nonce,
	})
	if err != nil {
		t.Fatalf("Upsert 1: %v", err)
	}
	if saved1.CredentialGeneration != 1 {
		t.Fatalf("expected generation 1, got %d", saved1.CredentialGeneration)
	}

	cVault, err := res.Resolve(ctx, uLocal, "local-tok")
	if err != nil {
		t.Fatalf("Resolve vault: %v", err)
	}
	if cVault.Source != "vault" || cVault.Username != "nas_alice" || string(cVault.Password) != "vault-pw-1" || cVault.Generation != 1 {
		t.Fatalf("unexpected vault result: %+v", cVault)
	}
	cVault.Zeroize()

	// Second upsert increments credential_generation to 2.
	env2, err := ring.SealEnvelope([]byte("vault-pw-2"), AAD(uLocal.ID))
	if err != nil {
		t.Fatalf("SealEnvelope 2: %v", err)
	}
	saved2, err := store.UpsertUserSMBCredential(ctx, &model.UserSMBCredential{
		UserID:       uLocal.ID,
		SMBUsername:  "nas_alice",
		EncryptedDEK: env2.EncryptedDEK,
		DEKKeyID:     env2.KeyID,
		Ciphertext:   env2.Ciphertext,
		Nonce:        env2.Nonce,
	})
	if err != nil {
		t.Fatalf("Upsert 2: %v", err)
	}
	if saved2.CredentialGeneration != 2 {
		t.Fatalf("expected generation 2, got %d", saved2.CredentialGeneration)
	}
	cnt, err := store.CountUserSMBCredentials(ctx)
	if err != nil || cnt != 1 {
		t.Fatalf("expected count=1, got cnt=%d err=%v", cnt, err)
	}
}
