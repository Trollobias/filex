package smbvault

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"fmt"
	"io"
	"strings"
	"sync"
	"time"
)

const (
	// AuthMethodLocal marks a session opened via local username+password auth.
	AuthMethodLocal = "local"
	// AuthMethodLDAP marks a session opened via LDAP/AD bind auth.
	AuthMethodLDAP = "ldap"
	// AuthMethodOIDC marks a session opened via OIDC/SSO (no password available).
	AuthMethodOIDC = "oidc"
)

type sessionEntry struct {
	userID     int64
	username   string
	authMethod string
	nonce      []byte
	ciphertext []byte
	expiresAt  time.Time
}

func (e *sessionEntry) zeroize() {
	if e == nil {
		return
	}
	clear(e.nonce)
	clear(e.ciphertext)
	e.nonce = nil
	e.ciphertext = nil
	e.username = ""
}

// SessionCache holds volatile, process-local AES-256-GCM encrypted SMB login
// credentials in RAM for local/LDAP sessions only. Entries are encrypted under
// an ephemeral random key generated at startup and explicitly zeroized on
// logout, expiry, user eviction, or shutdown. OIDC/SSO sessions never store a
// password here.
type SessionCache struct {
	aead cipher.AEAD
	now  func() time.Time

	mu      sync.Mutex
	entries map[[32]byte]*sessionEntry
}

// NewSessionCache creates a SessionCache keyed by a fresh 32-byte random key.
func NewSessionCache() (*SessionCache, error) {
	key := make([]byte, 32)
	if _, err := io.ReadFull(rand.Reader, key); err != nil {
		return nil, fmt.Errorf("smbvault: generate session ram key: %w", err)
	}
	defer clear(key)
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, fmt.Errorf("smbvault: session cipher: %w", err)
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, fmt.Errorf("smbvault: session gcm: %w", err)
	}
	return &SessionCache{
		aead:    aead,
		now:     time.Now,
		entries: map[[32]byte]*sessionEntry{},
	}, nil
}

func tokenDigest(sessionToken string) [32]byte {
	return sha256.Sum256([]byte(sessionToken))
}

func ramAAD(userID int64, tokHash [32]byte) []byte {
	return []byte(fmt.Sprintf("smb-ram:%d:%x", userID, tokHash))
}

func allowsRAMFallback(authMethod string) bool {
	m := strings.ToLower(strings.TrimSpace(authMethod))
	return m == AuthMethodLocal || m == AuthMethodLDAP
}

// Put records a session's auth metadata and — strictly for local or LDAP
// logins — encrypts and caches the login password in volatile RAM until ttl.
// OIDC/SSO sessions are recorded with nil password so downstream resolution
// fails explicitly with ErrVaultRequired when no vault record exists.
func (c *SessionCache) Put(sessionToken string, userID int64, username string, password []byte, authMethod string, ttl time.Duration) error {
	if c == nil || sessionToken == "" || userID <= 0 || ttl <= 0 {
		return nil
	}
	hash := tokenDigest(sessionToken)
	entry := &sessionEntry{
		userID:     userID,
		username:   strings.TrimSpace(username),
		authMethod: strings.ToLower(strings.TrimSpace(authMethod)),
		expiresAt:  c.now().Add(ttl),
	}
	if allowsRAMFallback(entry.authMethod) && len(password) > 0 {
		nonce := make([]byte, c.aead.NonceSize())
		if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
			return fmt.Errorf("smbvault: session nonce: %w", err)
		}
		entry.nonce = nonce
		entry.ciphertext = c.aead.Seal(nil, nonce, password, ramAAD(userID, hash))
	}

	c.mu.Lock()
	if prev, ok := c.entries[hash]; ok {
		prev.zeroize()
	}
	c.entries[hash] = entry
	c.mu.Unlock()
	return nil
}

// Get decrypts and returns the cached username and password for (sessionToken, userID)
// if present, unexpired, and backed by local/LDAP auth. The caller MUST clear()
// the returned password slice when done.
func (c *SessionCache) Get(sessionToken string, userID int64) (username string, password []byte, ok bool) {
	if c == nil || sessionToken == "" || userID <= 0 {
		return "", nil, false
	}
	hash := tokenDigest(sessionToken)
	c.mu.Lock()
	entry, exists := c.entries[hash]
	if !exists {
		c.mu.Unlock()
		return "", nil, false
	}
	if entry.userID != userID || !c.now().Before(entry.expiresAt) {
		entry.zeroize()
		delete(c.entries, hash)
		c.mu.Unlock()
		return "", nil, false
	}
	if !allowsRAMFallback(entry.authMethod) || len(entry.ciphertext) == 0 {
		c.mu.Unlock()
		return "", nil, false
	}
	pt, err := c.aead.Open(nil, entry.nonce, entry.ciphertext, ramAAD(userID, hash))
	username = entry.username
	c.mu.Unlock()
	if err != nil {
		clear(pt)
		return "", nil, false
	}
	return username, pt, true
}

// AuthMethod returns the recorded auth method for sessionToken ("" if absent/expired).
func (c *SessionCache) AuthMethod(sessionToken string) string {
	if c == nil || sessionToken == "" {
		return ""
	}
	hash := tokenDigest(sessionToken)
	c.mu.Lock()
	defer c.mu.Unlock()
	entry, ok := c.entries[hash]
	if !ok {
		return ""
	}
	if !c.now().Before(entry.expiresAt) {
		entry.zeroize()
		delete(c.entries, hash)
		return ""
	}
	return entry.authMethod
}

// Delete zeroizes and removes the cached entry for sessionToken.
func (c *SessionCache) Delete(sessionToken string) {
	if c == nil || sessionToken == "" {
		return
	}
	hash := tokenDigest(sessionToken)
	c.mu.Lock()
	if entry, ok := c.entries[hash]; ok {
		entry.zeroize()
		delete(c.entries, hash)
	}
	c.mu.Unlock()
}

// DeleteUser zeroizes and removes all cached entries belonging to userID.
func (c *SessionCache) DeleteUser(userID int64) {
	if c == nil || userID <= 0 {
		return
	}
	c.mu.Lock()
	for k, entry := range c.entries {
		if entry.userID == userID {
			entry.zeroize()
			delete(c.entries, k)
		}
	}
	c.mu.Unlock()
}

// ZeroizeAll wipes and drops every entry from RAM (shutdown hook).
func (c *SessionCache) ZeroizeAll() {
	if c == nil {
		return
	}
	c.mu.Lock()
	for k, entry := range c.entries {
		entry.zeroize()
		delete(c.entries, k)
	}
	c.mu.Unlock()
}

// Len returns the number of entries currently held (for tests/metrics).
func (c *SessionCache) Len() int {
	if c == nil {
		return 0
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	return len(c.entries)
}
