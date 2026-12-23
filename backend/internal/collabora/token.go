package collabora

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"
)

var (
	ErrTokenInvalid = errors.New("wopi: invalid access token")
	ErrTokenExpired = errors.New("wopi: access token expired")
)

// TokenClaims binds a short-lived WOPI access token to a specific user,
// storage, path, write capability, and credential generation.
type TokenClaims struct {
	UserID    int64  `json:"uid"`
	StorageID int64  `json:"sid"`
	Path      string `json:"path"`
	CanWrite  bool   `json:"w"`
	CredGen   int64  `json:"cg,omitempty"`
	Exp       int64  `json:"exp"`
}

// EncodeFileID encodes (storageID, relPath) into a URL-safe WOPI file_id.
func EncodeFileID(storageID int64, rel string) string {
	raw := strconv.FormatInt(storageID, 10) + ":" + strings.TrimPrefix(rel, "/")
	return base64.RawURLEncoding.EncodeToString([]byte(raw))
}

// DecodeFileID decodes a WOPI file_id back into (storageID, relPath).
func DecodeFileID(fileID string) (int64, string, error) {
	b, err := base64.RawURLEncoding.DecodeString(fileID)
	if err != nil {
		return 0, "", fmt.Errorf("wopi: bad file_id: %w", err)
	}
	parts := strings.SplitN(string(b), ":", 2)
	if len(parts) != 2 {
		return 0, "", errors.New("wopi: malformed file_id")
	}
	sid, err := strconv.ParseInt(parts[0], 10, 64)
	if err != nil || sid <= 0 {
		return 0, "", errors.New("wopi: invalid storage id in file_id")
	}
	return sid, parts[1], nil
}

// SignToken mints an HMAC-SHA256 signed WOPI access token.
func SignToken(secret []byte, claims TokenClaims) (string, error) {
	if len(secret) == 0 {
		return "", errors.New("wopi: empty signing key")
	}
	payload, err := json.Marshal(claims)
	if err != nil {
		return "", err
	}
	body := base64.RawURLEncoding.EncodeToString(payload)
	mac := hmac.New(sha256.New, secret)
	mac.Write([]byte(body))
	sig := base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
	return body + "." + sig, nil
}

// VerifyToken validates signature, expiration, and file_id binding.
func VerifyToken(secret []byte, tokenStr, fileID string, now time.Time) (TokenClaims, error) {
	var zero TokenClaims
	if len(secret) == 0 || tokenStr == "" {
		return zero, ErrTokenInvalid
	}
	dot := strings.IndexByte(tokenStr, '.')
	if dot <= 0 || dot == len(tokenStr)-1 {
		return zero, ErrTokenInvalid
	}
	body := tokenStr[:dot]
	sigStr := tokenStr[dot+1:]
	sig, err := base64.RawURLEncoding.DecodeString(sigStr)
	if err != nil {
		return zero, ErrTokenInvalid
	}
	mac := hmac.New(sha256.New, secret)
	mac.Write([]byte(body))
	expected := mac.Sum(nil)
	if !hmac.Equal(sig, expected) {
		return zero, ErrTokenInvalid
	}
	payload, err := base64.RawURLEncoding.DecodeString(body)
	if err != nil {
		return zero, ErrTokenInvalid
	}
	var claims TokenClaims
	if err := json.Unmarshal(payload, &claims); err != nil {
		return zero, ErrTokenInvalid
	}
	if now.Unix() > claims.Exp {
		return zero, ErrTokenExpired
	}
	sid, rel, err := DecodeFileID(fileID)
	if err != nil || sid != claims.StorageID || rel != strings.TrimPrefix(claims.Path, "/") {
		return zero, ErrTokenInvalid
	}
	return claims, nil
}
