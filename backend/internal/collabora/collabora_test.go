package collabora_test

import (
	"context"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/brf-tech/filex/backend/internal/collabora"
)

func TestSignAndVerifyToken(t *testing.T) {
	secret := []byte("0123456789abcdef0123456789abcdef")
	fid := collabora.EncodeFileID(3, "docs/report.docx")
	now := time.Unix(1700000000, 0)

	tok, err := collabora.SignToken(secret, collabora.TokenClaims{
		UserID:    7,
		StorageID: 3,
		Path:      "docs/report.docx",
		CanWrite:  true,
		CredGen:   2,
		Exp:       now.Add(time.Hour).Unix(),
	})
	require.NoError(t, err)

	claims, err := collabora.VerifyToken(secret, tok, fid, now)
	require.NoError(t, err)
	assert.Equal(t, int64(7), claims.UserID)
	assert.Equal(t, int64(3), claims.StorageID)
	assert.True(t, claims.CanWrite)
	assert.Equal(t, int64(2), claims.CredGen)

	// Tampered signature
	_, err = collabora.VerifyToken(secret, tok+"x", fid, now)
	assert.ErrorIs(t, err, collabora.ErrTokenInvalid)

	// Expired token
	_, err = collabora.VerifyToken(secret, tok, fid, now.Add(2*time.Hour))
	assert.ErrorIs(t, err, collabora.ErrTokenExpired)

	// Wrong file_id
	otherFID := collabora.EncodeFileID(3, "docs/other.docx")
	_, err = collabora.VerifyToken(secret, tok, otherFID, now)
	assert.ErrorIs(t, err, collabora.ErrTokenInvalid)
}

func TestDiscoveryParseAndCache(t *testing.T) {
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		assert.Equal(t, "/hosting/discovery", r.URL.Path)
		hits.Add(1)
		w.Header().Set("Content-Type", "application/xml")
		_, _ = w.Write([]byte(`<?xml version="1.0" encoding="utf-8"?>
<wopi-discovery>
  <net-zone name="external-https">
    <app name="writer">
      <action name="edit" ext="docx" urlsrc="https://code.example/browser/dist/cool.html?&lt;rs=DC_LLCC&amp;&gt;"/>
      <action name="view" ext="docx" urlsrc="https://code.example/browser/dist/cool.html?permission=readonly"/>
      <action name="edit" ext="odt" urlsrc="https://code.example/browser/dist/cool.html"/>
    </app>
    <app name="calc">
      <action name="edit" ext="xlsx" urlsrc="https://code.example/browser/dist/cool.html"/>
    </app>
  </net-zone>
</wopi-discovery>`))
	}))
	defer srv.Close()

	dc := collabora.NewDiscoveryClient(srv.Client())
	u, mode, err := dc.ActionURL(context.Background(), srv.URL, "docx", "edit")
	require.NoError(t, err)
	assert.Equal(t, "edit", mode)
	assert.Equal(t, "https://code.example/browser/dist/cool.html", u)

	// Second call hits TTL cache.
	u2, mode2, err := dc.ActionURL(context.Background(), srv.URL, "xlsx", "edit")
	require.NoError(t, err)
	assert.Equal(t, "edit", mode2)
	assert.Equal(t, "https://code.example/browser/dist/cool.html", u2)
	assert.Equal(t, int32(1), hits.Load())
}
