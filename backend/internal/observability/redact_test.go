package observability

import (
	"bytes"
	"errors"
	"log/slog"
	"strings"
	"testing"
)

func TestRedactHandlerScrubsStderrLogs(t *testing.T) {
	var buf bytes.Buffer
	h := WrapRedact(slog.NewJSONHandler(&buf, &slog.HandlerOptions{Level: slog.LevelDebug}))
	logger := slog.New(h)

	logger.Info("connect failed for smb://alice:SuperSecretPass@nas.local/media",
		slog.String("smb_password", "top-secret-pw"),
		slog.String("encrypted_dek", "base64-dek-value"),
		slog.String("header", "Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.abcdef"),
		slog.Any("err", errors.New("dial failed: password=my-inline-pw token=tok123456")),
		slog.Group("nested",
			slog.String("ntlm_hash", "aad3b435b51404ee"),
			slog.String("ok", "safe-value"),
		),
	)

	out := buf.String()
	for _, secret := range []string{
		"SuperSecretPass",
		"top-secret-pw",
		"base64-dek-value",
		"eyJhbGciOiJIUzI1NiJ9",
		"my-inline-pw",
		"tok123456",
		"aad3b435b51404ee",
	} {
		if strings.Contains(out, secret) {
			t.Errorf("redacted log leaked %q: %s", secret, out)
		}
	}
	if !strings.Contains(out, "safe-value") {
		t.Errorf("expected non-sensitive attr preserved: %s", out)
	}
}

func TestRedactHandlerWithAttrs(t *testing.T) {
	var buf bytes.Buffer
	h := WrapRedact(slog.NewTextHandler(&buf, nil)).WithAttrs([]slog.Attr{
		slog.String("passphrase", "never-print-me"),
	})
	slog.New(h).Warn("msg")
	if strings.Contains(buf.String(), "never-print-me") {
		t.Fatalf("WithAttrs leaked secret: %s", buf.String())
	}
}

func TestRedactHandlerScrubsUNCAndCookieHeaders(t *testing.T) {
	var buf bytes.Buffer
	h := WrapRedact(slog.NewJSONHandler(&buf, nil))
	slog.New(h).Error(`SMB mount failed on \\alice:MyUNCSecret@nas.local\media`,
		slog.String("auth", "Authorization: NTLM TlRMTVNTUAABAAAAB4IIogAAAAAAAAAAAAAAAAAAAAAGAbEdAAAADw=="),
		slog.String("cookie", "Cookie: filex_session=sess-secret-999"),
		slog.String("set_cookie", "Set-Cookie: filex_session=sess-new-888; HttpOnly"),
		slog.String("x_api_key", "X-API-Key: api-secret-777"),
		slog.String("session", "session_token=stok-666 refresh_token=rtok-555 access_token=atok-444"),
	)
	out := buf.String()
	for _, secret := range []string{
		"MyUNCSecret",
		"TlRMTVNTUAABAAAAB4IIogAAAAAAAAAAAAAAAAAAAAAGAbEdAAAADw==",
		"sess-secret-999",
		"sess-new-888",
		"api-secret-777",
		"stok-666",
		"rtok-555",
		"atok-444",
	} {
		if strings.Contains(out, secret) {
			t.Errorf("redacted log leaked %q: %s", secret, out)
		}
	}
}
