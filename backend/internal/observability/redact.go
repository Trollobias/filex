package observability

import (
	"context"
	"log/slog"
	"regexp"
	"strings"
)

var (
	reAuthHeader   = regexp.MustCompile(`(?i)\b(authorization|proxy-authorization)\s*[:=]\s*(bearer|basic|ntlm|negotiate)\s+[^\s,;"]+`)
	reCookieHeader = regexp.MustCompile(`(?i)\b(set-cookie|cookie|x-api-key)\s*[:=]\s*[^\r\n;]+`)
	reBearer       = regexp.MustCompile(`(?i)\b(bearer|basic|ntlm)\s+[A-Za-z0-9\-._~+/=]{8,}`)
	reURLCreds     = regexp.MustCompile(`(://[^/\s:@]+):([^/\s@]+)@`)
	reUNCCreds     = regexp.MustCompile(`(?i)(?:\\\\|//)[^\s\\/@]+:([^\s\\/@]+)@([^\s\\]+)`)
	reKVSecret     = regexp.MustCompile(`(?i)\b(password|passwd|smb_password|secret|client_secret|access_key|secret_key|api_key|apikey|token|id_token|access_token|refresh_token|session_token|ntlm|ntlm_hash|dek|encrypted_dek|kek|passphrase)\s*[:=]\s*("[^"]*"|'[^']*'|[^\s,;&]+)`)
)

// RedactValue scrubs embedded credentials (Authorization/Cookie/X-API-Key
// headers, Bearer/Basic/NTLM tokens, URL/UNC user:pass, and key=value secret
// pairs) from free-form log strings and error messages.
func RedactValue(v string) string {
	if v == "" {
		return v
	}
	v = reAuthHeader.ReplaceAllString(v, "$1: $2 "+filteredValue)
	v = reCookieHeader.ReplaceAllString(v, "$1: "+filteredValue)
	v = reBearer.ReplaceAllString(v, "$1 "+filteredValue)
	v = reURLCreds.ReplaceAllString(v, "$1:"+filteredValue+"@")
	v = reUNCCreds.ReplaceAllString(v, `\\`+filteredValue+`@$2`)
	v = reKVSecret.ReplaceAllString(v, "$1="+filteredValue)
	return v
}

// isSensitiveKeyExtended checks sensitiveKey plus envelope/SMB credential keys.
func isSensitiveKeyExtended(key string) bool {
	if sensitiveKey(key) {
		return true
	}
	k := strings.ToLower(key)
	for _, frag := range []string{"dek", "kek", "ntlm", "passphrase", "smb_password", "encrypted_dek"} {
		if strings.Contains(k, frag) {
			return true
		}
	}
	return false
}

// RedactAttr redacts a single slog.Attr in place (keys matching credential names
// are replaced outright; string values are scrubbed for embedded secrets).
func RedactAttr(a slog.Attr) slog.Attr {
	if a.Key == "" {
		return a
	}
	if a.Value.Kind() == slog.KindGroup {
		attrs := a.Value.Group()
		out := make([]slog.Attr, len(attrs))
		for i, ga := range attrs {
			out[i] = RedactAttr(ga)
		}
		return slog.Group(a.Key, attrsToAny(out)...)
	}
	if isSensitiveKeyExtended(a.Key) {
		return slog.String(a.Key, filteredValue)
	}
	if a.Value.Kind() == slog.KindString {
		s := a.Value.String()
		redacted := RedactValue(s)
		if redacted != s {
			return slog.String(a.Key, redacted)
		}
	} else if a.Value.Kind() == slog.KindAny {
		if err, ok := a.Value.Any().(error); ok && err != nil {
			s := err.Error()
			redacted := RedactValue(s)
			if redacted != s {
				return slog.String(a.Key, redacted)
			}
		}
	}
	return a
}

func attrsToAny(as []slog.Attr) []any {
	out := make([]any, len(as))
	for i, a := range as {
		out[i] = a
	}
	return out
}

// RedactHandler wraps any slog.Handler so stderr/stdout logs are scrubbed
// unconditionally — independent of whether Sentry reporting is enabled.
type RedactHandler struct {
	inner slog.Handler
}

// WrapRedact returns a slog.Handler that redacts secrets before delegating to inner.
func WrapRedact(inner slog.Handler) slog.Handler {
	return &RedactHandler{inner: inner}
}

func (h *RedactHandler) Enabled(ctx context.Context, l slog.Level) bool {
	return h.inner.Enabled(ctx, l)
}

func (h *RedactHandler) Handle(ctx context.Context, r slog.Record) error {
	clean := slog.NewRecord(r.Time, r.Level, RedactValue(r.Message), r.PC)
	r.Attrs(func(a slog.Attr) bool {
		clean.AddAttrs(RedactAttr(a))
		return true
	})
	return h.inner.Handle(ctx, clean)
}

func (h *RedactHandler) WithAttrs(as []slog.Attr) slog.Handler {
	clean := make([]slog.Attr, len(as))
	for i, a := range as {
		clean[i] = RedactAttr(a)
	}
	return &RedactHandler{inner: h.inner.WithAttrs(clean)}
}

func (h *RedactHandler) WithGroup(name string) slog.Handler {
	return &RedactHandler{inner: h.inner.WithGroup(name)}
}
