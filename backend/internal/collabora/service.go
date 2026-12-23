package collabora

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/brf-tech/filex/backend/internal/acl"
	"github.com/brf-tech/filex/backend/internal/config"
	"github.com/brf-tech/filex/backend/internal/db"
	"github.com/brf-tech/filex/backend/internal/protocolsync"
	"github.com/brf-tech/filex/backend/internal/storage"
)

const ServiceName = "collabora"

// Service coordinates Collabora Online discovery, WOPI token signing, and locking.
type Service struct {
	Store           db.Store
	Cfg             config.Config
	Discovery       *DiscoveryClient
	Locks           *LockStore
	ACL             *acl.Resolver
	StorageResolver func(int64) (storage.Driver, error)
	Sync            *protocolsync.Syncer
	signingKey      []byte
}

func NewService(store db.Store, cfg config.Config, resolver func(int64) (storage.Driver, error)) *Service {
	key := []byte(strings.TrimSpace(cfg.SecretKey))
	if len(key) == 0 {
		// Ephemeral per-process fallback when FILEX_SECRET_KEY is not set in dev/test.
		key = make([]byte, 32)
		_, _ = rand.Read(key)
	}
	return &Service{
		Store:           store,
		Cfg:             cfg,
		Discovery:       NewDiscoveryClient(nil),
		Locks:           NewLockStore(),
		StorageResolver: resolver,
		signingKey:      key,
	}
}

func (s *Service) AttachACL(r *acl.Resolver)       { s.ACL = r }
func (s *Service) AttachSync(p *protocolsync.Syncer) { s.Sync = p }

// RuntimeConfig holds the live Collabora settings resolved from external_services + env.
type RuntimeConfig struct {
	Enabled     bool
	URL         string
	InternalURL string
	WOPBaseURL  string
	Provider    string
}

type optionsDoc struct {
	InternalURL string `json:"internal_url"`
	WOPBaseURL  string `json:"wopi_base_url"`
	Provider    string `json:"provider"`
}

// ResolveConfig reads the live Collabora row from external_services, falling back to config.
func (s *Service) ResolveConfig(ctx context.Context) RuntimeConfig {
	out := RuntimeConfig{
		Enabled:     s.Cfg.ExternalServices.Collabora.Enabled,
		URL:         strings.TrimRight(strings.TrimSpace(s.Cfg.ExternalServices.Collabora.URL), "/"),
		InternalURL: strings.TrimRight(strings.TrimSpace(s.Cfg.ExternalServices.Collabora.InternalURL), "/"),
		WOPBaseURL:  strings.TrimRight(strings.TrimSpace(s.Cfg.ExternalServices.Collabora.WOPBaseURL), "/"),
		Provider:    NormalizeProvider(s.Cfg.ExternalServices.Collabora.Provider),
	}
	if s.Store != nil {
		if row, err := s.Store.GetExternalService(ctx, ServiceName); err == nil && row != nil {
			out.Enabled = row.Enabled
			if u := strings.TrimRight(strings.TrimSpace(row.URL), "/"); u != "" {
				out.URL = u
			}
			if row.OptionsJSON != "" {
				var opt optionsDoc
				if json.Unmarshal([]byte(row.OptionsJSON), &opt) == nil {
					if u := strings.TrimRight(strings.TrimSpace(opt.InternalURL), "/"); u != "" {
						out.InternalURL = u
					}
					if u := strings.TrimRight(strings.TrimSpace(opt.WOPBaseURL), "/"); u != "" {
						out.WOPBaseURL = u
					}
					if p := strings.TrimSpace(opt.Provider); p != "" {
						out.Provider = NormalizeProvider(p)
					}
				}
			}
		}
	}
	if out.InternalURL == "" {
		out.InternalURL = out.URL
	}
	if out.WOPBaseURL == "" {
		out.WOPBaseURL = strings.TrimRight(strings.TrimSpace(s.Cfg.PublicURL), "/")
	}
	if out.Provider == "" {
		out.Provider = "onlyoffice"
	}
	return out
}

// NormalizeProvider normalizes office provider selection to onlyoffice | collabora | both.
func NormalizeProvider(raw string) string {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "collabora":
		return "collabora"
	case "both":
		return "both"
	case "onlyoffice", "":
		return "onlyoffice"
	default:
		return "onlyoffice"
	}
}

func (s *Service) SignToken(claims TokenClaims) (string, error) {
	return SignToken(s.signingKey, claims)
}

func (s *Service) VerifyToken(tokenStr, fileID string) (TokenClaims, error) {
	return VerifyToken(s.signingKey, tokenStr, fileID, time.Now())
}

// CheckOrigin validates an incoming Origin header (when present) against the
// configured Collabora URL, PublicURL, and WOPBaseURL.
func (s *Service) CheckOrigin(r *http.Request, cfg RuntimeConfig) bool {
	origin := strings.TrimSpace(r.Header.Get("Origin"))
	if origin == "" {
		return true
	}
	ou, err := url.Parse(origin)
	if err != nil || ou.Host == "" {
		return false
	}
	for _, cand := range []string{cfg.URL, cfg.InternalURL, cfg.WOPBaseURL, s.Cfg.PublicURL} {
		if cand == "" {
			continue
		}
		if cu, err := url.Parse(cand); err == nil && strings.EqualFold(cu.Host, ou.Host) {
			return true
		}
	}
	return false
}
