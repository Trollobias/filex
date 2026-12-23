package collabora

import (
	"context"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"
)

const discoveryCacheTTL = 15 * time.Minute

type wopiDiscoveryXML struct {
	NetZone struct {
		Apps []struct {
			Name    string `xml:"name,attr"`
			Actions []struct {
				Name   string `xml:"name,attr"`
				Ext    string `xml:"ext,attr"`
				URLSrc string `xml:"urlsrc,attr"`
			} `xml:"action"`
		} `xml:"app"`
	} `xml:"net-zone"`
}

// DiscoveryEntry maps (ext, action) to Collabora's action URL.
type DiscoveryMap map[string]map[string]string // ext -> ("view"|"edit") -> urlsrc

type cachedDiscovery struct {
	baseURL   string
	fetchedAt time.Time
	actions   DiscoveryMap
}

// DiscoveryClient fetches and caches {COLLABORA_URL}/hosting/discovery.
type DiscoveryClient struct {
	HTTP *http.Client

	mu    sync.Mutex
	cache *cachedDiscovery
	ttl   time.Duration
}

func NewDiscoveryClient(client *http.Client) *DiscoveryClient {
	if client == nil {
		client = &http.Client{Timeout: 10 * time.Second}
	}
	return &DiscoveryClient{HTTP: client, ttl: discoveryCacheTTL}
}

// ActionURL resolves the Collabora iframe action URL for extension ext (no dot)
// and mode ("edit" or "view"). Falls back to "view" if "edit" is unavailable.
func (d *DiscoveryClient) ActionURL(ctx context.Context, baseURL, ext, mode string) (string, string, error) {
	baseURL = strings.TrimRight(strings.TrimSpace(baseURL), "/")
	if baseURL == "" {
		return "", "", errors.New("collabora: url is not configured")
	}
	actions, err := d.getOrFetch(ctx, baseURL)
	if err != nil {
		return "", "", err
	}
	ext = strings.ToLower(strings.TrimPrefix(strings.TrimSpace(ext), "."))
	byAction, ok := actions[ext]
	if !ok {
		return "", "", fmt.Errorf("collabora: unsupported extension %q", ext)
	}
	if mode == "edit" {
		if u := byAction["edit"]; u != "" {
			return stripQueryTemplate(u), "edit", nil
		}
	}
	if u := byAction["view"]; u != "" {
		return stripQueryTemplate(u), "view", nil
	}
	if u := byAction["edit"]; u != "" {
		return stripQueryTemplate(u), "edit", nil
	}
	return "", "", fmt.Errorf("collabora: no view/edit action for %q", ext)
}

func (d *DiscoveryClient) getOrFetch(ctx context.Context, baseURL string) (DiscoveryMap, error) {
	d.mu.Lock()
	if d.cache != nil && d.cache.baseURL == baseURL && time.Since(d.cache.fetchedAt) < d.ttl {
		actions := d.cache.actions
		d.mu.Unlock()
		return actions, nil
	}
	d.mu.Unlock()

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, baseURL+"/hosting/discovery", nil)
	if err != nil {
		return nil, err
	}
	resp, err := d.HTTP.Do(req)
	if err != nil {
		return nil, fmt.Errorf("collabora: discovery fetch: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("collabora: discovery returned %d", resp.StatusCode)
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if err != nil {
		return nil, fmt.Errorf("collabora: discovery read: %w", err)
	}
	actions, err := ParseDiscovery(raw)
	if err != nil {
		return nil, err
	}

	d.mu.Lock()
	d.cache = &cachedDiscovery{
		baseURL:   baseURL,
		fetchedAt: time.Now(),
		actions:   actions,
	}
	d.mu.Unlock()
	return actions, nil
}

// ParseDiscovery parses Collabora's /hosting/discovery XML into ext -> action -> urlsrc.
func ParseDiscovery(raw []byte) (DiscoveryMap, error) {
	var doc wopiDiscoveryXML
	if err := xml.Unmarshal(raw, &doc); err != nil {
		return nil, fmt.Errorf("collabora: invalid discovery xml: %w", err)
	}
	out := make(DiscoveryMap)
	for _, app := range doc.NetZone.Apps {
		for _, act := range app.Actions {
			ext := strings.ToLower(strings.TrimSpace(act.Ext))
			name := strings.ToLower(strings.TrimSpace(act.Name))
			if ext == "" || (name != "view" && name != "edit") || act.URLSrc == "" {
				continue
			}
			if out[ext] == nil {
				out[ext] = make(map[string]string)
			}
			if out[ext][name] == "" {
				out[ext][name] = act.URLSrc
			}
		}
	}
	return out, nil
}

func stripQueryTemplate(raw string) string {
	u, err := url.Parse(raw)
	if err != nil {
		return raw
	}
	// Collabora's urlsrc often ends with `<rs=...>`, e.g. `...?<rs=DC_LLCC&>`
	q := u.Query()
	for k := range q {
		if strings.HasPrefix(k, "<") || strings.HasSuffix(k, ">") || strings.Contains(q.Get(k), "<") || strings.Contains(q.Get(k), ">") {
			q.Del(k)
		}
	}
	u.RawQuery = q.Encode()
	return strings.TrimSuffix(u.String(), "?")
}
