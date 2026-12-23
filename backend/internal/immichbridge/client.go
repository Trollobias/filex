package immichbridge

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// Client talks strictly to the official Immich REST API. It never touches
// Immich's PostgreSQL database.
type Client struct {
	BaseURL string
	APIKey  string
	HTTP    *http.Client
}

// NewClient creates an Immich REST API client.
func NewClient(baseURL, apiKey string, timeout time.Duration) *Client {
	if timeout <= 0 {
		timeout = 3 * time.Second
	}
	return &Client{
		BaseURL: strings.TrimRight(strings.TrimSpace(baseURL), "/"),
		APIKey:  strings.TrimSpace(apiKey),
		HTTP:    &http.Client{Timeout: timeout},
	}
}

// Asset is the subset of an Immich asset returned by search/lookup.
type Asset struct {
	ID           string    `json:"id"`
	OriginalPath string    `json:"originalPath"`
	Checksum     string    `json:"checksum"`
	IsFavorite   bool      `json:"isFavorite"`
	IsArchived   bool      `json:"isArchived"`
	ExifInfo     *ExifInfo `json:"exifInfo,omitempty"`
	Tags         []Tag     `json:"tags,omitempty"`
}

type ExifInfo struct {
	Description string `json:"description"`
}

type Tag struct {
	ID    string `json:"id"`
	Name  string `json:"name"`
	Value string `json:"value"`
}

type Album struct {
	ID        string `json:"id"`
	AlbumName string `json:"albumName"`
}

type User struct {
	ID    string `json:"id"`
	Email string `json:"email"`
	Name  string `json:"name"`
}

// AssetSnapshot holds DB-only metadata snapshotted before a file move.
type AssetSnapshot struct {
	AssetID     string   `json:"assetId"`
	AlbumIDs    []string `json:"albumIds,omitempty"`
	Description string   `json:"description,omitempty"`
	IsFavorite  bool     `json:"isFavorite,omitempty"`
	IsArchived  bool     `json:"isArchived,omitempty"`
	TagIDs      []string `json:"tagIds,omitempty"`
}

// UpdateAssetRequest matches PUT /api/assets/{id}.
type UpdateAssetRequest struct {
	Description *string `json:"description,omitempty"`
	IsFavorite  *bool   `json:"isFavorite,omitempty"`
	IsArchived  *bool   `json:"isArchived,omitempty"`
}

// LookupAssetByOriginalPath searches Immich for an asset matching originalPath
// inside libraryID via POST /api/search/metadata.
func (c *Client) LookupAssetByOriginalPath(ctx context.Context, libraryID, originalPath string) (*Asset, error) {
	payload := map[string]any{
		"originalPath": originalPath,
		"withExif":     true,
		"size":         10,
	}
	if libraryID != "" {
		payload["libraryId"] = libraryID
	}
	var resp struct {
		Assets struct {
			Items []Asset `json:"items"`
		} `json:"assets"`
	}
	if err := c.doJSON(ctx, http.MethodPost, "/api/search/metadata", payload, &resp); err != nil {
		return nil, err
	}
	for i := range resp.Assets.Items {
		if resp.Assets.Items[i].OriginalPath == originalPath {
			return &resp.Assets.Items[i], nil
		}
	}
	return nil, nil
}

// GetAssetAlbums returns the albums containing assetID via GET /api/albums?assetId=...
func (c *Client) GetAssetAlbums(ctx context.Context, assetID string) ([]Album, error) {
	var albums []Album
	if err := c.doJSON(ctx, http.MethodGet, "/api/albums?assetId="+url.QueryEscape(assetID), nil, &albums); err != nil {
		return nil, err
	}
	return albums, nil
}

// ScanLibrary triggers POST /api/libraries/{id}/scan.
func (c *Client) ScanLibrary(ctx context.Context, libraryID string) error {
	return c.doJSON(ctx, http.MethodPost, "/api/libraries/"+url.PathEscape(libraryID)+"/scan", map[string]any{}, nil)
}

// UpdateAsset replays DB-only metadata via PUT /api/assets/{id}.
func (c *Client) UpdateAsset(ctx context.Context, assetID string, req UpdateAssetRequest) error {
	return c.doJSON(ctx, http.MethodPut, "/api/assets/"+url.PathEscape(assetID), req, nil)
}

// AddAssetsToAlbum replays album memberships via PUT /api/albums/{id}/assets.
func (c *Client) AddAssetsToAlbum(ctx context.Context, albumID string, assetIDs []string) error {
	if len(assetIDs) == 0 {
		return nil
	}
	return c.doJSON(ctx, http.MethodPut, "/api/albums/"+url.PathEscape(albumID)+"/assets", map[string]any{
		"ids": assetIDs,
	}, nil)
}

// ListAlbums lists albums via GET /api/albums.
func (c *Client) ListAlbums(ctx context.Context) ([]Album, error) {
	var albums []Album
	if err := c.doJSON(ctx, http.MethodGet, "/api/albums", nil, &albums); err != nil {
		return nil, err
	}
	return albums, nil
}

// CreateAlbum creates an album via POST /api/albums.
func (c *Client) CreateAlbum(ctx context.Context, name string) (*Album, error) {
	var out Album
	if err := c.doJSON(ctx, http.MethodPost, "/api/albums", map[string]any{
		"albumName": name,
	}, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// ListUsers lists Immich users via GET /api/users.
func (c *Client) ListUsers(ctx context.Context) ([]User, error) {
	var users []User
	if err := c.doJSON(ctx, http.MethodGet, "/api/users", nil, &users); err != nil {
		return nil, err
	}
	return users, nil
}

// AddAlbumUsers shares an album with Immich users via PUT /api/albums/{id}/users.
func (c *Client) AddAlbumUsers(ctx context.Context, albumID string, userIDs []string, role string) error {
	if len(userIDs) == 0 {
		return nil
	}
	if role == "" {
		role = "viewer"
	}
	items := make([]map[string]string, 0, len(userIDs))
	for _, uid := range userIDs {
		items = append(items, map[string]string{"userId": uid, "role": role})
	}
	return c.doJSON(ctx, http.MethodPut, "/api/albums/"+url.PathEscape(albumID)+"/users", map[string]any{
		"albumUsers": items,
	}, nil)
}

func (c *Client) doJSON(ctx context.Context, method, pathStr string, body any, out any) error {
	if c.BaseURL == "" || c.APIKey == "" {
		return fmt.Errorf("immich client not configured")
	}
	var reader io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			return err
		}
		reader = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, c.BaseURL+pathStr, reader)
	if err != nil {
		return err
	}
	req.Header.Set("x-api-key", c.APIKey)
	req.Header.Set("Accept", "application/json")
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := c.HTTP.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 2<<20))
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("immich %s %s: status %d", method, pathStr, resp.StatusCode)
	}
	if out != nil && len(bytes.TrimSpace(raw)) > 0 {
		if err := json.Unmarshal(raw, out); err != nil {
			return fmt.Errorf("immich %s %s decode: %w", method, pathStr, err)
		}
	}
	return nil
}
