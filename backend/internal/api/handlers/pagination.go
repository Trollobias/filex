package handlers

import (
	"encoding/base64"
	"encoding/json"
	"net/http"
	"strconv"
	"strings"

	"github.com/brf-tech/filex/backend/internal/listorder"
)

const maxListingPageLimit = 1000

// listingCursor is an opaque keyset pagination cursor for directory listings.
type listingCursor struct {
	Sort string `json:"s"`
	Dir  bool   `json:"d"`
	Name string `json:"n"`
	ID   int64  `json:"id,omitempty"`
}

func parseListingPage(r *http.Request) (limit int, cursor *listingCursor) {
	if r == nil {
		return 0, nil
	}
	q := r.URL.Query()
	if rawLimit := strings.TrimSpace(q.Get("limit")); rawLimit != "" {
		if v, err := strconv.Atoi(rawLimit); err == nil && v > 0 {
			if v > maxListingPageLimit {
				v = maxListingPageLimit
			}
			limit = v
		}
	}
	if rawCur := strings.TrimSpace(q.Get("cursor")); rawCur != "" {
		if b, err := base64.RawURLEncoding.DecodeString(rawCur); err == nil {
			var c listingCursor
			if err := json.Unmarshal(b, &c); err == nil {
				cursor = &c
			}
		}
	}
	return limit, cursor
}

func encodeListingCursor(order listorder.Order, entry map[string]any) string {
	name, _ := entry["basename"].(string)
	isDir := entry["type"] == "dir"
	var id int64
	switch v := entry["id"].(type) {
	case int64:
		id = v
	case int:
		id = int64(v)
	case float64:
		id = int64(v)
	}
	b, err := json.Marshal(listingCursor{
		Sort: string(order.Key),
		Dir:  isDir,
		Name: name,
		ID:   id,
	})
	if err != nil {
		return ""
	}
	return base64.RawURLEncoding.EncodeToString(b)
}

// paginateEntries applies cursor/keyset pagination to an already-sorted listing.
// Returns (pageSlice, nextCursor, hasMore). When limit <= 0, returns entries unchanged.
func paginateEntries(entries []map[string]any, order listorder.Order, limit int, cursor *listingCursor) ([]map[string]any, string, bool) {
	if limit <= 0 {
		return entries, "", false
	}
	start := 0
	if cursor != nil && cursor.Sort == string(order.Key) {
		for i, e := range entries {
			name, _ := e["basename"].(string)
			isDir := e["type"] == "dir"
			if isDir == cursor.Dir && name == cursor.Name {
				start = i + 1
				break
			}
		}
	}
	if start >= len(entries) {
		return []map[string]any{}, "", false
	}
	end := start + limit
	hasMore := false
	nextCursor := ""
	if end < len(entries) {
		hasMore = true
		nextCursor = encodeListingCursor(order, entries[end-1])
	} else {
		end = len(entries)
	}
	return entries[start:end], nextCursor, hasMore
}
