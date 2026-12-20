package handlers

import (
	"context"
	"path"
	"strings"
	"sync/atomic"
	"time"

	"github.com/brf-tech/filex/backend/internal/acl"
	"github.com/brf-tech/filex/backend/internal/auth"
	"github.com/brf-tech/filex/backend/internal/memcache"
	"github.com/brf-tech/filex/backend/internal/model"
	"github.com/brf-tech/filex/backend/internal/storage"
)

const (
	defaultDirCacheTTL    = 15 * time.Second
	defaultDirCacheMax    = 2048
	defaultAccessCacheTTL = 15 * time.Second
	defaultAccessCacheMax = 4096
)

type dirCacheKey struct {
	storageID    int64
	userID       int64
	credGen      int64
	aclVersion   int64
	cacheVersion int64
	dir          string
	dirsOnly     bool
}

type cachedDirEntries struct {
	entries []map[string]any
	objs    []storage.Object
}

type smbAccessKey struct {
	storageID    int64
	userID       int64
	credGen      int64
	aclVersion   int64
	cacheVersion int64
	path         string
}

// DirCache holds bounded, TTL-expiring per-user directory listing metadata and
// per-user SMB path-access verdicts in RAM (never writing manifests onto SMB
// shares). Keys include (storage_id, user_id, cred_gen, acl_version, cache_version, path).
type DirCache struct {
	dirs    *memcache.Cache[dirCacheKey, cachedDirEntries]
	access  *memcache.Cache[smbAccessKey, bool]
	version atomic.Int64
	// CredGen optionally resolves the user's current SMB credential_generation
	// so rotated credentials never reuse stale cached listings or verdicts.
	CredGen func(ctx context.Context, userID int64) int64
}

// NewDirCache constructs a DirCache with default TTL and entry bounds.
func NewDirCache(ttl time.Duration) *DirCache {
	if ttl <= 0 {
		ttl = defaultDirCacheTTL
	}
	return &DirCache{
		dirs: memcache.New[dirCacheKey, cachedDirEntries](memcache.Options{
			MaxEntries: defaultDirCacheMax,
			TTL:        ttl,
		}),
		access: memcache.New[smbAccessKey, bool](memcache.Options{
			MaxEntries: defaultAccessCacheMax,
			TTL:        defaultAccessCacheTTL,
		}),
	}
}

// Version returns the current cache epoch.
func (c *DirCache) Version() int64 {
	if c == nil {
		return 0
	}
	return c.version.Load()
}

// Bump advances the cache epoch, immediately invalidating all cached entries.
func (c *DirCache) Bump() int64 {
	if c == nil {
		return 0
	}
	return c.version.Add(1)
}

// InvalidateUser invalidates cached directory listings and SMB access verdicts
// for userID (conservatively advancing the epoch so stale entries cannot survive).
func (c *DirCache) InvalidateUser(_ int64) {
	c.Bump()
}

func (c *DirCache) credGenFor(ctx context.Context, userID int64) int64 {
	if ctx != nil {
		if ctxVal := ctx.Value(credGenCtxKey{}); ctxVal != nil {
			if g, ok := ctxVal.(int64); ok {
				return g
			}
		}
	}
	if c != nil && c.CredGen != nil && userID > 0 {
		return c.CredGen(ctx, userID)
	}
	return 0
}

func (c *DirCache) getDir(k dirCacheKey) (cachedDirEntries, bool) {
	if c == nil || c.dirs == nil {
		return cachedDirEntries{}, false
	}
	return c.dirs.Get(k)
}

func (c *DirCache) putDir(k dirCacheKey, val cachedDirEntries) {
	if c == nil || c.dirs == nil {
		return
	}
	// Store shallow copies so callers cannot mutate cached slices.
	cp := cachedDirEntries{
		entries: append([]map[string]any(nil), val.entries...),
		objs:    append([]storage.Object(nil), val.objs...),
	}
	c.dirs.Put(k, cp)
}

// checkSMBAccess verifies that the caller's own SMB session can Stat rel on a
// per-user SMB storage, caching positive/negative verdicts briefly keyed by
// (storage_id, user_id, cred_gen, acl_version, cache_version, path).
// Returns (allowed, err). Errors such as smbvault.ErrVaultRequired fail closed.
func checkSMBAccess(ctx context.Context, cache *DirCache, aclRes *acl.Resolver, resolver func(int64) (storage.Driver, error), s *model.Storage, rel string) (bool, error) {
	if s == nil || !storage.IsPerUserSMB(s.Driver, s.ConfigJSON) {
		return true, nil
	}
	u := auth.UserFrom(ctx)
	if u == nil || u.ID <= 0 {
		return false, nil
	}
	if resolver == nil {
		return false, nil
	}
	clean := strings.Trim(path.Clean("/"+rel), "/")
	if clean == "." {
		clean = ""
	}
	var ver int64
	if aclRes != nil {
		ver = aclRes.ACLVersion()
	}
	credGen := cache.credGenFor(ctx, u.ID)
	key := smbAccessKey{
		storageID:    s.ID,
		userID:       u.ID,
		credGen:      credGen,
		aclVersion:   ver,
		cacheVersion: cache.Version(),
		path:         clean,
	}
	if cache != nil && cache.access != nil {
		if ok, hit := cache.access.Get(key); hit {
			return ok, nil
		}
	}
	drv, err := resolver(s.ID)
	if err != nil {
		return false, err
	}
	_, err = drv.Stat(ctx, clean)
	if err != nil {
		if cache != nil && cache.access != nil && isAccessDeniedErr(err) {
			cache.access.Put(key, false)
		}
		if isAccessDeniedErr(err) || err == storage.ErrNotFound {
			return false, nil
		}
		return false, err
	}
	if cache != nil && cache.access != nil {
		cache.access.Put(key, true)
	}
	return true, nil
}

type credGenCtxKey struct{}

func isAccessDeniedErr(err error) bool {
	if err == nil {
		return false
	}
	return strings.Contains(err.Error(), storage.ErrPermission.Error()) ||
		strings.Contains(strings.ToUpper(err.Error()), "ACCESS_DENIED")
}
