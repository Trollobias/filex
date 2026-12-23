package collabora

import (
	"strconv"
	"sync"
	"time"
)

const defaultLockTTL = 30 * time.Minute

type lockEntry struct {
	id        string
	expiresAt time.Time
}

// LockStore manages short-lived in-memory WOPI file locks per (storageID, path).
type LockStore struct {
	mu    sync.Mutex
	locks map[string]lockEntry
	ttl   time.Duration
}

func NewLockStore() *LockStore {
	return &LockStore{
		locks: make(map[string]lockEntry),
		ttl:   defaultLockTTL,
	}
}

func lockKey(storageID int64, rel string) string {
	return strconv.FormatInt(storageID, 10) + ":" + rel
}

func (s *LockStore) pruneLocked(key string, now time.Time) (lockEntry, bool) {
	e, ok := s.locks[key]
	if !ok {
		return lockEntry{}, false
	}
	if now.After(e.expiresAt) {
		delete(s.locks, key)
		return lockEntry{}, false
	}
	return e, true
}

// Lock acquires or refreshes a lock. Returns (currentLock, true) on success,
// or (existingLock, false) when held by a different lock ID.
func (s *LockStore) Lock(storageID int64, rel, lockID string, now time.Time) (string, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	key := lockKey(storageID, rel)
	if cur, ok := s.pruneLocked(key, now); ok {
		if cur.id != lockID {
			return cur.id, false
		}
	}
	s.locks[key] = lockEntry{id: lockID, expiresAt: now.Add(s.ttl)}
	return lockID, true
}

// GetLock returns the active lock ID, or "" if unlocked.
func (s *LockStore) GetLock(storageID int64, rel string, now time.Time) string {
	s.mu.Lock()
	defer s.mu.Unlock()
	cur, ok := s.pruneLocked(lockKey(storageID, rel), now)
	if !ok {
		return ""
	}
	return cur.id
}

// RefreshLock extends an existing matching lock. Returns (currentLock, true) on
// success, or (existingLock, false) on mismatch or missing lock.
func (s *LockStore) RefreshLock(storageID int64, rel, lockID string, now time.Time) (string, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	key := lockKey(storageID, rel)
	cur, ok := s.pruneLocked(key, now)
	if !ok {
		return "", false
	}
	if cur.id != lockID {
		return cur.id, false
	}
	s.locks[key] = lockEntry{id: lockID, expiresAt: now.Add(s.ttl)}
	return lockID, true
}

// Unlock releases a matching lock. Returns (currentLock, true) on success, or
// (existingLock, false) when locked by another ID or unlocked.
func (s *LockStore) Unlock(storageID int64, rel, lockID string, now time.Time) (string, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	key := lockKey(storageID, rel)
	cur, ok := s.pruneLocked(key, now)
	if !ok {
		return "", false
	}
	if cur.id != lockID {
		return cur.id, false
	}
	delete(s.locks, key)
	return "", true
}

// CheckPut verifies whether PutFile is permitted given X-WOPI-Lock.
// Unlocked files allow PutFile unconditionally; locked files require matching lockID.
func (s *LockStore) CheckPut(storageID int64, rel, lockID string, now time.Time) (string, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	cur, ok := s.pruneLocked(lockKey(storageID, rel), now)
	if !ok {
		return "", true
	}
	if cur.id != lockID {
		return cur.id, false
	}
	return cur.id, true
}
