package smb

import (
	"context"
	"sync"
	"time"

	"github.com/brf-tech/filex/backend/internal/storage/stall"
)

// PoolKey uniquely isolates an SMB connection/session inside Pool.
// Because go-smb2 binds one SMB session per TCP connection, keying by
// (storage_id, user_id, effective_smb_username, credential_generation) prevents
// any cross-user or stale-credential session reuse.
type PoolKey struct {
	StorageID            int64
	UserID               int64
	EffectiveSMBUsername string
	CredentialGeneration int64
}

type poolEntry struct {
	one      *stall.One[*session]
	lastUsed time.Time
}

// Pool manages isolated per-user SMB sessions with idle eviction and a hard
// session ceiling.
type Pool struct {
	IdleTTL     time.Duration
	MaxSessions int
	now         func() time.Time

	mu      sync.Mutex
	entries map[PoolKey]*poolEntry
}

// NewPool creates an SMB session pool with sane defaults for multi-user NAS use.
func NewPool(idleTTL time.Duration, maxSessions int) *Pool {
	if idleTTL <= 0 {
		idleTTL = 5 * time.Minute
	}
	if maxSessions <= 0 {
		maxSessions = 128
	}
	return &Pool{
		IdleTTL:     idleTTL,
		MaxSessions: maxSessions,
		now:         time.Now,
		entries:     map[PoolKey]*poolEntry{},
	}
}

// Current returns the live session for key, dialing a new one via dial if none
// is active. Evicts expired idle entries opportunistically.
func (p *Pool) Current(ctx context.Context, key PoolKey, dial func(context.Context) (*session, error)) (*session, error) {
	if p == nil {
		return dial(ctx)
	}
	p.mu.Lock()
	p.evictIdleLocked()
	e, ok := p.entries[key]
	if !ok {
		if len(p.entries) >= p.MaxSessions {
			p.evictOldestLocked()
		}
		e = &poolEntry{one: &stall.One[*session]{}, lastUsed: p.now()}
		p.entries[key] = e
	} else {
		e.lastUsed = p.now()
	}
	one := e.one
	p.mu.Unlock()
	return one.Current(ctx, dial)
}

// Drop retires session s if it is currently held under key, closing its socket.
func (p *Pool) Drop(key PoolKey, s *session) {
	if p == nil {
		if s != nil {
			s.close()
		}
		return
	}
	p.mu.Lock()
	e, ok := p.entries[key]
	p.mu.Unlock()
	if ok {
		e.one.Forget(s)
	}
	if s != nil {
		s.close()
	}
}

// EvictUser closes and removes all SMB sessions belonging to userID (e.g. on
// logout or SMB vault credential update/delete).
func (p *Pool) EvictUser(userID int64) int {
	if p == nil || userID <= 0 {
		return 0
	}
	var toClose []*session
	p.mu.Lock()
	for k, e := range p.entries {
		if k.UserID == userID {
			if s, ok := e.one.Take(); ok {
				toClose = append(toClose, s)
			}
			delete(p.entries, k)
		}
	}
	p.mu.Unlock()
	for _, s := range toClose {
		s.close()
	}
	return len(toClose)
}

// EvictStorage closes and removes all SMB sessions for storageID (e.g. storage
// edit or removal).
func (p *Pool) EvictStorage(storageID int64) int {
	if p == nil || storageID <= 0 {
		return 0
	}
	var toClose []*session
	p.mu.Lock()
	for k, e := range p.entries {
		if k.StorageID == storageID {
			if s, ok := e.one.Take(); ok {
				toClose = append(toClose, s)
			}
			delete(p.entries, k)
		}
	}
	p.mu.Unlock()
	for _, s := range toClose {
		s.close()
	}
	return len(toClose)
}

// CloseAll closes and removes every session in the pool.
func (p *Pool) CloseAll() {
	if p == nil {
		return
	}
	var toClose []*session
	p.mu.Lock()
	for k, e := range p.entries {
		if s, ok := e.one.Take(); ok {
			toClose = append(toClose, s)
		}
		delete(p.entries, k)
	}
	p.mu.Unlock()
	for _, s := range toClose {
		s.close()
	}
}

// Len returns the number of pooled key slots.
func (p *Pool) Len() int {
	if p == nil {
		return 0
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	return len(p.entries)
}

func (p *Pool) evictIdleLocked() {
	cutoff := p.now().Add(-p.IdleTTL)
	for k, e := range p.entries {
		if e.lastUsed.Before(cutoff) {
			if s, ok := e.one.Take(); ok {
				go s.close()
			}
			delete(p.entries, k)
		}
	}
}

func (p *Pool) evictOldestLocked() {
	var (
		oldestKey PoolKey
		oldestAt  time.Time
		found     bool
	)
	for k, e := range p.entries {
		if !found || e.lastUsed.Before(oldestAt) {
			oldestKey = k
			oldestAt = e.lastUsed
			found = true
		}
	}
	if found {
		if s, ok := p.entries[oldestKey].one.Take(); ok {
			go s.close()
		}
		delete(p.entries, oldestKey)
	}
}
