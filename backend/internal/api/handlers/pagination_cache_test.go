package handlers

import (
	"context"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/brf-tech/filex/backend/internal/listorder"
	"github.com/brf-tech/filex/backend/internal/model"
)

func TestPaginationCursorKeyset(t *testing.T) {
	entries := []map[string]any{
		{"type": "dir", "basename": "alpha"},
		{"type": "dir", "basename": "beta"},
		{"type": "file", "basename": "a.txt"},
		{"type": "file", "basename": "b.txt"},
		{"type": "file", "basename": "c.txt"},
	}
	order := listorder.Default

	page1, cur1, more1 := paginateEntries(entries, order, 2, nil)
	if !more1 || cur1 == "" || len(page1) != 2 {
		t.Fatalf("unexpected page1: len=%d more=%v cur=%q", len(page1), more1, cur1)
	}
	if page1[0]["basename"] != "alpha" || page1[1]["basename"] != "beta" {
		t.Fatalf("page1 entries wrong: %+v", page1)
	}

	req2 := httptest.NewRequest("GET", "/api/files/manager?action=index&limit=2&cursor="+cur1, nil)
	limit2, decoded2 := parseListingPage(req2)
	page2, cur2, more2 := paginateEntries(entries, order, limit2, decoded2)
	if !more2 || cur2 == "" || len(page2) != 2 {
		t.Fatalf("unexpected page2: len=%d more=%v cur=%q", len(page2), more2, cur2)
	}
	if page2[0]["basename"] != "a.txt" || page2[1]["basename"] != "b.txt" {
		t.Fatalf("page2 entries wrong: %+v", page2)
	}

	req3 := httptest.NewRequest("GET", "/api/files/manager?action=index&limit=2&cursor="+cur2, nil)
	limit3, decoded3 := parseListingPage(req3)
	page3, cur3, more3 := paginateEntries(entries, order, limit3, decoded3)
	if more3 || cur3 != "" || len(page3) != 1 || page3[0]["basename"] != "c.txt" {
		t.Fatalf("unexpected page3: len=%d more=%v cur=%q entries=%+v", len(page3), more3, cur3, page3)
	}

	// Unbounded listing (limit=0) returns everything untouched.
	all, curAll, moreAll := paginateEntries(entries, order, 0, nil)
	if moreAll || curAll != "" || len(all) != len(entries) {
		t.Fatalf("limit=0 must return all entries untouched")
	}
}

func TestDirCacheIsolationAndACLVersionInvalidation(t *testing.T) {
	c := NewDirCache(time.Minute)

	kUser1V1 := dirCacheKey{storageID: 1, userID: 10, credGen: 1, aclVersion: 1, dir: "media"}
	kUser2V1 := dirCacheKey{storageID: 1, userID: 20, credGen: 1, aclVersion: 1, dir: "media"}
	kUser1V2 := dirCacheKey{storageID: 1, userID: 10, credGen: 1, aclVersion: 2, dir: "media"}

	c.putDir(kUser1V1, cachedDirEntries{entries: []map[string]any{{"basename": "alice.jpg"}}})
	if got, hit := c.getDir(kUser1V1); !hit || len(got.entries) != 1 {
		t.Fatalf("expected hit for user 1 v1")
	}
	if _, hit := c.getDir(kUser2V1); hit {
		t.Fatalf("cache must NOT leak user 1 listing to user 2")
	}
	if _, hit := c.getDir(kUser1V2); hit {
		t.Fatalf("acl_version bump must invalidate cached directory listing")
	}
}

type blockingThumbPipeline struct {
	started atomic.Int32
	active  atomic.Int32
	maxSeen atomic.Int32
	release chan struct{}
	wg      sync.WaitGroup
}

func (b *blockingThumbPipeline) GenerateThumb(_ context.Context, _ *model.Node) error {
	b.started.Add(1)
	cur := b.active.Add(1)
	for {
		prev := b.maxSeen.Load()
		if cur <= prev || b.maxSeen.CompareAndSwap(prev, cur) {
			break
		}
	}
	defer b.active.Add(-1)
	defer b.wg.Done()
	<-b.release
	return nil
}

func TestDispatchThumbBoundedSemaphore(t *testing.T) {
	p := &blockingThumbPipeline{release: make(chan struct{})}
	p.wg.Add(4)
	for i := 0; i < 12; i++ {
		dispatchThumb(p, &model.Node{ID: int64(i + 1)})
	}
	// Give accepted goroutines a moment to enter GenerateThumb.
	time.Sleep(30 * time.Millisecond)
	close(p.release)
	p.wg.Wait()

	if got := p.started.Load(); got != 4 {
		t.Fatalf("expected semaphore cap of 4 goroutines, started=%d", got)
	}
	if got := p.maxSeen.Load(); got > 4 {
		t.Fatalf("expected max concurrency <= 4, got %d", got)
	}
}
