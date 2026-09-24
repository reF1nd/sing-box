//go:build linux

package process

import (
	"context"
	"fmt"
	"sync"
	"time"

	C "github.com/sagernet/sing-box/constant"
)

const (
	processPathLifetime     = time.Second
	processPathMissLifetime = 200 * time.Millisecond
	processPathCapacity     = 64
	processPathMissCapacity = 256
)

type processPathSnapshot struct {
	seq     uint64
	paths   map[uint32][]string
	expires time.Time
}

type processPathKey struct{ inode, uid uint32 }

type processPathScan struct {
	scope      uint32
	generation uint64
	seq        uint64
	done       chan struct{}
	snapshot   processPathSnapshot
	err        error
}

// Snapshots cache positive matches only. An inode absent from an old snapshot
// may be a newly created socket, so required lookups must refresh that scope.
// Negative entries refer only to an inode explicitly searched by a caller.
// At most one procfs scan runs at a time across all scopes.
type processPathCache struct {
	access     sync.Mutex
	snapshots  map[uint32]processPathSnapshot
	misses     map[processPathKey]time.Time
	activeScan *processPathScan
	ctx        context.Context
	cancel     context.CancelFunc
	generation uint64
	scanSeq    uint64
	closed     bool
	isAndroid  bool
	now        func() time.Time
	build      func(context.Context, uint32) (map[uint32][]string, error)
	onJoinScan func(seq uint64)
}

func newProcessPathCache(build func(context.Context, uint32) (map[uint32][]string, error)) *processPathCache {
	c := &processPathCache{isAndroid: C.IsAndroid, now: time.Now, build: build}
	c.reset()
	return c
}

func (c *processPathCache) reset() {
	c.access.Lock()
	defer c.access.Unlock()
	if c.closed {
		return
	}
	if c.cancel != nil {
		c.cancel()
	}
	c.ctx, c.cancel = context.WithCancel(context.Background())
	c.generation++
	c.snapshots = make(map[uint32]processPathSnapshot)
	c.misses = make(map[processPathKey]time.Time)
	c.activeScan = nil
}

func (c *processPathCache) close() {
	c.access.Lock()
	defer c.access.Unlock()
	c.closed = true
	c.cancel()
	c.activeScan = nil
	clear(c.snapshots)
	clear(c.misses)
}

func (c *processPathCache) cached(inode, uid uint32) []string {
	c.access.Lock()
	defer c.access.Unlock()
	return c.cachedLocked(inode, uid)
}

func (c *processPathCache) cachedLocked(inode, uid uint32) []string {
	for _, scope := range c.scopes(uid) {
		if entry, ok := c.snapshots[scope]; ok && c.now().Before(entry.expires) {
			if paths := entry.paths[inode]; len(paths) > 0 {
				return paths
			}
		}
	}
	return nil
}

func (c *processPathCache) find(ctx context.Context, inode, uid uint32, required bool) ([]string, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	c.access.Lock()
	if c.closed {
		c.access.Unlock()
		return nil, context.Canceled
	}
	if paths := c.cachedLocked(inode, uid); len(paths) > 0 {
		c.access.Unlock()
		return paths, nil
	}
	key := processPathKey{inode, uid}
	if until, ok := c.misses[key]; ok && c.now().Before(until) {
		c.access.Unlock()
		return nil, processPathNotFound(inode, uid)
	}
	generation := c.generation
	c.access.Unlock()
	complete := true
	// A socket UID can differ from the UID of its holder (privilege drops,
	// descriptor passing). Preserve the all-process fallback on non-Android Linux.
	for _, scope := range c.scopes(uid) {
		paths, scanned, err := c.scan(ctx, scope, inode, uid, required, generation)
		if err != nil {
			return nil, err
		}
		if len(paths) > 0 {
			return paths, nil
		}
		complete = complete && scanned
	}
	c.access.Lock()
	if complete && generation == c.generation && !c.closed {
		if len(c.misses) >= processPathMissCapacity {
			for k := range c.misses {
				delete(c.misses, k)
				break
			}
		}
		c.misses[key] = c.now().Add(processPathMissLifetime)
	}
	c.access.Unlock()
	return nil, processPathNotFound(inode, uid)
}

func (c *processPathCache) scan(ctx context.Context, scope, inode, uid uint32, required bool, generation uint64) ([]string, bool, error) {
	var minSeq uint64
	for {
		c.access.Lock()
		if c.closed || c.generation != generation {
			c.access.Unlock()
			return nil, false, context.Canceled
		}
		if minSeq == 0 {
			minSeq = c.scanSeq + 1
		}
		if paths := c.cachedLocked(inode, uid); len(paths) > 0 {
			c.access.Unlock()
			return paths, true, nil
		}
		if entry, ok := c.snapshots[scope]; ok && c.now().Before(entry.expires) {
			if paths := entry.paths[inode]; len(paths) > 0 {
				c.access.Unlock()
				return paths, true, nil
			}
			// Logging may reuse the snapshot, but a path rule must not interpret
			// this unsearched inode as an authoritative negative result.
			if !required {
				c.access.Unlock()
				return nil, false, nil
			}
			if entry.seq >= minSeq {
				c.access.Unlock()
				return nil, true, nil
			}
		}
		scanContext := c.ctx
		if c.activeScan != nil {
			active := c.activeScan
			sameScope := active.scope == scope && active.generation == generation
			onJoinScan := c.onJoinScan
			c.access.Unlock()
			if onJoinScan != nil {
				onJoinScan(active.seq)
			}
			select {
			case <-ctx.Done():
				return nil, false, ctx.Err()
			case <-scanContext.Done():
				return nil, false, scanContext.Err()
			case <-active.done:
				if err := ctx.Err(); err != nil {
					return nil, false, err
				}
				if err := scanContext.Err(); err != nil {
					return nil, false, err
				}
				if active.err == nil && (active.scope == processScanAllUsers || active.scope == uid) {
					if paths := active.snapshot.paths[inode]; len(paths) > 0 {
						return paths, true, nil
					}
				}
				if sameScope {
					if active.err != nil {
						return nil, false, active.err
					}
					if !required {
						return nil, false, nil
					}
					if active.seq >= minSeq {
						return nil, true, nil
					}
				}
				continue
			}
		}
		c.scanSeq++
		scan := &processPathScan{
			scope:      scope,
			generation: generation,
			seq:        c.scanSeq,
			done:       make(chan struct{}),
		}
		c.activeScan = scan
		c.access.Unlock()
		go c.runScan(scanContext, scope, generation, scan)
		select {
		case <-ctx.Done():
			return nil, false, ctx.Err()
		case <-scanContext.Done():
			return nil, false, scanContext.Err()
		case <-scan.done:
			if err := ctx.Err(); err != nil {
				return nil, false, err
			}
			if err := scanContext.Err(); err != nil {
				return nil, false, err
			}
			return scan.snapshot.paths[inode], scan.err == nil, scan.err
		}
	}
}

func (c *processPathCache) runScan(ctx context.Context, scope uint32, generation uint64, scan *processPathScan) {
	paths, err := c.build(ctx, scope)
	c.access.Lock()
	if c.activeScan == scan {
		c.activeScan = nil
	}
	if err == nil && !c.closed && generation == c.generation {
		snapshot := processPathSnapshot{seq: scan.seq, paths: paths, expires: c.now().Add(processPathLifetime)}
		scan.snapshot = snapshot
		if len(c.snapshots) >= processPathCapacity {
			c.evictSnapshotsLocked()
		}
		c.snapshots[scope] = snapshot
	} else {
		scan.err = err
	}
	c.access.Unlock()
	close(scan.done)
}

func (c *processPathCache) evictSnapshotsLocked() {
	now := c.now()
	for scope, entry := range c.snapshots {
		if !now.Before(entry.expires) {
			delete(c.snapshots, scope)
		}
	}
	for len(c.snapshots) >= processPathCapacity {
		for scope := range c.snapshots {
			delete(c.snapshots, scope)
			break
		}
	}
}

func (c *processPathCache) scopes(uid uint32) []uint32 {
	if c.isAndroid {
		return []uint32{uid}
	}
	return []uint32{uid, processScanAllUsers}
}

func processPathNotFound(inode, uid uint32) error {
	return fmt.Errorf("%w: uid(%d), inode(%d)", ErrNotFound, uid, inode)
}
