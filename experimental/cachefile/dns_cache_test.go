package cachefile

import (
	"net/netip"
	"path/filepath"
	"testing"
	"time"

	"github.com/sagernet/bbolt"
	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing/common/logger"

	"github.com/stretchr/testify/require"
)

func newDNSCacheTestCache(t *testing.T) *CacheFile {
	t.Helper()

	database, err := bbolt.Open(filepath.Join(t.TempDir(), "cache.db"), 0o600, nil)
	require.NoError(t, err)
	t.Cleanup(func() {
		require.NoError(t, database.Close())
	})
	cache := &CacheFile{
		DB:      database,
		logger:  logger.NOP(),
		pending: newPendingWrites(),
	}
	require.NoError(t, cache.loadFakeIP(database))
	return cache
}

func TestDNSCacheFlushFailurePreservesPendingValue(t *testing.T) {
	t.Parallel()

	databasePath := filepath.Join(t.TempDir(), "cache.db")
	database, err := bbolt.Open(databasePath, 0o600, nil)
	require.NoError(t, err)
	require.NoError(t, database.Close())
	database, err = bbolt.Open(databasePath, 0o600, &bbolt.Options{ReadOnly: true})
	require.NoError(t, err)
	t.Cleanup(func() {
		require.NoError(t, database.Close())
	})
	cache := &CacheFile{
		DB:      database,
		logger:  logger.NOP(),
		pending: newPendingWrites(),
	}
	const (
		transportName = "local"
		questionName  = "example.com."
		questionType  = uint16(1)
	)
	rawMessage := []byte("pending")
	expireAt := time.Now().Add(time.Hour)
	cache.queueDNSCache(transportName, questionName, questionType, rawMessage, expireAt)

	cache.Flush()

	actualMessage, actualExpireAt, loaded := cache.LoadDNSCache(transportName, questionName, questionType)
	require.True(t, loaded)
	require.Equal(t, rawMessage, actualMessage)
	require.Equal(t, expireAt.Unix(), actualExpireAt.Unix())
	require.Equal(t, 1, cache.pending.count)
	require.Equal(t, len(questionName)+8+len(rawMessage), cache.pending.size)
}

func TestDNSCacheFlushFailurePreservesNewerPendingValue(t *testing.T) {
	t.Parallel()

	databasePath := filepath.Join(t.TempDir(), "cache.db")
	db, err := bbolt.Open(databasePath, 0o600, nil)
	require.NoError(t, err)
	require.NoError(t, db.Close())

	roDB, err := bbolt.Open(databasePath, 0o600, &bbolt.Options{ReadOnly: true})
	require.NoError(t, err)
	cache := &CacheFile{
		DB:      roDB,
		logger:  logger.NOP(),
		pending: newPendingWrites(),
	}
	const (
		transportName = "local"
		questionName  = "example.com."
		questionType  = uint16(1)
	)
	oldExpireAt := time.Now().Add(time.Hour).Truncate(time.Second)
	newExpireAt := oldExpireAt.Add(2 * time.Hour)
	oldMessage := []byte("old")
	newMessage := []byte("newer-message")
	cache.queueDNSCache(transportName, questionName, questionType, oldMessage, oldExpireAt)

	// Hold dbAccess so Flush swaps pending -> writing and blocks right before
	// attempting the failing read-only update, allowing a newer value for the
	// same key to be queued before pending recovery runs.
	cache.dbAccess.Lock()
	flushDone := make(chan struct{})
	go func() {
		defer close(flushDone)
		cache.Flush()
	}()
	require.Eventually(t, func() bool {
		cache.pendingAccess.Lock()
		defer cache.pendingAccess.Unlock()
		return cache.writing != nil
	}, time.Second, time.Millisecond)

	cache.queueDNSCache(transportName, questionName, questionType, newMessage, newExpireAt)
	cache.dbAccess.Unlock()
	<-flushDone

	actualMessage, actualExpireAt, loaded := cache.LoadDNSCache(transportName, questionName, questionType)
	require.True(t, loaded)
	require.Equal(t, newMessage, actualMessage)
	require.Equal(t, newExpireAt.Unix(), actualExpireAt.Unix())
	require.Equal(t, 1, cache.pending.count)
	require.Equal(t, len(questionName)+8+len(newMessage), cache.pending.size)
	require.NoError(t, roDB.Close())

	rwDB, err := bbolt.Open(databasePath, 0o600, nil)
	require.NoError(t, err)
	cache.DB = rwDB
	cache.Flush()
	require.NoError(t, rwDB.Close())

	verifyDB, err := bbolt.Open(databasePath, 0o600, &bbolt.Options{ReadOnly: true})
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, verifyDB.Close()) })
	reopened := &CacheFile{DB: verifyDB, logger: logger.NOP(), pending: newPendingWrites()}
	actualMessage, actualExpireAt, loaded = reopened.LoadDNSCache(transportName, questionName, questionType)
	require.True(t, loaded)
	require.Equal(t, newMessage, actualMessage)
	require.Equal(t, newExpireAt.Unix(), actualExpireAt.Unix())
}

func TestDeleteDNSCacheDeletesOnlyMatchingValue(t *testing.T) {
	t.Parallel()

	cache := newDNSCacheTestCache(t)
	const (
		transportName = "local"
		questionName  = "example.com."
		questionType  = uint16(1)
	)
	expireAt := time.Now().Add(time.Hour)
	corruptMessage := []byte("corrupt")
	require.NoError(t, cache.SaveDNSCache(transportName, questionName, questionType, corruptMessage, expireAt))

	cache.DeleteDNSCache(transportName, questionName, questionType, corruptMessage)

	_, _, loaded := cache.LoadDNSCache(transportName, questionName, questionType)
	require.False(t, loaded)
}

func TestDeleteDNSCacheDeletesMatchingPendingValue(t *testing.T) {
	t.Parallel()

	cache := newDNSCacheTestCache(t)
	const (
		transportName = "local"
		questionName  = "example.com."
		questionType  = uint16(1)
	)
	expireAt := time.Now().Add(time.Hour)
	corruptMessage := []byte("corrupt")
	cache.queueDNSCache(transportName, questionName, questionType, corruptMessage, expireAt)

	cache.DeleteDNSCache(transportName, questionName, questionType, corruptMessage)

	_, _, loaded := cache.LoadDNSCache(transportName, questionName, questionType)
	require.False(t, loaded)
}

func TestDeleteDNSCacheSeparatesClientSubnetValue(t *testing.T) {
	t.Parallel()

	cache := newDNSCacheTestCache(t)
	const (
		plainTransportName = "local"
		ecsTransportName   = "local\x00192.0.2.0/24"
		questionName       = "example.com."
		questionType       = uint16(1)
	)
	expireAt := time.Now().Add(time.Hour)
	plainMessage := []byte("plain")
	ecsMessage := []byte("ecs")
	require.NoError(t, cache.SaveDNSCache(plainTransportName, questionName, questionType, plainMessage, expireAt))
	require.NoError(t, cache.SaveDNSCache(ecsTransportName, questionName, questionType, ecsMessage, expireAt))

	cache.DeleteDNSCache(ecsTransportName, questionName, questionType, ecsMessage)

	_, _, loaded := cache.LoadDNSCache(ecsTransportName, questionName, questionType)
	require.False(t, loaded)
	actualPlainMessage, _, loaded := cache.LoadDNSCache(plainTransportName, questionName, questionType)
	require.True(t, loaded)
	require.Equal(t, plainMessage, actualPlainMessage)
}

func TestDeleteDNSCachePreservesNewerValue(t *testing.T) {
	t.Parallel()

	cache := newDNSCacheTestCache(t)
	const (
		transportName = "local"
		questionName  = "example.com."
		questionType  = uint16(1)
	)
	expireAt := time.Now().Add(time.Hour)
	corruptMessage := []byte("corrupt")
	freshMessage := []byte("fresh")
	require.NoError(t, cache.SaveDNSCache(transportName, questionName, questionType, corruptMessage, expireAt))
	loadedMessage, _, loaded := cache.LoadDNSCache(transportName, questionName, questionType)
	require.True(t, loaded)
	require.Equal(t, corruptMessage, loadedMessage)
	require.NoError(t, cache.SaveDNSCache(transportName, questionName, questionType, freshMessage, expireAt))

	cache.DeleteDNSCache(transportName, questionName, questionType, loadedMessage)

	actualMessage, _, loaded := cache.LoadDNSCache(transportName, questionName, questionType)
	require.True(t, loaded)
	require.Equal(t, freshMessage, actualMessage)
}

func TestDeleteDNSCachePreservesPendingValue(t *testing.T) {
	t.Parallel()

	cache := newDNSCacheTestCache(t)
	const (
		transportName = "local\x00192.0.2.0/24"
		questionName  = "example.com."
		questionType  = uint16(1)
	)
	expireAt := time.Now().Add(time.Hour)
	corruptMessage := []byte("corrupt")
	freshMessage := []byte("fresh")
	require.NoError(t, cache.SaveDNSCache(transportName, questionName, questionType, corruptMessage, expireAt))
	cache.queueDNSCache(transportName, questionName, questionType, freshMessage, expireAt)

	cache.DeleteDNSCache(transportName, questionName, questionType, corruptMessage)

	actualMessage, _, loaded := cache.LoadDNSCache(transportName, questionName, questionType)
	require.True(t, loaded)
	require.Equal(t, freshMessage, actualMessage)
}

func TestRDRCFlushFailurePreservesExpiresAt(t *testing.T) {
	t.Parallel()

	databasePath := filepath.Join(t.TempDir(), "cache.db")
	database, err := bbolt.Open(databasePath, 0o600, nil)
	require.NoError(t, err)
	require.NoError(t, database.Close())
	roDB, err := bbolt.Open(databasePath, 0o600, &bbolt.Options{ReadOnly: true})
	require.NoError(t, err)
	cache := &CacheFile{
		DB:      roDB,
		logger:  logger.NOP(),
		pending: newPendingWrites(),
	}
	key := saveCacheKey{"local", "blocked.example.", 1}
	restoredKey := saveCacheKey{"local", "restored.example.", 1}
	oldExpire := time.Now().Add(-time.Hour).Truncate(time.Second)
	newExpire := time.Now().Add(time.Hour).Truncate(time.Second)
	restoredExpire := time.Now().Add(2 * time.Hour).Truncate(time.Second)
	cache.pending.rdrc[key] = oldExpire
	cache.pending.rdrc[restoredKey] = restoredExpire
	cache.pending.count += 2
	cache.pending.size += len(key.QuestionName) + len(restoredKey.QuestionName)

	// Enqueue a newer future expiration for key while the old batch is in flight
	// and verify failed-batch recovery preserves the newer entry for key while
	// still restoring untouched keys from the failed batch.
	cache.dbAccess.Lock()
	flushDone := make(chan struct{})
	go func() {
		defer close(flushDone)
		cache.Flush()
	}()
	require.Eventually(t, func() bool {
		cache.pendingAccess.Lock()
		defer cache.pendingAccess.Unlock()
		return cache.writing != nil
	}, time.Second, time.Millisecond)

	cache.pendingAccess.Lock()
	cache.pending.rdrc[key] = newExpire
	cache.pending.count++
	cache.pending.size += len(key.QuestionName)
	cache.pendingAccess.Unlock()
	cache.dbAccess.Unlock()
	<-flushDone

	require.Equal(t, newExpire, cache.pending.rdrc[key])
	require.Equal(t, restoredExpire, cache.pending.rdrc[restoredKey])
	require.Equal(t, 2, cache.pending.count)
	require.Equal(t, len(key.QuestionName)+len(restoredKey.QuestionName), cache.pending.size)
	require.NoError(t, roDB.Close())

	rwDB, err := bbolt.Open(databasePath, 0o600, nil)
	require.NoError(t, err)
	cache.DB = rwDB
	cache.Flush()
	require.NoError(t, rwDB.Close())

	verifyDB, err := bbolt.Open(databasePath, 0o600, &bbolt.Options{ReadOnly: true})
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, verifyDB.Close()) })
	reopened := &CacheFile{DB: verifyDB, logger: logger.NOP(), pending: newPendingWrites()}
	require.True(t, reopened.LoadRDRC("local", "blocked.example.", 1))
	require.True(t, reopened.LoadRDRC("local", "restored.example.", 1))
}

func TestFakeIPReserveFailureDoesNotOrphanMetadata(t *testing.T) {
	t.Parallel()

	databasePath := filepath.Join(t.TempDir(), "cache.db")
	prefix := netip.MustParsePrefix("198.18.0.0/24")
	initialMeta := &adapter.FakeIPMetadata{
		Inet4Range:   prefix,
		Inet4Current: netip.MustParseAddr("198.18.0.1"),
	}
	advancedMeta := &adapter.FakeIPMetadata{
		Inet4Range:   prefix,
		Inet4Current: netip.MustParseAddr("198.18.0.5"),
	}
	staleAddr := netip.MustParseAddr("198.18.0.2")

	// Seed initial metadata and an existing FakeIP mapping inside (198.18.0.1, 198.18.0.5].
	db, err := bbolt.Open(databasePath, 0o600, nil)
	require.NoError(t, err)
	seed := &CacheFile{DB: db, logger: logger.NOP(), pending: newPendingWrites()}
	require.NoError(t, seed.loadFakeIP(db))
	require.NoError(t, seed.FakeIPSaveMetadata(initialMeta))
	require.NoError(t, seed.FakeIPStore(staleAddr, "stale.example."))
	require.NoError(t, db.Close())

	// Open read-only so FakeIPReserve fails while an ordinary DNS write is pending.
	roDB, err := bbolt.Open(databasePath, 0o600, &bbolt.Options{ReadOnly: true})
	require.NoError(t, err)
	cache := &CacheFile{DB: roDB, logger: logger.NOP(), pending: newPendingWrites()}
	require.NoError(t, cache.loadFakeIP(roDB))
	cache.queueDNSCache("local", "keep.example.", 1, []byte("dns-msg"), time.Now().Add(time.Hour))

	err = cache.FakeIPReserve(advancedMeta, initialMeta.Inet4Current, advancedMeta.Inet4Current)
	require.Error(t, err)
	_, _, loaded := cache.LoadDNSCache("local", "keep.example.", 1)
	require.True(t, loaded, "ordinary pending DNS write must remain after failed reserve")
	domain, found := cache.FakeIPLoad(staleAddr)
	require.True(t, found)
	require.Equal(t, "stale.example.", domain)
	require.NoError(t, roDB.Close())

	// Reopen writable and run an ordinary Flush(): DNS entry persists, metadata stays initial, stale mapping intact.
	rwDB, err := bbolt.Open(databasePath, 0o600, nil)
	require.NoError(t, err)
	cache.DB = rwDB
	cache.Flush()

	require.Equal(t, initialMeta.Inet4Current, cache.FakeIPMetadata().Inet4Current)
	domain, found = cache.FakeIPLoad(staleAddr)
	require.True(t, found)
	require.Equal(t, "stale.example.", domain)

	// Retry FakeIPReserve atomically: advances metadata AND deletes stale mapping in one transaction.
	require.NoError(t, cache.FakeIPReserve(advancedMeta, initialMeta.Inet4Current, advancedMeta.Inet4Current))
	require.Equal(t, advancedMeta.Inet4Current, cache.FakeIPMetadata().Inet4Current)
	_, found = cache.FakeIPLoad(staleAddr)
	require.False(t, found)
	_, found = cache.FakeIPLoadDomain("stale.example.", false)
	require.False(t, found)
	require.NoError(t, rwDB.Close())

	verifyDB, err := bbolt.Open(databasePath, 0o600, &bbolt.Options{ReadOnly: true})
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, verifyDB.Close()) })
	reopened := &CacheFile{DB: verifyDB, logger: logger.NOP(), pending: newPendingWrites()}
	require.NoError(t, reopened.loadFakeIP(verifyDB))
	require.Equal(t, advancedMeta.Inet4Current, reopened.FakeIPMetadata().Inet4Current)
	_, found = reopened.FakeIPLoad(staleAddr)
	require.False(t, found)
	_, found = reopened.FakeIPLoadDomain("stale.example.", false)
	require.False(t, found)
}

func TestFakeIPResetFailurePreservesRecords(t *testing.T) {
	t.Parallel()

	databasePath := filepath.Join(t.TempDir(), "cache.db")
	persistedAddr := netip.MustParseAddr("198.18.0.2")
	secondAddr := netip.MustParseAddr("198.18.0.3")

	db, err := bbolt.Open(databasePath, 0o600, nil)
	require.NoError(t, err)
	seed := &CacheFile{DB: db, logger: logger.NOP(), pending: newPendingWrites()}
	require.NoError(t, seed.loadFakeIP(db))
	require.NoError(t, seed.FakeIPStore(persistedAddr, "persisted.example."))
	require.NoError(t, seed.FakeIPStore(secondAddr, "second.example."))
	require.NoError(t, db.Close())

	roDB, err := bbolt.Open(databasePath, 0o600, &bbolt.Options{ReadOnly: true})
	require.NoError(t, err)
	cache := &CacheFile{DB: roDB, logger: logger.NOP(), pending: newPendingWrites()}
	require.NoError(t, cache.loadFakeIP(roDB))

	err = cache.FakeIPReset()
	require.Error(t, err)

	domain, found := cache.FakeIPLoad(secondAddr)
	require.True(t, found)
	require.Equal(t, "second.example.", domain)
	addr, found := cache.FakeIPLoadDomain("second.example.", false)
	require.True(t, found)
	require.Equal(t, secondAddr, addr)

	domain, found = cache.FakeIPLoad(persistedAddr)
	require.True(t, found)
	require.Equal(t, "persisted.example.", domain)
	require.NoError(t, roDB.Close())

	rwDB, err := bbolt.Open(databasePath, 0o600, nil)
	require.NoError(t, err)
	cache.DB = rwDB
	require.NoError(t, cache.FakeIPReset())
	require.NoError(t, rwDB.Close())

	verifyDB, err := bbolt.Open(databasePath, 0o600, &bbolt.Options{ReadOnly: true})
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, verifyDB.Close()) })
	reopened := &CacheFile{DB: verifyDB, logger: logger.NOP(), pending: newPendingWrites()}
	require.NoError(t, reopened.loadFakeIP(verifyDB))
	_, found = reopened.FakeIPLoad(secondAddr)
	require.False(t, found)
	_, found = reopened.FakeIPLoadDomain("second.example.", false)
	require.False(t, found)
	_, found = reopened.FakeIPLoad(persistedAddr)
	require.False(t, found)
	_, found = reopened.FakeIPLoadDomain("persisted.example.", false)
	require.False(t, found)
}
