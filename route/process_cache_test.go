package route

import (
	"context"
	"net/netip"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/common/process"
	"github.com/sagernet/sing-box/log"
	R "github.com/sagernet/sing-box/route/rule"
	M "github.com/sagernet/sing/common/metadata"
	"github.com/sagernet/sing/common/x/list"
	"github.com/sagernet/sing/contrab/freelru"
	"github.com/sagernet/sing/contrab/maphash"

	"github.com/stretchr/testify/require"
)

type testOwnerSearcher struct {
	ownerCalls atomic.Int32
	fullCalls  atomic.Int32
	lookup     func(context.Context, string, netip.AddrPort, netip.AddrPort, process.FindLevel) (*adapter.ConnectionOwner, error)
}

func (s *testOwnerSearcher) FindProcessInfo(ctx context.Context, network string, source, destination netip.AddrPort, level process.FindLevel) (*adapter.ConnectionOwner, error) {
	if level >= process.FindLevelPath {
		s.fullCalls.Add(1)
	} else {
		s.ownerCalls.Add(1)
	}
	if s.lookup != nil {
		return s.lookup(ctx, network, source, destination, level)
	}
	info := &adapter.ConnectionOwner{UserId: 10366, UserName: "app", PackageNames: []string{"app.one"}}
	if level >= process.FindLevelPath {
		info.ProcessPaths = []string{"/system/bin/netd", "/system/bin/helper"}
	}
	return info, nil
}

func (s *testOwnerSearcher) ResetCache()  {}
func (s *testOwnerSearcher) Close() error { return nil }

func newOwnerTestRouter(t *testing.T) (*Router, *testOwnerSearcher, adapter.InboundContext) {
	t.Helper()
	searcher := &testOwnerSearcher{}
	cache, err := freelru.New[processCacheKey, processCacheEntry](256, maphash.NewHasher[processCacheKey]().Hash32, true)
	require.NoError(t, err)
	cache.SetLifetime(200 * time.Millisecond)
	r := &Router{
		logger:                 log.NewNOPFactory().NewLogger("test"),
		staticFindProcessLevel: process.FindLevelPath,
		processSearcher:        searcher,
		processCache:           cache,
		lazyAndroidProcessPath: true,
	}
	return r, searcher, adapter.InboundContext{Network: "udp", Source: M.ParseSocksaddr("127.0.0.1:12345"), Destination: M.ParseSocksaddr("1.1.1.1:53")}
}

func TestOwnerLookupDefersPathsUntilRuleMatch(t *testing.T) {
	r, s, metadata := newOwnerTestRouter(t)
	r.searchProcessInfo(context.Background(), &metadata)
	require.EqualValues(t, 1, s.ownerCalls.Load())
	require.Zero(t, s.fullCalls.Load())
	require.True(t, R.NewPackageNameItem([]string{"app.one"}).Match(&metadata))
	require.Zero(t, s.fullCalls.Load())
	copyMetadata := metadata
	// DNS clears Destination before rule matching; the deferred lookup must
	// continue to use the original socket tuple.
	metadata.Destination = M.Socksaddr{}
	s.lookup = func(_ context.Context, network string, source, destination netip.AddrPort, level process.FindLevel) (*adapter.ConnectionOwner, error) {
		require.Equal(t, "udp", network)
		require.Equal(t, netip.MustParseAddrPort("127.0.0.1:12345"), source)
		require.Equal(t, netip.MustParseAddrPort("1.1.1.1:53"), destination)
		require.Equal(t, process.FindLevelPath, level)
		return &adapter.ConnectionOwner{UserId: 10366, ProcessPaths: []string{"/system/bin/netd", "/system/bin/helper"}}, nil
	}
	require.True(t, R.NewProcessItem([]string{"helper"}).Match(&metadata))
	require.True(t, R.NewProcessPathItem([]string{"/system/bin/netd"}).Match(&copyMetadata))
	require.EqualValues(t, 1, s.fullCalls.Load())
	// A new metadata object may reuse the owner cache, then upgrade through
	// the separately keyed path cache without another procfs lookup.
	_, _, next := newOwnerTestRouter(t)
	r.searchProcessInfo(context.Background(), &next)
	require.True(t, R.NewProcessItem([]string{"netd"}).Match(&next))
	require.EqualValues(t, 1, s.ownerCalls.Load())
	require.EqualValues(t, 1, s.fullCalls.Load())
}

func TestProvidedProcessOwnerIsNotReplaced(t *testing.T) {
	r, s, metadata := newOwnerTestRouter(t)
	metadata.ProcessInfo = &adapter.ConnectionOwner{UserId: 42, ProcessPaths: []string{"/provided"}}
	r.searchProcessInfo(context.Background(), &metadata)
	require.True(t, R.NewProcessPathItem([]string{"/provided"}).Match(&metadata))
	require.Zero(t, s.ownerCalls.Load())
	require.Zero(t, s.fullCalls.Load())
}

func TestFullLookupRemainsEager(t *testing.T) {
	r, s, metadata := newOwnerTestRouter(t)
	r.lazyAndroidProcessPath = false
	r.searchProcessInfo(context.Background(), &metadata)
	require.NotEmpty(t, metadata.ProcessInfo.ProcessPaths)
	require.Nil(t, metadata.ProcessInfoResolver)
	require.EqualValues(t, 1, s.fullCalls.Load())
}

func TestProcessLookupDoesNotCacheCanceledResult(t *testing.T) {
	r, s, metadata := newOwnerTestRouter(t)
	s.lookup = func(ctx context.Context, _ string, _, _ netip.AddrPort, _ process.FindLevel) (*adapter.ConnectionOwner, error) {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		return &adapter.ConnectionOwner{UserId: 42, UserName: "test"}, nil
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	_, err := r.findProcessInfoCached(ctx, metadata.Network, metadata.Source.AddrPort(), metadata.Destination.AddrPort(), process.FindLevelOwner)
	require.ErrorIs(t, err, context.Canceled)
	_, err = r.findProcessInfoCached(context.Background(), metadata.Network, metadata.Source.AddrPort(), metadata.Destination.AddrPort(), process.FindLevelOwner)
	require.NoError(t, err)
	require.EqualValues(t, 2, s.ownerCalls.Load())
}

func TestProcessLookupDoesNotCacheResultWhenContextCanceledInFlight(t *testing.T) {
	t.Run("normal result", func(t *testing.T) {
		r, s, metadata := newOwnerTestRouter(t)
		ctx, cancel := context.WithCancel(context.Background())
		s.lookup = func(ctx context.Context, _ string, _, _ netip.AddrPort, _ process.FindLevel) (*adapter.ConnectionOwner, error) {
			if s.ownerCalls.Load() == 1 {
				cancel()
				// Simulate a non-context-aware netlink query returning a normal owner after cancellation.
				return &adapter.ConnectionOwner{UserId: 100, UserName: "stale"}, nil
			}
			return &adapter.ConnectionOwner{UserId: 200, UserName: "fresh"}, nil
		}
		info, err := r.findProcessInfoCached(ctx, metadata.Network, metadata.Source.AddrPort(), metadata.Destination.AddrPort(), process.FindLevelOwner)
		require.NoError(t, err)
		require.Equal(t, int32(100), info.UserId)

		info, err = r.findProcessInfoCached(context.Background(), metadata.Network, metadata.Source.AddrPort(), metadata.Destination.AddrPort(), process.FindLevelOwner)
		require.NoError(t, err)
		require.Equal(t, int32(200), info.UserId)
		require.EqualValues(t, 2, s.ownerCalls.Load())
	})

	t.Run("not found error", func(t *testing.T) {
		r, s, metadata := newOwnerTestRouter(t)
		ctx, cancel := context.WithCancel(context.Background())
		s.lookup = func(ctx context.Context, _ string, _, _ netip.AddrPort, _ process.FindLevel) (*adapter.ConnectionOwner, error) {
			if s.ownerCalls.Load() == 1 {
				cancel()
				return nil, process.ErrNotFound
			}
			return &adapter.ConnectionOwner{UserId: 200, UserName: "fresh"}, nil
		}
		_, err := r.findProcessInfoCached(ctx, metadata.Network, metadata.Source.AddrPort(), metadata.Destination.AddrPort(), process.FindLevelOwner)
		require.ErrorIs(t, err, process.ErrNotFound)

		info, err := r.findProcessInfoCached(context.Background(), metadata.Network, metadata.Source.AddrPort(), metadata.Destination.AddrPort(), process.FindLevelOwner)
		require.NoError(t, err)
		require.Equal(t, int32(200), info.UserId)
		require.EqualValues(t, 2, s.ownerCalls.Load())
	})
}

func TestProcessCacheResetDiscardsInFlightResult(t *testing.T) {
	r, s, metadata := newOwnerTestRouter(t)
	started, release, done := make(chan struct{}), make(chan struct{}), make(chan struct{})
	s.lookup = func(context.Context, string, netip.AddrPort, netip.AddrPort, process.FindLevel) (*adapter.ConnectionOwner, error) {
		if s.ownerCalls.Load() == 1 {
			close(started)
			<-release
		}
		return &adapter.ConnectionOwner{UserId: 42, UserName: "test"}, nil
	}
	go func() {
		defer close(done)
		_, _ = r.findProcessInfoCached(context.Background(), metadata.Network, metadata.Source.AddrPort(), metadata.Destination.AddrPort(), process.FindLevelOwner)
	}()
	<-started
	r.processCacheGeneration.Add(1)
	r.processCache.Purge()
	close(release)
	<-done
	_, err := r.findProcessInfoCached(context.Background(), metadata.Network, metadata.Source.AddrPort(), metadata.Destination.AddrPort(), process.FindLevelOwner)
	require.NoError(t, err)
	require.EqualValues(t, 2, s.ownerCalls.Load())
}

type dynamicProcessTestRuleSet struct {
	adapter.RuleSet
	containsOwner atomic.Bool
	containsPath  atomic.Bool
	callbacks     list.List[adapter.RuleSetUpdateCallback]
}

func (s *dynamicProcessTestRuleSet) Metadata() adapter.RuleSetMetadata {
	return adapter.RuleSetMetadata{
		ContainsProcessOwnerRule: s.containsOwner.Load(),
		ContainsProcessPathRule:  s.containsPath.Load(),
	}
}

func (s *dynamicProcessTestRuleSet) RegisterCallback(callback adapter.RuleSetUpdateCallback) *list.Element[adapter.RuleSetUpdateCallback] {
	return s.callbacks.PushBack(callback)
}

func (s *dynamicProcessTestRuleSet) setProcessRules(owner, path bool) {
	s.containsOwner.Store(owner)
	s.containsPath.Store(path)
	for elem := s.callbacks.Front(); elem != nil; elem = elem.Next() {
		elem.Value(s)
	}
}

func TestDynamicRuleSetUpdatesGateProcessLookup(t *testing.T) {
	r, s, _ := newOwnerTestRouter(t)
	r.staticFindProcessLevel = process.FindLevelNone
	rs1 := &dynamicProcessTestRuleSet{}
	rs2 := &dynamicProcessTestRuleSet{}
	r.ruleSets = []adapter.RuleSet{rs1, rs2}
	for _, rs := range r.ruleSets {
		rs.RegisterCallback(func(adapter.RuleSet) {
			r.updateRuleSetFindProcessLevel()
		})
	}
	r.updateRuleSetFindProcessLevel()
	require.False(t, r.NeedFindProcess())
	require.Equal(t, process.FindLevelNone, r.findProcessLevel())

	// No process rule active: lookup is gated off.
	m0 := adapter.InboundContext{Network: "udp", Source: M.ParseSocksaddr("127.0.0.1:20001"), Destination: M.ParseSocksaddr("1.1.1.1:53")}
	r.searchProcessInfo(context.Background(), &m0)
	require.Nil(t, m0.ProcessInfo)
	require.Zero(t, s.ownerCalls.Load())
	require.Zero(t, s.fullCalls.Load())

	// Rule-set 1 adds an owner rule: owner lookup turns on, paths stay lazy until a path matcher runs.
	rs1.setProcessRules(true, false)
	require.True(t, r.NeedFindProcess())
	require.Equal(t, process.FindLevelOwner, r.findProcessLevel())
	m1 := adapter.InboundContext{Network: "udp", Source: M.ParseSocksaddr("127.0.0.1:20002"), Destination: M.ParseSocksaddr("1.1.1.1:53")}
	r.searchProcessInfo(context.Background(), &m1)
	require.EqualValues(t, 1, s.ownerCalls.Load())
	require.Zero(t, s.fullCalls.Load())
	require.True(t, R.NewPackageNameItem([]string{"app.one"}).Match(&m1))
	require.Zero(t, s.fullCalls.Load())

	// Rule-set 2 adds a path rule; removing rule-set 1 keeps lookup enabled at path level,
	// while Android CLI still defers path lookup until the path matcher runs.
	rs2.setProcessRules(false, true)
	rs1.setProcessRules(false, false)
	require.True(t, r.NeedFindProcess())
	require.Equal(t, process.FindLevelPath, r.findProcessLevel())
	require.True(t, R.NewProcessPathItem([]string{"/system/bin/netd"}).Match(&m1))
	require.EqualValues(t, 1, s.fullCalls.Load())

	// Removing the last process rule disables lookup again.
	rs2.setProcessRules(false, false)
	require.False(t, r.NeedFindProcess())
	require.Equal(t, process.FindLevelNone, r.findProcessLevel())
	m2 := adapter.InboundContext{Network: "udp", Source: M.ParseSocksaddr("127.0.0.1:20003"), Destination: M.ParseSocksaddr("1.1.1.1:53")}
	r.searchProcessInfo(context.Background(), &m2)
	require.Nil(t, m2.ProcessInfo)
	require.EqualValues(t, 1, s.ownerCalls.Load())
	require.EqualValues(t, 1, s.fullCalls.Load())
}
