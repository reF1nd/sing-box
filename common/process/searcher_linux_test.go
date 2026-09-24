//go:build linux

package process

import (
	"context"
	"net"
	"net/netip"
	"os"
	"slices"
	"strings"
	"sync/atomic"
	"testing"

	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-tun"
	M "github.com/sagernet/sing/common/metadata"

	"github.com/stretchr/testify/require"
)

func TestFindProcessInfoByPID(t *testing.T) {
	processInfo, err := FindProcessInfoByPID(uint32(os.Getpid()), uint32(os.Getuid()), nil)
	if err != nil {
		t.Fatal(err)
	}
	if processInfo.ProcessID != uint32(os.Getpid()) || processInfo.UserId != int32(os.Getuid()) {
		t.Fatalf("unexpected process identity: %+v", processInfo)
	}
	if len(processInfo.ProcessPaths) == 0 || processInfo.ProcessPaths[0] == "" {
		t.Fatal("missing process path")
	}
	if strings.HasSuffix(processInfo.ProcessPaths[0], " (deleted)") {
		t.Fatalf("unexpected deleted suffix in process path: %q", processInfo.ProcessPaths[0])
	}
}

func TestFilterProcessPaths(t *testing.T) {
	input := []string{
		"/system/bin/app_process",
		"/system/bin/app_process64",
		"/usr/bin/curl",
	}
	got := filterProcessPaths(input)
	if C.IsAndroid {
		want := []string{"/usr/bin/curl"}
		if !slices.Equal(got, want) {
			t.Fatalf("filterProcessPaths on Android = %v, want %v", got, want)
		}
		return
	}
	if !slices.Equal(got, input) {
		t.Fatalf("filterProcessPaths on Linux = %v, want %v", got, input)
	}
}

type testPackageManager struct {
	tun.PackageManager
	appID uint32
}

func (m testPackageManager) PackagesByID(id uint32) ([]string, bool) {
	if id == m.appID {
		return []string{"app.one", "app.two"}, true
	}
	return nil, false
}

func (m testPackageManager) SharedPackageByID(id uint32) (string, bool) {
	return "", false
}

func TestLookupOwnerSkipsProcForNewSockets(t *testing.T) {
	raw, err := NewSearcher(Config{
		Logger:         log.NewNOPFactory().NewLogger("test"),
		PackageManager: testPackageManager{appID: uint32(os.Getuid()) % 100000},
	})
	require.NoError(t, err)
	defer raw.Close()
	s := raw.(*linuxSearcher)
	var scans atomic.Int32
	s.processPathCache.build = func(ctx context.Context, uid uint32) (map[uint32][]string, error) {
		scans.Add(1)
		return s.buildProcessPaths(ctx, uid)
	}
	for range 8 {
		conn, listenErr := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
		require.NoError(t, listenErr)
		defer conn.Close()
		source := M.AddrPortFromNet(conn.LocalAddr())
		info, lookupErr := FindProcessInfo(s, context.Background(), "udp", source, netip.AddrPort{}, FindLevelOwner)
		require.NoError(t, lookupErr)
		require.Equal(t, []string{"app.one", "app.two"}, info.PackageNames)
		require.Equal(t, int32(os.Getuid()), info.UserId)
		require.Empty(t, info.ProcessPaths)
	}
	require.Zero(t, scans.Load())
}

func TestLookupFullStillResolvesApplicationPath(t *testing.T) {
	raw, err := NewSearcher(Config{Logger: log.NewNOPFactory().NewLogger("test"), PackageManager: testPackageManager{appID: uint32(os.Getuid()) % 100000}})
	require.NoError(t, err)
	defer raw.Close()
	conn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	require.NoError(t, err)
	defer conn.Close()
	info, err := FindProcessInfo(raw, context.Background(), "udp", M.AddrPortFromNet(conn.LocalAddr()), netip.AddrPort{}, FindLevelPath)
	require.NoError(t, err)
	executable, err := os.Executable()
	require.NoError(t, err)
	require.Contains(t, info.ProcessPaths, executable)
	require.Equal(t, []string{"app.one", "app.two"}, info.PackageNames)
}

func TestFindProcessPathsRequiresPtraceForOtherUID(t *testing.T) {
	raw, err := NewSearcher(Config{Logger: log.NewNOPFactory().NewLogger("test")})
	require.NoError(t, err)
	defer raw.Close()
	s := raw.(*linuxSearcher)
	s.euid = 1000
	s.crossUserAccess = false
	var scans atomic.Int32
	s.processPathCache.build = func(ctx context.Context, uid uint32) (map[uint32][]string, error) {
		scans.Add(1)
		return nil, nil
	}
	_, err = s.findProcessPaths(context.Background(), 12345, 2000, true)
	require.Error(t, err)
	require.Contains(t, err.Error(), "CAP_SYS_PTRACE")
	require.Zero(t, scans.Load())
}

func TestLookupOwnerSkipsProcOnNonAndroidLinux(t *testing.T) {
	raw, err := NewSearcher(Config{
		Logger: log.NewNOPFactory().NewLogger("test"),
	})
	require.NoError(t, err)
	defer raw.Close()
	s := raw.(*linuxSearcher)
	s.isAndroid = false
	s.processPathCache.isAndroid = false
	uid := uint32(os.Getuid())
	s.candidateAccess.Lock()
	s.candidates[uid] = []int{os.Getpid()}
	s.candidateAccess.Unlock()
	var scans atomic.Int32
	s.processPathCache.build = func(ctx context.Context, scanUID uint32) (map[uint32][]string, error) {
		scans.Add(1)
		return s.buildProcessPaths(ctx, scanUID)
	}
	for range 4 {
		conn, listenErr := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
		require.NoError(t, listenErr)
		defer conn.Close()
		info, lookupErr := FindProcessInfo(s, context.Background(), "udp", M.AddrPortFromNet(conn.LocalAddr()), netip.AddrPort{}, FindLevelOwner)
		require.NoError(t, lookupErr)
		require.Equal(t, int32(uid), info.UserId)
		require.Empty(t, info.PackageNames)
		require.Empty(t, info.ProcessPaths)
	}
	require.Zero(t, scans.Load())
}

func TestLookupOwnerAndroidNativeRespectsLoggingBudgetAndSkipsCandidates(t *testing.T) {
	raw, err := NewSearcher(Config{
		Logger: log.NewNOPFactory().NewLogger("test"),
	})
	require.NoError(t, err)
	defer raw.Close()
	s := raw.(*linuxSearcher)
	s.isAndroid = true
	s.processPathCache.isAndroid = true
	var scans atomic.Int32
	s.processPathCache.build = func(ctx context.Context, scanUID uint32) (map[uint32][]string, error) {
		scans.Add(1)
		return s.buildProcessPaths(ctx, scanUID)
	}
	executable, err := os.Executable()
	require.NoError(t, err)

	// First socket populates the 1s snapshot and candidate PID list on cold cache.
	conn1, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	require.NoError(t, err)
	defer conn1.Close()
	info1, err := FindProcessInfo(s, context.Background(), "udp", M.AddrPortFromNet(conn1.LocalAddr()), netip.AddrPort{}, FindLevelOwner)
	require.NoError(t, err)
	require.Contains(t, info1.ProcessPaths, executable)
	require.EqualValues(t, 1, scans.Load())

	// Explicitly ensure the current PID is in the candidate list even on hosts
	// with more than processCandidatesPerUID socket-holding processes for this UID.
	s.candidateAccess.Lock()
	candidateGen := s.candidateGeneration
	s.candidateAccess.Unlock()
	s.updateCandidates(candidateGen, uint32(os.Getuid()), []int{os.Getpid()}, nil)

	// Second socket is newly created by the same candidate PID, so it is absent
	// from the fresh 1s snapshot. Owner lookup must skip searchCandidates and
	// stay within the snapshot budget.
	conn2, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	require.NoError(t, err)
	defer conn2.Close()
	info2, err := FindProcessInfo(s, context.Background(), "udp", M.AddrPortFromNet(conn2.LocalAddr()), netip.AddrPort{}, FindLevelOwner)
	require.NoError(t, err)
	require.Empty(t, info2.ProcessPaths)
	require.EqualValues(t, 1, scans.Load())

	// Required path lookup uses the candidate fast path without a full rescan.
	info2Full, err := FindProcessInfo(s, context.Background(), "udp", M.AddrPortFromNet(conn2.LocalAddr()), netip.AddrPort{}, FindLevelPath)
	require.NoError(t, err)
	require.Contains(t, info2Full.ProcessPaths, executable)
	require.EqualValues(t, 1, scans.Load())
}

func TestResetCachePreventsStaleCandidateWriteback(t *testing.T) {
	raw, err := NewSearcher(Config{
		Logger: log.NewNOPFactory().NewLogger("test"),
	})
	require.NoError(t, err)
	defer raw.Close()
	s := raw.(*linuxSearcher)
	uid := uint32(os.Getuid())
	s.candidateAccess.Lock()
	staleGen := s.candidateGeneration
	s.candidateAccess.Unlock()
	s.ResetCache()
	s.updateCandidates(staleGen, uid, []int{os.Getpid()}, nil)
	s.candidateAccess.Lock()
	defer s.candidateAccess.Unlock()
	require.Empty(t, s.candidates[uid])
}
