//go:build with_ebpf && (linux || android)

package ebpf

import (
	"context"
	"errors"
	"net/netip"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	commonEBPF "github.com/CHIZI-0618/sing-ebpf"
	ebpfRuntime "github.com/CHIZI-0618/sing-ebpf/runtime"
	"github.com/sagernet/sing/common/control"
	E "github.com/sagernet/sing/common/exceptions"
	"github.com/sagernet/sing/common/logger"
	M "github.com/sagernet/sing/common/metadata"

	"golang.org/x/sys/unix"
)

type fakeCgroupRedirectBackend struct {
	present map[netip.AddrPort]commonEBPF.OriginalDestination
	deleted []netip.AddrPort
}

func (b *fakeCgroupRedirectBackend) LookupOriginal(_ uint8, destination netip.AddrPort) (commonEBPF.OriginalDestination, error) {
	if original, ok := b.present[destination]; ok {
		return original, nil
	}
	return commonEBPF.OriginalDestination{}, E.Cause(unix.ENOENT, "lookup original destination")
}

func (b *fakeCgroupRedirectBackend) DeleteRedirect(_ uint8, destination netip.AddrPort) error {
	b.deleted = append(b.deleted, destination)
	delete(b.present, destination)
	return nil
}

func (b *fakeCgroupRedirectBackend) IsClosed() bool {
	return false
}

type cgroupRecoverySweepOutcome struct {
	result commonEBPF.UDPRecoverySweepResult
	err    error
}

type countingCgroupRecoveryBackend struct {
	backend     *commonEBPF.CgroupBackend
	sweepCalls  atomic.Int32
	deleteCalls atomic.Int32
	swept       chan cgroupRecoverySweepOutcome
	deleted     chan struct{}
	polled      chan struct{}
}

func (b *countingCgroupRecoveryBackend) SweepUDPRecovery(maxIdle time.Duration, fallbackBudget uint32) (commonEBPF.UDPRecoverySweepResult, error) {
	b.sweepCalls.Add(1)
	result, err := b.backend.SweepUDPRecovery(maxIdle, fallbackBudget)
	if b.swept != nil {
		select {
		case b.swept <- cgroupRecoverySweepOutcome{result: result, err: err}:
		default:
		}
	}
	return result, err
}

func (b *countingCgroupRecoveryBackend) DeleteUDPRecovery(listenerDestination netip.AddrPort, socketCookie uint64, networkGeneration uint32, releasedAtNS uint64) (bool, error) {
	b.deleteCalls.Add(1)
	removed, err := b.backend.DeleteUDPRecovery(listenerDestination, socketCookie, networkGeneration, releasedAtNS)
	if b.deleted != nil {
		select {
		case b.deleted <- struct{}{}:
		default:
		}
	}
	return removed, err
}

func (b *countingCgroupRecoveryBackend) UDPReleaseNotificationDrops() (uint64, error) {
	drops, err := b.backend.UDPReleaseNotificationDrops()
	if b.polled != nil {
		select {
		case b.polled <- struct{}{}:
		default:
		}
	}
	return drops, err
}

func (b *countingCgroupRecoveryBackend) IsClosed() bool {
	return b.backend.IsClosed()
}

func waitFreshWatchdogPolls(t *testing.T, polled <-chan struct{}, count int) {
	t.Helper()
	for {
		select {
		case <-polled:
		default:
			goto wait
		}
	}
wait:
	for i := range count {
		select {
		case <-polled:
		case <-time.After(time.Second):
			t.Fatalf("timed out waiting for fresh idle watchdog poll %d/%d", i+1, count)
		}
	}
}

func waitCompleteSweep(t *testing.T, swept <-chan cgroupRecoverySweepOutcome) {
	t.Helper()
	timer := time.NewTimer(time.Second)
	defer timer.Stop()
	for {
		select {
		case outcome := <-swept:
			if outcome.err == nil && outcome.result.Complete {
				return
			}
		case <-timer.C:
			t.Fatal("timed out waiting for completed cgroup UDP recovery sweep")
		}
	}
}

func TestDeleteCgroupUDPRedirectsOnlyWakesWhenPresent(t *testing.T) {
	const listenerPort uint16 = 12345
	addrAbsent := netip.MustParseAddr("127.64.0.10")
	addrPresent := netip.MustParseAddr("127.64.0.11")

	newInbound := func() *Inbound {
		inbound := &Inbound{
			logger: logger.NOP(),
		}
		inbound.listeners.port = listenerPort
		return inbound
	}

	t.Run("all_absent_skips_delete_and_wake", func(t *testing.T) {
		inbound := newInbound()
		backend := &fakeCgroupRedirectBackend{present: map[netip.AddrPort]commonEBPF.OriginalDestination{}}
		inbound.deleteCgroupUDPRedirectsWith(backend, []netip.Addr{addrAbsent})
		if len(backend.deleted) != 0 {
			t.Fatalf("unexpected DeleteRedirect calls for kernel-deleted entries: %v", backend.deleted)
		}
		if inbound.cgroupRecoveryExpiryPending {
			t.Fatal("unexpected expiry sweep wake when no redirect existed")
		}
	})

	t.Run("present_deletes_and_wakes", func(t *testing.T) {
		inbound := newInbound()
		keyPresent := netip.AddrPortFrom(addrPresent, listenerPort)
		backend := &fakeCgroupRedirectBackend{
			present: map[netip.AddrPort]commonEBPF.OriginalDestination{
				keyPresent: {Destination: netip.MustParseAddrPort("203.0.113.9:53")},
			},
		}
		inbound.deleteCgroupUDPRedirectsWith(backend, []netip.Addr{addrAbsent, addrPresent})
		if len(backend.deleted) != 1 || backend.deleted[0] != keyPresent {
			t.Fatalf("deleted redirects = %v, want [%v]", backend.deleted, keyPresent)
		}
		if !inbound.cgroupRecoveryExpiryPending {
			t.Fatal("expected expiry sweep wake after userspace DeleteRedirect")
		}
	})
}

func prepareTestCgroupBackend(t *testing.T, listenerPort uint16) *commonEBPF.CgroupBackend {
	t.Helper()
	selfBypass, err := commonEBPF.NewSelfBypassWithCapacity(commonEBPF.CompactSelfBypassSocketCapacity)
	if err != nil {
		if errors.Is(err, syscall.EPERM) || errors.Is(err, syscall.EACCES) || errors.Is(err, syscall.ENOSYS) {
			t.Skipf("kernel BPF map creation unavailable: %v", err)
		}
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = selfBypass.Close() })

	backend, err := commonEBPF.PrepareCgroup(commonEBPF.CgroupConfig{
		EnableUDP:    true,
		RedirectIPv4: netip.MustParsePrefix("127.64.0.0/10"),
		MapCapacity:  commonEBPF.CompactCgroupMapCapacity(),
		UDPTimeout:   time.Minute,
		SelfBypass:   selfBypass,
	})
	if err != nil {
		if errors.Is(err, syscall.EPERM) || errors.Is(err, syscall.EACCES) || errors.Is(err, syscall.ENOSYS) {
			t.Skipf("kernel BPF map creation unavailable: %v", err)
		}
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = backend.Close() })

	if err = backend.LoadPrograms(listenerPort); err != nil {
		if errors.Is(err, syscall.EPERM) || errors.Is(err, syscall.EACCES) || errors.Is(err, syscall.ENOSYS) {
			t.Skipf("kernel BPF program/map creation unavailable: %v", err)
		}
		t.Fatal(err)
	}
	return backend
}

func TestCgroupRecoveryNormalReleaseSkipsSweep(t *testing.T) {
	const listenerPort uint16 = 12345
	timing := ebpfRuntime.UDPRecoverySchedule{
		MaxIdle:          40 * time.Millisecond,
		Continuation:     10 * time.Millisecond,
		FallbackInterval: 50 * time.Millisecond,
		WatchdogInterval: 10 * time.Millisecond,
	}

	waitClientTableEmpty := func(t *testing.T, inbound *Inbound) {
		t.Helper()
		deadline := time.Now().Add(time.Second)
		for time.Now().Before(deadline) {
			if inbound.udpClientTable.count() == 0 {
				return
			}
			time.Sleep(5 * time.Millisecond)
		}
		t.Fatalf("udpClientTable still tracks %d clients after ReleaseSocket", inbound.udpClientTable.count())
	}

	t.Run("connected_release_skips_sweep", func(t *testing.T) {
		backend := prepareTestCgroupBackend(t, listenerPort)
		counting := &countingCgroupRecoveryBackend{
			backend: backend,
			swept:   make(chan cgroupRecoverySweepOutcome, 16),
			deleted: make(chan struct{}, 4),
			polled:  make(chan struct{}, 32),
		}

		connections := make(chan udpNATTestConnection, 1)
		inbound := &Inbound{
			ctx:    t.Context(),
			logger: logger.NOP(),
		}
		inbound.listeners.port = listenerPort
		inbound.setCgroupBackend(backend)
		inbound.udpNat = newUDPNATService(&udpNATTestHandler{connections: connections}, inbound.preparePacketConnection, time.Minute)
		t.Cleanup(func() { _ = inbound.udpNat.Close() })

		ctx, cancel := context.WithCancel(t.Context())
		scheduler := ebpfRuntime.NewUDPRecoveryScheduler(counting, timing, ebpfRuntime.UDPRecoveryHooks{})
		inbound.cgroupRecoveryScheduler = scheduler
		scheduler.Start(ctx, true)
		t.Cleanup(func() {
			cancel()
			scheduler.Stop()
		})

		const cookie uint64 = 4242
		client := netip.MustParseAddrPort("127.0.0.1:53100")
		origin := netip.MustParseAddrPort("203.0.113.9:53")
		redirect := netip.MustParseAddr("127.64.0.10")
		key := udpSessionKey{Source: client, Scope: udpSessionScopeLocalCgroup, SocketCookie: cookie}

		// Record the active connected UDP session. Its redirect is intentionally
		// absent from cgroup_udp_redirect, matching kernel sock_release having
		// already deleted it before emitting the ring-buffer release event.
		inbound.udpClientTable.setCgroupBinding(key, commonEBPF.OriginalDestination{
			Destination:  origin,
			SocketCookie: cookie,
			ConnectedUDP: true,
		}, redirect)
		inbound.udpNat.NewPacket(key, [][]byte{[]byte("hi")}, M.SocksaddrFromNetIP(client), M.SocksaddrFromNetIP(origin), nil)
		receiveUDPNATTestConnection(t, connections)

		inbound.udpNat.ReleaseSocket(cookie)
		inbound.enqueueCgroupRecoveryEvent(commonEBPF.UDPReleaseEvent{
			Listener:     netip.AddrPortFrom(redirect, listenerPort),
			SocketCookie: cookie,
		})

		waitClientTableEmpty(t, inbound)
		select {
		case <-counting.deleted:
		case <-time.After(time.Second):
			t.Fatal("timed out waiting for per-key DeleteUDPRecovery after normal release event")
		}

		waitFreshWatchdogPolls(t, counting.polled, 6)
		cancel()
		scheduler.Stop()

		if got := counting.sweepCalls.Load(); got != 0 {
			t.Fatalf("normal connected UDP socket release triggered %d unexpected map sweeps", got)
		}
	})

	t.Run("release_with_reply_alias_reclaims_alias", func(t *testing.T) {
		backend := prepareTestCgroupBackend(t, listenerPort)
		counting := &countingCgroupRecoveryBackend{
			backend: backend,
			swept:   make(chan cgroupRecoverySweepOutcome, 16),
			deleted: make(chan struct{}, 4),
			polled:  make(chan struct{}, 32),
		}

		connections := make(chan udpNATTestConnection, 1)
		inbound := &Inbound{
			ctx:    t.Context(),
			logger: logger.NOP(),
		}
		inbound.listeners.port = listenerPort
		inbound.setCgroupBackend(backend)
		inbound.udpNat = newUDPNATService(&udpNATTestHandler{connections: connections}, inbound.preparePacketConnection, time.Minute)
		t.Cleanup(func() { _ = inbound.udpNat.Close() })

		ctx, cancel := context.WithCancel(t.Context())
		scheduler := ebpfRuntime.NewUDPRecoveryScheduler(counting, timing, ebpfRuntime.UDPRecoveryHooks{})
		inbound.cgroupRecoveryScheduler = scheduler
		scheduler.Start(ctx, true)
		t.Cleanup(func() {
			cancel()
			scheduler.Stop()
		})

		const cookie uint64 = 4243
		client := netip.MustParseAddrPort("127.0.0.1:53101")
		origin := netip.MustParseAddrPort("203.0.113.9:53")
		aliasDestination := netip.MustParseAddrPort("203.0.113.10:53")
		redirect := netip.MustParseAddr("127.64.0.11")
		key := udpSessionKey{Source: client, Scope: udpSessionScopeLocalCgroup, SocketCookie: cookie}

		inbound.udpClientTable.setCgroupBinding(key, commonEBPF.OriginalDestination{
			Destination:  origin,
			SocketCookie: cookie,
			ConnectedUDP: true,
		}, redirect)
		inbound.udpNat.NewPacket(key, [][]byte{[]byte("hi")}, M.SocksaddrFromNetIP(client), M.SocksaddrFromNetIP(origin), nil)
		receiveUDPNATTestConnection(t, connections)

		clientState, loaded := inbound.udpClientTable.load(key)
		if !loaded {
			t.Fatal("missing UDP client state for active NAT session")
		}
		aliasRedirect, err := backend.ReserveUDPReplyRedirect(aliasDestination, listenerPort)
		if err != nil {
			t.Fatal(err)
		}
		if !inbound.udpClientTable.setCgroupReplyBinding(key, clientState, aliasDestination, aliasRedirect) {
			t.Fatal("failed to attach cgroup reply alias to active NAT session")
		}

		inbound.udpNat.ReleaseSocket(cookie)
		inbound.enqueueCgroupRecoveryEvent(commonEBPF.UDPReleaseEvent{
			Listener:     netip.AddrPortFrom(redirect, listenerPort),
			SocketCookie: cookie,
		})

		waitClientTableEmpty(t, inbound)
		waitCompleteSweep(t, counting.swept)

		recovered, err := backend.RecoverUDPOriginal(netip.AddrPortFrom(aliasRedirect, listenerPort))
		if !errors.Is(err, unix.ENOENT) {
			t.Fatalf("reply alias was not reclaimed after MaxIdle: recovered=%+v err=%v", recovered, err)
		}

		sweepsAfterReclaim := counting.sweepCalls.Load()
		waitFreshWatchdogPolls(t, counting.polled, 6)
		cancel()
		scheduler.Stop()

		if got := counting.sweepCalls.Load(); got != sweepsAfterReclaim {
			t.Fatalf("scheduler continued sweeping after reply alias reclaim: before=%d after=%d", sweepsAfterReclaim, got)
		}
	})
}

func TestCgroupRecoveryReclaimsUserspaceDeletedRedirect(t *testing.T) {
	const listenerPort uint16 = 12345
	backend := prepareTestCgroupBackend(t, listenerPort)

	origin := netip.MustParseAddrPort("203.0.113.9:53")
	redirect, err := backend.ReserveUDPReplyRedirect(origin, listenerPort)
	if err != nil {
		t.Fatal(err)
	}

	counting := &countingCgroupRecoveryBackend{
		backend: backend,
		swept:   make(chan cgroupRecoverySweepOutcome, 16),
		polled:  make(chan struct{}, 32),
	}

	inbound := &Inbound{
		logger: logger.NOP(),
	}
	inbound.listeners.port = listenerPort
	inbound.setCgroupBackend(backend)

	ctx, cancel := context.WithCancel(t.Context())
	timing := ebpfRuntime.UDPRecoverySchedule{
		MaxIdle:          40 * time.Millisecond,
		Continuation:     10 * time.Millisecond,
		FallbackInterval: 50 * time.Millisecond,
		WatchdogInterval: 10 * time.Millisecond,
	}
	scheduler := ebpfRuntime.NewUDPRecoveryScheduler(counting, timing, ebpfRuntime.UDPRecoveryHooks{})
	inbound.cgroupRecoveryScheduler = scheduler
	scheduler.Start(ctx, true)
	t.Cleanup(func() {
		cancel()
		scheduler.Stop()
	})

	// Simulate NAT idle-timeout cleanup calling DeleteRedirect in userspace.
	// This moves the redirect into sb_cg_recover without emitting a ringbuf event.
	inbound.deleteCgroupUDPRedirects([]netip.Addr{redirect})

	waitCompleteSweep(t, counting.swept)

	recovered, err := backend.RecoverUDPOriginal(netip.AddrPortFrom(redirect, listenerPort))
	if !errors.Is(err, unix.ENOENT) {
		t.Fatalf("userspace-deleted redirect was not reclaimed after MaxIdle: recovered=%+v err=%v", recovered, err)
	}
}

func TestCgroupRecoveryReclaimsAfterNetworkHandover(t *testing.T) {
	const listenerPort uint16 = 12345
	backend := prepareTestCgroupBackend(t, listenerPort)
	if err := backend.ResetNetworkState(); err != nil {
		t.Fatal(err)
	}

	// Seed sb_cg_recover before starting the scheduler, representing an entry
	// written under network generation 1 whose per-key DeleteUDPRecovery will be
	// skipped once InterfaceUpdated advances the generation to 2.
	origin := netip.MustParseAddrPort("203.0.113.12:53")
	redirect, err := backend.ReserveUDPReplyRedirect(origin, listenerPort)
	if err != nil {
		t.Fatal(err)
	}
	if err = backend.DeleteRedirect(commonEBPF.ProtocolUDP, netip.AddrPortFrom(redirect, listenerPort)); err != nil {
		t.Fatal(err)
	}

	counting := &countingCgroupRecoveryBackend{
		backend: backend,
		swept:   make(chan cgroupRecoverySweepOutcome, 16),
		deleted: make(chan struct{}, 4),
		polled:  make(chan struct{}, 32),
	}

	defaultMonitor := &testDefaultInterfaceMonitor{current: &control.Interface{Name: "rmnet_data0", Index: 19}}
	inbound := &Inbound{
		logger:         logger.NOP(),
		networkManager: &testInterfaceNetworkManager{defaultMonitor: defaultMonitor},
	}
	inbound.listeners.port = listenerPort
	inbound.setCgroupBackend(backend)

	ctx, cancel := context.WithCancel(t.Context())
	timing := ebpfRuntime.UDPRecoverySchedule{
		MaxIdle:          40 * time.Millisecond,
		Continuation:     10 * time.Millisecond,
		FallbackInterval: 50 * time.Millisecond,
		WatchdogInterval: 10 * time.Millisecond,
	}
	scheduler := ebpfRuntime.NewUDPRecoveryScheduler(counting, timing, ebpfRuntime.UDPRecoveryHooks{})
	inbound.cgroupRecoveryScheduler = scheduler
	scheduler.Start(ctx, true)
	t.Cleanup(func() {
		cancel()
		scheduler.Stop()
	})

	// Enqueue a prior-generation release event, then trigger a network handover
	// before maxIdle expires so per-key DeleteUDPRecovery skips it on generation
	// mismatch (returning false, nil before map lookup). InterfaceUpdated must
	// schedule a coalesced expiry sweep that reclaims the real sb_cg_recover entry.
	inbound.enqueueCgroupRecoveryEvent(commonEBPF.UDPReleaseEvent{
		Listener:          netip.AddrPortFrom(redirect, listenerPort),
		SocketCookie:      4244,
		NetworkGeneration: 1,
	})
	inbound.InterfaceUpdated(t.Context())

	select {
	case <-counting.deleted:
	case <-time.After(time.Second):
		t.Fatal("timed out waiting for prior-generation DeleteUDPRecovery attempt")
	}
	waitCompleteSweep(t, counting.swept)

	recovered, err := backend.RecoverUDPOriginal(netip.AddrPortFrom(redirect, listenerPort))
	if !errors.Is(err, unix.ENOENT) {
		t.Fatalf("prior-generation recovery entry was not reclaimed after network handover: recovered=%+v err=%v", recovered, err)
	}

	sweepsAfterHandover := counting.sweepCalls.Load()
	waitFreshWatchdogPolls(t, counting.polled, 6)
	cancel()
	scheduler.Stop()

	if got := counting.sweepCalls.Load(); got != sweepsAfterHandover {
		t.Fatalf("scheduler continued sweeping after handover reclaim: before=%d after=%d", sweepsAfterHandover, got)
	}
}
