//go:build with_ebpf && (linux || android)

package listener

import (
	"errors"
	"net"
	"net/netip"
	"sync"
	"syscall"
	"testing"

	commonEBPF "github.com/CHIZI-0618/sing-ebpf"
	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing/common/json/badoption"
	"github.com/sagernet/sing/service"

	"github.com/stretchr/testify/require"
)

type testListenerSelfBypassNetworkManager struct {
	adapter.NetworkManager
	registry commonEBPF.SocketRegistry
}

func (m *testListenerSelfBypassNetworkManager) EBPFSelfBypassRegistry() commonEBPF.SocketRegistry {
	return m.registry
}

type testListenerSelfBypassRegistry struct {
	mu                sync.Mutex
	needsRegistration bool
	needsUnregister   bool
	registerErr       error
	nextCookie        uint64
	cookiesByFD       map[uintptr]uint64
	fdByCookie        map[uint64]uintptr
	registerCalls     int
	unregisterCalls   int
	unregisterFDAlive []bool
}

func newTestListenerSelfBypassRegistry(needsUnregister bool) *testListenerSelfBypassRegistry {
	return &testListenerSelfBypassRegistry{
		needsRegistration: true,
		needsUnregister:   needsUnregister,
		nextCookie:        200,
		cookiesByFD:       make(map[uintptr]uint64),
		fdByCookie:        make(map[uint64]uintptr),
	}
}

func (r *testListenerSelfBypassRegistry) NeedsUserspaceRegistration() bool {
	return r.needsRegistration
}

func (r *testListenerSelfBypassRegistry) NeedsUserspaceUnregister() bool {
	return r.needsUnregister
}

func (r *testListenerSelfBypassRegistry) SocketCookie(raw syscall.RawConn) (uint64, error) {
	var fd uintptr
	if err := raw.Control(func(rawFD uintptr) {
		fd = rawFD
	}); err != nil {
		return 0, err
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	cookie, ok := r.cookiesByFD[fd]
	if !ok {
		r.nextCookie++
		cookie = r.nextCookie
		r.cookiesByFD[fd] = cookie
		r.fdByCookie[cookie] = fd
	}
	return cookie, nil
}

func (r *testListenerSelfBypassRegistry) RegisterSocket(raw syscall.RawConn) (commonEBPF.SocketRegistration, error) {
	cookie, err := r.SocketCookie(raw)
	if err != nil {
		return commonEBPF.SocketRegistration{}, err
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	r.registerCalls++
	if r.registerErr != nil {
		return commonEBPF.SocketRegistration{}, r.registerErr
	}
	return commonEBPF.SocketRegistration{Cookie: cookie}, nil
}

func (r *testListenerSelfBypassRegistry) UnregisterCookie(cookie uint64) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.unregisterCalls++
	fd := r.fdByCookie[cookie]
	_, err := syscall.GetsockoptInt(int(fd), syscall.SOL_SOCKET, syscall.SO_TYPE)
	r.unregisterFDAlive = append(r.unregisterFDAlive, err == nil)
	return nil
}

func TestListenerUDPEBPFSelfBypassLifecycle(t *testing.T) {
	t.Run("listen_udp_preserves_concrete_udpconn_and_unregisters_before_close", func(t *testing.T) {
		registry := newTestListenerSelfBypassRegistry(true)
		ctx := service.ContextWith[adapter.NetworkManager](t.Context(), &testListenerSelfBypassNetworkManager{registry: registry})
		instance := New(Options{
			Context:    ctx,
			Logger:     log.NewNOPFactory().Logger(),
			Network:    []string{"udp"},
			DisableLog: true,
			Listen: option.ListenOptions{
				Listen: new(badoption.Addr(netip.MustParseAddr("127.0.0.1"))),
			},
		})
		packetConn, err := instance.ListenUDP()
		require.NoError(t, err)
		// Callers such as service/derp, protocol/openvpn, and quic-go require concrete *net.UDPConn.
		_, isRawUDPConn := packetConn.(*net.UDPConn)
		require.True(t, isRawUDPConn)
		require.Equal(t, 1, registry.registerCalls)
		require.Equal(t, 0, registry.unregisterCalls)

		require.NoError(t, instance.Close())
		require.ErrorIs(t, instance.Close(), net.ErrClosed)
		require.Equal(t, 1, registry.unregisterCalls)
		require.Equal(t, []bool{true}, registry.unregisterFDAlive)
	})

	t.Run("listen_packet_registers_and_unregisters_on_listener_close", func(t *testing.T) {
		registry := newTestListenerSelfBypassRegistry(true)
		ctx := service.ContextWith[adapter.NetworkManager](t.Context(), &testListenerSelfBypassNetworkManager{registry: registry})
		instance := New(Options{
			Context:    ctx,
			Logger:     log.NewNOPFactory().Logger(),
			DisableLog: true,
		})
		packetConn, err := instance.ListenPacket(net.ListenConfig{}, t.Context(), "udp4", "127.0.0.1:0")
		require.NoError(t, err)
		_, isRawUDPConn := packetConn.(*net.UDPConn)
		require.True(t, isRawUDPConn)
		require.Equal(t, 1, registry.registerCalls)

		require.NoError(t, instance.Close())
		require.Equal(t, 1, registry.unregisterCalls)
		require.Equal(t, []bool{true}, registry.unregisterFDAlive)
		_ = packetConn.Close()
	})

	t.Run("listen_packet_with_cleanup_transfers_ownership_to_caller", func(t *testing.T) {
		registry := newTestListenerSelfBypassRegistry(true)
		ctx := service.ContextWith[adapter.NetworkManager](t.Context(), &testListenerSelfBypassNetworkManager{registry: registry})
		instance := New(Options{
			Context:    ctx,
			Logger:     log.NewNOPFactory().Logger(),
			DisableLog: true,
		})
		packetConn, cleanup, err := instance.ListenPacketWithCleanup(net.ListenConfig{}, t.Context(), "udp4", "127.0.0.1:0")
		require.NoError(t, err)
		_, isRawUDPConn := packetConn.(*net.UDPConn)
		require.True(t, isRawUDPConn)
		require.NotNil(t, cleanup)
		require.Equal(t, 1, registry.registerCalls)
		require.Empty(t, instance.ebpfCleanups)

		cleanup()
		cleanup()
		require.NoError(t, packetConn.Close())
		require.Equal(t, 1, registry.unregisterCalls)
		require.Equal(t, []bool{true}, registry.unregisterFDAlive)

		require.NoError(t, instance.Close())
		require.Equal(t, 1, registry.unregisterCalls)
	})

	t.Run("disable_packet_output_skips_internal_ebpf_redirect_listeners", func(t *testing.T) {
		registry := newTestListenerSelfBypassRegistry(true)
		ctx := service.ContextWith[adapter.NetworkManager](t.Context(), &testListenerSelfBypassNetworkManager{registry: registry})
		instance := New(Options{
			Context:             ctx,
			Logger:              log.NewNOPFactory().Logger(),
			Network:             []string{"udp"},
			DisablePacketOutput: true,
			DisableLog:          true,
			Listen: option.ListenOptions{
				Listen: new(badoption.Addr(netip.MustParseAddr("127.0.0.1"))),
			},
		})
		_, err := instance.ListenUDP()
		require.NoError(t, err)
		require.Equal(t, 0, registry.registerCalls)
		require.NoError(t, instance.Close())
		require.Equal(t, 0, registry.unregisterCalls)
	})

	t.Run("register_error_closes_bound_udp_socket", func(t *testing.T) {
		registerErr := errors.New("mock self-bypass register failed")
		registry := newTestListenerSelfBypassRegistry(true)
		registry.registerErr = registerErr
		ctx := service.ContextWith[adapter.NetworkManager](t.Context(), &testListenerSelfBypassNetworkManager{registry: registry})
		instance := New(Options{
			Context:    ctx,
			Logger:     log.NewNOPFactory().Logger(),
			Network:    []string{"udp"},
			DisableLog: true,
			Listen: option.ListenOptions{
				Listen: new(badoption.Addr(netip.MustParseAddr("127.0.0.1"))),
			},
		})
		packetConn, err := instance.ListenUDP()
		require.ErrorIs(t, err, registerErr)
		require.Nil(t, packetConn)
		require.Nil(t, instance.UDPConn())
		require.Equal(t, 1, registry.registerCalls)
		for fd := range registry.cookiesByFD {
			_, sockErr := syscall.GetsockoptInt(int(fd), syscall.SOL_SOCKET, syscall.SO_TYPE)
			require.Error(t, sockErr, "UDP socket FD must be closed when registration fails")
		}
	})

	t.Run("real_self_bypass_direct_slot_release_without_fallback_reclaim", func(t *testing.T) {
		tracker, err := commonEBPF.NewSelfBypassWithCapacity(1)
		require.NoError(t, err)
		defer tracker.Close()

		probe, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
		require.NoError(t, err)
		rawProbe, err := probe.SyscallConn()
		require.NoError(t, err)
		reg, err := tracker.RegisterSocket(rawProbe)
		_ = probe.Close()
		if err != nil {
			if errors.Is(err, syscall.EPERM) || errors.Is(err, syscall.EACCES) || errors.Is(err, syscall.ENOSYS) {
				t.Skipf("kernel BPF map creation unavailable: %v", err)
			}
			t.Fatal(err)
		}
		require.NoError(t, tracker.UnregisterSocket(reg))

		ctx := service.ContextWith[adapter.NetworkManager](t.Context(), &testListenerSelfBypassNetworkManager{registry: tracker})
		first := New(Options{
			Context:    ctx,
			Logger:     log.NewNOPFactory().Logger(),
			Network:    []string{"udp"},
			DisableLog: true,
			Listen: option.ListenOptions{
				Listen: new(badoption.Addr(netip.MustParseAddr("127.0.0.1"))),
			},
		})
		_, err = first.ListenUDP()
		require.NoError(t, err)

		second := New(Options{
			Context:    ctx,
			Logger:     log.NewNOPFactory().Logger(),
			Network:    []string{"udp"},
			DisableLog: true,
			Listen: option.ListenOptions{
				Listen: new(badoption.Addr(netip.MustParseAddr("127.0.0.1"))),
			},
		})
		_, err = second.ListenUDP()
		require.ErrorIs(t, err, syscall.E2BIG)

		before := tracker.Diagnostics()
		require.NoError(t, first.Close())

		_, err = second.ListenUDP()
		require.NoError(t, err)
		require.NoError(t, second.Close())

		after := tracker.Diagnostics()
		require.Equal(t, before.ReclaimAttempts, after.ReclaimAttempts)
		require.Equal(t, before.ReclaimedSockets, after.ReclaimedSockets)
	})
}
