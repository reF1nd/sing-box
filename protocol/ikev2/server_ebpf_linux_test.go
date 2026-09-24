//go:build with_ebpf && (linux || android)

package ikev2

import (
	"errors"
	"net"
	"net/netip"
	"sync"
	"syscall"
	"testing"

	commonEBPF "github.com/CHIZI-0618/sing-ebpf"
	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/common/dialer"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing/common"
	"github.com/sagernet/sing/common/bufio"
	"github.com/sagernet/sing/common/json/badoption"
	N "github.com/sagernet/sing/common/network"

	"github.com/stretchr/testify/require"
)

type testEBPFSelfBypassNetworkManager struct {
	adapter.NetworkManager
	registry dialer.EBPFSelfBypassRegistry
}

func (m *testEBPFSelfBypassNetworkManager) EBPFSelfBypassRegistry() dialer.EBPFSelfBypassRegistry {
	return m.registry
}

type testEBPFSelfBypassRegistry struct {
	mu                   sync.Mutex
	needsRegistration    bool
	needsUnregister      bool
	registerErr          error
	nextCookie           uint64
	cookiesByFD          map[uintptr]uint64
	fdByCookie           map[uint64]uintptr
	registerCalls        int
	unregisterCalls      int
	unregisterFDAlive    []bool
	registeredCookieList []uint64
}

func newTestEBPFSelfBypassRegistry(needsUnregister bool) *testEBPFSelfBypassRegistry {
	return &testEBPFSelfBypassRegistry{
		needsRegistration: true,
		needsUnregister:   needsUnregister,
		nextCookie:        100,
		cookiesByFD:       make(map[uintptr]uint64),
		fdByCookie:        make(map[uint64]uintptr),
	}
}

func (r *testEBPFSelfBypassRegistry) NeedsUserspaceRegistration() bool {
	return r.needsRegistration
}

func (r *testEBPFSelfBypassRegistry) NeedsUserspaceUnregister() bool {
	return r.needsUnregister
}

func (r *testEBPFSelfBypassRegistry) SocketCookie(raw syscall.RawConn) (uint64, error) {
	var fd uintptr
	err := raw.Control(func(rawFD uintptr) {
		fd = rawFD
	})
	if err != nil {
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

func (r *testEBPFSelfBypassRegistry) RegisterSocket(raw syscall.RawConn) (commonEBPF.SocketRegistration, error) {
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
	r.registeredCookieList = append(r.registeredCookieList, cookie)
	return commonEBPF.SocketRegistration{Cookie: cookie}, nil
}

func (r *testEBPFSelfBypassRegistry) UnregisterCookie(cookie uint64) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.unregisterCalls++
	fd := r.fdByCookie[cookie]
	_, err := syscall.GetsockoptInt(int(fd), syscall.SOL_SOCKET, syscall.SO_TYPE)
	r.unregisterFDAlive = append(r.unregisterFDAlive, err == nil)
	return nil
}

func TestIKEv2ServerListenUDPEBPFSelfBypassLifecycle(t *testing.T) {
	t.Run("userspace_unregister_on_close_before_fd_closed", func(t *testing.T) {
		registry := newTestEBPFSelfBypassRegistry(true)
		logger := log.NewNOPFactory().Logger()
		scope := adapter.NewScope(t.Context(), logger)
		server := &ServerEndpoint{
			endpointBase: endpointBase{
				logger:  logger,
				network: &testEBPFSelfBypassNetworkManager{registry: registry},
			},
			ctx: t.Context(),
			options: option.IKEv2ServerEndpointOptions{
				ListenOptions: option.ListenOptions{
					Listen: new(badoption.Addr(netip.MustParseAddr("127.0.0.1"))),
				},
			},
		}
		packetConn, err := server.listenUDP(scope, 0)
		require.NoError(t, err)
		require.Equal(t, 1, registry.registerCalls)
		require.Equal(t, 0, registry.unregisterCalls)

		// Verify Upstream, SyscallConn, and Replaceable preserve batch I/O via bufio.NewPacketConn.
		udpConn, ok := common.Cast[*net.UDPConn](packetConn)
		require.True(t, ok)
		require.NotNil(t, udpConn)
		syscallConn, ok := packetConn.(syscall.Conn)
		require.True(t, ok)
		rawConn, err := syscallConn.SyscallConn()
		require.NoError(t, err)
		require.NotNil(t, rawConn)
		rPolicy, ok := packetConn.(N.ReaderWithUpstream)
		require.True(t, ok)
		require.True(t, rPolicy.ReaderReplaceable())
		wPolicy, ok := packetConn.(N.WriterWithUpstream)
		require.True(t, ok)
		require.True(t, wPolicy.WriterReplaceable())
		conn := bufio.NewPacketConn(packetConn)
		require.Same(t, packetConn, conn)
		_, readBatchOK := bufio.CreatePacketBatchReadWaiter(conn)
		require.True(t, readBatchOK)
		_, writeBatchOK := bufio.CreatePacketBatchWriter(conn)
		require.True(t, writeBatchOK)

		// Closing via packetConn (like sing-ikev2 Server.Close) must unregister while FD is alive.
		require.NoError(t, packetConn.Close())
		require.Equal(t, 1, registry.unregisterCalls)
		require.Equal(t, []bool{true}, registry.unregisterFDAlive)

		// Repeated Close and scope.Close must be idempotent.
		_ = packetConn.Close()
		_ = scope.Close()
		require.Equal(t, 1, registry.unregisterCalls)
	})

	t.Run("scope_close_cleans_up_before_server_start", func(t *testing.T) {
		registry := newTestEBPFSelfBypassRegistry(true)
		logger := log.NewNOPFactory().Logger()
		scope := adapter.NewScope(t.Context(), logger)
		server := &ServerEndpoint{
			endpointBase: endpointBase{
				logger:  logger,
				network: &testEBPFSelfBypassNetworkManager{registry: registry},
			},
			ctx: t.Context(),
			options: option.IKEv2ServerEndpointOptions{
				ListenOptions: option.ListenOptions{
					Listen: new(badoption.Addr(netip.MustParseAddr("127.0.0.1"))),
				},
			},
		}
		_, err := server.listenUDP(scope, 0)
		require.NoError(t, err)
		require.Equal(t, 1, registry.registerCalls)
		require.Equal(t, 0, registry.unregisterCalls)

		require.NoError(t, scope.Close())
		require.Equal(t, 1, registry.unregisterCalls)
		require.Equal(t, []bool{true}, registry.unregisterFDAlive)
	})

	t.Run("kernel_owned_does_not_wrap", func(t *testing.T) {
		registry := newTestEBPFSelfBypassRegistry(false)
		logger := log.NewNOPFactory().Logger()
		scope := adapter.NewScope(t.Context(), logger)
		server := &ServerEndpoint{
			endpointBase: endpointBase{
				logger:  logger,
				network: &testEBPFSelfBypassNetworkManager{registry: registry},
			},
			ctx: t.Context(),
			options: option.IKEv2ServerEndpointOptions{
				ListenOptions: option.ListenOptions{
					Listen: new(badoption.Addr(netip.MustParseAddr("127.0.0.1"))),
				},
			},
		}
		packetConn, err := server.listenUDP(scope, 0)
		require.NoError(t, err)
		_, wrapped := packetConn.(*ikev2SelfBypassPacketConn)
		require.False(t, wrapped)
		require.Equal(t, 1, registry.registerCalls)
		require.NoError(t, scope.Close())
		require.Equal(t, 0, registry.unregisterCalls)
	})

	t.Run("register_error_closes_listener", func(t *testing.T) {
		registerErr := errors.New("mock self-bypass register failed")
		registry := newTestEBPFSelfBypassRegistry(true)
		registry.registerErr = registerErr
		logger := log.NewNOPFactory().Logger()
		scope := adapter.NewScope(t.Context(), logger)
		server := &ServerEndpoint{
			endpointBase: endpointBase{
				logger:  logger,
				network: &testEBPFSelfBypassNetworkManager{registry: registry},
			},
			ctx: t.Context(),
			options: option.IKEv2ServerEndpointOptions{
				ListenOptions: option.ListenOptions{
					Listen: new(badoption.Addr(netip.MustParseAddr("127.0.0.1"))),
				},
			},
		}
		packetConn, err := server.listenUDP(scope, 0)
		require.ErrorIs(t, err, registerErr)
		require.Nil(t, packetConn)
		require.Equal(t, 1, registry.registerCalls)
		require.Equal(t, 0, registry.unregisterCalls)
		for fd := range registry.cookiesByFD {
			_, sockErr := syscall.GetsockoptInt(int(fd), syscall.SOL_SOCKET, syscall.SO_TYPE)
			require.Error(t, sockErr, "listener FD must be closed when registration fails")
		}
		require.NoError(t, scope.Close())
	})

	t.Run("udp_gso_disabled_propagates_through_self_bypass_wrapper", func(t *testing.T) {
		for _, tc := range []struct {
			name        string
			udpGSO      *bool
			wantDisable bool
		}{
			{name: "default_gso", udpGSO: nil, wantDisable: false},
			{name: "disabled_gso", udpGSO: new(false), wantDisable: true},
		} {
			t.Run(tc.name, func(t *testing.T) {
				registry := newTestEBPFSelfBypassRegistry(true)
				logger := log.NewNOPFactory().Logger()
				scope := adapter.NewScope(t.Context(), logger)
				server := &ServerEndpoint{
					endpointBase: endpointBase{
						logger:  logger,
						network: &testEBPFSelfBypassNetworkManager{registry: registry},
					},
					ctx: t.Context(),
					options: option.IKEv2ServerEndpointOptions{
						ListenOptions: option.ListenOptions{
							Listen: new(badoption.Addr(netip.MustParseAddr("127.0.0.1"))),
							UDPGSO: tc.udpGSO,
						},
					},
				}
				packetConn, err := server.listenUDP(scope, 0)
				require.NoError(t, err)
				conn := bufio.NewPacketConn(packetConn)
				require.Same(t, packetConn, conn)
				require.Equal(t, tc.wantDisable, N.IsGSODisabled(conn))
				_, readBatchOK := bufio.CreatePacketBatchReadWaiter(conn)
				require.True(t, readBatchOK)
				_, writeBatchOK := bufio.CreatePacketBatchWriter(conn)
				require.True(t, writeBatchOK)
				udpConn, ok := common.Cast[*net.UDPConn](packetConn)
				require.True(t, ok)
				require.NotNil(t, udpConn)
				require.NoError(t, packetConn.Close())
				require.Equal(t, 1, registry.unregisterCalls)
				require.Equal(t, []bool{true}, registry.unregisterFDAlive)
				_ = scope.Close()
			})
		}
	})
}
