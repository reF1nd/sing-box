//go:build with_tailscale && with_ebpf && (linux || android)

package derp

import (
	"net"
	"net/netip"
	"path/filepath"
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

type testDERPSelfBypassNetworkManager struct {
	adapter.NetworkManager
	registry commonEBPF.SocketRegistry
}

func (m *testDERPSelfBypassNetworkManager) EBPFSelfBypassRegistry() commonEBPF.SocketRegistry {
	return m.registry
}

type testDERPSelfBypassRegistry struct {
	mu                sync.Mutex
	nextCookie        uint64
	cookiesByFD       map[uintptr]uint64
	fdByCookie        map[uint64]uintptr
	registerCalls     int
	unregisterCalls   int
	unregisterFDAlive []bool
}

func newTestDERPSelfBypassRegistry() *testDERPSelfBypassRegistry {
	return &testDERPSelfBypassRegistry{
		nextCookie:  400,
		cookiesByFD: make(map[uintptr]uint64),
		fdByCookie:  make(map[uint64]uintptr),
	}
}

func (*testDERPSelfBypassRegistry) NeedsUserspaceRegistration() bool { return true }
func (*testDERPSelfBypassRegistry) NeedsUserspaceUnregister() bool   { return true }

func (r *testDERPSelfBypassRegistry) SocketCookie(raw syscall.RawConn) (uint64, error) {
	var fd uintptr
	if err := raw.Control(func(rawFD uintptr) { fd = rawFD }); err != nil {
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

func (r *testDERPSelfBypassRegistry) RegisterSocket(raw syscall.RawConn) (commonEBPF.SocketRegistration, error) {
	cookie, err := r.SocketCookie(raw)
	if err != nil {
		return commonEBPF.SocketRegistration{}, err
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	r.registerCalls++
	return commonEBPF.SocketRegistration{Cookie: cookie}, nil
}

func (r *testDERPSelfBypassRegistry) UnregisterCookie(cookie uint64) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.unregisterCalls++
	fd := r.fdByCookie[cookie]
	_, err := syscall.GetsockoptInt(int(fd), syscall.SOL_SOCKET, syscall.SO_TYPE)
	r.unregisterFDAlive = append(r.unregisterFDAlive, err == nil)
	return nil
}

func TestDERPSTUNListenerUnregistersEBPFSelfBypassBeforeClose(t *testing.T) {
	dir := t.TempDir()
	certPath, keyPath := writeSelfSignedDERPCert(t, dir)
	stunPort := allocateFreeDERPUDPPort(t)

	registry := newTestDERPSelfBypassRegistry()
	ctx := service.ContextWith[adapter.NetworkManager](t.Context(), &testDERPSelfBypassNetworkManager{registry: registry})
	logger := log.NewNOPFactory().NewLogger("derp-ebpf-test")

	svc, err := NewService(ctx, logger, "derp-in", option.DERPServiceOptions{
		ListenOptions: option.ListenOptions{
			Listen:     new(badoption.Addr(netip.MustParseAddr("127.0.0.1"))),
			ListenPort: 0,
		},
		InboundTLSOptionsContainer: option.InboundTLSOptionsContainer{
			TLS: &option.InboundTLSOptions{
				Enabled:         true,
				CertificatePath: certPath,
				KeyPath:         keyPath,
			},
		},
		ConfigPath: filepath.Join(dir, "derp.key"),
		STUN: &option.DERPSTUNListenOptions{
			Enabled: true,
			ListenOptions: option.ListenOptions{
				Listen:     new(badoption.Addr(netip.MustParseAddr("127.0.0.1"))),
				ListenPort: stunPort,
			},
		},
	})
	require.NoError(t, err)

	scope := adapter.NewScope(ctx, logger)
	require.NoError(t, scope.Start("derp", svc, adapter.StartStateStart))
	require.Equal(t, 1, registry.registerCalls)
	require.Equal(t, 0, registry.unregisterCalls)

	require.NoError(t, scope.Close())
	require.Equal(t, 1, registry.unregisterCalls)
	require.Equal(t, []bool{true}, registry.unregisterFDAlive)

	rebind, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: int(stunPort)})
	require.NoError(t, err)
	require.NoError(t, rebind.Close())
}
