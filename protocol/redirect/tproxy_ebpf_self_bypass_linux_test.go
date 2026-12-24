//go:build with_ebpf && (linux || android)

package redirect

import (
	"errors"
	"net"
	"net/netip"
	"sync"
	"syscall"
	"testing"

	commonEBPF "github.com/CHIZI-0618/sing-ebpf"
	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/common/listener"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing/common/buf"
	M "github.com/sagernet/sing/common/metadata"
	"github.com/sagernet/sing/service"

	"github.com/stretchr/testify/require"
)

type testTProxySelfBypassNetworkManager struct {
	adapter.NetworkManager
	registry commonEBPF.SocketRegistry
}

func (m *testTProxySelfBypassNetworkManager) EBPFSelfBypassRegistry() commonEBPF.SocketRegistry {
	return m.registry
}

type testTProxySelfBypassRegistry struct {
	mu                sync.Mutex
	nextCookie        uint64
	cookiesByFD       map[uintptr]uint64
	fdByCookie        map[uint64]uintptr
	registerCalls     int
	unregisterCalls   int
	unregisterFDAlive []bool
}

func newTestTProxySelfBypassRegistry() *testTProxySelfBypassRegistry {
	return &testTProxySelfBypassRegistry{
		nextCookie:  300,
		cookiesByFD: make(map[uintptr]uint64),
		fdByCookie:  make(map[uint64]uintptr),
	}
}

func (*testTProxySelfBypassRegistry) NeedsUserspaceRegistration() bool { return true }
func (*testTProxySelfBypassRegistry) NeedsUserspaceUnregister() bool   { return true }

func (r *testTProxySelfBypassRegistry) SocketCookie(raw syscall.RawConn) (uint64, error) {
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

func (r *testTProxySelfBypassRegistry) RegisterSocket(raw syscall.RawConn) (commonEBPF.SocketRegistration, error) {
	cookie, err := r.SocketCookie(raw)
	if err != nil {
		return commonEBPF.SocketRegistration{}, err
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	r.registerCalls++
	return commonEBPF.SocketRegistration{Cookie: cookie}, nil
}

func (r *testTProxySelfBypassRegistry) UnregisterCookie(cookie uint64) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.unregisterCalls++
	fd := r.fdByCookie[cookie]
	_, err := syscall.GetsockoptInt(int(fd), syscall.SOL_SOCKET, syscall.SO_TYPE)
	r.unregisterFDAlive = append(r.unregisterFDAlive, err == nil)
	return nil
}

func TestTProxyPacketWriterUnregistersSocketsOnOwnClose(t *testing.T) {
	registry := newTestTProxySelfBypassRegistry()
	ctx := service.ContextWith[adapter.NetworkManager](t.Context(), &testTProxySelfBypassNetworkManager{registry: registry})
	ln := listener.New(listener.Options{
		Context:    ctx,
		Logger:     log.NewNOPFactory().Logger(),
		DisableLog: true,
	})
	defer func() { _ = ln.Close() }()

	sink, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	require.NoError(t, err)
	defer sink.Close()

	writer := &tproxyPacketWriter{
		ctx:         ctx,
		listener:    ln,
		source:      sink.LocalAddr().(*net.UDPAddr).AddrPort(),
		destination: M.SocksaddrFrom(netip.MustParseAddr("127.0.0.1"), 0),
	}

	// 1. Ephemeral socket (destination != w.destination) must unregister before close on return.
	payload1 := buf.As([]byte("ephemeral"))
	err = writer.WritePacket(payload1, M.SocksaddrFrom(netip.MustParseAddr("127.0.0.2"), 0))
	if err != nil && (errors.Is(err, syscall.EPERM) || errors.Is(err, syscall.EACCES)) {
		t.Skipf("IP_TRANSPARENT requires CAP_NET_ADMIN: %v", err)
	}
	require.NoError(t, err)
	require.Equal(t, 1, registry.registerCalls)
	require.Equal(t, 1, registry.unregisterCalls)
	require.Equal(t, []bool{true}, registry.unregisterFDAlive)

	// 2. Cached socket (destination == w.destination) stays registered until writer.close().
	payload2 := buf.As([]byte("cached"))
	require.NoError(t, writer.WritePacket(payload2, writer.destination))
	require.Equal(t, 2, registry.registerCalls)
	require.Equal(t, 1, registry.unregisterCalls)

	// Batch writer must still work on the concrete *net.UDPConn.
	batchWriter, err := writer.cachedBatchWriter()
	require.NoError(t, err)
	require.NotNil(t, batchWriter)

	writer.close()
	require.Equal(t, 2, registry.unregisterCalls)
	require.Equal(t, []bool{true, true}, registry.unregisterFDAlive)

	// Closing the shared listener afterward must not double-unregister writer-owned sockets.
	require.NoError(t, ln.Close())
	require.Equal(t, 2, registry.unregisterCalls)
}
