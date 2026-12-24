//go:build with_ebpf && (linux || android)

package openvpn

import (
	"bytes"
	"context"
	"errors"
	"net"
	"net/netip"
	"os"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"

	commonEBPF "github.com/CHIZI-0618/sing-ebpf"
	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/common/dialer"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	ovpntransport "github.com/sagernet/sing-box/transport/openvpn"
	ovpn "github.com/sagernet/sing-openvpn"
	"github.com/sagernet/sing-tun"
	"github.com/sagernet/sing/common"
	"github.com/sagernet/sing/common/buf"
	"github.com/sagernet/sing/common/bufio"
	"github.com/sagernet/sing/common/control"
	"github.com/sagernet/sing/common/json/badoption"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"github.com/sagernet/sing/common/x/list"
	"github.com/sagernet/sing/service"
)

type recordingSelfBypassRecord struct {
	fd                 int
	registerCount      int
	unregisterCount    int
	fdOpenAtUnregister bool
}

type recordingSelfBypassRegistry struct {
	mu          sync.Mutex
	registerErr error
	nextCookie  uint64
	cookieByFD  map[int]uint64
	records     map[uint64]*recordingSelfBypassRecord
}

func newRecordingSelfBypassRegistry() *recordingSelfBypassRegistry {
	return &recordingSelfBypassRegistry{
		cookieByFD: make(map[int]uint64),
		records:    make(map[uint64]*recordingSelfBypassRecord),
	}
}

func (r *recordingSelfBypassRegistry) NeedsUserspaceRegistration() bool { return true }
func (r *recordingSelfBypassRegistry) NeedsUserspaceUnregister() bool   { return true }
func (r *recordingSelfBypassRegistry) RegisterSocket(rawConn syscall.RawConn) (commonEBPF.SocketRegistration, error) {
	var socketFD int
	if err := rawConn.Control(func(fd uintptr) {
		socketFD = int(fd)
	}); err != nil {
		return commonEBPF.SocketRegistration{}, err
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.registerErr != nil {
		return commonEBPF.SocketRegistration{}, r.registerErr
	}
	if cookie, exists := r.cookieByFD[socketFD]; exists {
		r.records[cookie].registerCount++
		return commonEBPF.SocketRegistration{Cookie: cookie}, nil
	}
	r.nextCookie++
	cookie := r.nextCookie
	r.cookieByFD[socketFD] = cookie
	r.records[cookie] = &recordingSelfBypassRecord{fd: socketFD, registerCount: 1}
	return commonEBPF.SocketRegistration{Cookie: cookie}, nil
}

func (r *recordingSelfBypassRegistry) SocketCookie(rawConn syscall.RawConn) (uint64, error) {
	var socketFD int
	if err := rawConn.Control(func(fd uintptr) {
		socketFD = int(fd)
	}); err != nil {
		return 0, err
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.cookieByFD[socketFD], nil
}

func (r *recordingSelfBypassRegistry) UnregisterSocket(reg commonEBPF.SocketRegistration) error {
	return r.UnregisterCookie(reg.Cookie)
}

func (r *recordingSelfBypassRegistry) UnregisterCookie(cookie uint64) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	rec, ok := r.records[cookie]
	if !ok {
		return nil
	}
	rec.unregisterCount++
	if rec.unregisterCount == 1 {
		_, err := syscall.GetsockoptInt(rec.fd, syscall.SOL_SOCKET, syscall.SO_TYPE)
		rec.fdOpenAtUnregister = err == nil
	}
	return nil
}

func (r *recordingSelfBypassRegistry) snapshot() map[uint64]recordingSelfBypassRecord {
	r.mu.Lock()
	defer r.mu.Unlock()
	out := make(map[uint64]recordingSelfBypassRecord, len(r.records))
	for cookie, rec := range r.records {
		out[cookie] = *rec
	}
	return out
}

type testOpenVPNNetworkManager struct {
	adapter.NetworkManager
	registry         dialer.EBPFSelfBypassRegistry
	autoDetectFunc   control.Func
	interfaceFinder  control.InterfaceFinder
	interfaceMonitor tun.DefaultInterfaceMonitor
}

func (m *testOpenVPNNetworkManager) DefaultOptions() adapter.NetworkOptions {
	return adapter.NetworkOptions{}
}

func (m *testOpenVPNNetworkManager) AutoDetectInterface() bool {
	return m.autoDetectFunc != nil
}

func (m *testOpenVPNNetworkManager) AutoRedirectOutputMarkFunc() control.Func {
	return nil
}

func (m *testOpenVPNNetworkManager) EBPFSelfBypassRegistry() dialer.EBPFSelfBypassRegistry {
	return m.registry
}

func (m *testOpenVPNNetworkManager) AutoRedirectOutputMark() uint32 {
	return 0
}

func (m *testOpenVPNNetworkManager) ProtectFunc() control.Func {
	return nil
}

func (m *testOpenVPNNetworkManager) AutoDetectInterfaceFunc() control.Func {
	return m.autoDetectFunc
}

func (m *testOpenVPNNetworkManager) InterfaceFinder() control.InterfaceFinder {
	return m.interfaceFinder
}

func (m *testOpenVPNNetworkManager) InterfaceMonitor() tun.DefaultInterfaceMonitor {
	return m.interfaceMonitor
}

type testTrackingInterfaceFinder struct {
	control.InterfaceFinder
	interfaces      []control.Interface
	callbacks       list.List[control.InterfaceUpdateCallback]
	activeCallbacks atomic.Int32
}

func (f *testTrackingInterfaceFinder) Interfaces() []control.Interface {
	return f.interfaces
}

func (f *testTrackingInterfaceFinder) ByAddr(addr netip.Addr) (*control.Interface, error) {
	addr = addr.Unmap()
	for i := range f.interfaces {
		for _, prefix := range f.interfaces[i].Addresses {
			if prefix.Addr().Unmap() == addr {
				return &f.interfaces[i], nil
			}
		}
	}
	return nil, os.ErrNotExist
}

func newTestAutoDetectFunc(finder *testTrackingInterfaceFinder, defaultIface *control.Interface) control.Func {
	return control.BindToInterfaceFunc(finder, func(network, address string) (string, int, error) {
		addr := M.ParseSocksaddr(address).Addr
		if addr.IsValid() {
			if iif, err := finder.ByAddr(addr); err == nil {
				return iif.Name, iif.Index, nil
			}
		}
		return defaultIface.Name, defaultIface.Index, nil
	})
}

func (f *testTrackingInterfaceFinder) RegisterInterfaceUpdateCallback(cb control.InterfaceUpdateCallback) *list.Element[control.InterfaceUpdateCallback] {
	f.activeCallbacks.Add(1)
	return f.callbacks.PushBack(cb)
}

func (f *testTrackingInterfaceFinder) UnregisterInterfaceUpdateCallback(elem *list.Element[control.InterfaceUpdateCallback]) {
	f.activeCallbacks.Add(-1)
	f.callbacks.Remove(elem)
}

type testStaticInterfaceMonitor struct {
	tun.DefaultInterfaceMonitor
	defaultIface *control.Interface
}

func (m *testStaticInterfaceMonitor) DefaultInterface() *control.Interface {
	return m.defaultIface
}

type stubOpenVPNDevice struct {
	startErr error
}

func (d *stubOpenVPNDevice) DialContext(context.Context, string, M.Socksaddr) (net.Conn, error) {
	return nil, errors.New("not implemented")
}

func (d *stubOpenVPNDevice) ListenPacket(context.Context, M.Socksaddr) (net.PacketConn, error) {
	return nil, errors.New("not implemented")
}

func (d *stubOpenVPNDevice) Start() error                                          { return d.startErr }
func (d *stubOpenVPNDevice) UpdateConfiguration(ovpntransport.Configuration) error { return nil }
func (d *stubOpenVPNDevice) WriteInboundBuffers([]*buf.Buffer) error               { return nil }
func (d *stubOpenVPNDevice) SetPacketWriter(ovpntransport.PacketWriter)            {}
func (d *stubOpenVPNDevice) PortAddresses() (netip.Addr, netip.Addr) {
	return netip.Addr{}, netip.Addr{}
}
func (d *stubOpenVPNDevice) PortMTU() uint32               { return ovpntransport.DefaultMTU }
func (d *stubOpenVPNDevice) AttachReturn(tun.Return) error { return nil }
func (d *stubOpenVPNDevice) DetachReturn(tun.Return) error { return nil }
func (d *stubOpenVPNDevice) ReturnPath() (tun.Return, int) { return nil, 0 }
func (d *stubOpenVPNDevice) Close() error                  { return nil }

func testValidStaticKeyServerOptions() ovpn.ServerOptions {
	return ovpn.ServerOptions{
		Mode:      ovpn.ModeStaticKey,
		StaticKey: ovpn.Material{Content: bytes.Repeat([]byte{0x42}, 256)},
		Transport: ovpn.ServerTransportOptions{
			Protocol:      N.NetworkUDP,
			RemoteAddress: "127.0.0.1:1194",
		},
		DataChannel: ovpn.ServerDataChannelOptions{
			Cipher: "AES-256-CBC",
			Auth:   "SHA256",
		},
		Tunnel: ovpn.ServerTunnelOptions{
			Topology:     "p2p",
			LocalAddress: []netip.Prefix{netip.MustParsePrefix("10.8.0.1/24")},
			VPNGateway:   netip.MustParseAddr("10.8.0.2"),
		},
	}
}

func allocateFreeTestUDPPort(t *testing.T) uint16 {
	t.Helper()
	conn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4zero, Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	port := uint16(conn.LocalAddr().(*net.UDPAddr).Port)
	if err := conn.Close(); err != nil {
		t.Fatal(err)
	}
	return port
}

func findLoopbackAndBroadcastIPv4Interfaces(t *testing.T) (*control.Interface, *control.Interface) {
	t.Helper()
	ifaces, err := net.Interfaces()
	if err != nil {
		t.Fatal(err)
	}
	var loIface, nonDefaultIface *control.Interface
	for _, iface := range ifaces {
		if iface.Flags&net.FlagUp == 0 {
			continue
		}
		if iface.Flags&net.FlagLoopback != 0 {
			loIface = &control.Interface{
				Index: iface.Index,
				Name:  iface.Name,
				Flags: iface.Flags,
			}
			continue
		}
		if iface.Flags&net.FlagPointToPoint != 0 || iface.Flags&net.FlagBroadcast == 0 {
			continue
		}
		addrs, addrErr := iface.Addrs()
		if addrErr != nil {
			continue
		}
		var prefixes []netip.Prefix
		for _, a := range addrs {
			ipNet, ok := a.(*net.IPNet)
			if !ok {
				continue
			}
			ip, ok := netip.AddrFromSlice(ipNet.IP)
			if !ok {
				continue
			}
			ip = ip.Unmap()
			if !ip.Is4() || !ip.IsGlobalUnicast() {
				continue
			}
			ones, _ := ipNet.Mask.Size()
			prefixes = append(prefixes, netip.PrefixFrom(ip, ones))
		}
		if len(prefixes) > 0 && nonDefaultIface == nil {
			nonDefaultIface = &control.Interface{
				Index:     iface.Index,
				Name:      iface.Name,
				Flags:     iface.Flags,
				Addresses: prefixes,
			}
		}
	}
	return loIface, nonDefaultIface
}

func TestServerEndpointPrimaryListenerUnregistersBeforeClose(t *testing.T) {
	for _, tc := range []struct {
		name          string
		listenAddr    netip.Addr
		serverOptions ovpn.ServerOptions
		wantStartErr  bool
	}{
		{
			name:          "wildcard_normal_close",
			listenAddr:    netip.IPv4Unspecified(),
			serverOptions: testValidStaticKeyServerOptions(),
			wantStartErr:  false,
		},
		{
			name:          "explicit_ip_normal_close_preserves_batch_io",
			listenAddr:    netip.MustParseAddr("127.0.0.1"),
			serverOptions: testValidStaticKeyServerOptions(),
			wantStartErr:  false,
		},
		{
			name:       "new_server_error",
			listenAddr: netip.IPv4Unspecified(),
			serverOptions: ovpn.ServerOptions{
				Mode: ovpn.ModeStaticKey,
				Transport: ovpn.ServerTransportOptions{
					Protocol: N.NetworkUDP,
				},
			},
			wantStartErr: true,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			registry := newRecordingSelfBypassRegistry()
			nm := &testOpenVPNNetworkManager{registry: registry}
			baseCtx, cancelLoop := context.WithCancel(service.ContextWith[adapter.NetworkManager](t.Context(), nm))
			defer cancelLoop()

			listenPort := allocateFreeTestUDPPort(t)
			ep := &ServerEndpoint{
				endpointBase: endpointBase{
					logger: log.NewNOPFactory().NewLogger("openvpn-test"),
				},
				ctx:        baseCtx,
				cancelLoop: cancelLoop,
				options: option.OpenVPNServerEndpointOptions{
					ListenOptions: option.ListenOptions{
						Listen:     common.Ptr(badoption.Addr(tc.listenAddr)),
						ListenPort: listenPort,
					},
				},
				serverOptions: tc.serverOptions,
				device:        &stubOpenVPNDevice{},
			}

			scope := adapter.NewScope(baseCtx, ep.logger)
			if err := ep.Start(adapter.StartStateInitialize, scope); err != nil {
				t.Fatal(err)
			}
			startErr := ep.Start(adapter.StartStatePostStart, scope)
			if tc.wantStartErr {
				if startErr == nil {
					t.Fatal("expected Start to fail on invalid server options")
				}
			} else if startErr != nil {
				t.Fatalf("unexpected Start error: %v", startErr)
			}

			if !tc.wantStartErr && tc.listenAddr == netip.MustParseAddr("127.0.0.1") {
				wrapped := dialer.WrapUDPPacketConnCleanup(ep.listener.UDPConn(), func() {})
				packetConn := bufio.NewPacketConn(wrapped)
				if _, ok := bufio.CreatePacketBatchReadWaiter(packetConn); !ok {
					t.Fatal("expected wrapped OpenVPN UDP listener to preserve Linux batch read waiter")
				}
				if _, ok := bufio.CreatePacketBatchWriter(packetConn); !ok {
					t.Fatal("expected wrapped OpenVPN UDP listener to preserve Linux batch writer")
				}
			}

			if err := scope.Close(); err != nil {
				t.Fatalf("unexpected scope.Close error: %v", err)
			}

			records := registry.snapshot()
			if len(records) != 1 {
				t.Fatalf("expected 1 registered primary socket, got %d", len(records))
			}
			for cookie, rec := range records {
				if rec.registerCount != 1 || rec.unregisterCount != 1 {
					t.Fatalf("cookie %d registered %d times, unregistered %d times", cookie, rec.registerCount, rec.unregisterCount)
				}
				if !rec.fdOpenAtUnregister {
					t.Fatalf("cookie %d (fd %d) was unregistered after FD closed", cookie, rec.fd)
				}
			}

			rebind, err := net.ListenUDP("udp4", &net.UDPAddr{IP: tc.listenAddr.AsSlice(), Port: int(listenPort)})
			if err != nil {
				t.Fatalf("expected port %d to be released after close, got: %v", listenPort, err)
			}
			_ = rebind.Close()
		})
	}
}

func TestServerEndpointRegistrationFailureClosesListener(t *testing.T) {
	registerErr := errors.New("injected self-bypass registration error")
	registry := newRecordingSelfBypassRegistry()
	registry.registerErr = registerErr
	nm := &testOpenVPNNetworkManager{registry: registry}
	baseCtx, cancelLoop := context.WithCancel(service.ContextWith[adapter.NetworkManager](t.Context(), nm))
	defer cancelLoop()

	listenPort := allocateFreeTestUDPPort(t)
	ep := &ServerEndpoint{
		endpointBase: endpointBase{
			logger: log.NewNOPFactory().NewLogger("openvpn-regerr-test"),
		},
		ctx:        baseCtx,
		cancelLoop: cancelLoop,
		options: option.OpenVPNServerEndpointOptions{
			ListenOptions: option.ListenOptions{
				Listen:     common.Ptr(badoption.Addr(netip.MustParseAddr("127.0.0.1"))),
				ListenPort: listenPort,
			},
		},
		serverOptions: testValidStaticKeyServerOptions(),
		device:        &stubOpenVPNDevice{},
	}

	scope := adapter.NewScope(baseCtx, ep.logger)
	if err := ep.Start(adapter.StartStateInitialize, scope); err != nil {
		t.Fatal(err)
	}
	startErr := ep.Start(adapter.StartStatePostStart, scope)
	if !errors.Is(startErr, registerErr) {
		t.Fatalf("expected registration error %v, got %v", registerErr, startErr)
	}

	rebind, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: int(listenPort)})
	if err != nil {
		t.Fatalf("expected port %d to be closed immediately after registration failure, got: %v", listenPort, err)
	}
	_ = rebind.Close()
}

func TestServerEndpointDeviceStartFailureCleansUpEgressPool(t *testing.T) {
	loIface, nonDefaultIface := findLoopbackAndBroadcastIPv4Interfaces(t)
	if loIface == nil || nonDefaultIface == nil {
		t.Skip("no suitable loopback + broadcast IPv4 interface pair available for UDPEgressPool test")
	}

	t.Run("recording_registry_unregisters_before_close_and_releases_port", func(t *testing.T) {
		registry := newRecordingSelfBypassRegistry()
		finder := &testTrackingInterfaceFinder{interfaces: []control.Interface{*loIface, *nonDefaultIface}}
		monitor := &testStaticInterfaceMonitor{defaultIface: loIface}
		nm := &testOpenVPNNetworkManager{
			registry:         registry,
			autoDetectFunc:   newTestAutoDetectFunc(finder, loIface),
			interfaceFinder:  finder,
			interfaceMonitor: monitor,
		}
		baseCtx, cancelLoop := context.WithCancel(service.ContextWith[adapter.NetworkManager](t.Context(), nm))
		defer cancelLoop()

		listenPort := allocateFreeTestUDPPort(t)
		injectedErr := errors.New("injected device start failure")
		ep := &ServerEndpoint{
			endpointBase: endpointBase{
				logger: log.NewNOPFactory().NewLogger("openvpn-egress-test"),
			},
			ctx:        baseCtx,
			cancelLoop: cancelLoop,
			options: option.OpenVPNServerEndpointOptions{
				ListenOptions: option.ListenOptions{
					Listen:     common.Ptr(badoption.Addr(netip.IPv4Unspecified())),
					ListenPort: listenPort,
				},
			},
			serverOptions: testValidStaticKeyServerOptions(),
			device:        &stubOpenVPNDevice{startErr: injectedErr},
		}

		scope := adapter.NewScope(baseCtx, ep.logger)
		if err := ep.Start(adapter.StartStateInitialize, scope); err != nil {
			t.Fatal(err)
		}
		startErr := ep.Start(adapter.StartStatePostStart, scope)
		if !errors.Is(startErr, injectedErr) {
			t.Fatalf("expected injected device start error, got: %v", startErr)
		}
		if got := len(registry.snapshot()); got < 2 {
			t.Fatalf("expected primary + at least 1 egress pool member registered before rollback, got %d", got)
		}
		if finder.activeCallbacks.Load() <= 0 {
			t.Fatalf("expected active InterfaceFinder callback before scope.Close, got %d", finder.activeCallbacks.Load())
		}

		if err := scope.Close(); err != nil {
			t.Fatalf("unexpected scope.Close error: %v", err)
		}

		if got := finder.activeCallbacks.Load(); got != 0 {
			t.Fatalf("InterfaceFinder callback leaked after device start failure: active=%d", got)
		}
		records := registry.snapshot()
		for cookie, rec := range records {
			if rec.unregisterCount != 1 {
				t.Fatalf("cookie %d unregisterCount = %d, want 1", cookie, rec.unregisterCount)
			}
			if !rec.fdOpenAtUnregister {
				t.Fatalf("cookie %d (fd %d) was unregistered after FD closed", cookie, rec.fd)
			}
		}

		rebind, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4zero, Port: int(listenPort)})
		if err != nil {
			t.Fatalf("expected port %d to be released after rollback, got: %v", listenPort, err)
		}
		_ = rebind.Close()
	})

	t.Run("real_self_bypass_zero_reclaim_on_device_start_failure", func(t *testing.T) {
		if os.Geteuid() != 0 {
			t.Skip("requires root/CAP_BPF for real eBPF self-bypass map")
		}
		tracker, err := commonEBPF.NewSelfBypassWithCapacity(2)
		if err != nil {
			t.Fatal(err)
		}
		defer tracker.Close()

		finder := &testTrackingInterfaceFinder{interfaces: []control.Interface{*loIface, *nonDefaultIface}}
		monitor := &testStaticInterfaceMonitor{defaultIface: loIface}
		nm := &testOpenVPNNetworkManager{
			registry:         tracker,
			autoDetectFunc:   newTestAutoDetectFunc(finder, loIface),
			interfaceFinder:  finder,
			interfaceMonitor: monitor,
		}
		baseCtx, cancelLoop := context.WithCancel(service.ContextWith[adapter.NetworkManager](t.Context(), nm))
		defer cancelLoop()

		listenPort := allocateFreeTestUDPPort(t)
		injectedErr := errors.New("injected device start failure")
		ep := &ServerEndpoint{
			endpointBase: endpointBase{
				logger: log.NewNOPFactory().NewLogger("openvpn-egress-ebpf-test"),
			},
			ctx:        baseCtx,
			cancelLoop: cancelLoop,
			options: option.OpenVPNServerEndpointOptions{
				ListenOptions: option.ListenOptions{
					Listen:     common.Ptr(badoption.Addr(netip.IPv4Unspecified())),
					ListenPort: listenPort,
				},
			},
			serverOptions: testValidStaticKeyServerOptions(),
			device:        &stubOpenVPNDevice{startErr: injectedErr},
		}

		scope := adapter.NewScope(baseCtx, ep.logger)
		if err := ep.Start(adapter.StartStateInitialize, scope); err != nil {
			t.Fatal(err)
		}
		if startErr := ep.Start(adapter.StartStatePostStart, scope); !errors.Is(startErr, injectedErr) {
			t.Fatalf("expected injected device start error, got: %v", startErr)
		}

		// Verify capacity-2 map is actually full before rollback (primary + egress member).
		probe, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
		if err != nil {
			t.Fatal(err)
		}
		defer probe.Close()
		rawProbe, err := probe.SyscallConn()
		if err != nil {
			t.Fatal(err)
		}
		if reg, regErr := tracker.RegisterSocket(rawProbe); regErr == nil {
			_ = tracker.UnregisterSocket(reg)
			t.Fatal("expected capacity-2 self-bypass map to be full (primary + egress member) before scope.Close")
		} else if !errors.Is(regErr, syscall.E2BIG) {
			t.Fatalf("expected E2BIG on full capacity-2 map, got: %v", regErr)
		}

		before := tracker.Diagnostics()
		if err := scope.Close(); err != nil {
			t.Fatalf("unexpected scope.Close error: %v", err)
		}
		if got := finder.activeCallbacks.Load(); got != 0 {
			t.Fatalf("InterfaceFinder callback leaked: active=%d", got)
		}

		extra1, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
		if err != nil {
			t.Fatal(err)
		}
		defer extra1.Close()
		raw1, err := extra1.SyscallConn()
		if err != nil {
			t.Fatal(err)
		}
		extra2, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
		if err != nil {
			t.Fatal(err)
		}
		defer extra2.Close()
		raw2, err := extra2.SyscallConn()
		if err != nil {
			t.Fatal(err)
		}
		reg1, err := tracker.RegisterSocket(raw1)
		if err != nil {
			t.Fatalf("expected direct unregister to free first slot, got: %v", err)
		}
		defer func() { _ = tracker.UnregisterSocket(reg1) }()
		reg2, err := tracker.RegisterSocket(raw2)
		if err != nil {
			t.Fatalf("expected direct unregister to free second slot, got: %v", err)
		}
		defer func() { _ = tracker.UnregisterSocket(reg2) }()

		after := tracker.Diagnostics()
		if after.ReclaimAttempts != before.ReclaimAttempts || after.ReclaimedSockets != before.ReclaimedSockets {
			t.Fatalf("expected zero fallback reclaims after rollback, got attempts %d->%d reclaimed %d->%d",
				before.ReclaimAttempts, after.ReclaimAttempts, before.ReclaimedSockets, after.ReclaimedSockets)
		}
	})
}
