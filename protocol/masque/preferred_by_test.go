package masque

import (
	"bufio"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"testing"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/adapter/endpoint"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	transportHTTP "github.com/sagernet/sing-box/transport/http"
	"github.com/sagernet/sing-box/transport/masque"
	"github.com/sagernet/sing-tun/gtcpip/header"
	"github.com/sagernet/sing/common/auth"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"github.com/sagernet/sing/service"

	"github.com/stretchr/testify/require"
)

func writePreferredTestCapsule(w io.Writer, capsuleType uint64, payload []byte) error {
	frame := make([]byte, transportHTTP.VarintLen(capsuleType)+transportHTTP.VarintLen(uint64(len(payload)))+len(payload))
	offset := transportHTTP.PutVarint(frame, capsuleType)
	offset += transportHTTP.PutVarint(frame[offset:], uint64(len(payload)))
	copy(frame[offset:], payload)
	_, err := w.Write(frame)
	return err
}

func encodePreferredTestRoutes(routes []masque.AddressRange) []byte {
	var payload []byte
	for _, route := range routes {
		if route.Start.Is4() {
			payload = append(payload, 4)
		} else {
			payload = append(payload, 6)
		}
		payload = append(payload, route.Start.AsSlice()...)
		payload = append(payload, route.End.AsSlice()...)
		payload = append(payload, route.Protocol)
	}
	return payload
}

type preferredTestTunnelRequest struct {
	req      *http.Request
	source   M.Socksaddr
	acceptFn func() (io.ReadWriteCloser, error)
}

func (r *preferredTestTunnelRequest) Request() *http.Request              { return r.req }
func (r *preferredTestTunnelRequest) Source() M.Socksaddr                 { return r.source }
func (r *preferredTestTunnelRequest) Accept() (io.ReadWriteCloser, error) { return r.acceptFn() }
func (r *preferredTestTunnelRequest) Reject(int, http.Header)             {}

func TestClientEndpointPreferredAddress(t *testing.T) {
	sendRoutes := make(chan struct{})
	serverAddr := startFakeStaticUpgradeServer(t, func(conn net.Conn, reader *bufio.Reader) {
		capsuleType, _, err := readStaticTestCapsule(reader)
		if err != nil || capsuleType != 2 {
			return
		}
		// Assign 10.80.1.2/32 first without sending ROUTE_ADVERTISEMENT yet.
		assignPayload := []byte{1, 4, 10, 80, 1, 2, 32}
		if err := writePreferredTestCapsule(conn, 1, assignPayload); err != nil {
			return
		}
		select {
		case <-sendRoutes:
		case <-t.Context().Done():
			return
		}
		routePayload := encodePreferredTestRoutes([]masque.AddressRange{
			{
				Start:    netip.MustParseAddr("10.80.1.0"),
				End:      netip.MustParseAddr("10.80.1.255"),
				Protocol: 0,
			},
			{
				Start:    netip.MustParseAddr("192.0.2.0"),
				End:      netip.MustParseAddr("192.0.2.255"),
				Protocol: uint8(header.TCPProtocolNumber),
			},
			{
				Start:    netip.MustParseAddr("2001:db8::"),
				End:      netip.MustParseAddr("2001:db8::ff"),
				Protocol: uint8(header.UDPProtocolNumber),
			},
		})
		if err := writePreferredTestCapsule(conn, 3, routePayload); err != nil {
			return
		}
		_, _ = io.Copy(io.Discard, reader)
	})

	ctx := service.ContextWith[adapter.NetworkManager](t.Context(), warpTestNetworkManager{})
	ctx = service.ContextWithPtr(ctx, endpoint.NewStartupGraph())
	logger := log.NewNOPFactory().Logger()

	rawEP, err := NewClientEndpoint(ctx, nil, logger, "masque-pref", option.MASQUEClientEndpointOptions{
		ServerOptions:          option.ServerOptions{Server: serverAddr.Addr().String(), ServerPort: serverAddr.Port()},
		Version:                1,
		DisableVersionFallback: true,
	})
	require.NoError(t, err)
	ep := rawEP.(*ClientEndpoint)

	countingDev := newCountingDevice(ep.deviceOptions.Configuration)
	scope := adapter.NewScope(ctx, logger)
	t.Cleanup(func() { require.NoError(t, scope.Close()) })
	ep.device = countingDev
	ep.deviceOptions = nil
	scope.Add(countingDev.Close)
	scope.Add(ep.client.Close)
	scope.Add(ep.onDemandCtrl.Close)
	ep.startup.Initialize(scope, logger, true, nil)

	anyProtoAddr := netip.MustParseAddr("10.80.1.10")
	tcpOnlyAddr := netip.MustParseAddr("192.0.2.10")
	udpOnlyV6Addr := netip.MustParseAddr("2001:db8::10")
	outsideAddr := netip.MustParseAddr("8.8.8.8")

	tcpMeta := &adapter.InboundContext{Network: N.NetworkTCP}
	udpMeta := &adapter.InboundContext{Network: N.NetworkUDP}
	icmpMeta := &adapter.InboundContext{Network: N.NetworkICMP}
	emptyMeta := &adapter.InboundContext{}

	// Before starting / connecting, PreferredDomain and PreferredAddress return false without panicking on nil metadata.
	require.False(t, ep.PreferredDomain(nil, "example.com"))
	require.False(t, ep.PreferredAddress(nil, anyProtoAddr))
	require.False(t, ep.PreferredAddress(tcpMeta, anyProtoAddr))

	require.NoError(t, ep.Start(adapter.StartStateStart, scope))
	require.NoError(t, ep.Start(adapter.StartStatePostStart, scope))

	require.Eventually(t, func() bool {
		return ep.client.Ready() && ep.state.Load().configured
	}, 5*time.Second, 10*time.Millisecond)

	// Without a ROUTE_ADVERTISEMENT capsule, PreferredAddress returns false.
	require.False(t, ep.PreferredAddress(nil, anyProtoAddr))
	require.False(t, ep.PreferredAddress(tcpMeta, anyProtoAddr))
	require.False(t, ep.PreferredAddress(tcpMeta, outsideAddr))

	// After receiving ROUTE_ADVERTISEMENT, PreferredAddress matches advertised ranges and protocol filters.
	close(sendRoutes)
	require.Eventually(t, func() bool {
		return ep.PreferredAddress(nil, anyProtoAddr)
	}, 5*time.Second, 10*time.Millisecond)

	require.False(t, ep.PreferredDomain(tcpMeta, "example.com"))

	// Nil and empty-network metadata must not panic; wildcard routes match while protocol-specific routes do not.
	for _, meta := range []*adapter.InboundContext{nil, emptyMeta} {
		require.True(t, ep.PreferredAddress(meta, anyProtoAddr))
		require.False(t, ep.PreferredAddress(meta, tcpOnlyAddr))
		require.False(t, ep.PreferredAddress(meta, udpOnlyV6Addr))
		require.False(t, ep.PreferredAddress(meta, outsideAddr))
	}

	// TCP metadata matches wildcard and TCP-only routes, not UDP-only or unadvertised destinations.
	require.True(t, ep.PreferredAddress(tcpMeta, anyProtoAddr))
	require.True(t, ep.PreferredAddress(tcpMeta, tcpOnlyAddr))
	require.False(t, ep.PreferredAddress(tcpMeta, udpOnlyV6Addr))
	require.False(t, ep.PreferredAddress(tcpMeta, outsideAddr))

	// UDP metadata matches wildcard and UDP-only routes, not TCP-only destinations.
	require.True(t, ep.PreferredAddress(udpMeta, anyProtoAddr))
	require.False(t, ep.PreferredAddress(udpMeta, tcpOnlyAddr))
	require.True(t, ep.PreferredAddress(udpMeta, udpOnlyV6Addr))
	require.False(t, ep.PreferredAddress(udpMeta, outsideAddr))

	// ICMP metadata matches control traffic for both IPv4 and IPv6 advertised routes.
	require.True(t, ep.PreferredAddress(icmpMeta, anyProtoAddr))
	require.True(t, ep.PreferredAddress(icmpMeta, tcpOnlyAddr))
	require.True(t, ep.PreferredAddress(icmpMeta, udpOnlyV6Addr))
	require.False(t, ep.PreferredAddress(icmpMeta, outsideAddr))

	// Suspending the client clears Ready(), causing PreferredAddress to return false even with cached state.
	ep.client.Suspend()
	require.Eventually(t, func() bool {
		return !ep.client.Ready()
	}, 2*time.Second, 10*time.Millisecond)
	require.False(t, ep.PreferredAddress(tcpMeta, anyProtoAddr))
	require.False(t, ep.PreferredAddress(nil, anyProtoAddr))
}

func TestServerEndpointPreferredAddress(t *testing.T) {
	ctx := service.ContextWith[adapter.NetworkManager](t.Context(), gsoTestNetworkManager{})
	logger := log.NewNOPFactory().Logger()

	rawEP, err := NewServerEndpoint(ctx, nil, logger, "masque-srv-pref", option.MASQUEServerEndpointOptions{
		Version: []int{1},
		Address: []netip.Prefix{
			netip.MustParsePrefix("10.80.1.1/24"),
			netip.MustParsePrefix("fd00::1/64"),
		},
		Users: []option.MASQUEServerUser{
			{
				VPNServerUser: option.VPNServerUser{
					Username: "reserved",
					Password: "p",
					Address:  []netip.Prefix{netip.MustParsePrefix("10.80.1.8/32")},
				},
			},
			{
				VPNServerUser: option.VPNServerUser{
					Username: "client",
					Password: "p",
				},
				AllowedRoutes: []netip.Prefix{
					netip.MustParsePrefix("198.51.100.0/24"),
					netip.MustParsePrefix("192.0.2.0/24"),
					netip.MustParsePrefix("2001:db8::/120"),
				},
			},
		},
	})
	require.NoError(t, err)
	ep := rawEP.(*ServerEndpoint)

	scope := adapter.NewScope(ctx, logger)
	t.Cleanup(func() { require.NoError(t, scope.Close()) })
	require.NoError(t, ep.Start(adapter.StartStateInitialize, scope))
	require.NoError(t, ep.device.Start())

	clientConn, serverConn := net.Pipe()
	req := &preferredTestTunnelRequest{
		req:    &http.Request{URL: &url.URL{Path: "/.well-known/masque/ip/*/*/"}},
		source: M.ParseSocksaddrHostPort("127.0.0.1", 12345),
		acceptFn: func() (io.ReadWriteCloser, error) {
			return serverConn, nil
		},
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		ep.server.NewTunnelRequest(auth.ContextWithUser(ctx, "client"), req)
	}()
	t.Cleanup(func() {
		_ = clientConn.Close()
		<-done
	})

	reader := bufio.NewReader(clientConn)
	capType, assignPayload, err := readStaticTestCapsule(reader)
	require.NoError(t, err)
	require.Equal(t, uint64(1), capType)
	// First assigned IPv4 address from 10.80.1.1/24 pool is 10.80.1.2.
	require.GreaterOrEqual(t, len(assignPayload), 7)
	assignedV4, ok := netip.AddrFromSlice(assignPayload[2:6])
	require.True(t, ok)

	capType, _, err = readStaticTestCapsule(reader)
	require.NoError(t, err)
	require.Equal(t, uint64(3), capType)

	routePayload := encodePreferredTestRoutes([]masque.AddressRange{
		{
			Start:    netip.MustParseAddr("198.51.100.0"),
			End:      netip.MustParseAddr("198.51.100.255"),
			Protocol: 0,
		},
		{
			Start:    netip.MustParseAddr("192.0.2.0"),
			End:      netip.MustParseAddr("192.0.2.255"),
			Protocol: uint8(header.TCPProtocolNumber),
		},
		{
			Start:    netip.MustParseAddr("2001:db8::"),
			End:      netip.MustParseAddr("2001:db8::ff"),
			Protocol: uint8(header.UDPProtocolNumber),
		},
	})
	require.NoError(t, writePreferredTestCapsule(clientConn, 3, routePayload))

	anyProtoAddr := netip.MustParseAddr("198.51.100.10")
	tcpOnlyAddr := netip.MustParseAddr("192.0.2.10")
	udpOnlyV6Addr := netip.MustParseAddr("2001:db8::10")
	reservedAddr := netip.MustParseAddr("10.80.1.8")
	serverSelfAddr := netip.MustParseAddr("10.80.1.1")

	tcpMeta := &adapter.InboundContext{Network: N.NetworkTCP}
	udpMeta := &adapter.InboundContext{Network: N.NetworkUDP}
	icmpMeta := &adapter.InboundContext{Network: N.NetworkICMP}

	require.Eventually(t, func() bool {
		return ep.server.ContainsRoute(anyProtoAddr, 0)
	}, 2*time.Second, 10*time.Millisecond)

	// While started is false, PreferredAddress must return false.
	require.False(t, ep.PreferredAddress(nil, assignedV4))
	require.False(t, ep.PreferredAddress(tcpMeta, anyProtoAddr))

	ep.started.Store(true)
	require.False(t, ep.PreferredDomain(tcpMeta, "example.com"))

	// Online assigned client address matches for any metadata (including nil).
	require.True(t, ep.PreferredAddress(nil, assignedV4))
	require.True(t, ep.PreferredAddress(tcpMeta, assignedV4))
	require.True(t, ep.PreferredAddress(udpMeta, assignedV4))
	require.True(t, ep.PreferredAddress(icmpMeta, assignedV4))

	// Server self address and offline reserved address never match.
	require.False(t, ep.PreferredAddress(tcpMeta, serverSelfAddr))
	require.False(t, ep.PreferredAddress(tcpMeta, reservedAddr))

	// Wildcard advertised peer route matches regardless of protocol.
	require.True(t, ep.PreferredAddress(nil, anyProtoAddr))
	require.True(t, ep.PreferredAddress(tcpMeta, anyProtoAddr))
	require.True(t, ep.PreferredAddress(udpMeta, anyProtoAddr))
	require.True(t, ep.PreferredAddress(icmpMeta, anyProtoAddr))

	// Protocol-restricted peer routes honor metadata.Network.
	require.True(t, ep.PreferredAddress(tcpMeta, tcpOnlyAddr))
	require.True(t, ep.PreferredAddress(icmpMeta, tcpOnlyAddr))
	require.False(t, ep.PreferredAddress(udpMeta, tcpOnlyAddr))
	require.False(t, ep.PreferredAddress(nil, tcpOnlyAddr))

	require.True(t, ep.PreferredAddress(udpMeta, udpOnlyV6Addr))
	require.True(t, ep.PreferredAddress(icmpMeta, udpOnlyV6Addr))
	require.False(t, ep.PreferredAddress(tcpMeta, udpOnlyV6Addr))
	require.False(t, ep.PreferredAddress(nil, udpOnlyV6Addr))

	// Closing the peer removes its assigned address and advertised routes.
	require.NoError(t, clientConn.Close())
	<-done
	require.False(t, ep.PreferredAddress(tcpMeta, assignedV4))
	require.False(t, ep.PreferredAddress(tcpMeta, anyProtoAddr))
	require.False(t, ep.PreferredAddress(tcpMeta, tcpOnlyAddr))
	require.False(t, ep.PreferredAddress(udpMeta, udpOnlyV6Addr))
}
