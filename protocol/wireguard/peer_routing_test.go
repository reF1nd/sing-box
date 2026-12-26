package wireguard

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/adapter/endpoint"
	"github.com/sagernet/sing-box/experimental/deprecated"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing-box/transport/device"
	"github.com/sagernet/sing-tun/gtcpip/checksum"
	"github.com/sagernet/sing-tun/gtcpip/header"
	"github.com/sagernet/sing-wireguard"
	"github.com/sagernet/sing-wireguard/udp"
	"github.com/sagernet/sing/common/buf"
	"github.com/sagernet/sing/common/json"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"github.com/sagernet/sing/service"

	"github.com/stretchr/testify/require"
)

func mustGenWGKeyPair(t *testing.T) (privB64, pubB64 string, priv, pub [32]byte) {
	t.Helper()
	key, err := ecdh.X25519().GenerateKey(rand.Reader)
	require.NoError(t, err)
	copy(priv[:], key.Bytes())
	copy(pub[:], key.PublicKey().Bytes())
	return base64.StdEncoding.EncodeToString(priv[:]), base64.StdEncoding.EncodeToString(pub[:]), priv, pub
}

type testDNSRouter struct {
	adapter.DNSRouter
	lookup func(ctx context.Context, domain string, options adapter.DNSQueryOptions) ([]netip.Addr, error)
}

func (r testDNSRouter) Lookup(ctx context.Context, domain string, options adapter.DNSQueryOptions) ([]netip.Addr, error) {
	if r.lookup == nil {
		return nil, errors.New("unexpected dns lookup")
	}
	return r.lookup(ctx, domain, options)
}

type testDNSTransportManager struct {
	adapter.DNSTransportManager
}

func (testDNSTransportManager) Transports() []adapter.DNSTransport { return nil }
func (testDNSTransportManager) Default() adapter.DNSTransport      { return nil }

type recordedDial struct {
	via         string
	network     string
	destination M.Socksaddr
}

type recordingTestDevice struct {
	noopTestDevice
	name       string
	mu         sync.Mutex
	dials      []recordedDial
	dialErr    func(network string, destination M.Socksaddr) error
	listenErr  func(destination M.Socksaddr) error
	localAddr4 netip.Addr
	localAddr6 netip.Addr
}

func (d *recordingTestDevice) DialContext(_ context.Context, network string, destination M.Socksaddr) (net.Conn, error) {
	d.mu.Lock()
	d.dials = append(d.dials, recordedDial{via: d.name, network: network, destination: destination})
	errFn := d.dialErr
	d.mu.Unlock()
	if errFn != nil {
		if err := errFn(network, destination); err != nil {
			return nil, err
		}
	}
	c1, c2 := net.Pipe()
	_ = c2.Close()
	return c1, nil
}

func (d *recordingTestDevice) ListenPacket(_ context.Context, destination M.Socksaddr) (net.PacketConn, error) {
	d.mu.Lock()
	d.dials = append(d.dials, recordedDial{via: d.name, network: "packet", destination: destination})
	errFn := d.listenErr
	d.mu.Unlock()
	if errFn != nil {
		if err := errFn(destination); err != nil {
			return nil, err
		}
	}
	local := netip.AddrPortFrom(d.localAddr4, 41000)
	if destination.IsIP() && destination.Addr.Unmap().Is6() {
		local = netip.AddrPortFrom(d.localAddr6, 41001)
	}
	return newMemoryTestPacketConn(local), nil
}

func (d *recordingTestDevice) snapshot() []recordedDial {
	d.mu.Lock()
	defer d.mu.Unlock()
	out := make([]recordedDial, len(d.dials))
	copy(out, d.dials)
	return out
}

func (d *recordingTestDevice) reset() {
	d.mu.Lock()
	d.dials = nil
	d.mu.Unlock()
}

func TestWireGuardNewEndpointConfigMatrix(t *testing.T) {
	privB64, _, _, _ := mustGenWGKeyPair(t)
	_, pubA, _, _ := mustGenWGKeyPair(t)
	_, pubB, _, _ := mustGenWGKeyPair(t)
	_, pubC, _, _ := mustGenWGKeyPair(t)

	newCtx := func() context.Context {
		ctx := deprecated.ContextWithCollector(t.Context())
		ctx = service.ContextWith[log.Factory](ctx, log.NewNOPFactory())
		ctx = service.ContextWith[adapter.DNSTransportManager](ctx, testDNSTransportManager{})
		return service.ContextWith[adapter.NetworkManager](ctx, recoveryTestNetworkManager{})
	}

	t.Run("all_omitted_single_and_multi_peer", func(t *testing.T) {
		ctx := newCtx()
		raw, err := NewEndpoint(ctx, nil, log.NewNOPFactory().Logger(), "wg-upstream", option.WireGuardEndpointOptions{
			Address:    []netip.Prefix{netip.MustParsePrefix("10.77.0.1/24"), netip.MustParsePrefix("fd77::1/64")},
			PrivateKey: privB64,
			Peers: []option.WireGuardPeer{
				{Tag: "a", PublicKey: pubA},
				{Tag: "b", PublicKey: pubB},
				{PublicKey: pubC},
			},
		})
		require.NoError(t, err)
		ep := raw.(*Endpoint)
		require.False(t, ep.explicitRouting)
		require.Equal(t, []netip.Prefix{
			netip.PrefixFrom(netip.IPv4Unspecified(), 0),
			netip.PrefixFrom(netip.IPv6Unspecified(), 0),
		}, ep.peers[0].options.AllowedIPs)
		require.Nil(t, ep.peers[0].stack)
		require.NotNil(t, ep.peers[1].stack)
		require.False(t, ep.peers[1].stack.outboundOnly)
		require.NotNil(t, ep.peers[2].stack)
		require.False(t, ep.peers[2].stack.outboundOnly)
		require.Empty(t, deprecated.Take(ctx))

		derivedA, err := ep.DeriveOutbound(json.RawMessage(`{"peer":"a"}`))
		require.NoError(t, err)
		require.Same(t, ep, derivedA, "first peer in all-omitted mode must return primary endpoint")

		derivedB, err := ep.DeriveOutbound(json.RawMessage(`{"peer":"b"}`))
		require.NoError(t, err)
		require.NotSame(t, ep, derivedB)
		require.Equal(t, "wg-upstream[peer=b]", derivedB.Tag())
	})

	t.Run("explicit_all_allowed_ips_with_and_without_tag_no_deprecation", func(t *testing.T) {
		ctx := newCtx()
		raw, err := NewEndpoint(ctx, nil, log.NewNOPFactory().Logger(), "wg-explicit", option.WireGuardEndpointOptions{
			Address:    []netip.Prefix{netip.MustParsePrefix("10.77.0.1/24"), netip.MustParsePrefix("fd77::1/64")},
			PrivateKey: privB64,
			Peers: []option.WireGuardPeer{
				{Tag: "a", PublicKey: pubA, AllowedIPs: []netip.Prefix{netip.MustParsePrefix("10.77.0.2/32"), netip.MustParsePrefix("fd77::2/128")}},
				{PublicKey: pubB, AllowedIPs: []netip.Prefix{netip.MustParsePrefix("10.77.0.3/32")}},
			},
		})
		require.NoError(t, err)
		ep := raw.(*Endpoint)
		require.True(t, ep.explicitRouting)
		require.Empty(t, deprecated.Take(ctx), "explicit allowed_ips must not report deprecation")
		require.NotNil(t, ep.peers[0].stack)
		require.True(t, ep.peers[0].stack.outboundOnly)
		require.Nil(t, ep.peers[1].stack, "untagged allowed_ips peer must not allocate peerStack")

		// First peer in explicit mode must derive a dynamic outbound instead of returning ep directly.
		derivedA, err := ep.DeriveOutbound(json.RawMessage(`{"peer":"a"}`))
		require.NoError(t, err)
		require.NotSame(t, ep, derivedA)
		require.Equal(t, "wg-explicit[peer=a]", derivedA.Tag())
	})

	t.Run("mixed_first_peer_pure_tag_no_implicit_default_routes", func(t *testing.T) {
		ctx := newCtx()
		raw, err := NewEndpoint(ctx, nil, log.NewNOPFactory().Logger(), "wg-mixed", option.WireGuardEndpointOptions{
			Address:    []netip.Prefix{netip.MustParsePrefix("10.77.0.1/24"), netip.MustParsePrefix("fd77::1/64")},
			PrivateKey: privB64,
			Peers: []option.WireGuardPeer{
				{Tag: "exit", PublicKey: pubA},
				{Tag: "lan-b", PublicKey: pubB, AllowedIPs: []netip.Prefix{netip.MustParsePrefix("10.77.0.2/24")}},
				{PublicKey: pubC, AllowedIPs: []netip.Prefix{netip.MustParsePrefix("fd77::3/128")}},
			},
		})
		require.NoError(t, err)
		ep := raw.(*Endpoint)
		require.True(t, ep.explicitRouting)
		require.Empty(t, ep.peers[0].options.AllowedIPs, "first pure-tag peer must not get implicit default routes")
		require.NotNil(t, ep.peers[0].stack)
		require.False(t, ep.peers[0].stack.outboundOnly)
		require.NotNil(t, ep.peers[1].stack)
		require.True(t, ep.peers[1].stack.outboundOnly)
		require.Nil(t, ep.peers[2].stack)
		require.Equal(t, []netip.Prefix{
			netip.MustParsePrefix("10.77.0.0/24"),
			netip.MustParsePrefix("fd77::3/128"),
		}, ep.deviceOptions.Configuration.Routes)
		require.Empty(t, deprecated.Take(ctx))

		// Verify PreferredAddress only matches explicit allowed_ips after initialize.
		require.NoError(t, ep.initialize())
		t.Cleanup(func() {
			_ = ep.close()
			_ = ep.device.Close()
		})
		ep.started.Store(true)
		require.True(t, ep.PreferredAddress(nil, netip.MustParseAddr("10.77.0.2")))
		require.True(t, ep.PreferredAddress(nil, netip.MustParseAddr("fd77::3")))
		require.False(t, ep.PreferredAddress(nil, netip.MustParseAddr("1.1.1.1")))
		require.False(t, ep.PreferredAddress(nil, netip.MustParseAddr("2606:4700::1")))
	})

	t.Run("validation_errors", func(t *testing.T) {
		ctx := newCtx()
		_, err := NewEndpoint(ctx, nil, log.NewNOPFactory().Logger(), "wg-err-orphan", option.WireGuardEndpointOptions{
			Address:    []netip.Prefix{netip.MustParsePrefix("10.77.0.1/24")},
			PrivateKey: privB64,
			Peers: []option.WireGuardPeer{
				{PublicKey: pubA, AllowedIPs: []netip.Prefix{netip.MustParsePrefix("10.77.0.2/32")}},
				{PublicKey: pubB},
			},
		})
		require.ErrorContains(t, err, "missing tag for WireGuard peer 1 without allowed_ips")

		_, err = NewEndpoint(ctx, nil, log.NewNOPFactory().Logger(), "wg-err-empty-slice", option.WireGuardEndpointOptions{
			Address:    []netip.Prefix{netip.MustParsePrefix("10.77.0.1/24")},
			PrivateKey: privB64,
			Peers: []option.WireGuardPeer{
				{Tag: "a", PublicKey: pubA, AllowedIPs: []netip.Prefix{}},
			},
		})
		require.ErrorContains(t, err, "missing allowed ips for peer 0")

		_, err = NewEndpoint(ctx, nil, log.NewNOPFactory().Logger(), "wg-err-invalid-prefix", option.WireGuardEndpointOptions{
			Address:    []netip.Prefix{netip.MustParsePrefix("10.77.0.1/24")},
			PrivateKey: privB64,
			Peers: []option.WireGuardPeer{
				{Tag: "a", PublicKey: pubA, AllowedIPs: []netip.Prefix{{}}},
			},
		})
		require.ErrorContains(t, err, "invalid allowed ip for peer 0 at index 0")

		_, err = NewEndpoint(ctx, nil, log.NewNOPFactory().Logger(), "wg-err-dup-tag", option.WireGuardEndpointOptions{
			Address:    []netip.Prefix{netip.MustParsePrefix("10.77.0.1/24")},
			PrivateKey: privB64,
			Peers: []option.WireGuardPeer{
				{Tag: "dup", PublicKey: pubA, AllowedIPs: []netip.Prefix{netip.MustParsePrefix("10.77.0.2/32")}},
				{Tag: "dup", PublicKey: pubB},
			},
		})
		require.ErrorContains(t, err, "duplicate WireGuard peer tag: dup")

		// DeriveOutbound parameter validation.
		raw, err := NewEndpoint(ctx, nil, log.NewNOPFactory().Logger(), "wg-derive-err", option.WireGuardEndpointOptions{
			Address:    []netip.Prefix{netip.MustParsePrefix("10.77.0.1/24")},
			PrivateKey: privB64,
			Peers: []option.WireGuardPeer{
				{Tag: "a", PublicKey: pubA, AllowedIPs: []netip.Prefix{netip.MustParsePrefix("10.77.0.2/32")}},
			},
		})
		require.NoError(t, err)
		ep := raw.(*Endpoint)
		_, err = ep.DeriveOutbound(json.RawMessage(`{}`))
		require.ErrorContains(t, err, "missing peer tag")
		_, err = ep.DeriveOutbound(json.RawMessage(`{"peer":"unknown"}`))
		require.ErrorContains(t, err, "WireGuard peer not found")
		_, err = ep.DeriveOutbound(json.RawMessage(`{"peer":"a","extra":1}`))
		require.Error(t, err)
	})
}

func setupMixedRoutingTestEndpoint(t *testing.T, dnsLookup func(context.Context, string, adapter.DNSQueryOptions) ([]netip.Addr, error)) (
	ep *Endpoint,
	mainDev *recordingTestDevice,
	peerDevs map[string]*recordingTestDevice,
) {
	t.Helper()
	privB64, _, priv, _ := mustGenWGKeyPair(t)
	_, pubB, _, pubBBytes := mustGenWGKeyPair(t)
	_, pubC, _, pubCBytes := mustGenWGKeyPair(t)
	_, pubExit, _, pubExitBytes := mustGenWGKeyPair(t)

	ctx := service.ContextWith[log.Factory](t.Context(), log.NewNOPFactory())
	ctx = service.ContextWith[adapter.NetworkManager](ctx, recoveryTestNetworkManager{})
	ctx = service.ContextWith[adapter.DNSTransportManager](ctx, testDNSTransportManager{})
	ctx = service.ContextWith[adapter.DNSRouter](ctx, testDNSRouter{lookup: dnsLookup})
	raw, err := NewEndpoint(ctx, nil, log.NewNOPFactory().Logger(), "wg-mixed", option.WireGuardEndpointOptions{
		Address:    []netip.Prefix{netip.MustParsePrefix("10.77.0.1/24"), netip.MustParsePrefix("fd77::1/64")},
		PrivateKey: privB64,
		Peers: []option.WireGuardPeer{
			{
				Tag:        "b",
				Address:    "peer-b.example",
				Port:       51820,
				PublicKey:  pubB,
				AllowedIPs: []netip.Prefix{netip.MustParsePrefix("10.0.0.0/8"), netip.MustParsePrefix("fd00::/16")},
			},
			{
				Tag:        "c",
				Address:    "peer-c.example",
				Port:       51820,
				PublicKey:  pubC,
				AllowedIPs: []netip.Prefix{netip.MustParsePrefix("10.1.0.0/16"), netip.MustParsePrefix("fd00:1::/32")},
			},
			{
				Tag:       "exit",
				Address:   "peer-exit.example",
				Port:      51820,
				PublicKey: pubExit,
			},
		},
	})
	require.NoError(t, err)
	ep = raw.(*Endpoint)

	wgDev, err := wireguard.NewDevice(wireguard.Options[struct{}]{
		Logger:     ep.logger,
		PrivateKey: priv,
		MTU:        1408,
		WriteInbound: func(_ *wireguard.Peer[struct{}], packets []*buf.Buffer) error {
			buf.ReleaseMulti(packets)
			return nil
		},
	})
	require.NoError(t, err)
	t.Cleanup(func() { _ = wgDev.Close() })

	ep.link = udp.NewLink(ep.ctx, wgDev, udp.Options{Logger: ep.logger}, 0)
	require.NoError(t, ep.link.Start())

	mainDev = &recordingTestDevice{
		name:       "main",
		localAddr4: netip.MustParseAddr("10.77.0.1"),
		localAddr6: netip.MustParseAddr("fd77::1"),
	}
	ep.device = mainDev
	ep.wgDevice = wgDev

	peerOpts := []wireguard.PeerOptions{
		{PublicKey: pubBBytes, Endpoint: ep.link.Endpoint(M.ParseSocksaddrHostPort("127.0.0.1", 51820), [3]byte{}), AllowedIPs: ep.peers[0].options.AllowedIPs},
		{PublicKey: pubCBytes, Endpoint: ep.link.Endpoint(M.ParseSocksaddrHostPort("127.0.0.1", 51821), [3]byte{}), AllowedIPs: ep.peers[1].options.AllowedIPs},
		{PublicKey: pubExitBytes, Endpoint: ep.link.Endpoint(M.ParseSocksaddrHostPort("127.0.0.1", 51822), [3]byte{})},
	}
	require.NoError(t, wgDev.SetPeers(peerOpts, func(index int, peer *wireguard.Peer[struct{}]) {
		ep.peers[index].peer = peer
		if ep.peers[index].stack != nil {
			ep.peers[index].stack.peer = peer
		}
	}))

	peerDevs = make(map[string]*recordingTestDevice)
	for i := range ep.peers {
		tag := ep.peers[i].tag
		dev := &recordingTestDevice{
			name:       "peer:" + tag,
			localAddr4: netip.MustParseAddr("10.77.0.1"),
			localAddr6: netip.MustParseAddr("fd77::1"),
		}
		peerDevs[tag] = dev
		if tag == "exit" {
			// Pre-populate pure-tag peer stack device.
			ep.peers[i].stack.device = dev
			published := device.Device(dev)
			ep.peers[i].stack.activeDev.Store(&published)
		}
	}

	parentScope := adapter.NewScope(t.Context(), log.NewNOPFactory().Logger())
	ep.startup.Initialize(parentScope, log.NewNOPFactory().Logger(), true, func() {
		ep.started.Store(false)
	})
	ep.active = true
	ep.started.Store(true)
	ep.testStartDevice = func(*adapter.Scope) error { return nil }
	t.Cleanup(func() {
		_ = parentScope.Close()
		_ = ep.onDemandCtrl.Close()
		_ = ep.close()
	})
	return ep, mainDev, peerDevs
}

func TestWireGuardDynamicPeerRoutingLongestPrefixAndFailNoFallback(t *testing.T) {
	var resolvedAddrs []netip.Addr
	var resolveErr error
	ep, mainDev, peerDevs := setupMixedRoutingTestEndpoint(t, func(_ context.Context, _ string, _ adapter.DNSQueryOptions) ([]netip.Addr, error) {
		return resolvedAddrs, resolveErr
	})

	// Derive outbounds for b (first peer, explicit allowed), c (second peer, more specific allowed), and exit (pure tag).
	outB, err := ep.DeriveOutbound(json.RawMessage(`{"peer":"b"}`))
	require.NoError(t, err)
	outC, err := ep.DeriveOutbound(json.RawMessage(`{"peer":"c"}`))
	require.NoError(t, err)
	outExit, err := ep.DeriveOutbound(json.RawMessage(`{"peer":"exit"}`))
	require.NoError(t, err)

	// Before any non-matching dial, peer B's outbound-only stack must NOT be loaded.
	require.Nil(t, ep.peers[0].stack.activeDev.Load())

	// 1. Target in B's /8 (not in C's /16) via peer B -> main device, B's peerStack still nil!
	for _, network := range []string{N.NetworkTCP, N.NetworkUDP} {
		for _, target := range []string{"10.2.0.5:443", "[fd00:2::5]:443", "[::ffff:10.2.0.5]:443"} {
			mainDev.reset()
			conn, dialErr := outB.DialContext(t.Context(), network, M.ParseSocksaddr(target))
			require.NoError(t, dialErr)
			_ = conn.Close()
			dials := mainDev.snapshot()
			require.Len(t, dials, 1)
			require.Equal(t, "main", dials[0].via)
			require.False(t, dials[0].destination.Addr.Is4In6(), "IPv4-mapped IPv6 must be unmapped")
		}
	}
	require.Nil(t, ep.peers[0].stack.activeDev.Load(), "main-routed dials must not lazily load outbound-only peerStack")

	// 2. Main device failure for B's own prefix must NOT fall back to B's peerStack.
	mainDev.dialErr = func(string, M.Socksaddr) error { return errors.New("main boom") }
	_, err = outB.DialContext(t.Context(), N.NetworkTCP, M.ParseSocksaddr("10.2.0.5:443"))
	require.ErrorContains(t, err, "main boom")
	require.Nil(t, ep.peers[0].stack.activeDev.Load())
	mainDev.dialErr = nil

	// Inject recording fake devices for B and C stacks to observe stack routing precisely.
	for _, idx := range []int{0, 1} {
		dev := peerDevs[ep.peers[idx].tag]
		ep.peers[idx].stack.device = dev
		published := device.Device(dev)
		ep.peers[idx].stack.activeDev.Store(&published)
	}

	// 3. Longest-prefix overlap: 10.1.2.3 belongs to C (10.1.0.0/16), NOT B (10.0.0.0/8).
	//    - Dialing 10.1.2.3 via peer B must go through B's peerStack.
	//    - Dialing 10.1.2.3 via peer C must go through main device.
	for _, target := range []string{"10.1.2.3:443", "[fd00:1::3]:443"} {
		mainDev.reset()
		peerDevs["b"].reset()
		conn, dialErr := outB.DialContext(t.Context(), N.NetworkTCP, M.ParseSocksaddr(target))
		require.NoError(t, dialErr)
		_ = conn.Close()
		require.Empty(t, mainDev.snapshot())
		require.Len(t, peerDevs["b"].snapshot(), 1)

		mainDev.reset()
		peerDevs["c"].reset()
		conn, dialErr = outC.DialContext(t.Context(), N.NetworkTCP, M.ParseSocksaddr(target))
		require.NoError(t, dialErr)
		_ = conn.Close()
		require.Len(t, mainDev.snapshot(), 1)
		require.Empty(t, peerDevs["c"].snapshot())
	}

	// 4. Unmatched public target via peer B -> B's peerStack; via peer exit -> exit's peerStack.
	peerDevs["b"].reset()
	conn, err := outB.DialContext(t.Context(), N.NetworkTCP, M.ParseSocksaddr("1.1.1.1:443"))
	require.NoError(t, err)
	_ = conn.Close()
	require.Len(t, peerDevs["b"].snapshot(), 1)

	peerDevs["exit"].reset()
	conn, err = outExit.DialContext(t.Context(), N.NetworkTCP, M.ParseSocksaddr("10.2.0.5:443"))
	require.NoError(t, err)
	_ = conn.Close()
	require.Len(t, peerDevs["exit"].snapshot(), 1)

	// 5. Domain serial fallback across routes: first A record (10.2.0.5 -> main) fails, second (1.1.1.1 -> peer:b) succeeds!
	resolvedAddrs = []netip.Addr{netip.MustParseAddr("10.2.0.5"), netip.MustParseAddr("1.1.1.1")}
	resolveErr = nil
	mainDev.reset()
	peerDevs["b"].reset()
	mainDev.dialErr = func(string, M.Socksaddr) error { return errors.New("first candidate down") }
	conn, err = outB.DialContext(t.Context(), N.NetworkTCP, M.ParseSocksaddr("multi.example:443"))
	require.NoError(t, err)
	_ = conn.Close()
	require.Len(t, mainDev.snapshot(), 1)
	require.Len(t, peerDevs["b"].snapshot(), 1)
	mainDev.dialErr = nil

	// 6. Per-peer cycleError isolation: poisoning peer C must not fail peer B even when B targets C's IP range.
	ep.setPeerCycleError("peer-c.example", endpoint.ErrCircularStartupDependency)
	peerDevs["b"].reset()
	conn, err = outB.DialContext(t.Context(), N.NetworkTCP, M.ParseSocksaddr("10.1.2.3:443"))
	require.NoError(t, err)
	_ = conn.Close()
	require.Len(t, peerDevs["b"].snapshot(), 1)

	_, err = outC.DialContext(t.Context(), N.NetworkTCP, M.ParseSocksaddr("10.1.2.3:443"))
	require.ErrorIs(t, err, endpoint.ErrCircularStartupDependency)
	ep.clearPeerCycleError("peer-c.example")
}

func TestWireGuardDNSFailureDoesNotLoadOutboundOnlyPeerStack(t *testing.T) {
	ep, _, _ := setupMixedRoutingTestEndpoint(t, func(_ context.Context, _ string, _ adapter.DNSQueryOptions) ([]netip.Addr, error) {
		return nil, errors.New("nxdomain")
	})
	outB, err := ep.DeriveOutbound(json.RawMessage(`{"peer":"b"}`))
	require.NoError(t, err)
	require.Nil(t, ep.peers[0].stack.activeDev.Load())

	_, err = outB.DialContext(t.Context(), N.NetworkTCP, M.ParseSocksaddr("missing.example:443"))
	require.ErrorContains(t, err, "nxdomain")
	require.Nil(t, ep.peers[0].stack.activeDev.Load(), "failed DNS lookup must not lazily start peerStack")
}

type countingInboundRouter struct {
	adapter.Router
	tcpCount atomic.Int32
	udpCount atomic.Int32
}

func (r *countingInboundRouter) PreMatch(adapter.InboundContext, []byte) adapter.PreMatchResult {
	return adapter.PreMatchResult{}
}

func (r *countingInboundRouter) RouteConnectionEx(_ context.Context, conn net.Conn, _ adapter.InboundContext, onClose N.CloseHandlerFunc) {
	r.tcpCount.Add(1)
	_ = conn.Close()
	if onClose != nil {
		onClose(nil)
	}
}

func (r *countingInboundRouter) RoutePacketConnectionEx(_ context.Context, conn N.PacketConn, _ adapter.InboundContext, onClose N.CloseHandlerFunc) {
	r.udpCount.Add(1)
	_ = conn.Close()
	if onClose != nil {
		onClose(nil)
	}
}

func wrapPacketBuffer(raw []byte) *buf.Buffer {
	b := buf.NewSize(len(raw))
	_, _ = b.Write(raw)
	return b
}

func buildWireGuardTestTCPv4(src, dst [4]byte, srcPort, dstPort uint16, seq, ack uint32, flags header.TCPFlags, payload []byte) []byte {
	tcpLen := header.TCPMinimumSize + len(payload)
	pkt := make([]byte, header.IPv4MinimumSize+tcpLen)
	pkt[0] = 0x45
	binary.BigEndian.PutUint16(pkt[2:4], uint16(len(pkt)))
	pkt[8] = 64
	pkt[9] = uint8(header.TCPProtocolNumber)
	copy(pkt[12:16], src[:])
	copy(pkt[16:20], dst[:])
	ip := header.IPv4(pkt)
	ip.SetChecksum(^ip.CalculateChecksum())
	tcpHdr := header.TCP(pkt[header.IPv4MinimumSize:])
	tcpHdr.Encode(&header.TCPFields{
		SrcPort:    srcPort,
		DstPort:    dstPort,
		SeqNum:     seq,
		AckNum:     ack,
		DataOffset: header.TCPMinimumSize,
		Flags:      flags,
		WindowSize: 65535,
	})
	copy(tcpHdr[header.TCPMinimumSize:], payload)
	pseudo := header.PseudoHeaderChecksum(header.TCPProtocolNumber, src[:], dst[:], uint16(tcpLen))
	tcpHdr.SetChecksum(^checksum.Checksum(payload, tcpHdr.CalculateChecksum(pseudo)))
	return pkt
}

func buildWireGuardTestUDPv4(src, dst [4]byte, srcPort, dstPort uint16, payload []byte) []byte {
	udpLen := header.UDPMinimumSize + len(payload)
	pkt := make([]byte, header.IPv4MinimumSize+udpLen)
	pkt[0] = 0x45
	binary.BigEndian.PutUint16(pkt[2:4], uint16(len(pkt)))
	pkt[8] = 64
	pkt[9] = uint8(header.UDPProtocolNumber)
	copy(pkt[12:16], src[:])
	copy(pkt[16:20], dst[:])
	ip := header.IPv4(pkt)
	ip.SetChecksum(^ip.CalculateChecksum())
	udpHdr := header.UDP(pkt[header.IPv4MinimumSize:])
	udpHdr.Encode(&header.UDPFields{
		SrcPort: srcPort,
		DstPort: dstPort,
		Length:  uint16(udpLen),
	})
	copy(udpHdr[header.UDPMinimumSize:], payload)
	pseudo := header.PseudoHeaderChecksum(header.UDPProtocolNumber, src[:], dst[:], uint16(udpLen))
	sum := ^checksum.Checksum(payload, udpHdr.CalculateChecksum(pseudo))
	if sum == 0 {
		sum = 0xffff
	}
	udpHdr.SetChecksum(sum)
	return pkt
}

func buildWireGuardTestUDPv6(src, dst [16]byte, srcPort, dstPort uint16, payload []byte) []byte {
	udpLen := header.UDPMinimumSize + len(payload)
	pkt := make([]byte, header.IPv6MinimumSize+udpLen)
	pkt[0] = 0x60
	binary.BigEndian.PutUint16(pkt[4:6], uint16(udpLen))
	pkt[6] = uint8(header.UDPProtocolNumber)
	pkt[7] = 64
	copy(pkt[8:24], src[:])
	copy(pkt[24:40], dst[:])
	udpHdr := header.UDP(pkt[header.IPv6MinimumSize:])
	udpHdr.Encode(&header.UDPFields{
		SrcPort: srcPort,
		DstPort: dstPort,
		Length:  uint16(udpLen),
	})
	copy(udpHdr[header.UDPMinimumSize:], payload)
	pseudo := header.PseudoHeaderChecksum(header.UDPProtocolNumber, src[:], dst[:], uint16(udpLen))
	sum := ^checksum.Checksum(payload, udpHdr.CalculateChecksum(pseudo))
	if sum == 0 {
		sum = 0xffff
	}
	udpHdr.SetChecksum(sum)
	return pkt
}

func fragmentWireGuardIPv4(pkt []byte, fragID uint16, chunkSize int) [][]byte {
	payload := pkt[header.IPv4MinimumSize:]
	var frags [][]byte
	for off := 0; off < len(payload); off += chunkSize {
		end := min(off+chunkSize, len(payload))
		more := end < len(payload)
		f := make([]byte, header.IPv4MinimumSize+(end-off))
		copy(f[:header.IPv4MinimumSize], pkt[:header.IPv4MinimumSize])
		binary.BigEndian.PutUint16(f[2:4], uint16(len(f)))
		binary.BigEndian.PutUint16(f[4:6], fragID)
		flagsOff := uint16(off / 8)
		if more {
			flagsOff |= 0x2000
		}
		binary.BigEndian.PutUint16(f[6:8], flagsOff)
		binary.BigEndian.PutUint16(f[10:12], 0)
		ip := header.IPv4(f)
		ip.SetChecksum(^ip.CalculateChecksum())
		copy(f[header.IPv4MinimumSize:], payload[off:end])
		frags = append(frags, f)
	}
	return frags
}

func fragmentWireGuardIPv6(pkt []byte, fragID uint32, chunkSize int) [][]byte {
	nextHdr := pkt[6]
	payload := pkt[header.IPv6MinimumSize:]
	var frags [][]byte
	for off := 0; off < len(payload); off += chunkSize {
		end := min(off+chunkSize, len(payload))
		more := end < len(payload)
		f := make([]byte, header.IPv6MinimumSize+8+(end-off))
		copy(f[:header.IPv6MinimumSize], pkt[:header.IPv6MinimumSize])
		binary.BigEndian.PutUint16(f[4:6], uint16(8+(end-off)))
		f[6] = uint8(header.IPv6FragmentHeader)
		f[header.IPv6MinimumSize] = nextHdr
		flagsOff := uint16(off) & 0xfff8
		if more {
			flagsOff |= 1
		}
		binary.BigEndian.PutUint16(f[header.IPv6MinimumSize+2:header.IPv6MinimumSize+4], flagsOff)
		binary.BigEndian.PutUint32(f[header.IPv6MinimumSize+4:header.IPv6MinimumSize+8], fragID)
		copy(f[header.IPv6MinimumSize+8:], payload[off:end])
		frags = append(frags, f)
	}
	return frags
}

func TestWireGuardMixedPeerOutboundOnly(t *testing.T) {
	privB64, _, _, _ := mustGenWGKeyPair(t)
	_, pubA, _, _ := mustGenWGKeyPair(t)
	_, pubExit, _, _ := mustGenWGKeyPair(t)

	router := &countingInboundRouter{}
	ctx := service.ContextWith[adapter.NetworkManager](t.Context(), recoveryTestNetworkManager{})
	ctx = service.ContextWith[adapter.DNSTransportManager](ctx, testDNSTransportManager{})
	ctx = service.ContextWith[log.Factory](ctx, log.NewNOPFactory())

	raw, err := NewEndpoint(ctx, router, log.NewNOPFactory().Logger(), "wg-sec", option.WireGuardEndpointOptions{
		Address: []netip.Prefix{
			netip.MustParsePrefix("10.77.0.1/24"),
			netip.MustParsePrefix("fd77::1/64"),
		},
		PrivateKey: privB64,
		Peers: []option.WireGuardPeer{
			{
				Tag:        "a",
				Address:    "127.0.0.1",
				Port:       51820,
				PublicKey:  pubA,
				AllowedIPs: []netip.Prefix{netip.MustParsePrefix("10.77.0.2/32"), netip.MustParsePrefix("fd77::2/128")},
			},
			{
				Tag:       "exit",
				Address:   "127.0.0.1",
				Port:      51821,
				PublicKey: pubExit,
			},
		},
	})
	require.NoError(t, err)
	ep := raw.(*Endpoint)
	require.NoError(t, ep.initialize())
	ep.active = true
	ep.testStartDevice = func(*adapter.Scope) error { return nil }
	ep.startup.Initialize(adapter.NewScope(t.Context(), log.NewNOPFactory().Logger()), log.NewNOPFactory().Logger(), true, nil)
	ep.startup.MarkPrepared()
	require.NoError(t, ep.ensureStarted(t.Context()))
	ep.startup.EnableInbound()
	require.NoError(t, ep.link.Start())
	t.Cleanup(func() {
		_ = ep.onDemandCtrl.Close()
		_ = ep.close()
		_ = ep.device.Close()
	})

	peerStackA := ep.peers[0].stack
	require.True(t, peerStackA.outboundOnly)

	localV4 := [4]byte{10, 77, 0, 1}
	spoofV4 := [4]byte{198, 51, 100, 99}
	allowedV4 := [4]byte{203, 0, 113, 10}
	localV6 := netip.MustParseAddr("fd77::1").As16()
	spoofV6 := netip.MustParseAddr("2001:db8::99").As16()
	allowedV6 := netip.MustParseAddr("2606:4700::10").As16()

	// 1. Before any outbound use, unmatched inbound packets must be dropped WITHOUT lazily loading peerStack.
	require.Nil(t, peerStackA.activeDev.Load())
	require.NoError(t, peerStackA.writeInbound([]*buf.Buffer{
		wrapPacketBuffer(buildWireGuardTestTCPv4(spoofV4, localV4, 40000, 80, 100, 0, header.TCPFlagSyn, nil)),
		wrapPacketBuffer(buildWireGuardTestUDPv4(spoofV4, localV4, 40001, 53, []byte("dns"))),
	}))
	require.Nil(t, peerStackA.activeDev.Load(), "unmatched inbound must not lazily load outbound-only peerStack")
	require.Zero(t, router.tcpCount.Load())
	require.Zero(t, router.udpCount.Load())

	// 2. Actively open an outbound-only peerPacketConn on peer "a" (loads native OutboundOnly tun.Go stack).
	pc, err := newPeerPacketConn(t.Context(), ep, peerStackA, peerStackA.domain, M.ParseSocksaddr("203.0.113.10:443"))
	require.NoError(t, err)
	require.NotNil(t, peerStackA.activeDev.Load())

	// Capture outbound packets emitted by peerStackA to prove zero RST on unknown/fragmented TCP.
	var rstCount atomic.Int32
	flushSeen := make(chan struct{}, 1)
	peerDev := *peerStackA.activeDev.Load()
	peerDev.SetPacketWriter(func(packets []*buf.Buffer) error {
		for _, p := range packets {
			b := p.Bytes()
			if len(b) >= 40 && b[0]>>4 == 4 && b[9] == uint8(header.TCPProtocolNumber) {
				if header.TCP(b[20:]).Flags()&header.TCPFlagRst != 0 {
					rstCount.Add(1)
				}
			}
			if len(b) >= 28 && b[0]>>4 == 4 && b[9] == uint8(header.UDPProtocolNumber) &&
				bytes.Equal(b[28:], []byte("flush-outbound-queue")) {
				select {
				case flushSeen <- struct{}{}:
				default:
				}
			}
		}
		buf.ReleaseMulti(packets)
		return nil
	})

	// 3. Unknown TCP SYN, non-SYN ACK, and fragmented non-SYN ACK produce zero router hits and zero RST.
	fragTCP := buildWireGuardTestTCPv4(spoofV4, localV4, 40002, 8080, 500, 600, header.TCPFlagAck, bytes.Repeat([]byte("F"), 64))
	var tcpBatch []*buf.Buffer
	tcpBatch = append(tcpBatch,
		wrapPacketBuffer(buildWireGuardTestTCPv4(spoofV4, localV4, 40003, 80, 100, 0, header.TCPFlagSyn, nil)),
		wrapPacketBuffer(buildWireGuardTestTCPv4(spoofV4, localV4, 40004, 8080, 200, 300, header.TCPFlagAck, []byte("ack"))),
		wrapPacketBuffer(buildWireGuardTestUDPv4(spoofV4, localV4, 40005, 53, []byte("unsolicited-dns"))),
	)
	for _, f := range fragmentWireGuardIPv4(fragTCP, 0x3333, 40) {
		tcpBatch = append(tcpBatch, wrapPacketBuffer(f))
	}
	require.NoError(t, peerStackA.writeInbound(tcpBatch))

	// 4. Unconnected UDP on peerStackA: authorized IPv4/IPv6 + fragmented reply succeed; spoofed IP/port/fragment dropped.
	_, err = pc.WriteTo([]byte("q4"), net.UDPAddrFromAddrPort(netip.MustParseAddrPort("203.0.113.10:443")))
	require.NoError(t, err)
	pc.access.Lock()
	localV4Port := M.SocksaddrFromNet(pc.slots[peerPacketSlotPeer4].conn.LocalAddr()).Port
	pc.access.Unlock()

	require.NoError(t, peerStackA.writeInbound([]*buf.Buffer{
		wrapPacketBuffer(buildWireGuardTestUDPv4(spoofV4, localV4, 443, localV4Port, []byte("spoof-ip"))),
		wrapPacketBuffer(buildWireGuardTestUDPv4(allowedV4, localV4, 444, localV4Port, []byte("wrong-port"))),
		wrapPacketBuffer(buildWireGuardTestUDPv4(allowedV4, localV4, 443, localV4Port, []byte("ok-v4"))),
	}))
	require.NoError(t, pc.SetReadDeadline(time.Now().Add(2*time.Second)))
	rbuf := make([]byte, 2048)
	n, src, err := pc.ReadFrom(rbuf)
	require.NoError(t, err)
	require.Equal(t, "203.0.113.10:443", src.String())
	require.Equal(t, []byte("ok-v4"), rbuf[:n])

	_, err = pc.WriteTo([]byte("q6"), net.UDPAddrFromAddrPort(netip.MustParseAddrPort("[2606:4700::10]:443")))
	require.NoError(t, err)
	pc.access.Lock()
	localV6Port := M.SocksaddrFromNet(pc.slots[peerPacketSlotPeer6].conn.LocalAddr()).Port
	pc.access.Unlock()

	okV6Payload := bytes.Repeat([]byte("V"), 400)
	var v6Batch []*buf.Buffer
	for _, f := range fragmentWireGuardIPv6(buildWireGuardTestUDPv6(spoofV6, localV6, 443, localV6Port, bytes.Repeat([]byte("S"), 400)), 201, 200) {
		v6Batch = append(v6Batch, wrapPacketBuffer(f))
	}
	for _, f := range fragmentWireGuardIPv6(buildWireGuardTestUDPv6(allowedV6, localV6, 443, localV6Port, okV6Payload), 202, 200) {
		v6Batch = append(v6Batch, wrapPacketBuffer(f))
	}
	require.NoError(t, peerStackA.writeInbound(v6Batch))
	n, src, err = pc.ReadFrom(rbuf)
	require.NoError(t, err)
	require.Equal(t, "[2606:4700::10]:443", src.String())
	require.Equal(t, okV6Payload, rbuf[:n])

	// Flush OutboundQueue deterministically after engine processed tcpBatch and ok-v6:
	// control frames (any hypothetical RST) drain strictly before this datagram sentinel.
	_, err = pc.WriteTo([]byte("flush-outbound-queue"), net.UDPAddrFromAddrPort(netip.MustParseAddrPort("203.0.113.10:443")))
	require.NoError(t, err)
	select {
	case <-flushSeen:
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for peerStackA outbound queue flush sentinel")
	}

	require.Zero(t, rstCount.Load(), "outbound-only native tun.Go stack must emit zero TCP RST for unknown/fragmented TCP")
	require.Zero(t, router.tcpCount.Load())
	require.Zero(t, router.udpCount.Load())

	// 5. Connected UDP via peerCycleDialer enforces exact remote natively (no wrapper).
	dialerA := &peerCycleDialer{endpoint: ep, domain: peerStackA.domain, stack: peerStackA}
	connUDP, err := dialerA.DialContext(t.Context(), N.NetworkUDP, M.ParseSocksaddr("203.0.113.20:5353"))
	require.NoError(t, err)
	localConnPort := M.SocksaddrFromNet(connUDP.LocalAddr()).Port
	connRemoteV4 := [4]byte{203, 0, 113, 20}
	require.NoError(t, peerStackA.writeInbound([]*buf.Buffer{
		wrapPacketBuffer(buildWireGuardTestUDPv4(spoofV4, localV4, 5353, localConnPort, []byte("spoof-conn"))),
		wrapPacketBuffer(buildWireGuardTestUDPv4(connRemoteV4, localV4, 5354, localConnPort, []byte("wrong-port"))),
		wrapPacketBuffer(buildWireGuardTestUDPv4(connRemoteV4, localV4, 5353, localConnPort, []byte("ok-conn"))),
	}))
	require.NoError(t, connUDP.SetReadDeadline(time.Now().Add(2*time.Second)))
	n, err = connUDP.Read(rbuf)
	require.NoError(t, err)
	require.Equal(t, []byte("ok-conn"), rbuf[:n])

	// 6. Pure-tag peer (omitted allowed_ips) keeps upstream bidirectional inbound routing.
	pureStack := ep.peers[1].stack
	require.False(t, pureStack.outboundOnly)
	require.NoError(t, pureStack.writeInbound([]*buf.Buffer{
		wrapPacketBuffer(buildWireGuardTestUDPv4(spoofV4, [4]byte{198, 51, 100, 1}, 40010, 9999, []byte("pure-in"))),
	}))
	require.Eventually(t, func() bool {
		return router.udpCount.Load() >= 1
	}, 2*time.Second, 10*time.Millisecond)

	// 7. Endpoint.close() reclaims unclosed peerPacketConn AND connected UDP sockets on peerStack.
	require.NoError(t, ep.close())
	_, _, err = pc.ReadFrom(rbuf)
	require.Error(t, err)
	_, err = connUDP.Read(rbuf)
	require.Error(t, err)
}

func TestPeerStackLoadCloseWriteInboundRace(t *testing.T) {
	privB64, _, _, _ := mustGenWGKeyPair(t)
	_, pubA, _, _ := mustGenWGKeyPair(t)
	ctx := service.ContextWith[adapter.NetworkManager](t.Context(), recoveryTestNetworkManager{})

	for range 10 {
		raw, err := NewEndpoint(ctx, nil, log.NewNOPFactory().Logger(), "wg-race", option.WireGuardEndpointOptions{
			Address:    []netip.Prefix{netip.MustParsePrefix("10.77.0.1/24")},
			PrivateKey: privB64,
			Peers: []option.WireGuardPeer{
				{Tag: "a", Address: "127.0.0.1", Port: 51820, PublicKey: pubA, AllowedIPs: []netip.Prefix{netip.MustParsePrefix("10.77.0.2/32")}},
			},
		})
		require.NoError(t, err)
		ep := raw.(*Endpoint)
		require.NoError(t, ep.initialize())
		s := ep.peers[0].stack

		var wg sync.WaitGroup
		wg.Go(func() {
			_, _ = s.load()
		})
		wg.Go(func() {
			for range 16 {
				_ = s.writeInbound([]*buf.Buffer{
					wrapPacketBuffer(buildWireGuardTestTCPv4([4]byte{1, 2, 3, 4}, [4]byte{10, 77, 0, 1}, 1234, 80, 1, 0, header.TCPFlagSyn, nil)),
				})
			}
		})
		wg.Go(func() {
			_ = s.close()
		})
		wg.Wait()
		_ = ep.close()
		_ = ep.device.Close()
	}
}
