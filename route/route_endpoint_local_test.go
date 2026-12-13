package route

import (
	"context"
	"errors"
	"io"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/adapter/endpoint"
	"github.com/sagernet/sing-box/common/urltest"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing-box/protocol/group"
	R "github.com/sagernet/sing-box/route/rule"
	"github.com/sagernet/sing-tun"
	"github.com/sagernet/sing-tun/gtcpip/header"
	"github.com/sagernet/sing/common/buf"
	"github.com/sagernet/sing/common/bufio"
	"github.com/sagernet/sing/common/json/badoption"
	"github.com/sagernet/sing/common/logger"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"github.com/sagernet/sing/service"

	"github.com/stretchr/testify/require"
)

type testLocalAddressFlowEndpoint struct {
	*testResolvingFlowOutbound
	localAddresses adapter.EndpointLocalAddresses
	dnsRouter      adapter.DNSRouter
	holdCalls      atomic.Int32
	remoteDials    atomic.Int32
	remoteListens  atomic.Int32
	allowLocalDial bool
	dialErr        error
	listenErr      error
}

func (e *testLocalAddressFlowEndpoint) IsEndpoint() {}
func (e *testLocalAddressFlowEndpoint) Start(adapter.StartStage, *adapter.Scope) error {
	return nil
}
func (e *testLocalAddressFlowEndpoint) LocalAddresses() adapter.EndpointLocalAddresses {
	return e.localAddresses
}
func (e *testLocalAddressFlowEndpoint) AcquireOnDemandActivity(context.Context) (func(), error) {
	e.holdCalls.Add(1)
	return func() {}, nil
}
func (e *testLocalAddressFlowEndpoint) HoldOnDemandActivity() func() {
	e.holdCalls.Add(1)
	return func() {}
}
func (e *testLocalAddressFlowEndpoint) PortAddresses() (netip.Addr, netip.Addr) {
	return netip.MustParseAddr("172.16.3.2"), netip.MustParseAddr("fd45:daa::2")
}
func (e *testLocalAddressFlowEndpoint) PortMTU() uint32               { return 1400 }
func (e *testLocalAddressFlowEndpoint) AttachReturn(tun.Return) error { return nil }
func (e *testLocalAddressFlowEndpoint) DetachReturn(tun.Return) error { return nil }
func (e *testLocalAddressFlowEndpoint) WritePackets([][]byte) error   { return nil }
func (e *testLocalAddressFlowEndpoint) DialContext(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, error) {
	if e.allowLocalDial {
		if conn, handled, err := endpoint.TryLocalDial(ctx, ctx, e, network, destination); handled {
			return conn, err
		}
	}
	e.remoteDials.Add(1)
	if e.dialErr != nil {
		return nil, e.dialErr
	}
	return nil, errors.New("unexpected remote dial")
}
func (e *testLocalAddressFlowEndpoint) ListenPacketWithDestination(ctx context.Context, destination M.Socksaddr) (net.PacketConn, netip.Addr, error) {
	if e.allowLocalDial {
		if pc, destAddr, handled, err := endpoint.TryLocalListenPacket(ctx, ctx, e, destination); handled {
			return pc, destAddr, err
		}
		if destination.IsFqdn() && e.dnsRouter != nil {
			addrs, err := e.dnsRouter.Lookup(ctx, destination.Fqdn, adapter.DNSQueryOptions{})
			if err != nil {
				return nil, netip.Addr{}, err
			}
			for _, addr := range addrs {
				if pc, destAddr, handled, localErr := endpoint.TryLocalListenPacket(ctx, ctx, e, M.SocksaddrFrom(addr, destination.Port)); handled {
					return pc, destAddr, localErr
				}
			}
		}
	}
	e.remoteListens.Add(1)
	if e.listenErr != nil {
		return nil, netip.Addr{}, e.listenErr
	}
	return nil, netip.Addr{}, errors.New("unexpected remote listen")
}
func (e *testLocalAddressFlowEndpoint) ListenPacket(ctx context.Context, destination M.Socksaddr) (net.PacketConn, error) {
	pc, _, err := e.ListenPacketWithDestination(ctx, destination)
	return pc, err
}

func newTestLocalFlowEndpoint(tag string, prefixes ...string) *testLocalAddressFlowEndpoint {
	parsed := make([]netip.Prefix, 0, len(prefixes))
	for _, p := range prefixes {
		parsed = append(parsed, netip.MustParsePrefix(p))
	}
	return &testLocalAddressFlowEndpoint{
		testResolvingFlowOutbound: &testResolvingFlowOutbound{
			testFlowOutbound: &testFlowOutbound{outboundType: C.TypeWireGuard, tag: tag},
		},
		localAddresses: endpoint.BuildLocalAddresses(parsed, false),
	}
}

func TestPreMatchFlowEndpointLocalAddresses(t *testing.T) {
	ep := newTestLocalFlowEndpoint("masque-out", "172.16.3.2/24", "fd45:daa::2/64")

	// Empty probe used by protocol/tun/inbound.go for GSO / multi-pending detection must remain PreMatchFlow.
	require.Equal(t, adapter.PreMatchFlow, ep.PreMatchFlow(N.NetworkTCP, netip.Addr{}))

	dnsRouter := &testL3DNSRouter{addresses: []netip.Addr{netip.MustParseAddr("172.16.3.2")}}
	router := &Router{
		ctx:    t.Context(),
		logger: log.NewNOPFactory().NewLogger("router"),
		outbound: &testL3OutboundManager{
			defaultOutbound: ep,
			outbounds:       map[string]adapter.Outbound{ep.Tag(): ep},
		},
		dns:          dnsRouter,
		dnsTransport: &testL3DNSTransportManager{},
	}

	// Self IPv4 / IPv6 for ICMP, TCP, UDP -> PreMatchLocal directly AND JudgeFlow returns ActionAccept with nil Port and no on-demand hold.
	for _, tc := range []struct {
		name    string
		network string
		proto   uint8
		source  string
		dest    string
		isLocal bool
	}{
		{"icmp4_self", N.NetworkICMP, uint8(header.ICMPv4ProtocolNumber), "172.18.0.1:0", "172.16.3.2:0", true},
		{"icmp6_self", N.NetworkICMP, uint8(header.ICMPv6ProtocolNumber), "[fdfe:dcba:9876::1]:0", "[fd45:daa::2]:0", true},
		{"tcp4_self", N.NetworkTCP, uint8(header.TCPProtocolNumber), "172.18.0.1:12345", "172.16.3.2:8080", true},
		{"udp4_self", N.NetworkUDP, uint8(header.UDPProtocolNumber), "172.18.0.1:12345", "172.16.3.2:5353", true},
		{"icmp4_peer", N.NetworkICMP, uint8(header.ICMPv4ProtocolNumber), "172.18.0.1:0", "172.16.3.1:0", false},
		{"icmp6_peer", N.NetworkICMP, uint8(header.ICMPv6ProtocolNumber), "[fdfe:dcba:9876::1]:0", "[fd45:daa::1]:0", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			pre := router.PreMatch(adapter.InboundContext{
				Inbound:     "tun-in",
				InboundType: C.TypeTun,
				Network:     tc.network,
				Source:      M.SocksaddrFromNetIP(netip.MustParseAddrPort(tc.source)),
				Destination: M.SocksaddrFromNetIP(netip.MustParseAddrPort(tc.dest)),
			}, nil)
			if tc.isLocal {
				require.Equal(t, adapter.PreMatchLocal, pre.Action)
				require.Same(t, ep, pre.Outbound)
			} else {
				require.Equal(t, adapter.PreMatchFlow, pre.Action)
				require.Same(t, ep, pre.Outbound)
			}
			verdict := adapter.JudgeFlow(
				router,
				adapter.InboundContext{Inbound: "tun-in", InboundType: C.TypeTun},
				tc.proto,
				netip.MustParseAddrPort(tc.source),
				netip.MustParseAddrPort(tc.dest),
				nil,
			)
			if tc.isLocal {
				require.Equal(t, tun.ActionAccept, verdict.Action)
				require.Nil(t, verdict.Port)
				require.Nil(t, verdict.NewTracker)
			} else {
				require.Equal(t, tun.ActionFlow, verdict.Action)
				require.Same(t, ep, verdict.Port)
			}
		})
	}
	require.Zero(t, ep.holdCalls.Load(), "local PreMatch must not hold on-demand activity")

	// FakeIP domain resolving to endpoint local IP also returns PreMatchLocal.
	fakeIPMeta := &adapter.InboundContext{
		Network:     N.NetworkICMP,
		Source:      M.ParseSocksaddr("172.18.0.1:0"),
		Destination: M.Socksaddr{Fqdn: "self.masque.local"},
		FakeIP:      true,
	}
	pre := router.preMatchFlow(t.Context(), fakeIPMeta, M.ParseSocksaddr("198.18.0.5:0"), nil, "")
	require.Equal(t, adapter.PreMatchLocal, pre.Action)
	require.Same(t, ep, pre.Outbound)
	require.Nil(t, pre.NewTracker)

	// Selector group wrapping endpoint preserves PreMatchLocal.
	selector := &testOutboundGroup{Outbound: &testFlowOutbound{tag: "selector"}, now: ep.Tag(), selected: ep}
	router.outbound = &testL3OutboundManager{defaultOutbound: selector}
	selectorMeta := &adapter.InboundContext{
		Network:     N.NetworkICMP,
		Source:      M.ParseSocksaddr("172.18.0.1:0"),
		Destination: M.ParseSocksaddr("172.16.3.2:0"),
	}
	pre = router.preMatchFlow(t.Context(), selectorMeta, M.ParseSocksaddr("172.16.3.2:0"), nil, "")
	require.Equal(t, adapter.PreMatchLocal, pre.Action)
	require.Same(t, ep, pre.Outbound)

	// Bypass rule with outbound pointing to endpoint must NOT turn local match into ActionBypass with VPN Port.
	vpnSubnet := badoption.Prefixable(netip.MustParsePrefix("172.16.3.0/24"))
	bypassRule, err := R.NewRule(t.Context(), logger.NOP(), option.Rule{
		Type: C.RuleTypeDefault,
		DefaultOptions: option.DefaultRule{
			RawDefaultRule: option.RawDefaultRule{
				IPCIDR: badoption.Listable[*badoption.Prefixable]{&vpnSubnet},
			},
			RuleAction: option.RuleAction{
				Action: C.RuleActionTypeBypass,
				BypassOptions: option.RouteActionOptions{
					Outbound: option.OutboundReference{Tag: ep.Tag()},
				},
			},
		},
	}, false)
	require.NoError(t, err)
	router.outbound = &testL3OutboundManager{
		defaultOutbound: ep,
		outbounds:       map[string]adapter.Outbound{ep.Tag(): ep},
	}
	router.rules = []adapter.Rule{bypassRule}

	bypassSelf := adapter.JudgeFlow(
		router,
		adapter.InboundContext{Inbound: "tun-in", InboundType: C.TypeTun},
		uint8(header.ICMPv4ProtocolNumber),
		netip.MustParseAddrPort("172.18.0.1:0"),
		netip.MustParseAddrPort("172.16.3.2:0"),
		nil,
	)
	require.Equal(t, tun.ActionAccept, bypassSelf.Action)
	require.Nil(t, bypassSelf.Port)

	bypassPeer := adapter.JudgeFlow(
		router,
		adapter.InboundContext{Inbound: "tun-in", InboundType: C.TypeTun},
		uint8(header.ICMPv4ProtocolNumber),
		netip.MustParseAddrPort("172.18.0.1:0"),
		netip.MustParseAddrPort("172.16.3.1:0"),
		nil,
	)
	require.Equal(t, tun.ActionBypass, bypassPeer.Action)
	require.Same(t, ep, bypassPeer.Port)

	// Override address targeting endpoint local IP also yields PreMatchLocal.
	overrideSubnet := badoption.Prefixable(netip.MustParsePrefix("203.0.113.0/24"))
	overrideRule, err := R.NewRule(t.Context(), logger.NOP(), option.Rule{
		Type: C.RuleTypeDefault,
		DefaultOptions: option.DefaultRule{
			RawDefaultRule: option.RawDefaultRule{
				IPCIDR: badoption.Listable[*badoption.Prefixable]{&overrideSubnet},
			},
			RuleAction: option.RuleAction{
				Action: C.RuleActionTypeRoute,
				RouteOptions: option.RouteActionOptions{
					Outbound: option.OutboundReference{Tag: ep.Tag()},
					RawRouteOptionsActionOptions: option.RawRouteOptionsActionOptions{
						OverrideAddress: "172.16.3.2",
					},
				},
			},
		},
	}, false)
	require.NoError(t, err)
	router.rules = []adapter.Rule{overrideRule}
	overrideVerdict := adapter.JudgeFlow(
		router,
		adapter.InboundContext{Inbound: "tun-in", InboundType: C.TypeTun},
		uint8(header.ICMPv4ProtocolNumber),
		netip.MustParseAddrPort("172.18.0.1:0"),
		netip.MustParseAddrPort("203.0.113.55:0"),
		nil,
	)
	require.Equal(t, tun.ActionAccept, overrideVerdict.Action)
	require.Nil(t, overrideVerdict.Port)
	overridePre := router.PreMatch(adapter.InboundContext{
		Inbound:     "tun-in",
		InboundType: C.TypeTun,
		Network:     N.NetworkICMP,
		Source:      M.ParseSocksaddr("172.18.0.1:0"),
		Destination: M.ParseSocksaddr("203.0.113.55:0"),
	}, nil)
	require.Equal(t, adapter.PreMatchLocal, overridePre.Action)

	// IPv4-mapped IPv6 candidate (::ffff:172.16.3.2) matches IPv4 FakeIP family and returns PreMatchLocal.
	router.rules = nil
	dnsRouter.addresses = []netip.Addr{netip.MustParseAddr("::ffff:172.16.3.2")}
	mappedMeta := &adapter.InboundContext{
		Network:     N.NetworkICMP,
		Source:      M.ParseSocksaddr("172.18.0.1:0"),
		Destination: M.Socksaddr{Fqdn: "mapped.masque.local"},
		FakeIP:      true,
	}
	mappedPre := router.preMatchFlow(t.Context(), mappedMeta, M.ParseSocksaddr("198.18.0.6:0"), nil, "")
	require.Equal(t, adapter.PreMatchLocal, mappedPre.Action)
	require.Same(t, ep, mappedPre.Outbound)
}

type testFakeIPStore struct {
	mapping map[netip.Addr]string
}

func (s *testFakeIPStore) Start() error                  { return nil }
func (s *testFakeIPStore) Close() error                  { return nil }
func (s *testFakeIPStore) Reset() error                  { return nil }
func (s *testFakeIPStore) Contains(addr netip.Addr) bool { _, ok := s.mapping[addr]; return ok }
func (s *testFakeIPStore) Lookup(addr netip.Addr) (string, bool) {
	d, ok := s.mapping[addr]
	return d, ok
}
func (s *testFakeIPStore) Create(string, bool) (netip.Addr, error) {
	return netip.Addr{}, errors.New("not implemented")
}

type testFakeIPTransport struct {
	adapter.DNSTransport
	store adapter.FakeIPStore
}

func (t *testFakeIPTransport) Store() adapter.FakeIPStore { return t.store }

type testFakeIPDNSTransportManager struct {
	adapter.DNSTransportManager
	fakeIP adapter.FakeIPTransport
}

func (m *testFakeIPDNSTransportManager) FakeIP() adapter.FakeIPTransport { return m.fakeIP }

type rotatingDNSRouter struct {
	adapter.DNSRouter
	access  sync.Mutex
	results map[string][][]netip.Addr
	calls   map[string]int
}

func (r *rotatingDNSRouter) Lookup(_ context.Context, domain string, _ adapter.DNSQueryOptions) ([]netip.Addr, error) {
	r.access.Lock()
	defer r.access.Unlock()
	if r.calls == nil {
		r.calls = make(map[string]int)
	}
	seq := r.results[domain]
	if len(seq) == 0 {
		return nil, errors.New("no dns result for " + domain)
	}
	idx := r.calls[domain]
	r.calls[domain] = idx + 1
	if idx >= len(seq) {
		idx = len(seq) - 1
	}
	return seq[idx], nil
}

func (r *rotatingDNSRouter) LookupReverseMapping(netip.Addr) (string, bool) { return "", false }

func TestLoadBalancePreMatchLocalMatchesSameMemberInL4(t *testing.T) {
	epA := newTestLocalFlowEndpoint("ep-a", "172.16.3.2/24")
	epB := newTestLocalFlowEndpoint("ep-b", "172.16.3.3/24")
	epA.allowLocalDial = true
	epB.allowLocalDial = true

	manager := &testL3OutboundManager{
		outbounds: map[string]adapter.Outbound{"ep-a": epA, "ep-b": epB},
	}
	history := urltest.NewHistoryStorage()
	history.StoreURLTestHistory("ep-a", &adapter.URLTestHistory{Delay: 10})
	history.StoreURLTestHistory("ep-b", &adapter.URLTestHistory{Delay: 20})

	ctx := service.ContextWith[adapter.OutboundManager](t.Context(), manager)
	ctx = service.ContextWithPtr(ctx, history)

	lbRaw, err := group.NewLoadBalance(ctx, nil, logger.NOP(), "lb", option.LoadBalanceOutboundOptions{
		GroupCommonOption: option.GroupCommonOption{Outbounds: []option.OutboundReference{{Tag: "ep-a"}, {Tag: "ep-b"}}},
		Strategy:          group.StrategyRoundRobin,
	})
	require.NoError(t, err)
	lb := lbRaw.(*group.LoadBalance)
	scope := adapter.NewScope(ctx, logger.NOP())
	require.NoError(t, lb.Start(adapter.StartStateStart, scope))
	t.Cleanup(func() { require.NoError(t, scope.Close()) })

	epC := newTestLocalFlowEndpoint("ep-c", "172.16.3.4/24")
	manager.outbounds["lb"] = lb
	manager.outbounds["ep-c"] = epC
	manager.defaultOutbound = lb
	history.StoreURLTestHistory("ep-c", &adapter.URLTestHistory{Delay: 30})

	// Build a two-member nested outer LoadBalance [lb, ep-c] to prove outer RR
	// also does NOT advance on non-ICMP PreMatchLocal.
	outerRaw, err := group.NewLoadBalance(ctx, nil, logger.NOP(), "outer-lb", option.LoadBalanceOutboundOptions{
		GroupCommonOption: option.GroupCommonOption{Outbounds: []option.OutboundReference{{Tag: "lb"}, {Tag: "ep-c"}}},
		Strategy:          group.StrategyRoundRobin,
	})
	require.NoError(t, err)
	outerLB := outerRaw.(*group.LoadBalance)
	require.NoError(t, outerLB.Start(adapter.StartStateStart, scope))

	dnsRouter := &rotatingDNSRouter{
		results: map[string][][]netip.Addr{
			"self-a.local": {{netip.MustParseAddr("172.16.3.2")}},
		},
	}
	fakeIPStore := &testFakeIPStore{
		mapping: map[netip.Addr]string{
			netip.MustParseAddr("198.18.0.10"): "self-a.local",
		},
	}
	router := &Router{
		ctx:          ctx,
		logger:       log.NewNOPFactory().NewLogger("router"),
		outbound:     &testL3OutboundManager{defaultOutbound: outerLB, outbounds: map[string]adapter.Outbound{"outer-lb": outerLB, "lb": lb, "ep-a": epA, "ep-b": epB, "ep-c": epC}},
		dns:          dnsRouter,
		dnsTransport: &testFakeIPDNSTransportManager{fakeIP: &testFakeIPTransport{store: fakeIPStore}},
		connection:   NewConnectionManager(ctx, logger.NOP()),
	}

	// Literal IP belonging to ep-a: PreMatch returns PreMatchLocal on ep-a WITHOUT consuming
	// either outerLB or inner lb RR, so L4 resolveOutbound picks ep-a (neither ep-b nor ep-c).
	meta := adapter.InboundContext{
		Inbound:     "tun-in",
		InboundType: C.TypeTun,
		Network:     N.NetworkTCP,
		Source:      M.ParseSocksaddr("172.18.0.1:40000"),
		Destination: M.ParseSocksaddr("172.16.3.2:8080"),
	}
	pre := router.PreMatch(meta, nil)
	require.Equal(t, adapter.PreMatchLocal, pre.Action)
	require.Same(t, epA, pre.Outbound)

	chain, err := resolveOutbound(outerLB, &meta)
	require.NoError(t, err)
	require.Same(t, epA, chain[len(chain)-1], "L4 must select the same round-robin member ep-a")

	// Advance outerLB/inner lb until [lb -> ep-a] is next again (ep-c, then ep-b, then ep-c).
	chainC1, err := resolveOutbound(outerLB, &meta)
	require.NoError(t, err)
	require.Same(t, epC, chainC1[len(chainC1)-1])
	chainB, err := resolveOutbound(outerLB, &meta)
	require.NoError(t, err)
	require.Same(t, epB, chainB[len(chainB)-1])
	chainC2, err := resolveOutbound(outerLB, &meta)
	require.NoError(t, err)
	require.Same(t, epC, chainC2[len(chainC2)-1])

	fakePre := router.PreMatch(adapter.InboundContext{
		Inbound:     "tun-in",
		InboundType: C.TypeTun,
		Network:     N.NetworkTCP,
		Source:      M.ParseSocksaddr("172.18.0.1:40001"),
		Destination: M.ParseSocksaddr("198.18.0.10:8080"),
	}, nil)
	require.Equal(t, adapter.PreMatchLocal, fakePre.Action)
	require.Same(t, epA, fakePre.Outbound)

	chainAfterFake, err := resolveOutbound(outerLB, &meta)
	require.NoError(t, err)
	require.Same(t, epA, chainAfterFake[len(chainAfterFake)-1], "FakeIP PreMatchLocal must not consume outer or inner RR slot")
	require.Zero(t, epB.remoteDials.Load())
	require.Zero(t, epC.remoteDials.Load())
}

type blockingDNSRouter struct {
	adapter.DNSRouter
	entered   chan string
	release   chan struct{}
	addresses []netip.Addr
}

func (r *blockingDNSRouter) Lookup(_ context.Context, domain string, _ adapter.DNSQueryOptions) ([]netip.Addr, error) {
	r.entered <- domain
	<-r.release
	return r.addresses, nil
}
func (r *blockingDNSRouter) LookupReverseMapping(netip.Addr) (string, bool) { return "", false }

func TestLoadBalanceConcurrentPeekDriftAndInterleavedLocalHandoff(t *testing.T) {
	// Start loopback TCP echo server for interleaved local handoff verification.
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	require.NoError(t, err)
	defer ln.Close()
	go func() {
		for {
			c, acceptErr := ln.Accept()
			if acceptErr != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_, _ = io.Copy(conn, conn)
			}(c)
		}
	}()
	tcpPort := uint16(ln.Addr().(*net.TCPAddr).Port)

	epA := newTestLocalFlowEndpoint("ep-a", "172.16.3.2/24")
	epB := newTestLocalFlowEndpoint("ep-b", "172.16.3.3/24")
	epA.allowLocalDial = true
	epB.allowLocalDial = true

	manager := &testL3OutboundManager{
		outbounds: map[string]adapter.Outbound{"ep-a": epA, "ep-b": epB},
	}
	history := urltest.NewHistoryStorage()
	history.StoreURLTestHistory("ep-a", &adapter.URLTestHistory{Delay: 10})
	history.StoreURLTestHistory("ep-b", &adapter.URLTestHistory{Delay: 20})
	ctx := service.ContextWith[adapter.OutboundManager](t.Context(), manager)
	ctx = service.ContextWithPtr(ctx, history)

	lbRaw, err := group.NewLoadBalance(ctx, nil, logger.NOP(), "lb", option.LoadBalanceOutboundOptions{
		GroupCommonOption: option.GroupCommonOption{Outbounds: []option.OutboundReference{{Tag: "ep-a"}, {Tag: "ep-b"}}},
		Strategy:          group.StrategyRoundRobin,
	})
	require.NoError(t, err)
	lb := lbRaw.(*group.LoadBalance)
	scope := adapter.NewScope(ctx, logger.NOP())
	require.NoError(t, lb.Start(adapter.StartStateStart, scope))
	t.Cleanup(func() { require.NoError(t, scope.Close()) })
	manager.outbounds["lb"] = lb
	manager.defaultOutbound = lb

	// Scene A: blocking DNS lookup on peeked ep-a while another request advances RR to ep-b.
	// Commit sees member drift (ep-b != ep-a) and falls back safely to PreMatchContinue
	// without advancing RR or forwarding ep-a's DNS answer through ep-b.
	dnsBlock := &blockingDNSRouter{
		entered:   make(chan string, 1),
		release:   make(chan struct{}),
		addresses: []netip.Addr{netip.MustParseAddr("203.0.113.50")},
	}
	fakeStore := &testFakeIPStore{
		mapping: map[netip.Addr]string{
			netip.MustParseAddr("198.18.0.70"): "drift.example",
		},
	}
	router := &Router{
		ctx:          ctx,
		logger:       log.NewNOPFactory().NewLogger("router"),
		outbound:     manager,
		dns:          dnsBlock,
		dnsTransport: &testFakeIPDNSTransportManager{fakeIP: &testFakeIPTransport{store: fakeStore}},
		connection:   NewConnectionManager(ctx, logger.NOP()),
	}

	preCh := make(chan adapter.PreMatchResult, 1)
	go func() {
		preCh <- router.PreMatch(adapter.InboundContext{
			Inbound:     "tun-in",
			InboundType: C.TypeTun,
			Network:     N.NetworkTCP,
			Source:      M.ParseSocksaddr("172.18.0.1:45000"),
			Destination: M.SocksaddrFrom(netip.MustParseAddr("198.18.0.70"), 443),
		}, nil)
	}()

	select {
	case <-dnsBlock.entered:
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for blocking DNS lookup")
	}

	// Concurrent request consumes ep-a so RR now points to ep-b.
	concurrentChain, err := resolveOutbound(lb, &adapter.InboundContext{Network: N.NetworkTCP})
	require.NoError(t, err)
	require.Same(t, epA, concurrentChain[len(concurrentChain)-1])

	// Release DNS lookup: commit must detect drift (ep-b != peeked ep-a) and return PreMatchContinue
	// without advancing RR past ep-b.
	close(dnsBlock.release)
	select {
	case res := <-preCh:
		require.Equal(t, adapter.PreMatchContinue, res.Action)
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for PreMatch result")
	}
	nextChain, err := resolveOutbound(lb, &adapter.InboundContext{Network: N.NetworkTCP})
	require.NoError(t, err)
	require.Same(t, epB, nextChain[len(nextChain)-1], "drift fallback must not consume ep-b's RR slot")

	// Scene B: RR now points to ep-a again. Two interleaved local IP requests BOTH pre-match
	// ep-a before either enters L4; both must reuse their handoff chain on ep-a with zero dials on ep-b.
	src1 := M.ParseSocksaddr("172.18.0.1:45101")
	src2 := M.ParseSocksaddr("172.18.0.1:45102")
	dest := M.SocksaddrFrom(netip.MustParseAddr("172.16.3.2"), tcpPort)

	pre1 := router.PreMatch(adapter.InboundContext{Inbound: "tun-in", InboundType: C.TypeTun, Network: N.NetworkTCP, Source: src1, Destination: dest}, nil)
	pre2 := router.PreMatch(adapter.InboundContext{Inbound: "tun-in", InboundType: C.TypeTun, Network: N.NetworkTCP, Source: src2, Destination: dest}, nil)
	require.Equal(t, adapter.PreMatchLocal, pre1.Action)
	require.Same(t, epA, pre1.Outbound)
	require.Equal(t, adapter.PreMatchLocal, pre2.Action)
	require.Same(t, epA, pre2.Outbound)

	for _, src := range []M.Socksaddr{src1, src2} {
		clientConn, serverConn := net.Pipe()
		done := make(chan error, 1)
		router.RouteConnectionEx(ctx, serverConn, adapter.InboundContext{
			Inbound:     "tun-in",
			InboundType: C.TypeTun,
			Source:      src,
			Destination: dest,
		}, func(err error) { done <- err })
		require.NoError(t, clientConn.SetDeadline(time.Now().Add(2*time.Second)))
		_, err = clientConn.Write([]byte("ok"))
		require.NoError(t, err)
		buf := make([]byte, 2)
		_, err = io.ReadFull(clientConn, buf)
		require.NoError(t, err)
		require.Equal(t, "ok", string(buf))
		_ = clientConn.Close()
		select {
		case <-done:
		case <-time.After(2 * time.Second):
			t.Fatal("timed out waiting for interleaved local connection close")
		}
	}
	require.Zero(t, epA.remoteDials.Load())
	require.Zero(t, epB.remoteDials.Load(), "second interleaved local request must NOT leak onto ep-b")
}

func TestPreMatchLocalHandoffConsistentWithRoundRobinDNSAndDualStack(t *testing.T) {
	// Start local loopback TCP echo server.
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	require.NoError(t, err)
	defer ln.Close()
	go func() {
		for {
			c, acceptErr := ln.Accept()
			if acceptErr != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_, _ = io.Copy(conn, conn)
			}(c)
		}
	}()
	tcpPort := uint16(ln.Addr().(*net.TCPAddr).Port)

	ep := newTestLocalFlowEndpoint("masque-out", "172.16.3.2/24")
	ep.allowLocalDial = true

	// Case 1: round_robin_cache returns [local, remote] on L3 lookup and [remote, local] on L4 lookup.
	// Case 2: dual-stack returns [remote_v6, local_v4] for IPv4 FakeIP.
	dnsRouter := &rotatingDNSRouter{
		results: map[string][][]netip.Addr{
			"rr.local": {
				{netip.MustParseAddr("172.16.3.2"), netip.MustParseAddr("203.0.113.9")},
				{netip.MustParseAddr("203.0.113.9"), netip.MustParseAddr("172.16.3.2")},
			},
			"dual.local": {
				{netip.MustParseAddr("2001:db8::9"), netip.MustParseAddr("172.16.3.2")},
			},
		},
	}
	fakeIPStore := &testFakeIPStore{
		mapping: map[netip.Addr]string{
			netip.MustParseAddr("198.18.0.20"): "rr.local",
			netip.MustParseAddr("198.18.0.21"): "dual.local",
		},
	}

	router := &Router{
		ctx:          t.Context(),
		logger:       log.NewNOPFactory().NewLogger("router"),
		outbound:     &testL3OutboundManager{defaultOutbound: ep, outbounds: map[string]adapter.Outbound{ep.Tag(): ep}},
		dns:          dnsRouter,
		dnsTransport: &testFakeIPDNSTransportManager{fakeIP: &testFakeIPTransport{store: fakeIPStore}},
		connection:   NewConnectionManager(t.Context(), logger.NOP()),
	}

	for _, tc := range []struct {
		name   string
		fakeIP string
		src    string
	}{
		{"round_robin_cache", "198.18.0.20", "172.18.0.1:41000"},
		{"dual_stack_v6_first", "198.18.0.21", "172.18.0.1:41001"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dest := M.SocksaddrFrom(netip.MustParseAddr(tc.fakeIP), tcpPort)
			src := M.ParseSocksaddr(tc.src)

			pre := router.PreMatch(adapter.InboundContext{
				Inbound:     "tun-in",
				InboundType: C.TypeTun,
				Network:     N.NetworkTCP,
				Source:      src,
				Destination: dest,
			}, nil)
			require.Equal(t, adapter.PreMatchLocal, pre.Action)
			require.Same(t, ep, pre.Outbound)

			clientConn, serverConn := net.Pipe()
			defer clientConn.Close()
			done := make(chan error, 1)
			router.RouteConnectionEx(t.Context(), serverConn, adapter.InboundContext{
				Inbound:     "tun-in",
				InboundType: C.TypeTun,
				Source:      src,
				Destination: dest,
			}, func(err error) {
				done <- err
			})

			require.NoError(t, clientConn.SetDeadline(time.Now().Add(2*time.Second)))
			_, err := clientConn.Write([]byte("handoff"))
			require.NoError(t, err)
			reply := make([]byte, 7)
			_, err = io.ReadFull(clientConn, reply)
			require.NoError(t, err)
			require.Equal(t, "handoff", string(reply))
			_ = clientConn.Close()
			select {
			case <-done:
			case <-time.After(2 * time.Second):
				t.Fatal("timed out waiting for connection close")
			}
			require.Zero(t, ep.remoteDials.Load(), "handoff must dial local address directly without hitting remote")
		})
	}
}

func TestPreMatchOverrideAddressClearsStaleResolvedAddresses(t *testing.T) {
	ep := newTestLocalFlowEndpoint("masque-out", "172.16.3.2/24")
	dnsRouter := &rotatingDNSRouter{
		results: map[string][][]netip.Addr{
			"remote.example": {{netip.MustParseAddr("203.0.113.1")}},
			"self.example":   {{netip.MustParseAddr("172.16.3.2")}},
		},
	}
	fakeIPStore := &testFakeIPStore{
		mapping: map[netip.Addr]string{
			netip.MustParseAddr("198.18.0.30"): "remote.example",
			netip.MustParseAddr("198.18.0.31"): "self.example",
		},
	}

	resolveRule := &testL3Rule{action: &R.RuleActionResolve{}}
	overrideToSelf := &testL3Rule{
		action: &R.RuleActionRoute{
			Outbound: ep.Tag(),
			RuleActionRouteOptions: R.RuleActionRouteOptions{
				OverrideAddress: M.Socksaddr{Fqdn: "self.example"},
			},
		},
	}
	router := &Router{
		ctx:          t.Context(),
		logger:       log.NewNOPFactory().NewLogger("router"),
		outbound:     &testL3OutboundManager{defaultOutbound: ep, outbounds: map[string]adapter.Outbound{ep.Tag(): ep}},
		dns:          dnsRouter,
		dnsTransport: &testFakeIPDNSTransportManager{fakeIP: &testFakeIPTransport{store: fakeIPStore}},
		rules:        []adapter.Rule{resolveRule, overrideToSelf},
	}

	// remote.example resolved to 203.0.113.1, then overridden to self.example (172.16.3.2) -> must be PreMatchLocal.
	preToSelf := router.PreMatch(adapter.InboundContext{
		Inbound:     "tun-in",
		InboundType: C.TypeTun,
		Network:     N.NetworkICMP,
		Source:      M.ParseSocksaddr("172.18.0.1:0"),
		Destination: M.ParseSocksaddr("198.18.0.30:0"),
	}, nil)
	require.Equal(t, adapter.PreMatchLocal, preToSelf.Action)

	// Reverse: self.example resolved to 172.16.3.2, then overridden to remote.example -> must be PreMatchFlow.
	overrideToRemote := &testL3Rule{
		action: &R.RuleActionRoute{
			Outbound: ep.Tag(),
			RuleActionRouteOptions: R.RuleActionRouteOptions{
				OverrideAddress: M.Socksaddr{Fqdn: "remote.example"},
			},
		},
	}
	router.rules = []adapter.Rule{resolveRule, overrideToRemote}
	preToRemote := router.PreMatch(adapter.InboundContext{
		Inbound:     "tun-in",
		InboundType: C.TypeTun,
		Network:     N.NetworkICMP,
		Source:      M.ParseSocksaddr("172.18.0.1:0"),
		Destination: M.ParseSocksaddr("198.18.0.31:0"),
	}, nil)
	require.Equal(t, adapter.PreMatchFlow, preToRemote.Action)
	require.Equal(t, netip.MustParseAddr("203.0.113.1"), preToRemote.Destination.Addr())
}

type channelPacketConn struct {
	incoming chan testPacket
	outgoing chan testPacket
	closed   chan struct{}
	once     sync.Once
}

type testPacket struct {
	data []byte
	dest M.Socksaddr
}

func newChannelPacketConn() *channelPacketConn {
	return &channelPacketConn{
		incoming: make(chan testPacket, 16),
		outgoing: make(chan testPacket, 16),
		closed:   make(chan struct{}),
	}
}

func (c *channelPacketConn) ReadPacket(buffer *buf.Buffer) (M.Socksaddr, error) {
	select {
	case pkt := <-c.incoming:
		_, err := buffer.Write(pkt.data)
		return pkt.dest, err
	case <-c.closed:
		return M.Socksaddr{}, net.ErrClosed
	}
}

func (c *channelPacketConn) WritePacket(buffer *buf.Buffer, destination M.Socksaddr) error {
	data := append([]byte(nil), buffer.Bytes()...)
	buffer.Release()
	select {
	case c.outgoing <- testPacket{data: data, dest: destination}:
		return nil
	case <-c.closed:
		return net.ErrClosed
	}
}

func (c *channelPacketConn) Close() error {
	c.once.Do(func() { close(c.closed) })
	return nil
}

func (c *channelPacketConn) LocalAddr() net.Addr              { return &net.UDPAddr{} }
func (c *channelPacketConn) SetDeadline(time.Time) error      { return nil }
func (c *channelPacketConn) SetReadDeadline(time.Time) error  { return nil }
func (c *channelPacketConn) SetWriteDeadline(time.Time) error { return nil }

func TestFakeIPOverridePortLocalEndpointUDP(t *testing.T) {
	// Start local loopback UDP echo server on overridePort.
	udpServer, err := net.ListenPacket("udp4", "127.0.0.1:0")
	require.NoError(t, err)
	defer udpServer.Close()
	go func() {
		packet := make([]byte, 128)
		for {
			n, peer, readErr := udpServer.ReadFrom(packet)
			if readErr != nil {
				return
			}
			_, _ = udpServer.WriteTo(packet[:n], peer)
		}
	}()
	overridePort := uint16(udpServer.LocalAddr().(*net.UDPAddr).Port)
	origPort := overridePort + 1
	if origPort == 0 {
		origPort = 5000
	}

	for _, udpConnect := range []bool{false, true} {
		name := "listen_packet"
		if udpConnect {
			name = "udp_connect"
		}
		t.Run(name, func(t *testing.T) {
			ep := newTestLocalFlowEndpoint("masque-out", "172.16.3.2/24")
			ep.allowLocalDial = true
			dnsRouter := &rotatingDNSRouter{
				results: map[string][][]netip.Addr{
					"self-udp.local": {{netip.MustParseAddr("172.16.3.2")}},
				},
			}
			fakeIPAddr := netip.MustParseAddr("198.18.0.40")
			fakeIPStore := &testFakeIPStore{
				mapping: map[netip.Addr]string{fakeIPAddr: "self-udp.local"},
			}
			routeRule := &testL3Rule{
				action: &R.RuleActionRoute{
					Outbound: ep.Tag(),
					RuleActionRouteOptions: R.RuleActionRouteOptions{
						OverridePort: overridePort,
						UDPConnect:   udpConnect,
					},
				},
			}
			router := &Router{
				ctx:          t.Context(),
				logger:       log.NewNOPFactory().NewLogger("router"),
				outbound:     &testL3OutboundManager{defaultOutbound: ep, outbounds: map[string]adapter.Outbound{ep.Tag(): ep}},
				dns:          dnsRouter,
				dnsTransport: &testFakeIPDNSTransportManager{fakeIP: &testFakeIPTransport{store: fakeIPStore}},
				connection:   NewConnectionManager(t.Context(), logger.NOP()),
				rules:        []adapter.Rule{routeRule},
			}

			origDest := M.SocksaddrFrom(fakeIPAddr, origPort)
			src := M.ParseSocksaddr("172.18.0.1:42000")
			pre := router.PreMatch(adapter.InboundContext{
				Inbound:     "tun-in",
				InboundType: C.TypeTun,
				Network:     N.NetworkUDP,
				Source:      src,
				Destination: origDest,
			}, nil)
			require.Equal(t, adapter.PreMatchLocal, pre.Action)

			clientConn := newChannelPacketConn()
			defer clientConn.Close()
			clientConn.incoming <- testPacket{data: []byte("override-udp"), dest: origDest}

			closed := make(chan struct{})
			router.RoutePacketConnectionEx(t.Context(), clientConn, adapter.InboundContext{
				Inbound:     "tun-in",
				InboundType: C.TypeTun,
				Source:      src,
				Destination: origDest,
			}, func(error) {
				close(closed)
			})

			select {
			case reply := <-clientConn.outgoing:
				require.Equal(t, "override-udp", string(reply.data))
				require.Equal(t, origDest.AddrPort(), reply.dest.AddrPort(), "reply must restore original FakeIP and original port")
			case <-time.After(2 * time.Second):
				t.Fatal("timed out waiting for FakeIP + override_port UDP reply")
			}
			_ = clientConn.Close()
			select {
			case <-closed:
			case <-time.After(2 * time.Second):
				t.Fatal("timed out waiting for UDP packet connection close")
			}
			require.Zero(t, ep.remoteDials.Load())
			require.Zero(t, ep.remoteListens.Load())
		})
	}
}

func TestPreMatchLocalHandoffRepeatedPreMatchExplicitResolveAndBoundedEviction(t *testing.T) {
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	require.NoError(t, err)
	defer ln.Close()
	go func() {
		for {
			c, acceptErr := ln.Accept()
			if acceptErr != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_, _ = io.Copy(conn, conn)
			}(c)
		}
	}()
	tcpPort := uint16(ln.Addr().(*net.TCPAddr).Port)

	ep := newTestLocalFlowEndpoint("masque-out", "172.16.3.2/24")
	ep.allowLocalDial = true

	// DNS returns [local, remote] on first query and [remote, local] on any subsequent query.
	dnsRouter := &rotatingDNSRouter{
		results: map[string][][]netip.Addr{
			"nfq.local": {
				{netip.MustParseAddr("172.16.3.2"), netip.MustParseAddr("203.0.113.9")},
				{netip.MustParseAddr("203.0.113.9"), netip.MustParseAddr("172.16.3.2")},
			},
		},
	}
	fakeStore := &testFakeIPStore{
		mapping: map[netip.Addr]string{netip.MustParseAddr("198.18.0.80"): "nfq.local"},
	}
	resolveRule := &testL3Rule{action: &R.RuleActionResolve{}}
	routeRule := &testL3Rule{action: &R.RuleActionRoute{Outbound: ep.Tag()}}
	router := &Router{
		ctx:          t.Context(),
		logger:       log.NewNOPFactory().NewLogger("router"),
		outbound:     &testL3OutboundManager{defaultOutbound: ep, outbounds: map[string]adapter.Outbound{ep.Tag(): ep}},
		dns:          dnsRouter,
		dnsTransport: &testFakeIPDNSTransportManager{fakeIP: &testFakeIPTransport{store: fakeStore}},
		connection:   NewConnectionManager(t.Context(), logger.NOP()),
		rules:        []adapter.Rule{resolveRule, routeRule},
	}

	src := M.ParseSocksaddr("172.18.0.1:46000")
	dest := M.SocksaddrFrom(netip.MustParseAddr("198.18.0.80"), tcpPort)

	// 1st PreMatch (e.g. Linux NFQUEUE JudgeFlow): resolves DNS once, returns PreMatchLocal.
	pre1 := router.PreMatch(adapter.InboundContext{Inbound: "tun-in", InboundType: C.TypeTun, Network: N.NetworkTCP, Source: src, Destination: dest}, nil)
	require.Equal(t, adapter.PreMatchLocal, pre1.Action)
	require.Equal(t, 1, dnsRouter.calls["nfq.local"])

	// 2nd PreMatch (e.g. TUN ForwardStage JudgeFlow): reuses handoff & resolve record without a 2nd DNS query.
	pre2 := router.PreMatch(adapter.InboundContext{Inbound: "tun-in", InboundType: C.TypeTun, Network: N.NetworkTCP, Source: src, Destination: dest}, nil)
	require.Equal(t, adapter.PreMatchLocal, pre2.Action)
	require.Equal(t, 1, dnsRouter.calls["nfq.local"], "second PreMatch must reuse cached resolve/handoff")

	// L4 RouteConnectionEx with explicit resolve rule also reuses L3 resolve record & handoff (still 1 DNS query total!).
	clientConn, serverConn := net.Pipe()
	done := make(chan error, 1)
	router.RouteConnectionEx(t.Context(), serverConn, adapter.InboundContext{
		Inbound:     "tun-in",
		InboundType: C.TypeTun,
		Source:      src,
		Destination: dest,
	}, func(err error) { done <- err })
	require.NoError(t, clientConn.SetDeadline(time.Now().Add(2*time.Second)))
	_, err = clientConn.Write([]byte("nfq"))
	require.NoError(t, err)
	reply := make([]byte, 3)
	_, err = io.ReadFull(clientConn, reply)
	require.NoError(t, err)
	require.Equal(t, "nfq", string(reply))
	_ = clientConn.Close()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for close")
	}
	require.Equal(t, 1, dnsRouter.calls["nfq.local"], "L4 explicit resolve rule must reuse L3 resolved addresses")
	require.Zero(t, ep.remoteDials.Load())

	// Bounded FIFO eviction: filling beyond preMatchLocalHandoffMaxEntries evicts only the oldest
	// entries and preserves newer/middle/refreshed valid entries (never clears the whole table).
	var cache preMatchLocalHandoffCache
	for i := range preMatchLocalHandoffMaxEntries {
		key := newPreMatchLocalHandoffKey("tun-in", "", N.NetworkTCP, M.SocksaddrFrom(netip.MustParseAddr("172.18.0.1"), uint16(1000+i)), dest, 0)
		cache.record(key, preMatchLocalHandoffEntry{selectedOutboundTag: "ep", address: netip.MustParseAddr("172.16.3.2")})
	}
	// Refresh entry #0 (moving it to the back) before pushing 10 more entries.
	refreshedKey := newPreMatchLocalHandoffKey("tun-in", "", N.NetworkTCP, M.SocksaddrFrom(netip.MustParseAddr("172.18.0.1"), 1000), dest, 0)
	cache.record(refreshedKey, preMatchLocalHandoffEntry{selectedOutboundTag: "ep", address: netip.MustParseAddr("172.16.3.2")})
	for i := range 10 {
		key := newPreMatchLocalHandoffKey("tun-in", "", N.NetworkTCP, M.SocksaddrFrom(netip.MustParseAddr("172.18.0.1"), uint16(1000+preMatchLocalHandoffMaxEntries+i)), dest, 0)
		cache.record(key, preMatchLocalHandoffEntry{selectedOutboundTag: "ep", address: netip.MustParseAddr("172.16.3.2")})
	}
	require.Equal(t, preMatchLocalHandoffMaxEntries, len(cache.entries))
	evictedKey := newPreMatchLocalHandoffKey("tun-in", "", N.NetworkTCP, M.SocksaddrFrom(netip.MustParseAddr("172.18.0.1"), 1001), dest, 0)
	kept11Key := newPreMatchLocalHandoffKey("tun-in", "", N.NetworkTCP, M.SocksaddrFrom(netip.MustParseAddr("172.18.0.1"), 1011), dest, 0)
	middleKey := newPreMatchLocalHandoffKey("tun-in", "", N.NetworkTCP, M.SocksaddrFrom(netip.MustParseAddr("172.18.0.1"), 3000), dest, 0)
	newestKey := newPreMatchLocalHandoffKey("tun-in", "", N.NetworkTCP, M.SocksaddrFrom(netip.MustParseAddr("172.18.0.1"), uint16(1000+preMatchLocalHandoffMaxEntries+9)), dest, 0)
	_, hasEvicted := cache.peek(evictedKey)
	require.False(t, hasEvicted, "oldest unrefreshed entry must be evicted")
	_, hasRefreshed := cache.peek(refreshedKey)
	require.True(t, hasRefreshed, "refreshed entry must survive FIFO eviction")
	_, has11 := cache.peek(kept11Key)
	require.True(t, has11, "11th entry must survive when only 10 entries overflowed")
	_, hasMiddle := cache.peek(middleKey)
	require.True(t, hasMiddle, "middle entry must survive FIFO eviction")
	_, hasNewest := cache.peek(newestKey)
	require.True(t, hasNewest, "newest valid entry must be preserved")
}

func TestStaleHandoffWithExplicitResolveDoesNotLeakToRemote(t *testing.T) {
	ep := newTestLocalFlowEndpoint("masque-out", "172.16.3.2/24")
	ep.allowLocalDial = true
	dnsRouter := &rotatingDNSRouter{
		results: map[string][][]netip.Addr{
			"dyn.local": {
				{netip.MustParseAddr("172.16.3.2")}, // L3 resolves old local IP
				{netip.MustParseAddr("172.16.3.9")}, // L4 fresh resolve returns new local IP
			},
		},
	}
	fakeStore := &testFakeIPStore{
		mapping: map[netip.Addr]string{netip.MustParseAddr("198.18.0.85"): "dyn.local"},
	}
	resolveRule := &testL3Rule{action: &R.RuleActionResolve{}}
	routeRule := &testL3Rule{action: &R.RuleActionRoute{Outbound: ep.Tag()}}
	router := &Router{
		ctx:          t.Context(),
		logger:       log.NewNOPFactory().NewLogger("router"),
		outbound:     &testL3OutboundManager{defaultOutbound: ep, outbounds: map[string]adapter.Outbound{ep.Tag(): ep}},
		dns:          dnsRouter,
		dnsTransport: &testFakeIPDNSTransportManager{fakeIP: &testFakeIPTransport{store: fakeStore}},
		connection:   NewConnectionManager(t.Context(), logger.NOP()),
		rules:        []adapter.Rule{resolveRule, routeRule},
	}

	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	require.NoError(t, err)
	defer ln.Close()
	go func() {
		c, acceptErr := ln.Accept()
		if acceptErr != nil {
			return
		}
		defer c.Close()
		_, _ = io.Copy(c, c)
	}()
	tcpPort := uint16(ln.Addr().(*net.TCPAddr).Port)

	src := M.ParseSocksaddr("172.18.0.1:46500")
	dest := M.SocksaddrFrom(netip.MustParseAddr("198.18.0.85"), tcpPort)

	pre := router.PreMatch(adapter.InboundContext{Inbound: "tun-in", InboundType: C.TypeTun, Network: N.NetworkTCP, Source: src, Destination: dest}, nil)
	require.Equal(t, adapter.PreMatchLocal, pre.Action)

	// Reassign endpoint address from 172.16.3.2 -> 172.16.3.9 (gen 2) BEFORE L4 runs.
	ep.localAddresses = endpoint.BuildLocalAddressesWithGeneration([]netip.Prefix{netip.MustParsePrefix("172.16.3.9/24")}, false, 2)

	// L4 must evict the stale handoff, re-resolve fresh DNS -> 172.16.3.9 (local),
	// and NEVER dial the old 172.16.3.2 over the VPN tunnel.
	clientConn, serverConn := net.Pipe()
	done := make(chan error, 1)
	router.RouteConnectionEx(t.Context(), serverConn, adapter.InboundContext{
		Inbound:     "tun-in",
		InboundType: C.TypeTun,
		Source:      src,
		Destination: dest,
	}, func(err error) { done <- err })
	require.NoError(t, clientConn.SetDeadline(time.Now().Add(2*time.Second)))
	_, err = clientConn.Write([]byte("fresh"))
	require.NoError(t, err)
	reply := make([]byte, 5)
	_, err = io.ReadFull(clientConn, reply)
	require.NoError(t, err)
	require.Equal(t, "fresh", string(reply))
	_ = clientConn.Close()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for close")
	}
	require.Equal(t, 2, dnsRouter.calls["dyn.local"], "stale handoff must trigger fresh DNS lookup in L4")
	require.Zero(t, ep.remoteDials.Load(), "old local IP must never leak into remote VPN dial")
}

func TestStaleIPLiteralPreMatchLocalHandoffFailsClosedWithoutTunnelLeak(t *testing.T) {
	t.Run("tcp_reassigned_ip_fails_closed", func(t *testing.T) {
		ep := newTestLocalFlowEndpoint("masque-out", "172.16.3.2/24")
		ep.allowLocalDial = true
		router := &Router{
			ctx:          t.Context(),
			logger:       log.NewNOPFactory().NewLogger("router"),
			outbound:     &testL3OutboundManager{defaultOutbound: ep, outbounds: map[string]adapter.Outbound{ep.Tag(): ep}},
			dns:          &testL3DNSRouter{},
			dnsTransport: &testL3DNSTransportManager{},
			connection:   NewConnectionManager(t.Context(), logger.NOP()),
		}

		src := M.ParseSocksaddr("172.18.0.1:47100")
		dest := M.ParseSocksaddr("172.16.3.2:8080")

		pre := router.PreMatch(adapter.InboundContext{
			Inbound:     "tun-in",
			InboundType: C.TypeTun,
			Network:     N.NetworkTCP,
			Source:      src,
			Destination: dest,
		}, nil)
		require.Equal(t, adapter.PreMatchLocal, pre.Action)

		// Withdraw / reassign local address before L4 runs (simulating address reallocation to another peer).
		ep.localAddresses = endpoint.BuildLocalAddressesWithGeneration([]netip.Prefix{netip.MustParsePrefix("172.16.3.9/24")}, false, 2)

		_, serverConn := net.Pipe()
		done := make(chan error, 1)
		router.RouteConnectionEx(t.Context(), serverConn, adapter.InboundContext{
			Inbound:     "tun-in",
			InboundType: C.TypeTun,
			Source:      src,
			Destination: dest,
		}, func(err error) { done <- err })

		select {
		case err := <-done:
			require.Error(t, err)
			require.True(t, adapter.IsLocalServiceError(err), "stale IP-literal handoff must return LocalServiceError, got %v", err)
		case <-time.After(2 * time.Second):
			t.Fatal("timed out waiting for stale IP-literal TCP close")
		}
		require.Zero(t, ep.remoteDials.Load(), "stale IP-literal handoff must never fall back to remote VPN tunnel")
	})

	t.Run("udp_reassigned_ip_fails_closed", func(t *testing.T) {
		ep := newTestLocalFlowEndpoint("masque-out", "172.16.3.2/24")
		ep.allowLocalDial = true
		router := &Router{
			ctx:          t.Context(),
			logger:       log.NewNOPFactory().NewLogger("router"),
			outbound:     &testL3OutboundManager{defaultOutbound: ep, outbounds: map[string]adapter.Outbound{ep.Tag(): ep}},
			dns:          &testL3DNSRouter{},
			dnsTransport: &testL3DNSTransportManager{},
			connection:   NewConnectionManager(t.Context(), logger.NOP()),
		}

		src := M.ParseSocksaddr("172.18.0.1:47101")
		dest := M.ParseSocksaddr("172.16.3.2:5353")

		pre := router.PreMatch(adapter.InboundContext{
			Inbound:     "tun-in",
			InboundType: C.TypeTun,
			Network:     N.NetworkUDP,
			Source:      src,
			Destination: dest,
		}, nil)
		require.Equal(t, adapter.PreMatchLocal, pre.Action)

		// Withdraw local address before L4 runs.
		ep.localAddresses = adapter.EndpointLocalAddresses{}

		done := make(chan error, 1)
		router.RoutePacketConnectionEx(t.Context(), &testBatchWaiterPacketConn{}, adapter.InboundContext{
			Inbound:     "tun-in",
			InboundType: C.TypeTun,
			Source:      src,
			Destination: dest,
		}, func(err error) { done <- err })

		select {
		case err := <-done:
			require.Error(t, err)
			require.True(t, adapter.IsLocalServiceError(err), "stale IP-literal UDP handoff must return LocalServiceError, got %v", err)
		case <-time.After(2 * time.Second):
			t.Fatal("timed out waiting for stale IP-literal UDP close")
		}
		require.Zero(t, ep.remoteDials.Load(), "stale IP-literal UDP handoff must never fall back to remote VPN tunnel")
		require.Zero(t, ep.remoteListens.Load(), "stale IP-literal UDP handoff must never fall back to remote UDP listen")
	})

	t.Run("repeated_l3_prematch_tcp_udp_icmp_fail_closed_after_withdrawal", func(t *testing.T) {
		for _, tc := range []struct {
			name     string
			network  string
			port     uint16
			expected adapter.PreMatchAction
		}{
			{name: "tcp", network: N.NetworkTCP, port: 8080, expected: adapter.PreMatchReject},
			{name: "udp", network: N.NetworkUDP, port: 5353, expected: adapter.PreMatchReject},
			{name: "icmp", network: N.NetworkICMP, port: 0, expected: adapter.PreMatchDrop},
		} {
			t.Run(tc.name, func(t *testing.T) {
				ep := newTestLocalFlowEndpoint("masque-out", "172.16.3.2/24")
				ep.allowLocalDial = true
				router := &Router{
					ctx:          t.Context(),
					logger:       log.NewNOPFactory().NewLogger("router"),
					outbound:     &testL3OutboundManager{defaultOutbound: ep, outbounds: map[string]adapter.Outbound{ep.Tag(): ep}},
					dns:          &testL3DNSRouter{},
					dnsTransport: &testL3DNSTransportManager{},
					connection:   NewConnectionManager(t.Context(), logger.NOP()),
				}

				src := M.ParseSocksaddr("172.18.0.1:47200")
				dest := M.Socksaddr{Addr: netip.MustParseAddr("172.16.3.2"), Port: tc.port}
				if tc.network == N.NetworkICMP {
					src = M.Socksaddr{Addr: netip.MustParseAddr("172.18.0.1")}
				}

				first := router.PreMatch(adapter.InboundContext{
					Inbound:     "tun-in",
					InboundType: C.TypeTun,
					Network:     tc.network,
					Source:      src,
					Destination: dest,
					ICMPEchoID:  42,
				}, nil)
				require.Equal(t, adapter.PreMatchLocal, first.Action)

				// Simulate MASQUE/SSTP address withdrawal/reassignment between NFQUEUE and TUN ForwardDispatcher.
				ep.localAddresses = endpoint.BuildLocalAddressesWithGeneration([]netip.Prefix{netip.MustParsePrefix("172.16.3.9/24")}, false, 2)

				second := router.PreMatch(adapter.InboundContext{
					Inbound:     "tun-in",
					InboundType: C.TypeTun,
					Network:     tc.network,
					Source:      src,
					Destination: dest,
					ICMPEchoID:  42,
				}, nil)
				require.Equal(t, tc.expected, second.Action, "repeated L3 PreMatch after local IP withdrawal must fail closed")
			})
		}
	})

	t.Run("explicit_resolve_then_override_address_to_local_ip_fails_closed", func(t *testing.T) {
		ep := newTestLocalFlowEndpoint("masque-out", "172.16.3.2/24")
		ep.allowLocalDial = true
		dnsRouter := &rotatingDNSRouter{
			results: map[string][][]netip.Addr{
				"app.example": {{netip.MustParseAddr("203.0.113.10")}},
			},
		}
		fakeIPStore := &testFakeIPStore{
			mapping: map[netip.Addr]string{
				netip.MustParseAddr("198.18.0.55"): "app.example",
			},
		}
		resolveRule := &testL3Rule{action: &R.RuleActionResolve{}}
		overrideToLocalIP := &testL3Rule{
			action: &R.RuleActionRoute{
				Outbound: ep.Tag(),
				RuleActionRouteOptions: R.RuleActionRouteOptions{
					OverrideAddress: M.Socksaddr{Addr: netip.MustParseAddr("172.16.3.2")},
				},
			},
		}
		router := &Router{
			ctx:          t.Context(),
			logger:       log.NewNOPFactory().NewLogger("router"),
			outbound:     &testL3OutboundManager{defaultOutbound: ep, outbounds: map[string]adapter.Outbound{ep.Tag(): ep}},
			dns:          dnsRouter,
			dnsTransport: &testFakeIPDNSTransportManager{fakeIP: &testFakeIPTransport{store: fakeIPStore}},
			rules:        []adapter.Rule{resolveRule, overrideToLocalIP},
			connection:   NewConnectionManager(t.Context(), logger.NOP()),
		}

		src := M.ParseSocksaddr("172.18.0.1:47300")
		fakeDest := M.ParseSocksaddr("198.18.0.55:8080")
		first := router.PreMatch(adapter.InboundContext{
			Inbound:     "tun-in",
			InboundType: C.TypeTun,
			Network:     N.NetworkTCP,
			Source:      src,
			Destination: fakeDest,
		}, nil)
		require.Equal(t, adapter.PreMatchLocal, first.Action)

		// Withdraw local IP while resolveRecords is non-empty and final target is an IP literal.
		ep.localAddresses = adapter.EndpointLocalAddresses{}

		// Repeated L3 PreMatch must fail closed instead of evicting the handoff in peekValidResolveRecords.
		second := router.PreMatch(adapter.InboundContext{
			Inbound:     "tun-in",
			InboundType: C.TypeTun,
			Network:     N.NetworkTCP,
			Source:      src,
			Destination: fakeDest,
		}, nil)
		require.Equal(t, adapter.PreMatchReject, second.Action)

		// Subsequent L4 handoff must also fail closed with LocalServiceError and never dial remote.
		_, serverConn := net.Pipe()
		done := make(chan error, 1)
		router.RouteConnectionEx(t.Context(), serverConn, adapter.InboundContext{
			Inbound:     "tun-in",
			InboundType: C.TypeTun,
			Source:      src,
			Destination: fakeDest,
		}, func(err error) { done <- err })
		select {
		case err := <-done:
			require.Error(t, err)
			require.True(t, adapter.IsLocalServiceError(err), "expected LocalServiceError, got %v", err)
		case <-time.After(2 * time.Second):
			t.Fatal("timed out waiting for explicit resolve + IP override stale close")
		}
		require.Zero(t, ep.remoteDials.Load())
	})

	t.Run("explicit_resolve_ip_cidr_override_to_local_ip_reuses_dns_snapshot", func(t *testing.T) {
		ep := newTestLocalFlowEndpoint("masque-out", "172.16.3.2/24")
		ep.allowLocalDial = true
		dnsRouter := &rotatingDNSRouter{
			results: map[string][][]netip.Addr{
				"app.example": {
					{netip.MustParseAddr("198.51.100.10")},
					{netip.MustParseAddr("203.0.113.99")},
				},
			},
		}
		fakeIPStore := &testFakeIPStore{
			mapping: map[netip.Addr]string{
				netip.MustParseAddr("198.18.0.56"): "app.example",
			},
		}
		resolveRule := &testL3Rule{action: &R.RuleActionResolve{}}
		cidrPrefix := badoption.Prefixable(netip.MustParsePrefix("198.51.100.0/24"))
		cidrOverrideRule, err := R.NewRule(t.Context(), log.NewNOPFactory().NewLogger("router"), option.Rule{
			Type: C.RuleTypeDefault,
			DefaultOptions: option.DefaultRule{
				RawDefaultRule: option.RawDefaultRule{
					IPCIDR: badoption.Listable[*badoption.Prefixable]{&cidrPrefix},
				},
				RuleAction: option.RuleAction{
					Action: C.RuleActionTypeRoute,
					RouteOptions: option.RouteActionOptions{
						Outbound: option.OutboundReference{Tag: ep.Tag()},
						RawRouteOptionsActionOptions: option.RawRouteOptionsActionOptions{
							OverrideAddress: "172.16.3.2",
						},
					},
				},
			},
		}, false)
		require.NoError(t, err)
		router := &Router{
			ctx:          t.Context(),
			logger:       log.NewNOPFactory().NewLogger("router"),
			outbound:     &testL3OutboundManager{defaultOutbound: ep, outbounds: map[string]adapter.Outbound{ep.Tag(): ep}},
			dns:          dnsRouter,
			dnsTransport: &testFakeIPDNSTransportManager{fakeIP: &testFakeIPTransport{store: fakeIPStore}},
			rules:        []adapter.Rule{resolveRule, cidrOverrideRule},
			connection:   NewConnectionManager(t.Context(), logger.NOP()),
		}

		src := M.ParseSocksaddr("172.18.0.1:47301")
		fakeDest := M.ParseSocksaddr("198.18.0.56:8080")

		first := router.PreMatch(adapter.InboundContext{
			Inbound:     "tun-in",
			InboundType: C.TypeTun,
			Network:     N.NetworkTCP,
			Source:      src,
			Destination: fakeDest,
		}, nil)
		require.Equal(t, adapter.PreMatchLocal, first.Action)

		// Second L3 PreMatch while endpoint still owns 172.16.3.2 must reuse the DNS snapshot
		// (so ip_cidr 198.51.100.0/24 still matches without querying rotating DNS answer #2).
		second := router.PreMatch(adapter.InboundContext{
			Inbound:     "tun-in",
			InboundType: C.TypeTun,
			Network:     N.NetworkTCP,
			Source:      src,
			Destination: fakeDest,
		}, nil)
		require.Equal(t, adapter.PreMatchLocal, second.Action)

		// Subsequent L4 handoff must also reuse the DNS snapshot and dial locally without remote leak.
		_, serverConn := net.Pipe()
		done := make(chan error, 1)
		router.RouteConnectionEx(t.Context(), serverConn, adapter.InboundContext{
			Inbound:     "tun-in",
			InboundType: C.TypeTun,
			Source:      src,
			Destination: fakeDest,
		}, func(err error) { done <- err })
		select {
		case <-done:
		case <-time.After(2 * time.Second):
			t.Fatal("timed out waiting for valid explicit resolve + IP override handoff")
		}
		require.Equal(t, 1, dnsRouter.calls["app.example"], "valid IP-override handoff must execute only 1 DNS lookup across 2x PreMatch + L4")
		require.Zero(t, ep.remoteDials.Load())
		require.Zero(t, ep.remoteListens.Load())
	})

	t.Run("selector_switch_still_routes_to_new_member", func(t *testing.T) {
		epA := newTestLocalFlowEndpoint("ep-a", "172.16.3.2/24")
		epB := newTestLocalFlowEndpoint("ep-b", "172.16.4.2/24")
		sel := &testOutboundGroup{Outbound: &testFlowOutbound{tag: "sel"}, now: epA.Tag(), selected: epA}
		router := &Router{
			ctx:          t.Context(),
			logger:       log.NewNOPFactory().NewLogger("router"),
			outbound:     &testL3OutboundManager{defaultOutbound: sel, outbounds: map[string]adapter.Outbound{"sel": sel, "ep-a": epA, "ep-b": epB}},
			dns:          &testL3DNSRouter{},
			dnsTransport: &testL3DNSTransportManager{},
			connection:   NewConnectionManager(t.Context(), logger.NOP()),
		}

		src := M.ParseSocksaddr("172.18.0.1:47102")
		dest := M.ParseSocksaddr("172.16.3.2:8080")
		pre := router.PreMatch(adapter.InboundContext{
			Inbound:     "tun-in",
			InboundType: C.TypeTun,
			Network:     N.NetworkTCP,
			Source:      src,
			Destination: dest,
		}, nil)
		require.Equal(t, adapter.PreMatchLocal, pre.Action)

		// Selector switches away from epA to epB and epA also loses its address -> L4 routes to epB normally.
		sel.now = epB.Tag()
		sel.selected = epB
		epA.localAddresses = adapter.EndpointLocalAddresses{}

		_, serverConn := net.Pipe()
		done := make(chan error, 1)
		router.RouteConnectionEx(t.Context(), serverConn, adapter.InboundContext{
			Inbound:     "tun-in",
			InboundType: C.TypeTun,
			Source:      src,
			Destination: dest,
		}, func(err error) { done <- err })
		select {
		case err := <-done:
			require.False(t, adapter.IsLocalServiceError(err), "selector switch must not fail as stale local handoff")
		case <-time.After(2 * time.Second):
			t.Fatal("timed out waiting for selector-switched close")
		}
		require.Equal(t, int32(1), epB.remoteDials.Load(), "selector-switched connection must route to epB")
		require.Zero(t, epA.remoteDials.Load())
	})
}

func TestICMPDriftDropsAndRepeatedICMPPreMatchReusesLocalVerdict(t *testing.T) {
	epA := newTestLocalFlowEndpoint("ep-a", "172.16.3.2/24")
	epB := newTestLocalFlowEndpoint("ep-b", "172.16.3.3/24")
	manager := &testL3OutboundManager{
		outbounds: map[string]adapter.Outbound{"ep-a": epA, "ep-b": epB},
	}
	history := urltest.NewHistoryStorage()
	history.StoreURLTestHistory("ep-a", &adapter.URLTestHistory{Delay: 10})
	history.StoreURLTestHistory("ep-b", &adapter.URLTestHistory{Delay: 20})
	ctx := service.ContextWith[adapter.OutboundManager](t.Context(), manager)
	ctx = service.ContextWithPtr(ctx, history)

	lbRaw, err := group.NewLoadBalance(ctx, nil, logger.NOP(), "lb", option.LoadBalanceOutboundOptions{
		GroupCommonOption: option.GroupCommonOption{Outbounds: []option.OutboundReference{{Tag: "ep-a"}, {Tag: "ep-b"}}},
		Strategy:          group.StrategyRoundRobin,
	})
	require.NoError(t, err)
	lb := lbRaw.(*group.LoadBalance)
	scope := adapter.NewScope(ctx, logger.NOP())
	require.NoError(t, lb.Start(adapter.StartStateStart, scope))
	t.Cleanup(func() { require.NoError(t, scope.Close()) })
	manager.outbounds["lb"] = lb
	manager.defaultOutbound = lb

	// 1. AutoRedirect repeated ICMP PreMatch (NFQUEUE -> TUN ForwardStage): both calls
	// return PreMatchLocal on ep-a without advancing onto ep-b.
	router := &Router{
		ctx:          ctx,
		logger:       log.NewNOPFactory().NewLogger("router"),
		outbound:     manager,
		dns:          &testL3DNSRouter{},
		dnsTransport: &testL3DNSTransportManager{},
	}
	icmpMeta := adapter.InboundContext{
		Inbound:     "tun-in",
		InboundType: C.TypeTun,
		Network:     N.NetworkICMP,
		Source:      M.ParseSocksaddr("172.18.0.1:0"),
		Destination: M.ParseSocksaddr("172.16.3.2:0"),
	}
	pre1 := router.PreMatch(icmpMeta, nil)
	require.Equal(t, adapter.PreMatchLocal, pre1.Action)
	require.Same(t, epA, pre1.Outbound)
	pre2 := router.PreMatch(icmpMeta, nil)
	require.Equal(t, adapter.PreMatchLocal, pre2.Action)
	require.Same(t, epA, pre2.Outbound)

	// 2. FakeIP ICMP member drift during blocking DNS must return PreMatchDrop (never PreMatchContinue).
	dnsBlock := &blockingDNSRouter{
		entered:   make(chan string, 1),
		release:   make(chan struct{}),
		addresses: []netip.Addr{netip.MustParseAddr("203.0.113.55")},
	}
	fakeStore := &testFakeIPStore{
		mapping: map[netip.Addr]string{netip.MustParseAddr("198.18.0.88"): "remote-icmp.example"},
	}
	router.dns = dnsBlock
	router.dnsTransport = &testFakeIPDNSTransportManager{fakeIP: &testFakeIPTransport{store: fakeStore}}

	resCh := make(chan adapter.PreMatchResult, 1)
	go func() {
		resCh <- router.PreMatch(adapter.InboundContext{
			Inbound:     "tun-in",
			InboundType: C.TypeTun,
			Network:     N.NetworkICMP,
			Source:      M.ParseSocksaddr("172.18.0.1:0"),
			Destination: M.ParseSocksaddr("198.18.0.88:0"),
		}, nil)
	}()
	select {
	case <-dnsBlock.entered:
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for ICMP DNS lookup")
	}
	// Advance RR so commit picks a different member than peeked leaf.
	_, err = resolveOutbound(lb, &adapter.InboundContext{Network: N.NetworkICMP})
	require.NoError(t, err)
	close(dnsBlock.release)
	select {
	case res := <-resCh:
		require.Equal(t, adapter.PreMatchDrop, res.Action, "ICMP member drift must drop instead of returning PreMatchContinue")
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for ICMP PreMatch result")
	}
}

func TestConnectedEndpointPacketConnDropsMismatchedDestination(t *testing.T) {
	c1, c2 := net.Pipe()
	defer c1.Close()
	defer c2.Close()

	remoteDest := M.ParseSocksaddr("172.16.3.1:53")
	localDest := M.ParseSocksaddr("172.16.3.2:53")
	wrapped := newConnectedEndpointPacketConn(bufio.NewUnbindPacketConn(c1), remoteDest)

	// Writing to localDest must be silently dropped without reaching c2.
	require.NoError(t, c1.SetWriteDeadline(time.Now().Add(200*time.Millisecond)))
	bDrop := buf.As([]byte("must-drop"))
	require.NoError(t, wrapped.WritePacket(bDrop, localDest))
	require.NoError(t, c1.SetWriteDeadline(time.Time{}))

	// Writing to remoteDest succeeds and delivers payload to c2.
	done := make(chan []byte, 1)
	go func() {
		readBuf := make([]byte, 32)
		_ = c2.SetReadDeadline(time.Now().Add(2 * time.Second))
		n, readErr := c2.Read(readBuf)
		if readErr == nil {
			done <- readBuf[:n]
		}
	}()
	bAllow := buf.As([]byte("remote-ok"))
	require.NoError(t, wrapped.WritePacket(bAllow, remoteDest))
	select {
	case got := <-done:
		require.Equal(t, "remote-ok", string(got))
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for allowed connected UDP payload")
	}
}

func TestOverrideAddressClearsRouteOnlyAndIPVersion(t *testing.T) {
	meta := &adapter.InboundContext{
		Destination:                   M.Socksaddr{Fqdn: "a.example", Port: 443},
		DestinationAddresses:          []netip.Addr{netip.MustParseAddr("2001:db8::2")},
		DialDestinationAddresses:      []netip.Addr{netip.MustParseAddr("2001:db8::1")},
		DestinationAddressesRouteOnly: true,
		IPVersion:                     6,
	}
	// Overriding to another domain clears resolved/dial addresses, route_only, and resets IPVersion to 0.
	applyRouteOptionsOverride(meta, &R.RuleActionRouteOptions{
		OverrideAddress: M.Socksaddr{Fqdn: "b.example"},
	})
	require.Nil(t, meta.DestinationAddresses)
	require.Nil(t, meta.DialDestinationAddresses)
	require.False(t, meta.DestinationAddressesRouteOnly)
	require.Zero(t, meta.IPVersion)
	require.Equal(t, "b.example", meta.Destination.Fqdn)

	// Overriding to an IPv4-mapped IPv6 address unmaps Destination.Addr to pure IPv4 and sets IPVersion=4.
	applyResolvedAddresses(meta, []netip.Addr{netip.MustParseAddr("2001:db8::3")}, true)
	applyRouteOptionsOverride(meta, &R.RuleActionRouteOptions{
		OverrideAddress: M.SocksaddrFrom(netip.MustParseAddr("::ffff:172.16.3.2"), 0),
	})
	require.Nil(t, meta.DestinationAddresses)
	require.Nil(t, meta.DialDestinationAddresses)
	require.False(t, meta.DestinationAddressesRouteOnly)
	require.Equal(t, uint8(4), meta.IPVersion)
	require.True(t, meta.Destination.Addr.Is4(), "mapped override address must be unmapped so IPVersion and Destination family agree")
}

func TestDomainOverridePortLocalEndpointUDP(t *testing.T) {
	udpServer, err := net.ListenPacket("udp4", "127.0.0.1:0")
	require.NoError(t, err)
	defer udpServer.Close()
	go func() {
		packet := make([]byte, 128)
		for {
			n, peer, readErr := udpServer.ReadFrom(packet)
			if readErr != nil {
				return
			}
			_, _ = udpServer.WriteTo(packet[:n], peer)
		}
	}()
	overridePort := uint16(udpServer.LocalAddr().(*net.UDPAddr).Port)
	origPort := overridePort + 1
	if origPort == 0 {
		origPort = 5000
	}

	for _, tc := range []struct {
		name             string
		udpConnect       bool
		disableUnmapping bool
		expectReply      M.Socksaddr
	}{
		{"listen_packet_unmap", false, false, M.Socksaddr{Fqdn: "plain-self.local", Port: origPort}},
		{"listen_packet_disable_unmap", false, true, M.SocksaddrFrom(netip.MustParseAddr("172.16.3.2"), origPort)},
		{"udp_connect_unmap", true, false, M.Socksaddr{Fqdn: "plain-self.local", Port: origPort}},
		{"udp_connect_disable_unmap", true, true, M.SocksaddrFrom(netip.MustParseAddr("172.16.3.2"), origPort)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ep := newTestLocalFlowEndpoint("masque-out", "172.16.3.2/24")
			ep.allowLocalDial = true
			dnsRouter := &rotatingDNSRouter{
				results: map[string][][]netip.Addr{
					"plain-self.local": {{netip.MustParseAddr("172.16.3.2")}},
				},
			}
			resolveRule := &testL3Rule{action: &R.RuleActionResolve{}}
			routeRule := &testL3Rule{
				action: &R.RuleActionRoute{
					Outbound: ep.Tag(),
					RuleActionRouteOptions: R.RuleActionRouteOptions{
						OverridePort:              overridePort,
						UDPConnect:                tc.udpConnect,
						UDPDisableDomainUnmapping: tc.disableUnmapping,
					},
				},
			}
			router := &Router{
				ctx:          t.Context(),
				logger:       log.NewNOPFactory().NewLogger("router"),
				outbound:     &testL3OutboundManager{defaultOutbound: ep, outbounds: map[string]adapter.Outbound{ep.Tag(): ep}},
				dns:          dnsRouter,
				dnsTransport: &testL3DNSTransportManager{},
				connection:   NewConnectionManager(t.Context(), logger.NOP()),
				rules:        []adapter.Rule{resolveRule, routeRule},
			}

			origDest := M.Socksaddr{Fqdn: "plain-self.local", Port: origPort}
			clientConn := newChannelPacketConn()
			defer clientConn.Close()
			clientConn.incoming <- testPacket{data: []byte("plain-override"), dest: origDest}

			closed := make(chan struct{})
			router.RoutePacketConnectionEx(t.Context(), clientConn, adapter.InboundContext{
				Inbound:     "socks-in",
				InboundType: C.TypeSOCKS,
				Source:      M.ParseSocksaddr("127.0.0.1:43000"),
				Destination: origDest,
			}, func(error) { close(closed) })

			select {
			case reply := <-clientConn.outgoing:
				require.Equal(t, "plain-override", string(reply.data))
				require.Equal(t, tc.expectReply, reply.dest, "non-FakeIP domain reply must match expected unmapping & port")
			case <-time.After(2 * time.Second):
				t.Fatal("timed out waiting for non-FakeIP domain + override_port UDP reply")
			}
			_ = clientConn.Close()
			select {
			case <-closed:
			case <-time.After(2 * time.Second):
				t.Fatal("timed out waiting for UDP packet connection close")
			}
			require.Zero(t, ep.remoteDials.Load())
			require.Zero(t, ep.remoteListens.Load())
		})
	}
}

func TestLocalServiceErrorPreservesURLTestHistoryAndFailureListener(t *testing.T) {
	ep := newTestLocalFlowEndpoint("ep-local", "172.16.3.2/24")
	ep.dialErr = adapter.WrapLocalServiceError(errors.New("local connection refused"))
	ep.listenErr = adapter.WrapLocalServiceError(errors.New("local listen refused"))

	history := urltest.NewHistoryStorage()
	history.StoreURLTestHistory(ep.Tag(), &adapter.URLTestHistory{Delay: 42})

	outManager := &testL3OutboundManager{
		outbounds: map[string]adapter.Outbound{ep.Tag(): ep},
	}
	ctx := service.ContextWith[adapter.OutboundManager](t.Context(), outManager)
	ctx = service.ContextWithPtr(ctx, history)

	urlTestRaw, err := group.NewURLTest(ctx, nil, logger.NOP(), "auto", option.URLTestOutboundOptions{
		GroupCommonOption: option.GroupCommonOption{Outbounds: []option.OutboundReference{{Tag: ep.Tag()}}},
	})
	require.NoError(t, err)
	urlTestGroup := urlTestRaw.(*group.URLTest)
	scope := adapter.NewScope(ctx, logger.NOP())
	require.NoError(t, urlTestGroup.Start(adapter.StartStateStart, scope))
	t.Cleanup(func() { require.NoError(t, scope.Close()) })

	// 1. Direct URLTest.DialContext / ListenPacket preserves history on LocalServiceError.
	_, err = urlTestGroup.DialContext(ctx, N.NetworkTCP, M.ParseSocksaddr("172.16.3.2:8080"))
	require.Error(t, err)
	require.True(t, adapter.IsLocalServiceError(err))
	require.NotNil(t, history.LoadURLTestHistory(ep.Tag()))

	_, err = urlTestGroup.ListenPacket(ctx, M.ParseSocksaddr("172.16.3.2:5353"))
	require.Error(t, err)
	require.True(t, adapter.IsLocalServiceError(err))
	require.NotNil(t, history.LoadURLTestHistory(ep.Tag()))

	// 2. ConnectionManager preserves URLTest history and does not notify ConnectionFailureListener on LocalServiceError.
	listener := &failureListenerGroup{Outbound: urlTestGroup}
	manager := NewConnectionManager(ctx, logger.NOP())
	metadata := adapter.InboundContext{
		Destination:   M.ParseSocksaddr("172.16.3.2:8080"),
		OutboundChain: []adapter.Outbound{urlTestGroup, listener, ep},
	}
	conn, peer := net.Pipe()
	defer peer.Close()
	manager.NewConnection(ctx, ep, conn, metadata, nil)
	require.Zero(t, listener.calls)
	require.NotNil(t, history.LoadURLTestHistory(ep.Tag()))

	manager.NewPacketConnection(ctx, ep, &quicClosePacketConn{}, metadata, nil)
	require.Zero(t, listener.calls)
	require.NotNil(t, history.LoadURLTestHistory(ep.Tag()))

	// 3. Real remote failure still notifies listener and deletes URLTest history.
	ep.dialErr = errors.New("remote tunnel dead")
	conn2, peer2 := net.Pipe()
	defer peer2.Close()
	manager.NewConnection(ctx, ep, conn2, metadata, nil)
	require.Equal(t, 1, listener.calls)
	require.Nil(t, history.LoadURLTestHistory(ep.Tag()))
}

type testFuncL3Rule struct {
	testL3Rule
	match func(*adapter.InboundContext) bool
}

func (r *testFuncL3Rule) Match(metadata *adapter.InboundContext) bool {
	if r.match == nil {
		return true
	}
	return r.match(metadata)
}

type hookConnectionTracker struct {
	onConn       func()
	onPacketConn func()
}

func (t *hookConnectionTracker) RoutedConnection(_ context.Context, conn net.Conn, _ adapter.InboundContext, _ adapter.Rule, _ adapter.Outbound) net.Conn {
	if t.onConn != nil {
		t.onConn()
	}
	return conn
}

func (t *hookConnectionTracker) RoutedPacketConnection(_ context.Context, conn N.PacketConn, _ adapter.InboundContext, _ adapter.Rule, _ adapter.Outbound) N.PacketConn {
	if t.onPacketConn != nil {
		t.onPacketConn()
	}
	return conn
}

func (t *hookConnectionTracker) RoutedFlow(context.Context, adapter.InboundContext, adapter.Rule, adapter.Outbound) tun.FlowTracker {
	return nil
}

func TestHandoffGenerationEnforcedAcrossTrackerIntoDial(t *testing.T) {
	ep := newTestLocalFlowEndpoint("wg-out", "172.16.3.2/24")
	ep.allowLocalDial = true
	ep.localAddresses = endpoint.BuildLocalAddressesWithGeneration([]netip.Prefix{netip.MustParsePrefix("172.16.3.2/24")}, false, 1)

	fakeIP := netip.MustParseAddr("198.18.0.70")
	dnsRouter := &rotatingDNSRouter{
		results: map[string][][]netip.Addr{
			"rotate-during-tracker.local": {{netip.MustParseAddr("172.16.3.2")}},
		},
	}
	tracker := &hookConnectionTracker{
		onConn: func() {
			// Ownership changes AFTER consumePreMatchLocalHandoff and BEFORE TryLocalDial.
			ep.localAddresses = endpoint.BuildLocalAddressesWithGeneration([]netip.Prefix{netip.MustParsePrefix("172.16.3.9/24")}, false, 2)
		},
		onPacketConn: func() {
			ep.localAddresses = endpoint.BuildLocalAddressesWithGeneration([]netip.Prefix{netip.MustParsePrefix("172.16.3.9/24")}, false, 2)
		},
	}
	router := &Router{
		ctx:          t.Context(),
		logger:       log.NewNOPFactory().NewLogger("router"),
		outbound:     &testL3OutboundManager{defaultOutbound: ep, outbounds: map[string]adapter.Outbound{ep.Tag(): ep}},
		dns:          dnsRouter,
		dnsTransport: &testFakeIPDNSTransportManager{fakeIP: &testFakeIPTransport{store: &testFakeIPStore{mapping: map[netip.Addr]string{fakeIP: "rotate-during-tracker.local"}}}},
		connection:   NewConnectionManager(t.Context(), logger.NOP()),
		trackers:     []adapter.ConnectionTracker{tracker},
	}

	// TCP: must fail with LocalServiceError instead of falling back to remote dial.
	src := M.ParseSocksaddr("172.18.0.1:44001")
	dst := M.SocksaddrFrom(fakeIP, 8080)
	pre := router.PreMatch(adapter.InboundContext{Inbound: "tun-in", InboundType: C.TypeTun, Network: N.NetworkTCP, Source: src, Destination: dst}, nil)
	require.Equal(t, adapter.PreMatchLocal, pre.Action)
	c1, c2 := net.Pipe()
	defer c1.Close()
	errCh := make(chan error, 1)
	router.RouteConnectionEx(t.Context(), c2, adapter.InboundContext{Inbound: "tun-in", InboundType: C.TypeTun, Source: src, Destination: dst}, func(err error) { errCh <- err })
	select {
	case err := <-errCh:
		require.Error(t, err)
		require.True(t, adapter.IsLocalServiceError(err))
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for stale TCP local dial failure")
	}
	require.Zero(t, ep.remoteDials.Load(), "stale expected local target must NEVER fall back to remote TCP dial")

	// UDP: reset address to gen 1, PreMatch -> tracker rotates to gen 2 -> must NOT fall back to remote listen.
	ep.localAddresses = endpoint.BuildLocalAddressesWithGeneration([]netip.Prefix{netip.MustParsePrefix("172.16.3.2/24")}, false, 1)
	udpSrc := M.ParseSocksaddr("172.18.0.1:44002")
	udpDst := M.SocksaddrFrom(fakeIP, 5353)
	preUDP := router.PreMatch(adapter.InboundContext{Inbound: "tun-in", InboundType: C.TypeTun, Network: N.NetworkUDP, Source: udpSrc, Destination: udpDst}, nil)
	require.Equal(t, adapter.PreMatchLocal, preUDP.Action)
	pc := newChannelPacketConn()
	defer pc.Close()
	udpErrCh := make(chan error, 1)
	router.RoutePacketConnectionEx(t.Context(), pc, adapter.InboundContext{Inbound: "tun-in", InboundType: C.TypeTun, Source: udpSrc, Destination: udpDst}, func(err error) { udpErrCh <- err })
	select {
	case err := <-udpErrCh:
		require.Error(t, err)
		require.True(t, adapter.IsLocalServiceError(err))
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for stale UDP local listen failure")
	}
	require.Zero(t, ep.remoteListens.Load(), "stale expected local target must NEVER fall back to remote UDP listen")
}

func TestHandoffCacheTokenIsolationAndEvictionAfterPeek(t *testing.T) {
	var cache preMatchLocalHandoffCache
	key := newPreMatchLocalHandoffKey("tun-in", "", N.NetworkTCP, M.ParseSocksaddr("172.18.0.1:45000"), M.ParseSocksaddr("172.16.3.2:80"), 0)
	id1 := cache.record(key, preMatchLocalHandoffEntry{selectedOutboundTag: "ep", address: netip.MustParseAddr("172.16.3.2"), addressGeneration: 1})
	id2 := cache.record(key, preMatchLocalHandoffEntry{selectedOutboundTag: "ep", address: netip.MustParseAddr("172.16.3.2"), addressGeneration: 2})
	require.NotEqual(t, id1, id2)

	// Conditional delete / refresh / take using old id1 must NOT touch newer entry id2.
	cache.deleteIfMatch(key, id1)
	require.False(t, cache.refreshIfMatch(key, id1))
	_, took := cache.takeIfMatch(key, id1)
	require.False(t, took)
	got, ok := cache.peek(key)
	require.True(t, ok)
	require.Equal(t, id2, got.id)
	require.Equal(t, uint64(2), got.addressGeneration)

	// Matching id2 succeeds.
	got2, ok := cache.takeIfMatch(key, id2)
	require.True(t, ok)
	require.Equal(t, id2, got2.id)

	// Eviction between L4 peekValidResolveRecords (reusedResolve=true) and consume must fail safely instead of dialing stale DNS.
	ep := newTestLocalFlowEndpoint("wg-out", "172.16.3.2/24")
	ep.allowLocalDial = true
	fakeIP := netip.MustParseAddr("198.18.0.71")
	dnsRouter := &rotatingDNSRouter{
		results: map[string][][]netip.Addr{
			"evict-mid-l4.local": {{netip.MustParseAddr("172.16.3.2")}},
		},
	}
	var router *Router
	resolveRule := &testL3Rule{action: &R.RuleActionResolve{}}
	evictRule := &testFuncL3Rule{
		testL3Rule: testL3Rule{action: &R.RuleActionRoute{Outbound: ep.Tag()}},
		match: func(*adapter.InboundContext) bool {
			// Simulate cache eviction after resolveRule already reused the peeked resolve record.
			router.preMatchLocalHandoff.deleteIfMatch(
				newPreMatchLocalHandoffKey("tun-in", "", N.NetworkTCP, M.ParseSocksaddr("172.18.0.1:45001"), M.SocksaddrFrom(fakeIP, 80), 0),
				func() uint64 {
					e, _ := router.preMatchLocalHandoff.peek(newPreMatchLocalHandoffKey("tun-in", "", N.NetworkTCP, M.ParseSocksaddr("172.18.0.1:45001"), M.SocksaddrFrom(fakeIP, 80), 0))
					return e.id
				}(),
			)
			return true
		},
	}
	router = &Router{
		ctx:          t.Context(),
		logger:       log.NewNOPFactory().NewLogger("router"),
		outbound:     &testL3OutboundManager{defaultOutbound: ep, outbounds: map[string]adapter.Outbound{ep.Tag(): ep}},
		dns:          dnsRouter,
		dnsTransport: &testFakeIPDNSTransportManager{fakeIP: &testFakeIPTransport{store: &testFakeIPStore{mapping: map[netip.Addr]string{fakeIP: "evict-mid-l4.local"}}}},
		connection:   NewConnectionManager(t.Context(), logger.NOP()),
		rules:        []adapter.Rule{resolveRule, evictRule},
	}
	src := M.ParseSocksaddr("172.18.0.1:45001")
	dst := M.SocksaddrFrom(fakeIP, 80)
	require.Equal(t, adapter.PreMatchLocal, router.PreMatch(adapter.InboundContext{Inbound: "tun-in", InboundType: C.TypeTun, Network: N.NetworkTCP, Source: src, Destination: dst}, nil).Action)
	c1, c2 := net.Pipe()
	defer c1.Close()
	errCh := make(chan error, 1)
	router.RouteConnectionEx(t.Context(), c2, adapter.InboundContext{Inbound: "tun-in", InboundType: C.TypeTun, Source: src, Destination: dst}, func(err error) { errCh <- err })
	select {
	case err := <-errCh:
		require.Error(t, err)
		require.True(t, adapter.IsLocalServiceError(err))
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for evicted-handoff failure")
	}
	require.Zero(t, ep.remoteDials.Load())
}

func TestPlainIPOverrideAddressToDomainInPreMatch(t *testing.T) {
	ep := newTestLocalFlowEndpoint("wg-out", "172.16.3.2/24")
	dnsRouter := &rotatingDNSRouter{
		results: map[string][][]netip.Addr{
			"self.override.local":   {{netip.MustParseAddr("172.16.3.2")}},
			"remote.override.local": {{netip.MustParseAddr("172.16.3.1")}},
		},
	}
	localRule := &testFuncL3Rule{
		testL3Rule: testL3Rule{
			action: &R.RuleActionRoute{
				Outbound:               ep.Tag(),
				RuleActionRouteOptions: R.RuleActionRouteOptions{OverrideAddress: M.Socksaddr{Fqdn: "self.override.local"}},
			},
		},
		match: func(meta *adapter.InboundContext) bool {
			return meta.Destination.Addr == netip.MustParseAddr("203.0.113.10")
		},
	}
	remoteRule := &testFuncL3Rule{
		testL3Rule: testL3Rule{
			action: &R.RuleActionRoute{
				Outbound:               ep.Tag(),
				RuleActionRouteOptions: R.RuleActionRouteOptions{OverrideAddress: M.Socksaddr{Fqdn: "remote.override.local"}},
			},
		},
		match: func(meta *adapter.InboundContext) bool {
			return meta.Destination.Addr == netip.MustParseAddr("203.0.113.11")
		},
	}
	router := &Router{
		ctx:          t.Context(),
		logger:       log.NewNOPFactory().NewLogger("router"),
		outbound:     &testL3OutboundManager{defaultOutbound: ep, outbounds: map[string]adapter.Outbound{ep.Tag(): ep}},
		dns:          dnsRouter,
		dnsTransport: &testL3DNSTransportManager{},
		rules:        []adapter.Rule{localRule, remoteRule},
	}

	// Plain IP overridden to local domain -> PreMatchLocal (not PreMatchContinue).
	preLocal := router.PreMatch(adapter.InboundContext{
		Inbound:     "tun-in",
		InboundType: C.TypeTun,
		Network:     N.NetworkICMP,
		Source:      M.ParseSocksaddr("172.18.0.1:0"),
		Destination: M.ParseSocksaddr("203.0.113.10:0"),
	}, nil)
	require.Equal(t, adapter.PreMatchLocal, preLocal.Action)
	require.Same(t, ep, preLocal.Outbound)

	// Plain IP overridden to remote domain -> PreMatchFlow with resolved remote IP (must NOT return PreMatchContinue/ActionAccept!).
	preRemote := router.PreMatch(adapter.InboundContext{
		Inbound:     "tun-in",
		InboundType: C.TypeTun,
		Network:     N.NetworkICMP,
		Source:      M.ParseSocksaddr("172.18.0.1:0"),
		Destination: M.ParseSocksaddr("203.0.113.11:0"),
	}, nil)
	require.Equal(t, adapter.PreMatchFlow, preRemote.Action)
	require.Equal(t, netip.MustParseAddr("172.16.3.1"), preRemote.Destination.Addr())

	// Cross-family override (IPv4 -> IPv6-only domain): TCP/UDP must fall back to L4 (PreMatchContinue),
	// while ICMP must reject (never return PreMatchContinue/ActionAccept).
	dnsRouter.results["v6only.override.local"] = [][]netip.Addr{{netip.MustParseAddr("fd00:10::2")}}
	v6Rule := &testFuncL3Rule{
		testL3Rule: testL3Rule{
			action: &R.RuleActionRoute{
				Outbound:               ep.Tag(),
				RuleActionRouteOptions: R.RuleActionRouteOptions{OverrideAddress: M.Socksaddr{Fqdn: "v6only.override.local"}},
			},
		},
		match: func(meta *adapter.InboundContext) bool {
			return meta.Destination.Addr == netip.MustParseAddr("203.0.113.12")
		},
	}
	router.rules = append(router.rules, v6Rule)
	preCrossTCP := router.PreMatch(adapter.InboundContext{
		Inbound:     "tun-in",
		InboundType: C.TypeTun,
		Network:     N.NetworkTCP,
		Source:      M.ParseSocksaddr("172.18.0.1:41000"),
		Destination: M.ParseSocksaddr("203.0.113.12:443"),
	}, nil)
	require.Equal(t, adapter.PreMatchContinue, preCrossTCP.Action, "cross-family TCP override_address->domain must fall back to L4")
	preCrossUDP := router.PreMatch(adapter.InboundContext{
		Inbound:     "tun-in",
		InboundType: C.TypeTun,
		Network:     N.NetworkUDP,
		Source:      M.ParseSocksaddr("172.18.0.1:41001"),
		Destination: M.ParseSocksaddr("203.0.113.12:443"),
	}, nil)
	require.Equal(t, adapter.PreMatchContinue, preCrossUDP.Action, "cross-family UDP override_address->domain must fall back to L4")
	preCrossICMP := router.PreMatch(adapter.InboundContext{
		Inbound:     "tun-in",
		InboundType: C.TypeTun,
		Network:     N.NetworkICMP,
		Source:      M.ParseSocksaddr("172.18.0.1:0"),
		Destination: M.ParseSocksaddr("203.0.113.12:0"),
	}, nil)
	require.Equal(t, adapter.PreMatchReject, preCrossICMP.Action, "cross-family ICMP override_address->domain must reject")

	// Reverse cross-family override (IPv6 -> IPv4-only domain): TCP/UDP fall back to L4, ICMP rejects.
	dnsRouter.results["v4only.override.local"] = [][]netip.Addr{{netip.MustParseAddr("172.16.3.1")}}
	v4Rule := &testFuncL3Rule{
		testL3Rule: testL3Rule{
			action: &R.RuleActionRoute{
				Outbound:               ep.Tag(),
				RuleActionRouteOptions: R.RuleActionRouteOptions{OverrideAddress: M.Socksaddr{Fqdn: "v4only.override.local"}},
			},
		},
		match: func(meta *adapter.InboundContext) bool {
			return meta.Destination.Addr == netip.MustParseAddr("2001:db8::12")
		},
	}
	router.rules = append(router.rules, v4Rule)
	require.Equal(t, adapter.PreMatchContinue, router.PreMatch(adapter.InboundContext{
		Inbound:     "tun-in",
		InboundType: C.TypeTun,
		Network:     N.NetworkTCP,
		Source:      M.ParseSocksaddr("[fdfe:dcba:9876::1]:41002"),
		Destination: M.ParseSocksaddr("[2001:db8::12]:443"),
	}, nil).Action)
	require.Equal(t, adapter.PreMatchContinue, router.PreMatch(adapter.InboundContext{
		Inbound:     "tun-in",
		InboundType: C.TypeTun,
		Network:     N.NetworkUDP,
		Source:      M.ParseSocksaddr("[fdfe:dcba:9876::1]:41003"),
		Destination: M.ParseSocksaddr("[2001:db8::12]:443"),
	}, nil).Action)
	require.Equal(t, adapter.PreMatchReject, router.PreMatch(adapter.InboundContext{
		Inbound:     "tun-in",
		InboundType: C.TypeTun,
		Network:     N.NetworkICMP,
		Source:      M.ParseSocksaddr("[fdfe:dcba:9876::1]:0"),
		Destination: M.ParseSocksaddr("[2001:db8::12]:0"),
	}, nil).Action)
}

func TestRepeatedPreMatchStaleResolveRetriesFreshDNS(t *testing.T) {
	ep := newTestLocalFlowEndpoint("wg-out", "172.16.3.2/24")
	ep.localAddresses = endpoint.BuildLocalAddressesWithGeneration([]netip.Prefix{netip.MustParsePrefix("172.16.3.2/24")}, false, 1)
	fakeIP := netip.MustParseAddr("198.18.0.79")
	dnsRouter := &rotatingDNSRouter{
		results: map[string][][]netip.Addr{
			"l3-stale.local": {
				{netip.MustParseAddr("172.16.3.2")}, // 1st PreMatch (local gen 1)
				{netip.MustParseAddr("172.16.3.9")}, // Fresh retry after endpoint rotated to .9
			},
		},
	}
	var rotateOnSecond atomic.Bool
	resolveRule := &testL3Rule{action: &R.RuleActionResolve{}}
	routeRule := &testFuncL3Rule{
		testL3Rule: testL3Rule{action: &R.RuleActionRoute{Outbound: ep.Tag()}},
		match: func(*adapter.InboundContext) bool {
			if rotateOnSecond.CompareAndSwap(true, false) {
				// Endpoint rotates address AFTER resolveRule reused cached resolve record in 2nd PreMatch!
				ep.localAddresses = endpoint.BuildLocalAddressesWithGeneration([]netip.Prefix{netip.MustParsePrefix("172.16.3.9/24")}, false, 2)
			}
			return true
		},
	}
	router := &Router{
		ctx:          t.Context(),
		logger:       log.NewNOPFactory().NewLogger("router"),
		outbound:     &testL3OutboundManager{defaultOutbound: ep, outbounds: map[string]adapter.Outbound{ep.Tag(): ep}},
		dns:          dnsRouter,
		dnsTransport: &testFakeIPDNSTransportManager{fakeIP: &testFakeIPTransport{store: &testFakeIPStore{mapping: map[netip.Addr]string{fakeIP: "l3-stale.local"}}}},
		rules:        []adapter.Rule{resolveRule, routeRule},
	}

	meta := adapter.InboundContext{
		Inbound:     "tun-in",
		InboundType: C.TypeTun,
		Network:     N.NetworkTCP,
		Source:      M.ParseSocksaddr("172.18.0.1:47000"),
		Destination: M.SocksaddrFrom(fakeIP, 80),
	}
	require.Equal(t, adapter.PreMatchLocal, router.PreMatch(meta, nil).Action)
	require.Equal(t, 1, dnsRouter.calls["l3-stale.local"])

	// 2nd PreMatch rotates endpoint mid-rule; must NOT forward stale 172.16.3.2 as PreMatchFlow!
	rotateOnSecond.Store(true)
	res2 := router.PreMatch(meta, nil)
	require.Equal(t, adapter.PreMatchLocal, res2.Action, "stale cached L3 resolve must retry fresh DNS and match new local address .9")
	require.Equal(t, 2, dnsRouter.calls["l3-stale.local"], "retry must re-query DNS without stale cache")

	// Selector switches from local endpoint A (still owning .9!) to non-L3 outbound B:
	// 2nd PreMatch must evict the stale handoff token so subsequent L4 routing succeeds on B
	// instead of reusing stale resolve and failing with LocalServiceError.
	t.Run("selector_switch_to_non_l3_outbound_evicts_stale_handoff", func(t *testing.T) {
		epA := newTestLocalFlowEndpoint("ep-a", "172.16.3.2/24")
		var dialedB atomic.Int32
		nonL3B := &testNonFlowDialOutbound{
			tag: "socks-b",
			dialFn: func(ctx context.Context, network string, dest M.Socksaddr) (net.Conn, error) {
				dialedB.Add(1)
				c1, c2 := net.Pipe()
				_ = c2.Close()
				return c1, nil
			},
		}
		selector := &testOutboundGroup{Outbound: &testFlowOutbound{tag: "sel"}, now: epA.Tag(), selected: epA}
		fakeIP2 := netip.MustParseAddr("198.18.0.80")
		dns2 := &rotatingDNSRouter{
			results: map[string][][]netip.Addr{
				"switch-nonl3.local": {{netip.MustParseAddr("172.16.3.2")}},
			},
		}
		r2 := &Router{
			ctx:          t.Context(),
			logger:       log.NewNOPFactory().NewLogger("router"),
			outbound:     &testL3OutboundManager{defaultOutbound: selector, outbounds: map[string]adapter.Outbound{selector.Tag(): selector, epA.Tag(): epA, nonL3B.Tag(): nonL3B}},
			dns:          dns2,
			dnsTransport: &testFakeIPDNSTransportManager{fakeIP: &testFakeIPTransport{store: &testFakeIPStore{mapping: map[netip.Addr]string{fakeIP2: "switch-nonl3.local"}}}},
			connection:   NewConnectionManager(t.Context(), logger.NOP()),
			rules: []adapter.Rule{
				&testL3Rule{action: &R.RuleActionResolve{}},
				&testL3Rule{action: &R.RuleActionRoute{Outbound: selector.Tag()}},
			},
		}
		m2 := adapter.InboundContext{
			Inbound:     "tun-in",
			InboundType: C.TypeTun,
			Network:     N.NetworkTCP,
			Source:      M.ParseSocksaddr("172.18.0.1:47001"),
			Destination: M.SocksaddrFrom(fakeIP2, 80),
		}
		require.Equal(t, adapter.PreMatchLocal, r2.PreMatch(m2, nil).Action)

		// Switch Selector to non-L3 outbound B while epA still owns 172.16.3.2.
		selector.selected = nonL3B
		selector.now = nonL3B.Tag()
		preAfter := r2.PreMatch(m2, nil)
		require.Equal(t, adapter.PreMatchContinue, preAfter.Action)

		// Subsequent L4 RouteConnectionEx must reach nonL3B (NOT fail with LocalServiceError).
		c1, c2 := net.Pipe()
		defer c1.Close()
		defer c2.Close()
		done := make(chan error, 1)
		r2.RouteConnectionEx(t.Context(), c1, m2, func(err error) { done <- err })
		select {
		case err := <-done:
			require.False(t, adapter.IsLocalServiceError(err), "stale handoff must not cause LocalServiceError after Selector switched to non-L3 outbound: %v", err)
		case <-time.After(2 * time.Second):
			t.Fatal("timed out waiting for L4 connection to non-L3 outbound")
		}
		require.Equal(t, int32(1), dialedB.Load(), "L4 connection must dial newly selected non-L3 outbound")
	})
}

type testNonFlowDialOutbound struct {
	tag    string
	dialFn func(ctx context.Context, network string, dest M.Socksaddr) (net.Conn, error)
}

func (o *testNonFlowDialOutbound) Type() string      { return C.TypeSOCKS }
func (o *testNonFlowDialOutbound) Tag() string       { return o.tag }
func (o *testNonFlowDialOutbound) Network() []string { return []string{N.NetworkTCP, N.NetworkUDP} }
func (o *testNonFlowDialOutbound) Dependencies() []string {
	return nil
}
func (o *testNonFlowDialOutbound) DialContext(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, error) {
	return o.dialFn(ctx, network, destination)
}
func (o *testNonFlowDialOutbound) ListenPacket(ctx context.Context, destination M.Socksaddr) (net.PacketConn, error) {
	return nil, errors.New("not implemented")
}

func TestICMPHandoffViaJudgeFlowEchoIDIsolationMultiStageAndSelectorSwitch(t *testing.T) {
	epA := newTestLocalFlowEndpoint("ep-a", "172.16.3.2/24", "fd45:daa::2/64")
	epB := newTestLocalFlowEndpoint("ep-b", "172.16.4.2/24", "fd45:dab::2/64")
	selector := &testOutboundGroup{Outbound: &testFlowOutbound{tag: "selector"}, now: epA.Tag(), selected: epA}

	fakeIP4 := netip.MustParseAddr("198.18.0.72")
	fakeIP6 := netip.MustParseAddr("fc00::72")
	dnsRouter := &rotatingDNSRouter{
		results: map[string][][]netip.Addr{
			"icmp-id4.local": {{netip.MustParseAddr("172.16.3.2")}},
			"icmp-id6.local": {{netip.MustParseAddr("fd45:daa::2")}},
		},
	}
	router := &Router{
		ctx:      t.Context(),
		logger:   log.NewNOPFactory().NewLogger("router"),
		outbound: &testL3OutboundManager{defaultOutbound: selector, outbounds: map[string]adapter.Outbound{selector.Tag(): selector, epA.Tag(): epA, epB.Tag(): epB}},
		dns:      dnsRouter,
		dnsTransport: &testFakeIPDNSTransportManager{fakeIP: &testFakeIPTransport{store: &testFakeIPStore{mapping: map[netip.Addr]string{
			fakeIP4: "icmp-id4.local",
			fakeIP6: "icmp-id6.local",
		}}}},
	}

	// Real production entry: adapter.JudgeFlow passes Echo ID in AddrPort.Port() and firstPacket == nil.
	src4 := netip.MustParseAddr("172.18.0.1")
	icmpKey := newPreMatchLocalHandoffKey("tun-in", "", N.NetworkICMP, M.SocksaddrFrom(src4, 0), M.SocksaddrFrom(fakeIP4, 0), 1001)
	var firstExpiry time.Time
	for stage := 1; stage <= 4; stage++ {
		// Simulates AutoRedirect NFQUEUE (#1) -> TUN ForwardDispatcher (#2) -> gVisor ICMPForwarder (#3) -> follow-up Echo (#4).
		verdict := adapter.JudgeFlow(router, adapter.InboundContext{Inbound: "tun-in", InboundType: C.TypeTun}, uint8(header.ICMPv4ProtocolNumber),
			netip.AddrPortFrom(src4, 1001), netip.AddrPortFrom(fakeIP4, 1001), nil)
		require.Equal(t, tun.ActionAccept, verdict.Action)
		require.Nil(t, verdict.Port)
		entry, ok := router.preMatchLocalHandoff.peek(icmpKey)
		require.True(t, ok)
		if stage == 1 {
			firstExpiry = entry.expiresAt
		} else {
			require.Equal(t, firstExpiry, entry.expiresAt, "ICMP handoff reuse must not extend fixed absolute TTL")
		}
	}
	require.Equal(t, 1, dnsRouter.calls["icmp-id4.local"], "all stages of same IPv4 ICMP Echo ID must reuse handoff")

	// Expiring the fixed absolute TTL forces fresh re-evaluation on the next packet.
	router.preMatchLocalHandoff.access.Lock()
	router.preMatchLocalHandoff.entries[icmpKey].Value.(*preMatchLocalHandoffListItem).entry.expiresAt = time.Now().Add(-time.Second)
	router.preMatchLocalHandoff.access.Unlock()
	v4Expired := adapter.JudgeFlow(router, adapter.InboundContext{Inbound: "tun-in", InboundType: C.TypeTun}, uint8(header.ICMPv4ProtocolNumber),
		netip.AddrPortFrom(src4, 1001), netip.AddrPortFrom(fakeIP4, 1001), nil)
	require.Equal(t, tun.ActionAccept, v4Expired.Action)
	require.Equal(t, 2, dnsRouter.calls["icmp-id4.local"], "expired ICMP handoff must re-evaluate DNS")

	// Distinct IPv4 Echo ID (2002) via JudgeFlow evaluates independently (no collision with ID 1001).
	v4ID2 := adapter.JudgeFlow(router, adapter.InboundContext{Inbound: "tun-in", InboundType: C.TypeTun}, uint8(header.ICMPv4ProtocolNumber),
		netip.AddrPortFrom(src4, 2002), netip.AddrPortFrom(fakeIP4, 2002), nil)
	require.Equal(t, tun.ActionAccept, v4ID2.Action)
	require.Nil(t, v4ID2.Port)
	require.Equal(t, 3, dnsRouter.calls["icmp-id4.local"], "distinct IPv4 ICMP Echo ID must evaluate independently")

	// IPv6 Echo ID isolation via JudgeFlow with nil firstPacket.
	src6 := netip.MustParseAddr("fdfe:dcba:9876::1")
	v6ID1 := adapter.JudgeFlow(router, adapter.InboundContext{Inbound: "tun-in", InboundType: C.TypeTun}, uint8(header.ICMPv6ProtocolNumber),
		netip.AddrPortFrom(src6, 3001), netip.AddrPortFrom(fakeIP6, 3001), nil)
	require.Equal(t, tun.ActionAccept, v6ID1.Action)
	require.Nil(t, v6ID1.Port)
	v6ID1Again := adapter.JudgeFlow(router, adapter.InboundContext{Inbound: "tun-in", InboundType: C.TypeTun}, uint8(header.ICMPv6ProtocolNumber),
		netip.AddrPortFrom(src6, 3001), netip.AddrPortFrom(fakeIP6, 3001), nil)
	require.Equal(t, tun.ActionAccept, v6ID1Again.Action)
	require.Equal(t, 1, dnsRouter.calls["icmp-id6.local"])
	v6ID2 := adapter.JudgeFlow(router, adapter.InboundContext{Inbound: "tun-in", InboundType: C.TypeTun}, uint8(header.ICMPv6ProtocolNumber),
		netip.AddrPortFrom(src6, 3002), netip.AddrPortFrom(fakeIP6, 3002), nil)
	require.Equal(t, tun.ActionAccept, v6ID2.Action)
	require.Equal(t, 2, dnsRouter.calls["icmp-id6.local"], "distinct IPv6 ICMP Echo ID must evaluate independently")

	// Switching Selector from epA to epB immediately invalidates cached ICMP handoff for ID 2002.
	selector.selected = epB
	selector.now = epB.Tag()
	afterSwitch := adapter.JudgeFlow(router, adapter.InboundContext{Inbound: "tun-in", InboundType: C.TypeTun}, uint8(header.ICMPv4ProtocolNumber),
		netip.AddrPortFrom(src4, 2002), netip.AddrPortFrom(fakeIP4, 2002), nil)
	require.Equal(t, tun.ActionFlow, afterSwitch.Action, "switching Selector to epB must invalidate cached epA PreMatchLocal")
	require.Same(t, epB, afterSwitch.Port)
}

func TestFakeIPPortOverrideRemoteMultiTargetAndLockedLocalBehavior(t *testing.T) {
	origin := M.ParseSocksaddr("198.18.0.40:5300")
	dest := M.Socksaddr{Fqdn: "target.example", Port: 5353}

	t.Run("remote_unlocked_rewrites_other_ports_and_drops_colliding_port", func(t *testing.T) {
		raw := newChannelPacketConn()
		defer raw.Close()
		fakeIPRange := netip.MustParsePrefix("198.18.0.0/16")
		conn := newFakeIPNATPacketConn(bufio.NewNetPacketConn(raw), origin, dest, false, fakeIPRange.Contains)
		conn.UpdateDestination(netip.MustParseAddr("172.16.3.1"))

		// Feed: (1) colliding port 198.18.0.40:5353 -> DROPPED,
		//       (2) direct primary 172.16.3.1:5353 -> DROPPED (cannot poison return),
		//       (3) another synthetic FakeIP 198.18.0.41:6000 -> DROPPED (never leak FakeIP),
		//       (4) primary 198.18.0.40:5300 -> 172.16.3.1:5353,
		//       (5) other port 198.18.0.40:6000 -> 172.16.3.1:6000 (NOT synthetic FakeIP!),
		//       (6) direct aux collision 172.16.3.1:6000 -> DROPPED (cannot hijack aux port return),
		//       (7) real non-FakeIP peer 203.0.113.5:7000 -> passes through directly.
		raw.incoming <- testPacket{data: []byte("collide"), dest: M.ParseSocksaddr("198.18.0.40:5353")}
		raw.incoming <- testPacket{data: []byte("poison"), dest: M.ParseSocksaddr("172.16.3.1:5353")}
		raw.incoming <- testPacket{data: []byte("other-fakeip"), dest: M.ParseSocksaddr("198.18.0.41:6000")}
		raw.incoming <- testPacket{data: []byte("primary"), dest: origin}
		raw.incoming <- testPacket{data: []byte("other"), dest: M.ParseSocksaddr("198.18.0.40:6000")}
		raw.incoming <- testPacket{data: []byte("aux-poison"), dest: M.ParseSocksaddr("172.16.3.1:6000")}
		raw.incoming <- testPacket{data: []byte("real-peer"), dest: M.ParseSocksaddr("203.0.113.5:7000")}

		b1 := buf.NewSize(32)
		defer b1.Release()
		d1, err := conn.ReadPacket(b1)
		require.NoError(t, err)
		require.Equal(t, "primary", string(b1.Bytes()))
		require.Equal(t, M.ParseSocksaddr("172.16.3.1:5353"), d1)

		b2 := buf.NewSize(32)
		defer b2.Release()
		d2, err := conn.ReadPacket(b2)
		require.NoError(t, err)
		require.Equal(t, "other", string(b2.Bytes()))
		require.Equal(t, M.ParseSocksaddr("172.16.3.1:6000"), d2, "non-colliding other port must rewrite to real remote IP, never synthetic FakeIP")

		b3 := buf.NewSize(32)
		defer b3.Release()
		d3, err := conn.ReadPacket(b3)
		require.NoError(t, err)
		require.Equal(t, "real-peer", string(b3.Bytes()))
		require.Equal(t, M.ParseSocksaddr("203.0.113.5:7000"), d3, "real non-FakeIP peer must pass through while colliding direct aux port is dropped")

		// Return paths preserve primary override, auxiliary FakeIP port ownership, and real direct peer.
		require.Equal(t, origin, conn.rewriteWriteDestination(M.ParseSocksaddr("172.16.3.1:5353")))
		require.Equal(t, M.ParseSocksaddr("198.18.0.40:6000"), conn.rewriteWriteDestination(M.ParseSocksaddr("172.16.3.1:6000")))
		require.Equal(t, M.ParseSocksaddr("203.0.113.5:7000"), conn.rewriteWriteDestination(M.ParseSocksaddr("203.0.113.5:7000")))
	})

	t.Run("read_packet_preserves_headroom_and_waiters_release_dropped_buffers", func(t *testing.T) {
		// Regression for P0-F1: ReadPacket must preserve FrontHeadroom and RearHeadroom across
		// both immediate valid reads and dropped-packet retries so PostReturn/ExtendHeader never panic.
		raw := newChannelPacketConn()
		defer raw.Close()
		conn := newFakeIPNATPacketConn(bufio.NewNetPacketConn(raw), origin, dest, true, nil)
		conn.UpdateDestination(netip.MustParseAddr("172.16.3.2"))

		opts := N.ReadWaitOptions{
			FrontHeadroom: 32,
			RearHeadroom:  16,
			MTU:           1200,
		}
		// (a) First packet valid with headroom.
		raw.incoming <- testPacket{data: []byte("first-ok"), dest: origin}
		bValid := opts.NewPacketBuffer()
		defer bValid.Release()
		dValid, err := conn.ReadPacket(bValid)
		require.NoError(t, err)
		require.Equal(t, M.ParseSocksaddr("172.16.3.2:5353"), dValid)
		require.Equal(t, "first-ok", string(bValid.Bytes()))
		require.NotPanics(t, func() {
			opts.PostReturn(bValid)
			_ = bValid.ExtendHeader(opts.FrontHeadroom)
			_ = bValid.Extend(opts.RearHeadroom)
		})

		// (b) Multiple dropped packets followed by a valid packet with headroom.
		raw.incoming <- testPacket{data: []byte("drop-1"), dest: M.ParseSocksaddr("198.18.0.40:6000")}
		raw.incoming <- testPacket{data: []byte("drop-2"), dest: M.ParseSocksaddr("198.18.0.41:5300")}
		raw.incoming <- testPacket{data: []byte("after-drops"), dest: origin}
		bRetry := opts.NewPacketBuffer()
		defer bRetry.Release()
		dRetry, err := conn.ReadPacket(bRetry)
		require.NoError(t, err)
		require.Equal(t, M.ParseSocksaddr("172.16.3.2:5353"), dRetry)
		require.Equal(t, "after-drops", string(bRetry.Bytes()))
		require.NotPanics(t, func() {
			opts.PostReturn(bRetry)
			_ = bRetry.ExtendHeader(opts.FrontHeadroom)
			_ = bRetry.Extend(opts.RearHeadroom)
		})

		// (c) ReadFrom skips dropped packet and rewrites valid packet.
		raw.incoming <- testPacket{data: []byte("drop-rf"), dest: M.ParseSocksaddr("198.18.0.40:6000")}
		raw.incoming <- testPacket{data: []byte("ok-rf"), dest: origin}
		bufRF := make([]byte, 32)
		n, addrRF, err := conn.ReadFrom(bufRF)
		require.NoError(t, err)
		require.Equal(t, "ok-rf", string(bufRF[:n]))
		require.Equal(t, M.ParseSocksaddr("172.16.3.2:5353"), M.SocksaddrFromNet(addrRF))

		// (d) PacketReadWaiter, PacketBatchReadWaiter (all-dropped + mixed batch),
		//     and ConnectedPacketBatchReadWaiter drop stray packets and release their buffers.
		waiterSrc := &testBatchWaiterPacketConn{
			single: []testPacket{
				{data: []byte("drop-w"), dest: M.ParseSocksaddr("198.18.0.40:6000")},
				{data: []byte("ok-w"), dest: origin},
			},
			batches: [][]testPacket{
				{
					{data: []byte("all-drop-1"), dest: M.ParseSocksaddr("198.18.0.40:6000")},
					{data: []byte("all-drop-2"), dest: M.ParseSocksaddr("198.18.0.41:5300")},
				},
				{
					{data: []byte("mix-drop"), dest: M.ParseSocksaddr("198.18.0.40:6000")},
					{data: []byte("mix-ok"), dest: origin},
				},
			},
			connectedBatches: []testConnectedBatch{
				{dest: M.ParseSocksaddr("198.18.0.40:6000"), payloads: [][]byte{[]byte("cdrop1"), []byte("cdrop2")}},
				{dest: origin, payloads: [][]byte{[]byte("cok1"), []byte("cok2")}},
			},
		}
		waitConn := newFakeIPNATPacketConn(bufio.NewNetPacketConn(waiterSrc), origin, dest, true, nil)
		waitConn.UpdateDestination(netip.MustParseAddr("172.16.3.2"))

		rw, ok := waitConn.CreateReadWaiter()
		require.True(t, ok)
		wBuf, wDest, err := rw.WaitReadPacket()
		require.NoError(t, err)
		require.Equal(t, "ok-w", string(wBuf.Bytes()))
		require.Equal(t, M.ParseSocksaddr("172.16.3.2:5353"), wDest)
		wBuf.Release()

		brw, ok := waitConn.CreatePacketBatchReadWaiter()
		require.True(t, ok)
		bBufs, bDests, err := brw.WaitReadPackets()
		require.NoError(t, err)
		require.Len(t, bBufs, 1)
		require.Equal(t, "mix-ok", string(bBufs[0].Bytes()))
		require.Equal(t, M.ParseSocksaddr("172.16.3.2:5353"), bDests[0])
		buf.ReleaseMulti(bBufs)

		cbrw, ok := waitConn.CreateConnectedPacketBatchReadWaiter()
		require.True(t, ok)
		cbBufs, cbDest, err := cbrw.WaitReadConnectedPackets()
		require.NoError(t, err)
		require.Len(t, cbBufs, 2)
		require.Equal(t, "cok1", string(cbBufs[0].Bytes()))
		require.Equal(t, "cok2", string(cbBufs[1].Bytes()))
		require.Equal(t, M.ParseSocksaddr("172.16.3.2:5353"), cbDest)
		buf.ReleaseMulti(cbBufs)

		// All dropped buffers allocated by waiterSrc were released (Cap() resets to 0 on managed Release()).
		for _, dropped := range waiterSrc.droppedCheck {
			require.Zero(t, dropped.Cap(), "dropped buffer must be released")
		}
	})

	t.Run("target_locked_local_drops_stray_packets_without_breaking_association", func(t *testing.T) {
		udpServer, err := net.ListenPacket("udp4", "127.0.0.1:0")
		require.NoError(t, err)
		defer udpServer.Close()
		go func() {
			packet := make([]byte, 128)
			for {
				n, peer, readErr := udpServer.ReadFrom(packet)
				if readErr != nil {
					return
				}
				_, _ = udpServer.WriteTo(packet[:n], peer)
			}
		}()
		overridePort := uint16(udpServer.LocalAddr().(*net.UDPAddr).Port)
		origPort := overridePort + 1
		if origPort == 0 {
			origPort = 5000
		}

		ep := newTestLocalFlowEndpoint("wg-out", "172.16.3.2/24")
		ep.allowLocalDial = true
		fakeIP := netip.MustParseAddr("198.18.0.40")
		dnsRouter := &rotatingDNSRouter{
			results: map[string][][]netip.Addr{
				"locked-self.local": {{netip.MustParseAddr("172.16.3.2")}},
			},
		}
		ep.dnsRouter = dnsRouter
		routeRule := &testL3Rule{
			action: &R.RuleActionRoute{
				Outbound:               ep.Tag(),
				RuleActionRouteOptions: R.RuleActionRouteOptions{OverridePort: overridePort},
			},
		}
		router := &Router{
			ctx:          t.Context(),
			logger:       log.NewNOPFactory().NewLogger("router"),
			outbound:     &testL3OutboundManager{defaultOutbound: ep, outbounds: map[string]adapter.Outbound{ep.Tag(): ep}},
			dns:          dnsRouter,
			dnsTransport: &testFakeIPDNSTransportManager{fakeIP: &testFakeIPTransport{store: &testFakeIPStore{mapping: map[netip.Addr]string{fakeIP: "locked-self.local"}}}},
			connection:   NewConnectionManager(t.Context(), logger.NOP()),
			rules:        []adapter.Rule{routeRule},
		}

		origDest := M.SocksaddrFrom(fakeIP, origPort)
		clientConn := newChannelPacketConn()
		defer clientConn.Close()
		// Send stray packets FIRST (colliding port, other port, direct local IP), then valid primary packet.
		clientConn.incoming <- testPacket{data: []byte("stray-collide"), dest: M.SocksaddrFrom(fakeIP, overridePort)}
		clientConn.incoming <- testPacket{data: []byte("stray-other"), dest: M.SocksaddrFrom(fakeIP, 6000)}
		clientConn.incoming <- testPacket{data: []byte("stray-direct"), dest: M.SocksaddrFrom(netip.MustParseAddr("172.16.3.2"), overridePort)}
		clientConn.incoming <- testPacket{data: []byte("valid-local"), dest: origDest}

		closed := make(chan struct{})
		router.RoutePacketConnectionEx(t.Context(), clientConn, adapter.InboundContext{
			Inbound:     "tun-in",
			InboundType: C.TypeTun,
			Source:      M.ParseSocksaddr("172.18.0.1:48000"),
			Destination: origDest,
		}, func(error) { close(closed) })

		select {
		case reply := <-clientConn.outgoing:
			require.Equal(t, "valid-local", string(reply.data), "stray packets must be silently dropped without breaking local UDP association")
			require.Equal(t, origDest, reply.dest)
		case <-time.After(2 * time.Second):
			t.Fatal("timed out waiting for target-locked local UDP reply after stray packets")
		}
		_ = clientConn.Close()
		<-closed
		require.Zero(t, ep.remoteListens.Load())
	})
}

func TestDirectInboundNATWithRouteOverridePortAndDomainToIPOverride(t *testing.T) {
	udpServer, err := net.ListenPacket("udp4", "127.0.0.1:0")
	require.NoError(t, err)
	defer udpServer.Close()
	go func() {
		packet := make([]byte, 128)
		for {
			n, peer, readErr := udpServer.ReadFrom(packet)
			if readErr != nil {
				return
			}
			_, _ = udpServer.WriteTo(packet[:n], peer)
		}
	}()
	overridePort := uint16(udpServer.LocalAddr().(*net.UDPAddr).Port)
	origPort := overridePort + 1
	if origPort == 0 {
		origPort = 5000
	}

	t.Run("direct_inbound_nat_preserves_route_override_port", func(t *testing.T) {
		ep := newTestLocalFlowEndpoint("wg-out", "172.16.3.2/24")
		ep.allowLocalDial = true
		dnsRouter := &rotatingDNSRouter{
			results: map[string][][]netip.Addr{
				"direct-self.local": {{netip.MustParseAddr("172.16.3.2")}},
			},
		}
		resolveRule := &testL3Rule{action: &R.RuleActionResolve{}}
		routeRule := &testL3Rule{
			action: &R.RuleActionRoute{
				Outbound:               ep.Tag(),
				RuleActionRouteOptions: R.RuleActionRouteOptions{OverridePort: overridePort},
			},
		}
		router := &Router{
			ctx:          t.Context(),
			logger:       log.NewNOPFactory().NewLogger("router"),
			outbound:     &testL3OutboundManager{defaultOutbound: ep, outbounds: map[string]adapter.Outbound{ep.Tag(): ep}},
			dns:          dnsRouter,
			dnsTransport: &testL3DNSTransportManager{},
			connection:   NewConnectionManager(t.Context(), logger.NOP()),
			rules:        []adapter.Rule{resolveRule, routeRule},
		}

		listenAddr := M.ParseSocksaddr("127.0.0.1:1053")
		directDest := M.Socksaddr{Fqdn: "direct-self.local", Port: origPort}
		rawConn := newChannelPacketConn()
		defer rawConn.Close()
		rawConn.incoming <- testPacket{data: []byte("direct-nat"), dest: listenAddr}
		// Match protocol/direct/inbound.go:138 wrapping with DestinationNATPacketConn.
		inboundConn := bufio.NewDestinationNATPacketConn(bufio.NewNetPacketConn(rawConn), listenAddr, directDest)

		closed := make(chan struct{})
		router.RoutePacketConnectionEx(t.Context(), inboundConn, adapter.InboundContext{
			Inbound:     "direct-in",
			InboundType: C.TypeDirect,
			Source:      M.ParseSocksaddr("127.0.0.1:46000"),
			Destination: directDest,
		}, func(error) { close(closed) })

		select {
		case reply := <-rawConn.outgoing:
			require.Equal(t, "direct-nat", string(reply.data))
			require.Equal(t, listenAddr, reply.dest, "reply must restore direct inbound listen address after dual NAT")
		case <-time.After(2 * time.Second):
			t.Fatal("timed out waiting for direct-inbound + route override_port UDP reply")
		}
		_ = rawConn.Close()
		<-closed
		require.Zero(t, ep.remoteListens.Load())
	})

	t.Run("domain_overridden_to_ip_honors_udp_disable_domain_unmapping", func(t *testing.T) {
		ep := newTestLocalFlowEndpoint("wg-out", "172.16.3.2/24")
		ep.allowLocalDial = true
		routeRule := &testL3Rule{
			action: &R.RuleActionRoute{
				Outbound: ep.Tag(),
				RuleActionRouteOptions: R.RuleActionRouteOptions{
					OverrideAddress:           M.SocksaddrFrom(netip.MustParseAddr("172.16.3.2"), 0),
					OverridePort:              overridePort,
					UDPDisableDomainUnmapping: true,
				},
			},
		}
		router := &Router{
			ctx:          t.Context(),
			logger:       log.NewNOPFactory().NewLogger("router"),
			outbound:     &testL3OutboundManager{defaultOutbound: ep, outbounds: map[string]adapter.Outbound{ep.Tag(): ep}},
			dns:          &testL3DNSRouter{},
			dnsTransport: &testL3DNSTransportManager{},
			connection:   NewConnectionManager(t.Context(), logger.NOP()),
			rules:        []adapter.Rule{routeRule},
		}
		origDest := M.Socksaddr{Fqdn: "override-to-ip.local", Port: origPort}
		clientConn := newChannelPacketConn()
		defer clientConn.Close()
		clientConn.incoming <- testPacket{data: []byte("dom2ip"), dest: origDest}
		closed := make(chan struct{})
		router.RoutePacketConnectionEx(t.Context(), clientConn, adapter.InboundContext{
			Inbound:     "socks-in",
			InboundType: C.TypeSOCKS,
			Source:      M.ParseSocksaddr("127.0.0.1:46001"),
			Destination: origDest,
		}, func(error) { close(closed) })

		select {
		case reply := <-clientConn.outgoing:
			require.Equal(t, "dom2ip", string(reply.data))
			require.Equal(t, M.SocksaddrFrom(netip.MustParseAddr("172.16.3.2"), origPort), reply.dest, "must keep overridden IP and map port back to original port")
		case <-time.After(2 * time.Second):
			t.Fatal("timed out waiting for domain->IP override + udp_disable_domain_unmapping reply")
		}
		_ = clientConn.Close()
		<-closed
		require.Zero(t, ep.remoteListens.Load())
	})
}

type testConnectedBatch struct {
	dest     M.Socksaddr
	payloads [][]byte
}

type testBatchWaiterPacketConn struct {
	single           []testPacket
	batches          [][]testPacket
	connectedBatches []testConnectedBatch
	droppedCheck     []*buf.Buffer
}

func (c *testBatchWaiterPacketConn) ReadPacket(*buf.Buffer) (M.Socksaddr, error) {
	return M.Socksaddr{}, io.EOF
}
func (c *testBatchWaiterPacketConn) WritePacket(buffer *buf.Buffer, _ M.Socksaddr) error {
	buffer.Release()
	return nil
}
func (c *testBatchWaiterPacketConn) Close() error                     { return nil }
func (c *testBatchWaiterPacketConn) LocalAddr() net.Addr              { return &net.UDPAddr{} }
func (c *testBatchWaiterPacketConn) SetDeadline(time.Time) error      { return nil }
func (c *testBatchWaiterPacketConn) SetReadDeadline(time.Time) error  { return nil }
func (c *testBatchWaiterPacketConn) SetWriteDeadline(time.Time) error { return nil }
func (c *testBatchWaiterPacketConn) CreateReadWaiter() (N.PacketReadWaiter, bool) {
	return c, true
}
func (c *testBatchWaiterPacketConn) InitializeReadWaiter(N.ReadWaitOptions) bool { return false }
func (c *testBatchWaiterPacketConn) WaitReadPacket() (*buf.Buffer, M.Socksaddr, error) {
	if len(c.single) == 0 {
		return nil, M.Socksaddr{}, io.EOF
	}
	pkt := c.single[0]
	c.single = c.single[1:]
	b := buf.New()
	_, _ = b.Write(pkt.data)
	if string(pkt.data) != "ok-w" {
		c.droppedCheck = append(c.droppedCheck, b)
	}
	return b, pkt.dest, nil
}
func (c *testBatchWaiterPacketConn) CreatePacketBatchReadWaiter() (N.PacketBatchReadWaiter, bool) {
	return c, true
}
func (c *testBatchWaiterPacketConn) WaitReadPackets() ([]*buf.Buffer, []M.Socksaddr, error) {
	if len(c.batches) == 0 {
		return nil, nil, io.EOF
	}
	batch := c.batches[0]
	c.batches = c.batches[1:]
	bufs := make([]*buf.Buffer, len(batch))
	dests := make([]M.Socksaddr, len(batch))
	for i, pkt := range batch {
		b := buf.New()
		_, _ = b.Write(pkt.data)
		if string(pkt.data) != "mix-ok" {
			c.droppedCheck = append(c.droppedCheck, b)
		}
		bufs[i] = b
		dests[i] = pkt.dest
	}
	return bufs, dests, nil
}
func (c *testBatchWaiterPacketConn) CreateConnectedPacketBatchReadWaiter() (N.ConnectedPacketBatchReadWaiter, bool) {
	return c, true
}
func (c *testBatchWaiterPacketConn) WaitReadConnectedPackets() ([]*buf.Buffer, M.Socksaddr, error) {
	if len(c.connectedBatches) == 0 {
		return nil, M.Socksaddr{}, io.EOF
	}
	batch := c.connectedBatches[0]
	c.connectedBatches = c.connectedBatches[1:]
	bufs := make([]*buf.Buffer, len(batch.payloads))
	for i, data := range batch.payloads {
		b := buf.New()
		_, _ = b.Write(data)
		if string(data) != "cok1" && string(data) != "cok2" {
			c.droppedCheck = append(c.droppedCheck, b)
		}
		bufs[i] = b
	}
	return bufs, batch.dest, nil
}

type userAwareDNSRouter struct {
	adapter.DNSRouter
	access  sync.Mutex
	results map[string][]netip.Addr
	calls   map[string]int
}

func (r *userAwareDNSRouter) Lookup(ctx context.Context, _ string, _ adapter.DNSQueryOptions) ([]netip.Addr, error) {
	user := ""
	if metadata := adapter.ContextFrom(ctx); metadata != nil {
		user = metadata.User
	}
	r.access.Lock()
	defer r.access.Unlock()
	if r.calls == nil {
		r.calls = make(map[string]int)
	}
	r.calls[user]++
	return r.results[user], nil
}

func (r *userAwareDNSRouter) LookupReverseMapping(netip.Addr) (string, bool) { return "", false }

func TestPreMatchLocalHandoffIsolatesAuthUsers(t *testing.T) {
	t.Run("reassigned_ip_isolates_explicit_resolve_and_local_handoff", func(t *testing.T) {
		ep := newTestLocalFlowEndpoint("wg-out", "172.16.3.2/24")
		ep.allowLocalDial = true
		dnsRouter := &userAwareDNSRouter{
			results: map[string][]netip.Addr{
				"alice": {netip.MustParseAddr("172.16.3.2")},
				"bob":   {netip.MustParseAddr("203.0.113.50")},
			},
		}
		fakeStore := &testFakeIPStore{
			mapping: map[netip.Addr]string{
				netip.MustParseAddr("198.18.0.91"): "portal.internal",
			},
		}
		resolveRule := &testL3Rule{action: &R.RuleActionResolve{}}
		routeRule := &testL3Rule{action: &R.RuleActionRoute{Outbound: ep.Tag()}}
		router := &Router{
			ctx:          t.Context(),
			logger:       log.NewNOPFactory().NewLogger("router"),
			outbound:     &testL3OutboundManager{defaultOutbound: ep, outbounds: map[string]adapter.Outbound{ep.Tag(): ep}},
			dns:          dnsRouter,
			dnsTransport: &testFakeIPDNSTransportManager{fakeIP: &testFakeIPTransport{store: fakeStore}},
			rules:        []adapter.Rule{resolveRule, routeRule},
			connection:   NewConnectionManager(t.Context(), logger.NOP()),
		}

		src := M.ParseSocksaddr("10.8.0.2:41000")
		dest := M.ParseSocksaddr("198.18.0.91:8080")

		alicePre := router.PreMatch(adapter.InboundContext{
			Inbound:     "ovpn-server",
			InboundType: C.TypeOpenVPNServer,
			User:        "alice",
			Network:     N.NetworkTCP,
			Source:      src,
			Destination: dest,
		}, nil)
		require.Equal(t, adapter.PreMatchLocal, alicePre.Action)

		// Within the 5s handoff TTL, tunnel IP 10.8.0.2 is reassigned to bob.
		// Bob must NOT reuse alice's cached resolve snapshot or PreMatchLocal verdict.
		bobPre := router.PreMatch(adapter.InboundContext{
			Inbound:     "ovpn-server",
			InboundType: C.TypeOpenVPNServer,
			User:        "bob",
			Network:     N.NetworkTCP,
			Source:      src,
			Destination: dest,
		}, nil)
		require.Equal(t, adapter.PreMatchFlow, bobPre.Action)

		_, serverConn := net.Pipe()
		done := make(chan error, 1)
		router.RouteConnectionEx(t.Context(), serverConn, adapter.InboundContext{
			Inbound:     "ovpn-server",
			InboundType: C.TypeOpenVPNServer,
			User:        "bob",
			Source:      src,
			Destination: dest,
		}, func(err error) { done <- err })
		select {
		case err := <-done:
			require.False(t, adapter.IsLocalServiceError(err), "bob must not fail with alice's local handoff error")
		case <-time.After(2 * time.Second):
			t.Fatal("timed out waiting for bob L4 route")
		}
		require.Equal(t, int32(1), ep.remoteDials.Load(), "bob must dial remote target instead of reusing alice's local handoff")
		require.Equal(t, 1, dnsRouter.calls["alice"])
		require.GreaterOrEqual(t, dnsRouter.calls["bob"], 2)
	})

	t.Run("reassigned_ip_isolates_stale_ip_literal_fail_closed", func(t *testing.T) {
		ep := newTestLocalFlowEndpoint("wg-out", "172.16.3.2/24")
		ep.allowLocalDial = true
		router := &Router{
			ctx:          t.Context(),
			logger:       log.NewNOPFactory().NewLogger("router"),
			outbound:     &testL3OutboundManager{defaultOutbound: ep, outbounds: map[string]adapter.Outbound{ep.Tag(): ep}},
			dns:          &testL3DNSRouter{},
			dnsTransport: &testL3DNSTransportManager{},
			connection:   NewConnectionManager(t.Context(), logger.NOP()),
		}

		src := M.ParseSocksaddr("10.8.0.2:41001")
		dest := M.ParseSocksaddr("172.16.3.2:8080")

		aliceFirst := router.PreMatch(adapter.InboundContext{
			Inbound:     "ovpn-server",
			InboundType: C.TypeOpenVPNServer,
			User:        "alice",
			Network:     N.NetworkTCP,
			Source:      src,
			Destination: dest,
		}, nil)
		require.Equal(t, adapter.PreMatchLocal, aliceFirst.Action)

		// Withdraw local IP from endpoint.
		ep.localAddresses = adapter.EndpointLocalAddresses{}

		// Alice's repeated PreMatch fails closed.
		aliceSecond := router.PreMatch(adapter.InboundContext{
			Inbound:     "ovpn-server",
			InboundType: C.TypeOpenVPNServer,
			User:        "alice",
			Network:     N.NetworkTCP,
			Source:      src,
			Destination: dest,
		}, nil)
		require.Equal(t, adapter.PreMatchReject, aliceSecond.Action)

		// Bob on the reassigned IP does not inherit alice's stale handoff.
		bobFirst := router.PreMatch(adapter.InboundContext{
			Inbound:     "ovpn-server",
			InboundType: C.TypeOpenVPNServer,
			User:        "bob",
			Network:     N.NetworkTCP,
			Source:      src,
			Destination: dest,
		}, nil)
		require.Equal(t, adapter.PreMatchFlow, bobFirst.Action)
	})
}

type routeOnlyEndpointDNSRouter struct {
	adapter.DNSRouter
	routeOnlyAddrs []netip.Addr
	endpointAddrs  []netip.Addr
	routeLookups   int
	innerLookups   int
}

func (r *routeOnlyEndpointDNSRouter) Lookup(_ context.Context, _ string, options adapter.DNSQueryOptions) ([]netip.Addr, error) {
	if options.Strategy == C.DomainStrategyIPv4Only {
		r.innerLookups++
		return r.endpointAddrs, nil
	}
	r.routeLookups++
	return r.routeOnlyAddrs, nil
}

func (r *routeOnlyEndpointDNSRouter) LookupReverseMapping(netip.Addr) (string, bool) {
	return "", false
}

func TestPreMatchRouteOnlyResolvesViaEndpointAndHandsOffLocal(t *testing.T) {
	ep := newTestLocalFlowEndpoint("wg-out", "172.16.3.2/24")
	ep.queryOptions = adapter.DNSQueryOptions{Strategy: C.DomainStrategyIPv4Only}

	dnsRouter := &routeOnlyEndpointDNSRouter{
		routeOnlyAddrs: []netip.Addr{netip.MustParseAddr("198.51.100.42")},
		endpointAddrs:  []netip.Addr{netip.MustParseAddr("172.16.3.2")},
	}
	fakeStore := &testFakeIPStore{
		mapping: map[netip.Addr]string{netip.MustParseAddr("198.18.0.42"): "self.internal"},
	}

	routeRule := &testL3Rule{
		action: &R.RuleActionRoute{Outbound: "wg-out"},
	}
	router := &Router{
		ctx:          t.Context(),
		logger:       log.NewNOPFactory().NewLogger("router"),
		outbound:     &testL3OutboundManager{defaultOutbound: ep, outbounds: map[string]adapter.Outbound{ep.Tag(): ep}},
		dns:          dnsRouter,
		dnsTransport: &testFakeIPDNSTransportManager{fakeIP: &testFakeIPTransport{store: fakeStore}},
		rules: []adapter.Rule{
			&testL3Rule{action: &R.RuleActionResolve{RouteOnly: true}},
			routeRule,
		},
	}

	src := M.ParseSocksaddr("172.18.0.1:52000")
	pktDest := M.ParseSocksaddr("198.18.0.42:8080")
	pre := router.PreMatch(adapter.InboundContext{
		Inbound:     "tun-in",
		InboundType: C.TypeTun,
		Network:     N.NetworkTCP,
		Source:      src,
		Destination: pktDest,
	}, nil)
	require.Equal(t, adapter.PreMatchLocal, pre.Action)
	require.Same(t, ep, pre.Outbound)
	require.Equal(t, 1, dnsRouter.routeLookups, "route_only resolve should run once during PreMatch")
	require.Equal(t, 1, dnsRouter.innerLookups, "endpoint inner resolver must discard route_only IP and resolve self.internal")

	handoffKey := newPreMatchLocalHandoffKey("tun-in", "", N.NetworkTCP, src, pktDest, 0)
	cachedRecords, handoffID := router.peekValidResolveRecords(handoffKey)
	require.NotZero(t, handoffID)
	require.Len(t, cachedRecords, 1)
	require.True(t, cachedRecords[0].routeOnly)

	l4Meta := adapter.InboundContext{
		Inbound:     "tun-in",
		InboundType: C.TypeTun,
		Network:     N.NetworkTCP,
		Source:      src,
		Destination: M.ParseSocksaddr("self.internal:8080"),
		FakeIP:      true,
	}
	reused, _ := applyCachedResolve(&l4Meta, 0, &R.RuleActionResolve{RouteOnly: true}, cachedRecords)
	require.True(t, reused)
	require.True(t, l4Meta.DestinationAddressesRouteOnly)
	require.Equal(t, []netip.Addr{netip.MustParseAddr("198.51.100.42")}, l4Meta.DestinationAddresses)

	chain, entry, matched, stale := router.consumePreMatchLocalHandoff(&l4Meta, handoffKey, handoffID, ep)
	require.True(t, matched)
	require.False(t, stale)
	require.Equal(t, []adapter.Outbound{ep}, chain)
	require.Equal(t, netip.MustParseAddr("172.16.3.2"), entry.address)
	require.Equal(t, []netip.Addr{netip.MustParseAddr("172.16.3.2")}, l4Meta.DestinationAddresses)
	require.False(t, l4Meta.DestinationAddressesRouteOnly)
	require.Equal(t, uint8(4), l4Meta.IPVersion)
}

func TestPreMatchSingleLabelConsistentHashAndStickySessionsAcrossOutboundResolve(t *testing.T) {
	for _, strategy := range []string{group.StrategyConsistentHashing, group.StrategyStickySessions} {
		t.Run(strategy, func(t *testing.T) {
			epA := newTestLocalFlowEndpoint("wg-a", "172.16.3.2/24")
			epB := newTestLocalFlowEndpoint("wg-b", "172.16.4.2/24")
			epA.queryOptions = adapter.DNSQueryOptions{Strategy: C.DomainStrategyIPv4Only}
			epB.queryOptions = adapter.DNSQueryOptions{Strategy: C.DomainStrategyIPv4Only}

			manager := &testL3OutboundManager{
				outbounds: map[string]adapter.Outbound{
					epA.Tag(): epA,
					epB.Tag(): epB,
				},
			}
			history := urltest.NewHistoryStorage()
			history.StoreURLTestHistory(epA.Tag(), &adapter.URLTestHistory{Delay: 10})
			history.StoreURLTestHistory(epB.Tag(), &adapter.URLTestHistory{Delay: 20})
			ctx := service.ContextWith[adapter.OutboundManager](t.Context(), manager)
			ctx = service.ContextWithPtr(ctx, history)

			rawLB, err := group.NewLoadBalance(ctx, nil, logger.NOP(), "lb", option.LoadBalanceOutboundOptions{
				GroupCommonOption: option.GroupCommonOption{Outbounds: []option.OutboundReference{{Tag: epA.Tag()}, {Tag: epB.Tag()}}},
				Strategy:          strategy,
			})
			require.NoError(t, err)
			lb := rawLB.(*group.LoadBalance)
			scope := adapter.NewScope(ctx, logger.NOP())
			require.NoError(t, lb.Start(adapter.StartStateStart, scope))
			t.Cleanup(func() { require.NoError(t, scope.Close()) })
			manager.defaultOutbound = lb
			manager.outbounds[lb.Tag()] = lb

			fakeStore := &testFakeIPStore{
				mapping: map[netip.Addr]string{netip.MustParseAddr("198.18.0.77"): "intranet"},
			}

			// Try multiple resolved IPs so at least one would hash to the opposite bucket if commit re-hashed using DestinationAddresses[0].
			for _, ipStr := range []string{"192.0.2.10", "192.0.2.11", "198.51.100.7", "203.0.113.99"} {
				dnsRouter := &routeOnlyEndpointDNSRouter{
					routeOnlyAddrs: []netip.Addr{netip.MustParseAddr("198.51.100.250")},
					endpointAddrs:  []netip.Addr{netip.MustParseAddr(ipStr)},
				}
				router := &Router{
					ctx:          t.Context(),
					logger:       log.NewNOPFactory().NewLogger("router"),
					outbound:     manager,
					dns:          dnsRouter,
					dnsTransport: &testFakeIPDNSTransportManager{fakeIP: &testFakeIPTransport{store: fakeStore}},
					rules: []adapter.Rule{
						&testL3Rule{action: &R.RuleActionResolve{RouteOnly: true}},
						&testL3Rule{action: &R.RuleActionRoute{Outbound: lb.Tag()}},
					},
				}

				for _, network := range []string{N.NetworkTCP, N.NetworkUDP, N.NetworkICMP} {
					port := uint16(443)
					if network == N.NetworkICMP {
						port = 0
					}
					res := router.PreMatch(adapter.InboundContext{
						Inbound:     "tun-in",
						InboundType: C.TypeTun,
						Network:     network,
						Source:      M.ParseSocksaddrHostPort("172.18.0.1", port),
						Destination: M.SocksaddrFrom(netip.MustParseAddr("198.18.0.77"), port),
					}, nil)
					require.Equal(t, adapter.PreMatchFlow, res.Action, "strategy=%s ip=%s network=%s must not drift between peek and commit", strategy, ipStr, network)
					require.Equal(t, netip.AddrPortFrom(netip.MustParseAddr(ipStr), port), res.Destination)
				}
			}
		})
	}
}

type testPortFilteredLocalEndpoint struct {
	*testLocalAddressFlowEndpoint
	excludedPort uint16
	lookupAddrs  []netip.Addr
}

func (e *testPortFilteredLocalEndpoint) AllowsLocalSelfAccess(network string, destination netip.AddrPort) bool {
	if (network == N.NetworkTCP || network == N.NetworkUDP) && destination.Port() == e.excludedPort {
		return false
	}
	return true
}

func (e *testPortFilteredLocalEndpoint) LookupFlowDomain(_ context.Context, _ string) ([]netip.Addr, error) {
	return e.lookupAddrs, nil
}

func TestPreMatchLocalAddressTargetFilterPortException(t *testing.T) {
	localIP := netip.MustParseAddr("100.64.20.2")
	ep := &testPortFilteredLocalEndpoint{
		testLocalAddressFlowEndpoint: newTestLocalFlowEndpoint("nb0", "100.64.20.2/32"),
		excludedPort:                 5353,
		lookupAddrs:                  []netip.Addr{localIP},
	}
	fakeStore := &testFakeIPStore{
		mapping: map[netip.Addr]string{netip.MustParseAddr("198.18.0.88"): "self.netbird.cloud"},
	}
	router := &Router{
		ctx:          t.Context(),
		logger:       log.NewNOPFactory().NewLogger("router"),
		outbound:     &testL3OutboundManager{defaultOutbound: ep, outbounds: map[string]adapter.Outbound{"nb0": ep}},
		dns:          &testL3DNSRouter{},
		dnsTransport: &testFakeIPDNSTransportManager{fakeIP: &testFakeIPTransport{store: fakeStore}},
		rules: []adapter.Rule{
			&testL3Rule{action: &R.RuleActionRoute{Outbound: "nb0"}},
		},
	}

	// Regular TCP/UDP port on local IP -> PreMatchLocal.
	resLocalTCP := router.PreMatch(adapter.InboundContext{
		Inbound:     "tun-in",
		InboundType: C.TypeTun,
		Network:     N.NetworkTCP,
		Source:      M.ParseSocksaddrHostPort("172.18.0.1", 50000),
		Destination: M.SocksaddrFrom(localIP, 8080),
	}, nil)
	require.Equal(t, adapter.PreMatchLocal, resLocalTCP.Action)

	// Excluded DNS forwarder port (TCP/UDP) on local IP -> PreMatchFlow (stays on endpoint stack).
	for _, network := range []string{N.NetworkTCP, N.NetworkUDP} {
		resFwd := router.PreMatch(adapter.InboundContext{
			Inbound:     "tun-in",
			InboundType: C.TypeTun,
			Network:     network,
			Source:      M.ParseSocksaddrHostPort("172.18.0.1", 50001),
			Destination: M.SocksaddrFrom(localIP, 5353),
		}, nil)
		require.Equal(t, adapter.PreMatchFlow, resFwd.Action, "network=%s DNS forwarder port must remain PreMatchFlow", network)
	}

	// FakeIP resolved via FlowOutboundDomainLookup to local IP:
	// regular port -> PreMatchLocal, excluded DNS forwarder port -> PreMatchFlow.
	resFakeLocal := router.PreMatch(adapter.InboundContext{
		Inbound:     "tun-in",
		InboundType: C.TypeTun,
		Network:     N.NetworkTCP,
		Source:      M.ParseSocksaddrHostPort("172.18.0.1", 50002),
		Destination: M.ParseSocksaddrHostPort("198.18.0.88", 8080),
	}, nil)
	require.Equal(t, adapter.PreMatchLocal, resFakeLocal.Action)

	resFakeFwd := router.PreMatch(adapter.InboundContext{
		Inbound:     "tun-in",
		InboundType: C.TypeTun,
		Network:     N.NetworkUDP,
		Source:      M.ParseSocksaddrHostPort("172.18.0.1", 50003),
		Destination: M.ParseSocksaddrHostPort("198.18.0.88", 5353),
	}, nil)
	require.Equal(t, adapter.PreMatchFlow, resFakeFwd.Action)
	require.Equal(t, netip.AddrPortFrom(localIP, 5353), resFakeFwd.Destination)
}
