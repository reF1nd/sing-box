package wireguard

import (
	"context"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/adapter/endpoint"
	"github.com/sagernet/sing-box/common/dialer"
	"github.com/sagernet/sing-box/common/udpgso"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing-box/service/oomkiller"
	"github.com/sagernet/sing-box/transport/wireguard"
	tun "github.com/sagernet/sing-tun"
	"github.com/sagernet/sing/common"
	"github.com/sagernet/sing/common/bufio"
	E "github.com/sagernet/sing/common/exceptions"
	"github.com/sagernet/sing/common/logger"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"github.com/sagernet/sing/service"
)

var (
	_ adapter.OutboundWithPreferredRoutes = (*Endpoint)(nil)
	_ adapter.FlowOutboundDomainResolver  = (*Endpoint)(nil)
	_ adapter.InterfaceUpdateListener     = (*Endpoint)(nil)
	_ adapter.OutboundWithMultiplex       = (*Endpoint)(nil)
	_ adapter.OnDemandEndpoint            = (*Endpoint)(nil)
	_ adapter.OnDemandActivityHolder      = (*Endpoint)(nil)
	_ adapter.LocalAddressEndpoint        = (*Endpoint)(nil)
	_ dialer.PacketDialerWithDestination  = (*Endpoint)(nil)
)

func RegisterEndpoint(registry *endpoint.Registry) {
	endpoint.Register[option.WireGuardEndpointOptions](registry, C.TypeWireGuard, NewEndpoint)
}

type Endpoint struct {
	endpoint.Adapter
	ctx                  context.Context
	router               adapter.Router
	dnsRouter            adapter.DNSRouter
	logger               logger.ContextLogger
	localAddresses       []netip.Prefix
	localAddressSnapshot adapter.EndpointLocalAddresses
	system               bool
	network              adapter.NetworkManager
	endpoint             *wireguard.Endpoint
	onDemand             bool
	onDemandCtrl         *endpoint.OnDemandController
	bindAccess           sync.Mutex
	started              atomic.Bool
	startup              *endpoint.StartupCoordinator
	startupGraph         *endpoint.StartupGraph
	innerDNSQueryOptions adapter.DNSQueryOptions
}

func NewEndpoint(ctx context.Context, router adapter.Router, logger log.ContextLogger, tag string, options option.WireGuardEndpointOptions) (adapter.Endpoint, error) {
	if err := options.TCPCongestionControl.Validate(); err != nil {
		return nil, err
	}
	ep := &Endpoint{
		Adapter:              endpoint.NewAdapterWithDialerOptions(C.TypeWireGuard, tag, []string{N.NetworkTCP, N.NetworkUDP, N.NetworkICMP}, options.DialerOptions),
		ctx:                  ctx,
		router:               router,
		dnsRouter:            service.FromContext[adapter.DNSRouter](ctx),
		logger:               logger,
		localAddresses:       options.Address,
		localAddressSnapshot: endpoint.BuildLocalAddresses(options.Address, options.System),
		system:               options.System,
		onDemand:             options.OnDemand,
		startup:              endpoint.NewStartupCoordinator(tag),
		startupGraph:         endpoint.StartupGraphFromContext(ctx),
	}
	if options.Detour != "" && options.ListenPort != 0 {
		return nil, E.New("`listen_port` is conflict with `detour`")
	}
	outboundDialer, err := dialer.NewWithOptions(dialer.Options{
		Context: ctx,
		Options: options.DialerOptions,
		RemoteIsDomain: common.Any(options.Peers, func(it option.WireGuardPeer) bool {
			return !M.ParseAddr(it.Address).IsValid()
		}),
		ResolverOnDetour: true,
	})
	if err != nil {
		return nil, err
	}
	var udpTimeout time.Duration
	if options.UDPTimeout != 0 {
		udpTimeout = time.Duration(options.UDPTimeout)
	} else {
		udpTimeout = C.UDPTimeout
	}
	gso := options.System
	if options.GSO != nil {
		gso = *options.GSO
	}
	networkManager := service.FromContext[adapter.NetworkManager](ctx)
	ep.network = networkManager
	wgEndpoint, err := wireguard.NewEndpoint(wireguard.EndpointOptions{
		TCPCongestionControl: string(options.TCPCongestionControl),
		Context:              ctx,
		Logger:               logger,
		System:               options.System,
		GSO:                  gso,
		Handler:              ep,
		UDPTimeout:           udpTimeout,
		ICMPTimeout:          C.ICMPTimeout,
		UDPMapping:           tun.NATMapping(options.UDPMapping),
		UDPFiltering:         tun.NATFiltering(options.UDPFiltering),
		UDPNATMax:            options.UDPNATMax,
		InterfaceFinder:      networkManager.InterfaceFinder(),
		EgressPoolOptions: tun.UDPEgressPoolOptions{
			Logger:           logger,
			InterfaceFinder:  networkManager.InterfaceFinder(),
			InterfaceMonitor: networkManager.InterfaceMonitor(),
			IsExempt: func() bool {
				return networkManager.AutoRedirectOutputMark() != 0
			},
		},
		Dialer:        endpoint.WrapUnderlayDialer(outboundDialer, ep.startup.Node()),
		DisableUDPGSO: udpgso.Disabled(options.UDPGSO),
		CreateDialer: func(interfaceName string) N.Dialer {
			return common.Must1(dialer.NewDefault(ctx, option.DialerOptions{
				AbstractDialerOptions: option.AbstractDialerOptions{
					BindInterface: interfaceName,
				},
			}))
		},
		Tag:        tag,
		Name:       options.Name,
		MTU:        options.MTU,
		Address:    options.Address,
		PrivateKey: options.PrivateKey,
		ListenPort: options.ListenPort,
		ResolvePeer: func(resolveCtx context.Context, domain string) ([]netip.Addr, error) {
			return ep.dnsRouter.Lookup(endpoint.ContextWithStartupOwner(resolveCtx, ep.startup.Node()), domain, outboundDialer.(dialer.ResolveDialer).QueryOptions())
		},
		Peers: common.Map(options.Peers, func(it option.WireGuardPeer) wireguard.PeerOptions {
			return wireguard.PeerOptions{
				Endpoint:                    M.ParseSocksaddrHostPort(it.Address, it.Port),
				PublicKey:                   it.PublicKey,
				PreSharedKey:                it.PreSharedKey,
				AllowedIPs:                  it.AllowedIPs,
				PersistentKeepaliveInterval: it.PersistentKeepaliveInterval,
				Reserved:                    it.Reserved,
			}
		}),
		Workers: options.Workers,
		OnSystemPacket: func() {
			if ep.endpoint == nil {
				return
			}
			needsWake := ep.endpoint.NeedsWake()
			if ep.onDemand && ep.onDemandCtrl != nil {
				ep.onDemandCtrl.TouchPacket(needsWake)
			} else if needsWake {
				ep.endpoint.WakeForPacketAsync()
			}
		},
	})
	if err != nil {
		return nil, err
	}
	ep.endpoint = wgEndpoint
	ep.onDemandCtrl = endpoint.NewOnDemandController(endpoint.OnDemandOptions{
		Enabled:        options.OnDemand,
		ResumeOnPacket: true,
		Suspend: func() bool {
			ep.endpoint.SetIdle(true)
			return true
		},
		Resume: func() {
			ep.endpoint.SetIdle(false)
		},
		ResumePacket: ep.endpoint.WakeForPacket,
	})
	if options.InnerDomainResolver != nil {
		innerDNSOpts, err := dialer.NewInnerDNSQueryOptions(ctx, options.InnerDomainResolver)
		if err != nil {
			return nil, E.Cause(err, "inner domain resolver")
		}
		ep.innerDNSQueryOptions = innerDNSOpts
	}
	return ep, nil
}

func (w *Endpoint) Start(stage adapter.StartStage, scope *adapter.Scope) error {
	switch stage {
	case adapter.StartStateInitialize:
		err := w.endpoint.Initialize(oomkiller.MemoryPressure(w.ctx))
		if err != nil {
			return err
		}
		scope.Add(w.endpoint.Close)
		scope.Add(w.onDemandCtrl.Close)
		w.startup.Initialize(scope, w.logger, false, func() {
			w.endpoint.CancelPeerResolution()
			w.bindAccess.Lock()
			w.started.Store(false)
			w.bindAccess.Unlock()
		})
	case adapter.StartStateStart:
		err := w.endpoint.Start(false)
		if err != nil {
			return err
		}
		w.startup.MarkPrepared()
	case adapter.StartStatePostStart:
		err := w.ensureStarted(scope.Context())
		if err != nil {
			return err
		}
		w.startup.EnableInbound()
	}
	return nil
}

func (w *Endpoint) ensureStarted(ctx context.Context) error {
	if err := endpoint.CheckDirectSelf(ctx, w.startup.Node()); err != nil {
		return err
	}
	return w.startup.EnsureStarted(ctx, w.startupGraph, func(scope *adapter.Scope) error {
		err := w.endpoint.StartDevice()
		if err != nil {
			return err
		}
		w.started.Store(true)
		return nil
	})
}

func (w *Endpoint) beginUnderlayWait(ctx context.Context) (func(), error) {
	if endpoint.StartupOwnerFromContext(ctx) == nil {
		return func() {}, nil
	}
	return w.startupGraph.BeginWait(ctx, w.startup.Node())
}

func (w *Endpoint) MultiplexEnabled() bool {
	return true
}

func (w *Endpoint) InterfaceUpdated(ctx context.Context) {
	if !w.started.Load() {
		return
	}
	go w.updateBind(ctx)
}

func (w *Endpoint) OnDemand() bool {
	return w.onDemand
}

func (w *Endpoint) SetKeepIdleConnections(keep bool) {
	w.onDemandCtrl.SetKeepIdleConnections(keep)
}

func (w *Endpoint) AcquireOnDemandActivity(ctx context.Context) (func(), error) {
	return w.onDemandCtrl.Acquire(ctx)
}

func (w *Endpoint) HoldOnDemandActivity() func() {
	return w.onDemandCtrl.Hold()
}

func (w *Endpoint) updateBind(ctx context.Context) {
	w.bindAccess.Lock()
	defer w.bindAccess.Unlock()
	if ctx.Err() != nil || !w.started.Load() {
		return
	}
	err := w.endpoint.BindUpdate()
	if err != nil {
		w.logger.Error(E.Cause(err, "update WireGuard bind after network change"))
	}
}

func (w *Endpoint) PreMatchFlow(network string, destination netip.Addr) adapter.PreMatchAction {
	return adapter.PreMatchFlow
}

func (w *Endpoint) LocalAddresses() adapter.EndpointLocalAddresses {
	if !w.started.Load() {
		return adapter.EndpointLocalAddresses{}
	}
	return w.localAddressSnapshot
}

func (w *Endpoint) FlowDomainResolveOptions() adapter.DNSQueryOptions {
	return w.innerDNSQueryOptions
}

func (w *Endpoint) PortAddresses() (netip.Addr, netip.Addr) {
	return w.endpoint.PortAddresses()
}

func (w *Endpoint) PortMTU() uint32 {
	return w.endpoint.PortMTU()
}

func (w *Endpoint) UpstreamPort() any {
	return w.endpoint
}

func (w *Endpoint) AttachReturn(returnPath tun.Return) error {
	return w.endpoint.AttachReturn(returnPath)
}

func (w *Endpoint) DetachReturn(returnPath tun.Return) error {
	return w.endpoint.DetachReturn(returnPath)
}

func (w *Endpoint) JudgeFlow(network uint8, source netip.AddrPort, destination netip.AddrPort, firstPacket []byte) tun.FlowVerdict {
	if !w.startup.InboundReady() {
		return tun.FlowVerdict{Action: tun.ActionAccept}
	}
	for _, localPrefix := range w.localAddresses {
		if destination.Addr() == localPrefix.Addr() {
			if w.system {
				return tun.FlowVerdict{Action: tun.ActionAccept}
			}
			return adapter.JudgeHostFlow(w.ctx, w.network, w.logger, network, source, destination)
		}
	}
	return adapter.JudgeFlow(w.router, adapter.InboundContext{Inbound: w.Tag(), InboundType: w.Type()}, network, source, destination, firstPacket)
}

func (w *Endpoint) NewDNSPacket(payload []byte, source M.Socksaddr, destination M.Socksaddr, writer N.PacketWriter) {
	if !w.startup.InboundReady() {
		return
	}
	ctx := log.ContextWithNewID(w.ctx)
	var metadata adapter.InboundContext
	metadata.Inbound = w.Tag()
	metadata.InboundType = w.Type()
	metadata.Network = N.NetworkUDP
	metadata.Source = source
	metadata.Destination = destination
	metadata.Protocol = C.ProtocolDNS
	w.logger.InfoContext(ctx, "inbound DNS packet from ", source)
	w.router.HijackDNSPacket(ctx, payload, writer, metadata)
}

func (w *Endpoint) WritePackets(packets [][]byte) error {
	if !w.started.Load() {
		return E.New("WireGuard is not ready yet")
	}
	if w.onDemand {
		w.onDemandCtrl.TouchPacket(false)
	}
	return w.endpoint.WritePackets(packets)
}

func (w *Endpoint) NewConnectionEx(ctx context.Context, conn net.Conn, source M.Socksaddr, destination M.Socksaddr, onClose N.CloseHandlerFunc) {
	if !w.startup.InboundReady() {
		N.CloseOnHandshakeFailure(conn, onClose, E.New("WireGuard inbound is not ready yet"))
		return
	}
	var metadata adapter.InboundContext
	metadata.Inbound = w.Tag()
	metadata.InboundType = w.Type()
	metadata.Source = source
	for _, localPrefix := range w.localAddresses {
		if destination.Addr == localPrefix.Addr() {
			metadata.OriginDestination = destination
			if destination.Addr.Is4() {
				destination.Addr = netip.AddrFrom4([4]uint8{127, 0, 0, 1})
			} else {
				destination.Addr = netip.IPv6Loopback()
			}
			break
		}
	}
	metadata.Destination = destination
	w.logger.InfoContext(ctx, "inbound connection from ", source)
	w.logger.InfoContext(ctx, "inbound connection to ", metadata.Destination)
	w.router.RouteConnectionEx(ctx, conn, metadata, onClose)
}

func (w *Endpoint) NewPacketConnectionEx(ctx context.Context, conn N.PacketConn, source M.Socksaddr, destination M.Socksaddr, onClose N.CloseHandlerFunc) {
	if !w.startup.InboundReady() {
		N.CloseOnHandshakeFailure(conn, onClose, E.New("WireGuard inbound is not ready yet"))
		return
	}
	var metadata adapter.InboundContext
	metadata.Inbound = w.Tag()
	metadata.InboundType = w.Type()
	metadata.Source = source
	metadata.Destination = destination
	for _, localPrefix := range w.localAddresses {
		if destination.Addr == localPrefix.Addr() {
			metadata.OriginDestination = destination
			if destination.Addr.Is4() {
				metadata.Destination.Addr = netip.AddrFrom4([4]uint8{127, 0, 0, 1})
			} else {
				metadata.Destination.Addr = netip.IPv6Loopback()
			}
			conn = bufio.NewNATPacketConn(bufio.NewNetPacketConn(conn), metadata.OriginDestination, metadata.Destination)
		}
	}
	w.logger.InfoContext(ctx, "inbound packet connection from ", source)
	w.logger.InfoContext(ctx, "inbound packet connection to ", destination)
	w.router.RoutePacketConnectionEx(ctx, conn, metadata, onClose)
}

func (w *Endpoint) DialContext(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, error) {
	switch network {
	case N.NetworkTCP:
		w.logger.InfoContext(ctx, "outbound connection to ", destination)
	case N.NetworkUDP:
		w.logger.InfoContext(ctx, "outbound packet connection to ", destination)
	}
	if err := endpoint.CheckDirectSelf(ctx, w.startup.Node()); err != nil {
		return nil, err
	}
	if conn, handled, err := endpoint.TryLocalDial(ctx, w.ctx, w, network, destination); handled {
		return conn, err
	}
	release, err := w.onDemandCtrl.Acquire(ctx)
	if err != nil {
		return nil, err
	}
	conn, isLocal, err := w.dialContext(ctx, network, destination)
	if err != nil {
		release()
		return nil, err
	}
	if isLocal {
		release()
		return conn, nil
	}
	return w.onDemandCtrl.WrapConn(conn, release), nil
}

func (w *Endpoint) dialContext(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, bool, error) {
	if err := w.ensureStarted(ctx); err != nil {
		return nil, false, err
	}
	localDialer := endpoint.NewLocalAwareDialer(w.ctx, w, w.endpoint)
	if destination.IsDomain() {
		destinationAddresses, err := w.dnsRouter.Lookup(ctx, destination.Fqdn, w.innerDNSQueryOptions)
		if err != nil {
			return nil, false, err
		}
		releaseWait, err := w.beginUnderlayWait(ctx)
		if err != nil {
			return nil, false, err
		}
		defer releaseWait()
		conn, err := N.DialSerial(ctx, localDialer, network, destination, destinationAddresses)
		return conn, err == nil && localDialer.UsedLocal(), err
	} else if !destination.Addr.IsValid() {
		return nil, false, E.New("invalid destination: ", destination)
	}
	if conn, handled, err := endpoint.TryLocalDial(ctx, w.ctx, w, network, destination); handled {
		return conn, err == nil, err
	}
	releaseWait, err := w.beginUnderlayWait(ctx)
	if err != nil {
		return nil, false, err
	}
	defer releaseWait()
	conn, err := w.endpoint.DialContext(ctx, network, destination)
	return conn, false, err
}

func (w *Endpoint) ListenPacketWithDestination(ctx context.Context, destination M.Socksaddr) (net.PacketConn, netip.Addr, error) {
	w.logger.InfoContext(ctx, "outbound packet connection to ", destination)
	if err := endpoint.CheckDirectSelf(ctx, w.startup.Node()); err != nil {
		return nil, netip.Addr{}, err
	}
	if packetConn, destinationAddress, handled, err := endpoint.TryLocalListenPacket(ctx, w.ctx, w, destination); handled {
		return packetConn, destinationAddress, err
	}
	release, err := w.onDemandCtrl.Acquire(ctx)
	if err != nil {
		return nil, netip.Addr{}, err
	}
	packetConn, destinationAddress, isLocal, err := w.listenPacketWithDestination(ctx, destination)
	if err != nil {
		release()
		return nil, netip.Addr{}, err
	}
	if isLocal {
		release()
		return packetConn, destinationAddress, nil
	}
	return w.onDemandCtrl.WrapPacketConn(packetConn, release), destinationAddress, nil
}

func (w *Endpoint) listenPacketWithDestination(ctx context.Context, destination M.Socksaddr) (net.PacketConn, netip.Addr, bool, error) {
	if err := w.ensureStarted(ctx); err != nil {
		return nil, netip.Addr{}, false, err
	}
	localDialer := endpoint.NewLocalAwareDialer(w.ctx, w, w.endpoint)
	if destination.IsDomain() {
		destinationAddresses, err := w.dnsRouter.Lookup(ctx, destination.Fqdn, w.innerDNSQueryOptions)
		if err != nil {
			return nil, netip.Addr{}, false, err
		}
		releaseWait, err := w.beginUnderlayWait(ctx)
		if err != nil {
			return nil, netip.Addr{}, false, err
		}
		defer releaseWait()
		packetConn, destinationAddress, err := N.ListenSerial(ctx, localDialer, destination, destinationAddresses)
		if err != nil {
			return nil, netip.Addr{}, false, err
		}
		if localDialer.UsedLocal() {
			return packetConn, destinationAddress, true, nil
		}
		return endpoint.WrapRemotePacketConn(w.logger, w, packetConn), destinationAddress, false, nil
	}
	if packetConn, destinationAddress, handled, err := endpoint.TryLocalListenPacket(ctx, w.ctx, w, destination); handled {
		return packetConn, destinationAddress, err == nil, err
	}
	releaseWait, err := w.beginUnderlayWait(ctx)
	if err != nil {
		return nil, netip.Addr{}, false, err
	}
	defer releaseWait()
	packetConn, err := w.endpoint.ListenPacket(ctx, destination)
	if err != nil {
		return nil, netip.Addr{}, false, err
	}
	if destination.IsIP() {
		return endpoint.WrapRemotePacketConn(w.logger, w, packetConn), destination.Addr, false, nil
	}
	return endpoint.WrapRemotePacketConn(w.logger, w, packetConn), netip.Addr{}, false, nil
}

func (w *Endpoint) ListenPacket(ctx context.Context, destination M.Socksaddr) (net.PacketConn, error) {
	packetConn, destinationAddress, err := w.ListenPacketWithDestination(ctx, destination)
	if err != nil {
		return nil, err
	}
	if destinationAddress.IsValid() && destination != M.SocksaddrFrom(destinationAddress, destination.Port) {
		return bufio.NewNATPacketConn(bufio.NewPacketConn(packetConn), M.SocksaddrFrom(destinationAddress, destination.Port), destination), nil
	}
	return packetConn, nil
}

func (w *Endpoint) PreferredDomain(metadata *adapter.InboundContext, domain string) bool {
	return false
}

func (w *Endpoint) PreferredAddress(metadata *adapter.InboundContext, address netip.Addr) bool {
	if !w.started.Load() {
		return false
	}
	return w.endpoint.Lookup(address) != nil
}
