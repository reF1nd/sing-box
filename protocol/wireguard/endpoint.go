package wireguard

import (
	"context"
	"errors"
	"io"
	"net"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/adapter/endpoint"
	"github.com/sagernet/sing-box/common/dialer"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing-box/service/oomkiller"
	"github.com/sagernet/sing-box/service/powerreport"
	"github.com/sagernet/sing-box/transport/device"
	"github.com/sagernet/sing-tun"
	"github.com/sagernet/sing-tun/gtcpip/header"
	"github.com/sagernet/sing-wireguard"
	"github.com/sagernet/sing-wireguard/udp"
	"github.com/sagernet/sing/common"
	"github.com/sagernet/sing/common/buf"
	"github.com/sagernet/sing/common/bufio"
	"github.com/sagernet/sing/common/control"
	E "github.com/sagernet/sing/common/exceptions"
	"github.com/sagernet/sing/common/logger"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"github.com/sagernet/sing/common/x/list"
	"github.com/sagernet/sing/service"
	"github.com/sagernet/sing/service/pause"

	"go4.org/netipx"
)

const (
	networkPauseGracePeriod = time.Second
	maxPendingWakePackets   = 64
	wireGuardCycleErrorTTL  = 5 * time.Second
)

type pendingWakePacket struct {
	peer   *wireguard.Peer[struct{}]
	buffer *buf.Buffer
}

type wireGuardCycleError struct {
	err error
	at  time.Time
}

var errNetworkPaused = E.New("network is paused")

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
	onDemand             bool
	suspended            atomic.Bool
	network              adapter.NetworkManager
	outboundDialer       N.Dialer
	udpDialer            *dialer.DefaultDialer
	watchBind            bool
	privateKey           [32]byte
	listenPort           uint16
	workers              int
	peers                []peerConfig
	explicitRouting      bool
	hasDomainPeer        bool
	deviceOptions        device.Options
	device               device.Device
	wgDevice             *wireguard.Device[struct{}]
	link                 *udp.Link[struct{}]
	pause                pause.Manager
	pauseCallback        *list.Element[pause.Callback]
	stateAccess          sync.Mutex
	active               bool
	onDemandCtrl         *endpoint.OnDemandController
	wakeNeeded           atomic.Bool
	bindAccess           sync.Mutex
	started              atomic.Bool
	startup              *endpoint.StartupCoordinator
	startupGraph         *endpoint.StartupGraph
	testStartDevice      func(*adapter.Scope) error
	innerDNSQueryOptions adapter.DNSQueryOptions
	wakeInFlight         atomic.Bool
	pendingWakeAccess    sync.Mutex
	pendingWakeQueue     []pendingWakePacket
	pendingWakeClosed    bool
	pendingWakeActive    atomic.Bool
	packetConnsAccess    sync.Mutex
	packetConns          map[*peerPacketConn]struct{}
	packetConnsClosed    bool
	cycleAccess          sync.Mutex
	cycleUpdated         chan struct{}
	underlayCycleError   wireGuardCycleError
	peerCycleErrors      map[string]wireGuardCycleError
	pauseAccess          sync.Mutex
	pauseUpdated         chan struct{}
	done                 chan struct{}
	closeOnce            sync.Once
	closeErr             error
}

type peerConfig struct {
	tag      string
	peer     *wireguard.Peer[struct{}]
	stack    *peerStack
	options  wireguard.PeerOptions
	address  M.Socksaddr
	reserved [3]byte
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
		listenPort:           options.ListenPort,
		workers:              options.Workers,
		startup:              endpoint.NewStartupCoordinator(tag),
		startupGraph:         endpoint.StartupGraphFromContext(ctx),
		cycleUpdated:         make(chan struct{}),
		pauseUpdated:         make(chan struct{}),
		done:                 make(chan struct{}),
	}
	if options.Detour.Tag != "" && options.ListenPort != 0 {
		return nil, E.New("`listen_port` is conflict with `detour`")
	}
	outboundDialer, err := dialer.NewWithOptions(dialer.Options{
		Context: ctx,
		Options: options.DialerOptions,
		RemoteIsDomain: common.Any(options.Peers, func(it option.WireGuardPeer) bool {
			return it.Address != "" && !M.ParseAddr(it.Address).IsValid()
		}),
		ResolverOnDetour: true,
	})
	if err != nil {
		return nil, err
	}
	ep.outboundDialer = outboundDialer
	if options.Detour.Tag == "" {
		ep.udpDialer, err = dialer.NewDefault(ctx, options.DialerOptions)
		if err != nil {
			return nil, err
		}
		ep.watchBind = options.NetNs != "" || ep.udpDialer.BindInterface() != ""
	}
	if options.PrivateKey == "" {
		return nil, E.New("missing private key")
	}
	ep.privateKey, err = wireguard.ParseKey(options.PrivateKey)
	if err != nil {
		return nil, E.Cause(err, "parse private key")
	}
	for peerIndex, rawPeer := range options.Peers {
		if rawPeer.AllowedIPs != nil && len(rawPeer.AllowedIPs) == 0 {
			return nil, E.New("missing allowed ips for peer ", peerIndex)
		}
		if len(rawPeer.AllowedIPs) > 0 {
			ep.explicitRouting = true
			for prefixIndex, prefix := range rawPeer.AllowedIPs {
				if !prefix.IsValid() {
					return nil, E.New("invalid allowed ip for peer ", peerIndex, " at index ", prefixIndex)
				}
			}
		}
	}
	var udpTimeout time.Duration
	if options.UDPTimeout != 0 {
		udpTimeout = time.Duration(options.UDPTimeout)
	} else {
		udpTimeout = C.UDPTimeout
	}
	peerTags := make(map[string]bool)
	for peerIndex, rawPeer := range options.Peers {
		if rawPeer.Tag != "" {
			if peerTags[rawPeer.Tag] {
				return nil, E.New("duplicate WireGuard peer tag: ", rawPeer.Tag)
			}
			peerTags[rawPeer.Tag] = true
		}
		hasAllowedIPs := len(rawPeer.AllowedIPs) > 0
		if ep.explicitRouting && !hasAllowedIPs && rawPeer.Tag == "" {
			return nil, E.New("missing tag for WireGuard peer ", peerIndex, " without allowed_ips")
		}
		peer := peerConfig{
			tag: rawPeer.Tag,
			options: wireguard.PeerOptions{
				AllowedIPs:          rawPeer.AllowedIPs,
				PersistentKeepalive: time.Duration(rawPeer.PersistentKeepaliveInterval) * time.Second,
			},
			address: M.ParseSocksaddrHostPort(rawPeer.Address, rawPeer.Port),
		}
		peer.options.PublicKey, err = wireguard.ParseKey(rawPeer.PublicKey)
		if err != nil {
			return nil, E.Cause(err, "parse public key for peer ", peerIndex)
		}
		if rawPeer.PreSharedKey != "" {
			peer.options.PreSharedKey, err = wireguard.ParseKey(rawPeer.PreSharedKey)
			if err != nil {
				return nil, E.Cause(err, "parse pre shared key for peer ", peerIndex)
			}
		}
		switch {
		case !ep.explicitRouting && peerIndex == 0:
			peer.options.AllowedIPs = []netip.Prefix{
				netip.PrefixFrom(netip.IPv4Unspecified(), 0),
				netip.PrefixFrom(netip.IPv6Unspecified(), 0),
			}
		case !ep.explicitRouting || !hasAllowedIPs:
			peer.stack = newPeerStack(ep, peer.address, false)
		case rawPeer.Tag != "":
			peer.stack = newPeerStack(ep, peer.address, true)
		}
		if len(rawPeer.Reserved) > 0 {
			if len(rawPeer.Reserved) != 3 {
				return nil, E.New("invalid reserved value for peer ", peerIndex, ", required 3 bytes, got ", len(rawPeer.Reserved))
			}
			peer.reserved = [3]byte(rawPeer.Reserved)
		}
		if peer.address.IsDomain() {
			ep.hasDomainPeer = true
		}
		ep.peers = append(ep.peers, peer)
	}
	var allowedPrefixBuilder netipx.IPSetBuilder
	for _, peer := range ep.peers {
		for _, prefix := range peer.options.AllowedIPs {
			allowedPrefixBuilder.AddPrefix(prefix)
		}
	}
	allowedIPSet, err := allowedPrefixBuilder.IPSet()
	if err != nil {
		return nil, err
	}
	mtu := options.MTU
	if mtu == 0 {
		mtu = 1408
	}
	gso := options.System
	if options.GSO != nil {
		gso = *options.GSO
	}
	networkManager := service.FromContext[adapter.NetworkManager](ctx)
	ep.network = networkManager
	ep.deviceOptions = device.Options{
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
		Name:                 options.Name,
		NamePrefix:           "wg",
		MTU:                  mtu,
		Configuration: device.Configuration{
			MTU:     mtu,
			Address: options.Address,
			Routes:  allowedIPSet.Prefixes(),
		},
	}
	ep.onDemandCtrl = endpoint.NewOnDemandController(endpoint.OnDemandOptions{
		Enabled:        options.OnDemand,
		ResumeOnPacket: true,
		Suspend: func() bool {
			ep.setIdle(true)
			return true
		},
		Resume: func() {
			ep.setIdle(false)
		},
		ResumePacket: ep.wakeForPacket,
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

func (w *Endpoint) initialize() error {
	wgDevice, err := wireguard.NewDevice(wireguard.Options[struct{}]{
		Logger:     w.logger,
		PrivateKey: w.privateKey,
		MTU:        int(w.deviceOptions.MTU),
		Workers:    w.workers,
		WriteInbound: func(_ *wireguard.Peer[struct{}], packetBuffers []*buf.Buffer) error {
			return w.device.WriteInboundBuffers(packetBuffers)
		},
		NewOutboundQueue: func(write func(packetBuffers []*buf.Buffer)) io.Closer {
			return w.device.NewOutboundQueue(func(packetBuffers []*buf.Buffer) {
				if w.enqueuePendingWakeBuffers(packetBuffers) {
					return
				}
				w.onOutboundPacket()
				write(packetBuffers)
			})
		},
	})
	if err != nil {
		return E.Cause(err, "create WireGuard device")
	}
	deviceOptions := w.deviceOptions
	deviceOptions.MemoryPressure = oomkiller.MemoryPressure(w.ctx)
	deviceOptions.PacketFrontHeadroom = wgDevice.FrontHeadroom()
	deviceOptions.PacketRearHeadroom = wgDevice.RearHeadroom()
	deviceOptions.RouteByDestination = func(destination netip.Addr) *tun.OutboundQueue {
		queue := wgDevice.OutboundQueue(destination)
		if queue == nil {
			return nil
		}
		return queue.(*tun.OutboundQueue)
	}
	tunnelDevice, err := device.New(deviceOptions)
	if err != nil {
		wgDevice.Close()
		return E.Cause(err, "create tunnel device")
	}
	tunnelDevice.SetPacketWriter(w.writePacketBuffers)
	w.device = tunnelDevice
	w.wgDevice = wgDevice
	w.link = w.newLink(wgDevice)
	peers := make([]wireguard.PeerOptions, len(w.peers))
	for i, peer := range w.peers {
		peers[i] = peer.options
		peers[i].Endpoint = w.link.Endpoint(peer.address, peer.reserved)
	}
	err = wgDevice.SetPeers(peers, func(index int, peer *wireguard.Peer[struct{}]) {
		w.peers[index].peer = peer
		if stack := w.peers[index].stack; stack != nil {
			stack.peer = peer
			peer.SetUnmatchedReceiver(stack.writeInbound)
		}
	})
	if err != nil {
		return E.Errors(err, w.link.Close(), tunnelDevice.Close())
	}
	return nil
}

func (w *Endpoint) newLink(wgDevice *wireguard.Device[struct{}]) *udp.Link[struct{}] {
	options := udp.Options{
		Logger:        w.logger,
		FrontHeadroom: tun.MaxReturnHeadroom,
		Lookup: func(ctx context.Context, domain string) ([]netip.Addr, error) {
			addresses, err := w.dnsRouter.Lookup(endpoint.ContextWithStartupOwner(ctx, w.startup.Node()), domain, w.outboundDialer.(dialer.ResolveDialer).QueryOptions())
			if err != nil {
				if endpoint.IsStartupFastFailError(err) {
					w.setPeerCycleError(domain, err)
				}
				return nil, err
			}
			w.clearPeerCycleError(domain)
			return addresses, nil
		},
	}
	if w.udpDialer == nil {
		options.UDPDetour = &wireGuardUnderlayDialer{
			Dialer:   endpoint.WrapUnderlayDialer(w.outboundDialer, w.startup.Node()),
			endpoint: w,
		}
		return udp.NewLink(w.ctx, wgDevice, options, w.listenPort)
	}
	options.UDPListener = w.udpDialer
	powerManager := service.FromContext[*powerreport.Manager](w.ctx)
	if powerManager != nil {
		recorder := powerManager.Recorder()
		if recorder != nil {
			attribution := &powerreport.Attribution{Endpoint: w.Tag()}
			counter := recorder.TrafficCounter(powerreport.TrafficEndpoint, w.Tag())
			options.OnActivity = func(inbound bool, firstSize int, total int64) {
				if inbound {
					counter.CountIn(total)
					recorder.Touch(powerreport.DirectionInbound, firstSize, attribution)
				} else {
					counter.CountOut(total)
					recorder.Touch(powerreport.DirectionOutbound, firstSize, attribution)
				}
			}
		}
	}
	return udp.NewLink(w.ctx, wgDevice, options, w.listenPort)
}

func (w *Endpoint) Start(stage adapter.StartStage, scope *adapter.Scope) error {
	switch stage {
	case adapter.StartStateInitialize:
		err := w.initialize()
		if err != nil {
			return err
		}
		scope.Add(w.device.Close)
		scope.Add(w.close)
		scope.Add(w.onDemandCtrl.Close)
		w.startup.Initialize(scope, w.logger, false, func() {
			w.bindAccess.Lock()
			w.started.Store(false)
			w.bindAccess.Unlock()
			w.notifyCycleUpdated()
		})
	case adapter.StartStateStart:
		w.startup.MarkPrepared()
		if w.system && !w.hasDomainPeer {
			return w.ensureStarted(scope.Context())
		}
	case adapter.StartStatePostStart:
		err := w.ensureStarted(scope.Context())
		if err != nil {
			return err
		}
		w.startup.EnableInbound()
	}
	return nil
}

func (w *Endpoint) isStarted() bool {
	return w.started.Load() && (w.startup == nil || !w.startup.Closed())
}

func (w *Endpoint) CheckDirectSelf(ctx context.Context) error {
	if w.startup == nil {
		return nil
	}
	return endpoint.CheckDirectSelf(ctx, w.startup.Node())
}

func (w *Endpoint) ensureStarted(ctx context.Context) error {
	if err := endpoint.CheckDirectSelf(ctx, w.startup.Node()); err != nil {
		return err
	}
	return w.startup.EnsureStarted(ctx, w.startupGraph, func(scope *adapter.Scope) error {
		startDevice := w.start
		if w.testStartDevice != nil {
			startDevice = w.testStartDevice
		}
		err := startDevice(scope)
		if err != nil {
			return err
		}
		if scope.Context().Err() != nil {
			return scope.Context().Err()
		}
		w.bindAccess.Lock()
		if w.startup.Closed() {
			w.bindAccess.Unlock()
			return net.ErrClosed
		}
		w.started.Store(true)
		w.bindAccess.Unlock()
		scope.Add(func() error {
			w.bindAccess.Lock()
			w.started.Store(false)
			w.bindAccess.Unlock()
			return nil
		})
		return nil
	})
}

func (w *Endpoint) beginUnderlayWait(ctx context.Context) (func(), error) {
	if endpoint.StartupOwnerFromContext(ctx) == nil {
		return func() {}, nil
	}
	return w.startupGraph.BeginWait(ctx, w.startup.Node())
}

func (w *Endpoint) notifyCycleUpdated() {
	w.cycleAccess.Lock()
	if w.cycleUpdated != nil {
		close(w.cycleUpdated)
		w.cycleUpdated = make(chan struct{})
	}
	w.cycleAccess.Unlock()
}

func normalizePeerDomain(domain string) string {
	return strings.TrimSuffix(strings.ToLower(domain), ".")
}

func (w *Endpoint) setUnderlayCycleError(err error) {
	w.cycleAccess.Lock()
	if err == nil {
		w.underlayCycleError = wireGuardCycleError{}
	} else {
		w.underlayCycleError = wireGuardCycleError{err: err, at: time.Now()}
	}
	if w.cycleUpdated != nil {
		close(w.cycleUpdated)
		w.cycleUpdated = make(chan struct{})
	}
	w.cycleAccess.Unlock()
}

func (w *Endpoint) setPeerCycleError(domain string, err error) {
	key := normalizePeerDomain(domain)
	if key == "" {
		return
	}
	w.cycleAccess.Lock()
	if w.peerCycleErrors == nil {
		w.peerCycleErrors = make(map[string]wireGuardCycleError)
	}
	w.peerCycleErrors[key] = wireGuardCycleError{err: err, at: time.Now()}
	if w.cycleUpdated != nil {
		close(w.cycleUpdated)
		w.cycleUpdated = make(chan struct{})
	}
	w.cycleAccess.Unlock()
}

func (w *Endpoint) clearPeerCycleError(domain string) {
	key := normalizePeerDomain(domain)
	if key == "" {
		return
	}
	w.cycleAccess.Lock()
	if _, loaded := w.peerCycleErrors[key]; loaded {
		delete(w.peerCycleErrors, key)
		if w.cycleUpdated != nil {
			close(w.cycleUpdated)
			w.cycleUpdated = make(chan struct{})
		}
	}
	w.cycleAccess.Unlock()
}

func (w *Endpoint) targetPeerDomain(destination M.Socksaddr) string {
	if !w.explicitRouting {
		if len(w.peers) > 0 && w.peers[0].address.IsDomain() {
			return w.peers[0].address.Fqdn
		}
		return ""
	}
	if destination.IsIP() && w.wgDevice != nil {
		if target := w.wgDevice.Lookup(destination.Addr); target != nil {
			for _, peer := range w.peers {
				if peer.peer == target {
					if peer.address.IsDomain() {
						return peer.address.Fqdn
					}
					return ""
				}
			}
		}
	}
	return ""
}

func (w *Endpoint) applicableCycleError(ctx context.Context, err error) error {
	if err == nil {
		return nil
	}
	startupDial := (w.startup != nil && !w.startup.InboundReady()) || endpoint.IsStartupDialFromContext(ctx)
	if errors.Is(err, endpoint.ErrInteractiveAuthRequired) && !startupDial {
		return nil
	}
	return err
}

func (w *Endpoint) activeCycleErrorLocked(ctx context.Context, domain string, now time.Time) error {
	if w.underlayCycleError.err != nil && now.Sub(w.underlayCycleError.at) < wireGuardCycleErrorTTL {
		if err := w.applicableCycleError(ctx, w.underlayCycleError.err); err != nil {
			return err
		}
	}
	if key := normalizePeerDomain(domain); key != "" {
		if entry, loaded := w.peerCycleErrors[key]; loaded && entry.err != nil && now.Sub(entry.at) < wireGuardCycleErrorTTL {
			if err := w.applicableCycleError(ctx, entry.err); err != nil {
				return err
			}
		}
	}
	return nil
}

func (w *Endpoint) currentCycleErrorForDomain(ctx context.Context, domain string) error {
	w.cycleAccess.Lock()
	err := w.activeCycleErrorLocked(ctx, domain, time.Now())
	w.cycleAccess.Unlock()
	return err
}

func (w *Endpoint) withCycleWatchForDomain(ctx context.Context, domain string) (context.Context, func(), error) {
	if normalizePeerDomain(domain) == "" && w.udpDialer != nil {
		return ctx, func() {}, nil
	}
	if err := w.currentCycleErrorForDomain(ctx, domain); err != nil {
		return nil, nil, err
	}
	watchCtx, cancelWatch := context.WithCancelCause(ctx)
	stopWatch := make(chan struct{})
	var watchGroup sync.WaitGroup
	watchGroup.Go(func() {
		for {
			w.cycleAccess.Lock()
			updated := w.cycleUpdated
			cycleErr := w.activeCycleErrorLocked(ctx, domain, time.Now())
			w.cycleAccess.Unlock()
			if cycleErr != nil {
				cancelWatch(cycleErr)
				return
			}
			if w.startup != nil && w.startup.Closed() {
				cancelWatch(net.ErrClosed)
				return
			}
			if updated == nil {
				return
			}
			select {
			case <-stopWatch:
				return
			case <-watchCtx.Done():
				return
			case <-updated:
			}
		}
	})
	cleanup := func() {
		close(stopWatch)
		watchGroup.Wait()
		cancelWatch(nil)
	}
	return watchCtx, cleanup, nil
}

type wireGuardUnderlayDialer struct {
	N.Dialer
	endpoint *Endpoint
}

func (d *wireGuardUnderlayDialer) DialContext(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, error) {
	conn, err := d.Dialer.DialContext(ctx, network, destination)
	if err != nil {
		if endpoint.IsStartupFastFailError(err) {
			d.endpoint.setUnderlayCycleError(err)
		}
		return nil, err
	}
	d.endpoint.setUnderlayCycleError(nil)
	return conn, nil
}

func (d *wireGuardUnderlayDialer) ListenPacket(ctx context.Context, destination M.Socksaddr) (net.PacketConn, error) {
	conn, err := d.Dialer.ListenPacket(ctx, destination)
	if err != nil {
		if endpoint.IsStartupFastFailError(err) {
			d.endpoint.setUnderlayCycleError(err)
		}
		return nil, err
	}
	d.endpoint.setUnderlayCycleError(nil)
	return conn, nil
}

func (d *wireGuardUnderlayDialer) Upstream() any {
	return d.Dialer
}

func (w *Endpoint) start(scope *adapter.Scope) error {
	if w.watchBind {
		ctx := scope.Context()
		finder, monitor, err := w.udpDialer.InterfaceFinder(ctx)
		if err != nil {
			return err
		}
		if name := w.udpDialer.BindInterface(); name != "" {
			bound := func(interfaces []control.Interface) control.Interface {
				return common.Find(interfaces, func(it control.Interface) bool { return it.Name == name })
			}
			var previous common.TypedValue[control.Interface]
			previous.Store(bound(finder.Interfaces()))
			element := finder.RegisterInterfaceUpdateCallback(func(interfaces []control.Interface) {
				current := bound(interfaces)
				if !previous.Swap(current).Equals(current) {
					go w.updateBind(ctx)
				}
			})
			scope.Add(func() error {
				finder.UnregisterInterfaceUpdateCallback(element)
				return nil
			})
		} else {
			element := monitor.RegisterCallback(func(*control.Interface, int) { go w.updateBind(ctx) })
			scope.Add(func() error {
				monitor.UnregisterCallback(element)
				return nil
			})
		}
	}
	w.pause = service.FromContext[pause.Manager](w.ctx)
	w.suspended.Store(w.onDemand)
	err := w.device.Start()
	if err != nil {
		return err
	}
	w.stateAccess.Lock()
	defer w.stateAccess.Unlock()
	select {
	case <-w.done:
		return net.ErrClosed
	default:
	}
	if w.pause != nil {
		w.pauseCallback = w.pause.RegisterCallback(w.onPauseUpdated)
	}
	if !w.suspended.Load() && !w.isNetworkPaused() {
		err = w.link.Start()
		if err != nil {
			if w.pauseCallback != nil {
				w.pause.UnregisterCallback(w.pauseCallback)
				w.pauseCallback = nil
			}
			return err
		}
		w.wakeNeeded.Store(false)
	} else {
		w.wakeNeeded.Store(true)
	}
	w.active = true
	return nil
}

func (w *Endpoint) close() error {
	w.closeOnce.Do(func() {
		close(w.done)
		w.notifyPauseUpdated()
		w.stateAccess.Lock()
		w.active = false
		if w.pauseCallback != nil {
			w.pause.UnregisterCallback(w.pauseCallback)
			w.pauseCallback = nil
		}
		w.pendingWakeAccess.Lock()
		w.pendingWakeClosed = true
		pending := w.pendingWakeQueue
		w.pendingWakeQueue = nil
		w.pendingWakeActive.Store(false)
		w.pendingWakeAccess.Unlock()
		w.stateAccess.Unlock()
		releasePendingWake(pending)
		var err error
		for _, pc := range w.closeAllPacketConns() {
			err = E.Errors(err, pc.Close())
		}
		if w.link != nil {
			err = E.Errors(err, w.link.Close())
		}
		for _, peer := range w.peers {
			if peer.stack != nil {
				err = E.Errors(err, peer.stack.close())
			}
		}
		w.closeErr = err
	})
	return w.closeErr
}

func (w *Endpoint) registerPacketConn(pc *peerPacketConn) bool {
	w.packetConnsAccess.Lock()
	defer w.packetConnsAccess.Unlock()
	if w.packetConnsClosed {
		return false
	}
	if w.packetConns == nil {
		w.packetConns = make(map[*peerPacketConn]struct{})
	}
	w.packetConns[pc] = struct{}{}
	return true
}

func (w *Endpoint) unregisterPacketConn(pc *peerPacketConn) {
	w.packetConnsAccess.Lock()
	delete(w.packetConns, pc)
	w.packetConnsAccess.Unlock()
}

func (w *Endpoint) closeAllPacketConns() []*peerPacketConn {
	w.packetConnsAccess.Lock()
	w.packetConnsClosed = true
	if len(w.packetConns) == 0 {
		w.packetConnsAccess.Unlock()
		return nil
	}
	conns := make([]*peerPacketConn, 0, len(w.packetConns))
	for pc := range w.packetConns {
		conns = append(conns, pc)
	}
	clear(w.packetConns)
	w.packetConnsAccess.Unlock()
	return conns
}

func (w *Endpoint) MultiplexEnabled() bool {
	return true
}

func (w *Endpoint) InterfaceUpdated(ctx context.Context) {
	if w.watchBind || !w.isStarted() {
		return
	}
	go w.updateBind(ctx)
}

func (w *Endpoint) OnDemand() bool {
	return w.onDemand
}

func (w *Endpoint) SetKeepIdleConnections(keep bool) {
	if w.onDemandCtrl != nil && w.onDemandCtrl.Enabled() {
		w.onDemandCtrl.SetKeepIdleConnections(keep)
		return
	}
	w.setIdle(!keep)
}

func (w *Endpoint) AcquireOnDemandActivity(ctx context.Context) (func(), error) {
	return w.onDemandCtrl.Acquire(ctx)
}

func (w *Endpoint) HoldOnDemandActivity() func() {
	return w.onDemandCtrl.Hold()
}

func (w *Endpoint) setIdle(idle bool) {
	var pending []pendingWakePacket
	w.stateAccess.Lock()
	if !w.active {
		w.stateAccess.Unlock()
		return
	}
	if idle {
		w.pendingWakeAccess.Lock()
		wasSuspended := w.suspended.Swap(true)
		w.wakeNeeded.Store(true)
		pending = w.pendingWakeQueue
		w.pendingWakeQueue = nil
		w.pendingWakeActive.Store(false)
		w.pendingWakeAccess.Unlock()
		if !wasSuspended {
			w.link.Suspend()
		}
		w.stateAccess.Unlock()
		releasePendingWake(pending)
		return
	}
	pending = w.resumeLocked()
	w.stateAccess.Unlock()
	w.flushPendingWake(pending)
}

func (w *Endpoint) resumeLocked() []pendingWakePacket {
	if !w.suspended.Load() && w.link != nil && w.link.Running() {
		return w.markLinkRunningLocked()
	}
	if w.isNetworkPaused() {
		w.pendingWakeAccess.Lock()
		w.suspended.Store(false)
		w.wakeNeeded.Store(true)
		pending := w.pendingWakeQueue
		w.pendingWakeQueue = nil
		w.pendingWakeActive.Store(false)
		w.pendingWakeAccess.Unlock()
		releasePendingWake(pending)
		return nil
	}
	if err := w.startLink(); err == nil {
		return w.markLinkRunningLocked()
	}
	w.pendingWakeAccess.Lock()
	w.wakeNeeded.Store(true)
	pending := w.pendingWakeQueue
	w.pendingWakeQueue = nil
	w.pendingWakeActive.Store(false)
	w.pendingWakeAccess.Unlock()
	releasePendingWake(pending)
	return nil
}

func (w *Endpoint) isNetworkPaused() bool {
	return w.pause != nil && w.pause.IsNetworkPaused()
}

func (w *Endpoint) isDevicePaused() bool {
	if w.pause != nil {
		return w.pause.IsDevicePaused()
	}
	if w.ctx == nil {
		return false
	}
	pauseManager := service.FromContext[pause.Manager](w.ctx)
	return pauseManager != nil && pauseManager.IsDevicePaused()
}

func (w *Endpoint) notifyPauseUpdated() {
	w.pauseAccess.Lock()
	if w.pauseUpdated != nil {
		close(w.pauseUpdated)
		w.pauseUpdated = make(chan struct{})
	}
	w.pauseAccess.Unlock()
}

func (w *Endpoint) pauseUpdatedChan() <-chan struct{} {
	w.pauseAccess.Lock()
	ch := w.pauseUpdated
	w.pauseAccess.Unlock()
	return ch
}

func (w *Endpoint) waitNetworkActive(ctx context.Context) error {
	if !w.isNetworkPaused() {
		return nil
	}
	timer := time.NewTimer(networkPauseGracePeriod)
	defer timer.Stop()
	for w.isNetworkPaused() {
		updated := w.pauseUpdatedChan()
		if !w.isNetworkPaused() {
			return nil
		}
		select {
		case <-w.done:
			return net.ErrClosed
		case <-ctx.Done():
			return ctx.Err()
		case <-timer.C:
			if !w.isNetworkPaused() {
				return nil
			}
			return errNetworkPaused
		case <-updated:
		}
	}
	return nil
}

func (w *Endpoint) needsWake() bool {
	return w.suspended.Load() || w.wakeNeeded.Load() || (w.link != nil && w.link.Pending())
}

func (w *Endpoint) shouldQueuePacket() bool {
	return w.needsWake() || w.pendingWakeActive.Load()
}

func releasePendingWake(pending []pendingWakePacket) {
	for _, entry := range pending {
		if entry.buffer != nil {
			entry.buffer.Release()
		}
	}
}

func (w *Endpoint) markLinkRunningLocked() []pendingWakePacket {
	w.pendingWakeAccess.Lock()
	w.suspended.Store(false)
	w.wakeNeeded.Store(false)
	pending := w.pendingWakeQueue
	w.pendingWakeQueue = nil
	w.pendingWakeActive.Store(false)
	w.pendingWakeAccess.Unlock()
	return pending
}

func (w *Endpoint) takePendingWake() []pendingWakePacket {
	w.pendingWakeAccess.Lock()
	pending := w.pendingWakeQueue
	w.pendingWakeQueue = nil
	w.pendingWakeActive.Store(false)
	w.pendingWakeAccess.Unlock()
	return pending
}

func (w *Endpoint) flushPendingWake(pending []pendingWakePacket) {
	if len(pending) == 0 {
		return
	}
	if w.wgDevice == nil {
		releasePendingWake(pending)
		return
	}
	var (
		currentPeer *wireguard.Peer[struct{}]
		batch       []*buf.Buffer
	)
	flushBatch := func() {
		if len(batch) == 0 {
			return
		}
		if currentPeer != nil {
			buf.ReleaseMulti(currentPeer.WriteBuffers(batch))
		} else {
			w.writeMainBuffers(batch)
		}
		batch = nil
	}
	for _, entry := range pending {
		if entry.buffer == nil {
			continue
		}
		if len(batch) > 0 && entry.peer != currentPeer {
			flushBatch()
		}
		currentPeer = entry.peer
		batch = append(batch, entry.buffer)
	}
	flushBatch()
}

func (w *Endpoint) enqueuePendingWakeBuffers(packetBuffers []*buf.Buffer) bool {
	return w.enqueuePendingWakeBuffersForPeer(nil, packetBuffers)
}

func (w *Endpoint) enqueuePendingWakeBuffersForPeer(peer *wireguard.Peer[struct{}], packetBuffers []*buf.Buffer) bool {
	if len(packetBuffers) == 0 {
		return false
	}
	if !w.shouldQueuePacket() {
		return false
	}
	var dropped []pendingWakePacket
	w.pendingWakeAccess.Lock()
	if w.pendingWakeClosed {
		w.pendingWakeAccess.Unlock()
		buf.ReleaseMulti(packetBuffers)
		return true
	}
	if !w.shouldQueuePacket() {
		w.pendingWakeAccess.Unlock()
		return false
	}
	if w.isNetworkPaused() || (w.onDemand && w.isDevicePaused() && w.suspended.Load()) {
		w.pendingWakeAccess.Unlock()
		buf.ReleaseMulti(packetBuffers)
		return true
	}
	for _, packetBuffer := range packetBuffers {
		if packetBuffer == nil {
			continue
		}
		w.pendingWakeQueue = append(w.pendingWakeQueue, pendingWakePacket{
			peer:   peer,
			buffer: packetBuffer,
		})
	}
	if excess := len(w.pendingWakeQueue) - maxPendingWakePackets; excess > 0 {
		dropped = append(dropped, w.pendingWakeQueue[:excess]...)
		copy(w.pendingWakeQueue, w.pendingWakeQueue[excess:])
		clear(w.pendingWakeQueue[len(w.pendingWakeQueue)-excess:])
		w.pendingWakeQueue = w.pendingWakeQueue[:len(w.pendingWakeQueue)-excess]
	}
	w.pendingWakeActive.Store(len(w.pendingWakeQueue) > 0)
	w.pendingWakeAccess.Unlock()
	releasePendingWake(dropped)
	// Always trigger wake/drain after enqueuing (shouldQueuePacket includes
	// pendingWakeActive) so packets cannot be orphaned if Link.Pending()
	// transitions back to false between unlock and schedule.
	w.onOutboundPacket()
	return true
}

func (w *Endpoint) onOutboundPacket() {
	if w.onDemand && w.isDevicePaused() {
		return
	}
	needsWake := w.shouldQueuePacket()
	if w.onDemand && w.onDemandCtrl != nil {
		w.onDemandCtrl.TouchPacket(needsWake)
	} else if needsWake {
		w.wakeForPacketAsync()
	}
}

func (w *Endpoint) wakeForPacketAsync() {
	if !w.isStarted() {
		return
	}
	select {
	case <-w.done:
		return
	default:
	}
	if !w.wakeInFlight.CompareAndSwap(false, true) {
		return
	}
	go w.runAsyncWake()
}

func (w *Endpoint) runAsyncWake() {
	for {
		w.wakeForPacket()
		w.wakeInFlight.Store(false)
		select {
		case <-w.done:
			return
		default:
		}
		// Recheck for packets enqueued before wakeInFlight cleared; do not spin
		// on Pending() alone when no queued packets remain.
		if !w.pendingWakeActive.Load() || w.isNetworkPaused() || (w.onDemand && w.isDevicePaused()) {
			return
		}
		if !w.wakeInFlight.CompareAndSwap(false, true) {
			return
		}
	}
}

func (w *Endpoint) wakeForPacket() {
	w.stateAccess.Lock()
	select {
	case <-w.done:
		pending := w.takePendingWake()
		w.stateAccess.Unlock()
		releasePendingWake(pending)
		return
	default:
	}
	if !w.active || w.isNetworkPaused() || (w.onDemand && w.isDevicePaused() && w.suspended.Load()) {
		pending := w.takePendingWake()
		w.stateAccess.Unlock()
		releasePendingWake(pending)
		return
	}
	if !w.suspended.Load() && w.link != nil && w.link.Running() {
		pending := w.markLinkRunningLocked()
		w.stateAccess.Unlock()
		w.flushPendingWake(pending)
		return
	}
	if err := w.startLink(); err == nil {
		pending := w.markLinkRunningLocked()
		w.stateAccess.Unlock()
		w.flushPendingWake(pending)
		return
	}
	w.pendingWakeAccess.Lock()
	w.wakeNeeded.Store(true)
	pending := w.pendingWakeQueue
	w.pendingWakeQueue = nil
	w.pendingWakeActive.Store(false)
	w.pendingWakeAccess.Unlock()
	w.stateAccess.Unlock()
	releasePendingWake(pending)
}

func (w *Endpoint) ensureLinkStarted(ctx context.Context) error {
	if w.onDemand && w.isDevicePaused() && w.suspended.Load() {
		return endpoint.ErrSuspended
	}
	if err := w.waitNetworkActive(ctx); err != nil {
		return err
	}
	w.stateAccess.Lock()
	select {
	case <-w.done:
		w.stateAccess.Unlock()
		return net.ErrClosed
	default:
	}
	if !w.active {
		w.stateAccess.Unlock()
		return net.ErrClosed
	}
	if w.onDemand && w.isDevicePaused() && w.suspended.Load() {
		w.stateAccess.Unlock()
		return endpoint.ErrSuspended
	}
	if w.isNetworkPaused() {
		w.stateAccess.Unlock()
		return errNetworkPaused
	}
	if !w.suspended.Load() && w.link != nil && w.link.Running() {
		pending := w.markLinkRunningLocked()
		w.stateAccess.Unlock()
		w.flushPendingWake(pending)
		return nil
	}
	err := w.startLink()
	if err != nil {
		w.pendingWakeAccess.Lock()
		w.wakeNeeded.Store(true)
		w.pendingWakeAccess.Unlock()
		w.stateAccess.Unlock()
		return err
	}
	pending := w.markLinkRunningLocked()
	w.stateAccess.Unlock()
	w.flushPendingWake(pending)
	return nil
}

func (w *Endpoint) startLink() error {
	err := w.link.Start()
	if err != nil {
		w.logger.Error(E.Cause(err, "start WireGuard"))
	}
	return err
}

func (w *Endpoint) updateBind(ctx context.Context) {
	w.bindAccess.Lock()
	defer w.bindAccess.Unlock()
	if ctx.Err() != nil || !w.isStarted() || w.isNetworkPaused() {
		return
	}
	w.stateAccess.Lock()
	if !w.active || w.suspended.Load() || w.isNetworkPaused() {
		w.stateAccess.Unlock()
		return
	}
	err := w.link.Rebind()
	if err != nil {
		w.pendingWakeAccess.Lock()
		w.wakeNeeded.Store(true)
		w.pendingWakeAccess.Unlock()
		w.stateAccess.Unlock()
		w.logger.Error(E.Cause(err, "update bind"))
		return
	}
	if w.link.Running() {
		pending := w.markLinkRunningLocked()
		w.stateAccess.Unlock()
		w.flushPendingWake(pending)
		return
	}
	w.stateAccess.Unlock()
}

func (w *Endpoint) onPauseUpdated(event int) {
	switch event {
	case pause.EventNetworkPause, pause.EventNetworkWake:
		w.notifyPauseUpdated()
		go w.updateNetworkPause(event == pause.EventNetworkPause)
	}
}

func (w *Endpoint) updateNetworkPause(paused bool) {
	w.stateAccess.Lock()
	if !w.active || w.pause == nil || paused != w.pause.IsNetworkPaused() {
		w.stateAccess.Unlock()
		return
	}
	if paused {
		w.pendingWakeAccess.Lock()
		w.wakeNeeded.Store(true)
		pending := w.pendingWakeQueue
		w.pendingWakeQueue = nil
		w.pendingWakeActive.Store(false)
		w.pendingWakeAccess.Unlock()
		w.link.Suspend()
		w.stateAccess.Unlock()
		releasePendingWake(pending)
		return
	}
	if !w.suspended.Load() {
		if err := w.startLink(); err != nil {
			w.pendingWakeAccess.Lock()
			w.wakeNeeded.Store(true)
			w.pendingWakeAccess.Unlock()
			w.stateAccess.Unlock()
			return
		}
		pending := w.markLinkRunningLocked()
		w.stateAccess.Unlock()
		w.flushPendingWake(pending)
		return
	}
	w.stateAccess.Unlock()
}

func (w *Endpoint) writeMainBuffers(packetBuffers []*buf.Buffer) {
	unmatched := w.wgDevice.WriteBuffers(packetBuffers)
	if len(unmatched) > 0 {
		w.writeUnmatched(unmatched)
	}
}

func (w *Endpoint) writePacketBuffers(packetBuffers []*buf.Buffer) error {
	if w.onDemand && w.isDevicePaused() && w.suspended.Load() {
		buf.ReleaseMulti(packetBuffers)
		return nil
	}
	if len(packetBuffers) == 0 {
		if w.shouldQueuePacket() {
			w.onOutboundPacket()
		}
		return nil
	}
	if w.enqueuePendingWakeBuffers(packetBuffers) {
		return nil
	}
	w.onOutboundPacket()
	w.writeMainBuffers(packetBuffers)
	return nil
}

func (w *Endpoint) writeUnmatched(packetBuffers []*buf.Buffer) {
	if w.device == nil {
		buf.ReleaseMulti(packetBuffers)
		return
	}
	headroom := w.device.FrontHeadroom()
	inet4Address, inet6Address := w.device.PortAddresses()
	replies := make([]*buf.Buffer, 0, len(packetBuffers))
	for _, packetBuffer := range packetBuffers {
		packet := packetBuffer.Bytes()
		sourceAddress := inet4Address
		if header.IPVersion(packet) == header.IPv6Version {
			sourceAddress = inet6Address
		}
		reply, built := tun.BuildICMPError(packet, tun.ICMPErrorNoRoute, sourceAddress, 0, headroom)
		if !built {
			continue
		}
		replyBuffer := buf.As(reply)
		replyBuffer.Advance(headroom)
		replies = append(replies, replyBuffer)
	}
	buf.ReleaseMulti(packetBuffers)
	if len(replies) == 0 {
		return
	}
	err := w.device.WriteInboundBuffers(replies)
	if err != nil {
		w.logger.Debug(E.Cause(err, "write ICMP error"))
	}
}

func (w *Endpoint) PreMatchFlow(network string, destination netip.Addr) adapter.PreMatchAction {
	return adapter.PreMatchFlow
}

func (w *Endpoint) LocalAddresses() adapter.EndpointLocalAddresses {
	if !w.isStarted() {
		return adapter.EndpointLocalAddresses{}
	}
	return w.localAddressSnapshot
}

func (w *Endpoint) FlowDomainResolveOptions() adapter.DNSQueryOptions {
	return w.innerDNSQueryOptions
}

func (w *Endpoint) PortAddresses() (netip.Addr, netip.Addr) {
	return w.device.PortAddresses()
}

func (w *Endpoint) PortMTU() uint32 {
	return w.device.PortMTU()
}

func (w *Endpoint) UpstreamPort() any {
	return w.device
}

func (w *Endpoint) AttachReturn(returnPath tun.Return) error {
	return w.device.AttachReturn(returnPath)
}

func (w *Endpoint) DetachReturn(returnPath tun.Return) error {
	return w.device.DetachReturn(returnPath)
}

func (w *Endpoint) JudgeFlow(network uint8, source netip.AddrPort, destination netip.AddrPort, firstPacket []byte) tun.FlowVerdict {
	return w.judgeFlow(w.system, network, source, destination, firstPacket)
}

func (w *Endpoint) judgeFlow(system bool, network uint8, source netip.AddrPort, destination netip.AddrPort, firstPacket []byte) tun.FlowVerdict {
	if w.startup != nil && !w.startup.InboundReady() {
		return tun.FlowVerdict{Action: tun.ActionAccept}
	}
	for _, localPrefix := range w.localAddresses {
		if destination.Addr() == localPrefix.Addr() {
			if system {
				return tun.FlowVerdict{Action: tun.ActionAccept}
			}
			return adapter.JudgeHostFlow(w.ctx, w.network, w.logger, network, source, destination)
		}
	}
	return adapter.JudgeFlow(w.router, adapter.InboundContext{Inbound: w.Tag(), InboundType: w.Type()}, network, source, destination, firstPacket)
}

func (w *Endpoint) NewDNSPacket(payload []byte, source M.Socksaddr, destination M.Socksaddr, writer N.PacketWriter) {
	if w.startup != nil && !w.startup.InboundReady() {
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
	if !w.isStarted() {
		return E.New("WireGuard is not ready yet")
	}
	if w.onDemand && w.isDevicePaused() && w.suspended.Load() {
		return endpoint.ErrSuspended
	}
	if w.shouldQueuePacket() {
		if w.isNetworkPaused() {
			return errNetworkPaused
		}
		if len(packets) == 0 {
			w.onOutboundPacket()
			return nil
		}
		buffers := make([]*buf.Buffer, len(packets))
		for i, packet := range packets {
			buffer := w.wgDevice.NewPacket(len(packet))
			common.Must1(buffer.Write(packet))
			buffers[i] = buffer
		}
		if w.enqueuePendingWakeBuffers(buffers) {
			return nil
		}
		w.onOutboundPacket()
		w.writeMainBuffers(buffers)
		return nil
	}
	w.onOutboundPacket()
	unmatched := w.wgDevice.WritePackets(packets)
	if len(unmatched) > 0 {
		w.writeUnmatched(unmatched)
	}
	return nil
}

func (w *Endpoint) NewConnectionEx(ctx context.Context, conn net.Conn, source M.Socksaddr, destination M.Socksaddr, onClose N.CloseHandlerFunc) {
	if w.startup != nil && !w.startup.InboundReady() {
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
	if w.startup != nil && !w.startup.InboundReady() {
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

type wireGuardRemoteDialer struct {
	endpoint *Endpoint
}

func (d wireGuardRemoteDialer) DialContext(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, error) {
	if err := d.endpoint.ensureLinkStarted(ctx); err != nil {
		return nil, err
	}
	releaseWait, err := d.endpoint.beginUnderlayWait(ctx)
	if err != nil {
		return nil, err
	}
	defer releaseWait()
	watchCtx, cleanupWatch, err := d.endpoint.withCycleWatchForDomain(ctx, d.endpoint.targetPeerDomain(destination))
	if err != nil {
		return nil, err
	}
	defer cleanupWatch()
	conn, err := d.endpoint.device.DialContext(watchCtx, network, destination)
	if err != nil {
		if cause := context.Cause(watchCtx); cause != nil && !errors.Is(cause, context.Canceled) {
			return nil, cause
		}
		return nil, err
	}
	return conn, nil
}

func (d wireGuardRemoteDialer) ListenPacket(ctx context.Context, destination M.Socksaddr) (net.PacketConn, error) {
	if err := d.endpoint.ensureLinkStarted(ctx); err != nil {
		return nil, err
	}
	if err := d.endpoint.currentCycleErrorForDomain(ctx, d.endpoint.targetPeerDomain(destination)); err != nil {
		return nil, err
	}
	releaseWait, err := d.endpoint.beginUnderlayWait(ctx)
	if err != nil {
		return nil, err
	}
	defer releaseWait()
	return d.endpoint.device.ListenPacket(ctx, destination)
}

func (w *Endpoint) dialContext(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, bool, error) {
	if err := w.ensureStarted(ctx); err != nil {
		return nil, false, err
	}
	remoteDialer := wireGuardRemoteDialer{endpoint: w}
	if destination.IsDomain() {
		destinationAddresses, err := w.dnsRouter.Lookup(ctx, destination.Fqdn, w.innerDNSQueryOptions)
		if err != nil {
			return nil, false, err
		}
		localDialer := endpoint.NewLocalAwareDialer(w.ctx, w, remoteDialer)
		conn, err := N.DialSerial(ctx, localDialer, network, destination, destinationAddresses)
		return conn, err == nil && localDialer.UsedLocal(), err
	} else if !destination.Addr.IsValid() {
		return nil, false, E.New("invalid destination: ", destination)
	}
	if conn, handled, err := endpoint.TryLocalDial(ctx, w.ctx, w, network, destination); handled {
		return conn, err == nil, err
	}
	conn, err := remoteDialer.DialContext(ctx, network, destination)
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
	remoteDialer := wireGuardRemoteDialer{endpoint: w}
	if destination.IsDomain() {
		destinationAddresses, err := w.dnsRouter.Lookup(ctx, destination.Fqdn, w.innerDNSQueryOptions)
		if err != nil {
			return nil, netip.Addr{}, false, err
		}
		localDialer := endpoint.NewLocalAwareDialer(w.ctx, w, remoteDialer)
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
	packetConn, err := remoteDialer.ListenPacket(ctx, destination)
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
	if !w.isStarted() {
		return false
	}
	return w.wgDevice.Lookup(address) != nil
}
