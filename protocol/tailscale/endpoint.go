//go:build with_tailscale

package tailscale

import (
	"cmp"
	"context"
	"errors"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/adapter/endpoint"
	"github.com/sagernet/sing-box/common/dialer"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/dns"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing-box/protocol/tailscale/tailssh"
	"github.com/sagernet/sing-box/service/oomkiller"
	"github.com/sagernet/sing-box/transport/device"
	"github.com/sagernet/sing-tailscale"
	"github.com/sagernet/sing-tailscale/certificate"
	"github.com/sagernet/sing-tailscale/derp"
	"github.com/sagernet/sing-tailscale/key"
	"github.com/sagernet/sing-tun"
	"github.com/sagernet/sing/common"
	"github.com/sagernet/sing/common/buf"
	"github.com/sagernet/sing/common/bufio"
	E "github.com/sagernet/sing/common/exceptions"
	"github.com/sagernet/sing/common/logger"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"github.com/sagernet/sing/service"
	"github.com/sagernet/sing/service/filemanager"
	"github.com/sagernet/sing/service/pause"

	mDNS "github.com/miekg/dns"
)

var (
	_ adapter.OutboundWithPreferredRoutes = (*Endpoint)(nil)
	_ adapter.FlowOutboundDomainResolver  = (*Endpoint)(nil)
	_ adapter.InterfaceUpdateListener     = (*Endpoint)(nil)
	_ adapter.Referrer                    = (*Endpoint)(nil)
	_ adapter.OutboundWithMultiplex       = (*Endpoint)(nil)
	_ adapter.OnDemandEndpoint            = (*Endpoint)(nil)
	_ adapter.OnDemandActivityHolder      = (*Endpoint)(nil)
	_ adapter.LocalAddressEndpoint        = (*Endpoint)(nil)
	_ dialer.PacketDialerWithDestination  = (*Endpoint)(nil)
	_ tun.Port                            = (*Endpoint)(nil)
)

func RegisterEndpoint(registry *endpoint.Registry) {
	endpoint.Register[option.TailscaleEndpointOptions](registry, C.TypeTailscale, NewEndpoint)
}

type Endpoint struct {
	endpoint.Adapter
	ctx                  context.Context
	closeCtx             context.Context
	cancelClose          context.CancelFunc
	router               adapter.Router
	logger               logger.ContextLogger
	dnsRouter            adapter.DNSRouter
	network              adapter.NetworkManager
	platformInterface    adapter.PlatformInterface
	controlDetour        string
	domainResolver       *option.DomainResolveOptions
	controlDialer        N.Dialer
	derpDialer           *option.DialerOptions
	wireGuardDialer      *option.DialerOptions
	stateDirectory       string
	systemInterface      bool
	onDemand             bool
	keyAuth              bool
	onDemandCtrl         *endpoint.OnDemandController
	exitNode             string
	sshOptions           *option.TailscaleSSHServerOptions
	client               *tailscale.Client
	deviceOptions        device.Options
	device               device.Device
	sshServer            *tailssh.Server
	taildrop             *taildropManager
	certificates         *certificate.Manager
	magicDNS             *DNSTransport
	resolverPolicyAccess sync.Mutex
	resolverAccess       sync.Mutex
	resolverDNS          *tailscale.DNS
	resolvers            map[*tailscale.Resolver]*resolverTransport
	viaPingAccess        sync.Mutex
	viaPingPorts         map[tun.Port]*tailscale.ViaPingPort
	suspendAccess        sync.Mutex
	resumeGen            uint64
	resumeAttempt        *tailscaleResumeAttempt
	resumePending        atomic.Bool
	suspended            atomic.Bool
	localAddrAccess      sync.Mutex
	lastLocalAddrs       []netip.Addr
	localAddrGen         uint64
	localAddrVersion     atomic.Uint64
	testSnapshot         func() *tailscale.Snapshot
	testSetSuspended     func(bool)
	testWaitReady        func(ctx context.Context, destination M.Socksaddr, requireExitNode bool) error
	testResumeTimeout    time.Duration
	started              atomic.Bool
	startup              *endpoint.StartupCoordinator
	startupGraph         *endpoint.StartupGraph
	readyAccess          sync.Mutex
	readyUpdated         chan struct{}
	cycleError           error
	innerDNSQueryOptions adapter.DNSQueryOptions
}

type tailscaleResumeAttempt struct {
	done    chan struct{}
	err     error
	authErr error
}

func NewEndpoint(ctx context.Context, router adapter.Router, logger log.ContextLogger, tag string, options option.TailscaleEndpointOptions) (adapter.Endpoint, error) {
	if err := options.TCPCongestionControl.Validate(); err != nil {
		return nil, err
	}
	stateDirectory := filemanager.BasePath(ctx, os.ExpandEnv(cmp.Or(options.StateDirectory, "tailscale")))
	stateDirectory, _ = filepath.Abs(stateDirectory)
	for _, it := range service.FromContext[adapter.OutboundManager](ctx).Outbounds() {
		if other, isTailscale := it.(*Endpoint); isTailscale && endpoint.SameStateDirectory(ctx, stateDirectory, other.stateDirectory) {
			return nil, E.New("Tailscale `state_directory` is already used by endpoint[", other.Tag(), "]: ", stateDirectory)
		}
	}
	platformInterface := service.FromContext[adapter.PlatformInterface](ctx)
	hostname := options.Hostname
	if hostname == "" && platformInterface != nil {
		hostname = platformInterface.DeviceHostname()
	}
	if options.SSHServer != nil && options.SSHServer.Enabled {
		err := adapter.CheckSecurityFeature(ctx, "Tailscale `ssh_server`")
		if err != nil {
			return nil, err
		}
	}
	for _, advertiseRoute := range options.AdvertiseRoutes {
		if advertiseRoute.Addr().IsUnspecified() && advertiseRoute.Bits() == 0 {
			return nil, E.New("`advertise_routes` cannot be default, use `advertise_exit_node` instead.")
		}
	}
	if options.AdvertiseExitNode && options.ExitNode != "" {
		return nil, E.New("cannot advertise an exit node and use an exit node at the same time.")
	}
	if options.DERPRegion != 0 {
		if len(options.DERPServers) > 0 {
			return nil, E.New("`derp_region` conflicts with `derp_servers`")
		}
		if options.DisableControlDERPServers {
			return nil, E.New("`derp_region` conflicts with `disable_control_derp_servers`")
		}
	}
	if options.DERPDialer != nil && len(options.DERPServers) == 0 {
		if options.DisableControlDERPServers {
			return nil, E.New("`derp_dialer` requires `derp_servers` when `disable_control_derp_servers` is enabled")
		}
		if options.DERPDialer.Detour.Tag != "" && options.DERPRegion == 0 {
			return nil, E.New("`derp_dialer.detour` requires `derp_region` or `derp_servers`")
		}
	}
	if options.WireGuardDialer != nil && options.WireGuardDialer.Detour.Tag != "" {
		if options.ListenPort != 0 {
			return nil, E.New("`wireguard_dialer.detour` conflicts with `listen_port`")
		}
		if options.RelayServerPort != nil {
			return nil, E.New("`wireguard_dialer.detour` conflicts with `relay_server_port`")
		}
	}
	for _, dialOptions := range []*option.DialerOptions{options.DERPDialer, options.WireGuardDialer} {
		if dialOptions != nil {
			err := adapter.BindOutboundReference(ctx, dialOptions.Detour, nil)
			if err != nil {
				return nil, err
			}
		}
	}
	if _, err := url.Parse(options.ControlURL); err != nil {
		return nil, E.Cause(err, "parse control URL")
	}
	controlDialer, err := dialer.NewWithOptions(dialer.Options{
		Context:          ctx,
		Options:          options.DialerOptions,
		RemoteIsDomain:   true,
		ResolverOnDetour: true,
		NewDialer:        true,
	})
	if err != nil {
		return nil, err
	}
	homeDERP := options.DERPRegion
	var customDERP *derp.Region
	if len(options.DERPServers) > 0 {
		homeDERP = 900
		domainResolver := options.DomainResolver
		if options.DERPDialer != nil && options.DERPDialer.DomainResolver != nil && options.DERPDialer.DomainResolver.Server != "" {
			domainResolver = options.DERPDialer.DomainResolver
		}
		customDERP, err = newDERPRegion(ctx, logger, homeDERP, options.DERPServers, domainResolver)
		if err != nil {
			return nil, err
		}
	}
	taildropDirectory := filemanager.BasePath(ctx, os.ExpandEnv(cmp.Or(options.TaildropDirectory, "Taildrop")))
	taildropDirectory, _ = filepath.Abs(taildropDirectory)
	mtu := uint32(tailscale.DefaultMTU)
	if options.SystemInterface && options.SystemInterfaceMTU != 0 {
		mtu = options.SystemInterfaceMTU
	}
	client := tailscale.NewClient(tailscale.Options{
		Hostname:                   hostname,
		AppName:                    "sing-box",
		Version:                    C.Version,
		SystemInterface:            options.SystemInterface,
		AdvertiseRoutes:            options.AdvertiseRoutes,
		AdvertiseExitNode:          options.AdvertiseExitNode,
		AdvertiseTags:              options.AdvertiseTags,
		StateDirectory:             stateDirectory,
		ControlURL:                 options.ControlURL,
		AuthKey:                    options.AuthKey,
		Ephemeral:                  options.Ephemeral,
		AcceptRoutes:               options.AcceptRoutes,
		ExitNode:                   options.ExitNode,
		ExitNodeAllowLANAccess:     options.ExitNodeAllowLANAccess,
		ListenPort:                 options.ListenPort,
		HomeDERP:                   homeDERP,
		CustomDERP:                 customDERP,
		DisableControlDERP:         options.DisableControlDERPServers,
		RelayServerPort:            options.RelayServerPort,
		RelayServerStaticEndpoints: options.RelayServerStaticEndpoints,
		MTU:                        mtu,
	})
	var dependencies []string
	if options.Detour.Tag != "" {
		dependencies = append(dependencies, options.Detour.Tag)
	}
	for _, dialOptions := range []*option.DialerOptions{options.DERPDialer, options.WireGuardDialer} {
		if dialOptions != nil && dialOptions.Detour.Tag != "" {
			dependencies = append(dependencies, dialOptions.Detour.Tag)
		}
	}
	networkManager := service.FromContext[adapter.NetworkManager](ctx)
	closeCtx, cancelClose := context.WithCancel(ctx)
	tailscaleEndpoint := &Endpoint{
		Adapter:           endpoint.NewAdapter(C.TypeTailscale, tag, []string{N.NetworkTCP, N.NetworkUDP, N.NetworkICMP}, common.Uniq(dependencies)),
		ctx:               ctx,
		closeCtx:          closeCtx,
		cancelClose:       cancelClose,
		router:            router,
		logger:            logger,
		dnsRouter:         service.FromContext[adapter.DNSRouter](ctx),
		network:           networkManager,
		platformInterface: platformInterface,
		controlDetour:     options.Detour.Tag,
		domainResolver:    options.DomainResolver,
		controlDialer:     controlDialer,
		derpDialer:        options.DERPDialer,
		wireGuardDialer:   options.WireGuardDialer,
		stateDirectory:    stateDirectory,
		systemInterface:   options.SystemInterface,
		onDemand:          options.OnDemand,
		keyAuth:           options.AuthKey != "",
		exitNode:          options.ExitNode,
		sshOptions:        options.SSHServer,
		client:            client,
		taildrop:          newTaildropManager(ctx, logger, tag, taildropDirectory, platformInterface),
		resolvers:         make(map[*tailscale.Resolver]*resolverTransport),
		viaPingPorts:      make(map[tun.Port]*tailscale.ViaPingPort),
		startup:           endpoint.NewStartupCoordinator(tag),
		startupGraph:      endpoint.StartupGraphFromContext(ctx),
		readyUpdated:      make(chan struct{}),
	}
	tailscaleEndpoint.onDemandCtrl = endpoint.NewOnDemandController(endpoint.OnDemandOptions{
		Enabled:        options.OnDemand,
		ResumeOnPacket: true,
		Suspend:        tailscaleEndpoint.suspendPhysical,
		Resume:         tailscaleEndpoint.requestResume,
		OnPolicy: func(bool) {
			tailscaleEndpoint.syncResolverKeepIdleConnections()
		},
	})
	tailscaleEndpoint.magicDNS = &DNSTransport{
		TransportAdapter:       dns.NewTransportAdapter(C.DNSTypeTailscale, tag, nil),
		logger:                 logger,
		acceptDefaultResolvers: true,
		endpoint:               tailscaleEndpoint,
	}
	gso := options.SystemInterface
	if options.SystemInterfaceGSO != nil {
		gso = *options.SystemInterfaceGSO
	}
	tailscaleEndpoint.deviceOptions = device.Options{
		TCPCongestionControl: string(options.TCPCongestionControl),
		Context:              ctx,
		Logger:               logger,
		System:               options.SystemInterface,
		GSO:                  gso,
		Handler:              tailscaleEndpoint,
		UDPTimeout:           cmp.Or(time.Duration(options.UDPTimeout), C.UDPTimeout),
		ICMPTimeout:          C.ICMPTimeout,
		InterfaceFinder:      networkManager.InterfaceFinder(),
		Name:                 options.SystemInterfaceName,
		NamePrefix:           "tailscale",
		MTU:                  mtu,
		PacketFrontHeadroom:  tailscale.PacketFrontHeadroom,
		PacketRearHeadroom:   tailscale.PacketRearHeadroom,
		RouteByDestination:   client.OutboundQueue,
		StackFlow:            tailscaleEndpoint.isStackFlow,
		InterfaceRoute:       true,
		Configuration:        device.Configuration{MTU: mtu},
	}
	if options.InnerDomainResolver != nil {
		innerDNSOpts, err := dialer.NewInnerDNSQueryOptions(ctx, options.InnerDomainResolver)
		if err != nil {
			cancelClose()
			return nil, E.Cause(err, "inner domain resolver")
		}
		tailscaleEndpoint.innerDNSQueryOptions = innerDNSOpts
	}
	return tailscaleEndpoint, nil
}

func (t *Endpoint) References() ([]string, []string) {
	var outbounds []string
	var dnsServers []string
	if t.controlDetour != "" {
		outbounds = append(outbounds, t.controlDetour)
	}
	if t.domainResolver != nil && t.domainResolver.Server != "" {
		dnsServers = append(dnsServers, t.domainResolver.Server)
	}
	for _, options := range []*option.DialerOptions{t.derpDialer, t.wireGuardDialer} {
		if options == nil {
			continue
		}
		if options.Detour.Tag != "" {
			outbounds = append(outbounds, options.Detour.Tag)
		}
		if options.DomainResolver != nil && options.DomainResolver.Server != "" {
			dnsServers = append(dnsServers, options.DomainResolver.Server)
		}
	}
	return common.Uniq(outbounds), common.Uniq(dnsServers)
}

func (t *Endpoint) Start(stage adapter.StartStage, scope *adapter.Scope) error {
	switch stage {
	case adapter.StartStateInitialize:
		err := filemanager.MkdirAll(t.ctx, t.stateDirectory, 0o700)
		if err != nil {
			return E.Cause(err, "create state directory")
		}
		if !C.IsTvOS {
			err = filemanager.MkdirAll(t.ctx, t.taildrop.directory, 0o700)
			if err != nil {
				return E.Cause(err, "create taildrop directory")
			}
		}
		deviceOptions := t.deviceOptions
		deviceOptions.MemoryPressure = oomkiller.MemoryPressure(t.ctx)
		tunnelDevice, err := device.New(deviceOptions)
		if err != nil {
			return E.Cause(err, "create tunnel device")
		}
		scope.Add(tunnelDevice.Close)
		tunnelDevice.SetPacketWriter(func(packetBuffers []*buf.Buffer) error {
			if t.suspended.Load() && t.isDevicePaused() {
				buf.ReleaseMulti(packetBuffers)
				return nil
			}
			t.onOutboundPacket()
			if t.suspended.Load() {
				buf.ReleaseMulti(packetBuffers)
				return nil
			}
			t.client.WriteBuffers(packetBuffers)
			return nil
		})
		t.device = tunnelDevice
		scope.Add(t.onDemandCtrl.Close)
		t.startup.Initialize(scope, t.logger, false, func() {
			t.cancelClose()
			t.invalidateLocalAddresses()
			t.notifyReadyUpdated()
		})
	case adapter.StartStateStart:
		t.startup.MarkPrepared()
	case adapter.StartStatePostStart:
		if err := t.ensureStarted(scope.Context()); err != nil {
			return err
		}
		t.startup.EnableInbound()
	}
	return nil
}

func (t *Endpoint) isStarted() bool {
	return t.started.Load() && (t.startup == nil || !t.startup.Closed())
}

func (t *Endpoint) CheckDirectSelf(ctx context.Context) error {
	if t.startup == nil {
		return nil
	}
	return endpoint.CheckDirectSelf(ctx, t.startup.Node())
}

func (t *Endpoint) ensureStarted(ctx context.Context) error {
	if err := endpoint.CheckDirectSelf(ctx, t.startup.Node()); err != nil {
		return err
	}
	return t.startup.EnsureStarted(ctx, t.startupGraph, func(scope *adapter.Scope) error {
		return t.start(scope)
	})
}

func (t *Endpoint) wrapUnderlayDialer(d N.Dialer) N.Dialer {
	if d == nil {
		return nil
	}
	return &tailscaleUnderlayDialer{
		Dialer:   endpoint.WrapUnderlayDialer(d, t.startup.Node()),
		endpoint: t,
	}
}

func (t *Endpoint) start(scope *adapter.Scope) error {
	err := endpoint.LockStateDirectory(t.ctx, scope, "Tailscale", t.stateDirectory, "tailscaled.state.lock")
	if err != nil {
		return err
	}
	err = t.device.Start()
	if err != nil {
		return err
	}
	var derpDialer N.Dialer
	queryOptions := t.controlDialer.(dialer.ResolveDialer).QueryOptions()
	if t.derpDialer != nil {
		derpDialer, err = dialer.NewWithOptions(dialer.Options{
			Context: t.ctx,
			Options: *t.derpDialer,
		})
		if err != nil {
			return E.Cause(err, "create DERP dialer")
		}
		derpDialer = t.wrapUnderlayDialer(derpDialer)
		if resolver := t.derpDialer.DomainResolver; resolver != nil && resolver.Server != "" {
			queryOptions, err = dialer.NewDNSQueryOptions(t.ctx, resolver, true)
			if err != nil {
				return E.Cause(err, "create DERP domain resolver")
			}
		}
	}
	environment, err := newEnvironment(t.ctx, t.logger, derpDialer, queryOptions, t.wireGuardDialer)
	if err != nil {
		return err
	}
	if environment.UDPDetour != nil {
		environment.UDPDetour = t.wrapUnderlayDialer(environment.UDPDetour)
	}
	baseLookup := environment.Lookup
	environment.Lookup = func(ctx context.Context, domain string) ([]netip.Addr, error) {
		addresses, lookupErr := baseLookup(endpoint.ContextWithStartupOwner(ctx, t.startup.Node()), domain)
		if lookupErr != nil {
			if endpoint.IsStartupFastFailError(lookupErr) {
				t.setCycleError(lookupErr)
			}
			return nil, lookupErr
		}
		t.setCycleError(nil)
		return addresses, nil
	}
	controlDialer := t.wrapUnderlayDialer(t.controlDialer)
	scope.Add(t.closeResolvers)
	scope.Add(t.closeViaPingPorts)
	t.certificates = certificate.New(certificate.Options{
		Context:   scope.Context(),
		Logger:    t.logger,
		Client:    t.client,
		Directory: filepath.Join(t.stateDirectory, "certs"),
		HTTPClient: &http.Client{
			Transport: newCertificateHTTPTransport(controlDialer, environment.TLSConfig),
		},
	})
	scope.Add(t.certificates.Close)
	var sshHostKeys []string
	if t.sshOptions != nil && t.sshOptions.Enabled {
		degraded, fatal := tailssh.CheckServerSupport(t.platformInterface)
		if fatal != nil {
			t.logger.Warn(E.Cause(fatal, "SSH server unavailable"))
		} else {
			if degraded != "" {
				t.logger.Warn("SSH server degraded: ", degraded)
			}
			sshServer, err := tailssh.New(t.ctx, t.client, t.platformInterface, t.stateDirectory, t.sshOptions, t.logger)
			if err != nil {
				return E.Cause(err, "create SSH server")
			}
			scope.Add(sshServer.Close)
			t.sshServer = sshServer
			sshHostKeys = sshServer.HostKeys()
		}
	}
	if t.onDemand {
		t.suspended.Store(true)
		t.client.SetSuspended(true)
	}
	err = t.client.Start(scope.Context(), tailscale.StartOptions{
		Environment:      environment,
		ControlDialer:    &dialer.LoggingDialer{Dialer: controlDialer, Logger: t.logger},
		PeerDialer:       t.device,
		InboundHeadroom:  tun.MaxReturnHeadroom,
		SSHHostKeys:      sshHostKeys,
		ExchangePeerDNS:  t.exchangePeerDNS,
		ExchangeMagicDNS: t.magicDNS.Exchange,
		Configure:        t.configure,
		WriteInbound:     t.device.WriteInboundBuffers,
		NewOutboundQueue: func(handler func(packetBuffers []*buf.Buffer)) *tun.OutboundQueue {
			return t.device.NewOutboundQueue(func(packetBuffers []*buf.Buffer) {
				t.onOutboundPacket()
				handler(packetBuffers)
			})
		},
		NewExitNodeStack: t.newExitNodeStack,
	})
	if err != nil {
		return err
	}
	scope.Add(t.client.Close)
	var watchGroup sync.WaitGroup
	scope.Add(func() error {
		watchGroup.Wait()
		return nil
	})
	watchGroup.Go(func() {
		t.watchReady(scope.Context())
	})
	t.taildrop.start(t.client)
	scope.Add(t.taildrop.close)
	t.started.Store(true)
	t.notifyReadyUpdated()
	scope.Add(func() error {
		t.started.Store(false)
		t.invalidateLocalAddresses()
		t.notifyReadyUpdated()
		return nil
	})
	return nil
}

func (t *Endpoint) watchReady(ctx context.Context) {
	for {
		snapshot := t.client.Snapshot()
		t.syncLocalAddresses(snapshot)
		if snapshot.Online {
			t.setCycleError(nil)
			t.maybeMarkReady(snapshot)
			t.onDemandCtrl.NotifySuspendable()
		}
		select {
		case <-ctx.Done():
			return
		case <-snapshot.Changed:
		}
	}
}

func (t *Endpoint) notifyReadyUpdated() {
	t.readyAccess.Lock()
	if t.readyUpdated != nil {
		close(t.readyUpdated)
		t.readyUpdated = make(chan struct{})
	}
	t.readyAccess.Unlock()
}

func (t *Endpoint) setCycleError(err error) {
	t.readyAccess.Lock()
	t.cycleError = err
	if t.readyUpdated != nil {
		close(t.readyUpdated)
		t.readyUpdated = make(chan struct{})
	}
	t.readyAccess.Unlock()
}

func (t *Endpoint) configuredExitNode() string {
	t.readyAccess.Lock()
	exitNode := t.exitNode
	t.readyAccess.Unlock()
	return exitNode
}

func (t *Endpoint) isStartupDial(ctx context.Context) bool {
	return t.startup == nil || !t.startup.InboundReady() || endpoint.IsStartupDialFromContext(ctx)
}

func (t *Endpoint) pendingAuthError(snapshot *tailscale.Snapshot) error {
	if snapshot == nil || snapshot.Online {
		return nil
	}
	switch snapshot.State {
	case tailscale.StateNeedsLogin:
		if snapshot.AuthURL != "" {
			return E.Extend(endpoint.ErrInteractiveAuthRequired, "tailscale endpoint[", t.Tag(), "]: ", snapshot.AuthURL)
		}
		return E.Extend(endpoint.ErrInteractiveAuthRequired, "tailscale endpoint[", t.Tag(), "] requires login")
	case tailscale.StateNeedsMachineAuth:
		return E.Extend(endpoint.ErrInteractiveAuthRequired, "tailscale endpoint[", t.Tag(), "] requires machine authorization")
	}
	return nil
}

func (t *Endpoint) startupPendingAuthError(ctx context.Context, snapshot *tailscale.Snapshot) error {
	if !t.isStartupDial(ctx) {
		return nil
	}
	return t.pendingAuthError(snapshot)
}

func snapshotAddresses(snapshot *tailscale.Snapshot) (has4, has6 bool) {
	if snapshot == nil || snapshot.Network == nil || snapshot.Network.Self == nil {
		return false, false
	}
	for _, prefix := range snapshot.Network.Self.Addresses {
		if prefix.Addr().Is4() {
			has4 = true
		} else if prefix.Addr().Is6() {
			has6 = true
		}
	}
	return has4, has6
}

func isDirectTailnetDestination(snapshot *tailscale.Snapshot, destination M.Socksaddr) bool {
	if !destination.IsIP() {
		return false
	}
	if tailscale.IsMagicDNS(destination.AddrPort()) {
		return true
	}
	if snapshot == nil || snapshot.Network == nil {
		return false
	}
	if snapshot.IsLocalAddress(destination.Addr) {
		return true
	}
	peer, prefix := snapshot.Route(destination.Addr)
	return peer != nil && peer != snapshot.Network.Self && prefix.Bits() > 0
}

func (t *Endpoint) maybeMarkReady(snapshot *tailscale.Snapshot) {
	if snapshot == nil || !snapshot.Online {
		return
	}
	if t.configuredExitNode() != "" && snapshot.ExitNode == nil {
		return
	}
	t.startup.MarkReady()
}

func (t *Endpoint) isReadyForDestination(snapshot *tailscale.Snapshot, destination M.Socksaddr, requireExitNode bool) bool {
	if !t.isStarted() || t.suspended.Load() || snapshot == nil || !snapshot.Online {
		return false
	}
	if requireExitNode && t.configuredExitNode() != "" && !isDirectTailnetDestination(snapshot, destination) {
		if snapshot.ExitNode == nil {
			return false
		}
	}
	if t.systemInterface {
		return true
	}
	has4, has6 := snapshotAddresses(snapshot)
	if destination.IsIP() {
		if destination.IsIPv6() {
			return has6
		}
		return has4
	}
	return has4 || has6
}

func (t *Endpoint) isWrongAddressFamilyWhileRunning(snapshot *tailscale.Snapshot, destination M.Socksaddr) bool {
	if t.systemInterface || !destination.IsIP() || snapshot == nil || !snapshot.Online {
		return false
	}
	has4, has6 := snapshotAddresses(snapshot)
	if destination.IsIPv6() {
		return !has6 && has4
	}
	return !has4 && has6
}

func (t *Endpoint) isDevicePaused() bool {
	if t.ctx == nil {
		return false
	}
	pauseManager := service.FromContext[pause.Manager](t.ctx)
	return pauseManager != nil && pauseManager.IsDevicePaused()
}

func (t *Endpoint) callWaitReady(ctx context.Context, destination M.Socksaddr, requireExitNode bool) error {
	if t.testWaitReady != nil {
		return t.testWaitReady(ctx, destination, requireExitNode)
	}
	return t.waitReady(ctx, destination, requireExitNode)
}

func (t *Endpoint) waitReady(ctx context.Context, destination M.Socksaddr, requireExitNode bool) error {
	waitCtx, cancel := context.WithTimeout(ctx, C.TCPTimeout)
	defer cancel()
	if err := t.ensureStarted(waitCtx); err != nil {
		return err
	}
	if t.suspended.Load() && t.onDemand && t.isDevicePaused() {
		return endpoint.ErrSuspended
	}
	if err := t.resume(waitCtx); err != nil {
		return err
	}
	snapshot := t.currentSnapshot()
	if snapshot == nil {
		return tailscale.ErrNotReady
	}
	if authErr := t.startupPendingAuthError(ctx, snapshot); authErr != nil {
		return authErr
	}
	if t.isReadyForDestination(snapshot, destination, requireExitNode) {
		t.maybeMarkReady(snapshot)
		return nil
	}
	if !t.onDemand && t.startup.EverReady() {
		if t.isWrongAddressFamilyWhileRunning(snapshot, destination) {
			return nil
		}
		if requireExitNode && t.configuredExitNode() != "" && !isDirectTailnetDestination(snapshot, destination) {
			if !snapshot.Online || snapshot.ExitNode == nil {
				return E.New("Tailscale exit node is not ready yet")
			}
		}
		if !snapshot.Online {
			return tailscale.ErrNotReady
		}
		return nil
	}
	releaseWait, err := t.startupGraph.BeginWait(ctx, t.startup.Node())
	if err != nil {
		return err
	}
	defer releaseWait()

	startupDial := !t.startup.InboundReady() || endpoint.IsStartupDialFromContext(ctx)
	for {
		snapshot = t.currentSnapshot()
		if snapshot == nil {
			return tailscale.ErrNotReady
		}
		t.readyAccess.Lock()
		readyUpdated := t.readyUpdated
		cycleError := t.cycleError
		t.readyAccess.Unlock()
		if !t.isStarted() {
			return net.ErrClosed
		}
		if t.suspended.Load() && t.isDevicePaused() {
			return endpoint.ErrSuspended
		}
		if cycleError != nil && (startupDial || !errors.Is(cycleError, endpoint.ErrInteractiveAuthRequired)) {
			return cycleError
		}
		if authErr := t.startupPendingAuthError(ctx, snapshot); authErr != nil {
			return authErr
		}
		if t.isReadyForDestination(snapshot, destination, requireExitNode) {
			t.maybeMarkReady(snapshot)
			return nil
		}
		// If backend is already online and has an address in another family,
		// avoid burning the full timeout on an unavailable address family
		// (e.g. IPv6 candidate on an IPv4-only tailnet).
		if t.isWrongAddressFamilyWhileRunning(snapshot, destination) {
			return nil
		}
		select {
		case <-waitCtx.Done():
			return waitCtx.Err()
		case <-snapshot.Changed:
		case <-readyUpdated:
		}
	}
}

func (t *Endpoint) configure(config tailscale.InterfaceConfig) error {
	return t.device.UpdateConfiguration(device.Configuration{
		MTU:     t.deviceOptions.MTU,
		Address: config.Addresses,
		Routes:  config.Routes,
	})
}

func (t *Endpoint) exchangePeerDNS(ctx context.Context, source netip.AddrPort, query *mDNS.Msg) (*mDNS.Msg, error) {
	if !t.startup.InboundReady() {
		return dns.FixedResponseStatus(query, mDNS.RcodeRefused), nil
	}
	var metadata adapter.InboundContext
	metadata.Inbound = t.Tag()
	metadata.InboundType = t.Type()
	metadata.Source = M.SocksaddrFromNetIP(source)
	return t.dnsRouter.Exchange(adapter.WithContext(ctx, &metadata), query, adapter.DNSQueryOptions{})
}

func (t *Endpoint) SetTailscaleExitNode(ctx context.Context, stableID string) error {
	err := t.client.SetExitNode(ctx, stableID)
	if err == nil {
		t.readyAccess.Lock()
		t.exitNode = stableID
		t.readyAccess.Unlock()
		t.notifyReadyUpdated()
	}
	return err
}

func (t *Endpoint) Logout(ctx context.Context) error {
	t.invalidateResumeState()
	t.invalidateLocalAddresses()
	err := t.client.Logout(ctx)
	if err != nil {
		return E.Cause(err, "tailscale logout")
	}
	t.notifyReadyUpdated()
	return nil
}

func (t *Endpoint) Reauthenticate(ctx context.Context) error {
	if !t.isStarted() {
		return tailscale.ErrNotReady
	}
	t.invalidateResumeState()
	t.invalidateLocalAddresses()
	err := t.client.Reauthenticate(ctx)
	if err != nil {
		return E.Cause(err, "start interactive login")
	}
	return nil
}

func (t *Endpoint) invalidateResumeState() {
	t.suspendAccess.Lock()
	t.resumeGen++
	t.resumeAttempt = nil
	t.suspendAccess.Unlock()
}

func (t *Endpoint) HasNodeKey(publicKey key.NodePublic) bool {
	return t.client.HasNodeKey(publicKey)
}

func (t *Endpoint) MultiplexEnabled() bool {
	return true
}

func (t *Endpoint) InterfaceUpdated(ctx context.Context) {
	if !t.isStarted() {
		return
	}
	t.client.Rebind()
}

func (t *Endpoint) OnDemand() bool {
	return t.onDemand
}

func (t *Endpoint) SetKeepIdleConnections(keep bool) {
	if t.onDemandCtrl != nil && t.onDemandCtrl.Enabled() {
		t.onDemandCtrl.SetKeepIdleConnections(keep)
		return
	}
	if keep {
		t.requestResume()
	} else {
		t.suspendPhysical()
	}
}

func (t *Endpoint) AcquireOnDemandActivity(ctx context.Context) (func(), error) {
	return t.onDemandCtrl.Acquire(ctx)
}

func (t *Endpoint) HoldOnDemandActivity() func() {
	return t.onDemandCtrl.Hold()
}

func (t *Endpoint) onOutboundPacket() {
	if t.onDemand && t.isDevicePaused() {
		return
	}
	if t.onDemand && t.onDemandCtrl != nil {
		t.onDemandCtrl.TouchPacket(t.suspended.Load())
	} else if t.suspended.Load() {
		t.requestResume()
	}
}

func (t *Endpoint) requestResume() {
	if !t.suspended.Load() || t.resumePending.Swap(true) {
		return
	}
	go func() {
		defer func() {
			t.resumePending.Store(false)
			t.onDemandCtrl.NotifySuspendable()
		}()
		err := t.resume(t.closeCtx)
		if err != nil && !errors.Is(err, endpoint.ErrInteractiveAuthRequired) && t.closeCtx.Err() == nil {
			t.logger.Error(E.Cause(err, "resume"))
		}
	}()
}

func (t *Endpoint) setClientSuspended(suspended bool) {
	if t.testSetSuspended != nil {
		t.testSetSuspended(suspended)
		return
	}
	if t.client != nil {
		t.client.SetSuspended(suspended)
	}
}

func (t *Endpoint) hasSuspendableBackend() bool {
	return t.client != nil || t.testSetSuspended != nil
}

func (t *Endpoint) suspendPhysical() bool {
	t.suspendAccess.Lock()
	// Check in-flight or queued async resume before t.suspended because
	// t.suspended stays true until awaitRunning observes Online.
	if t.resumeAttempt != nil || t.resumePending.Load() {
		t.suspendAccess.Unlock()
		return false
	}
	snapshot := t.currentSnapshot()
	if !t.hasSuspendableBackend() || !t.isStarted() || snapshot == nil || (!snapshot.Online && t.suspended.Load()) {
		suspended := t.suspended.Load()
		t.suspendAccess.Unlock()
		return suspended
	}
	t.setClientSuspended(true)
	t.suspended.Store(true)
	t.invalidateLocalAddresses()
	t.suspendAccess.Unlock()
	t.resetResolvers()
	t.notifyReadyUpdated()
	var closeDone <-chan struct{}
	if t.closeCtx != nil {
		closeDone = t.closeCtx.Done()
	}
	for {
		snapshot = t.currentSnapshot()
		if snapshot == nil || !snapshot.Online || snapshot.Changed == nil {
			return true
		}
		select {
		case <-snapshot.Changed:
		case <-closeDone:
			return true
		}
	}
}

func (t *Endpoint) resume(ctx context.Context) error {
	if !t.suspended.Load() {
		return nil
	}
	if t.onDemand && t.isDevicePaused() {
		return endpoint.ErrSuspended
	}
	t.suspendAccess.Lock()
	if !t.suspended.Load() {
		t.suspendAccess.Unlock()
		return nil
	}
	attempt := t.resumeAttempt
	if attempt == nil {
		if !t.hasSuspendableBackend() || !t.isStarted() {
			t.suspendAccess.Unlock()
			return tailscale.ErrNotReady
		}
		t.setClientSuspended(false)
		t.resumeGen++
		gen := t.resumeGen
		attempt = &tailscaleResumeAttempt{done: make(chan struct{})}
		t.resumeAttempt = attempt
		go t.awaitRunning(attempt, gen)
	}
	t.suspendAccess.Unlock()
	var closeDone <-chan struct{}
	if t.closeCtx != nil {
		closeDone = t.closeCtx.Done()
	}
	select {
	case <-attempt.done:
	case <-ctx.Done():
		return ctx.Err()
	case <-closeDone:
		return net.ErrClosed
	}
	if attempt.err != nil {
		return attempt.err
	}
	if attempt.authErr != nil && t.isStartupDial(ctx) {
		return attempt.authErr
	}
	if t.suspended.Load() {
		return tailscale.ErrNotReady
	}
	return nil
}

func (t *Endpoint) awaitRunning(attempt *tailscaleResumeAttempt, gen uint64) {
	baseCtx := t.closeCtx
	if baseCtx == nil {
		baseCtx = context.Background()
	}
	timeout := t.testResumeTimeout
	if timeout <= 0 {
		timeout = C.TCPTimeout
	}
	watchCtx, cancel := context.WithTimeout(baseCtx, timeout)
	var running bool
	var authErr error
	for {
		snapshot := t.currentSnapshot()
		if snapshot == nil {
			break
		}
		if snapshot.Online {
			running = true
			break
		}
		if authErr = t.pendingAuthError(snapshot); authErr != nil {
			break
		}
		if snapshot.Changed == nil {
			break
		}
		select {
		case <-watchCtx.Done():
			goto doneWait
		case <-snapshot.Changed:
		}
	}
doneWait:
	cancel()
	t.suspendAccess.Lock()
	if t.resumeAttempt == attempt {
		t.resumeAttempt = nil
	}
	if t.resumeGen != gen {
		attempt.err = E.New("Tailscale backend resume superseded")
		t.suspendAccess.Unlock()
		close(attempt.done)
		return
	}
	keepUnsuspended := running || (!t.isDevicePaused() && (authErr != nil || (t.onDemandCtrl != nil && t.onDemandCtrl.KeepIdle())))
	if keepUnsuspended {
		t.suspended.Store(false)
		attempt.authErr = authErr
	} else {
		if authErr != nil {
			attempt.authErr = authErr
		}
		attempt.err = tailscale.ErrNotReady
		if baseCtx.Err() == nil && t.hasSuspendableBackend() {
			t.setClientSuspended(true)
		}
	}
	t.suspendAccess.Unlock()
	t.notifyReadyUpdated()
	close(attempt.done)
	if keepUnsuspended && t.onDemandCtrl != nil {
		t.onDemandCtrl.NotifySuspendable()
	}
}

func (t *Endpoint) currentSnapshot() *tailscale.Snapshot {
	if t.testSnapshot != nil {
		return t.testSnapshot()
	}
	if t.client != nil {
		return t.client.Snapshot()
	}
	return nil
}

func extractLocalAddressesFromSnapshot(snapshot *tailscale.Snapshot, system bool) adapter.EndpointLocalAddresses {
	if snapshot == nil || !snapshot.Online || snapshot.Network == nil || snapshot.Network.Self == nil {
		return adapter.EndpointLocalAddresses{}
	}
	selfAddrs := snapshot.Network.Self.Addresses
	addrs := make([]netip.Addr, 0, len(selfAddrs))
	for _, prefix := range selfAddrs {
		addr := prefix.Addr().Unmap()
		if !addr.IsValid() || tailscale.UnmapVia(addr) != addr {
			continue
		}
		addrs = append(addrs, addr)
	}
	return endpoint.BuildLocalAddressesFromAddrs(addrs, system)
}

func (t *Endpoint) invalidateLocalAddresses() {
	t.localAddrAccess.Lock()
	t.localAddrVersion.Add(1)
	if len(t.lastLocalAddrs) > 0 {
		t.lastLocalAddrs = nil
		t.localAddrGen++
	}
	t.localAddrAccess.Unlock()
}

func (t *Endpoint) syncLocalAddresses(snapshot *tailscale.Snapshot) {
	if !t.isStarted() || t.suspended.Load() {
		t.invalidateLocalAddresses()
		return
	}
	built := extractLocalAddressesFromSnapshot(snapshot, t.systemInterface)
	t.localAddrAccess.Lock()
	if len(built.Addresses) == 0 {
		t.localAddrVersion.Add(1)
		if len(t.lastLocalAddrs) > 0 {
			t.lastLocalAddrs = nil
			t.localAddrGen++
		}
	} else if !slices.Equal(t.lastLocalAddrs, built.Addresses) {
		t.localAddrVersion.Add(1)
		t.localAddrGen++
		t.lastLocalAddrs = slices.Clone(built.Addresses)
	}
	t.localAddrAccess.Unlock()
}

func (t *Endpoint) LocalAddresses() adapter.EndpointLocalAddresses {
	for range 2 {
		if !t.isStarted() || t.suspended.Load() {
			return adapter.EndpointLocalAddresses{}
		}
		versionBefore := t.localAddrVersion.Load()
		snapshot := t.currentSnapshot()
		if snapshot == nil || !snapshot.Online || snapshot.Network == nil || snapshot.Network.Self == nil {
			t.invalidateLocalAddresses()
			return adapter.EndpointLocalAddresses{}
		}
		built := extractLocalAddressesFromSnapshot(snapshot, t.systemInterface)
		t.localAddrAccess.Lock()
		if !t.isStarted() || t.suspended.Load() {
			t.localAddrAccess.Unlock()
			return adapter.EndpointLocalAddresses{}
		}
		if t.localAddrVersion.Load() != versionBefore {
			t.localAddrAccess.Unlock()
			continue
		}
		if len(built.Addresses) == 0 {
			t.localAddrVersion.Add(1)
			if len(t.lastLocalAddrs) > 0 {
				t.lastLocalAddrs = nil
				t.localAddrGen++
			}
		} else if !slices.Equal(t.lastLocalAddrs, built.Addresses) {
			t.localAddrVersion.Add(1)
			t.localAddrGen++
			t.lastLocalAddrs = slices.Clone(built.Addresses)
		}
		if len(built.Addresses) > 0 {
			built.Generation = t.localAddrGen
		}
		t.localAddrAccess.Unlock()
		return built
	}
	return adapter.EndpointLocalAddresses{}
}

func (t *Endpoint) dialIPWithLocal(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, bool, error) {
	if err := t.callWaitReady(ctx, destination, true); err != nil {
		return nil, false, err
	}
	if conn, handled, err := endpoint.TryLocalDial(ctx, t.ctx, t, network, destination); handled {
		return conn, err == nil, err
	}
	if tailscale.IsMagicDNS(destination.AddrPort()) {
		conn, err := t.client.DialMagicDNS(network)
		return conn, false, err
	}
	var remoteDialer N.Dialer = t.device
	if t.client != nil {
		remoteDialer = t.client.PeerDialer()
	}
	conn, err := remoteDialer.DialContext(ctx, network, destination)
	return conn, false, err
}

func (t *Endpoint) listenPacketIPWithLocal(ctx context.Context, destination M.Socksaddr) (net.PacketConn, bool, error) {
	if err := t.callWaitReady(ctx, destination, true); err != nil {
		return nil, false, err
	}
	if packetConn, _, handled, err := endpoint.TryLocalListenPacket(ctx, t.ctx, t, destination); handled {
		return packetConn, err == nil, err
	}
	if tailscale.IsMagicDNS(destination.AddrPort()) {
		conn, err := t.client.DialMagicDNS(N.NetworkUDP)
		if err != nil {
			return nil, false, err
		}
		return bufio.NewUnbindPacketConnWithAddr(conn, destination), false, nil
	}
	var remoteDialer N.Dialer = t.device
	if t.client != nil {
		remoteDialer = t.client.PeerDialer()
	}
	packetConn, err := remoteDialer.ListenPacket(ctx, destination)
	return packetConn, false, err
}

type endpointIPDialer struct {
	endpoint  *Endpoint
	usedLocal atomic.Bool
}

func (d *endpointIPDialer) DialContext(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, error) {
	conn, isLocal, err := d.endpoint.dialIPWithLocal(ctx, network, destination)
	d.usedLocal.Store(err == nil && isLocal)
	return conn, err
}

func (d *endpointIPDialer) ListenPacket(ctx context.Context, destination M.Socksaddr) (net.PacketConn, error) {
	conn, isLocal, err := d.endpoint.listenPacketIPWithLocal(ctx, destination)
	d.usedLocal.Store(err == nil && isLocal)
	return conn, err
}

func (t *Endpoint) DialContext(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, error) {
	switch network {
	case N.NetworkTCP:
		t.logger.InfoContext(ctx, "outbound connection to ", destination)
	case N.NetworkUDP:
		t.logger.InfoContext(ctx, "outbound packet connection to ", destination)
	}
	if err := t.CheckDirectSelf(ctx); err != nil {
		return nil, err
	}
	if conn, handled, err := endpoint.TryLocalDial(ctx, t.ctx, t, network, destination); handled {
		return conn, err
	}
	release, err := t.onDemandCtrl.Acquire(ctx)
	if err != nil {
		return nil, err
	}
	conn, isLocal, err := t.dialContext(ctx, network, destination)
	if err != nil {
		release()
		return nil, err
	}
	if isLocal {
		release()
		return conn, nil
	}
	return t.onDemandCtrl.WrapConn(conn, release), nil
}

func (t *Endpoint) dialContext(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, bool, error) {
	if destination.IsDomain() {
		// Wait for backend readiness without requiring exit node yet so
		// MagicDNS/direct tailnet names can resolve and dial directly.
		if err := t.callWaitReady(ctx, M.Socksaddr{}, false); err != nil {
			return nil, false, err
		}
		destinationAddresses, err := t.dnsRouter.Lookup(ctx, destination.Fqdn, t.innerDNSQueryOptions)
		if err != nil {
			return nil, false, err
		}
		ipDialer := &endpointIPDialer{endpoint: t}
		localDialer := endpoint.NewLocalAwareDialer(t.ctx, t, ipDialer)
		conn, err := N.DialSerial(ctx, localDialer, network, destination, destinationAddresses)
		return conn, err == nil && (localDialer.UsedLocal() || ipDialer.usedLocal.Load()), err
	}
	return t.dialIPWithLocal(ctx, network, destination)
}

func (t *Endpoint) ListenPacketWithDestination(ctx context.Context, destination M.Socksaddr) (net.PacketConn, netip.Addr, error) {
	t.logger.InfoContext(ctx, "outbound packet connection to ", destination)
	if err := t.CheckDirectSelf(ctx); err != nil {
		return nil, netip.Addr{}, err
	}
	if packetConn, destinationAddress, handled, err := endpoint.TryLocalListenPacket(ctx, t.ctx, t, destination); handled {
		return packetConn, destinationAddress, err
	}
	release, err := t.onDemandCtrl.Acquire(ctx)
	if err != nil {
		return nil, netip.Addr{}, err
	}
	packetConn, destinationAddress, isLocal, err := t.listenPacketWithDestination(ctx, destination)
	if err != nil {
		release()
		return nil, netip.Addr{}, err
	}
	if isLocal {
		release()
		return packetConn, destinationAddress, nil
	}
	return t.onDemandCtrl.WrapPacketConn(packetConn, release), destinationAddress, nil
}

func (t *Endpoint) listenPacketWithDestination(ctx context.Context, destination M.Socksaddr) (net.PacketConn, netip.Addr, bool, error) {
	if destination.IsDomain() {
		if err := t.callWaitReady(ctx, M.Socksaddr{}, false); err != nil {
			return nil, netip.Addr{}, false, err
		}
		destinationAddresses, err := t.dnsRouter.Lookup(ctx, destination.Fqdn, t.innerDNSQueryOptions)
		if err != nil {
			return nil, netip.Addr{}, false, err
		}
		ipDialer := &endpointIPDialer{endpoint: t}
		localDialer := endpoint.NewLocalAwareDialer(t.ctx, t, ipDialer)
		packetConn, destinationAddress, err := N.ListenSerial(ctx, localDialer, destination, destinationAddresses)
		if err != nil {
			return nil, netip.Addr{}, false, err
		}
		if localDialer.UsedLocal() || ipDialer.usedLocal.Load() {
			return packetConn, destinationAddress, true, nil
		}
		return endpoint.WrapRemotePacketConn(t.logger, t, packetConn), destinationAddress, false, nil
	}
	packetConn, isLocal, err := t.listenPacketIPWithLocal(ctx, destination)
	if err != nil {
		return nil, netip.Addr{}, false, err
	}
	if isLocal {
		if destination.IsIP() {
			return packetConn, destination.Addr.Unmap(), true, nil
		}
		return packetConn, netip.Addr{}, true, nil
	}
	if destination.IsIP() {
		return endpoint.WrapRemotePacketConn(t.logger, t, packetConn), destination.Addr, false, nil
	}
	return endpoint.WrapRemotePacketConn(t.logger, t, packetConn), netip.Addr{}, false, nil
}

func (t *Endpoint) ListenPacket(ctx context.Context, destination M.Socksaddr) (net.PacketConn, error) {
	packetConn, destinationAddress, err := t.ListenPacketWithDestination(ctx, destination)
	if err != nil {
		return nil, err
	}
	if destinationAddress.IsValid() && destination != M.SocksaddrFrom(destinationAddress, destination.Port) {
		return bufio.NewNATPacketConn(bufio.NewPacketConn(packetConn), M.SocksaddrFrom(destinationAddress, destination.Port), destination), nil
	}
	return packetConn, nil
}

func (t *Endpoint) PreferredDomain(metadata *adapter.InboundContext, domain string) bool {
	return t.client.Snapshot().DNS.Preferred(domain, !strings.Contains(domain, "."))
}

func (t *Endpoint) PreferredAddress(metadata *adapter.InboundContext, address netip.Addr) bool {
	if !t.isStarted() {
		return false
	}
	snapshot := t.client.Snapshot()
	peer, prefix := snapshot.Route(address)
	return peer != nil && peer != snapshot.Network.Self && prefix.Bits() > 0
}

type tailscaleUnderlayDialer struct {
	N.Dialer
	endpoint *Endpoint
}

func (d *tailscaleUnderlayDialer) DialContext(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, error) {
	conn, err := d.Dialer.DialContext(ctx, network, destination)
	if err != nil {
		if endpoint.IsStartupFastFailError(err) {
			d.endpoint.setCycleError(err)
		}
		return nil, err
	}
	d.endpoint.setCycleError(nil)
	return conn, nil
}

func (d *tailscaleUnderlayDialer) ListenPacket(ctx context.Context, destination M.Socksaddr) (net.PacketConn, error) {
	conn, err := d.Dialer.ListenPacket(ctx, destination)
	if err != nil {
		if endpoint.IsStartupFastFailError(err) {
			d.endpoint.setCycleError(err)
		}
		return nil, err
	}
	d.endpoint.setCycleError(nil)
	return conn, nil
}

func (d *tailscaleUnderlayDialer) Upstream() any {
	return d.Dialer
}
