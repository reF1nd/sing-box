package ikev2

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"slices"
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
	"github.com/sagernet/sing-box/transport/device"
	"github.com/sagernet/sing-ikev2"
	"github.com/sagernet/sing-tun"
	"github.com/sagernet/sing/common/buf"
	"github.com/sagernet/sing/common/bufio"
	E "github.com/sagernet/sing/common/exceptions"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"github.com/sagernet/sing/common/ntp"
	"github.com/sagernet/sing/service"
	"github.com/sagernet/sing/service/pause"

	mDNS "github.com/miekg/dns"
	"go4.org/netipx"
)

var (
	_ adapter.OutboundWithPreferredRoutes = (*ClientEndpoint)(nil)
	_ adapter.FlowOutboundDomainResolver  = (*ClientEndpoint)(nil)
	_ adapter.InterfaceUpdateListener     = (*ClientEndpoint)(nil)
	_ adapter.OnDemandEndpoint            = (*ClientEndpoint)(nil)
	_ adapter.OnDemandActivityHolder      = (*ClientEndpoint)(nil)
	_ adapter.LocalAddressEndpoint        = (*ClientEndpoint)(nil)
	_ dialer.PacketDialerWithDestination  = (*ClientEndpoint)(nil)
	_ tun.Port                            = (*ClientEndpoint)(nil)
)

type ClientEndpoint struct {
	endpointBase
	ctx                       context.Context
	loopContext               context.Context
	cancelLoop                context.CancelFunc
	dnsRouter                 adapter.DNSRouter
	queryOptions              adapter.DNSQueryOptions
	innerDNSQueryOptions      adapter.DNSQueryOptions
	server                    string
	client                    *ikev2.Client
	deviceOptions             *device.Options
	device                    device.Device
	onDemand                  bool
	onDemandCtrl              *endpoint.OnDemandController
	startup                   *endpoint.StartupCoordinator
	startupGraph              *endpoint.StartupGraph
	stateAccess               sync.Mutex
	state                     atomic.Pointer[clientState]
	localAddressGen           atomic.Uint64
	testClientReady           func() bool
	dnsTransport              *DNSTransport
	deviceStarted             bool
	deviceConfiguration       device.Configuration
	statusAccess              sync.Mutex
	statusUpdated             chan struct{}
	cycleError                error
	addressAccess             sync.Mutex
	failedOnDemandAddrs       map[netip.Addr]struct{}
	attemptOnDemandAddrs      []netip.Addr
	recordFailedAddrOnSuspend atomic.Bool
}

type clientState struct {
	started              bool
	tunnelConfigured     bool
	localAddressesActive bool
	dnsConfigured        bool
	dnsEverConfigured    bool
	dnsConfigErr         error
	routeSet             *netipx.IPSet
	preferredDomains     []string
	configuration        ikev2.TunnelConfiguration
	localAddressSnapshot adapter.EndpointLocalAddresses
}

func NewClientEndpoint(ctx context.Context, router adapter.Router, logger log.ContextLogger, tag string, options option.IKEv2ClientEndpointOptions) (adapter.Endpoint, error) {
	if err := options.TCPCongestionControl.Validate(); err != nil {
		return nil, err
	}
	innerDNSQueryOptions, err := dialer.NewInnerDNSQueryOptions(ctx, options.InnerDomainResolver)
	if err != nil {
		return nil, E.Cause(err, "inner domain resolver")
	}
	loopContext, cancelLoop := context.WithCancel(ctx)
	clientEndpoint := &ClientEndpoint{
		endpointBase: endpointBase{
			Adapter: endpoint.NewAdapterWithDialerOptions(C.TypeIKEv2Client, tag, []string{N.NetworkTCP, N.NetworkUDP, N.NetworkICMP}, options.DialerOptions),
			router:  router,
			logger:  logger,
			system:  options.System,
			network: service.FromContext[adapter.NetworkManager](ctx),
		},
		ctx:                  ctx,
		loopContext:          loopContext,
		cancelLoop:           cancelLoop,
		dnsRouter:            service.FromContext[adapter.DNSRouter](ctx),
		innerDNSQueryOptions: innerDNSQueryOptions,
		server:               options.Server,
		onDemand:             options.OnDemand,
		startup:              endpoint.NewStartupCoordinator(tag),
		startupGraph:         endpoint.StartupGraphFromContext(ctx),
		statusUpdated:        make(chan struct{}),
	}
	clientEndpoint.state.Store(new(clientState))
	success := false
	defer func() {
		if success {
			return
		}
		cancelLoop()
	}()
	outboundDialer, err := dialer.NewWithOptions(dialer.Options{
		Context:          ctx,
		Options:          options.DialerOptions,
		RemoteIsDomain:   options.ServerIsDomain(),
		ResolverOnDetour: true,
		NewDialer:        true,
	})
	if err != nil {
		return nil, err
	}
	resolveDialer, isResolveDialer := outboundDialer.(dialer.ResolveDialer)
	if isResolveDialer {
		clientEndpoint.queryOptions = resolveDialer.QueryOptions()
	}
	underlayDialer := &ikev2UnderlayDialer{
		Dialer:   endpoint.WrapUnderlayDialer(outboundDialer, clientEndpoint.startup.Node()),
		endpoint: clientEndpoint,
	}
	clientOptions, err := clientEndpoint.buildClientOptions(options, underlayDialer)
	if err != nil {
		return nil, err
	}
	packetFrontHeadroom, packetRearHeadroom := clientOptions.DataPacketHeadroom()
	clientEndpoint.deviceOptions = newDeviceOptions(ctx, logger, clientEndpoint, options.IKEv2EndpointOptions, time.Duration(options.UDPTimeout), clientOptions.TunnelMTU(), nil)
	clientEndpoint.deviceOptions.PacketFrontHeadroom = packetFrontHeadroom
	clientEndpoint.deviceOptions.PacketRearHeadroom = packetRearHeadroom
	client, err := ikev2.NewClient(clientOptions)
	if err != nil {
		return nil, err
	}
	clientEndpoint.client = client
	clientEndpoint.onDemandCtrl = endpoint.NewOnDemandController(endpoint.OnDemandOptions{
		Enabled:        options.OnDemand,
		ResumeOnPacket: true,
		Suspend: func() bool {
			clientEndpoint.onBeforeSuspend()
			clientEndpoint.invalidateLocalAddresses()
			clientEndpoint.client.Suspend()
			clientEndpoint.notifyStatusUpdated()
			return true
		},
		Resume: func() {
			clientEndpoint.client.Resume()
			clientEndpoint.notifyStatusUpdated()
		},
		OnPolicy: clientEndpoint.onKeepIdlePolicyChanged,
	})
	success = true
	return clientEndpoint, nil
}

func (c *ClientEndpoint) buildClientOptions(options option.IKEv2ClientEndpointOptions, outboundDialer N.Dialer) (ikev2.ClientOptions, error) {
	certificateAuthority, err := materialSource(c.ctx, "certificate", options.Certificate, options.CertificatePath)
	if err != nil {
		return ikev2.ClientOptions{}, err
	}
	clientCertificate, err := materialSource(c.ctx, "client_certificate", options.ClientCertificate, options.ClientCertificatePath)
	if err != nil {
		return ikev2.ClientOptions{}, err
	}
	clientKey, err := materialSource(c.ctx, "client_key", options.ClientKey, options.ClientKeyPath)
	if err != nil {
		return ikev2.ClientOptions{}, err
	}
	authentication := ikev2.ClientAuthenticationOptions{
		Certificate: clientCertificate,
		Key:         clientKey,
		Username:    options.Username,
		Password:    options.Password,
	}
	if options.PreSharedKey != "" {
		authentication.PresharedKey = []byte(options.PreSharedKey)
	}
	if options.EAPTLS != nil {
		authentication.EAPTLS, err = buildClientEAPTLSOptions(c.ctx, *options.EAPTLS)
		if err != nil {
			return ikev2.ClientOptions{}, err
		}
	}
	return ikev2.ClientOptions{
		Context:          c.loopContext,
		Logger:           c.logger,
		Time:             ntp.TimeFuncFromContext(c.ctx),
		Server:           options.ServerOptions.Build(),
		Transport:        ikev2.Transport(options.Transport),
		NATTraversalPort: options.NATTraversalPort,
		TCPFallback:      options.TCPFallback,
		TCPFallbackPort:  options.TCPFallbackPort,
		Dialer:           outboundDialer,
		LookupAddresses: func(ctx context.Context, domain string) ([]netip.Addr, error) {
			underlayCtx := endpoint.ContextWithStartupOwner(ctx, c.startup.Node())
			addresses, lookupErr := c.dnsRouter.Lookup(underlayCtx, domain, c.queryOptions)
			if lookupErr != nil {
				if endpoint.IsStartupFastFailError(lookupErr) {
					c.setCycleError(lookupErr)
				}
				return nil, lookupErr
			}
			return c.filterOnDemandAddresses(addresses), nil
		},
		LocalID:              options.LocalID,
		RemoteID:             options.RemoteID,
		RootCAs:              adapter.RootPoolFromContext(c.ctx),
		CertificateAuthority: certificateAuthority,
		Authentication:       authentication,
		IKEProposals:         options.IKEProposals,
		ESPProposals:         options.ESPProposals,
		PostQuantum:          ikev2.PostQuantumKeyExchangeMode(options.PostQuantum),
		MTU:                  options.MTU,
		Timing:               buildTimingOptions(options.IKEv2ProtocolOptions),
		IncomingPacketHeadroom: func() int {
			return c.device.FrontHeadroom()
		},
		OnTunnelConfiguration: c.handleTunnelConfiguration,
	}, nil
}

func buildClientEAPTLSOptions(ctx context.Context, options option.IKEv2ClientEAPTLSOptions) (*ikev2.ClientEAPTLSOptions, error) {
	certificateAuthority, err := materialSource(ctx, "eap_tls.certificate", options.Certificate, options.CertificatePath)
	if err != nil {
		return nil, err
	}
	clientCertificate, err := materialSource(ctx, "eap_tls.client_certificate", options.ClientCertificate, options.ClientCertificatePath)
	if err != nil {
		return nil, err
	}
	clientKey, err := materialSource(ctx, "eap_tls.client_key", options.ClientKey, options.ClientKeyPath)
	if err != nil {
		return nil, err
	}
	return &ikev2.ClientEAPTLSOptions{
		Identity:             options.Identity,
		Certificate:          clientCertificate,
		Key:                  clientKey,
		CertificateAuthority: certificateAuthority,
		ServerName:           options.ServerName,
	}, nil
}

func (c *ClientEndpoint) handleTunnelConfiguration(event ikev2.TunnelConfigurationEvent) error {
	configuration := event.Configuration
	routeSet, err := buildRouteSet(configuration)
	if err != nil {
		return E.Cause(err, "build route set")
	}
	deviceConfiguration := device.Configuration{
		MTU:     configuration.MTU,
		Address: configuration.Addresses,
	}
	c.stateAccess.Lock()
	if !c.deviceStarted || deviceConfiguration.MTU != c.deviceConfiguration.MTU || !slices.Equal(deviceConfiguration.Address, c.deviceConfiguration.Address) {
		err = c.device.UpdateConfiguration(deviceConfiguration)
		if err != nil {
			c.deviceConfiguration = device.Configuration{}
			c.stateAccess.Unlock()
			return E.Cause(err, "update device configuration")
		}
		c.deviceConfiguration = deviceConfiguration
	}
	if !c.deviceStarted {
		err = c.device.Start()
		if err != nil {
			c.stateAccess.Unlock()
			return E.Cause(err, "start device")
		}
		c.deviceStarted = true
	}
	previousState := c.state.Load()
	dnsUpdated := !previousState.tunnelConfigured ||
		!previousState.dnsConfigured ||
		!slices.Equal(previousState.configuration.DNS, configuration.DNS) ||
		!slices.Equal(previousState.configuration.SplitDNSDomains, configuration.SplitDNSDomains)
	generation := previousState.localAddressSnapshot.Generation
	if generation == 0 ||
		!previousState.localAddressesActive ||
		!previousState.tunnelConfigured ||
		!slices.Equal(previousState.configuration.Addresses, configuration.Addresses) {
		generation = c.localAddressGen.Add(1)
	}
	c.updateState(func(state *clientState) {
		state.tunnelConfigured = true
		state.localAddressesActive = len(configuration.Addresses) > 0
		if dnsUpdated {
			state.dnsConfigured = false
			state.dnsConfigErr = nil
		}
		state.routeSet = routeSet
		state.preferredDomains = canonicalDomains(configuration.SplitDNSDomains)
		state.configuration = configuration
		state.localAddressSnapshot = endpoint.BuildLocalAddressesWithGeneration(configuration.Addresses, c.system, generation)
	})
	dnsTransport := c.dnsTransport
	c.stateAccess.Unlock()
	if dnsUpdated {
		var dnsErr error
		if dnsTransport != nil {
			dnsErr = dnsTransport.updateConfiguration(configuration)
		}
		c.stateAccess.Lock()
		c.updateState(func(state *clientState) {
			if state.tunnelConfigured {
				state.dnsConfigured = dnsErr == nil
				if dnsErr == nil {
					state.dnsEverConfigured = true
				}
				state.dnsConfigErr = dnsErr
			}
		})
		c.stateAccess.Unlock()
	}
	c.notifyStatusUpdated()
	if c.ready() && c.client.Ready() {
		c.markOnDemandConnected()
		c.startup.MarkReady()
	}
	switch event.Reason {
	case ikev2.TunnelConfigurationEventMobility:
		if configuration.RemoteAddress.IsValid() {
			c.logger.Info("tunnel path changed to ", configuration.RemoteAddress, ", MTU ", configuration.MTU)
		} else {
			c.logger.Info("tunnel path changed, MTU ", configuration.MTU)
		}
	case ikev2.TunnelConfigurationEventPathMTU:
		c.logger.Info("tunnel MTU updated to ", configuration.MTU)
	}
	return nil
}

func buildRouteSet(configuration ikev2.TunnelConfiguration) (*netipx.IPSet, error) {
	var builder netipx.IPSetBuilder
	for _, route := range configuration.Routes {
		builder.AddPrefix(route)
	}
	if configuration.RemoteAddress.IsValid() {
		remoteAddress := configuration.RemoteAddress.Unmap().WithZone("")
		builder.Remove(remoteAddress)
	}
	return builder.IPSet()
}

func canonicalDomains(domains []string) []string {
	var canonical []string
	for _, domain := range domains {
		if domain == "" {
			continue
		}
		fqdn := mDNS.CanonicalName(domain)
		if !slices.Contains(canonical, fqdn) {
			canonical = append(canonical, fqdn)
		}
	}
	return canonical
}

func (c *ClientEndpoint) updateState(update func(state *clientState)) {
	newState := *c.state.Load()
	update(&newState)
	c.state.Store(&newState)
}

func (c *ClientEndpoint) installDNSTransport(dnsTransport *DNSTransport) error {
	c.stateAccess.Lock()
	if c.dnsTransport != nil && c.dnsTransport != dnsTransport && c.dnsTransport.Tag() != dnsTransport.Tag() {
		c.stateAccess.Unlock()
		return E.New("only one DNS server is allowed for an endpoint")
	}
	c.dnsTransport = dnsTransport
	state := *c.state.Load()
	c.stateAccess.Unlock()
	if state.tunnelConfigured {
		dnsErr := dnsTransport.updateConfiguration(state.configuration)
		c.stateAccess.Lock()
		c.updateState(func(current *clientState) {
			if current.tunnelConfigured {
				current.dnsConfigured = dnsErr == nil
				if dnsErr == nil {
					current.dnsEverConfigured = true
				}
				current.dnsConfigErr = dnsErr
			}
		})
		c.stateAccess.Unlock()
		c.notifyStatusUpdated()
	}
	return nil
}

func (c *ClientEndpoint) uninstallDNSTransport(dnsTransport *DNSTransport) {
	c.stateAccess.Lock()
	if c.dnsTransport == dnsTransport {
		c.dnsTransport = nil
	}
	c.stateAccess.Unlock()
}

func (c *ClientEndpoint) Start(stage adapter.StartStage, scope *adapter.Scope) error {
	switch stage {
	case adapter.StartStateInitialize:
		scope.Add(func() error {
			c.notifyStatusUpdated()
			return nil
		})
		scope.Add(func() error {
			c.cancelLoop()
			return nil
		})
		c.deviceOptions.MemoryPressure = oomkiller.MemoryPressure(c.ctx)
		tunnelDevice, err := device.New(*c.deviceOptions)
		if err != nil {
			return err
		}
		scope.Add(tunnelDevice.Close)
		tunnelDevice.SetPacketWriter(c.writePacketBuffers)
		c.device = tunnelDevice
		c.deviceOptions = nil
		c.startup.Initialize(scope, c.logger, true, c.notifyStatusUpdated)
		scope.Add(c.onDemandCtrl.Close)
	case adapter.StartStatePostStart:
		if err := c.ensureStarted(scope.Context()); err != nil {
			return err
		}
		c.startup.EnableInbound()
	}
	return nil
}

func (c *ClientEndpoint) ensureStarted(ctx context.Context) error {
	if err := endpoint.CheckDirectSelf(ctx, c.startup.Node()); err != nil {
		return err
	}
	return c.startup.EnsureStarted(ctx, c.startupGraph, func(scope *adapter.Scope) error {
		var loopGroup sync.WaitGroup
		scope.Add(func() error {
			loopGroup.Wait()
			return nil
		})
		if c.onDemand {
			c.client.Suspend()
		}
		err := c.client.Start()
		if err != nil {
			return err
		}
		scope.Add(c.client.Close)
		c.stateAccess.Lock()
		c.updateState(func(state *clientState) {
			state.started = true
		})
		c.stateAccess.Unlock()
		c.notifyStatusUpdated()
		scope.Add(func() error {
			c.stateAccess.Lock()
			c.updateState(func(state *clientState) {
				state.started = false
				state.localAddressesActive = false
			})
			c.stateAccess.Unlock()
			c.notifyStatusUpdated()
			return nil
		})
		loopGroup.Go(func() {
			c.readLoop(scope.Context())
		})
		loopGroup.Go(func() {
			c.watchInitialReady(scope.Context())
		})
		return nil
	})
}

func (c *ClientEndpoint) watchInitialReady(ctx context.Context) {
	for {
		if c.startup.EverReady() {
			return
		}
		clientUpdated := c.client.StatusUpdated()
		c.statusAccess.Lock()
		statusUpdated := c.statusUpdated
		c.statusAccess.Unlock()
		if c.ready() && c.client.Ready() {
			c.markOnDemandConnected()
			c.startup.MarkReady()
			return
		}
		select {
		case <-ctx.Done():
			return
		case <-statusUpdated:
		case <-clientUpdated:
		}
	}
}

type ikev2UnderlayDialer struct {
	N.Dialer
	endpoint *ClientEndpoint
}

func (d *ikev2UnderlayDialer) DialContext(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, error) {
	if !d.endpoint.clientReady() {
		d.endpoint.invalidateLocalAddresses()
	}
	if destination.Addr.IsValid() {
		d.endpoint.recordOnDemandDialAddr(destination.Addr)
	}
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

func (c *ClientEndpoint) recordOnDemandDialAddr(addr netip.Addr) {
	if !c.onDemand || !addr.IsValid() {
		return
	}
	addr = addr.Unmap()
	c.addressAccess.Lock()
	if !slices.Contains(c.attemptOnDemandAddrs, addr) {
		c.attemptOnDemandAddrs = append(c.attemptOnDemandAddrs, addr)
	}
	c.addressAccess.Unlock()
}

func (c *ClientEndpoint) filterOnDemandAddresses(addresses []netip.Addr) []netip.Addr {
	if !c.onDemand || len(addresses) <= 1 || (c.onDemandCtrl != nil && c.onDemandCtrl.KeepIdle()) {
		return addresses
	}
	c.addressAccess.Lock()
	defer c.addressAccess.Unlock()
	if len(c.failedOnDemandAddrs) == 0 {
		return addresses
	}
	filtered := make([]netip.Addr, 0, len(addresses))
	for _, addr := range addresses {
		if _, failed := c.failedOnDemandAddrs[addr.Unmap()]; !failed {
			filtered = append(filtered, addr)
		}
	}
	if len(filtered) == 0 {
		clear(c.failedOnDemandAddrs)
		return addresses
	}
	return filtered
}

func (c *ClientEndpoint) onBeforeSuspend() {
	timedOut := c.recordFailedAddrOnSuspend.Swap(false)
	ready := c.client != nil && c.client.Ready()
	c.addressAccess.Lock()
	if !ready && timedOut && len(c.attemptOnDemandAddrs) > 0 {
		if c.failedOnDemandAddrs == nil {
			c.failedOnDemandAddrs = make(map[netip.Addr]struct{}, len(c.attemptOnDemandAddrs))
		}
		for _, addr := range c.attemptOnDemandAddrs {
			c.failedOnDemandAddrs[addr] = struct{}{}
		}
	}
	c.attemptOnDemandAddrs = nil
	c.addressAccess.Unlock()
}

func (c *ClientEndpoint) markOnDemandConnected() {
	if !c.onDemand {
		return
	}
	c.recordFailedAddrOnSuspend.Store(false)
	c.addressAccess.Lock()
	c.attemptOnDemandAddrs = nil
	c.addressAccess.Unlock()
}

func (c *ClientEndpoint) clearOnDemandAddressFailures() {
	if !c.onDemand {
		return
	}
	c.recordFailedAddrOnSuspend.Store(false)
	c.addressAccess.Lock()
	clear(c.failedOnDemandAddrs)
	c.attemptOnDemandAddrs = nil
	c.addressAccess.Unlock()
}

func (d *ikev2UnderlayDialer) Upstream() any {
	return d.Dialer
}

func (c *ClientEndpoint) notifyStatusUpdated() {
	c.statusAccess.Lock()
	c.notifyStatusUpdatedLocked()
	c.statusAccess.Unlock()
}

func (c *ClientEndpoint) notifyStatusUpdatedLocked() {
	if c.statusUpdated != nil {
		close(c.statusUpdated)
		c.statusUpdated = make(chan struct{})
	}
}

func (c *ClientEndpoint) setCycleError(err error) {
	c.statusAccess.Lock()
	c.cycleError = err
	c.notifyStatusUpdatedLocked()
	c.statusAccess.Unlock()
}

var errIKEv2LocalReady = errors.New("ikev2 local ready")

func (c *ClientEndpoint) readyForDNS() bool {
	state := c.state.Load()
	return state.started && state.tunnelConfigured && state.dnsConfigured
}

func (c *ClientEndpoint) readyCondition(requireDNS bool) bool {
	if requireDNS {
		return c.readyForDNS()
	}
	return c.ready()
}

func (c *ClientEndpoint) readLoop(ctx context.Context) {
	for {
		packetBuffers, err := c.client.ReadDataPackets(ctx)
		if err != nil {
			return
		}
		err = c.device.WriteInboundBuffers(packetBuffers)
		if err != nil {
			if E.IsCanceled(err) || ctx.Err() != nil {
				return
			}
			c.logger.Debug(E.Cause(err, "write packet to device"))
		}
	}
}

func (c *ClientEndpoint) InterfaceUpdated(ctx context.Context) {
	c.clearOnDemandAddressFailures()
	c.client.UpdateNetwork()
}

func (c *ClientEndpoint) OnDemand() bool {
	return c.onDemand
}

func (c *ClientEndpoint) SetKeepIdleConnections(keep bool) {
	c.onDemandCtrl.SetKeepIdleConnections(keep)
}

func (c *ClientEndpoint) AcquireOnDemandActivity(ctx context.Context) (func(), error) {
	return c.onDemandCtrl.Acquire(ctx)
}

func (c *ClientEndpoint) HoldOnDemandActivity() func() {
	return c.onDemandCtrl.Hold()
}

func (c *ClientEndpoint) onKeepIdlePolicyChanged(keepIdle bool) {
	if keepIdle {
		c.clearOnDemandAddressFailures()
	}
	c.stateAccess.Lock()
	dnsTransport := c.dnsTransport
	c.stateAccess.Unlock()
	if dnsTransport != nil {
		dnsTransport.syncKeepIdleConnections()
	}
	c.notifyStatusUpdated()
}

func (c *ClientEndpoint) isDevicePaused() bool {
	if c.ctx == nil {
		return false
	}
	pauseManager := service.FromContext[pause.Manager](c.ctx)
	return pauseManager != nil && pauseManager.IsDevicePaused()
}

func (c *ClientEndpoint) waitReady(ctx context.Context) error {
	return c.waitReadyMode(ctx, false)
}

func (c *ClientEndpoint) waitReadyForDNS(ctx context.Context) error {
	return c.waitReadyMode(ctx, true)
}

func (c *ClientEndpoint) waitReadyMode(ctx context.Context, requireDNS bool) (retErr error) {
	defer func() {
		if retErr == nil {
			c.markOnDemandConnected()
		} else if c.onDemand && !c.clientReady() && errors.Is(retErr, context.DeadlineExceeded) {
			c.recordFailedAddrOnSuspend.Store(true)
		}
	}()
	if err := c.ensureStarted(ctx); err != nil {
		return err
	}
	if requireDNS {
		if dnsErr := c.state.Load().dnsConfigErr; dnsErr != nil {
			return dnsErr
		}
	}
	if c.readyCondition(requireDNS) && c.clientReady() {
		c.startup.MarkReady()
		return nil
	}
	if c.onDemand && c.isDevicePaused() && c.client.Status().Suspended {
		return endpoint.ErrSuspended
	}
	if !c.onDemand && c.startup.EverReady() {
		state := c.state.Load()
		clientReady := c.clientReady()
		if requireDNS {
			if state.dnsConfigErr != nil {
				return state.dnsConfigErr
			}
			if state.started && state.tunnelConfigured && state.dnsConfigured && clientReady {
				return nil
			}
			if !(!state.dnsEverConfigured && state.started && state.tunnelConfigured && !state.dnsConfigured && clientReady) {
				return c.notReadyError()
			}
		} else {
			if state.started && state.tunnelConfigured && clientReady {
				return nil
			}
			return c.notReadyError()
		}
	}
	startupDial := !c.startup.InboundReady() || endpoint.IsStartupDialFromContext(ctx)
	applicableCycleError := func(err error) error {
		if err == nil {
			return nil
		}
		if errors.Is(err, endpoint.ErrInteractiveAuthRequired) && !startupDial {
			return nil
		}
		return err
	}
	releaseWait, err := c.startupGraph.BeginWait(ctx, c.startup.Node())
	if err != nil {
		return err
	}
	defer releaseWait()
	if c.onDemand {
		if c.isDevicePaused() && c.client.Status().Suspended {
			return endpoint.ErrSuspended
		}
		c.client.Resume()
	}
	timeoutCtx, cancelTimeout := context.WithTimeout(ctx, C.TCPTimeout)
	defer cancelTimeout()
	waitCtx, cancelWait := context.WithCancelCause(timeoutCtx)
	defer cancelWait(nil)

	stopWatch := make(chan struct{})
	var watchGroup sync.WaitGroup
	watchGroup.Go(func() {
		for {
			clientUpdated := c.client.StatusUpdated()
			c.statusAccess.Lock()
			statusUpdated := c.statusUpdated
			cycleError := c.cycleError
			c.statusAccess.Unlock()
			status := c.client.Status()
			if status.TerminalError != nil {
				cancelWait(status.TerminalError)
				return
			}
			if status.Suspended && c.isDevicePaused() {
				cancelWait(endpoint.ErrSuspended)
				return
			}
			if requireDNS {
				if dnsErr := c.state.Load().dnsConfigErr; dnsErr != nil {
					cancelWait(dnsErr)
					return
				}
			}
			if cycleErr := applicableCycleError(cycleError); cycleErr != nil && !c.client.Ready() {
				cancelWait(cycleErr)
				return
			}
			if c.readyCondition(requireDNS) && c.client.Ready() {
				cancelWait(errIKEv2LocalReady)
				return
			}
			select {
			case <-stopWatch:
				return
			case <-waitCtx.Done():
				return
			case <-statusUpdated:
			case <-clientUpdated:
			}
		}
	})
	defer func() {
		close(stopWatch)
		watchGroup.Wait()
	}()

	recheckLocalReady := func(waitErr error) error {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if c.loopContext.Err() != nil || !c.startup.Started() {
			return net.ErrClosed
		}
		if requireDNS {
			if dnsErr := c.state.Load().dnsConfigErr; dnsErr != nil {
				return dnsErr
			}
		}
		if c.readyCondition(requireDNS) && c.client.Ready() {
			c.startup.MarkReady()
			return nil
		}
		if waitErr != nil && !errors.Is(waitErr, context.Canceled) {
			return waitErr
		}
		return c.notReadyError()
	}

	for {
		if !c.client.Ready() {
			if !c.onDemand && c.startup.EverReady() {
				return c.notReadyError()
			}
			err = c.client.WaitReady(waitCtx)
			if err != nil {
				cause := context.Cause(waitCtx)
				if errors.Is(cause, errIKEv2LocalReady) {
					return recheckLocalReady(err)
				}
				if cause != nil && !errors.Is(cause, context.Canceled) {
					return cause
				}
				return err
			}
		}
		clientUpdated := c.client.StatusUpdated()
		c.statusAccess.Lock()
		statusUpdated := c.statusUpdated
		cycleError := c.cycleError
		c.statusAccess.Unlock()
		status := c.client.Status()
		if status.TerminalError != nil {
			return status.TerminalError
		}
		if status.Suspended && c.isDevicePaused() {
			return endpoint.ErrSuspended
		}
		if requireDNS {
			if dnsErr := c.state.Load().dnsConfigErr; dnsErr != nil {
				return dnsErr
			}
		}
		if cycleErr := applicableCycleError(cycleError); cycleErr != nil && !c.client.Ready() {
			return cycleErr
		}
		if c.readyCondition(requireDNS) {
			if c.client.Ready() {
				c.startup.MarkReady()
				return nil
			}
			continue
		}
		select {
		case <-waitCtx.Done():
			cause := context.Cause(waitCtx)
			if errors.Is(cause, errIKEv2LocalReady) {
				return recheckLocalReady(waitCtx.Err())
			}
			if cause != nil && !errors.Is(cause, context.Canceled) {
				return cause
			}
			return waitCtx.Err()
		case <-statusUpdated:
		case <-clientUpdated:
		}
	}
}

func (c *ClientEndpoint) notReadyError() error {
	if c.client == nil {
		return endpoint.ErrNotReady
	}
	status := c.client.Status()
	if status.Suspended {
		return endpoint.ErrSuspended
	}
	if status.TerminalError != nil {
		return status.TerminalError
	}
	if status.LastError != nil {
		return E.Cause(status.LastError, "endpoint is not ready yet")
	}
	return endpoint.ErrNotReady
}

func (c *ClientEndpoint) clientReady() bool {
	if c.testClientReady != nil {
		return c.testClientReady()
	}
	return c.client != nil && c.client.Ready()
}

func (c *ClientEndpoint) invalidateLocalAddresses() {
	c.stateAccess.Lock()
	state := c.state.Load()
	if state.localAddressesActive || state.tunnelConfigured {
		c.localAddressGen.Add(1)
		c.updateState(func(state *clientState) {
			state.tunnelConfigured = false
			state.localAddressesActive = false
			state.dnsConfigured = false
			state.dnsConfigErr = nil
		})
	}
	c.stateAccess.Unlock()
}

func (c *ClientEndpoint) ready() bool {
	state := c.state.Load()
	return state.started && state.tunnelConfigured
}

func (c *ClientEndpoint) PreMatchFlow(network string, destination netip.Addr) adapter.PreMatchAction {
	if destination.IsValid() && (!c.ready() || !c.clientReady()) {
		if c.LocalAddresses().Contains(destination) {
			return adapter.PreMatchLocal
		}
		if network == N.NetworkICMP {
			if c.onDemand && c.onDemandCtrl != nil && !c.clientReady() && !c.isDevicePaused() {
				c.onDemandCtrl.TouchPacket(true)
			}
			return adapter.PreMatchDrop
		}
		return adapter.PreMatchContinue
	}
	return adapter.PreMatchFlow
}

func (c *ClientEndpoint) LocalAddresses() adapter.EndpointLocalAddresses {
	state := c.state.Load()
	if !state.started || !state.localAddressesActive || !c.clientReady() {
		return adapter.EndpointLocalAddresses{}
	}
	return state.localAddressSnapshot
}

func (c *ClientEndpoint) FlowDomainResolveOptions() adapter.DNSQueryOptions {
	return c.innerDNSQueryOptions
}

func (c *ClientEndpoint) PortAddresses() (netip.Addr, netip.Addr) {
	if !c.ready() {
		return netip.Addr{}, netip.Addr{}
	}
	return c.device.PortAddresses()
}

func (c *ClientEndpoint) PortMTU() uint32 {
	return c.device.PortMTU()
}

func (c *ClientEndpoint) UpstreamPort() any {
	return c.device
}

func (c *ClientEndpoint) AttachReturn(returnPath tun.Return) error {
	return c.device.AttachReturn(returnPath)
}

func (c *ClientEndpoint) DetachReturn(returnPath tun.Return) error {
	return c.device.DetachReturn(returnPath)
}

func (c *ClientEndpoint) JudgeFlow(network uint8, source netip.AddrPort, destination netip.AddrPort, firstPacket []byte) tun.FlowVerdict {
	if !c.startup.InboundReady() {
		return tun.FlowVerdict{Action: tun.ActionAccept}
	}
	return c.judgeFlow(c.ctx, "", c.state.Load().configuration.Addresses, network, source, destination, firstPacket)
}

func (c *ClientEndpoint) NewDNSPacket(payload []byte, source M.Socksaddr, destination M.Socksaddr, writer N.PacketWriter) {
	if !c.startup.InboundReady() {
		return
	}
	c.newDNSPacket(log.ContextWithNewID(c.ctx), "", payload, source, destination, writer)
}

func (c *ClientEndpoint) WritePackets(packets [][]byte) error {
	if c.onDemand {
		if c.isDevicePaused() && c.client.Status().Suspended {
			return endpoint.ErrSuspended
		}
		if !c.isDevicePaused() {
			c.onDemandCtrl.TouchPacket(!c.client.Ready())
		}
	}
	if !c.ready() {
		return endpoint.ErrNotReady
	}
	rejectedPackets, err := c.client.WriteDataPackets(packets)
	if len(rejectedPackets) > 0 {
		writeRejectedPackets(c.device, c.logger, rejectedPackets)
	}
	if E.IsMulti(err, ikev2.ErrClientNotReady) {
		return endpoint.ErrNotReady
	}
	return err
}

func (c *ClientEndpoint) writePacketBuffers(packetBuffers []*buf.Buffer) error {
	if c.onDemand && !c.isDevicePaused() {
		ready := c.client.Ready()
		if c.system || !ready {
			c.onDemandCtrl.TouchPacket(!ready)
		}
	}
	if !c.ready() {
		buf.ReleaseMulti(packetBuffers)
		return nil
	}
	rejectedPackets, err := c.client.WriteDataPacketBuffers(packetBuffers)
	if len(rejectedPackets) > 0 {
		writeRejectedPackets(c.device, c.logger, rejectedPackets)
	}
	if E.IsMulti(err, ikev2.ErrClientNotReady) {
		return nil
	}
	return err
}

func (c *ClientEndpoint) NewConnectionEx(ctx context.Context, conn net.Conn, source M.Socksaddr, destination M.Socksaddr, onClose N.CloseHandlerFunc) {
	if !c.startup.InboundReady() {
		N.CloseOnHandshakeFailure(conn, onClose, E.New("IKEv2 inbound is not ready yet"))
		return
	}
	c.newConnection(ctx, "", c.state.Load().configuration.Addresses, conn, source, destination, onClose)
}

func (c *ClientEndpoint) NewPacketConnectionEx(ctx context.Context, conn N.PacketConn, source M.Socksaddr, destination M.Socksaddr, onClose N.CloseHandlerFunc) {
	if !c.startup.InboundReady() {
		N.CloseOnHandshakeFailure(conn, onClose, E.New("IKEv2 inbound is not ready yet"))
		return
	}
	c.newPacketConnection(ctx, "", c.state.Load().configuration.Addresses, conn, source, destination, onClose)
}

func (c *ClientEndpoint) DialContext(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, error) {
	switch network {
	case N.NetworkTCP:
		c.logger.InfoContext(ctx, "outbound connection to ", destination)
	case N.NetworkUDP:
		c.logger.InfoContext(ctx, "outbound packet connection to ", destination)
	}
	if err := endpoint.CheckDirectSelf(ctx, c.startup.Node()); err != nil {
		return nil, err
	}
	if conn, handled, err := endpoint.TryLocalDial(ctx, c.ctx, c, network, destination); handled {
		return conn, err
	}
	release, err := c.onDemandCtrl.Acquire(ctx)
	if err != nil {
		return nil, err
	}
	conn, isLocal, err := c.dialContext(ctx, network, destination)
	if err != nil {
		release()
		return nil, err
	}
	if isLocal {
		release()
		return conn, nil
	}
	return c.onDemandCtrl.WrapConn(conn, release), nil
}

func (c *ClientEndpoint) dialContext(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, bool, error) {
	readyErr := c.waitReady(ctx)
	if readyErr != nil {
		return nil, false, readyErr
	}
	localDialer := endpoint.NewLocalAwareDialer(c.ctx, c, c.device)
	if destination.IsDomain() {
		destinationAddresses, err := c.dnsRouter.Lookup(ctx, destination.Fqdn, c.innerDNSQueryOptions)
		if err != nil {
			return nil, false, err
		}
		conn, err := N.DialSerial(ctx, localDialer, network, destination, destinationAddresses)
		return conn, err == nil && localDialer.UsedLocal(), err
	}
	if !destination.Addr.IsValid() {
		return nil, false, E.New("invalid destination: ", destination)
	}
	conn, err := localDialer.DialContext(ctx, network, destination)
	return conn, err == nil && localDialer.UsedLocal(), err
}

func (c *ClientEndpoint) ListenPacketWithDestination(ctx context.Context, destination M.Socksaddr) (net.PacketConn, netip.Addr, error) {
	c.logger.InfoContext(ctx, "outbound packet connection to ", destination)
	if err := endpoint.CheckDirectSelf(ctx, c.startup.Node()); err != nil {
		return nil, netip.Addr{}, err
	}
	if packetConn, destinationAddress, handled, err := endpoint.TryLocalListenPacket(ctx, c.ctx, c, destination); handled {
		return packetConn, destinationAddress, err
	}
	release, err := c.onDemandCtrl.Acquire(ctx)
	if err != nil {
		return nil, netip.Addr{}, err
	}
	packetConn, destinationAddress, isLocal, err := c.listenPacketWithDestination(ctx, destination)
	if err != nil {
		release()
		return nil, netip.Addr{}, err
	}
	if isLocal {
		release()
		return packetConn, destinationAddress, nil
	}
	return c.onDemandCtrl.WrapPacketConn(packetConn, release), destinationAddress, nil
}

func (c *ClientEndpoint) listenPacketWithDestination(ctx context.Context, destination M.Socksaddr) (net.PacketConn, netip.Addr, bool, error) {
	readyErr := c.waitReady(ctx)
	if readyErr != nil {
		return nil, netip.Addr{}, false, readyErr
	}
	localDialer := endpoint.NewLocalAwareDialer(c.ctx, c, c.device)
	if destination.IsDomain() {
		destinationAddresses, err := c.dnsRouter.Lookup(ctx, destination.Fqdn, c.innerDNSQueryOptions)
		if err != nil {
			return nil, netip.Addr{}, false, err
		}
		packetConn, destinationAddress, err := N.ListenSerial(ctx, localDialer, destination, destinationAddresses)
		if err != nil {
			return nil, netip.Addr{}, false, err
		}
		if localDialer.UsedLocal() {
			return packetConn, destinationAddress, true, nil
		}
		return endpoint.WrapRemotePacketConn(c.logger, c, packetConn), destinationAddress, false, nil
	}
	packetConn, err := localDialer.ListenPacket(ctx, destination)
	if err != nil {
		return nil, netip.Addr{}, false, err
	}
	if localDialer.UsedLocal() {
		return packetConn, destination.Addr.Unmap(), true, nil
	}
	if destination.IsIP() {
		return endpoint.WrapRemotePacketConn(c.logger, c, packetConn), destination.Addr, false, nil
	}
	return endpoint.WrapRemotePacketConn(c.logger, c, packetConn), netip.Addr{}, false, nil
}

func (c *ClientEndpoint) ListenPacket(ctx context.Context, destination M.Socksaddr) (net.PacketConn, error) {
	packetConn, destinationAddress, err := c.ListenPacketWithDestination(ctx, destination)
	if err != nil {
		return nil, err
	}
	if destinationAddress.IsValid() && destination != M.SocksaddrFrom(destinationAddress, destination.Port) {
		return bufio.NewNATPacketConn(bufio.NewPacketConn(packetConn), M.SocksaddrFrom(destinationAddress, destination.Port), destination), nil
	}
	return packetConn, nil
}

func (c *ClientEndpoint) PreferredDomain(metadata *adapter.InboundContext, domain string) bool {
	state := c.state.Load()
	if !state.started || !state.tunnelConfigured || !c.client.Ready() {
		return false
	}
	canonicalDomain := mDNS.CanonicalName(domain)
	return slices.ContainsFunc(state.preferredDomains, func(preferredDomain string) bool {
		return mDNS.IsSubDomain(preferredDomain, canonicalDomain)
	})
}

func (c *ClientEndpoint) PreferredAddress(metadata *adapter.InboundContext, address netip.Addr) bool {
	state := c.state.Load()
	if !state.started || !state.tunnelConfigured || !c.client.Ready() {
		return false
	}
	return state.routeSet.Contains(address)
}
