package sstp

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
	"github.com/sagernet/sing-box/common/tls"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing-box/transport/device"
	"github.com/sagernet/sing-sstp"
	"github.com/sagernet/sing/common"
	"github.com/sagernet/sing/common/buf"
	E "github.com/sagernet/sing/common/exceptions"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"github.com/sagernet/sing/service"
	"github.com/sagernet/sing/service/pause"

	mDNS "github.com/miekg/dns"
	"go4.org/netipx"
)

var (
	_ adapter.OutboundWithPreferredRoutes = (*ClientEndpoint)(nil)
	_ adapter.FlowOutbound                = (*ClientEndpoint)(nil)
	_ adapter.InterfaceUpdateListener     = (*ClientEndpoint)(nil)
	_ adapter.OnDemandEndpoint            = (*ClientEndpoint)(nil)
	_ adapter.OnDemandActivityHolder      = (*ClientEndpoint)(nil)
	_ adapter.LocalAddressEndpoint        = (*ClientEndpoint)(nil)
	_ dialer.PacketDialerWithDestination  = (*ClientEndpoint)(nil)
)

type ClientEndpoint struct {
	*endpointBase
	client                *sstp.Client
	server                string
	onDemand              bool
	suspended             atomic.Bool
	suspendDone           chan struct{}
	suspendDoneOnce       sync.Once
	startup               *endpoint.StartupCoordinator
	startupGraph          *endpoint.StartupGraph
	statusAccess          sync.Mutex
	statusUpdated         chan struct{}
	cycleError            error
	dnsAccess             sync.Mutex
	dnsTransports         map[*DNSTransport]struct{}
	configAccess          sync.Mutex
	configEpoch           atomic.Uint64
	attemptBound          bool
	attemptEpoch          uint64
	attemptCtx            context.Context
	localAddressGen       atomic.Uint64
	testClientReady       func() bool
	testClientStatusReady func() bool
	testStatusUpdated     func() <-chan struct{}
	testClientSuspend     func()
	testClientResume      func()
	deviceStarted         bool
	configuration         common.TypedValue[tunnelConfiguration]
}

type tunnelConfiguration struct {
	configured           bool
	configEpoch          uint64
	ipv4Pending          bool
	ipv6Pending          bool
	dnsPending           bool
	localAddressesActive bool
	localAddressSnapshot adapter.EndpointLocalAddresses
	dns                  []netip.Addr
	dnsEnvironment       []string
	searchDomains        []string
	routes               netipx.IPSet
}

func NewClientEndpoint(ctx context.Context, router adapter.Router, logger log.ContextLogger, tag string, options option.SSTPClientEndpointOptions) (adapter.Endpoint, error) {
	if err := options.TCPCongestionControl.Validate(); err != nil {
		return nil, err
	}
	if options.TLS == nil || !options.TLS.Enabled {
		return nil, C.ErrTLSRequired
	}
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
	tlsOptions := *options.TLS
	if len(tlsOptions.ALPN) == 0 {
		tlsOptions.ALPN = []string{"http/1.1"}
	}
	tlsConfig, err := tls.NewClientWithOptions(tls.ClientOptions{
		Context:        ctx,
		Logger:         logger,
		ServerAddress:  options.Server,
		Options:        tlsOptions,
		DomainResolver: options.DomainResolver,
	})
	if err != nil {
		return nil, err
	}
	eapTLS, err := clientEAPTLS(ctx, logger, tlsConfig.ServerName(), tlsOptions, options.EAPTLS)
	if err != nil {
		return nil, E.Cause(err, "eap_tls")
	}
	identity := endpoint.NewAdapterWithDialerOptions(C.TypeSSTPClient, tag, []string{N.NetworkTCP, N.NetworkUDP, N.NetworkICMP}, options.DialerOptions)
	c := &ClientEndpoint{
		server:        options.Server,
		onDemand:      options.OnDemand,
		suspendDone:   make(chan struct{}),
		startup:       endpoint.NewStartupCoordinator(tag),
		startupGraph:  endpoint.StartupGraphFromContext(ctx),
		statusUpdated: make(chan struct{}),
	}
	c.suspended.Store(options.OnDemand)
	c.endpointBase, err = newEndpointBase(ctx, router, logger, identity, c, options.SSTPEndpointOptions, time.Duration(options.UDPTimeout))
	if err != nil {
		return nil, err
	}
	clientOptions := sstp.ClientOptions{
		Context: ctx,
		Logger:  logger,
		Server:  options.ServerOptions.Build(),
		Dialer: &sstpUnderlayDialer{
			Dialer:   endpoint.WrapUnderlayDialer(outboundDialer, c.startup.Node()),
			endpoint: c,
		},
		TLS:                    tlsConfig,
		Host:                   options.Host,
		Username:               options.Username,
		Password:               options.Password,
		Identity:               options.Identity,
		AuthMethods:            options.AuthMethods,
		MPPE:                   options.MPPE,
		EAPTLS:                 eapTLS,
		MTU:                    options.MTU,
		IncomingPacketHeadroom: func() int { return c.device.FrontHeadroom() },
		OnTunnelConfiguration:  c.configureTunnel,
		OnTunnelClosed: func() {
			c.configAccess.Lock()
			c.configEpoch.Add(1)
			c.localAddressGen.Add(1)
			c.configuration.Store(tunnelConfiguration{})
			c.configAccess.Unlock()
		},
	}
	c.client, err = sstp.NewClient(clientOptions)
	if err != nil {
		return nil, err
	}
	if options.OnDemand {
		c.suspended.Store(true)
		c.client.Suspend()
	}
	c.onDemandCtrl = endpoint.NewOnDemandController(endpoint.OnDemandOptions{
		Enabled:        options.OnDemand,
		ResumeOnPacket: true,
		Suspend:        c.suspendClient,
		Resume: func() {
			_ = c.resumeClient(context.Background())
		},
		OnPolicy: c.onKeepIdlePolicyChanged,
	})
	c.deviceOptions.MTU = c.client.MTU()
	return c, nil
}

func (c *ClientEndpoint) Start(stage adapter.StartStage, scope *adapter.Scope) error {
	switch stage {
	case adapter.StartStateInitialize:
		err := c.initializeDevice(scope, c.writePacketBuffers)
		if err != nil {
			return err
		}
		c.startup.Initialize(scope, c.logger, true, c.notifyStatusUpdated)
		scope.Add(c.onDemandCtrl.Close)
		scope.Add(func() error {
			c.closeSuspendWait()
			return nil
		})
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
		err := c.client.Start()
		if err != nil {
			return err
		}
		scope.Add(func() error {
			c.invalidateLocalAddresses()
			return nil
		})
		c.startReading(scope, c.client)
		var watchGroup sync.WaitGroup
		scope.Add(func() error {
			watchGroup.Wait()
			return nil
		})
		watchGroup.Go(func() {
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
		if c.tunnelReady() {
			c.startup.MarkReady()
			return
		}
		select {
		case <-ctx.Done():
			return
		case <-clientUpdated:
		}
	}
}

type sstpUnderlayDialer struct {
	N.Dialer
	endpoint *ClientEndpoint
}

func (c *ClientEndpoint) beginAttempt(ctx context.Context) (uint64, error) {
	c.configAccess.Lock()
	defer c.configAccess.Unlock()
	if c.suspended.Load() || (ctx != nil && ctx.Err() != nil) {
		return 0, net.ErrClosed
	}
	epoch := c.configEpoch.Load()
	c.attemptBound = true
	c.attemptEpoch = epoch
	c.attemptCtx = ctx
	return epoch, nil
}

func (c *ClientEndpoint) endAttempt(ctx context.Context) {
	c.configAccess.Lock()
	if c.attemptCtx == ctx {
		c.attemptCtx = nil
		c.attemptEpoch = ^uint64(0)
	}
	c.configAccess.Unlock()
}

func (c *ClientEndpoint) attemptValidLocked(epoch uint64) bool {
	if !c.attemptBound && c.client == nil {
		return true
	}
	if !c.attemptBound || c.attemptEpoch != epoch {
		return false
	}
	if c.attemptCtx != nil && c.attemptCtx.Err() != nil {
		return false
	}
	return true
}

func (d *sstpUnderlayDialer) DialContext(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, error) {
	if !d.endpoint.clientReady() {
		d.endpoint.invalidateLocalAddresses()
	}
	attemptEpoch, err := d.endpoint.beginAttempt(ctx)
	if err != nil {
		return nil, err
	}
	conn, err := d.Dialer.DialContext(ctx, network, destination)
	if err != nil {
		d.endpoint.endAttempt(ctx)
		if endpoint.IsStartupFastFailError(err) {
			d.endpoint.setCycleError(err)
		}
		return nil, err
	}
	d.endpoint.configAccess.Lock()
	valid := !d.endpoint.suspended.Load() && d.endpoint.configEpoch.Load() == attemptEpoch && d.endpoint.attemptValidLocked(attemptEpoch)
	d.endpoint.configAccess.Unlock()
	if !valid {
		_ = conn.Close()
		d.endpoint.endAttempt(ctx)
		return nil, net.ErrClosed
	}
	d.endpoint.setCycleError(nil)
	return conn, nil
}

func (d *sstpUnderlayDialer) Upstream() any {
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

func (c *ClientEndpoint) configureTunnel(configuration sstp.TunnelConfiguration) error {
	c.configAccess.Lock()
	epoch := c.configEpoch.Load()
	if c.suspended.Load() || !c.attemptValidLocked(epoch) {
		c.configAccess.Unlock()
		return net.ErrClosed
	}
	c.configAccess.Unlock()
	var routes netipx.IPSetBuilder
	for _, route := range configuration.Routes {
		routes.AddPrefix(route)
	}
	for _, peer := range []netip.Addr{configuration.Peer4, configuration.Peer6} {
		if peer.IsValid() {
			routes.Add(peer)
		}
	}
	for _, resolver := range configuration.DNS {
		routes.Add(resolver)
	}
	if configuration.RemoteAddress.IsValid() {
		routes.Remove(configuration.RemoteAddress)
	}
	routeSet, err := routes.IPSet()
	if err != nil {
		return E.Cause(err, "build route set")
	}
	err = c.device.UpdateConfiguration(device.Configuration{
		MTU:     configuration.MTU,
		Address: configuration.Addresses,
	})
	if err != nil {
		return E.Cause(err, "update device configuration")
	}
	if !c.deviceStarted {
		err = c.device.Start()
		if err != nil {
			return E.Cause(err, "start device")
		}
		c.deviceStarted = true
	}
	searchDomains := common.Map(configuration.SearchDomains, mDNS.CanonicalName)
	c.configAccess.Lock()
	defer c.configAccess.Unlock()
	if c.suspended.Load() || c.configEpoch.Load() != epoch || !c.attemptValidLocked(epoch) {
		return net.ErrClosed
	}
	prev := c.configuration.Load()
	candidate := endpoint.BuildLocalAddresses(configuration.Addresses, c.system)
	var (
		localAddressesActive bool
		snapshot             adapter.EndpointLocalAddresses
	)
	if len(candidate.Addresses) > 0 {
		localAddressesActive = true
		if prev.localAddressesActive && prev.localAddressSnapshot.System == candidate.System && slices.Equal(prev.localAddressSnapshot.Addresses, candidate.Addresses) {
			snapshot = prev.localAddressSnapshot
		} else {
			snapshot = endpoint.BuildLocalAddressesWithGeneration(configuration.Addresses, c.system, c.localAddressGen.Add(1))
		}
	} else if prev.localAddressesActive {
		c.localAddressGen.Add(1)
	}
	c.configuration.Store(tunnelConfiguration{
		configured:           true,
		configEpoch:          epoch,
		ipv4Pending:          configuration.IPv4Pending,
		ipv6Pending:          configuration.IPv6Pending,
		dnsPending:           configuration.DNSPending,
		localAddressesActive: localAddressesActive,
		localAddressSnapshot: snapshot,
		dns:                  configuration.DNS,
		dnsEnvironment:       append(common.Map(configuration.DNS, netip.Addr.String), searchDomains...),
		searchDomains:        searchDomains,
		routes:               *routeSet,
	})
	return nil
}

func (c *ClientEndpoint) closeSuspendWait() {
	c.suspendDoneOnce.Do(func() {
		if c.suspendDone != nil {
			close(c.suspendDone)
		}
	})
}

func (c *ClientEndpoint) rawClientReady() bool {
	if c.testClientReady != nil {
		return c.testClientReady()
	}
	return c.client != nil && c.client.Ready()
}

func (c *ClientEndpoint) rawClientStatusReady() bool {
	if c.testClientStatusReady != nil {
		return c.testClientStatusReady()
	}
	if c.testClientReady != nil {
		return c.testClientReady()
	}
	return c.client != nil && c.client.Status().Ready
}

func (c *ClientEndpoint) rawClientActive() bool {
	return c.rawClientReady() || c.rawClientStatusReady()
}

func (c *ClientEndpoint) clientReady() bool {
	return !c.suspended.Load() && c.rawClientReady() && c.rawClientStatusReady()
}

func (c *ClientEndpoint) hasCurrentConfiguration() bool {
	cfg := c.configuration.Load()
	return cfg.configured && cfg.configEpoch == c.configEpoch.Load()
}

func (c *ClientEndpoint) tunnelReady() bool {
	return c.clientReady() && c.hasCurrentConfiguration()
}

func (c *ClientEndpoint) clientStatusUpdated() <-chan struct{} {
	if c.testStatusUpdated != nil {
		return c.testStatusUpdated()
	}
	return c.client.StatusUpdated()
}

func (c *ClientEndpoint) suspendClient() bool {
	c.configAccess.Lock()
	c.suspended.Store(true)
	c.invalidateLocalAddressesLocked()
	c.configAccess.Unlock()
	if c.testClientSuspend != nil {
		c.testClientSuspend()
	} else if c.client != nil {
		c.client.Suspend()
	}
	c.notifyStatusUpdated()
	for c.rawClientActive() {
		updated := c.clientStatusUpdated()
		if !c.rawClientActive() {
			break
		}
		select {
		case <-c.suspendDone:
			return true
		case <-updated:
		}
	}
	return true
}

func (c *ClientEndpoint) resumeClient(ctx context.Context) error {
	for c.suspended.Load() && c.rawClientActive() {
		updated := c.clientStatusUpdated()
		if !c.suspended.Load() || !c.rawClientActive() {
			break
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-c.suspendDone:
			return net.ErrClosed
		case <-updated:
		}
	}
	c.configAccess.Lock()
	c.suspended.Store(false)
	c.configAccess.Unlock()
	if c.testClientResume != nil {
		c.testClientResume()
	} else if c.client != nil {
		c.client.Resume()
	}
	c.notifyStatusUpdated()
	return nil
}

func (c *ClientEndpoint) invalidateLocalAddressesLocked() {
	c.configEpoch.Add(1)
	current := c.configuration.Load()
	if current.configured || current.localAddressesActive {
		if current.localAddressesActive {
			c.localAddressGen.Add(1)
		}
		current.configured = false
		current.localAddressesActive = false
		current.localAddressSnapshot = adapter.EndpointLocalAddresses{}
		c.configuration.Store(current)
	}
}

func (c *ClientEndpoint) invalidateLocalAddresses() {
	c.configAccess.Lock()
	c.invalidateLocalAddressesLocked()
	c.configAccess.Unlock()
}

func (c *ClientEndpoint) checkDirectSelf(ctx context.Context) error {
	return endpoint.CheckDirectSelf(ctx, c.startup.Node())
}

func (c *ClientEndpoint) LocalAddresses() adapter.EndpointLocalAddresses {
	if !c.startup.Started() || !c.clientReady() {
		return adapter.EndpointLocalAddresses{}
	}
	current := c.configuration.Load()
	if !current.localAddressesActive {
		return adapter.EndpointLocalAddresses{}
	}
	return current.localAddressSnapshot
}

func (c *ClientEndpoint) InterfaceUpdated(ctx context.Context) {
	c.invalidateLocalAddresses()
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

func (c *ClientEndpoint) registerDNSTransport(transport *DNSTransport) {
	c.dnsAccess.Lock()
	if c.dnsTransports == nil {
		c.dnsTransports = make(map[*DNSTransport]struct{})
	}
	c.dnsTransports[transport] = struct{}{}
	c.dnsAccess.Unlock()
	transport.syncKeepIdleConnections()
}

func (c *ClientEndpoint) unregisterDNSTransport(transport *DNSTransport) {
	c.dnsAccess.Lock()
	delete(c.dnsTransports, transport)
	c.dnsAccess.Unlock()
}

func (c *ClientEndpoint) onKeepIdlePolicyChanged(_ bool) {
	c.dnsAccess.Lock()
	transports := make([]*DNSTransport, 0, len(c.dnsTransports))
	for dnsTransport := range c.dnsTransports {
		transports = append(transports, dnsTransport)
	}
	c.dnsAccess.Unlock()
	for _, dnsTransport := range transports {
		dnsTransport.syncKeepIdleConnections()
	}
}

func (c *ClientEndpoint) isDevicePaused() bool {
	if c.endpointBase == nil || c.ctx == nil {
		return false
	}
	pauseManager := service.FromContext[pause.Manager](c.ctx)
	return pauseManager != nil && pauseManager.IsDevicePaused()
}

func (c *ClientEndpoint) notReadyError() error {
	if c.suspended.Load() {
		return endpoint.ErrSuspended
	}
	status := c.client.Status()
	if status.TerminalError != nil {
		return status.TerminalError
	}
	if status.LastError != nil {
		return E.Cause(status.LastError, "endpoint is not ready yet")
	}
	return endpoint.ErrNotReady
}

func (c *ClientEndpoint) waitForTunnel(ctx context.Context) error {
	if err := c.ensureStarted(ctx); err != nil {
		return err
	}
	if c.suspended.Load() && c.onDemand && c.isDevicePaused() {
		return endpoint.ErrSuspended
	}
	if c.tunnelReady() {
		c.startup.MarkReady()
		return nil
	}
	if !c.onDemand && c.startup.EverReady() {
		return c.notReadyError()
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
		if c.isDevicePaused() && c.suspended.Load() {
			return endpoint.ErrSuspended
		}
		if err = c.resumeClient(ctx); err != nil {
			return err
		}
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
			if status := c.client.Status(); status.TerminalError != nil {
				cancelWait(status.TerminalError)
				return
			}
			if c.suspended.Load() && c.isDevicePaused() {
				cancelWait(endpoint.ErrSuspended)
				return
			}
			if !c.startup.Started() {
				cancelWait(net.ErrClosed)
				return
			}
			if !c.onDemand && c.startup.EverReady() && !c.clientReady() {
				cancelWait(c.notReadyError())
				return
			}
			if cycleErr := applicableCycleError(cycleError); cycleErr != nil && !c.clientReady() {
				cancelWait(cycleErr)
				return
			}
			if c.tunnelReady() {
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

	err = c.client.WaitReady(waitCtx)
	if err == nil {
		if !c.startup.Started() {
			return net.ErrClosed
		}
		if c.suspended.Load() {
			return endpoint.ErrSuspended
		}
		if !c.tunnelReady() {
			return sstp.ErrClientNotReady
		}
		c.startup.MarkReady()
		return nil
	}
	if ctx.Err() != nil {
		return ctx.Err()
	}
	if !c.startup.Started() {
		return net.ErrClosed
	}
	if cause := context.Cause(waitCtx); cause != nil && !errors.Is(cause, context.Canceled) {
		return cause
	}
	if c.suspended.Load() {
		return endpoint.ErrSuspended
	}
	return err
}

func (c *ClientEndpoint) inboundReady() bool {
	return c.startup.InboundReady()
}

func (c *ClientEndpoint) inboundContext(source netip.Addr) adapter.InboundContext {
	return adapter.InboundContext{Inbound: c.Tag(), InboundType: c.Type()}
}

func (c *ClientEndpoint) outboundDialer(ctx context.Context) (N.Dialer, error) {
	err := c.waitForTunnel(ctx)
	if err != nil {
		return nil, err
	}
	return clientDialer{c}, nil
}

type clientDialer struct {
	endpoint *ClientEndpoint
}

func (d clientDialer) DialContext(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, error) {
	err := d.endpoint.client.WaitAddress(ctx, destination.Addr)
	if err != nil {
		return nil, err
	}
	return d.endpoint.device.DialContext(ctx, network, destination)
}

func (d clientDialer) ListenPacket(ctx context.Context, destination M.Socksaddr) (net.PacketConn, error) {
	if destination.IsIP() {
		err := d.endpoint.client.WaitAddress(ctx, destination.Addr)
		if err != nil {
			return nil, err
		}
	}
	return d.endpoint.device.ListenPacket(ctx, destination)
}

func (c *ClientEndpoint) PreMatchFlow(network string, destination netip.Addr) adapter.PreMatchAction {
	if !destination.IsValid() {
		return adapter.PreMatchFlow
	}
	if c.LocalAddresses().Contains(destination) {
		return adapter.PreMatchLocal
	}
	if c.onDemand && !c.clientReady() {
		if !c.isDevicePaused() {
			c.onDemandCtrl.TouchPacket(true)
		}
		if network != N.NetworkICMP {
			return adapter.PreMatchContinue
		}
	}
	if network != N.NetworkICMP {
		current := c.configuration.Load()
		if destination.Is4() && current.ipv4Pending || destination.Is6() && current.ipv6Pending {
			return adapter.PreMatchContinue
		}
	}
	return adapter.PreMatchFlow
}

func (c *ClientEndpoint) WritePackets(packets [][]byte) error {
	if c.onDemand {
		if c.isDevicePaused() && c.suspended.Load() {
			return endpoint.ErrSuspended
		}
		if !c.isDevicePaused() {
			c.onDemandCtrl.TouchPacket(!c.clientReady())
		}
	}
	rejected, err := c.client.WriteDataPackets(packets)
	c.writeRejectedPackets(rejected)
	return err
}

func (c *ClientEndpoint) writePacketBuffers(buffers []*buf.Buffer) error {
	if c.onDemand {
		if c.isDevicePaused() && c.suspended.Load() {
			buf.ReleaseMulti(buffers)
			return nil
		}
		if !c.isDevicePaused() {
			ready := c.clientReady()
			if c.system || !ready {
				c.onDemandCtrl.TouchPacket(!ready)
			}
		}
	}
	rejected, err := c.client.WriteDataPacketBuffers(buffers)
	c.writeRejectedPackets(rejected)
	return err
}

func (c *ClientEndpoint) PreferredAddress(metadata *adapter.InboundContext, address netip.Addr) bool {
	current := c.configuration.Load()
	return current.routes.Contains(address)
}

func (c *ClientEndpoint) PreferredDomain(metadata *adapter.InboundContext, domain string) bool {
	return matchesSearchDomain(domain, c.configuration.Load().searchDomains)
}

func matchesSearchDomain(domain string, searchDomains []string) bool {
	canonical := mDNS.CanonicalName(domain)
	return slices.ContainsFunc(searchDomains, func(suffix string) bool {
		return mDNS.IsSubDomain(suffix, canonical)
	})
}

var _ adapter.FlowOutboundDomainResolver = (*ClientEndpoint)(nil)
