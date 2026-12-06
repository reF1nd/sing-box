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
	_ dialer.PacketDialerWithDestination  = (*ClientEndpoint)(nil)
)

type ClientEndpoint struct {
	*endpointBase
	client        *sstp.Client
	server        string
	onDemand      bool
	suspended     atomic.Bool
	startup       *endpoint.StartupCoordinator
	startupGraph  *endpoint.StartupGraph
	statusAccess  sync.Mutex
	statusUpdated chan struct{}
	cycleError    error
	deviceStarted bool
	configuration common.TypedValue[tunnelConfiguration]
}

type tunnelConfiguration struct {
	ipv4Pending    bool
	ipv6Pending    bool
	dnsPending     bool
	dns            []netip.Addr
	dnsEnvironment []string
	searchDomains  []string
	routes         netipx.IPSet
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
		startup:       endpoint.NewStartupCoordinator(tag),
		startupGraph:  endpoint.StartupGraphFromContext(ctx),
		statusUpdated: make(chan struct{}),
	}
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
			c.configuration.Store(tunnelConfiguration{})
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
		if c.client.Ready() {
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

func (d *sstpUnderlayDialer) DialContext(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, error) {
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

func (d *sstpUnderlayDialer) Upstream() any {
	return d.Dialer
}

func (c *ClientEndpoint) notifyStatusUpdated() {
	c.statusAccess.Lock()
	c.notifyStatusUpdatedLocked()
	c.statusAccess.Unlock()
}

func (c *ClientEndpoint) notifyStatusUpdatedLocked() {
	close(c.statusUpdated)
	c.statusUpdated = make(chan struct{})
}

func (c *ClientEndpoint) setCycleError(err error) {
	c.statusAccess.Lock()
	c.cycleError = err
	c.notifyStatusUpdatedLocked()
	c.statusAccess.Unlock()
}

func (c *ClientEndpoint) configureTunnel(configuration sstp.TunnelConfiguration) error {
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
	c.configuration.Store(tunnelConfiguration{
		ipv4Pending:    configuration.IPv4Pending,
		ipv6Pending:    configuration.IPv6Pending,
		dnsPending:     configuration.DNSPending,
		dns:            configuration.DNS,
		dnsEnvironment: append(common.Map(configuration.DNS, netip.Addr.String), searchDomains...),
		searchDomains:  searchDomains,
		routes:         *routeSet,
	})
	return nil
}

func (c *ClientEndpoint) InterfaceUpdated(ctx context.Context) {
	c.client.UpdateNetwork()
}

func (c *ClientEndpoint) OnDemand() bool {
	return c.onDemand
}

func (c *ClientEndpoint) SetKeepIdleConnections(keep bool) {
	c.suspended.Store(!keep)
	if keep {
		c.client.Resume()
	} else {
		c.client.Suspend()
	}
	c.notifyStatusUpdated()
}

func (c *ClientEndpoint) isDevicePaused() bool {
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
	if !c.suspended.Load() && c.client.Ready() {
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
		c.suspended.Store(false)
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
			if !c.onDemand && c.startup.EverReady() && !c.client.Ready() {
				cancelWait(c.notReadyError())
				return
			}
			if cycleErr := applicableCycleError(cycleError); cycleErr != nil && !c.client.Ready() {
				cancelWait(cycleErr)
				return
			}
			if !c.suspended.Load() && c.client.Ready() {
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
		if c.suspended.Load() {
			return endpoint.ErrSuspended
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
	if network != N.NetworkICMP {
		current := c.configuration.Load()
		if destination.Is4() && current.ipv4Pending || destination.Is6() && current.ipv6Pending {
			return adapter.PreMatchContinue
		}
	}
	return adapter.PreMatchFlow
}

func (c *ClientEndpoint) WritePackets(packets [][]byte) error {
	if c.suspended.Load() {
		return endpoint.ErrSuspended
	}
	rejected, err := c.client.WriteDataPackets(packets)
	c.writeRejectedPackets(rejected)
	return err
}

func (c *ClientEndpoint) writePacketBuffers(buffers []*buf.Buffer) error {
	if c.suspended.Load() {
		buf.ReleaseMulti(buffers)
		return nil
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
