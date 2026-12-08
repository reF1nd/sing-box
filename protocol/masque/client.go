package masque

import (
	"context"
	stdTLS "crypto/tls"
	"math"
	"net"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/adapter/endpoint"
	"github.com/sagernet/sing-box/common/dialer"
	"github.com/sagernet/sing-box/common/iponly"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing-box/service/oomkiller"
	"github.com/sagernet/sing-box/transport/device"
	"github.com/sagernet/sing-box/transport/http"
	"github.com/sagernet/sing-box/transport/masque"
	"github.com/sagernet/sing-tun"
	"github.com/sagernet/sing-tun/gtcpip/header"
	"github.com/sagernet/sing/common"
	"github.com/sagernet/sing/common/buf"
	"github.com/sagernet/sing/common/bufio"
	E "github.com/sagernet/sing/common/exceptions"
	"github.com/sagernet/sing/common/json/badoption"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"github.com/sagernet/sing/common/ntp"
	"github.com/sagernet/sing/service"
	"github.com/sagernet/sing/service/pause"
)

const defaultKeepAlivePeriod = 10 * time.Second

var (
	_ adapter.OutboundWithPreferredRoutes = (*ClientEndpoint)(nil)
	_ adapter.FlowOutboundDomainResolver  = (*ClientEndpoint)(nil)
	_ adapter.InterfaceUpdateListener     = (*ClientEndpoint)(nil)
	_ adapter.OnDemandEndpoint            = (*ClientEndpoint)(nil)
	_ adapter.OnDemandActivityHolder      = (*ClientEndpoint)(nil)
	_ dialer.PacketDialerWithDestination  = (*ClientEndpoint)(nil)
	_ masque.ClientHandler                = (*ClientEndpoint)(nil)
)

type ClientEndpoint struct {
	endpointBase
	ctx                  context.Context
	dnsRouter            adapter.DNSRouter
	innerDNSQueryOptions adapter.DNSQueryOptions
	client               *masque.Client
	deviceOptions        *device.Options
	device               device.Device
	mtu                  uint32
	prestartDevice       bool
	requestMode          bool
	onDemand             bool
	onDemandCtrl         *endpoint.OnDemandController
	startup              *endpoint.StartupCoordinator
	startupGraph         *endpoint.StartupGraph
	stateAccess          sync.Mutex
	deviceStarted        bool
	deviceStartErr       error
	state                atomic.Pointer[clientState]
}

type clientState struct {
	configured     bool
	localAddresses []netip.Prefix
	routes         []masque.AddressRange
}

func NewClientEndpoint(ctx context.Context, router adapter.Router, logger log.ContextLogger, tag string, options option.MASQUEClientEndpointOptions) (adapter.Endpoint, error) {
	if err := options.Validate(); err != nil {
		return nil, err
	}
	if options.H3CongestionControl != "" && http.NewHTTP3Client == nil {
		return nil, E.New("h3_congestion_control requires QUIC support in this build")
	}
	innerDNSQueryOptions, err := dialer.NewInnerDNSQueryOptions(ctx, options.InnerDomainResolver)
	if err != nil {
		return nil, E.Cause(err, "inner domain resolver")
	}
	if options.MTU == 0 {
		options.MTU = masque.DefaultMTU
	}
	warpEnabled := options.Warp != nil && options.Warp.Enabled
	version := options.ResolvedVersion()
	http2Options := options.HTTP2Options
	if version == 3 {
		http2Options = options.HTTP3Options.HTTP2Options
		if options.Version == 0 && http.NewHTTP3Client == nil {
			version = 2
		}
	}
	if http2Options.KeepAlivePeriod == 0 {
		http2Options.KeepAlivePeriod = badoption.Duration(defaultKeepAlivePeriod)
	}
	options.HTTP3Options.HTTP2Options = http2Options
	if options.HTTP3Options.InitialPacketSize == 0 {
		options.HTTP3Options.InitialPacketSize = min(int(options.MTU)+masque.QUICPacketOverhead, math.MaxUint16)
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
	headers := options.Headers.Build()
	authority := headers.Get("Host")
	headers.Del("Host")
	tlsOptions := common.PtrValueOrDefault(options.TLS)
	var (
		clientCertProvider     func() (*stdTLS.Certificate, error)
		httpTunnelMode         http.TunnelMode
		masqueMode             masque.Mode
		disableVersionFallback = options.DisableVersionFallback
	)
	if warpEnabled {
		privateKey, keyErr := ParseWARPPrivateKey(options.Warp.PrivateKey)
		if keyErr != nil {
			return nil, keyErr
		}
		certCache := newWARPClientCertCache(privateKey, ntp.TimeFuncFromContext(ctx))
		clientCertProvider = certCache.GetCertificate
		tlsOptions.Enabled = true
		if tlsOptions.ServerName == "" {
			tlsOptions.ServerName = DefaultWARPServerName
		}
		if strings.TrimSpace(options.Warp.PeerPublicKey) != "" {
			pubKeyHash, pubErr := ParseWARPPublicKeySHA256(options.Warp.PeerPublicKey)
			if pubErr != nil {
				return nil, pubErr
			}
			tlsOptions.CertificatePublicKeySHA256 = append(slices.Clone(tlsOptions.CertificatePublicKeySHA256), pubKeyHash)
		}
		if authority == "" {
			authority = DefaultWARPAuthority
		}
		if version == 2 {
			disableVersionFallback = true
		}
		httpTunnelMode = http.TunnelModeCloudflareWARP
		if options.Version == 2 {
			masqueMode = masque.ModeWARPHTTP2
		} else {
			masqueMode = masque.ModeWARPHTTP3
		}
	}
	startup := endpoint.NewStartupCoordinator(tag)
	httpClient, err := http.NewClientWithTLS(ctx, logger, endpoint.WrapUnderlayDialer(outboundDialer, startup.Node()), options.ServerOptions, tlsOptions, options.DomainResolver, http.ClientOptions{
		ClientCertificate:          clientCertProvider,
		Authority:                  authority,
		Username:                   options.Username,
		Password:                   options.Password,
		Headers:                    headers,
		Version:                    version,
		DisableVersionFallback:     disableVersionFallback,
		TunnelMode:                 httpTunnelMode,
		ConnectionRotationInterval: time.Duration(options.ConnectionRotationInterval),
		HTTP2Options:               http2Options,
		HTTP3Options:               options.HTTP3Options,
		H3CongestionControl:        options.H3CongestionControl,
	})
	if err != nil {
		return nil, err
	}
	requestMode := !warpEnabled && len(options.Address) > 0 && options.AddressMode == masque.AddressModeRequest
	prestartDevice := len(options.Address) > 0 && !requestMode
	var initialDeviceAddresses []netip.Prefix
	if prestartDevice {
		initialDeviceAddresses = slices.Clone(options.Address)
	}
	clientEndpoint := &ClientEndpoint{
		endpointBase: endpointBase{
			Adapter: endpoint.NewAdapterWithDialerOptions(C.TypeMASQUEClient, tag, []string{N.NetworkTCP, N.NetworkUDP, N.NetworkICMP}, options.DialerOptions),
			router:  router,
			logger:  logger,
			system:  options.System,
			network: service.FromContext[adapter.NetworkManager](ctx),
		},
		ctx:                  ctx,
		dnsRouter:            service.FromContext[adapter.DNSRouter](ctx),
		innerDNSQueryOptions: innerDNSQueryOptions,
		mtu:                  options.MTU,
		prestartDevice:       prestartDevice,
		requestMode:          requestMode,
		onDemand:             options.OnDemand,
		startup:              startup,
		startupGraph:         endpoint.StartupGraphFromContext(ctx),
	}
	clientEndpoint.state.Store(&clientState{})
	clientEndpoint.deviceOptions = newDeviceOptions(ctx, logger, clientEndpoint, options.MASQUEEndpointOptions, time.Duration(options.UDPTimeout), initialDeviceAddresses)
	clientEndpoint.client, err = masque.NewClient(masque.ClientOptions{
		Context:              ctx,
		Logger:               logger,
		HTTPClient:           httpClient,
		Mode:                 masqueMode,
		Protocol:             options.Protocol,
		Path:                 options.Path,
		HTTP2ConnectMode:     options.HTTP2ConnectMode,
		OmitCapsuleContextID: options.DisableCapsuleContextID,
		Address:              options.Address,
		AddressMode:          options.AddressMode,
		AdvertiseRoutes:      options.AdvertiseRoutes,
		Handler:              clientEndpoint,
	})
	if err != nil {
		httpClient.Close()
		return nil, err
	}
	clientEndpoint.onDemandCtrl = endpoint.NewOnDemandController(endpoint.OnDemandOptions{
		Enabled:        options.OnDemand,
		ResumeOnPacket: true,
		Suspend: func() bool {
			clientEndpoint.client.Suspend()
			return true
		},
		Resume: clientEndpoint.client.Resume,
	})
	return clientEndpoint, nil
}

func (c *ClientEndpoint) Start(stage adapter.StartStage, scope *adapter.Scope) error {
	switch stage {
	case adapter.StartStateInitialize:
		c.deviceOptions.MemoryPressure = oomkiller.MemoryPressure(c.ctx)
		tunnelDevice, err := device.New(*c.deviceOptions)
		if err != nil {
			return err
		}
		scope.Add(tunnelDevice.Close)
		tunnelDevice.SetPacketWriter(c.writePacketBuffers)
		c.device = tunnelDevice
		c.deviceOptions = nil
		scope.Add(c.client.Close)
		if c.onDemand {
			c.client.Suspend()
		}
		scope.Add(c.onDemandCtrl.Close)
		c.startup.Initialize(scope, c.logger, true, nil)
	case adapter.StartStateStart:
		if c.prestartDevice {
			c.stateAccess.Lock()
			err := c.startDeviceLocked()
			c.stateAccess.Unlock()
			if err != nil {
				return err
			}
		}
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
		c.client.Start()
		return nil
	})
}

func (c *ClientEndpoint) startDeviceLocked() error {
	if c.deviceStarted {
		return nil
	}
	if c.prestartDevice && c.deviceStartErr != nil {
		return c.deviceStartErr
	}
	err := c.device.Start()
	if err != nil {
		err = E.Cause(err, "start device")
		if c.prestartDevice {
			c.deviceStartErr = err
		}
		return err
	}
	c.deviceStarted = true
	return nil
}

func (c *ClientEndpoint) UpdateConfiguration(configuration masque.Configuration) error {
	c.stateAccess.Lock()
	defer c.stateAccess.Unlock()
	err := c.device.UpdateConfiguration(device.Configuration{
		MTU:     c.mtu,
		Address: configuration.Address,
	})
	if err != nil {
		return E.Cause(err, "update device configuration")
	}
	err = c.startDeviceLocked()
	if err != nil {
		return err
	}
	if !slices.Equal(c.state.Load().localAddresses, configuration.Address) {
		c.logger.Info("assigned ", strings.Join(common.Map(configuration.Address, netip.Prefix.String), " "))
	}
	c.state.Store(&clientState{
		configured:     true,
		localAddresses: configuration.Address,
		routes:         configuration.Routes,
	})
	return nil
}

func (c *ClientEndpoint) WriteInboundBuffers(packetBuffers []*buf.Buffer) error {
	if !c.state.Load().configured {
		buf.ReleaseMulti(packetBuffers)
		return nil
	}
	return c.device.WriteInboundBuffers(packetBuffers)
}

func (c *ClientEndpoint) WaitWriteInboundBuffers(packetBuffers []*buf.Buffer) error {
	if !c.state.Load().configured {
		buf.ReleaseMulti(packetBuffers)
		return nil
	}
	return c.device.WaitWriteInboundBuffers(packetBuffers)
}

func (c *ClientEndpoint) FrontHeadroom() int {
	return c.device.FrontHeadroom()
}

func (c *ClientEndpoint) InterfaceUpdated(ctx context.Context) {
	c.client.RestartSession()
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

func (c *ClientEndpoint) isDevicePaused() bool {
	if c.ctx == nil {
		return false
	}
	pauseManager := service.FromContext[pause.Manager](c.ctx)
	return pauseManager != nil && pauseManager.IsDevicePaused()
}

func (c *ClientEndpoint) waitReady(ctx context.Context) error {
	if err := c.ensureStarted(ctx); err != nil {
		return err
	}
	if c.onDemand && c.isDevicePaused() && !c.client.Ready() {
		return endpoint.ErrSuspended
	}
	ready, everReady := c.client.ReadyState()
	if ready {
		c.startup.MarkReady()
		return nil
	}
	if !c.onDemand && (everReady || c.startup.EverReady()) {
		if c.client.Ready() {
			c.startup.MarkReady()
			return nil
		}
		return endpoint.ErrNotReady
	}
	releaseWait, err := c.startupGraph.BeginWait(ctx, c.startup.Node())
	if err != nil {
		return err
	}
	defer releaseWait()
	if c.onDemand {
		if c.isDevicePaused() {
			return endpoint.ErrSuspended
		}
		c.client.Resume()
	}
	waitCtx, cancel := context.WithTimeout(ctx, C.TCPTimeout)
	defer cancel()
	err = c.client.WaitReady(waitCtx)
	if err != nil {
		return err
	}
	c.startup.MarkReady()
	return nil
}

func (c *ClientEndpoint) PreMatchFlow(network string, destination netip.Addr) adapter.PreMatchAction {
	return adapter.PreMatchFlow
}

func (c *ClientEndpoint) FlowDomainResolveOptions() adapter.DNSQueryOptions {
	return c.innerDNSQueryOptions
}

func (c *ClientEndpoint) PortAddresses() (netip.Addr, netip.Addr) {
	if c.prestartDevice && !c.state.Load().configured {
		return netip.Addr{}, netip.Addr{}
	}
	if c.requestMode && !c.client.Ready() {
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
	return c.judgeFlow(c.ctx, "", c.state.Load().localAddresses, network, source, destination, firstPacket)
}

func (c *ClientEndpoint) NewDNSPacket(payload []byte, source M.Socksaddr, destination M.Socksaddr, writer N.PacketWriter) {
	if !c.startup.InboundReady() {
		return
	}
	c.newDNSPacket(log.ContextWithNewID(c.ctx), "", payload, source, destination, writer)
}

func (c *ClientEndpoint) WritePackets(packets [][]byte) error {
	if c.onDemand {
		if c.isDevicePaused() && !c.client.Ready() {
			return endpoint.ErrSuspended
		}
		if !c.isDevicePaused() {
			c.onDemandCtrl.TouchPacket(!c.client.Ready())
		}
	}
	if !c.client.Ready() {
		return endpoint.ErrNotReady
	}
	return c.client.WritePacketBuffers(common.Map(packets, func(packet []byte) *buf.Buffer {
		packetBuffer := buf.NewSize(masque.PacketHeadroom + len(packet))
		packetBuffer.Resize(masque.PacketHeadroom, 0)
		common.Must1(packetBuffer.Write(packet))
		return packetBuffer
	}), true)
}

func (c *ClientEndpoint) writePacketBuffers(packetBuffers []*buf.Buffer) error {
	if c.onDemand && !c.isDevicePaused() {
		ready := c.client.Ready()
		if c.system || !ready {
			c.onDemandCtrl.TouchPacket(!ready)
		}
	}
	return c.client.WritePacketBuffers(packetBuffers, false)
}

func (c *ClientEndpoint) NewConnectionEx(ctx context.Context, conn net.Conn, source M.Socksaddr, destination M.Socksaddr, onClose N.CloseHandlerFunc) {
	if !c.startup.InboundReady() {
		N.CloseOnHandshakeFailure(conn, onClose, E.New("MASQUE inbound is not ready yet"))
		return
	}
	c.newConnection(ctx, "", c.state.Load().localAddresses, conn, source, destination, onClose)
}

func (c *ClientEndpoint) NewPacketConnectionEx(ctx context.Context, conn N.PacketConn, source M.Socksaddr, destination M.Socksaddr, onClose N.CloseHandlerFunc) {
	if !c.startup.InboundReady() {
		N.CloseOnHandshakeFailure(conn, onClose, E.New("MASQUE inbound is not ready yet"))
		return
	}
	c.newPacketConnection(ctx, "", c.state.Load().localAddresses, conn, source, destination, onClose)
}

func (c *ClientEndpoint) DialContext(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, error) {
	switch network {
	case N.NetworkTCP:
		c.logger.InfoContext(ctx, "outbound connection to ", destination)
	case N.NetworkUDP:
		c.logger.InfoContext(ctx, "outbound packet connection to ", destination)
	}
	release, err := c.onDemandCtrl.Acquire(ctx)
	if err != nil {
		return nil, err
	}
	conn, err := c.dialContext(ctx, network, destination)
	if err != nil {
		release()
		return nil, err
	}
	return c.onDemandCtrl.WrapConn(conn, release), nil
}

func (c *ClientEndpoint) dialContext(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, error) {
	err := c.waitReady(ctx)
	if err != nil {
		return nil, err
	}
	if destination.IsDomain() {
		destinationAddresses, lookupErr := c.dnsRouter.Lookup(ctx, destination.Fqdn, c.innerDNSQueryOptions)
		if lookupErr != nil {
			return nil, lookupErr
		}
		return N.DialSerial(ctx, c.device, network, destination, destinationAddresses)
	}
	if !destination.Addr.IsValid() {
		return nil, E.New("invalid destination: ", destination)
	}
	return c.device.DialContext(ctx, network, destination)
}

func (c *ClientEndpoint) ListenPacketWithDestination(ctx context.Context, destination M.Socksaddr) (net.PacketConn, netip.Addr, error) {
	c.logger.InfoContext(ctx, "outbound packet connection to ", destination)
	release, err := c.onDemandCtrl.Acquire(ctx)
	if err != nil {
		return nil, netip.Addr{}, err
	}
	packetConn, destinationAddress, err := c.listenPacketWithDestination(ctx, destination)
	if err != nil {
		release()
		return nil, netip.Addr{}, err
	}
	return c.onDemandCtrl.WrapPacketConn(packetConn, release), destinationAddress, nil
}

func (c *ClientEndpoint) listenPacketWithDestination(ctx context.Context, destination M.Socksaddr) (net.PacketConn, netip.Addr, error) {
	err := c.waitReady(ctx)
	if err != nil {
		return nil, netip.Addr{}, err
	}
	if destination.IsDomain() {
		destinationAddresses, lookupErr := c.dnsRouter.Lookup(ctx, destination.Fqdn, c.innerDNSQueryOptions)
		if lookupErr != nil {
			return nil, netip.Addr{}, lookupErr
		}
		packetConn, destinationAddress, listenErr := N.ListenSerial(ctx, c.device, destination, destinationAddresses)
		if listenErr != nil {
			return nil, netip.Addr{}, listenErr
		}
		return iponly.NewPacketConn(c.logger, packetConn), destinationAddress, nil
	}
	packetConn, err := c.device.ListenPacket(ctx, destination)
	if err != nil {
		return nil, netip.Addr{}, err
	}
	if destination.IsIP() {
		return iponly.NewPacketConn(c.logger, packetConn), destination.Addr, nil
	}
	return iponly.NewPacketConn(c.logger, packetConn), netip.Addr{}, nil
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
	return false
}

func (c *ClientEndpoint) PreferredAddress(metadata *adapter.InboundContext, address netip.Addr) bool {
	state := c.state.Load()
	if !state.configured || !c.client.Ready() {
		return false
	}
	var protocol uint8
	switch metadata.Network {
	case N.NetworkTCP:
		protocol = uint8(header.TCPProtocolNumber)
	case N.NetworkUDP:
		protocol = uint8(header.UDPProtocolNumber)
	case N.NetworkICMP:
		protocol = uint8(header.ICMPv4ProtocolNumber)
	}
	return masque.RoutesContain(state.routes, address, protocol)
}
