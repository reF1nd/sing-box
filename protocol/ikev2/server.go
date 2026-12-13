package ikev2

import (
	"context"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/adapter/endpoint"
	"github.com/sagernet/sing-box/common/dialer"
	"github.com/sagernet/sing-box/common/listener"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing-box/service/oomkiller"
	"github.com/sagernet/sing-box/transport/device"
	"github.com/sagernet/sing-ikev2"
	"github.com/sagernet/sing-tun"
	"github.com/sagernet/sing/common"
	"github.com/sagernet/sing/common/buf"
	"github.com/sagernet/sing/common/bufio"
	E "github.com/sagernet/sing/common/exceptions"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"github.com/sagernet/sing/common/ntp"
	"github.com/sagernet/sing/service"
)

var (
	_ adapter.OutboundWithPreferredRoutes = (*ServerEndpoint)(nil)
	_ adapter.FlowOutboundDomainResolver  = (*ServerEndpoint)(nil)
	_ adapter.LocalAddressEndpoint        = (*ServerEndpoint)(nil)
	_ dialer.PacketDialerWithDestination  = (*ServerEndpoint)(nil)
	_ tun.Port                            = (*ServerEndpoint)(nil)
)

type ServerEndpoint struct {
	endpointBase
	ctx                  context.Context
	cancelLoop           context.CancelFunc
	options              option.IKEv2ServerEndpointOptions
	dnsRouter            adapter.DNSRouter
	serverOptions        ikev2.ServerOptions
	server               *ikev2.Server
	device               device.Device
	localAddresses       []netip.Prefix
	localAddressSnapshot adapter.EndpointLocalAddresses
	started              atomic.Bool
	innerDNSQueryOptions adapter.DNSQueryOptions
}

func NewServerEndpoint(ctx context.Context, router adapter.Router, logger log.ContextLogger, tag string, options option.IKEv2ServerEndpointOptions) (adapter.Endpoint, error) {
	if err := options.TCPCongestionControl.Validate(); err != nil {
		return nil, err
	}
	innerDNSQueryOptions, err := dialer.NewInnerDNSQueryOptions(ctx, options.InnerDomainResolver)
	if err != nil {
		return nil, E.Cause(err, "inner domain resolver")
	}
	loopContext, cancelLoop := context.WithCancel(ctx)
	serverEndpoint := &ServerEndpoint{
		endpointBase: endpointBase{
			Adapter: endpoint.NewAdapter(C.TypeIKEv2Server, tag, []string{N.NetworkTCP, N.NetworkUDP, N.NetworkICMP}, nil),
			router:  router,
			logger:  logger,
			system:  options.System,
			network: service.FromContext[adapter.NetworkManager](ctx),
		},
		ctx:                  ctx,
		cancelLoop:           cancelLoop,
		options:              options,
		dnsRouter:            service.FromContext[adapter.DNSRouter](ctx),
		localAddresses:       options.Address,
		localAddressSnapshot: endpoint.BuildLocalAddresses(options.Address, options.System),
		innerDNSQueryOptions: innerDNSQueryOptions,
	}
	success := false
	defer func() {
		if success {
			return
		}
		cancelLoop()
	}()
	serverOptions, err := serverEndpoint.buildServerOptions(loopContext, options)
	if err != nil {
		return nil, err
	}
	if options.CertificateProvider != nil {
		certificateProviderManager := service.FromContext[adapter.CertificateProviderManager](ctx)
		if certificateProviderManager == nil {
			return nil, E.New("missing certificate provider manager in context")
		}
		certificateProvider, providerErr := certificateProviderManager.Resolve(ctx, logger, options.CertificateProvider)
		if providerErr != nil {
			return nil, providerErr
		}
		serverOptions.GetCertificate = certificateProvider.GetCertificate
	}
	server, err := ikev2.NewServer(serverOptions)
	if err != nil {
		return nil, err
	}
	serverEndpoint.serverOptions = serverOptions
	serverEndpoint.server = server
	success = true
	return serverEndpoint, nil
}

func (s *ServerEndpoint) buildServerOptions(ctx context.Context, options option.IKEv2ServerEndpointOptions) (ikev2.ServerOptions, error) {
	certificate, err := materialSource(ctx, "certificate", options.Certificate, options.CertificatePath)
	if err != nil {
		return ikev2.ServerOptions{}, err
	}
	key, err := materialSource(ctx, "key", options.Key, options.KeyPath)
	if err != nil {
		return ikev2.ServerOptions{}, err
	}
	clientCertificateAuthority, err := materialSource(ctx, "client_certificate", options.ClientCertificate, options.ClientCertificatePath)
	if err != nil {
		return ikev2.ServerOptions{}, err
	}
	userAddressPools, err := option.BuildVPNAddressPools(options.Users, options.Address)
	if err != nil {
		return ikev2.ServerOptions{}, err
	}
	authentication := ikev2.ServerAuthenticationOptions{
		ClientCertificateAuthority: clientCertificateAuthority,
		Users: common.Map(options.Users, func(user option.VPNServerUser) ikev2.User {
			return ikev2.User{Username: user.Username, Password: user.Password}
		}),
	}
	if options.PreSharedKey != "" {
		authentication.PresharedKey = []byte(options.PreSharedKey)
	}
	if options.EAPTLS != nil {
		eapTLSCertificateAuthority, eapTLSErr := materialSource(ctx, "eap_tls.client_certificate", options.EAPTLS.ClientCertificate, options.EAPTLS.ClientCertificatePath)
		if eapTLSErr != nil {
			return ikev2.ServerOptions{}, eapTLSErr
		}
		authentication.EAPTLS = &ikev2.ServerEAPTLSOptions{ClientCertificateAuthority: eapTLSCertificateAuthority}
	}
	addressPools := common.Map(options.Address, netip.Prefix.Masked)
	var routes []netip.Prefix
	if len(options.AdvertiseRoutes) > 0 {
		routes = append(common.Map(options.AdvertiseRoutes, netip.Prefix.Masked), addressPools...)
	}
	return ikev2.ServerOptions{
		Context:          ctx,
		Logger:           s.logger,
		Time:             ntp.TimeFuncFromContext(ctx),
		LocalID:          options.LocalID,
		Certificate:      certificate,
		Key:              key,
		Authentication:   authentication,
		IKEProposals:     options.IKEProposals,
		ESPProposals:     options.ESPProposals,
		PostQuantum:      ikev2.PostQuantumKeyExchangeMode(options.PostQuantum),
		MTU:              options.MTU,
		AddressPools:     addressPools,
		UserAddressPools: userAddressPools,
		LocalAddress:     options.Address,
		Routes:           routes,
		DNS:              options.DNS,
		SplitDNSDomains:  options.SplitDNSDomains,
		Timing:           buildTimingOptions(options.IKEv2ProtocolOptions),
		NewOutboundQueue: func(write func(buffers []*buf.Buffer)) ikev2.OutboundQueue {
			return s.device.NewOutboundQueue(write)
		},
		IncomingPacketHeadroom: func() int {
			return s.device.FrontHeadroom()
		},
		OnRejectedPackets: func(packets []ikev2.RejectedPacket) {
			writeRejectedPackets(s.device, s.logger, packets)
		},
	}, nil
}

func (s *ServerEndpoint) Start(stage adapter.StartStage, scope *adapter.Scope) error {
	switch stage {
	case adapter.StartStateInitialize:
		scope.Add(func() error {
			s.cancelLoop()
			return nil
		})
		packetFrontHeadroom, packetRearHeadroom := s.serverOptions.DataPacketHeadroom()
		deviceOptions := newDeviceOptions(s.ctx, s.logger, s, s.options.IKEv2EndpointOptions, time.Duration(s.options.UDPTimeout), s.serverOptions.TunnelMTU(), s.options.Address)
		deviceOptions.PacketFrontHeadroom = packetFrontHeadroom
		deviceOptions.PacketRearHeadroom = packetRearHeadroom
		deviceOptions.Route = s.routeOutbound
		deviceOptions.MemoryPressure = oomkiller.MemoryPressure(s.ctx)
		tunnelDevice, err := device.New(*deviceOptions)
		if err != nil {
			return err
		}
		scope.Add(tunnelDevice.Close)
		tunnelDevice.SetPacketWriter(s.writePacketBuffersByDestination)
		s.device = tunnelDevice
	case adapter.StartStatePostStart:
		err := s.device.Start()
		if err != nil {
			return E.Cause(err, "start device")
		}
		transport, err := s.listen(scope)
		if err != nil {
			return err
		}
		var loopGroup sync.WaitGroup
		scope.Add(func() error {
			loopGroup.Wait()
			return nil
		})
		scope.Add(s.server.Close)
		err = s.server.Start(transport)
		if err != nil {
			return err
		}
		s.started.Store(true)
		scope.Add(func() error {
			s.started.Store(false)
			return nil
		})
		loopGroup.Go(func() {
			s.readLoop(scope.Context())
		})
	}
	return nil
}

func (s *ServerEndpoint) listen(scope *adapter.Scope) (ikev2.ServerTransportOptions, error) {
	var transport ikev2.ServerTransportOptions
	listenPort := s.options.ListenPort
	if listenPort == 0 {
		listenPort = ikev2.IKEPort
	}
	natTraversalPort := s.options.NATTraversalPort
	if natTraversalPort == 0 {
		natTraversalPort = ikev2.NATTPort
	}
	if listenPort != natTraversalPort {
		packetConn, err := s.listenUDP(scope, listenPort)
		if err != nil {
			return ikev2.ServerTransportOptions{}, err
		}
		transport.PacketConns = append(transport.PacketConns, ikev2.ServerPacketConn{Conn: packetConn})
	}
	packetConn, err := s.listenUDP(scope, natTraversalPort)
	if err != nil {
		return ikev2.ServerTransportOptions{}, err
	}
	transport.PacketConns = append(transport.PacketConns, ikev2.ServerPacketConn{Conn: packetConn, NATTraversal: true})
	if !s.options.TCPEncapsulation {
		return transport, nil
	}
	listenOptions := s.options.ListenOptions
	listenOptions.ListenPort = s.options.TCPPort
	if listenOptions.ListenPort == 0 {
		listenOptions.ListenPort = ikev2.TCPPort
	}
	tcpListener := listener.New(listener.Options{
		Context: s.ctx,
		Logger:  s.logger,
		Network: []string{N.NetworkTCP},
		Listen:  listenOptions,
	})
	transport.TCPListener, err = tcpListener.ListenTCP()
	if err != nil {
		return ikev2.ServerTransportOptions{}, err
	}
	scope.Add(tcpListener.Close)
	return transport, nil
}

func (s *ServerEndpoint) listenUDP(scope *adapter.Scope, port uint16) (net.PacketConn, error) {
	listenOptions := s.options.ListenOptions
	listenOptions.ListenPort = port
	udpListener := listener.New(listener.Options{
		Context: s.ctx,
		Logger:  s.logger,
		Network: []string{N.NetworkUDP},
		Listen:  listenOptions,
	})
	packetConn, err := udpListener.ListenUDP()
	if err != nil {
		return nil, err
	}
	var selfBypassTarget net.PacketConn = packetConn
	if rawUDPConn := udpListener.UDPConn(); rawUDPConn != nil {
		selfBypassTarget = rawUDPConn
	}
	if err = dialer.RegisterEBPFSelfBypassPacketConn(s.network, selfBypassTarget); err != nil {
		_ = udpListener.Close()
		return nil, err
	}
	var selfBypassCleanup func()
	if syscallConn, ok := selfBypassTarget.(syscall.Conn); ok {
		if rawConn, rawErr := syscallConn.SyscallConn(); rawErr == nil {
			selfBypassCleanup = dialer.EBPFSelfBypassCleanup(s.network, rawConn)
		}
	}
	scope.Add(func() error {
		if selfBypassCleanup != nil {
			selfBypassCleanup()
		}
		return udpListener.Close()
	})
	if selfBypassCleanup != nil {
		packetConn = &ikev2SelfBypassPacketConn{
			NetPacketConn: bufio.NewPacketConn(packetConn),
			cleanup:       selfBypassCleanup,
		}
	}
	return packetConn, nil
}

type ikev2SelfBypassPacketConn struct {
	N.NetPacketConn
	cleanup func()
}

func (c *ikev2SelfBypassPacketConn) Close() error {
	if c.cleanup != nil {
		c.cleanup()
	}
	return c.NetPacketConn.Close()
}

func (c *ikev2SelfBypassPacketConn) SyscallConn() (syscall.RawConn, error) {
	if syscallConn, ok := c.NetPacketConn.(syscall.Conn); ok {
		return syscallConn.SyscallConn()
	}
	return nil, E.New("underlying packet connection does not implement syscall.Conn")
}

func (c *ikev2SelfBypassPacketConn) Upstream() any {
	return c.NetPacketConn
}

func (c *ikev2SelfBypassPacketConn) ReaderReplaceable() bool {
	return true
}

func (c *ikev2SelfBypassPacketConn) WriterReplaceable() bool {
	return true
}

func (s *ServerEndpoint) readLoop(ctx context.Context) {
	for {
		packetBuffers, err := s.server.ReadDataPackets(ctx)
		if err != nil {
			if E.IsClosedOrCanceled(err) || E.IsMulti(err, ikev2.ErrServerClosed) || ctx.Err() != nil {
				return
			}
			s.logger.Error(E.Cause(err, "server terminated"))
			return
		}
		err = s.device.WriteInboundBuffers(packetBuffers)
		buf.ReleaseMulti(packetBuffers)
		if err != nil {
			if E.IsCanceled(err) || ctx.Err() != nil {
				return
			}
			s.logger.Debug(E.Cause(err, "write packet to device"))
		}
	}
}

func (s *ServerEndpoint) PreMatchFlow(network string, destination netip.Addr) adapter.PreMatchAction {
	return adapter.PreMatchFlow
}

func (s *ServerEndpoint) LocalAddresses() adapter.EndpointLocalAddresses {
	if !s.started.Load() {
		return adapter.EndpointLocalAddresses{}
	}
	return s.localAddressSnapshot
}

func (s *ServerEndpoint) FlowDomainResolveOptions() adapter.DNSQueryOptions {
	return s.innerDNSQueryOptions
}

func (s *ServerEndpoint) PortAddresses() (netip.Addr, netip.Addr) {
	return s.device.PortAddresses()
}

func (s *ServerEndpoint) PortMTU() uint32 {
	return s.device.PortMTU()
}

func (s *ServerEndpoint) UpstreamPort() any {
	return s.device
}

func (s *ServerEndpoint) AttachReturn(returnPath tun.Return) error {
	return s.device.AttachReturn(returnPath)
}

func (s *ServerEndpoint) DetachReturn(returnPath tun.Return) error {
	return s.device.DetachReturn(returnPath)
}

func (s *ServerEndpoint) JudgeFlow(network uint8, source netip.AddrPort, destination netip.AddrPort, firstPacket []byte) tun.FlowVerdict {
	return s.judgeFlow(s.ctx, s.server.AuthenticatedUsername(source.Addr()), s.localAddresses, network, source, destination, firstPacket)
}

func (s *ServerEndpoint) NewDNSPacket(payload []byte, source M.Socksaddr, destination M.Socksaddr, writer N.PacketWriter) {
	s.newDNSPacket(log.ContextWithNewID(s.ctx), s.server.AuthenticatedUsername(source.Addr), payload, source, destination, writer)
}

func (s *ServerEndpoint) WritePackets(packets [][]byte) error {
	if !s.started.Load() {
		return E.New("endpoint is not ready yet")
	}
	rejectedPackets, err := s.server.WriteDataPacketsByDestination(packets)
	if len(rejectedPackets) > 0 {
		writeRejectedPackets(s.device, s.logger, rejectedPackets)
	}
	return err
}

func (s *ServerEndpoint) routeOutbound(packet []byte) *tun.OutboundQueue {
	outboundQueue, _ := s.server.RouteOutbound(packet).(*tun.OutboundQueue)
	return outboundQueue
}

func (s *ServerEndpoint) writePacketBuffersByDestination(packetBuffers []*buf.Buffer) error {
	if !s.started.Load() {
		buf.ReleaseMulti(packetBuffers)
		return nil
	}
	rejectedPackets, err := s.server.WriteDataPacketBuffersByDestination(packetBuffers)
	if len(rejectedPackets) > 0 {
		writeRejectedPackets(s.device, s.logger, rejectedPackets)
	}
	return err
}

func (s *ServerEndpoint) NewConnectionEx(ctx context.Context, conn net.Conn, source M.Socksaddr, destination M.Socksaddr, onClose N.CloseHandlerFunc) {
	s.newConnection(ctx, s.server.AuthenticatedUsername(source.Addr), s.localAddresses, conn, source, destination, onClose)
}

func (s *ServerEndpoint) NewPacketConnectionEx(ctx context.Context, conn N.PacketConn, source M.Socksaddr, destination M.Socksaddr, onClose N.CloseHandlerFunc) {
	s.newPacketConnection(ctx, s.server.AuthenticatedUsername(source.Addr), s.localAddresses, conn, source, destination, onClose)
}

func (s *ServerEndpoint) DialContext(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, error) {
	switch network {
	case N.NetworkTCP:
		s.logger.InfoContext(ctx, "outbound connection to ", destination)
	case N.NetworkUDP:
		s.logger.InfoContext(ctx, "outbound packet connection to ", destination)
	}
	if !s.started.Load() {
		return nil, E.New("endpoint is not ready yet")
	}
	localDialer := endpoint.NewLocalAwareDialer(s.ctx, s, s.device)
	if destination.IsDomain() {
		destinationAddresses, err := s.dnsRouter.Lookup(ctx, destination.Fqdn, s.innerDNSQueryOptions)
		if err != nil {
			return nil, err
		}
		return N.DialSerial(ctx, localDialer, network, destination, destinationAddresses)
	}
	if !destination.Addr.IsValid() {
		return nil, E.New("invalid destination: ", destination)
	}
	return localDialer.DialContext(ctx, network, destination)
}

func (s *ServerEndpoint) ListenPacketWithDestination(ctx context.Context, destination M.Socksaddr) (net.PacketConn, netip.Addr, error) {
	s.logger.InfoContext(ctx, "outbound packet connection to ", destination)
	if !s.started.Load() {
		return nil, netip.Addr{}, E.New("endpoint is not ready yet")
	}
	localDialer := endpoint.NewLocalAwareDialer(s.ctx, s, s.device)
	if destination.IsDomain() {
		destinationAddresses, err := s.dnsRouter.Lookup(ctx, destination.Fqdn, s.innerDNSQueryOptions)
		if err != nil {
			return nil, netip.Addr{}, err
		}
		packetConn, destinationAddress, err := N.ListenSerial(ctx, localDialer, destination, destinationAddresses)
		if err != nil {
			return nil, netip.Addr{}, err
		}
		if localDialer.UsedLocal() {
			return packetConn, destinationAddress, nil
		}
		return endpoint.WrapRemotePacketConn(s.logger, s, packetConn), destinationAddress, nil
	}
	packetConn, err := localDialer.ListenPacket(ctx, destination)
	if err != nil {
		return nil, netip.Addr{}, err
	}
	if localDialer.UsedLocal() {
		return packetConn, destination.Addr.Unmap(), nil
	}
	if destination.IsIP() {
		return endpoint.WrapRemotePacketConn(s.logger, s, packetConn), destination.Addr, nil
	}
	return endpoint.WrapRemotePacketConn(s.logger, s, packetConn), netip.Addr{}, nil
}

func (s *ServerEndpoint) ListenPacket(ctx context.Context, destination M.Socksaddr) (net.PacketConn, error) {
	packetConn, destinationAddress, err := s.ListenPacketWithDestination(ctx, destination)
	if err != nil {
		return nil, err
	}
	if destinationAddress.IsValid() && destination != M.SocksaddrFrom(destinationAddress, destination.Port) {
		return bufio.NewNATPacketConn(bufio.NewPacketConn(packetConn), M.SocksaddrFrom(destinationAddress, destination.Port), destination), nil
	}
	return packetConn, nil
}

func (s *ServerEndpoint) PreferredDomain(metadata *adapter.InboundContext, domain string) bool {
	return false
}

func (s *ServerEndpoint) PreferredAddress(metadata *adapter.InboundContext, address netip.Addr) bool {
	return s.started.Load() && s.server.Contains(address)
}
