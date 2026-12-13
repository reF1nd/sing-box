package openvpn

import (
	"context"
	"errors"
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
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing-box/service/oomkiller"
	"github.com/sagernet/sing-box/transport/device"
	ovpntransport "github.com/sagernet/sing-box/transport/openvpn"
	ovpn "github.com/sagernet/sing-openvpn"
	"github.com/sagernet/sing-tun"
	"github.com/sagernet/sing-tun/gtcpip/header"
	"github.com/sagernet/sing/common"
	"github.com/sagernet/sing/common/buf"
	"github.com/sagernet/sing/common/bufio"
	E "github.com/sagernet/sing/common/exceptions"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"github.com/sagernet/sing/service"
	"github.com/sagernet/sing/service/pause"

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
	ctx                  context.Context
	loopContext          context.Context
	cancelLoop           context.CancelFunc
	dnsRouter            adapter.DNSRouter
	outboundDialer       N.Dialer
	queryOptions         adapter.DNSQueryOptions
	client               *ovpn.Client
	staticKeyMode        bool
	deviceOptions        *device.Options
	device               device.Device
	onDemand             bool
	onDemandCtrl         *endpoint.OnDemandController
	startup              *endpoint.StartupCoordinator
	startupGraph         *endpoint.StartupGraph
	stateAccess          sync.Mutex
	state                atomic.Pointer[clientState]
	localAddressGen      atomic.Uint64
	testClientReady      func() bool
	dnsTransport         *DNSTransport
	deviceStarted        bool
	statusAccess         sync.Mutex
	statusUpdated        chan struct{}
	cycleError           error
	innerDNSQueryOptions adapter.DNSQueryOptions
}

type clientState struct {
	started              bool
	tunnelConfigured     bool
	localAddressesActive bool
	dnsConfigured        bool
	dnsEverConfigured    bool
	dnsConfigErr         error
	localAddresses       []netip.Prefix
	localAddressSnapshot adapter.EndpointLocalAddresses
	routeSet             *netipx.IPSet
	blockIPv6            bool
	configuration        ovpntransport.Configuration
	preferredDomains     []string
	tunnelInfo           adapter.VPNTunnelInfo
}

func NewClientEndpoint(ctx context.Context, router adapter.Router, logger log.ContextLogger, tag string, options option.OpenVPNClientEndpointOptions) (adapter.Endpoint, error) {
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
			Adapter: endpoint.NewAdapterWithDialerOptions(C.TypeOpenVPNClient, tag, []string{N.NetworkTCP, N.NetworkUDP, N.NetworkICMP}, options.DialerOptions),
			router:  router,
			logger:  logger,
			system:  options.System,
			network: service.FromContext[adapter.NetworkManager](ctx),
		},
		ctx:           ctx,
		loopContext:   loopContext,
		cancelLoop:    cancelLoop,
		dnsRouter:     service.FromContext[adapter.DNSRouter](ctx),
		onDemand:      options.OnDemand,
		startup:       endpoint.NewStartupCoordinator(tag),
		startupGraph:  endpoint.StartupGraphFromContext(ctx),
		statusUpdated: make(chan struct{}),
	}
	clientEndpoint.innerDNSQueryOptions = innerDNSQueryOptions
	success := false
	defer func() {
		if success {
			return
		}
		cancelLoop()
	}()
	clientOptions, err := clientEndpoint.buildClientOptions(options)
	if err != nil {
		return nil, err
	}
	clientEndpoint.staticKeyMode = clientOptions.Mode == ovpn.ModeStaticKey
	clientEndpoint.state.Store(&clientState{
		localAddresses:       clientOptions.Tunnel.LocalAddress,
		localAddressSnapshot: endpoint.BuildLocalAddresses(clientOptions.Tunnel.LocalAddress, options.System),
	})
	outboundDialer, err := dialer.NewWithOptions(dialer.Options{
		Context:          ctx,
		Options:          options.DialerOptions,
		RemoteIsDomain:   openVPNClientRemoteIsDomain(options),
		ResolverOnDetour: true,
		NewDialer:        true,
	})
	if err != nil {
		return nil, err
	}
	var queryOptions adapter.DNSQueryOptions
	resolveDialer, isResolveDialer := outboundDialer.(dialer.ResolveDialer)
	if isResolveDialer {
		queryOptions = resolveDialer.QueryOptions()
	}
	clientEndpoint.outboundDialer = endpoint.WrapUnderlayDialer(outboundDialer, clientEndpoint.startup.Node())
	clientEndpoint.queryOptions = queryOptions
	udpTimeout := C.UDPTimeout
	if options.UDPTimeout != 0 {
		udpTimeout = time.Duration(options.UDPTimeout)
	}
	deviceMTU := options.MTU
	if deviceMTU == 0 {
		deviceMTU = ovpntransport.DefaultMTU
	}
	packetFrontHeadroom, packetRearHeadroom := clientOptions.DataPacketHeadroom()
	gso := options.System
	if options.GSO != nil {
		gso = *options.GSO
	}

	clientEndpoint.deviceOptions = &device.Options{
		TCPCongestionControl: string(options.TCPCongestionControl),
		Context:              ctx,
		Logger:               logger,
		System:               options.System,
		GSO:                  gso,
		Handler:              clientEndpoint,
		UDPTimeout:           udpTimeout,
		ICMPTimeout:          C.ICMPTimeout,
		UDPMapping:           tun.NATMapping(options.UDPMapping),
		UDPFiltering:         tun.NATFiltering(options.UDPFiltering),
		UDPNATMax:            options.UDPNATMax,
		InterfaceFinder:      service.FromContext[adapter.NetworkManager](ctx).InterfaceFinder(),
		Name:                 options.Name,
		NamePrefix:           "ovpn",
		MTU:                  deviceMTU,
		PacketFrontHeadroom:  packetFrontHeadroom,
		PacketRearHeadroom:   packetRearHeadroom,
		Configuration: device.Configuration{
			MTU:     deviceMTU,
			Address: clientOptions.Tunnel.LocalAddress,
		},
	}
	clientOptions.IncomingPacketHeadroom = func() int {
		return clientEndpoint.device.FrontHeadroom()
	}
	client, err := ovpn.NewClient(clientOptions)
	if err != nil {
		return nil, err
	}
	clientEndpoint.client = client
	clientEndpoint.onDemandCtrl = endpoint.NewOnDemandController(endpoint.OnDemandOptions{
		Enabled:        options.OnDemand,
		ResumeOnPacket: true,
		Suspend: func() bool {
			if !clientEndpoint.staticKeyMode {
				clientEndpoint.invalidateLocalAddresses()
			}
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

func (c *ClientEndpoint) buildClientOptions(options option.OpenVPNClientEndpointOptions) (ovpn.ClientOptions, error) {
	mode := options.Mode
	if mode == "" {
		mode = ovpn.ModeTLS
	}
	switch mode {
	case ovpn.ModeTLS, ovpn.ModeStaticKey:
	default:
		return ovpn.ClientOptions{}, E.New("unsupported mode: ", mode, " (expected \"tls\" or \"static_key\")")
	}
	if options.Server != "" && len(options.Servers) > 0 {
		return ovpn.ClientOptions{}, E.New("`server` is conflict with `servers`")
	}
	if options.Server == "" && len(options.Servers) == 0 {
		return ovpn.ClientOptions{}, E.New("missing `server` or `servers`")
	}
	protocol, remotes := buildClientRemoteOptions(options)
	tunnelOptions, err := buildClientTunnelOptions(options, mode == ovpn.ModeStaticKey)
	if err != nil {
		return ovpn.ClientOptions{}, err
	}
	if mode == ovpn.ModeStaticKey {
		return c.buildStaticKeyClientOptions(options, protocol, remotes, tunnelOptions)
	}
	if options.TLS == nil {
		return ovpn.ClientOptions{}, E.New("missing `tls` options")
	}
	if len(options.StaticKey) > 0 || options.StaticKeyPath != "" {
		return ovpn.ClientOptions{}, E.New("`static_key` and `static_key_path` are only supported in `static_key` mode")
	}
	if options.KeyDirection != "" {
		return ovpn.ClientOptions{}, E.New("`key_direction` is only supported in `static_key` mode; use `tls.control_wrap.direction` for `tls_auth`")
	}
	if options.Cipher != "" {
		return ovpn.ClientOptions{}, E.New("`cipher` is only supported in `static_key` mode; use `data_ciphers` or `data_ciphers_fallback` in TLS mode")
	}
	certificateAuthority, err := materialSource("tls.certificate", options.TLS.Certificate, options.TLS.CertificatePath)
	if err != nil {
		return ovpn.ClientOptions{}, err
	}
	clientCertificate, err := materialSource("tls.client_certificate", options.TLS.ClientCertificate, options.TLS.ClientCertificatePath)
	if err != nil {
		return ovpn.ClientOptions{}, err
	}
	clientKey, err := materialSource("tls.client_key", options.TLS.ClientKey, options.TLS.ClientKeyPath)
	if err != nil {
		return ovpn.ClientOptions{}, err
	}
	keyDirection := -1
	var controlAuth ovpn.Material
	var controlCrypt ovpn.Material
	var controlCryptV2 ovpn.Material
	controlWrap := options.TLS.ControlWrap
	if controlWrap != nil && (controlWrap.Type != "" || len(controlWrap.Key) > 0 || controlWrap.KeyPath != "" || controlWrap.Direction != "") {
		controlKey, controlErr := requiredMaterialSource("tls.control_wrap.key", controlWrap.Key, controlWrap.KeyPath)
		if controlErr != nil {
			return ovpn.ClientOptions{}, controlErr
		}
		switch controlWrap.Type {
		case "tls_auth":
			keyDirection, err = keyDirectionValue(controlWrap.Direction)
			if err != nil {
				return ovpn.ClientOptions{}, err
			}
			controlAuth = controlKey
		case "tls_crypt":
			if controlWrap.Direction != "" {
				return ovpn.ClientOptions{}, E.New("`tls.control_wrap.direction` is only supported by `tls_auth`")
			}
			controlCrypt = controlKey
		case "tls_crypt_v2":
			if controlWrap.Direction != "" {
				return ovpn.ClientOptions{}, E.New("`tls.control_wrap.direction` is only supported by `tls_auth`")
			}
			controlCryptV2 = controlKey
		case "":
			return ovpn.ClientOptions{}, E.New("missing control wrap type")
		default:
			return ovpn.ClientOptions{}, E.New("unknown control wrap type: ", controlWrap.Type)
		}
	}
	pullFilters := common.Map(options.PullFilters, func(filterOptions option.OpenVPNPullFilterOptions) ovpn.PullFilter {
		return ovpn.PullFilter{
			Action: filterOptions.Action,
			Text:   filterOptions.Text,
		}
	})
	remoteCertificateTLS := options.TLS.RemoteCertificateTLS
	switch remoteCertificateTLS {
	case "", "server", "client", "none":
	default:
		return ovpn.ClientOptions{}, E.New("invalid `tls.remote_certificate_tls`: ", remoteCertificateTLS)
	}
	if options.TLS.RemoteCertificateEKU != "" && remoteCertificateTLS != "" {
		return ovpn.ClientOptions{}, E.New("`tls.remote_certificate_eku` is conflict with `tls.remote_certificate_tls`")
	}
	if remoteCertificateTLS == "" && options.TLS.RemoteCertificateEKU == "" {
		remoteCertificateTLS = "server"
	} else if remoteCertificateTLS == "none" {
		remoteCertificateTLS = ""
	}
	clientTLSOptions := ovpn.ClientTLSOptions{
		CertificateAuthority: certificateAuthority,
		Certificate:          clientCertificate,
		Key:                  clientKey,
		Auth:                 controlAuth,
		Crypt:                controlCrypt,
		CryptV2:              controlCryptV2,
		VerifyX509Type:       options.TLS.ServerNameType,
		PeerFingerprint:      options.TLS.PeerFingerprint,
		CRLVerify:            options.TLS.CRLPath,
		RemoteCertificateKU:  options.TLS.RemoteCertificateKU,
		RemoteCertificateEKU: options.TLS.RemoteCertificateEKU,
		RemoteCertificateTLS: remoteCertificateTLS,
		NSCertificateType:    options.TLS.NSCertificateType,
		VersionMin:           options.TLS.VersionMin,
		VersionMax:           options.TLS.VersionMax,
		CertificateProfile:   options.TLS.CertificateProfile,
		Cipher:               options.TLS.Cipher,
		Groups:               options.TLS.Groups,
	}
	if options.TLS.ServerName != "" {
		clientTLSOptions.VerifyX509Name = options.TLS.ServerName
		if options.TLS.ServerNameType == "" {
			clientTLSOptions.VerifyX509Type = "name"
		}
	}
	return ovpn.ClientOptions{
		Context: c.loopContext,
		Mode:    mode,
		Transport: ovpn.ClientTransportOptions{
			Remotes:                     remotes,
			RemoteRandom:                options.RemoteRandom,
			Protocol:                    protocol,
			ExplicitExitNotify:          options.ExplicitExitNotify,
			DialContextWithAddressIndex: c.transportDialContextWithAddressIndex,
		},
		DataChannel: buildClientDataChannelOptions(options),
		TLS:         clientTLSOptions,
		Authentication: ovpn.ClientAuthenticationOptions{
			Username:            options.Username,
			Password:            options.Password,
			AuthRetry:           options.AuthRetry,
			StaticChallenge:     options.StaticChallenge,
			StaticChallengeEcho: options.StaticChallengeEcho,
		},
		Pull: ovpn.ClientPullOptions{
			Enabled:     true,
			Filters:     pullFilters,
			RouteNoPull: options.RouteNoPull,
		},
		Tunnel:                tunnelOptions,
		Timing:                buildClientTimingOptions(options),
		KeyDirection:          keyDirection,
		OnTunnelConfiguration: c.handleTunnelConfiguration,
		Logger:                c.logger,
	}, nil
}

func (c *ClientEndpoint) buildStaticKeyClientOptions(options option.OpenVPNClientEndpointOptions, protocol string, remotes []ovpn.Remote, tunnelOptions ovpn.ClientTunnelOptions) (ovpn.ClientOptions, error) {
	if options.TLS != nil {
		return ovpn.ClientOptions{}, E.New("`tls` options are not supported in `static_key` mode")
	}
	if options.Username != "" || options.Password != "" || (options.AuthRetry != "" && options.AuthRetry != "none") || options.StaticChallenge != "" || options.StaticChallengeEcho {
		return ovpn.ClientOptions{}, E.New("username/password authentication is not supported in `static_key` mode")
	}
	if options.RouteNoPull || len(options.PullFilters) > 0 {
		return ovpn.ClientOptions{}, E.New("pull options are not supported in `static_key` mode")
	}
	if options.RenegotiateInterval != 0 || options.RenegotiateDisabled || options.RenegotiateBytes != 0 || options.RenegotiatePackets != 0 || options.TLSTimeout != 0 || options.HandshakeWindow != 0 {
		return ovpn.ClientOptions{}, E.New("TLS timing and renegotiation options are not supported in `static_key` mode")
	}
	if len(options.DataCiphers) > 0 || options.DataCiphersFallback != "" {
		return ovpn.ClientOptions{}, E.New("`data_ciphers` and `data_ciphers_fallback` are not supported in `static_key` mode; use `cipher`")
	}
	staticKey, err := requiredMaterialSource("static_key", options.StaticKey, options.StaticKeyPath)
	if err != nil {
		return ovpn.ClientOptions{}, err
	}
	keyDirection, err := keyDirectionValue(options.KeyDirection)
	if err != nil {
		return ovpn.ClientOptions{}, err
	}
	return ovpn.ClientOptions{
		Context: c.loopContext,
		Mode:    ovpn.ModeStaticKey,
		Transport: ovpn.ClientTransportOptions{
			Remotes:                     remotes,
			RemoteRandom:                options.RemoteRandom,
			Protocol:                    protocol,
			ExplicitExitNotify:          options.ExplicitExitNotify,
			DialContextWithAddressIndex: c.transportDialContextWithAddressIndex,
		},
		DataChannel:           buildClientDataChannelOptions(options),
		Tunnel:                tunnelOptions,
		Timing:                buildClientTimingOptions(options),
		StaticKey:             staticKey,
		KeyDirection:          keyDirection,
		OnTunnelConfiguration: c.handleTunnelConfiguration,
		Logger:                c.logger,
	}, nil
}

func buildClientRemoteOptions(options option.OpenVPNClientEndpointOptions) (string, []ovpn.Remote) {
	protocol := options.Network
	if protocol == "" {
		protocol = N.NetworkUDP
	}
	if options.Server != "" {
		return protocol, []ovpn.Remote{{
			Host:     options.Server,
			Port:     options.ServerPort,
			Protocol: protocol,
		}}
	}
	remotes := make([]ovpn.Remote, 0, len(options.Servers))
	for _, remoteOptions := range options.Servers {
		remoteProtocol := remoteOptions.Network
		if remoteProtocol == "" {
			remoteProtocol = protocol
		}
		remotes = append(remotes, ovpn.Remote{
			Host:     remoteOptions.Server,
			Port:     remoteOptions.ServerPort,
			Protocol: remoteProtocol,
		})
	}
	return protocol, remotes
}

func buildClientDataChannelOptions(options option.OpenVPNClientEndpointOptions) ovpn.ClientDataChannelOptions {
	return ovpn.ClientDataChannelOptions{
		MTU:              options.MTU,
		MSSFix:           options.MSSFix,
		MSSFixDisabled:   options.MSSFixDisabled,
		MSSFixMode:       options.MSSFixMode,
		Fragment:         options.Fragment,
		Cipher:           options.Cipher,
		Ciphers:          options.DataCiphers,
		FallbackCipher:   options.DataCiphersFallback,
		Auth:             options.Auth,
		Compression:      options.Compression,
		CompressionLZO:   options.CompressionLZO,
		AllowCompression: options.AllowCompression,
		ReplayWindow:     options.ReplayWindow,
		ReplayWindowTime: time.Duration(options.ReplayWindowTime),
	}
}

func buildClientTunnelOptions(options option.OpenVPNClientEndpointOptions, requirePeerAddress bool) (ovpn.ClientTunnelOptions, error) {
	vpnGateway := options.PeerAddress.Build(netip.Addr{})
	if vpnGateway.IsValid() && !vpnGateway.Is4() {
		return ovpn.ClientTunnelOptions{}, E.New("`peer_address` must be an IPv4 address")
	}
	vpnGatewayIPv6 := options.PeerAddressIPv6.Build(netip.Addr{})
	if vpnGatewayIPv6.IsValid() && !vpnGatewayIPv6.Is6() {
		return ovpn.ClientTunnelOptions{}, E.New("`peer_address_ipv6` must be an IPv6 address")
	}
	var hasIPv4 bool
	var hasIPv6 bool
	for addressIndex, address := range options.Address {
		if !address.IsValid() {
			return ovpn.ClientTunnelOptions{}, E.New("`address[", addressIndex, "]` is invalid")
		}
		if address.Addr().Is4() {
			hasIPv4 = true
		} else {
			hasIPv6 = true
		}
	}
	if requirePeerAddress {
		if len(options.Address) == 0 {
			return ovpn.ClientTunnelOptions{}, E.New("missing `address` in `static_key` mode")
		}
		if hasIPv4 && !vpnGateway.IsValid() {
			return ovpn.ClientTunnelOptions{}, E.New("missing `peer_address` for the IPv4 tunnel address in `static_key` mode")
		}
		if hasIPv6 && !vpnGatewayIPv6.IsValid() {
			return ovpn.ClientTunnelOptions{}, E.New("missing `peer_address_ipv6` for the IPv6 tunnel address in `static_key` mode")
		}
		if vpnGateway.IsValid() && !hasIPv4 {
			return ovpn.ClientTunnelOptions{}, E.New("`peer_address` requires an IPv4 tunnel `address` in `static_key` mode")
		}
		if vpnGatewayIPv6.IsValid() && !hasIPv6 {
			return ovpn.ClientTunnelOptions{}, E.New("`peer_address_ipv6` requires an IPv6 tunnel `address` in `static_key` mode")
		}
	}
	tunnelRoutes := common.Map(options.Routes, func(route netip.Prefix) ovpn.TunnelRoute {
		return ovpn.TunnelRoute{Prefix: route}
	})
	return ovpn.ClientTunnelOptions{
		DevType:              "tun",
		Topology:             options.Topology,
		RedirectGateway:      options.RedirectGateway,
		RedirectGatewayFlags: options.RedirectGatewayFlags,
		RedirectPrivate:      options.RedirectPrivate,
		BlockIPv6:            options.BlockIPv6,
		RouteMetric:          options.RouteMetric,
		RouteGateway:         options.RouteGateway.Build(netip.Addr{}),
		Routes:               tunnelRoutes,
		LocalAddress:         options.Address,
		VPNGateway:           vpnGateway,
		VPNGatewayIPv6:       vpnGatewayIPv6,
	}, nil
}

func buildClientTimingOptions(options option.OpenVPNClientEndpointOptions) ovpn.ClientTimingOptions {
	return ovpn.ClientTimingOptions{
		RenegotiationInterval: time.Duration(options.RenegotiateInterval),
		RenegotiationDisabled: options.RenegotiateDisabled,
		RenegotiationBytes:    options.RenegotiateBytes,
		RenegotiationPackets:  options.RenegotiatePackets,
		PingInterval:          time.Duration(options.PingInterval),
		PingRestart:           time.Duration(options.PingRestart),
		PingRestartDisabled:   options.PingRestartDisabled,
		TLSTimeout:            time.Duration(options.TLSTimeout),
		HandWindow:            time.Duration(options.HandshakeWindow),
	}
}

func (c *ClientEndpoint) transportDialContextWithAddressIndex(ctx context.Context, network string, address string, addressIndex int) (net.Conn, error) {
	if !c.staticKeyMode && !c.clientReady() {
		c.invalidateLocalAddresses()
	}
	underlayCtx := endpoint.ContextWithStartupOwner(ctx, c.startup.Node())
	destination := M.ParseSocksaddr(address)
	if destination.IsDomain() {
		destinationAddresses, lookupErr := c.dnsRouter.Lookup(underlayCtx, destination.Fqdn, c.queryOptions)
		if lookupErr != nil {
			if endpoint.IsStartupFastFailError(lookupErr) {
				c.setCycleError(lookupErr)
			}
			return nil, lookupErr
		}
		if addressIndex < 0 || addressIndex >= len(destinationAddresses) {
			return nil, ovpn.ErrRemoteAddressExhausted
		}
		destination = M.SocksaddrFrom(destinationAddresses[addressIndex], destination.Port)
	} else if addressIndex != 0 {
		return nil, ovpn.ErrRemoteAddressExhausted
	}
	connection, err := c.outboundDialer.DialContext(underlayCtx, network, destination)
	if err != nil {
		if endpoint.IsStartupFastFailError(err) {
			c.setCycleError(err)
		}
		return nil, err
	}
	c.setCycleError(nil)
	if N.NetworkName(network) == N.NetworkUDP {
		tuneOpenVPNUDPSocket(connection)
	}
	c.stateAccess.Lock()
	if ctx.Err() != nil {
		c.stateAccess.Unlock()
		_ = connection.Close()
		return nil, ctx.Err()
	}
	c.updateState(func(state *clientState) {
		state.tunnelConfigured = false
		state.tunnelInfo.Server = address
		state.tunnelInfo.Network = N.NetworkName(network)
	})
	c.stateAccess.Unlock()
	return connection, nil
}

func (c *ClientEndpoint) beginLocalAddressReconfigurationLocked(previousState *clientState, reason ovpn.TunnelConfigurationEventReason, addresses []netip.Prefix) (sameAddresses bool, generation uint64) {
	sameAddresses = previousState.localAddressesActive &&
		previousState.localAddressSnapshot.Generation != 0 &&
		reason != ovpn.TunnelConfigurationEventInitial &&
		slices.Equal(previousState.localAddresses, addresses)
	generation = previousState.localAddressSnapshot.Generation
	if !sameAddresses {
		generation = c.localAddressGen.Add(1)
	}
	return sameAddresses, generation
}

func (c *ClientEndpoint) handleTunnelConfiguration(event ovpn.TunnelConfigurationEvent) error {
	defer c.notifyStatusUpdated()
	c.stateAccess.Lock()
	if !c.clientReady() {
		c.stateAccess.Unlock()
		return nil
	}
	previousState := c.state.Load()
	configuration := configurationFromClientEvent(event, c.logger)
	sameAddresses, generation := c.beginLocalAddressReconfigurationLocked(previousState, event.Reason, configuration.Address)
	c.updateState(func(state *clientState) {
		state.tunnelConfigured = false
		if !sameAddresses {
			state.localAddressesActive = false
		}
		state.dnsConfigured = false
		state.dnsConfigErr = nil
	})
	deviceConfiguration := device.Configuration{
		MTU:       configuration.MTU,
		Address:   configuration.Address,
		BlockIPv6: configuration.BlockIPv6,
	}
	err := c.device.UpdateConfiguration(deviceConfiguration)
	if err != nil {
		c.updateState(func(state *clientState) {
			state.localAddressesActive = false
		})
		c.stateAccess.Unlock()
		return E.Cause(err, "update device configuration")
	}
	if !c.deviceStarted {
		err = c.device.Start()
		if err != nil {
			c.updateState(func(state *clientState) {
				state.localAddressesActive = false
			})
			c.stateAccess.Unlock()
			return E.Cause(err, "start device")
		}
		c.deviceStarted = true
	}
	routeSet, err := buildIPSet(configuration.Routes, configuration.ExcludedRoutes)
	if err != nil {
		c.updateState(func(state *clientState) {
			state.localAddressesActive = false
		})
		c.stateAccess.Unlock()
		return E.Cause(err, "build route set")
	}
	preferredDomains := slices.Clone(configuration.DNSRoutes)
	preferredDomains = append(preferredDomains, configuration.SearchDomains...)
	if len(configuration.DNSServers) > 0 {
		servers := slices.Clone(configuration.DNSServers)
		slices.SortFunc(servers, func(left ovpntransport.DNSServer, right ovpntransport.DNSServer) int {
			return left.Priority - right.Priority
		})
		preferredDomains = append(preferredDomains, servers[0].ResolveDomains...)
	}
	if !c.client.Ready() {
		c.stateAccess.Unlock()
		return nil
	}
	dnsTransport := c.dnsTransport
	c.updateState(func(state *clientState) {
		state.tunnelConfigured = true
		state.localAddressesActive = len(configuration.Address) > 0
		state.localAddresses = configuration.Address
		state.localAddressSnapshot = endpoint.BuildLocalAddressesWithGeneration(configuration.Address, c.system, generation)
		state.routeSet = routeSet
		state.blockIPv6 = configuration.BlockIPv6
		state.configuration = configuration
		state.preferredDomains = preferredDomains
		state.tunnelInfo.Cipher = event.Configuration.SelectedCipher
		state.tunnelInfo.IPv4 = event.Configuration.LocalIPv4
		state.tunnelInfo.IPv6 = event.Configuration.LocalIPv6
		state.tunnelInfo.DNS = event.Configuration.DNS
		state.tunnelInfo.MTU = configuration.MTU
		if event.Reason == ovpn.TunnelConfigurationEventInitial || state.tunnelInfo.ConnectedSince.IsZero() {
			state.tunnelInfo.ConnectedSince = time.Now()
		}
	})
	c.stateAccess.Unlock()
	var dnsErr error
	if dnsTransport != nil {
		dnsErr = dnsTransport.onReconfiguration(configuration)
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
	if c.ready() && c.client.Ready() {
		c.startup.MarkReady()
	}
	return nil
}

func (c *ClientEndpoint) updateState(update func(state *clientState)) {
	newState := *c.state.Load()
	update(&newState)
	c.state.Store(&newState)
}

func (c *ClientEndpoint) installDNSTransport(dnsTransport *DNSTransport) error {
	c.stateAccess.Lock()
	defer c.stateAccess.Unlock()
	if c.dnsTransport != nil && c.dnsTransport != dnsTransport && c.dnsTransport.Tag() != dnsTransport.Tag() {
		return E.New("only one DNS server is allowed for an endpoint")
	}
	err := dnsTransport.updateResolvers(c.state.Load().configuration)
	if err != nil {
		return err
	}
	c.dnsTransport = dnsTransport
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
			c.watchClient(scope.Context())
		})
		return nil
	})
}

func (c *ClientEndpoint) setCycleError(err error) {
	c.statusAccess.Lock()
	c.cycleError = err
	c.notifyStatusUpdatedLocked()
	c.statusAccess.Unlock()
}

var errOpenVPNLocalReady = errors.New("openvpn local ready")

func (c *ClientEndpoint) pendingAuthError(ctx context.Context) error {
	if c.client == nil {
		return nil
	}
	challenge := c.client.PendingChallenge()
	if challenge == nil {
		return nil
	}
	if !c.startup.InboundReady() || endpoint.IsStartupDialFromContext(ctx) {
		if challenge.Kind == ovpn.ChallengeMessage {
			return nil
		}
		return E.Extend(endpoint.ErrInteractiveAuthRequired, "openvpn endpoint[", c.Tag(), "] (", challenge.Kind, ")")
	}
	return endpoint.ErrLoginRequired
}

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
			if E.IsClosedOrCanceled(err) || ctx.Err() != nil {
				return
			}
			c.logger.Error(E.Cause(err, "client terminated"))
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

func (c *ClientEndpoint) InterfaceUpdated(ctx context.Context) {
	if !c.staticKeyMode {
		c.invalidateLocalAddresses()
	}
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

func (c *ClientEndpoint) onKeepIdlePolicyChanged(keep bool) {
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

func (c *ClientEndpoint) waitReadyMode(ctx context.Context, requireDNS bool) error {
	if err := c.ensureStarted(ctx); err != nil {
		return err
	}
	if authErr := c.pendingAuthError(ctx); authErr != nil {
		return authErr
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
	if c.client != nil {
		status := c.client.Status()
		if status.TerminalError != nil {
			return status.TerminalError
		}
		if status.Suspended && c.onDemand && c.isDevicePaused() {
			return endpoint.ErrSuspended
		}
	}
	if !c.onDemand && c.startup.EverReady() {
		// Evaluate all post-ready outcomes from a single state snapshot so a
		// concurrent initial DNS publication cannot slip between ready and fast-fail checks.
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
				return endpoint.ErrNotReady
			}
		} else {
			if state.started && state.tunnelConfigured && clientReady {
				return nil
			}
			return endpoint.ErrNotReady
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
			// Subscribe before reading state to avoid missing wakeups.
			clientUpdated := c.client.StatusUpdated()
			challengeUpdated := c.client.ChallengeUpdated()
			c.statusAccess.Lock()
			statusUpdated := c.statusUpdated
			cycleError := c.cycleError
			c.statusAccess.Unlock()
			if authErr := c.pendingAuthError(ctx); authErr != nil {
				cancelWait(authErr)
				return
			}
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
			// Wake WaitReady if both layers are already ready (covers static_key
			// sessions whose Start sets ready=true without rebroadcasting stateChanged).
			if c.readyCondition(requireDNS) && c.client.Ready() {
				cancelWait(errOpenVPNLocalReady)
				return
			}
			select {
			case <-stopWatch:
				return
			case <-waitCtx.Done():
				return
			case <-statusUpdated:
			case <-clientUpdated:
			case <-challengeUpdated:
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
		return endpoint.ErrNotReady
	}

	for {
		if !c.client.Ready() {
			if !c.onDemand && c.startup.EverReady() {
				return endpoint.ErrNotReady
			}
			err = c.client.WaitReady(waitCtx)
			if err != nil {
				cause := context.Cause(waitCtx)
				if errors.Is(cause, errOpenVPNLocalReady) {
					return recheckLocalReady(err)
				}
				if cause != nil && !errors.Is(cause, context.Canceled) {
					return cause
				}
				return err
			}
		}
		// Subscribe before reading state to avoid missing wakeups.
		clientUpdated := c.client.StatusUpdated()
		challengeUpdated := c.client.ChallengeUpdated()
		c.statusAccess.Lock()
		statusUpdated := c.statusUpdated
		cycleError := c.cycleError
		c.statusAccess.Unlock()
		if authErr := c.pendingAuthError(ctx); authErr != nil {
			return authErr
		}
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
			if errors.Is(cause, errOpenVPNLocalReady) {
				return recheckLocalReady(waitCtx.Err())
			}
			if cause != nil && !errors.Is(cause, context.Canceled) {
				return cause
			}
			return waitCtx.Err()
		case <-statusUpdated:
		case <-clientUpdated:
		case <-challengeUpdated:
		}
	}
}

func (c *ClientEndpoint) PreMatchFlow(network string, destination netip.Addr) adapter.PreMatchAction {
	if destination.IsValid() && (!c.ready() || (!c.staticKeyMode && !c.clientReady())) {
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
	if !state.started || !state.localAddressesActive {
		return adapter.EndpointLocalAddresses{}
	}
	if !c.staticKeyMode && !c.clientReady() {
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
	return c.judgeFlow(c.ctx, "", c.state.Load().localAddresses, network, source, destination, firstPacket)
}

func (c *ClientEndpoint) NewDNSPacket(payload []byte, source M.Socksaddr, destination M.Socksaddr, writer N.PacketWriter) {
	if !c.startup.InboundReady() {
		return
	}
	c.newDNSPacket(log.ContextWithNewID(c.ctx), "", payload, source, destination, writer)
}

func (c *ClientEndpoint) ready() bool {
	state := c.state.Load()
	return state.started && state.tunnelConfigured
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
	state := c.state.Load()
	if !state.started || !state.tunnelConfigured {
		return endpoint.ErrNotReady
	}
	if state.blockIPv6 {
		outboundPackets := packets[:0]
		for _, packet := range packets {
			if header.IPVersion(packet) != header.IPv6Version {
				outboundPackets = append(outboundPackets, packet)
			}
		}
		packets = outboundPackets
		if len(packets) == 0 {
			return nil
		}
	}
	err := c.client.WriteDataPackets(packets)
	if E.IsMulti(err, ovpn.ErrDataChannelNotReady) {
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
	state := c.state.Load()
	if !state.started || !state.tunnelConfigured {
		buf.ReleaseMulti(packetBuffers)
		return nil
	}
	if state.blockIPv6 {
		outboundBuffers := packetBuffers[:0]
		for _, packetBuffer := range packetBuffers {
			if header.IPVersion(packetBuffer.Bytes()) == header.IPv6Version {
				packetBuffer.Release()
				continue
			}
			outboundBuffers = append(outboundBuffers, packetBuffer)
		}
		packetBuffers = outboundBuffers
		if len(packetBuffers) == 0 {
			return nil
		}
	}
	err := c.client.WriteDataPacketBuffers(packetBuffers)
	if E.IsMulti(err, ovpn.ErrDataChannelNotReady) {
		return nil
	}
	return err
}

func (c *ClientEndpoint) NewConnectionEx(ctx context.Context, conn net.Conn, source M.Socksaddr, destination M.Socksaddr, onClose N.CloseHandlerFunc) {
	if !c.startup.InboundReady() {
		N.CloseOnHandshakeFailure(conn, onClose, E.New("OpenVPN inbound is not ready yet"))
		return
	}
	c.newConnection(ctx, "", c.state.Load().localAddresses, conn, source, destination, onClose)
}

func (c *ClientEndpoint) NewPacketConnectionEx(ctx context.Context, conn N.PacketConn, source M.Socksaddr, destination M.Socksaddr, onClose N.CloseHandlerFunc) {
	if !c.startup.InboundReady() {
		N.CloseOnHandshakeFailure(conn, onClose, E.New("OpenVPN inbound is not ready yet"))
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
	for _, preferredDomain := range state.preferredDomains {
		if openVPNDomainMatches(preferredDomain, domain) {
			return true
		}
	}
	return false
}

func (c *ClientEndpoint) PreferredAddress(metadata *adapter.InboundContext, address netip.Addr) bool {
	state := c.state.Load()
	if !state.started || !state.tunnelConfigured || state.routeSet == nil || !c.client.Ready() {
		return false
	}
	return state.routeSet.Contains(address)
}

func openVPNDomainMatches(suffix string, domain string) bool {
	normalizedSuffix := strings.ToLower(strings.TrimSpace(suffix))
	if normalizedSuffix == "." {
		return true
	}
	normalizedSuffix = strings.TrimSuffix(normalizedSuffix, ".")
	normalizedDomain := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(domain)), ".")
	if normalizedSuffix == "" {
		return false
	}
	return normalizedDomain == normalizedSuffix || strings.HasSuffix(normalizedDomain, "."+normalizedSuffix)
}
