package openconnect

import (
	"context"
	"crypto/tls"
	"errors"
	"net"
	"net/netip"
	"net/url"
	"slices"
	"strconv"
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
	openconnecttransport "github.com/sagernet/sing-box/transport/openconnect"
	"github.com/sagernet/sing-openconnect"
	"github.com/sagernet/sing-tun"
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
	_ adapter.OutboundWithPreferredRoutes = (*Endpoint)(nil)
	_ adapter.FlowOutboundDomainResolver  = (*Endpoint)(nil)
	_ adapter.InterfaceUpdateListener     = (*Endpoint)(nil)
	_ adapter.OnDemandEndpoint            = (*Endpoint)(nil)
	_ adapter.OnDemandActivityHolder      = (*Endpoint)(nil)
	_ adapter.LocalAddressEndpoint        = (*Endpoint)(nil)
	_ dialer.PacketDialerWithDestination  = (*Endpoint)(nil)
	_ tun.Port                            = (*Endpoint)(nil)
)

type Endpoint struct {
	endpointBase
	loopContext          context.Context
	cancelLoop           context.CancelFunc
	dnsRouter            adapter.DNSRouter
	outboundManager      adapter.OutboundManager
	detour               string
	clientOptions        openconnect.ClientOptions
	client               *openconnect.Client
	deviceOptions        *device.Options
	device               device.Device
	onDemand             bool
	onDemandCtrl         *endpoint.OnDemandController
	startup              *endpoint.StartupCoordinator
	startupGraph         *endpoint.StartupGraph
	server               string
	flavor               string
	stateAccess          sync.Mutex
	state                atomic.Pointer[clientState]
	localAddressGen      atomic.Uint64
	testClientReady      func() bool
	dnsTransportAccess   sync.Mutex
	dnsTransport         *DNSTransport
	deviceStarted        bool
	statusAccess         sync.Mutex
	statusUpdated        chan struct{}
	cycleError           error
	hotpCounter          atomic.Uint64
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
	preferredDomains     map[string]bool
	configuration        openconnecttransport.Configuration
	tunnelInfo           adapter.VPNTunnelInfo
}

func NewEndpoint(ctx context.Context, router adapter.Router, logger log.ContextLogger, tag string, options option.OpenConnectEndpointOptions) (adapter.Endpoint, error) {
	if err := options.TCPCongestionControl.Validate(); err != nil {
		return nil, err
	}
	innerDNSQueryOptions, err := dialer.NewInnerDNSQueryOptions(ctx, options.InnerDomainResolver)
	if err != nil {
		return nil, E.Cause(err, "inner domain resolver")
	}
	tcpKeepAliveEnabled := options.TCPKeepAliveEnabled || options.TCPKeepAlive != 0 || options.TCPKeepAliveInterval != 0
	if tcpKeepAliveEnabled && options.DisableTCPKeepAlive {
		return nil, E.New("tcp_keep_alive_enabled conflicts with disable_tcp_keep_alive")
	}
	if !tcpKeepAliveEnabled {
		options.DisableTCPKeepAlive = true
	} else if options.TCPKeepAlive == 0 && options.TCPKeepAliveInterval == 0 {
		options.TCPKeepAliveSystemDefaults = true
	}
	if options.CSD != nil && options.CSD.WrapperPath != "" {
		err := adapter.CheckSecurityFeature(ctx, "OpenConnect `csd.wrapper_path`")
		if err != nil {
			return nil, err
		}
	}
	if options.HIP != nil && options.HIP.WrapperPath != "" {
		err := adapter.CheckSecurityFeature(ctx, "OpenConnect `hip.wrapper_path`")
		if err != nil {
			return nil, err
		}
	}
	if options.TNCC != nil && options.TNCC.WrapperPath != "" {
		err := adapter.CheckSecurityFeature(ctx, "OpenConnect `tncc.wrapper_path`")
		if err != nil {
			return nil, err
		}
	}
	options.UDPBindPort = options.DTLSLocalPort
	loopContext, cancelLoop := context.WithCancel(ctx)
	openConnectEndpoint := &Endpoint{
		endpointBase: endpointBase{
			Adapter: endpoint.NewAdapterWithDialerOptions(C.TypeOpenConnect, tag, []string{N.NetworkTCP, N.NetworkUDP, N.NetworkICMP}, options.DialerOptions),
			router:  router,
			logger:  logger,
			system:  options.System,
			network: service.FromContext[adapter.NetworkManager](ctx),
		},
		loopContext:     loopContext,
		cancelLoop:      cancelLoop,
		dnsRouter:       service.FromContext[adapter.DNSRouter](ctx),
		outboundManager: service.FromContext[adapter.OutboundManager](ctx),
		detour:          options.Detour.Tag,
		onDemand:        options.OnDemand,
		startup:         endpoint.NewStartupCoordinator(tag),
		startupGraph:    endpoint.StartupGraphFromContext(ctx),
		statusUpdated:   make(chan struct{}),
	}
	openConnectEndpoint.innerDNSQueryOptions = innerDNSQueryOptions
	openConnectEndpoint.state.Store(new(clientState))
	success := false
	defer func() {
		if success {
			return
		}
		cancelLoop()
	}()
	server := options.Server
	if !strings.Contains(server, "://") {
		server = "https://" + server
	}
	serverURL, err := url.Parse(server)
	if err != nil {
		return nil, E.Cause(err, "parse server")
	}
	serverPort := serverURL.Port()
	if serverPort == "" {
		serverPort = "443"
	}
	openConnectEndpoint.server = net.JoinHostPort(serverURL.Hostname(), serverPort)
	openConnectEndpoint.flavor = options.Flavor
	if openConnectEndpoint.flavor == "" {
		openConnectEndpoint.flavor = openconnect.FlavorAnyConnect
	}
	serverAddress, serverAddressErr := netip.ParseAddr(serverURL.Hostname())
	remoteIsDomain := serverURL.Hostname() != "" && serverAddressErr != nil && !serverAddress.IsValid()
	outboundDialer, err := dialer.NewWithOptions(dialer.Options{
		Context:          ctx,
		Options:          options.DialerOptions,
		RemoteIsDomain:   remoteIsDomain,
		ResolverOnDetour: true,
		NewDialer:        true,
	})
	if err != nil {
		return nil, err
	}
	udpTimeout := C.UDPTimeout
	if options.UDPTimeout != 0 {
		udpTimeout = time.Duration(options.UDPTimeout)
	}
	networkManager := service.FromContext[adapter.NetworkManager](ctx)
	gso := options.System
	if options.GSO != nil {
		gso = *options.GSO
	}

	openConnectEndpoint.deviceOptions = &device.Options{
		TCPCongestionControl: string(options.TCPCongestionControl),
		Context:              ctx,
		Logger:               logger,
		System:               options.System,
		GSO:                  gso,
		Handler:              openConnectEndpoint,
		UDPTimeout:           udpTimeout,
		ICMPTimeout:          C.ICMPTimeout,
		UDPMapping:           tun.NATMapping(options.UDPMapping),
		UDPFiltering:         tun.NATFiltering(options.UDPFiltering),
		UDPNATMax:            options.UDPNATMax,
		InterfaceFinder:      networkManager.InterfaceFinder(),
		Name:                 options.Name,
		NamePrefix:           "oc",
		MTU:                  openconnecttransport.DefaultMTU,
		PacketFrontHeadroom:  openconnect.PacketHeadroom,
		PacketRearHeadroom:   openconnect.PacketRearHeadroom,
		Configuration: device.Configuration{
			MTU: openconnecttransport.DefaultMTU,
		},
	}
	clientOptions, err := openConnectEndpoint.buildClientOptions(options, outboundDialer)
	if err != nil {
		return nil, err
	}
	client, err := openconnect.NewClient(clientOptions)
	if err != nil {
		return nil, err
	}
	openConnectEndpoint.clientOptions = clientOptions
	openConnectEndpoint.client = client
	openConnectEndpoint.onDemandCtrl = endpoint.NewOnDemandController(endpoint.OnDemandOptions{
		Enabled:        options.OnDemand,
		ResumeOnPacket: true,
		Suspend: func() bool {
			openConnectEndpoint.invalidateLocalAddresses()
			openConnectEndpoint.client.Suspend()
			openConnectEndpoint.notifyStatusUpdated()
			return true
		},
		Resume: func() {
			openConnectEndpoint.client.Resume()
			openConnectEndpoint.notifyStatusUpdated()
		},
		OnPolicy: openConnectEndpoint.onKeepIdlePolicyChanged,
	})
	success = true
	return openConnectEndpoint, nil
}

func (e *Endpoint) buildClientOptions(options option.OpenConnectEndpointOptions, outboundDialer N.Dialer) (openconnect.ClientOptions, error) {
	var tlsConfig *tls.Config
	if options.TLS.Insecure {
		tlsConfig = &tls.Config{InsecureSkipVerify: true}
	}
	certificateAuthority, err := materialSource("tls.certificate_authority", options.TLS.CertificateAuthority, options.TLS.CertificateAuthorityPath)
	if err != nil {
		return openconnect.ClientOptions{}, err
	}
	clientCertificate, err := materialSource("tls.client_certificate", options.TLS.ClientCertificate, options.TLS.ClientCertificatePath)
	if err != nil {
		return openconnect.ClientOptions{}, err
	}
	clientKey, err := materialSource("tls.client_key", options.TLS.ClientKey, options.TLS.ClientKeyPath)
	if err != nil {
		return openconnect.ClientOptions{}, err
	}
	mcaCertificate, err := materialSource("tls.mca_certificate", options.TLS.MCACertificate, options.TLS.MCACertificatePath)
	if err != nil {
		return openconnect.ClientOptions{}, err
	}
	mcaKey, err := materialSource("tls.mca_key", options.TLS.MCAKey, options.TLS.MCAKeyPath)
	if err != nil {
		return openconnect.ClientOptions{}, err
	}
	var tokenOptions *openconnect.TokenOptions
	if options.Token != nil {
		tokenOptions = &openconnect.TokenOptions{
			Mode:       options.Token.Mode,
			Secret:     options.Token.Secret,
			SecretPath: options.Token.SecretPath,
			PIN:        options.Token.PIN,
			Password:   options.Token.Password,
			DeviceID:   options.Token.DeviceID,
			Counter:    options.Token.Counter,
		}
		if tokenOptions.Mode == openconnect.TokenModeHOTP {
			e.hotpCounter.Store(tokenOptions.Counter)
			tokenOptions.UpdateCounter = func(_ context.Context, counter uint64) error {
				e.hotpCounter.Store(counter)
				return nil
			}
		}
	}
	var csdOptions *openconnect.CSDOptions
	var mobileOptions *openconnect.MobileOptions
	if options.Mobile != nil {
		mobileOptions = &openconnect.MobileOptions{
			PlatformVersion: options.Mobile.PlatformVersion,
			DeviceType:      options.Mobile.DeviceType,
			DeviceUniqueID:  options.Mobile.DeviceUniqueID,
		}
	}
	if options.CSD != nil {
		csdOptions = &openconnect.CSDOptions{WrapperPath: options.CSD.WrapperPath}
	}
	var hipOptions *openconnect.HIPOptions
	if options.HIP != nil {
		hipOptions = &openconnect.HIPOptions{WrapperPath: options.HIP.WrapperPath}
	}
	var tnccOptions *openconnect.TNCCOptions
	if options.TNCC != nil {
		tnccCertificates := make([]openconnect.Material, 0, len(options.TNCC.Certificates))
		for i, certificateOptions := range options.TNCC.Certificates {
			certificate, certificateErr := materialSource("tncc.certificates["+strconv.Itoa(i)+"].certificate", certificateOptions.Certificate, certificateOptions.CertificatePath)
			if certificateErr != nil {
				return openconnect.ClientOptions{}, certificateErr
			}
			tnccCertificates = append(tnccCertificates, certificate)
		}
		tnccOptions = &openconnect.TNCCOptions{
			WrapperPath:                  options.TNCC.WrapperPath,
			DeviceID:                     options.TNCC.DeviceID,
			UserAgent:                    options.TNCC.UserAgent,
			MachineIdentificationEnabled: options.TNCC.MachineIdentificationEnabled,
			Certificates:                 tnccCertificates,
		}
	}
	var fortinetHostCheckOptions *openconnect.FortinetHostCheckOptions
	if options.FortinetHostCheck != nil {
		fortinetHostCheckOptions = &openconnect.FortinetHostCheckOptions{
			HostCheck:           options.FortinetHostCheck.HostCheck,
			CheckVirtualDesktop: options.FortinetHostCheck.CheckVirtualDesktop,
		}
	}
	formEntries := common.Map(options.FormEntries, func(entry option.OpenConnectFormEntryOptions) openconnect.FormEntry {
		return openconnect.FormEntry{
			FormID:        entry.FormID,
			SubmissionKey: entry.SubmissionKey,
			Name:          entry.Name,
			Value:         entry.Value,
			Promote:       entry.Promote,
		}
	})
	return openconnect.ClientOptions{
		Context:                        e.loopContext,
		Server:                         options.Server,
		Flavor:                         options.Flavor,
		Username:                       options.Username,
		Password:                       options.Password,
		AuthGroup:                      options.AuthGroup,
		Cookie:                         options.Cookie,
		Token:                          tokenOptions,
		ReportedOS:                     options.ReportedOS,
		UserAgent:                      options.UserAgent,
		Version:                        options.Version,
		LocalHostname:                  options.LocalHostname,
		Mobile:                         mobileOptions,
		CSD:                            csdOptions,
		HIP:                            hipOptions,
		TNCC:                           tnccOptions,
		FortinetHostCheck:              fortinetHostCheckOptions,
		NoUDP:                          options.NoUDP,
		DTLSLocalPort:                  options.DTLSLocalPort,
		CompressionDisabled:            options.CompressionDisabled,
		CompressionMode:                options.CompressionMode,
		IPv6Disabled:                   options.IPv6Disabled,
		HTTPKeepAliveDisabled:          options.HTTPKeepAliveDisabled,
		XMLPostDisabled:                options.XMLPostDisabled,
		ExternalAuthDisabled:           options.ExternalAuthDisabled,
		PasswordAuthenticationDisabled: options.PasswordAuthenticationDisabled,
		PFS:                            options.PFS,
		MTU:                            options.MTU,
		BaseMTU:                        options.BaseMTU,
		DPDInterval:                    time.Duration(options.DPDInterval),
		ReconnectTimeout:               time.Duration(options.ReconnectTimeout),
		TrojanInterval:                 time.Duration(options.TrojanInterval),
		QueueLength:                    options.QueueLength,
		AllowInsecureCrypto:            options.AllowInsecureCrypto,
		TLSConfig: openconnect.ClientTLSOptions{
			Config:               tlsConfig,
			ServerName:           options.TLS.ServerName,
			PeerFingerprints:     options.TLS.PeerFingerprint,
			SystemTrustDisabled:  options.TLS.SystemTrustDisabled,
			CertificateAuthority: certificateAuthority,
			Certificate:          clientCertificate,
			Key:                  clientKey,
			KeyPassword:          options.TLS.ClientKeyPassword,
			MCACertificate:       mcaCertificate,
			MCAKey:               mcaKey,
			MCAKeyPassword:       options.TLS.MCAKeyPassword,
		},
		FormEntries:           formEntries,
		Dialer:                &openConnectUnderlayDialer{Dialer: endpoint.WrapUnderlayDialer(outboundDialer, e.startup.Node()), endpoint: e},
		ProxiedDialer:         options.Detour.Tag != "",
		Logger:                e.logger,
		OnTunnelConfiguration: e.handleTunnelConfiguration,
	}, nil
}

func (e *Endpoint) beginLocalAddressReconfigurationLocked(previousState *clientState, reason openconnect.TunnelConfigurationEventReason, addresses []netip.Prefix) (sameAddresses bool, generation uint64) {
	sameAddresses = previousState.localAddressesActive &&
		previousState.localAddressSnapshot.Generation != 0 &&
		reason != openconnect.TunnelConfigurationEventInitial &&
		reason != openconnect.TunnelConfigurationEventReestablishment &&
		slices.Equal(previousState.localAddresses, addresses)
	generation = previousState.localAddressSnapshot.Generation
	if !sameAddresses {
		generation = e.localAddressGen.Add(1)
	}
	return sameAddresses, generation
}

func (e *Endpoint) handleTunnelConfiguration(event openconnect.TunnelConfigurationEvent) error {
	configuration := configurationFromClientEvent(event)
	defer e.notifyStatusUpdated()
	e.stateAccess.Lock()
	defer e.stateAccess.Unlock()
	previousState := e.state.Load()
	sameAddresses, generation := e.beginLocalAddressReconfigurationLocked(previousState, event.Reason, configuration.Addresses)
	e.updateState(func(state *clientState) {
		state.tunnelConfigured = false
		if !sameAddresses {
			state.localAddressesActive = false
		}
		state.dnsConfigured = false
		state.dnsConfigErr = nil
	})
	routeSet, err := buildIPSet(configuration.Routes, configuration.ExcludedRoutes)
	if err != nil {
		e.updateState(func(state *clientState) {
			state.localAddressesActive = false
		})
		return E.Cause(err, "build route set")
	}
	err = e.device.UpdateConfiguration(device.Configuration{
		MTU:     configuration.MTU,
		Address: configuration.Addresses,
	})
	if err != nil {
		e.updateState(func(state *clientState) {
			state.localAddressesActive = false
		})
		return E.Cause(err, "update device configuration")
	}
	if !e.deviceStarted {
		err = e.device.Start()
		if err != nil {
			e.updateState(func(state *clientState) {
				state.localAddressesActive = false
			})
			return E.Cause(err, "start device")
		}
		e.deviceStarted = true
	}
	preferredDomains := buildPreferredDomains(configuration)
	e.updateState(func(state *clientState) {
		connectedSince := state.tunnelInfo.ConnectedSince
		if event.Reason == openconnect.TunnelConfigurationEventInitial ||
			event.Reason == openconnect.TunnelConfigurationEventReestablishment ||
			connectedSince.IsZero() {
			connectedSince = time.Now()
		}
		state.tunnelConfigured = true
		state.localAddressesActive = len(configuration.Addresses) > 0
		state.localAddresses = configuration.Addresses
		state.localAddressSnapshot = endpoint.BuildLocalAddressesWithGeneration(configuration.Addresses, e.system, generation)
		state.routeSet = routeSet
		state.preferredDomains = preferredDomains
		state.configuration = configuration
		state.tunnelInfo = adapter.VPNTunnelInfo{
			Server:         e.server,
			Flavor:         e.flavor,
			Transport:      state.tunnelInfo.Transport,
			DNS:            configuration.DNS,
			MTU:            configuration.MTU,
			ConnectedSince: connectedSince,
		}
		state.tunnelInfo.SetAddresses(configuration.Addresses)
	})
	e.dnsTransportAccess.Lock()
	dnsTransport := e.dnsTransport
	e.dnsTransportAccess.Unlock()
	var dnsErr error
	if dnsTransport != nil {
		dnsErr = dnsTransport.updateConfiguration(configuration)
	}
	e.updateState(func(state *clientState) {
		if state.tunnelConfigured {
			state.dnsConfigured = dnsErr == nil
			if dnsErr == nil {
				state.dnsEverConfigured = true
			}
			state.dnsConfigErr = dnsErr
		}
	})
	if e.ready() && e.client.Ready() {
		e.startup.MarkReady()
	}
	return nil
}

func (e *Endpoint) updateState(update func(state *clientState)) {
	newState := *e.state.Load()
	update(&newState)
	e.state.Store(&newState)
}

func (e *Endpoint) Start(stage adapter.StartStage, scope *adapter.Scope) error {
	switch stage {
	case adapter.StartStateInitialize:
		if e.clientOptions.ProxiedDialer {
			detour, loaded := e.outboundManager.Outbound(e.detour)
			if loaded && detour.Type() == C.TypeDirect {
				e.clientOptions.ProxiedDialer = false
				client, err := openconnect.NewClient(e.clientOptions)
				if err != nil {
					return err
				}
				err = e.client.Close()
				if err != nil {
					return E.Cause(err, "close client")
				}
				e.client = client
			}
		}
		scope.Add(func() error {
			e.notifyStatusUpdated()
			return nil
		})
		scope.Add(func() error {
			e.cancelLoop()
			return nil
		})
		e.deviceOptions.MemoryPressure = oomkiller.MemoryPressure(e.loopContext)
		tunnelDevice, err := device.New(*e.deviceOptions)
		if err != nil {
			return err
		}
		scope.Add(tunnelDevice.Close)
		tunnelDevice.SetPacketWriter(e.writePacketBuffers)
		e.device = tunnelDevice
		e.deviceOptions = nil
		e.startup.Initialize(scope, e.logger, true, e.notifyStatusUpdated)
		scope.Add(e.onDemandCtrl.Close)
	case adapter.StartStatePostStart:
		if err := e.ensureStarted(scope.Context()); err != nil {
			return err
		}
		e.startup.EnableInbound()
	}
	return nil
}

func (e *Endpoint) ensureStarted(ctx context.Context) error {
	if err := endpoint.CheckDirectSelf(ctx, e.startup.Node()); err != nil {
		return err
	}
	return e.startup.EnsureStarted(ctx, e.startupGraph, func(scope *adapter.Scope) error {
		var loopGroup sync.WaitGroup
		scope.Add(func() error {
			loopGroup.Wait()
			return nil
		})
		if e.onDemand {
			e.client.Suspend()
		}
		err := e.client.Start()
		if err != nil {
			return err
		}
		scope.Add(e.client.Close)
		e.stateAccess.Lock()
		e.updateState(func(state *clientState) {
			state.started = true
		})
		e.stateAccess.Unlock()
		e.notifyStatusUpdated()
		scope.Add(func() error {
			e.stateAccess.Lock()
			e.updateState(func(state *clientState) {
				state.started = false
				state.localAddressesActive = false
			})
			e.stateAccess.Unlock()
			e.notifyStatusUpdated()
			return nil
		})
		loopGroup.Go(func() {
			e.readLoop(scope.Context())
		})
		loopGroup.Go(func() {
			e.watchClient(scope.Context())
		})
		loopGroup.Go(func() {
			e.watchActiveTransport(scope.Context())
		})
		return nil
	})
}

func (e *Endpoint) setCycleError(err error) {
	e.statusAccess.Lock()
	e.cycleError = err
	e.notifyStatusUpdatedLocked()
	e.statusAccess.Unlock()
}

func (e *Endpoint) pendingAuthError(ctx context.Context) error {
	if e.client == nil {
		return nil
	}
	challenge := e.client.PendingAuthChallenge()
	if challenge == nil {
		return nil
	}
	if !e.startup.InboundReady() || endpoint.IsStartupDialFromContext(ctx) {
		kind := "form"
		if challenge.Browser != nil {
			kind = "browser"
		}
		return E.Extend(endpoint.ErrInteractiveAuthRequired, "openconnect endpoint[", e.Tag(), "] (", kind, ")")
	}
	return endpoint.ErrLoginRequired
}

func (e *Endpoint) readyForDNS() bool {
	state := e.state.Load()
	return state.started && state.tunnelConfigured && state.dnsConfigured
}

func (e *Endpoint) readyCondition(requireDNS bool) bool {
	if requireDNS {
		return e.readyForDNS()
	}
	return e.ready()
}

type openConnectUnderlayDialer struct {
	N.Dialer
	endpoint *Endpoint
}

func (d *openConnectUnderlayDialer) DialContext(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, error) {
	if !d.endpoint.clientReady() {
		d.endpoint.invalidateLocalAddresses()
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

func (d *openConnectUnderlayDialer) ListenPacket(ctx context.Context, destination M.Socksaddr) (net.PacketConn, error) {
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

func (d *openConnectUnderlayDialer) Upstream() any {
	return d.Dialer
}

func (e *Endpoint) readLoop(ctx context.Context) {
	for {
		packetBuffers, err := e.client.ReadDataPackets(ctx)
		if err != nil {
			if E.IsClosedOrCanceled(err) || ctx.Err() != nil {
				return
			}
			e.logger.Error(E.Cause(err, "client terminated"))
			return
		}
		err = e.device.WriteInboundBuffers(packetBuffers)
		if err != nil {
			if E.IsCanceled(err) || ctx.Err() != nil {
				return
			}
			e.logger.Debug(E.Cause(err, "write packet to device"))
		}
	}
}

func (e *Endpoint) clientReady() bool {
	if e.testClientReady != nil {
		return e.testClientReady()
	}
	return e.client != nil && e.client.Ready()
}

func (e *Endpoint) invalidateLocalAddresses() {
	e.stateAccess.Lock()
	state := e.state.Load()
	if state.localAddressesActive || state.tunnelConfigured {
		e.localAddressGen.Add(1)
		e.updateState(func(state *clientState) {
			state.tunnelConfigured = false
			state.localAddressesActive = false
			state.dnsConfigured = false
			state.dnsConfigErr = nil
		})
	}
	e.stateAccess.Unlock()
}

func (e *Endpoint) InterfaceUpdated(ctx context.Context) {
	e.invalidateLocalAddresses()
	e.client.RestartSession()
}

func (e *Endpoint) OnDemand() bool {
	return e.onDemand
}

func (e *Endpoint) SetKeepIdleConnections(keep bool) {
	e.onDemandCtrl.SetKeepIdleConnections(keep)
}

func (e *Endpoint) AcquireOnDemandActivity(ctx context.Context) (func(), error) {
	return e.onDemandCtrl.Acquire(ctx)
}

func (e *Endpoint) HoldOnDemandActivity() func() {
	return e.onDemandCtrl.Hold()
}

func (e *Endpoint) onKeepIdlePolicyChanged(keep bool) {
	e.dnsTransportAccess.Lock()
	dnsTransport := e.dnsTransport
	e.dnsTransportAccess.Unlock()
	if dnsTransport != nil {
		dnsTransport.syncKeepIdleConnections()
	}
	e.notifyStatusUpdated()
}

func (e *Endpoint) isDevicePaused() bool {
	if e.loopContext == nil {
		return false
	}
	pauseManager := service.FromContext[pause.Manager](e.loopContext)
	return pauseManager != nil && pauseManager.IsDevicePaused()
}

func (e *Endpoint) waitReady(ctx context.Context) error {
	return e.waitReadyMode(ctx, false)
}

func (e *Endpoint) waitReadyForDNS(ctx context.Context) error {
	return e.waitReadyMode(ctx, true)
}

func (e *Endpoint) waitReadyMode(ctx context.Context, requireDNS bool) error {
	if err := e.ensureStarted(ctx); err != nil {
		return err
	}
	if authErr := e.pendingAuthError(ctx); authErr != nil {
		return authErr
	}
	if requireDNS {
		if dnsErr := e.state.Load().dnsConfigErr; dnsErr != nil {
			return dnsErr
		}
	}
	if e.readyCondition(requireDNS) && e.clientReady() {
		e.startup.MarkReady()
		return nil
	}
	if e.client != nil {
		status := e.client.Status()
		if status.TerminalError != nil {
			return status.TerminalError
		}
		if status.Suspended && e.onDemand && e.isDevicePaused() {
			return endpoint.ErrSuspended
		}
	}
	if !e.onDemand && e.startup.EverReady() {
		// Evaluate all post-ready outcomes from a single state snapshot so a
		// concurrent initial DNS publication cannot slip between ready and fast-fail checks.
		state := e.state.Load()
		clientReady := e.clientReady()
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
	startupDial := !e.startup.InboundReady() || endpoint.IsStartupDialFromContext(ctx)
	applicableCycleError := func(err error) error {
		if err == nil {
			return nil
		}
		if errors.Is(err, endpoint.ErrInteractiveAuthRequired) && !startupDial {
			return nil
		}
		return err
	}
	releaseWait, err := e.startupGraph.BeginWait(ctx, e.startup.Node())
	if err != nil {
		return err
	}
	defer releaseWait()
	if e.onDemand {
		if e.isDevicePaused() && e.client.Status().Suspended {
			return endpoint.ErrSuspended
		}
		e.client.Resume()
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
			clientUpdated := e.client.StatusUpdated()
			authChallengeUpdated := e.client.AuthChallengeUpdated()
			e.statusAccess.Lock()
			statusUpdated := e.statusUpdated
			cycleError := e.cycleError
			e.statusAccess.Unlock()
			if authErr := e.pendingAuthError(ctx); authErr != nil {
				cancelWait(authErr)
				return
			}
			status := e.client.Status()
			if status.TerminalError != nil {
				cancelWait(status.TerminalError)
				return
			}
			if status.Suspended && e.isDevicePaused() {
				cancelWait(endpoint.ErrSuspended)
				return
			}
			if requireDNS {
				if dnsErr := e.state.Load().dnsConfigErr; dnsErr != nil {
					cancelWait(dnsErr)
					return
				}
			}
			if cycleErr := applicableCycleError(cycleError); cycleErr != nil && !e.client.Ready() {
				cancelWait(cycleErr)
				return
			}
			select {
			case <-stopWatch:
				return
			case <-waitCtx.Done():
				return
			case <-statusUpdated:
			case <-clientUpdated:
			case <-authChallengeUpdated:
			}
		}
	})
	defer func() {
		close(stopWatch)
		watchGroup.Wait()
	}()

	for {
		if !e.client.Ready() {
			if !e.onDemand && e.startup.EverReady() {
				return endpoint.ErrNotReady
			}
			err = e.client.WaitReady(waitCtx)
			if err != nil {
				if cause := context.Cause(waitCtx); cause != nil && !errors.Is(cause, context.Canceled) {
					return cause
				}
				return err
			}
		}
		// Subscribe before reading state to avoid missing wakeups.
		clientUpdated := e.client.StatusUpdated()
		authChallengeUpdated := e.client.AuthChallengeUpdated()
		e.statusAccess.Lock()
		statusUpdated := e.statusUpdated
		cycleError := e.cycleError
		e.statusAccess.Unlock()
		if authErr := e.pendingAuthError(ctx); authErr != nil {
			return authErr
		}
		status := e.client.Status()
		if status.TerminalError != nil {
			return status.TerminalError
		}
		if status.Suspended && e.isDevicePaused() {
			return endpoint.ErrSuspended
		}
		if requireDNS {
			if dnsErr := e.state.Load().dnsConfigErr; dnsErr != nil {
				return dnsErr
			}
		}
		if cycleErr := applicableCycleError(cycleError); cycleErr != nil && !e.client.Ready() {
			return cycleErr
		}
		if e.readyCondition(requireDNS) {
			if e.client.Ready() {
				e.startup.MarkReady()
				return nil
			}
			continue
		}
		select {
		case <-waitCtx.Done():
			if cause := context.Cause(waitCtx); cause != nil && !errors.Is(cause, context.Canceled) {
				return cause
			}
			return waitCtx.Err()
		case <-statusUpdated:
		case <-clientUpdated:
		case <-authChallengeUpdated:
		}
	}
}

func (e *Endpoint) PreMatchFlow(network string, destination netip.Addr) adapter.PreMatchAction {
	if destination.IsValid() && (!e.ready() || !e.clientReady()) {
		if e.LocalAddresses().Contains(destination) {
			return adapter.PreMatchLocal
		}
		if network == N.NetworkICMP {
			if e.onDemand && e.onDemandCtrl != nil && !e.clientReady() && !e.isDevicePaused() {
				e.onDemandCtrl.TouchPacket(true)
			}
			return adapter.PreMatchDrop
		}
		return adapter.PreMatchContinue
	}
	return adapter.PreMatchFlow
}

func (e *Endpoint) LocalAddresses() adapter.EndpointLocalAddresses {
	state := e.state.Load()
	if !state.started || !state.localAddressesActive {
		return adapter.EndpointLocalAddresses{}
	}
	if !e.clientReady() {
		return adapter.EndpointLocalAddresses{}
	}
	return state.localAddressSnapshot
}

func (e *Endpoint) FlowDomainResolveOptions() adapter.DNSQueryOptions {
	return e.innerDNSQueryOptions
}

func (e *Endpoint) PortAddresses() (netip.Addr, netip.Addr) {
	if !e.ready() {
		return netip.Addr{}, netip.Addr{}
	}
	return e.device.PortAddresses()
}

func (e *Endpoint) PortMTU() uint32 {
	return e.device.PortMTU()
}

func (e *Endpoint) UpstreamPort() any {
	return e.device
}

func (e *Endpoint) AttachReturn(returnPath tun.Return) error {
	return e.device.AttachReturn(returnPath)
}

func (e *Endpoint) DetachReturn(returnPath tun.Return) error {
	return e.device.DetachReturn(returnPath)
}

func (e *Endpoint) JudgeFlow(network uint8, source netip.AddrPort, destination netip.AddrPort, firstPacket []byte) tun.FlowVerdict {
	if !e.startup.InboundReady() {
		return tun.FlowVerdict{Action: tun.ActionAccept}
	}
	return e.judgeFlow(e.loopContext, e, e.state.Load().localAddresses, network, source, destination, firstPacket)
}

func (e *Endpoint) NewDNSPacket(payload []byte, source M.Socksaddr, destination M.Socksaddr, writer N.PacketWriter) {
	if !e.startup.InboundReady() {
		return
	}
	e.newDNSPacket(log.ContextWithNewID(e.loopContext), e, payload, source, destination, writer)
}

func (e *Endpoint) ready() bool {
	state := e.state.Load()
	return state.started && state.tunnelConfigured
}

func (e *Endpoint) WritePackets(packets [][]byte) error {
	if e.onDemand {
		if e.isDevicePaused() && e.client.Status().Suspended {
			return endpoint.ErrSuspended
		}
		if !e.isDevicePaused() {
			e.onDemandCtrl.TouchPacket(!e.client.Ready())
		}
	}
	if !e.ready() {
		return endpoint.ErrNotReady
	}
	err := e.client.WriteDataPackets(packets)
	if E.IsMulti(err, openconnect.ErrDataChannelNotReady) {
		return endpoint.ErrNotReady
	}
	return err
}

func (e *Endpoint) writePacketBuffers(packetBuffers []*buf.Buffer) error {
	if e.onDemand && !e.isDevicePaused() {
		ready := e.client.Ready()
		if e.system || !ready {
			e.onDemandCtrl.TouchPacket(!ready)
		}
	}
	if !e.ready() {
		buf.ReleaseMulti(packetBuffers)
		return nil
	}
	err := e.client.WriteDataPacketBuffers(packetBuffers)
	if E.IsMulti(err, openconnect.ErrDataChannelNotReady) {
		return nil
	}
	return err
}

func (e *Endpoint) NewConnectionEx(ctx context.Context, conn net.Conn, source M.Socksaddr, destination M.Socksaddr, onClose N.CloseHandlerFunc) {
	if !e.startup.InboundReady() {
		N.CloseOnHandshakeFailure(conn, onClose, E.New("OpenConnect inbound is not ready yet"))
		return
	}
	e.newConnection(ctx, e, e.state.Load().localAddresses, conn, source, destination, onClose)
}

func (e *Endpoint) NewPacketConnectionEx(ctx context.Context, conn N.PacketConn, source M.Socksaddr, destination M.Socksaddr, onClose N.CloseHandlerFunc) {
	if !e.startup.InboundReady() {
		N.CloseOnHandshakeFailure(conn, onClose, E.New("OpenConnect inbound is not ready yet"))
		return
	}
	e.newPacketConnection(ctx, e, e.state.Load().localAddresses, conn, source, destination, onClose)
}

func (e *Endpoint) DialContext(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, error) {
	switch network {
	case N.NetworkTCP:
		e.logger.InfoContext(ctx, "outbound connection to ", destination)
	case N.NetworkUDP:
		e.logger.InfoContext(ctx, "outbound packet connection to ", destination)
	}
	if err := endpoint.CheckDirectSelf(ctx, e.startup.Node()); err != nil {
		return nil, err
	}
	if conn, handled, err := endpoint.TryLocalDial(ctx, e.loopContext, e, network, destination); handled {
		return conn, err
	}
	release, err := e.onDemandCtrl.Acquire(ctx)
	if err != nil {
		return nil, err
	}
	conn, isLocal, err := e.dialContext(ctx, network, destination)
	if err != nil {
		release()
		return nil, err
	}
	if isLocal {
		release()
		return conn, nil
	}
	return e.onDemandCtrl.WrapConn(conn, release), nil
}

func (e *Endpoint) dialContext(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, bool, error) {
	readyErr := e.waitReady(ctx)
	if readyErr != nil {
		return nil, false, readyErr
	}
	localDialer := endpoint.NewLocalAwareDialer(e.loopContext, e, e.device)
	if destination.IsDomain() {
		destinationAddresses, err := e.dnsRouter.Lookup(ctx, destination.Fqdn, e.innerDNSQueryOptions)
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

func (e *Endpoint) ListenPacketWithDestination(ctx context.Context, destination M.Socksaddr) (net.PacketConn, netip.Addr, error) {
	e.logger.InfoContext(ctx, "outbound packet connection to ", destination)
	if err := endpoint.CheckDirectSelf(ctx, e.startup.Node()); err != nil {
		return nil, netip.Addr{}, err
	}
	if packetConn, destinationAddress, handled, err := endpoint.TryLocalListenPacket(ctx, e.loopContext, e, destination); handled {
		return packetConn, destinationAddress, err
	}
	release, err := e.onDemandCtrl.Acquire(ctx)
	if err != nil {
		return nil, netip.Addr{}, err
	}
	packetConn, destinationAddress, isLocal, err := e.listenPacketWithDestination(ctx, destination)
	if err != nil {
		release()
		return nil, netip.Addr{}, err
	}
	if isLocal {
		release()
		return packetConn, destinationAddress, nil
	}
	return e.onDemandCtrl.WrapPacketConn(packetConn, release), destinationAddress, nil
}

func (e *Endpoint) listenPacketWithDestination(ctx context.Context, destination M.Socksaddr) (net.PacketConn, netip.Addr, bool, error) {
	readyErr := e.waitReady(ctx)
	if readyErr != nil {
		return nil, netip.Addr{}, false, readyErr
	}
	localDialer := endpoint.NewLocalAwareDialer(e.loopContext, e, e.device)
	if destination.IsDomain() {
		destinationAddresses, err := e.dnsRouter.Lookup(ctx, destination.Fqdn, e.innerDNSQueryOptions)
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
		return endpoint.WrapRemotePacketConn(e.logger, e, packetConn), destinationAddress, false, nil
	}
	packetConn, err := localDialer.ListenPacket(ctx, destination)
	if err != nil {
		return nil, netip.Addr{}, false, err
	}
	if localDialer.UsedLocal() {
		return packetConn, destination.Addr.Unmap(), true, nil
	}
	if destination.IsIP() {
		return endpoint.WrapRemotePacketConn(e.logger, e, packetConn), destination.Addr, false, nil
	}
	return endpoint.WrapRemotePacketConn(e.logger, e, packetConn), netip.Addr{}, false, nil
}

func (e *Endpoint) ListenPacket(ctx context.Context, destination M.Socksaddr) (net.PacketConn, error) {
	packetConn, destinationAddress, err := e.ListenPacketWithDestination(ctx, destination)
	if err != nil {
		return nil, err
	}
	if destinationAddress.IsValid() && destination != M.SocksaddrFrom(destinationAddress, destination.Port) {
		return bufio.NewNATPacketConn(bufio.NewPacketConn(packetConn), M.SocksaddrFrom(destinationAddress, destination.Port), destination), nil
	}
	return packetConn, nil
}

func (e *Endpoint) PreferredDomain(metadata *adapter.InboundContext, domain string) bool {
	state := e.state.Load()
	if !state.started || !state.tunnelConfigured || !e.client.Ready() {
		return false
	}
	canonicalDomain := canonicalOpenConnectDomain(domain)
	return openConnectDomainMatchesAny(canonicalDomain, state.preferredDomains)
}

func (e *Endpoint) PreferredAddress(metadata *adapter.InboundContext, address netip.Addr) bool {
	state := e.state.Load()
	if !state.started || !state.tunnelConfigured || state.routeSet == nil || !e.client.Ready() {
		return false
	}
	return state.routeSet.Contains(address)
}
