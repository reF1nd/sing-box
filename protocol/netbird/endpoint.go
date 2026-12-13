//go:build with_netbird

package netbird

import (
	"cmp"
	"context"
	"encoding/base64"
	"errors"
	"net"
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
	"github.com/sagernet/sing-box/service/oomkiller"
	"github.com/sagernet/sing-box/transport/device"
	"github.com/sagernet/sing-netbird"
	"github.com/sagernet/sing-netbird/control"
	"github.com/sagernet/sing-netbird/key"
	"github.com/sagernet/sing-tun"
	"github.com/sagernet/sing-tun/gtcpip/header"
	"github.com/sagernet/sing/common"
	"github.com/sagernet/sing/common/buf"
	"github.com/sagernet/sing/common/bufio"
	singControl "github.com/sagernet/sing/common/control"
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
	_ adapter.OutboundWithPreferredRoutes         = (*Endpoint)(nil)
	_ adapter.OutboundWithPreferredDomainStrategy = (*Endpoint)(nil)
	_ adapter.InterfaceUpdateListener             = (*Endpoint)(nil)
	_ adapter.Referrer                            = (*Endpoint)(nil)
	_ adapter.OutboundWithMultiplex               = (*Endpoint)(nil)
	_ adapter.OnDemandEndpoint                    = (*Endpoint)(nil)
	_ adapter.OnDemandActivityHolder              = (*Endpoint)(nil)
	_ adapter.LocalAddressEndpoint                = (*Endpoint)(nil)
	_ adapter.LocalAddressTargetFilter            = (*Endpoint)(nil)
	_ adapter.FlowOutboundDomainLookup            = (*Endpoint)(nil)
	_ dialer.PacketDialerWithDestination          = (*Endpoint)(nil)
	_ tun.Port                                    = (*Endpoint)(nil)
)

func RegisterEndpoint(registry *endpoint.Registry) {
	endpoint.Register[option.NetBirdEndpointOptions](registry, C.TypeNetBird, NewEndpoint)
}

type Endpoint struct {
	endpoint.Adapter
	ctx                  context.Context
	router               adapter.Router
	logger               logger.ContextLogger
	dnsRouter            adapter.DNSRouter
	network              adapter.NetworkManager
	controlDetour        string
	domainResolver       *option.DomainResolveOptions
	innerDomainResolver  *option.DomainResolveOptions
	innerDNSQueryOptions adapter.DNSQueryOptions
	controlDialer        N.Dialer
	relayDialer          *option.DialerOptions
	wireGuardDialer      *option.DialerOptions
	stateDirectory       string
	systemInterface      bool
	onDemand             bool
	onDemandCtrl         *endpoint.OnDemandController
	exitNode             string
	client               *netbird.Client
	deviceOptions        device.Options
	device               device.Device
	started              atomic.Bool
	startup              *endpoint.StartupCoordinator
	startupGraph         *endpoint.StartupGraph
	testStartClient      func(*adapter.Scope) error
	testSetSuspended     func(bool)
	testSnapshot         func() *netbird.Snapshot
	testIsDNSForwarder   func(netip.AddrPort) bool
	testPrepareDial      func(context.Context) error
	testLookup           func(context.Context, string) ([]netip.Addr, error)
	localAddrAccess      sync.Mutex
	localAddrGen         uint64
	localAddrVersion     atomic.Uint64
	appliedLocalAddrs    []netip.Addr
	localAddrOnline      bool
	readyAccess          sync.Mutex
	readyUpdated         chan struct{}
	cycleError           error
}

func NewEndpoint(ctx context.Context, router adapter.Router, logger log.ContextLogger, tag string, options option.NetBirdEndpointOptions) (adapter.Endpoint, error) {
	if err := options.TCPCongestionControl.Validate(); err != nil {
		return nil, err
	}
	stateDirectory := filemanager.BasePath(ctx, os.ExpandEnv(cmp.Or(options.StateDirectory, "netbird")))
	stateDirectory, _ = filepath.Abs(stateDirectory)
	for _, it := range service.FromContext[adapter.OutboundManager](ctx).Outbounds() {
		if other, isNetBird := it.(*Endpoint); isNetBird && endpoint.SameStateDirectory(ctx, stateDirectory, other.stateDirectory) {
			return nil, E.New("NetBird `state_directory` is already used by endpoint[", other.Tag(), "]: ", stateDirectory)
		}
	}
	platformInterface := service.FromContext[adapter.PlatformInterface](ctx)
	hostname := options.Hostname
	if hostname == "" && platformInterface != nil {
		hostname = platformInterface.DeviceHostname()
	}

	if options.WireGuardDialer != nil && options.WireGuardDialer.Detour.Tag != "" && options.ListenPort != 0 {
		return nil, E.New("`wireguard_dialer.detour` conflicts with `listen_port`")
	}
	for _, dialOptions := range []*option.DialerOptions{options.RelayDialer, options.WireGuardDialer} {
		if dialOptions != nil {
			err := adapter.BindOutboundReference(ctx, dialOptions.Detour, nil)
			if err != nil {
				return nil, err
			}
		}
	}

	var preSharedKey []byte
	if options.PreSharedKey != "" {
		var err error
		preSharedKey, err = base64.StdEncoding.DecodeString(options.PreSharedKey)
		if err != nil {
			return nil, E.Cause(err, "decode pre_shared_key")
		}
		if len(preSharedKey) != key.Size {
			return nil, E.New("invalid pre_shared_key length: expected ", key.Size, " bytes, got ", len(preSharedKey))
		}
	}

	var pqMode control.PQMode
	switch options.PostQuantum {
	case "":
		pqMode = control.PQModeOff
	case "preferred":
		pqMode = control.PQModePermissive
	case "required":
		pqMode = control.PQModeStrict
	default:
		return nil, E.New("unknown post_quantum: ", options.PostQuantum)
	}

	if options.MTU > netbird.MaxMTU {
		return nil, E.New("invalid mtu: ", options.MTU)
	}
	mtu := cmp.Or(options.MTU, uint32(netbird.DefaultMTU))
	managementURL := cmp.Or(options.ManagementURL, netbird.DefaultManagementURL)
	if _, err := url.Parse(managementURL); err != nil {
		return nil, E.Cause(err, "parse management_url")
	}
	managementURL = netbird.NormalizeManagementURL(managementURL)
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

	deviceLogin := netbird.DeviceLoginOnDemand
	if platformInterface == nil {
		deviceLogin = netbird.DeviceLoginFallback
	}

	client := netbird.NewClient(netbird.Options{
		Hostname:        hostname,
		AppName:         "sing-box",
		AppVersion:      C.Version,
		SystemInterface: options.System,
		StateDirectory:  stateDirectory,
		ManagementURL:   managementURL,
		SetupKey:        options.SetupKey,
		DeviceLogin:     deviceLogin,
		PreSharedKey:    preSharedKey,
		PQMode:          pqMode,
		ExitNode:        options.ExitNode,
		ListenPort:      options.ListenPort,
		MTU:             uint16(mtu),
		DNSLabels:       options.ExtraDNSLabels,
	})

	var dependencies []string
	if options.Detour.Tag != "" {
		dependencies = append(dependencies, options.Detour.Tag)
	}
	for _, dialOptions := range []*option.DialerOptions{options.RelayDialer, options.WireGuardDialer} {
		if dialOptions != nil && dialOptions.Detour.Tag != "" {
			dependencies = append(dependencies, dialOptions.Detour.Tag)
		}
	}
	innerDNSQueryOptions, err := dialer.NewInnerDNSQueryOptions(ctx, options.InnerDomainResolver)
	if err != nil {
		return nil, E.Cause(err, "inner domain resolver")
	}
	networkManager := service.FromContext[adapter.NetworkManager](ctx)
	netbirdEndpoint := &Endpoint{
		Adapter:              endpoint.NewAdapter(C.TypeNetBird, tag, []string{N.NetworkTCP, N.NetworkUDP, N.NetworkICMP}, common.Uniq(dependencies)),
		ctx:                  ctx,
		router:               router,
		logger:               logger,
		dnsRouter:            service.FromContext[adapter.DNSRouter](ctx),
		network:              networkManager,
		controlDetour:        options.Detour.Tag,
		domainResolver:       options.DomainResolver,
		innerDomainResolver:  options.InnerDomainResolver,
		innerDNSQueryOptions: innerDNSQueryOptions,
		controlDialer:        controlDialer,
		relayDialer:          options.RelayDialer,
		wireGuardDialer:      options.WireGuardDialer,
		stateDirectory:       stateDirectory,
		systemInterface:      options.System,
		onDemand:             options.OnDemand,
		exitNode:             options.ExitNode,
		client:               client,
		startup:              endpoint.NewStartupCoordinator(tag),
		startupGraph:         endpoint.StartupGraphFromContext(ctx),
		readyUpdated:         make(chan struct{}),
	}
	netbirdEndpoint.onDemandCtrl = endpoint.NewOnDemandController(endpoint.OnDemandOptions{
		Enabled:        options.OnDemand,
		ResumeOnPacket: true,
		Suspend:        netbirdEndpoint.suspendPhysical,
		Resume:         netbirdEndpoint.resumePhysical,
	})
	netbirdEndpoint.deviceOptions = newDeviceOptions(ctx, logger, netbirdEndpoint, client, networkManager, options, mtu)
	return netbirdEndpoint, nil
}

func newDeviceOptions(
	ctx context.Context,
	logger log.ContextLogger,
	handler *Endpoint,
	client *netbird.Client,
	networkManager adapter.NetworkManager,
	options option.NetBirdEndpointOptions,
	mtu uint32,
) device.Options {
	gso := options.System
	if options.GSO != nil {
		gso = *options.GSO
	}
	var interfaceFinder singControl.InterfaceFinder
	if networkManager != nil {
		interfaceFinder = networkManager.InterfaceFinder()
	}
	var routeByDestination func(netip.Addr) *tun.OutboundQueue
	if client != nil {
		routeByDestination = client.OutboundQueue
	}
	var stackFlow func(uint8, netip.AddrPort, netip.AddrPort) bool
	if handler != nil {
		stackFlow = handler.isStackFlow
	}
	return device.Options{
		TCPCongestionControl: string(options.TCPCongestionControl),
		Context:              ctx,
		Logger:              logger,
		System:              options.System,
		GSO:                 gso,
		Handler:             handler,
		UDPTimeout:          cmp.Or(time.Duration(options.UDPTimeout), C.UDPTimeout),
		ICMPTimeout:         C.ICMPTimeout,
		UDPMapping:          tun.NATMapping(options.UDPMapping),
		UDPFiltering:        tun.NATFiltering(options.UDPFiltering),
		UDPNATMax:           options.UDPNATMax,
		InterfaceFinder:     interfaceFinder,
		Name:                options.Name,
		NamePrefix:          "netbird",
		MTU:                 mtu,
		PacketFrontHeadroom: netbird.PacketFrontHeadroom,
		PacketRearHeadroom:  netbird.PacketRearHeadroom,
		RouteByDestination:  routeByDestination,
		StackFlow:           stackFlow,
		InterfaceRoute:      true,
		Configuration:       device.Configuration{MTU: mtu},
	}
}

func (e *Endpoint) References() ([]string, []string) {
	var outbounds []string
	var dnsServers []string
	if e.controlDetour != "" {
		outbounds = append(outbounds, e.controlDetour)
	}
	if e.domainResolver != nil && e.domainResolver.Server != "" {
		dnsServers = append(dnsServers, e.domainResolver.Server)
	}
	if e.innerDomainResolver != nil && e.innerDomainResolver.Server != "" {
		dnsServers = append(dnsServers, e.innerDomainResolver.Server)
	}
	for _, options := range []*option.DialerOptions{e.relayDialer, e.wireGuardDialer} {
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

func (e *Endpoint) Start(stage adapter.StartStage, scope *adapter.Scope) error {
	switch stage {
	case adapter.StartStateInitialize:
		err := filemanager.MkdirAll(e.ctx, e.stateDirectory, 0o700)
		if err != nil {
			return E.Cause(err, "create state directory")
		}
		deviceOptions := e.deviceOptions
		deviceOptions.MemoryPressure = oomkiller.MemoryPressure(e.ctx)
		tunnelDevice, err := device.New(deviceOptions)
		if err != nil {
			return E.Cause(err, "create tunnel device")
		}
		scope.Add(tunnelDevice.Close)
		scope.Add(e.onDemandCtrl.Close)
		tunnelDevice.SetPacketWriter(func(packetBuffers []*buf.Buffer) error {
			if e.onDemand && e.isDevicePaused() && e.isSuspended() {
				buf.ReleaseMulti(packetBuffers)
				return nil
			}
			e.onOutboundPacket()
			e.client.WriteBuffers(packetBuffers)
			return nil
		})
		e.device = tunnelDevice
		e.startup.Initialize(scope, e.logger, false, func() {
			e.readyAccess.Lock()
			e.started.Store(false)
			e.notifyReadyUpdatedLocked()
			e.readyAccess.Unlock()
			e.invalidateLocalAddresses()
		})
	case adapter.StartStateStart:
		e.startup.MarkPrepared()
	case adapter.StartStatePostStart:
		if err := e.ensureStarted(scope.Context()); err != nil {
			return err
		}
		e.startup.EnableInbound()
	}
	return nil
}

func (e *Endpoint) isStarted() bool {
	return e.started.Load() && (e.startup == nil || !e.startup.Closed())
}

func (e *Endpoint) isInboundReady() bool {
	return e.startup == nil || e.startup.InboundReady()
}

func (e *Endpoint) CheckDirectSelf(ctx context.Context) error {
	if e.startup == nil {
		return nil
	}
	return endpoint.CheckDirectSelf(ctx, e.startup.Node())
}

func (e *Endpoint) ensureStarted(ctx context.Context) error {
	if e.startup == nil {
		if !e.started.Load() {
			return netbird.ErrNotReady
		}
		return nil
	}
	if err := e.CheckDirectSelf(ctx); err != nil {
		return err
	}
	return e.startup.EnsureStarted(ctx, e.startupGraph, func(scope *adapter.Scope) error {
		startFn := e.start
		if e.testStartClient != nil {
			startFn = e.testStartClient
		}
		return startFn(scope)
	})
}

func (e *Endpoint) start(scope *adapter.Scope) error {
	err := endpoint.LockStateDirectory(e.ctx, scope, "NetBird", e.stateDirectory, "netbird.state.lock")
	if err != nil {
		return err
	}
	err = e.device.Start()
	if err != nil {
		return err
	}
	environment, err := e.newEnvironment()
	if err != nil {
		return err
	}
	if e.onDemand {
		e.client.SetSuspended(true)
	}
	err = e.client.Start(scope.Context(), netbird.StartOptions{
		Environment:      environment,
		PeerDialer:       e.device,
		InboundHeadroom:  tun.MaxReturnHeadroom,
		ExchangeDNS:      e.exchangePeerDNS,
		Lookup:           e.lookup,
		Configure:        e.configure,
		WriteInbound:     e.device.WriteInboundBuffers,
		NewOutboundQueue: func(handler func(packetBuffers []*buf.Buffer)) *tun.OutboundQueue {
			return e.device.NewOutboundQueue(func(packetBuffers []*buf.Buffer) {
				if e.onDemand && e.isDevicePaused() && e.isSuspended() {
					buf.ReleaseMulti(packetBuffers)
					return
				}
				e.onOutboundPacket()
				handler(packetBuffers)
			})
		},
		NewExitNodeStack: e.newExitNodeStack,
	})
	if err != nil {
		return err
	}
	scope.Add(e.client.Close)
	var watchGroup sync.WaitGroup
	scope.Add(func() error {
		watchGroup.Wait()
		return nil
	})
	watchGroup.Go(func() {
		e.watchReady(scope.Context())
	})
	if scope.Context().Err() != nil {
		return scope.Context().Err()
	}
	e.readyAccess.Lock()
	if e.startup != nil && e.startup.Closed() {
		e.readyAccess.Unlock()
		return net.ErrClosed
	}
	e.started.Store(true)
	e.notifyReadyUpdatedLocked()
	e.readyAccess.Unlock()
	scope.Add(func() error {
		e.readyAccess.Lock()
		e.started.Store(false)
		e.notifyReadyUpdatedLocked()
		e.readyAccess.Unlock()
		e.invalidateLocalAddresses()
		return nil
	})
	return nil
}

func (e *Endpoint) watchReady(ctx context.Context) {
	for {
		snapshot := e.client.Snapshot()
		if snapshot.Online && !snapshot.Suspended {
			e.setCycleError(nil)
			if e.startup != nil {
				e.startup.MarkReady()
			}
			e.syncLocalAddresses(snapshot)
		} else {
			e.invalidateLocalAddresses()
		}
		select {
		case <-ctx.Done():
			return
		case <-snapshot.Changed:
		}
	}
}

func (e *Endpoint) notifyReadyUpdatedLocked() {
	if e.readyUpdated != nil {
		close(e.readyUpdated)
		e.readyUpdated = make(chan struct{})
	}
}

func (e *Endpoint) notifyReadyUpdated() {
	e.readyAccess.Lock()
	e.notifyReadyUpdatedLocked()
	e.readyAccess.Unlock()
}

func (e *Endpoint) setCycleError(err error) {
	e.readyAccess.Lock()
	e.cycleError = err
	e.notifyReadyUpdatedLocked()
	e.readyAccess.Unlock()
}

func (e *Endpoint) isDevicePaused() bool {
	if e.ctx == nil {
		return false
	}
	pauseManager := service.FromContext[pause.Manager](e.ctx)
	return pauseManager != nil && pauseManager.IsDevicePaused()
}

func (e *Endpoint) currentSnapshot() *netbird.Snapshot {
	if e.testSnapshot != nil {
		return e.testSnapshot()
	}
	if e.client != nil {
		return e.client.Snapshot()
	}
	return nil
}

func (e *Endpoint) isSuspended() bool {
	snapshot := e.currentSnapshot()
	return snapshot != nil && snapshot.Suspended
}

func (e *Endpoint) pendingAuthError(ctx context.Context, snapshot *netbird.Snapshot) error {
	if snapshot == nil || snapshot.Online || snapshot.Challenge == nil {
		return nil
	}
	if e.startup != nil && (!e.startup.InboundReady() || endpoint.IsStartupDialFromContext(ctx)) {
		if snapshot.Challenge.LocalURL != "" {
			return E.Extend(endpoint.ErrInteractiveAuthRequired, "netbird endpoint[", e.Tag(), "]: ", snapshot.Challenge.LocalURL)
		}
		if snapshot.Challenge.DeviceCode != nil && snapshot.Challenge.DeviceCode.URL != "" {
			return E.Extend(endpoint.ErrInteractiveAuthRequired, "netbird endpoint[", e.Tag(), "]: ", snapshot.Challenge.DeviceCode.URL)
		}
		return E.Extend(endpoint.ErrInteractiveAuthRequired, "netbird endpoint[", e.Tag(), "] requires login")
	}
	return endpoint.ErrLoginRequired
}

func (e *Endpoint) isReadyForDNS() bool {
	if !e.isStarted() {
		return false
	}
	snapshot := e.currentSnapshot()
	return snapshot != nil && !snapshot.Suspended && snapshot.Online && snapshot.DNS != nil
}

func (e *Endpoint) configure(config netbird.InterfaceConfig) error {
	built := endpoint.BuildLocalAddresses(config.Addresses, e.systemInterface)
	e.localAddrAccess.Lock()
	sameAddresses := len(built.Addresses) > 0 && slices.Equal(e.appliedLocalAddrs, built.Addresses)
	if !sameAddresses {
		e.localAddrVersion.Add(1)
		if len(e.appliedLocalAddrs) > 0 || e.localAddrOnline {
			e.appliedLocalAddrs = nil
			e.localAddrOnline = false
			e.localAddrGen++
		}
	}
	e.localAddrAccess.Unlock()

	err := e.device.UpdateConfiguration(device.Configuration{
		MTU:     e.deviceOptions.MTU,
		Address: config.Addresses,
		Routes:  config.Routes,
	})
	if err != nil {
		e.localAddrAccess.Lock()
		e.localAddrVersion.Add(1)
		if len(e.appliedLocalAddrs) > 0 || e.localAddrOnline {
			e.appliedLocalAddrs = nil
			e.localAddrOnline = false
			e.localAddrGen++
		}
		e.localAddrAccess.Unlock()
		return err
	}

	e.localAddrAccess.Lock()
	if len(built.Addresses) > 0 && !e.isSuspended() && (e.startup == nil || !e.startup.Closed()) {
		if !sameAddresses {
			e.localAddrVersion.Add(1)
			e.appliedLocalAddrs = slices.Clone(built.Addresses)
			e.localAddrOnline = false
		}
	} else if len(e.appliedLocalAddrs) > 0 || e.localAddrOnline {
		e.localAddrVersion.Add(1)
		e.appliedLocalAddrs = nil
		e.localAddrOnline = false
		e.localAddrGen++
	}
	e.localAddrAccess.Unlock()
	return nil
}

func (e *Endpoint) invalidateLocalAddresses() {
	e.localAddrAccess.Lock()
	e.localAddrVersion.Add(1)
	if e.localAddrOnline {
		e.localAddrOnline = false
		e.localAddrGen++
	}
	e.localAddrAccess.Unlock()
}

func (e *Endpoint) filterAppliedLocalAddressesLocked(snapshot *netbird.Snapshot) []netip.Addr {
	if len(e.appliedLocalAddrs) == 0 || snapshot == nil || !snapshot.Online || snapshot.Suspended {
		return nil
	}
	if snapshot.Network == nil || snapshot.Network.Self == nil {
		return slices.Clone(e.appliedLocalAddrs)
	}
	filtered := make([]netip.Addr, 0, len(e.appliedLocalAddrs))
	for _, addr := range e.appliedLocalAddrs {
		if snapshot.IsLocalAddress(addr) {
			filtered = append(filtered, addr)
		}
	}
	return filtered
}

func (e *Endpoint) syncLocalAddresses(snapshot *netbird.Snapshot) {
	if !e.isStarted() || e.isSuspended() || snapshot == nil || !snapshot.Online || snapshot.Suspended {
		e.invalidateLocalAddresses()
		return
	}
	e.localAddrAccess.Lock()
	active := e.filterAppliedLocalAddressesLocked(snapshot)
	if len(active) == 0 {
		e.localAddrVersion.Add(1)
		if e.localAddrOnline {
			e.localAddrOnline = false
			e.localAddrGen++
		}
	} else if !e.localAddrOnline {
		e.localAddrVersion.Add(1)
		e.localAddrOnline = true
		e.localAddrGen++
	}
	e.localAddrAccess.Unlock()
}

func (e *Endpoint) LocalAddresses() adapter.EndpointLocalAddresses {
	for range 2 {
		if !e.isStarted() || e.isSuspended() {
			return adapter.EndpointLocalAddresses{}
		}
		versionBefore := e.localAddrVersion.Load()
		snapshot := e.currentSnapshot()
		if snapshot == nil || !snapshot.Online || snapshot.Suspended {
			e.invalidateLocalAddresses()
			return adapter.EndpointLocalAddresses{}
		}
		e.localAddrAccess.Lock()
		if !e.isStarted() || e.isSuspended() {
			e.localAddrAccess.Unlock()
			return adapter.EndpointLocalAddresses{}
		}
		if e.localAddrVersion.Load() != versionBefore {
			e.localAddrAccess.Unlock()
			continue
		}
		active := e.filterAppliedLocalAddressesLocked(snapshot)
		if len(active) == 0 {
			e.localAddrVersion.Add(1)
			if e.localAddrOnline {
				e.localAddrOnline = false
				e.localAddrGen++
			}
			e.localAddrAccess.Unlock()
			return adapter.EndpointLocalAddresses{}
		}
		if !e.localAddrOnline {
			e.localAddrVersion.Add(1)
			e.localAddrOnline = true
			e.localAddrGen++
		}
		gen := e.localAddrGen
		e.localAddrAccess.Unlock()
		return adapter.EndpointLocalAddresses{
			Addresses:  active,
			System:     e.systemInterface,
			Generation: gen,
		}
	}
	return adapter.EndpointLocalAddresses{}
}

func (e *Endpoint) AllowsLocalSelfAccess(network string, destination netip.AddrPort) bool {
	switch N.NetworkName(network) {
	case N.NetworkTCP, N.NetworkUDP:
		return !e.isDNSForwarder(destination)
	default:
		return true
	}
}

func (e *Endpoint) exchangePeerDNS(ctx context.Context, query *mDNS.Msg) (*mDNS.Msg, error) {
	if !e.isInboundReady() {
		return dns.FixedResponseStatus(query, mDNS.RcodeRefused), nil
	}
	return e.dnsRouter.Exchange(ctx, query, adapter.DNSQueryOptions{})
}

func (e *Endpoint) lookup(ctx context.Context, domain string) ([]netip.Addr, error) {
	lookupCtx := ctx
	if e.startup != nil && endpoint.StartupOwnerFromContext(ctx) == nil && (e.client == nil || !e.client.Snapshot().Online) {
		lookupCtx = endpoint.ContextWithStartupOwner(ctx, e.startup.Node())
	}
	return e.dnsRouter.Lookup(lookupCtx, domain, e.innerDNSQueryOptions)
}

func (e *Endpoint) MultiplexEnabled() bool {
	return true
}

func (e *Endpoint) InterfaceUpdated(ctx context.Context) {
	if !e.isStarted() {
		return
	}
	e.client.Reconnect()
}

func (e *Endpoint) OnDemand() bool {
	return e.onDemand
}

func (e *Endpoint) SetKeepIdleConnections(keep bool) {
	if e.onDemandCtrl != nil && e.onDemandCtrl.Enabled() {
		e.onDemandCtrl.SetKeepIdleConnections(keep)
		return
	}
	if keep {
		e.resumePhysical()
	} else {
		e.suspendPhysical()
	}
}

func (e *Endpoint) AcquireOnDemandActivity(ctx context.Context) (func(), error) {
	return e.onDemandCtrl.Acquire(ctx)
}

func (e *Endpoint) HoldOnDemandActivity() func() {
	return e.onDemandCtrl.Hold()
}

func (e *Endpoint) suspendPhysical() bool {
	e.invalidateLocalAddresses()
	if e.testSetSuspended != nil {
		e.testSetSuspended(true)
		e.notifyReadyUpdated()
		return true
	}
	if e.client == nil {
		return true
	}
	e.client.SetSuspended(true)
	e.notifyReadyUpdated()
	return true
}

func (e *Endpoint) resumePhysical() {
	if e.onDemand && e.isDevicePaused() {
		return
	}
	if e.testSetSuspended != nil {
		e.testSetSuspended(false)
		e.notifyReadyUpdated()
		return
	}
	if e.client == nil {
		return
	}
	e.client.SetSuspended(false)
	e.notifyReadyUpdated()
}

func (e *Endpoint) onOutboundPacket() {
	if e.onDemand && e.isDevicePaused() {
		return
	}
	suspended := e.isSuspended()
	if e.onDemand && e.onDemandCtrl != nil {
		e.onDemandCtrl.TouchPacket(suspended)
	} else if suspended {
		e.resumePhysical()
	}
}

func (e *Endpoint) prepareDial(ctx context.Context) error {
	return e.waitReadyMode(ctx, false)
}

func (e *Endpoint) waitReadyForDNS(ctx context.Context) error {
	return e.waitReadyMode(ctx, true)
}

func (e *Endpoint) waitReadyMode(ctx context.Context, requireDNS bool) error {
	waitCtx, cancel := context.WithTimeout(ctx, C.TCPTimeout)
	defer cancel()
	if err := e.ensureStarted(waitCtx); err != nil {
		return err
	}
	snapshot := e.currentSnapshot()
	if snapshot == nil {
		return netbird.ErrNotReady
	}
	if snapshot.Suspended {
		if e.onDemand && !e.isDevicePaused() && e.startup != nil {
			e.resumePhysical()
			snapshot = e.currentSnapshot()
			if snapshot == nil {
				return netbird.ErrNotReady
			}
		} else {
			return endpoint.ErrSuspended
		}
	}
	if snapshot.Online && (!requireDNS || snapshot.DNS != nil) {
		if e.startup != nil {
			e.startup.MarkReady()
		}
		return nil
	}
	if snapshot.Error != nil {
		return snapshot.Error
	}
	if authErr := e.pendingAuthError(ctx, snapshot); authErr != nil {
		return authErr
	}
	if !e.onDemand && (e.startup == nil || e.startup.EverReady()) {
		return netbird.ErrNotReady
	}
	releaseWait, err := e.startupGraph.BeginWait(ctx, e.startup.Node())
	if err != nil {
		return err
	}
	defer releaseWait()

	startupDial := e.startup == nil || !e.startup.InboundReady() || endpoint.IsStartupDialFromContext(ctx)
	for {
		snapshot = e.currentSnapshot()
		e.readyAccess.Lock()
		readyUpdated := e.readyUpdated
		cycleError := e.cycleError
		e.readyAccess.Unlock()
		if !e.isStarted() {
			return net.ErrClosed
		}
		if snapshot == nil {
			return netbird.ErrNotReady
		}
		if cycleError != nil && (startupDial || !errors.Is(cycleError, endpoint.ErrInteractiveAuthRequired)) {
			return cycleError
		}
		if snapshot.Suspended {
			if e.isDevicePaused() || !e.onDemand {
				return endpoint.ErrSuspended
			}
			e.resumePhysical()
			continue
		}
		if snapshot.Online && (!requireDNS || snapshot.DNS != nil) {
			if e.startup != nil {
				e.startup.MarkReady()
			}
			return nil
		}
		if snapshot.Error != nil {
			return snapshot.Error
		}
		if authErr := e.pendingAuthError(ctx, snapshot); authErr != nil {
			return authErr
		}
		if !e.onDemand && e.startup != nil && e.startup.EverReady() {
			return netbird.ErrNotReady
		}
		select {
		case <-waitCtx.Done():
			return waitCtx.Err()
		case <-snapshot.Changed:
		case <-readyUpdated:
		}
	}
}

func (e *Endpoint) callPrepareDial(ctx context.Context) error {
	if e.testPrepareDial != nil {
		return e.testPrepareDial(ctx)
	}
	return e.prepareDial(ctx)
}

func (e *Endpoint) callLookup(ctx context.Context, domain string) ([]netip.Addr, error) {
	if e.testLookup != nil {
		return e.testLookup(ctx, domain)
	}
	return e.client.Lookup(ctx, domain)
}

func (e *Endpoint) activeContext(ctx context.Context) (context.Context, context.CancelFunc, error) {
	if e.client == nil {
		return ctx, func() {}, nil
	}
	return e.client.ActiveContext(ctx)
}

func (e *Endpoint) DialContext(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, error) {
	switch network {
	case N.NetworkTCP:
		e.logger.InfoContext(ctx, "outbound connection to ", destination)
	case N.NetworkUDP:
		e.logger.InfoContext(ctx, "outbound packet connection to ", destination)
	}
	if err := e.CheckDirectSelf(ctx); err != nil {
		return nil, err
	}
	if conn, handled, err := endpoint.TryLocalDial(ctx, e.ctx, e, network, destination); handled {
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
	err := e.callPrepareDial(ctx)
	if err != nil {
		return nil, false, err
	}
	if conn, handled, err := endpoint.TryLocalDial(ctx, e.ctx, e, network, destination); handled {
		return conn, err == nil, err
	}
	ctx, cancel, err := e.activeContext(ctx)
	if err != nil {
		return nil, false, err
	}
	defer cancel()
	if destination.IsDomain() {
		destinationAddresses, err := e.callLookup(ctx, destination.Fqdn)
		if err != nil {
			return nil, false, err
		}
		localDialer := endpoint.NewLocalAwareDialer(e.ctx, e, e.device)
		conn, err := N.DialSerial(ctx, localDialer, network, destination, destinationAddresses)
		return conn, err == nil && localDialer.UsedLocal(), err
	}
	conn, err := e.device.DialContext(ctx, network, destination)
	return conn, false, err
}

func (e *Endpoint) ListenPacketWithDestination(ctx context.Context, destination M.Socksaddr) (net.PacketConn, netip.Addr, error) {
	e.logger.InfoContext(ctx, "outbound packet connection to ", destination)
	if err := e.CheckDirectSelf(ctx); err != nil {
		return nil, netip.Addr{}, err
	}
	if packetConn, destAddr, handled, err := endpoint.TryLocalListenPacket(ctx, e.ctx, e, destination); handled {
		return packetConn, destAddr, err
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
	err := e.callPrepareDial(ctx)
	if err != nil {
		return nil, netip.Addr{}, false, err
	}
	if packetConn, destAddr, handled, err := endpoint.TryLocalListenPacket(ctx, e.ctx, e, destination); handled {
		return packetConn, destAddr, err == nil, err
	}
	ctx, cancel, err := e.activeContext(ctx)
	if err != nil {
		return nil, netip.Addr{}, false, err
	}
	defer cancel()
	if destination.IsDomain() {
		destinationAddresses, err := e.callLookup(ctx, destination.Fqdn)
		if err != nil {
			return nil, netip.Addr{}, false, err
		}
		localDialer := endpoint.NewLocalAwareDialer(e.ctx, e, e.device)
		packetConn, destinationAddress, err := N.ListenSerial(ctx, localDialer, destination, destinationAddresses)
		if err != nil {
			return nil, netip.Addr{}, false, err
		}
		if localDialer.UsedLocal() {
			return packetConn, destinationAddress, true, nil
		}
		return endpoint.WrapRemotePacketConn(e.logger, e, packetConn), destinationAddress, false, nil
	}
	packetConn, err := e.device.ListenPacket(ctx, destination)
	if err != nil {
		return nil, netip.Addr{}, false, err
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

type preferredDomainSnapshot interface {
	PreferredDomain(name string, search bool) bool
	RoutesDomain(name string) bool
}

func (e *Endpoint) PreferredDomain(metadata *adapter.InboundContext, domain string) bool {
	return e.PreferredDomainWithStrategy(metadata, domain, C.DomainMatchStrategyAsIS)
}

func (e *Endpoint) PreferredDomainWithStrategy(metadata *adapter.InboundContext, domain string, strategy C.DomainMatchStrategy) bool {
	return matchNetBirdPreferredDomain(e.client.Snapshot(), metadata, domain, strategy)
}

func matchNetBirdPreferredDomain(snapshot preferredDomainSnapshot, metadata *adapter.InboundContext, domain string, strategy C.DomainMatchStrategy) bool {
	if snapshot.PreferredDomain(domain, !strings.Contains(domain, ".")) {
		return true
	}
	if metadata == nil || !metadata.Destination.IsDomain() || len(metadata.DestinationAddresses) > 0 {
		return false
	}
	if strategy == C.DomainMatchStrategySniffHostOnly {
		return adapter.NormalizeDomainForMatch(metadata.Destination.Fqdn) == domain && snapshot.RoutesDomain(domain)
	}
	return snapshot.RoutesDomain(metadata.Destination.Fqdn)
}

func (e *Endpoint) PreferredAddress(metadata *adapter.InboundContext, address netip.Addr) bool {
	if !e.isStarted() {
		return false
	}
	return e.client.PreferredAddress(address)
}

func (e *Endpoint) isDNSForwarder(destination netip.AddrPort) bool {
	if e.testIsDNSForwarder != nil {
		return e.testIsDNSForwarder(destination)
	}
	snapshot := e.currentSnapshot()
	return snapshot != nil && snapshot.IsDNSForwarder(destination)
}

func (e *Endpoint) isStackFlow(network uint8, source netip.AddrPort, destination netip.AddrPort) bool {
	switch network {
	case uint8(header.TCPProtocolNumber), uint8(header.UDPProtocolNumber):
		return e.isDNSForwarder(destination)
	default:
		return false
	}
}

func (e *Endpoint) PreMatchFlow(network string, destination netip.Addr) adapter.PreMatchAction {
	return adapter.PreMatchFlow
}

func (e *Endpoint) LookupFlowDomain(ctx context.Context, domain string) ([]netip.Addr, error) {
	release, err := e.onDemandCtrl.Acquire(ctx)
	if err != nil {
		return nil, err
	}
	defer release()
	err = e.prepareDial(ctx)
	if err != nil {
		return nil, err
	}
	return e.client.Lookup(ctx, domain)
}

func (e *Endpoint) PortAddresses() (netip.Addr, netip.Addr) {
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

func (e *Endpoint) WritePackets(packets [][]byte) error {
	if !e.isStarted() {
		return netbird.ErrNotReady
	}
	if e.onDemand && e.isDevicePaused() && e.isSuspended() {
		return endpoint.ErrSuspended
	}
	e.onOutboundPacket()
	if e.isSuspended() {
		return netbird.ErrNotReady
	}
	e.client.WritePackets(packets)
	return nil
}

func (e *Endpoint) JudgeFlow(network uint8, source netip.AddrPort, destination netip.AddrPort, firstPacket []byte) tun.FlowVerdict {
	if !e.isInboundReady() {
		return tun.FlowVerdict{Action: tun.ActionAccept}
	}
	if e.isStackFlow(network, source, destination) {
		return tun.FlowVerdict{Action: tun.ActionAccept}
	}
	if e.client.Snapshot().IsLocalAddress(destination.Addr()) {
		if e.systemInterface {
			return tun.FlowVerdict{Action: tun.ActionAccept}
		}
		return adapter.JudgeHostFlow(e.ctx, e.network, e.logger, network, source, destination)
	}
	return adapter.JudgeFlow(e.router, adapter.InboundContext{Inbound: e.Tag(), InboundType: e.Type()}, network, source, destination, firstPacket)
}

func (e *Endpoint) NewDNSPacket(payload []byte, source M.Socksaddr, destination M.Socksaddr, writer N.PacketWriter) {
	if !e.isInboundReady() {
		return
	}
	ctx := log.ContextWithNewID(e.ctx)
	metadata := e.inboundMetadata(source, destination)
	metadata.Network = N.NetworkUDP
	metadata.Protocol = C.ProtocolDNS
	e.logger.InfoContext(ctx, "inbound DNS packet from ", source)
	e.router.HijackDNSPacket(ctx, payload, writer, metadata)
}

func (e *Endpoint) NewConnectionEx(_ context.Context, conn net.Conn, source M.Socksaddr, destination M.Socksaddr, onClose N.CloseHandlerFunc) {
	if !e.isInboundReady() {
		N.CloseOnHandshakeFailure(conn, onClose, E.New("NetBird inbound is not ready yet"))
		return
	}
	ctx := log.ContextWithNewID(e.ctx)
	metadata := e.inboundMetadata(source, destination)
	if e.isDNSForwarder(destination.AddrPort()) {
		err := N.ReportConnHandshakeSuccess(conn, conn)
		if err != nil {
			N.CloseOnHandshakeFailure(conn, onClose, E.Cause(err, "report handshake success"))
			return
		}
		e.logger.InfoContext(ctx, "inbound DNS connection from ", source)
		metadata.Network = N.NetworkTCP
		metadata.Protocol = C.ProtocolDNS
		e.client.ServeDNS(adapter.WithContext(ctx, &metadata), conn)
		if onClose != nil {
			onClose(nil)
		}
		return
	}
	metadata.Destination.Addr = e.client.InboundDestination(destination.Addr)
	if metadata.Destination != destination {
		metadata.OriginDestination = destination
	}
	e.logger.InfoContext(ctx, "inbound connection from ", source)
	e.logger.InfoContext(ctx, "inbound connection to ", metadata.Destination)
	e.router.RouteConnectionEx(ctx, conn, metadata, onClose)
}

func (e *Endpoint) NewPacketConnectionEx(_ context.Context, conn N.PacketConn, source M.Socksaddr, destination M.Socksaddr, onClose N.CloseHandlerFunc) {
	if !e.isInboundReady() {
		N.CloseOnHandshakeFailure(conn, onClose, E.New("NetBird inbound is not ready yet"))
		return
	}
	ctx := log.ContextWithNewID(e.ctx)
	metadata := e.inboundMetadata(source, destination)
	if e.isDNSForwarder(destination.AddrPort()) {
		e.logger.InfoContext(ctx, "inbound DNS packet connection from ", source)
		err := N.ReportPacketConnHandshakeSuccess(conn, nil)
		if err == nil {
			metadata.Network = N.NetworkUDP
			metadata.Protocol = C.ProtocolDNS
			e.client.ServeDNSPacket(adapter.WithContext(ctx, &metadata), conn)
		} else {
			conn.Close()
		}
		if onClose != nil {
			onClose(err)
		}
		return
	}
	metadata.Destination.Addr = e.client.InboundDestination(destination.Addr)
	if metadata.Destination != destination {
		metadata.OriginDestination = destination
		conn = bufio.NewNATPacketConn(bufio.NewNetPacketConn(conn), destination, metadata.Destination)
	}
	e.logger.InfoContext(ctx, "inbound packet connection from ", source)
	e.logger.InfoContext(ctx, "inbound packet connection to ", metadata.Destination)
	e.router.RoutePacketConnectionEx(ctx, conn, metadata, onClose)
}

func (e *Endpoint) inboundMetadata(source M.Socksaddr, destination M.Socksaddr) adapter.InboundContext {
	var metadata adapter.InboundContext
	metadata.Inbound = e.Tag()
	metadata.InboundType = e.Type()
	metadata.Source = source
	metadata.Destination = destination
	return metadata
}
