//go:build with_gvisor

package tailscale

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/sagernet/gvisor/pkg/tcpip"
	"github.com/sagernet/gvisor/pkg/tcpip/adapters/gonet"
	"github.com/sagernet/gvisor/pkg/tcpip/header"
	"github.com/sagernet/gvisor/pkg/tcpip/stack"
	"github.com/sagernet/gvisor/pkg/tcpip/transport/icmp"
	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/adapter/endpoint"
	"github.com/sagernet/sing-box/common/dialer"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/dns"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing-box/protocol/tailscale/tailssh"
	R "github.com/sagernet/sing-box/route/rule"
	"github.com/sagernet/sing-tun"
	"github.com/sagernet/sing/common"
	"github.com/sagernet/sing/common/bufio"
	"github.com/sagernet/sing/common/canceler"
	"github.com/sagernet/sing/common/control"
	E "github.com/sagernet/sing/common/exceptions"
	F "github.com/sagernet/sing/common/format"
	"github.com/sagernet/sing/common/logger"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"github.com/sagernet/sing/common/ntp"
	"github.com/sagernet/sing/service"
	"github.com/sagernet/sing/service/filemanager"
	tailscaleroot "github.com/sagernet/tailscale"
	_ "github.com/sagernet/tailscale/feature/relayserver"
	"github.com/sagernet/tailscale/ipn"
	"github.com/sagernet/tailscale/ipn/ipnlocal"
	tsDNS "github.com/sagernet/tailscale/net/dns"
	nDNSResolver "github.com/sagernet/tailscale/net/dns/resolver"
	"github.com/sagernet/tailscale/net/netmon"
	"github.com/sagernet/tailscale/net/netns"
	"github.com/sagernet/tailscale/net/tsaddr"
	tsTUN "github.com/sagernet/tailscale/net/tstun"
	"github.com/sagernet/tailscale/tailcfg"
	"github.com/sagernet/tailscale/tsnet"
	"github.com/sagernet/tailscale/types/nettype"
	"github.com/sagernet/tailscale/version"
	"github.com/sagernet/tailscale/wgengine"
	"github.com/sagernet/tailscale/wgengine/router"
	"github.com/sagernet/tailscale/wgengine/wgcfg"

	mDNS "github.com/miekg/dns"
)

var (
	_ adapter.OutboundWithPreferredRoutes = (*Endpoint)(nil)
	_ adapter.FlowOutboundDomainResolver  = (*Endpoint)(nil)
	_ adapter.InterfaceUpdateListener     = (*Endpoint)(nil)
	_ adapter.Referrer                    = (*Endpoint)(nil)
	_ adapter.OutboundWithMultiplex       = (*Endpoint)(nil)
	_ adapter.LocalAddressEndpoint        = (*Endpoint)(nil)
	_ dialer.PacketDialerWithDestination  = (*Endpoint)(nil)
	_ tun.Port                            = (*Endpoint)(nil)
)

func init() {
	version.SetVersion(strings.TrimSpace(tailscaleroot.VersionDotTxt) + "-0-(sing-box " + C.Version + ")")
}

func RegisterEndpoint(registry *endpoint.Registry) {
	endpoint.Register[option.TailscaleEndpointOptions](registry, C.TypeTailscale, NewEndpoint)
}

type Endpoint struct {
	endpoint.Adapter
	ctx               context.Context
	router            adapter.Router
	logger            logger.ContextLogger
	queryOptions      adapter.DNSQueryOptions
	dnsRouter         adapter.DNSRouter
	network           adapter.NetworkManager
	platformInterface adapter.PlatformInterface
	detour            string
	server            *tsnet.Server
	localBackend      atomic.Pointer[ipnlocal.LocalBackend]
	stack             *stack.Stack
	returnAccess      sync.Mutex
	returnPath        tun.Return
	wgEngine          wgengine.ExportedUserspaceEngine
	onReconfigHook    wgengine.ReconfigListener
	sshReconfigHook   atomic.Pointer[wgengine.ReconfigListener]
	startup           *endpoint.StartupCoordinator
	startupGraph      *endpoint.StartupGraph
	closeCtx          context.Context
	cancelClose       context.CancelFunc
	prepareAccess     sync.Mutex
	prepared          bool
	prepareScope      *adapter.Scope
	readyAccess       sync.Mutex
	readyUpdated      chan struct{}
	authURL           string
	exitNodeApplied   bool
	cycleError        error

	cfg       *wgcfg.Config
	routerCfg *router.Config
	dnsCfg    *tsDNS.Config
	domains   atomic.Pointer[tailnetDomains]

	acceptRoutes               bool
	exitNode                   string
	exitNodeAllowLANAccess     bool
	advertiseRoutes            []netip.Prefix
	advertiseExitNode          bool
	advertiseTags              []string
	relayServerPort            *uint16
	relayServerStaticEndpoints []netip.AddrPort

	udpTimeout  time.Duration
	icmpTimeout time.Duration

	sshServerInstance *tailssh.Server
	sshServerOptions  *option.TailscaleSSHServerOptions
	taildrop          *taildropManager
	localAddrAccess   sync.Mutex
	localAddrVersion  atomic.Uint64
	lastLocalAddrs    []netip.Addr
	localAddrGen      uint64
	testLocalIPs      func() (netip.Addr, netip.Addr)
	testBackendState  func() ipn.State
	testWaitReady     func(ctx context.Context, destination M.Socksaddr, requireExitNode bool) error

	systemInterface     bool
	systemInterfaceName string
	systemInterfaceGSO  bool
	systemInterfaceMTU  uint32
	keyAuth             bool
	started             atomic.Bool
	systemDialer        *dialer.DefaultDialer

	innerDNSQueryOptions adapter.DNSQueryOptions
}

func NewEndpoint(ctx context.Context, router adapter.Router, logger log.ContextLogger, tag string, options option.TailscaleEndpointOptions) (adapter.Endpoint, error) {
	innerDNSQueryOptions, err := dialer.NewInnerDNSQueryOptions(ctx, options.InnerDomainResolver)
	if err != nil {
		return nil, E.Cause(err, "inner domain resolver")
	}
	stateDirectory := options.StateDirectory
	if stateDirectory == "" {
		stateDirectory = "tailscale"
	}
	platformInterface := service.FromContext[adapter.PlatformInterface](ctx)
	hostname := options.Hostname
	if hostname == "" && platformInterface != nil {
		hostname = platformInterface.TailscaleHostname()
	}
	if hostname == "" {
		osHostname, _ := os.Hostname()
		osHostname = strings.TrimSpace(osHostname)
		hostname = osHostname
	}
	if hostname == "" {
		hostname = "sing-box"
	}
	stateDirectory = filemanager.BasePath(ctx, os.ExpandEnv(stateDirectory))
	stateDirectory, _ = filepath.Abs(stateDirectory)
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
	var udpTimeout time.Duration
	if options.UDPTimeout != 0 {
		udpTimeout = time.Duration(options.UDPTimeout)
	} else {
		udpTimeout = C.UDPTimeout
	}
	gso := options.SystemInterface
	if options.SystemInterfaceGSO != nil {
		gso = *options.SystemInterfaceGSO
	}
	outboundDialer, err := dialer.NewWithOptions(dialer.Options{
		Context:          ctx,
		Options:          options.DialerOptions,
		RemoteIsDomain:   true,
		ResolverOnDetour: true,
		NewDialer:        true,
	})
	if err != nil {
		return nil, err
	}
	dialerQueryOptions := outboundDialer.(dialer.ResolveDialer).QueryOptions()
	dnsRouter := service.FromContext[adapter.DNSRouter](ctx)
	taildropDirectory := options.TaildropDirectory
	if taildropDirectory == "" {
		taildropDirectory = "Taildrop"
	}
	taildropDirectory = filemanager.BasePath(ctx, os.ExpandEnv(taildropDirectory))
	taildropDirectory, _ = filepath.Abs(taildropDirectory)
	startupCoord := endpoint.NewStartupCoordinator(tag)
	closeCtx, cancelClose := context.WithCancel(ctx)
	underlayDialer := endpoint.WrapUnderlayDialer(outboundDialer, startupCoord.Node())
	ep := &Endpoint{
		Adapter:                    endpoint.NewAdapterWithDialerOptions(C.TypeTailscale, tag, []string{N.NetworkTCP, N.NetworkUDP, N.NetworkICMP}, options.DialerOptions),
		ctx:                        ctx,
		router:                     router,
		logger:                     logger,
		dnsRouter:                  dnsRouter,
		queryOptions:               dialerQueryOptions,
		network:                    service.FromContext[adapter.NetworkManager](ctx),
		platformInterface:          platformInterface,
		detour:                     options.Detour,
		startup:                    startupCoord,
		startupGraph:               endpoint.StartupGraphFromContext(ctx),
		closeCtx:                   closeCtx,
		cancelClose:                cancelClose,
		readyUpdated:               make(chan struct{}),
		acceptRoutes:               options.AcceptRoutes,
		exitNode:                   options.ExitNode,
		exitNodeAllowLANAccess:     options.ExitNodeAllowLANAccess,
		advertiseRoutes:            options.AdvertiseRoutes,
		advertiseExitNode:          options.AdvertiseExitNode,
		advertiseTags:              options.AdvertiseTags,
		relayServerPort:            options.RelayServerPort,
		relayServerStaticEndpoints: options.RelayServerStaticEndpoints,
		sshServerOptions:           options.SSHServer,
		taildrop:                   newTaildropManager(ctx, logger, tag, taildropDirectory, platformInterface),
		udpTimeout:                 udpTimeout,
		icmpTimeout:                C.ICMPTimeout,
		systemInterface:            options.SystemInterface,
		systemInterfaceGSO:         gso,
		systemInterfaceName:        options.SystemInterfaceName,
		systemInterfaceMTU:         options.SystemInterfaceMTU,
		keyAuth:                    options.AuthKey != "",
	}
	ep.server = &tsnet.Server{
		Dir:      stateDirectory,
		Hostname: hostname,
		Logf: func(format string, args ...any) {
			logger.Trace(fmt.Sprintf(format, args...))
		},
		UserLogf: func(format string, args ...any) {
			logger.Debug(fmt.Sprintf(format, args...))
		},
		Ephemeral:     options.Ephemeral,
		AuthKey:       options.AuthKey,
		ControlURL:    options.ControlURL,
		Port:          options.ListenPort,
		AdvertiseTags: options.AdvertiseTags,
		Dialer:        &endpointDialer{Dialer: underlayDialer, logger: logger, endpoint: ep},
		LookupHook: func(ctx context.Context, host string) ([]netip.Addr, error) {
			addrs, lookupErr := dnsRouter.Lookup(endpoint.ContextWithStartupOwner(ctx, startupCoord.Node()), host, dialerQueryOptions)
			if lookupErr != nil {
				if endpoint.IsStartupFastFailError(lookupErr) {
					ep.setCycleError(lookupErr)
				}
				return nil, lookupErr
			}
			return addrs, nil
		},
		DNS: &dnsConfigurtor{},
		HTTPClient: &http.Client{
			Transport: &closeAwareRoundTripper{
				closeCtx: closeCtx,
				base: &http.Transport{
					ForceAttemptHTTP2: true,
					DialContext: func(ctx context.Context, network, address string) (net.Conn, error) {
						conn, dialErr := underlayDialer.DialContext(ctx, network, M.ParseSocksaddr(address))
						if dialErr != nil {
							if endpoint.IsStartupFastFailError(dialErr) {
								ep.setCycleError(dialErr)
							}
							return nil, dialErr
						}
						return conn, nil
					},
					TLSClientConfig: &tls.Config{
						RootCAs: adapter.RootPoolFromContext(ctx),
						Time:    ntp.TimeFuncFromContext(ctx),
					},
				},
			},
		},
	}
	ep.innerDNSQueryOptions = innerDNSQueryOptions
	return ep, nil
}

func (t *Endpoint) References() ([]string, []string) {
	if t.detour == "" {
		return nil, nil
	}
	return []string{t.detour}, nil
}

func (t *Endpoint) Start(stage adapter.StartStage, scope *adapter.Scope) error {
	switch stage {
	case adapter.StartStateInitialize:
		mkdirErr := filemanager.MkdirAll(t.ctx, t.server.Dir, 0o700)
		if mkdirErr != nil {
			return E.Cause(mkdirErr, "create state directory")
		}
		if !version.IsAppleTV() {
			mkdirErr = filemanager.MkdirAll(t.ctx, t.taildrop.directory, 0o700)
			if mkdirErr != nil {
				return E.Cause(mkdirErr, "create taildrop directory")
			}
		}
		t.server.PeerDNSQueryHandler = (*peerDNSQueryHandler)(t)
		t.prepareScope = adapter.NewScope(t.ctx, t.logger)
		scope.Add(t.prepareScope.Close)
		t.startup.Initialize(scope, t.logger, false, func() {
			t.cancelClose()
			t.notifyReadyUpdated()
		})
	case adapter.StartStateStart:
		t.startup.MarkPrepared()
	case adapter.StartStatePostStart:
		return t.postStart(scope)
	}
	return nil
}

func (t *Endpoint) ensurePrepared() error {
	t.prepareAccess.Lock()
	defer t.prepareAccess.Unlock()
	if t.prepared {
		return nil
	}
	if t.prepareScope == nil {
		return E.New("Tailscale is not initialized yet")
	}
	if err := t.start(t.prepareScope); err != nil {
		return err
	}
	t.prepared = true
	return nil
}

func (t *Endpoint) start(scope *adapter.Scope) error {
	if t.platformInterface != nil && t.platformInterface.UsePlatformNetworkInterfaces() {
		err := t.network.UpdateInterfaces()
		if err != nil {
			return err
		}
	}
	if interfaceMonitor := t.network.InterfaceMonitor(); interfaceMonitor != nil {
		interfaceFinder := t.network.InterfaceFinder()
		unregisterNetmon := registerGlobalNetmonHooks(
			func() ([]netmon.Interface, error) {
				return common.Map(interfaceFinder.Interfaces(), func(it control.Interface) netmon.Interface {
					return netmon.Interface{
						Interface: &net.Interface{
							Index:        it.Index,
							MTU:          it.MTU,
							Name:         it.Name,
							HardwareAddr: it.HardwareAddr,
							Flags:        it.Flags,
						},
						AltAddrs: common.Map(it.Addresses, func(it netip.Prefix) net.Addr {
							return &net.IPNet{
								IP:   it.Addr().AsSlice(),
								Mask: net.CIDRMask(it.Bits(), it.Addr().BitLen()),
							}
						}),
					}
				}), nil
			},
			func() (netmon.DefaultRouteDetails, error) {
				defaultInterface := interfaceMonitor.DefaultInterface()
				if defaultInterface == nil {
					return netmon.DefaultRouteDetails{}, nil
				}
				return netmon.DefaultRouteDetails{
					InterfaceName:  defaultInterface.Name,
					InterfaceIndex: defaultInterface.Index,
				}, nil
			},
		)
		scope.Add(func() error {
			unregisterNetmon()
			return nil
		})
	}
	if t.systemInterface {
		mtu := t.systemInterfaceMTU
		if mtu == 0 {
			mtu = uint32(tsTUN.DefaultTUNMTU())
		}
		t.systemInterfaceMTU = mtu
		tunName := t.systemInterfaceName
		if tunName == "" {
			tunName = tun.CalculateInterfaceName("tailscale")
		}
		tunOptions := tun.Options{
			Name:                      tunName,
			MTU:                       mtu,
			GSO:                       t.systemInterfaceGSO,
			InterfaceScope:            true,
			InterfaceMonitor:          t.network.InterfaceMonitor(),
			InterfaceFinder:           t.network.InterfaceFinder(),
			Logger:                    t.logger,
			EXP_ExternalConfiguration: true,
		}
		systemTun, err := tun.New(tunOptions)
		if err != nil {
			return err
		}
		scope.Add(systemTun.Close)
		err = systemTun.Start()
		if err != nil {
			return err
		}
		wgTunDevice, err := newTunDeviceAdapter(systemTun, int(mtu), t.logger)
		if err != nil {
			return err
		}
		systemDialer, err := dialer.NewDefault(t.ctx, option.DialerOptions{
			AbstractDialerOptions: option.AbstractDialerOptions{
				BindInterface: tunName,
			},
		})
		if err != nil {
			return err
		}
		t.systemDialer = systemDialer
		t.server.Tun = wgTunDevice
	}
	selfBypassControl := dialer.AppendEBPFSelfBypass(t.network, nil)
	if t.network.AutoRedirectOutputMark() != 0 {
		unregisterNetns := registerGlobalNetnsHooks(control.Append(t.network.AutoRedirectOutputMarkFunc(), selfBypassControl), nil)
		scope.Add(func() error {
			unregisterNetns()
			return nil
		})
	} else if t.platformInterface != nil && t.platformInterface.UsePlatformNetworkInterfaces() {
		if t.platformInterface.UsePlatformAutoDetectInterfaceControl() {
			platformControl := func(network, address string, conn syscall.RawConn) error {
				return control.Raw(conn, func(fileDescriptor uintptr) error {
					return t.platformInterface.AutoDetectInterfaceControl(int(fileDescriptor))
				})
			}
			unregisterNetns := registerGlobalNetnsHooks(control.Append(platformControl, selfBypassControl), nil)
			scope.Add(func() error {
				unregisterNetns()
				return nil
			})
		} else {
			// NEPacketTunnelProvider sockets are excluded from tunnel routes by
			// NECP; the empty override only suppresses tailscale's own
			// default-interface bind, which would select the sing-box utun.
			platformControl := func(string, string, syscall.RawConn) error {
				return nil
			}
			unregisterNetns := registerGlobalNetnsHooks(control.Append(platformControl, selfBypassControl), nil)
			scope.Add(func() error {
				unregisterNetns()
				return nil
			})
		}
	} else {
		bindFunc := t.network.AutoDetectInterfaceFunc()
		if bindFunc != nil || selfBypassControl != nil {
			unregisterNetns := registerGlobalNetnsHooks(control.Append(bindFunc, selfBypassControl), t.listenPacket)
			scope.Add(func() error {
				unregisterNetns()
				return nil
			})
		}
	}
	return nil
}

func (t *Endpoint) listenPacket(ctx context.Context, network string, address string) (nettype.PacketConn, error) {
	listenConfig := net.ListenConfig{
		Control: control.Append(t.network.AutoDetectInterfaceFunc(), control.DisableUDPNetReset()),
	}
	packetConn, err := listenConfig.ListenPacket(ctx, network, address)
	if err != nil {
		return nil, err
	}
	udpConn := packetConn.(*net.UDPConn)
	cleanup, err := dialer.RegisterEBPFSelfBypassSocket(t.network, udpConn)
	if err != nil {
		_ = udpConn.Close()
		return nil, err
	}
	wrapPacketConn := func(conn nettype.PacketConn) nettype.PacketConn {
		if cleanup == nil {
			return conn
		}
		return &selfBypassPacketConn{PacketConn: conn, cleanup: cleanup}
	}
	if t.network.InterfaceFinder() == nil || t.network.InterfaceMonitor() == nil {
		return wrapPacketConn(udpConn), nil
	}
	egressPool := tun.NewUDPEgressPool(tun.UDPEgressPoolOptions{
		Logger:           t.logger,
		Network:          network,
		InterfaceFinder:  t.network.InterfaceFinder(),
		InterfaceMonitor: t.network.InterfaceMonitor(),
		IsExempt: func() bool {
			return t.network.AutoRedirectOutputMark() != 0
		},
		OnMemberCreated: func(conn *net.UDPConn) (func(), error) {
			return dialer.RegisterEBPFSelfBypassSocket(t.network, conn)
		},
	})
	if !egressPool.SetEgressPort(udpConn.LocalAddr().(*net.UDPAddr).AddrPort().Port()) {
		egressPool.Close()
		return wrapPacketConn(udpConn), nil
	}
	return wrapPacketConn(tun.NewUDPEgressConn(udpConn, egressPool)), nil
}

func (t *Endpoint) ensureStarted(ctx context.Context) error {
	if err := endpoint.CheckDirectSelf(ctx, t.startup.Node()); err != nil {
		return err
	}
	return t.startup.EnsureStarted(ctx, t.startupGraph, func(scope *adapter.Scope) error {
		if err := t.ensurePrepared(); err != nil {
			return err
		}
		var watchGroup sync.WaitGroup
		scope.Add(func() error {
			watchGroup.Wait()
			return nil
		})
		startDone := make(chan error, 1)
		go func() {
			startDone <- t.server.Start()
		}()
		var err error
		select {
		case err = <-startDone:
			if err != nil {
				if sys := t.server.Sys(); sys != nil && sys.Bus.Get() != nil {
					_ = t.server.Close()
				}
				return err
			}
		case <-scope.Context().Done():
			// tsnet.Server.Close must not be called concurrently with Start;
			// reclaim once Start finishes so Box.Close never blocks on hanging OAuth.
			go func() {
				<-startDone
				if sys := t.server.Sys(); sys != nil && sys.Bus.Get() != nil {
					_ = t.server.Close()
				}
			}()
			return scope.Context().Err()
		}
		scope.Add(func() error {
			if sys := t.server.Sys(); sys != nil && sys.Bus.Get() != nil {
				return t.server.Close()
			}
			return nil
		})
		if t.network.InterfaceMonitor() != nil {
			netMon := t.server.Sys().NetMon.Get()
			interfaceFinder := t.network.InterfaceFinder()
			var interfacesAccess sync.Mutex
			lastInterfaces := interfaceFinder.Interfaces()
			interfaceUpdateElement := interfaceFinder.RegisterInterfaceUpdateCallback(func(interfaces []control.Interface) {
				interfacesAccess.Lock()
				changed := !slices.EqualFunc(lastInterfaces, interfaces, control.Interface.Equals)
				lastInterfaces = interfaces
				interfacesAccess.Unlock()
				if changed {
					netMon.Poll()
				}
			})
			scope.Add(func() error {
				interfaceFinder.UnregisterInterfaceUpdateCallback(interfaceUpdateElement)
				return nil
			})
		}
		fallbackTCPCloser := t.server.RegisterFallbackTCPHandler(func(src, dst netip.AddrPort) (handler func(net.Conn), intercept bool) {
			return func(conn net.Conn) {
				ctx := log.ContextWithNewID(t.ctx)
				source := M.SocksaddrFrom(src.Addr(), src.Port())
				destination := M.SocksaddrFrom(dst.Addr(), dst.Port())
				t.NewConnectionEx(ctx, conn, source, destination, nil)
			}, true
		})
		scope.Add(func() error {
			fallbackTCPCloser()
			return nil
		})
		localBackend := t.server.ExportLocalBackend()
		t.localBackend.Store(localBackend)
		scope.Add(func() error {
			t.localBackend.Store(nil)
			return nil
		})
		wgEngine := localBackend.ExportEngine().(wgengine.ExportedUserspaceEngine)
		wgEngine.SetOnReconfigListener(t.onReconfig)
		t.wgEngine = wgEngine

		ipStack := t.server.ExportNetstack().ExportIPStack()
		gErr := ipStack.SetSpoofing(tun.DefaultNIC, true)
		if gErr != nil {
			return gonet.TranslateNetstackError(gErr)
		}
		gErr = ipStack.SetPromiscuousMode(tun.DefaultNIC, true)
		if gErr != nil {
			return gonet.TranslateNetstackError(gErr)
		}
		icmpForwarder := tun.NewICMPForwarder(ipStack, t, t.logger)
		scope.Add(icmpForwarder.Close)
		ipStack.SetTransportProtocolHandler(icmp.ProtocolNumber4, icmpForwarder.HandlePacket)
		ipStack.SetTransportProtocolHandler(icmp.ProtocolNumber6, icmpForwarder.HandlePacket)
		t.stack = ipStack
		netstack := t.server.ExportNetstack()
		if netstack != nil {
			previousTCP := netstack.GetTCPHandlerForFlow
			netstack.GetTCPHandlerForFlow = func(src, dst netip.AddrPort) (handler func(net.Conn), intercept bool) {
				if previousTCP != nil {
					handler, intercept = previousTCP(src, dst)
					if handler != nil || !intercept {
						return handler, intercept
					}
				}
				return func(conn net.Conn) {
					ctx := log.ContextWithNewID(t.ctx)
					source := M.SocksaddrFrom(src.Addr(), src.Port())
					destination := M.SocksaddrFrom(dst.Addr(), dst.Port())
					t.NewConnectionEx(ctx, conn, source, destination, nil)
				}, true
			}

			previousUDP := netstack.GetUDPHandlerForFlow
			netstack.GetUDPHandlerForFlow = func(src, dst netip.AddrPort) (handler func(nettype.ConnPacketConn), intercept bool) {
				if previousUDP != nil {
					handler, intercept = previousUDP(src, dst)
					if handler != nil || !intercept {
						return handler, intercept
					}
				}
				return func(conn nettype.ConnPacketConn) {
					ctx := log.ContextWithNewID(t.ctx)
					source := M.SocksaddrFrom(src.Addr(), src.Port())
					destination := M.SocksaddrFrom(dst.Addr(), dst.Port())
					packetConn := bufio.NewUnbindPacketConnWithAddr(conn, destination)
					t.NewPacketConnectionEx(ctx, packetConn, source, destination, nil)
				}, true
			}
		}

		err = t.editPrefs(false)
		if err != nil {
			return err
		}
		watchGroup.Go(func() {
			t.watchState(scope.Context())
		})
		t.started.Store(true)
		t.notifyReadyUpdated()
		scope.Add(func() error {
			t.started.Store(false)
			t.invalidateLocalAddresses()
			t.notifyReadyUpdated()
			return nil
		})
		return nil
	})
}

func (t *Endpoint) postStart(scope *adapter.Scope) error {
	if err := t.ensureStarted(scope.Context()); err != nil {
		return err
	}
	localBackend := t.localBackend.Load()
	scope.Add(func() error {
		t.taildrop.close()
		return nil
	})
	if !version.IsAppleTV() && localBackend != nil {
		registerTaildropEndpoint(localBackend, t)
		scope.Add(func() error {
			unregisterTaildropEndpoint(localBackend)
			return nil
		})
		go t.taildrop.start()
	}
	sshEnabled := t.sshServerOptions != nil && t.sshServerOptions.Enabled
	if sshEnabled {
		degraded, fatal := tailssh.CheckServerSupport(t.platformInterface)
		if fatal != nil {
			t.logger.Warn(E.Cause(fatal, "SSH server unavailable"))
			sshEnabled = false
		} else if degraded != "" {
			t.logger.Warn("SSH server degraded: ", degraded)
		}
	}
	if sshEnabled && localBackend != nil {
		_, err := localBackend.EditPrefs(&ipn.MaskedPrefs{
			Prefs:     ipn.Prefs{RunSSH: true},
			RunSSHSet: true,
		})
		if err != nil {
			return E.Cause(err, "enable SSH prefs")
		}
		sshServer, err := tailssh.New(t.ctx, t.server, t.platformInterface, t.sshServerOptions, t.logger)
		if err != nil {
			return E.Cause(err, "create SSH server")
		}
		err = sshServer.Start()
		if err != nil {
			return E.Cause(err, "start SSH server")
		}
		scope.Add(sshServer.Close)
		var hook wgengine.ReconfigListener = sshServer.OnReconfig
		t.sshReconfigHook.Store(&hook)
		t.sshServerInstance = sshServer
	}
	t.startup.EnableInbound()
	return nil
}

func (t *Endpoint) notifyReadyUpdated() {
	t.readyAccess.Lock()
	close(t.readyUpdated)
	t.readyUpdated = make(chan struct{})
	t.readyAccess.Unlock()
}

func (t *Endpoint) setCycleError(err error) {
	t.readyAccess.Lock()
	t.cycleError = err
	close(t.readyUpdated)
	t.readyUpdated = make(chan struct{})
	t.readyAccess.Unlock()
}

func (t *Endpoint) updateBlockedAuthURL(backendState string, authURL string) {
	var nextAuthURL string
	switch backendState {
	case ipn.NoState.String(), ipn.NeedsLogin.String(), ipn.Stopped.String():
		nextAuthURL = authURL
	}
	t.readyAccess.Lock()
	changed := t.authURL != nextAuthURL
	t.authURL = nextAuthURL
	t.readyAccess.Unlock()
	if changed {
		t.notifyReadyUpdated()
	}
}

func (t *Endpoint) startupPendingAuthError(ctx context.Context) error {
	if t.startup.InboundReady() && !endpoint.IsStartupDialFromContext(ctx) {
		return nil
	}
	t.readyAccess.Lock()
	authURL := t.authURL
	t.readyAccess.Unlock()
	if authURL == "" {
		return nil
	}
	return E.Extend(endpoint.ErrInteractiveAuthRequired, "tailscale endpoint[", t.Tag(), "]: ", authURL)
}

func (t *Endpoint) waitReady(ctx context.Context, destination M.Socksaddr, requireExitNode bool) error {
	waitCtx, cancel := context.WithTimeout(ctx, C.TCPTimeout)
	defer cancel()
	if err := t.ensureStarted(waitCtx); err != nil {
		return err
	}
	if authErr := t.startupPendingAuthError(ctx); authErr != nil {
		return authErr
	}
	if t.isReadyForDestination(destination, requireExitNode) {
		t.maybeMarkReady()
		return nil
	}
	if t.startup.EverReady() {
		if requireExitNode && t.exitNode != "" {
			localBackend := t.localBackend.Load()
			if localBackend == nil || !t.isDirectTailnetDestination(localBackend, destination) {
				t.readyAccess.Lock()
				exitNodeApplied := t.exitNodeApplied
				t.readyAccess.Unlock()
				if localBackend == nil || localBackend.State() != ipn.Running || !exitNodeApplied {
					return E.New("Tailscale exit node is not ready yet")
				}
			}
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
		t.readyAccess.Lock()
		readyUpdated := t.readyUpdated
		cycleError := t.cycleError
		t.readyAccess.Unlock()
		if !t.started.Load() {
			return net.ErrClosed
		}
		if cycleError != nil && (startupDial || !errors.Is(cycleError, endpoint.ErrInteractiveAuthRequired)) {
			return cycleError
		}
		if authErr := t.startupPendingAuthError(ctx); authErr != nil {
			return authErr
		}
		if t.isReadyForDestination(destination, requireExitNode) {
			t.maybeMarkReady()
			return nil
		}
		if t.isWrongAddressFamilyWhileRunning(destination) {
			return nil
		}
		select {
		case <-waitCtx.Done():
			return waitCtx.Err()
		case <-readyUpdated:
		}
	}
}

func (t *Endpoint) maybeMarkReady() {
	if t.exitNode != "" {
		t.readyAccess.Lock()
		exitApplied := t.exitNodeApplied
		t.readyAccess.Unlock()
		if !exitApplied {
			return
		}
	}
	t.startup.MarkReady()
}

func (t *Endpoint) isReadyForDestination(destination M.Socksaddr, requireExitNode bool) bool {
	localBackend := t.localBackend.Load()
	if localBackend == nil || localBackend.State() != ipn.Running {
		return false
	}
	if requireExitNode && t.exitNode != "" && !t.isDirectTailnetDestination(localBackend, destination) {
		t.readyAccess.Lock()
		exitApplied := t.exitNodeApplied
		t.readyAccess.Unlock()
		if !exitApplied {
			return false
		}
	}
	if t.systemDialer != nil {
		return true
	}
	addr4, addr6 := t.server.TailscaleIPs()
	if destination.IsIP() {
		if destination.IsIPv6() {
			return addr6.IsValid()
		}
		return addr4.IsValid()
	}
	return addr4.IsValid() || addr6.IsValid()
}

func (t *Endpoint) isWrongAddressFamilyWhileRunning(destination M.Socksaddr) bool {
	if t.systemDialer != nil || !destination.IsIP() {
		return false
	}
	localBackend := t.localBackend.Load()
	if localBackend == nil || localBackend.State() != ipn.Running {
		return false
	}
	addr4, addr6 := t.server.TailscaleIPs()
	if destination.IsIPv6() {
		return !addr6.IsValid() && addr4.IsValid()
	}
	return !addr4.IsValid() && addr6.IsValid()
}

func (t *Endpoint) isDirectTailnetDestination(localBackend *ipnlocal.LocalBackend, destination M.Socksaddr) bool {
	if !destination.IsIP() {
		return false
	}
	if tsaddr.IsTailscaleIP(destination.Addr) {
		return true
	}
	peer, found := localBackend.PeerForIP(destination.Addr)
	return found && !peer.IsSelf && peer.Route.Bits() > 0
}

func (t *Endpoint) watchState(ctx context.Context) {
	localBackend := t.server.ExportLocalBackend()
	var reportedAuthURL string
	exitNodePending := t.exitNode != ""
	running := false
	tryApplyExitNode := func() {
		err := t.applyExitNode()
		if err != nil {
			t.logger.Error("set exit node: ", err)
		} else {
			exitNodePending = false
			t.readyAccess.Lock()
			t.exitNodeApplied = true
			t.readyAccess.Unlock()
			if t.isReadyForDestination(M.Socksaddr{}, true) {
				t.maybeMarkReady()
			}
			t.notifyReadyUpdated()
		}
	}
	for {
		var busError string
		localBackend.WatchNotifications(ctx, ipn.NotifyInitialState|ipn.NotifyPeerPatches, nil, func(roNotify *ipn.Notify) (keepGoing bool) {
			if roNotify.ErrMessage != nil {
				busError = *roNotify.ErrMessage
				return false
			}
			if running && exitNodePending && len(roNotify.PeersChanged) > 0 {
				tryApplyExitNode()
			}
			if roNotify.SelfChange != nil {
				t.handleSelfChangeNotify(roNotify.SelfChange)
				if t.isReadyForDestination(M.Socksaddr{}, true) {
					t.maybeMarkReady()
				}
				t.notifyReadyUpdated()
			}
			if roNotify.State != nil {
				t.handleBackendStateNotify(*roNotify.State)
			}
			if roNotify.State == nil && roNotify.BrowseToURL == nil {
				return true
			}
			status := localBackend.StatusWithoutPeers()
			running = status.BackendState == ipn.Running.String()
			switch status.BackendState {
			case ipn.NoState.String(), ipn.NeedsLogin.String(), ipn.Stopped.String():
				t.invalidateLocalAddresses()
				if t.exitNode != "" {
					exitNodePending = true
					t.readyAccess.Lock()
					t.exitNodeApplied = false
					t.readyAccess.Unlock()
				}
				authURL := status.AuthURL
				t.updateBlockedAuthURL(status.BackendState, authURL)
				if authURL == "" || authURL == reportedAuthURL {
					return true
				}
				reportedAuthURL = authURL
				t.logger.Info("Waiting for authentication: ", authURL)
				if t.platformInterface != nil && t.platformInterface.UsePlatformNotification() {
					err := t.platformInterface.SendNotification(&adapter.Notification{
						Identifier: "tailscale-authentication",
						TypeName:   "Tailscale Authentication Notifications",
						TypeID:     10,
						Title:      "Tailscale Authentication",
						Body:       F.ToString("Tailscale outbound[", t.Tag(), "] is waiting for authentication."),
						OpenURL:    authURL,
					})
					if err != nil {
						t.logger.Error("send authentication notification: ", err)
					}
				}
			case ipn.Running.String():
				t.syncLocalAddresses()
				reportedAuthURL = ""
				t.readyAccess.Lock()
				t.authURL = ""
				t.cycleError = nil
				if !exitNodePending {
					t.exitNodeApplied = true
				}
				t.readyAccess.Unlock()
				if exitNodePending {
					tryApplyExitNode()
				}
				if t.isReadyForDestination(M.Socksaddr{}, true) {
					t.maybeMarkReady()
				}
				t.notifyReadyUpdated()
			default:
				t.updateBlockedAuthURL(status.BackendState, status.AuthURL)
			}
			return true
		})
		if ctx.Err() != nil {
			return
		}
		if busError != "" {
			t.logger.Warn("restarting state watcher: ", busError)
		} else {
			t.logger.Warn("state watcher stopped unexpectedly, restarting")
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(time.Second):
		}
	}
}

func (t *Endpoint) editPrefs(sshEnabled bool) error {
	perfs := &ipn.MaskedPrefs{
		Prefs: ipn.Prefs{
			RouteAll:        t.acceptRoutes,
			AdvertiseRoutes: t.advertiseRoutes,
			RunSSH:          sshEnabled,
		},
		RouteAllSet:                   true,
		ExitNodeIPSet:                 true,
		AdvertiseRoutesSet:            true,
		RunSSHSet:                     true,
		RelayServerPortSet:            true,
		RelayServerStaticEndpointsSet: true,
	}
	if t.advertiseExitNode {
		perfs.AdvertiseRoutes = append(perfs.AdvertiseRoutes, tsaddr.ExitRoutes()...)
	}
	if t.relayServerPort != nil {
		perfs.RelayServerPort = t.relayServerPort
	}
	if len(t.relayServerStaticEndpoints) > 0 {
		perfs.RelayServerStaticEndpoints = t.relayServerStaticEndpoints
	}
	_, err := t.server.ExportLocalBackend().EditPrefs(perfs)
	if err != nil {
		return E.Cause(err, "update prefs")
	}
	return nil
}

func (t *Endpoint) applyExitNode() error {
	status, err := common.Must1(t.server.LocalClient()).Status(t.ctx)
	if err != nil {
		return err
	}
	perfs := &ipn.MaskedPrefs{
		Prefs: ipn.Prefs{
			ExitNodeAllowLANAccess: t.exitNodeAllowLANAccess,
		},
		ExitNodeIPSet:             true,
		ExitNodeAllowLANAccessSet: true,
	}
	err = perfs.SetExitNodeIP(t.exitNode, status)
	if err != nil {
		return err
	}
	_, err = t.server.ExportLocalBackend().EditPrefs(perfs)
	return err
}

func (t *Endpoint) SetTailscaleExitNode(ctx context.Context, stableID string) error {
	if !t.started.Load() {
		return E.New("Tailscale is not ready yet")
	}
	if t.advertiseExitNode && stableID != "" {
		return E.New("cannot advertise an exit node and use an exit node at the same time")
	}
	perfs := &ipn.MaskedPrefs{
		Prefs: ipn.Prefs{
			ExitNodeID:             tailcfg.StableNodeID(stableID),
			ExitNodeAllowLANAccess: t.exitNodeAllowLANAccess,
		},
		ExitNodeIDSet:             true,
		ExitNodeIPSet:             true,
		ExitNodeAllowLANAccessSet: true,
	}
	if stableID != "" {
		status, err := common.Must1(t.server.LocalClient()).Status(ctx)
		if err != nil {
			return E.Cause(err, "get tailscale status")
		}
		found := false
		for _, peer := range status.Peer {
			if peer.ID != tailcfg.StableNodeID(stableID) {
				continue
			}
			if !peer.ExitNodeOption {
				return E.New("peer does not offer exit node: ", stableID)
			}
			found = true
			break
		}
		if !found {
			return E.New("peer not found: ", stableID)
		}
	}
	_, err := t.server.ExportLocalBackend().EditPrefs(perfs)
	if err != nil {
		return E.Cause(err, "update prefs")
	}
	return nil
}

func (t *Endpoint) Logout(ctx context.Context) error {
	if !t.started.Load() {
		return E.New("Tailscale is not ready yet")
	}
	err := common.Must1(t.server.LocalClient()).Logout(ctx)
	if err != nil {
		return E.Cause(err, "tailscale logout")
	}
	if t.exitNode != "" {
		t.readyAccess.Lock()
		t.exitNodeApplied = false
		t.readyAccess.Unlock()
		t.notifyReadyUpdated()
	}
	// LocalBackend.Logout deletes the profile and restarts the backend with
	// empty preferences, and only tsnet.Server.Start performs the login
	// bootstrap, so redo it here to obtain a new auth URL.
	localBackend := t.server.ExportLocalBackend()
	prefs := ipn.NewPrefs()
	prefs.Hostname = t.server.Hostname
	prefs.WantRunning = true
	prefs.ControlURL = t.server.ControlURL
	prefs.AdvertiseTags = t.server.AdvertiseTags
	err = localBackend.Start(ipn.Options{UpdatePrefs: prefs})
	if err != nil {
		return E.Cause(err, "restart backend")
	}
	err = t.editPrefs(t.sshServerInstance != nil)
	if err != nil {
		return err
	}
	err = localBackend.StartLoginInteractive(ctx)
	if err != nil {
		return E.Cause(err, "start interactive login")
	}
	return nil
}

func (t *Endpoint) MultiplexEnabled() bool {
	return true
}

func (t *Endpoint) InterfaceUpdated(ctx context.Context) {
	if !t.started.Load() {
		return
	}
	netMon, loaded := t.server.Sys().NetMon.GetOK()
	if loaded && netMon != nil {
		netMon.InjectEvent()
	}
}

func (t *Endpoint) tailscaleIPs() (netip.Addr, netip.Addr) {
	if t.testLocalIPs != nil {
		return t.testLocalIPs()
	}
	if t.server != nil {
		return t.server.TailscaleIPs()
	}
	return netip.Addr{}, netip.Addr{}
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

func (t *Endpoint) handleBackendStateNotify(state ipn.State) {
	if state == ipn.NoState || state == ipn.NeedsLogin || state == ipn.Stopped || (t.systemInterface && state != ipn.Running) {
		t.invalidateLocalAddresses()
		return
	}
	if state == ipn.Running {
		t.syncLocalAddresses()
	}
}

func (t *Endpoint) handleSelfChangeNotify(selfNode *tailcfg.Node) {
	if selfNode == nil {
		t.syncLocalAddresses()
		return
	}
	addrs := make([]netip.Addr, 0, len(selfNode.Addresses))
	for _, prefix := range selfNode.Addresses {
		addr := prefix.Addr().Unmap()
		if !addr.IsValid() || tsaddr.TailscaleViaRange().Contains(addr) {
			continue
		}
		addrs = append(addrs, addr)
	}
	snapshot := endpoint.BuildLocalAddressesFromAddrs(addrs, t.systemInterface)
	t.localAddrAccess.Lock()
	if len(snapshot.Addresses) == 0 {
		t.localAddrVersion.Add(1)
		if len(t.lastLocalAddrs) > 0 {
			t.lastLocalAddrs = nil
			t.localAddrGen++
		}
	} else if !slices.Equal(t.lastLocalAddrs, snapshot.Addresses) {
		t.localAddrVersion.Add(1)
		t.localAddrGen++
		t.lastLocalAddrs = slices.Clone(snapshot.Addresses)
	}
	t.localAddrAccess.Unlock()
}

func (t *Endpoint) syncLocalAddresses() {
	_ = t.LocalAddresses()
}

func (t *Endpoint) LocalAddresses() adapter.EndpointLocalAddresses {
	for range 2 {
		if !t.started.Load() {
			return adapter.EndpointLocalAddresses{}
		}
		versionBefore := t.localAddrVersion.Load()
		if t.testBackendState != nil {
			state := t.testBackendState()
			if state == ipn.NoState || state == ipn.NeedsLogin || state == ipn.Stopped || (t.systemInterface && state != ipn.Running) {
				t.invalidateLocalAddresses()
				return adapter.EndpointLocalAddresses{}
			}
		}
		var addrs []netip.Addr
		if localBackend := t.localBackend.Load(); localBackend != nil {
			state := localBackend.State()
			if state == ipn.NoState || state == ipn.NeedsLogin || state == ipn.Stopped || (t.systemInterface && state != ipn.Running) {
				t.invalidateLocalAddresses()
				return adapter.EndpointLocalAddresses{}
			}
			if netMap := localBackend.NetMapNoPeers(); netMap != nil && netMap.SelfNode.Valid() {
				selfAddrs := netMap.SelfNode.Addresses()
				addrs = make([]netip.Addr, 0, selfAddrs.Len())
				for i := range selfAddrs.Len() {
					addr := selfAddrs.At(i).Addr().Unmap()
					if addr.IsValid() && !tsaddr.TailscaleViaRange().Contains(addr) {
						addrs = append(addrs, addr)
					}
				}
			}
		}
		if len(addrs) == 0 {
			addr4, addr6 := t.tailscaleIPs()
			if addr4.IsValid() && !tsaddr.TailscaleViaRange().Contains(addr4.Unmap()) {
				addrs = append(addrs, addr4)
			}
			if addr6.IsValid() && !tsaddr.TailscaleViaRange().Contains(addr6.Unmap()) {
				addrs = append(addrs, addr6)
			}
		}
		snapshot := endpoint.BuildLocalAddressesFromAddrs(addrs, t.systemInterface)
		t.localAddrAccess.Lock()
		if !t.started.Load() {
			t.localAddrAccess.Unlock()
			return adapter.EndpointLocalAddresses{}
		}
		if t.localAddrVersion.Load() != versionBefore {
			t.localAddrAccess.Unlock()
			continue
		}
		if !slices.Equal(t.lastLocalAddrs, snapshot.Addresses) {
			t.localAddrVersion.Add(1)
			t.localAddrGen++
			t.lastLocalAddrs = slices.Clone(snapshot.Addresses)
		}
		if len(snapshot.Addresses) > 0 {
			snapshot.Generation = t.localAddrGen
		}
		t.localAddrAccess.Unlock()
		return snapshot
	}
	return adapter.EndpointLocalAddresses{}
}

type tailscaleAddressDialer struct {
	ep        *Endpoint
	usedLocal atomic.Bool
}

func (d *tailscaleAddressDialer) DialContext(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, error) {
	conn, isLocal, err := d.ep.dialAddressWithLocal(ctx, network, destination)
	d.usedLocal.Store(err == nil && isLocal)
	return conn, err
}

func (d *tailscaleAddressDialer) ListenPacket(ctx context.Context, destination M.Socksaddr) (net.PacketConn, error) {
	return d.ep.listenPacketWithAddress(ctx, destination)
}

func (t *Endpoint) DialContext(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, error) {
	switch network {
	case N.NetworkTCP:
		t.logger.InfoContext(ctx, "outbound connection to ", destination)
	case N.NetworkUDP:
		t.logger.InfoContext(ctx, "outbound packet connection to ", destination)
	}
	if err := endpoint.CheckDirectSelf(ctx, t.startup.Node()); err != nil {
		return nil, err
	}
	if conn, handled, err := endpoint.TryLocalDial(ctx, t.ctx, t, network, destination); handled {
		return conn, err
	}
	if destination.IsDomain() {
		waitReady := t.waitReady
		if t.testWaitReady != nil {
			waitReady = t.testWaitReady
		}
		if err := waitReady(ctx, M.Socksaddr{}, false); err != nil {
			return nil, err
		}
		destinationAddresses, err := t.dnsRouter.Lookup(ctx, destination.Fqdn, t.innerDNSQueryOptions)
		if err != nil {
			return nil, err
		}
		tsDialer := &tailscaleAddressDialer{ep: t}
		localDialer := endpoint.NewLocalAwareDialer(t.ctx, t, tsDialer)
		return N.DialSerial(ctx, localDialer, network, destination, destinationAddresses)
	}
	conn, _, err := t.dialAddressWithLocal(ctx, network, destination)
	return conn, err
}

func (t *Endpoint) dialAddressWithLocal(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, bool, error) {
	waitReady := t.waitReady
	if t.testWaitReady != nil {
		waitReady = t.testWaitReady
	}
	if err := waitReady(ctx, destination, true); err != nil {
		return nil, false, err
	}
	if conn, handled, err := endpoint.TryLocalDial(ctx, t.ctx, t, network, destination); handled {
		return conn, err == nil, err
	}
	if t.systemDialer != nil {
		conn, err := t.systemDialer.DialContext(ctx, network, destination)
		return conn, false, err
	}
	addr4, addr6 := t.server.TailscaleIPs()
	remoteAddr := tcpip.FullAddress{
		NIC:  1,
		Port: destination.Port,
		Addr: addressFromAddr(destination.Addr),
	}
	var localAddr tcpip.FullAddress
	var networkProtocol tcpip.NetworkProtocolNumber
	if destination.IsIPv4() {
		if !addr4.IsValid() {
			return nil, false, E.New("missing Tailscale IPv4 address")
		}
		networkProtocol = header.IPv4ProtocolNumber
		localAddr = tcpip.FullAddress{
			NIC:  1,
			Addr: addressFromAddr(addr4),
		}
	} else {
		if !addr6.IsValid() {
			return nil, false, E.New("missing Tailscale IPv6 address")
		}
		networkProtocol = header.IPv6ProtocolNumber
		localAddr = tcpip.FullAddress{
			NIC:  1,
			Addr: addressFromAddr(addr6),
		}
	}
	switch N.NetworkName(network) {
	case N.NetworkTCP:
		tcpConn, err := gonet.DialTCPWithBind(ctx, t.stack, localAddr, remoteAddr, networkProtocol)
		if err != nil {
			return nil, false, err
		}
		return tcpConn, false, nil
	case N.NetworkUDP:
		udpConn, err := gonet.DialUDP(t.stack, &localAddr, &remoteAddr, networkProtocol)
		if err != nil {
			return nil, false, err
		}
		return udpConn, false, nil
	default:
		return nil, false, E.Extend(N.ErrUnknownNetwork, network)
	}
}

func (t *Endpoint) listenPacketWithAddress(ctx context.Context, destination M.Socksaddr) (net.PacketConn, error) {
	conn, _, err := t.listenPacketWithAddressLocal(ctx, destination)
	return conn, err
}

func (t *Endpoint) listenPacketWithAddressLocal(ctx context.Context, destination M.Socksaddr) (net.PacketConn, bool, error) {
	waitReady := t.waitReady
	if t.testWaitReady != nil {
		waitReady = t.testWaitReady
	}
	if err := waitReady(ctx, destination, true); err != nil {
		return nil, false, err
	}
	if packetConn, _, handled, err := endpoint.TryLocalListenPacket(ctx, t.ctx, t, destination); handled {
		return packetConn, err == nil, err
	}
	if t.systemDialer != nil {
		conn, err := t.systemDialer.ListenPacket(ctx, destination)
		return conn, false, err
	}
	addr4, addr6 := t.server.TailscaleIPs()
	bind := tcpip.FullAddress{
		NIC: 1,
	}
	var networkProtocol tcpip.NetworkProtocolNumber
	if destination.IsIPv4() {
		if !addr4.IsValid() {
			return nil, false, E.New("missing Tailscale IPv4 address")
		}
		networkProtocol = header.IPv4ProtocolNumber
		bind.Addr = addressFromAddr(addr4)
	} else {
		if !addr6.IsValid() {
			return nil, false, E.New("missing Tailscale IPv6 address")
		}
		networkProtocol = header.IPv6ProtocolNumber
		bind.Addr = addressFromAddr(addr6)
	}
	udpConn, err := gonet.DialUDP(t.stack, &bind, nil, networkProtocol)
	if err != nil {
		return nil, false, err
	}
	return udpConn, false, nil
}

func (t *Endpoint) ListenPacketWithDestination(ctx context.Context, destination M.Socksaddr) (net.PacketConn, netip.Addr, error) {
	t.logger.InfoContext(ctx, "outbound packet connection to ", destination)
	if err := endpoint.CheckDirectSelf(ctx, t.startup.Node()); err != nil {
		return nil, netip.Addr{}, err
	}
	if packetConn, destinationAddress, handled, err := endpoint.TryLocalListenPacket(ctx, t.ctx, t, destination); handled {
		return packetConn, destinationAddress, err
	}
	if destination.IsDomain() {
		waitReady := t.waitReady
		if t.testWaitReady != nil {
			waitReady = t.testWaitReady
		}
		if err := waitReady(ctx, M.Socksaddr{}, false); err != nil {
			return nil, netip.Addr{}, err
		}
		destinationAddresses, err := t.dnsRouter.Lookup(ctx, destination.Fqdn, t.innerDNSQueryOptions)
		if err != nil {
			return nil, netip.Addr{}, err
		}
		if len(destinationAddresses) == 0 {
			return nil, netip.Addr{}, E.New("empty destination addresses for ", destination.Fqdn)
		}
		var errors []error
		for _, address := range destinationAddresses {
			target := M.SocksaddrFrom(address, destination.Port)
			if packetConn, destinationAddress, handled, packetErr := endpoint.TryLocalListenPacket(ctx, t.ctx, t, target); handled {
				if packetErr == nil {
					return packetConn, destinationAddress, nil
				}
				errors = append(errors, packetErr)
				continue
			}
			packetConn, isLocal, packetErr := t.listenPacketWithAddressLocal(ctx, target)
			if packetErr == nil {
				if isLocal {
					return packetConn, address.Unmap(), nil
				}
				return endpoint.WrapRemotePacketConn(t.logger, t, packetConn), address, nil
			}
			errors = append(errors, packetErr)
		}
		return nil, netip.Addr{}, E.Errors(errors...)
	}
	packetConn, isLocal, err := t.listenPacketWithAddressLocal(ctx, destination)
	if err != nil {
		return nil, netip.Addr{}, err
	}
	if isLocal {
		return packetConn, destination.Addr.Unmap(), nil
	}
	if destination.IsIP() {
		return endpoint.WrapRemotePacketConn(t.logger, t, packetConn), destination.Addr, nil
	}
	return endpoint.WrapRemotePacketConn(t.logger, t, packetConn), netip.Addr{}, nil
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

func (t *Endpoint) NewConnectionEx(ctx context.Context, conn net.Conn, source M.Socksaddr, destination M.Socksaddr, onClose N.CloseHandlerFunc) {
	if !t.startup.InboundReady() {
		N.CloseOnHandshakeFailure(conn, onClose, E.New("Tailscale inbound is not ready yet"))
		return
	}
	var metadata adapter.InboundContext
	metadata.Inbound = t.Tag()
	metadata.InboundType = t.Type()
	metadata.Source = source
	destinationAddress := tsaddr.UnmapVia(destination.Addr)
	if destinationAddress != destination.Addr {
		destination.Addr = destinationAddress
	} else {
		addr4, addr6 := t.tailscaleIPs()
		switch destination.Addr {
		case addr4:
			metadata.OriginDestination = destination
			destination.Addr = netip.AddrFrom4([4]uint8{127, 0, 0, 1})
		case addr6:
			metadata.OriginDestination = destination
			destination.Addr = netip.IPv6Loopback()
		}
	}
	metadata.Destination = destination
	t.logger.InfoContext(ctx, "inbound connection from ", source)
	t.logger.InfoContext(ctx, "inbound connection to ", metadata.Destination)
	t.router.RouteConnectionEx(ctx, conn, metadata, onClose)
}

func (t *Endpoint) NewPacketConnectionEx(ctx context.Context, conn N.PacketConn, source M.Socksaddr, destination M.Socksaddr, onClose N.CloseHandlerFunc) {
	if !t.startup.InboundReady() {
		N.CloseOnHandshakeFailure(conn, onClose, E.New("Tailscale inbound is not ready yet"))
		return
	}
	var metadata adapter.InboundContext
	metadata.Inbound = t.Tag()
	metadata.InboundType = t.Type()
	metadata.Source = source
	originDestination := destination
	destinationAddress := tsaddr.UnmapVia(destination.Addr)
	if destinationAddress != destination.Addr {
		destination.Addr = destinationAddress
	} else {
		addr4, addr6 := t.tailscaleIPs()
		switch destination.Addr {
		case addr4:
			destination.Addr = netip.AddrFrom4([4]uint8{127, 0, 0, 1})
		case addr6:
			destination.Addr = netip.IPv6Loopback()
		}
	}
	if destination != originDestination {
		metadata.OriginDestination = originDestination
		conn = bufio.NewNATPacketConn(bufio.NewNetPacketConn(conn), originDestination, destination)
	}
	metadata.Destination = destination
	t.logger.InfoContext(ctx, "inbound packet connection from ", source)
	t.logger.InfoContext(ctx, "inbound packet connection to ", metadata.Destination)
	ctx, conn = canceler.NewPacketConn(ctx, conn, t.udpTimeout)
	t.router.RoutePacketConnectionEx(ctx, conn, metadata, onClose)
}

func (t *Endpoint) PreferredDomain(metadata *adapter.InboundContext, domain string) bool {
	domains := t.domains.Load()
	if domains == nil {
		return false
	}
	canonicalDomain := mDNS.CanonicalName(domain)
	if slices.Contains(domains.searchDomains, canonicalDomain) {
		return true
	}
	var magicHosts nDNSResolver.MagicDNSHosts
	if t.started.Load() {
		magicHosts = t.server.ExportLocalBackend().ExportMagicDNSHosts()
	}
	return domains.match(magicHosts, canonicalDomain, !strings.Contains(domain, "."))
}

func (t *Endpoint) PreferredAddress(metadata *adapter.InboundContext, address netip.Addr) bool {
	if !t.started.Load() {
		return false
	}
	peer, found := t.server.ExportLocalBackend().PeerForIP(address)
	return found && !peer.IsSelf && peer.Route.Bits() > 0
}

func (t *Endpoint) Server() *tsnet.Server {
	return t.server
}

func (t *Endpoint) onReconfig(cfg *wgcfg.Config, routerCfg *router.Config, dnsCfg *tsDNS.Config) {
	if cfg == nil || dnsCfg == nil {
		return
	}
	// The engine invokes the listener on every Reconfig call, including
	// unchanged ones: SSH policy lives only in the netmap, outside the
	// three configs, so the SSH hook must run before the change check.
	if sshHook := t.sshReconfigHook.Load(); sshHook != nil {
		(*sshHook)(cfg, routerCfg, dnsCfg)
	}
	if t.cfg != nil && reflect.DeepEqual(t.cfg, cfg) &&
		t.routerCfg != nil && reflect.DeepEqual(t.routerCfg, routerCfg) &&
		t.dnsCfg != nil && reflect.DeepEqual(t.dnsCfg, dnsCfg) {
		return
	}
	t.cfg = cfg
	t.routerCfg = routerCfg
	t.dnsCfg = dnsCfg

	domains := newTailnetDomains(dnsCfg)
	t.domains.Store(&domains)

	if t.onReconfigHook != nil {
		t.onReconfigHook(cfg, routerCfg, dnsCfg)
	}
}

func addressFromAddr(destination netip.Addr) tcpip.Address {
	if destination.Is6() {
		return tcpip.AddrFrom16(destination.As16())
	} else {
		return tcpip.AddrFrom4(destination.As4())
	}
}

type cancelOnCloseReadCloser struct {
	io.ReadCloser
	cleanup func()
}

func (c *cancelOnCloseReadCloser) Close() error {
	err := c.ReadCloser.Close()
	c.cleanup()
	return err
}

type closeAwareRoundTripper struct {
	closeCtx context.Context
	base     http.RoundTripper
}

func (r *closeAwareRoundTripper) RoundTrip(req *http.Request) (*http.Response, error) {
	ctx, cancel := context.WithCancel(req.Context())
	stop := context.AfterFunc(r.closeCtx, cancel)
	cleanup := func() {
		stop()
		cancel()
	}
	resp, err := r.base.RoundTrip(req.WithContext(ctx))
	if err != nil {
		cleanup()
		return nil, err
	}
	if resp != nil && resp.Body != nil {
		resp.Body = &cancelOnCloseReadCloser{ReadCloser: resp.Body, cleanup: cleanup}
	} else {
		cleanup()
	}
	return resp, nil
}

func (r *closeAwareRoundTripper) CloseIdleConnections() {
	if closer, ok := r.base.(interface{ CloseIdleConnections() }); ok {
		closer.CloseIdleConnections()
	}
}

type endpointDialer struct {
	N.Dialer
	logger   logger.ContextLogger
	endpoint *Endpoint
}

func (d *endpointDialer) DialContext(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, error) {
	switch N.NetworkName(network) {
	case N.NetworkTCP:
		d.logger.InfoContext(ctx, "output connection to ", destination)
	case N.NetworkUDP:
		d.logger.InfoContext(ctx, "output packet connection to ", destination)
	}
	conn, err := d.Dialer.DialContext(ctx, network, destination)
	if err != nil {
		if endpoint.IsStartupFastFailError(err) {
			d.endpoint.setCycleError(err)
		}
		return nil, err
	}
	return conn, nil
}

func (d *endpointDialer) ListenPacket(ctx context.Context, destination M.Socksaddr) (net.PacketConn, error) {
	d.logger.InfoContext(ctx, "output packet connection")
	conn, err := d.Dialer.ListenPacket(ctx, destination)
	if err != nil {
		if endpoint.IsStartupFastFailError(err) {
			d.endpoint.setCycleError(err)
		}
		return nil, err
	}
	return conn, nil
}

type dnsConfigurtor struct {
	baseConfig tsDNS.OSConfig
}

func (c *dnsConfigurtor) SetDNS(cfg tsDNS.OSConfig) error {
	c.baseConfig = cfg
	return nil
}

func (c *dnsConfigurtor) SupportsSplitDNS() bool {
	return true
}

func (c *dnsConfigurtor) GetBaseConfig() (tsDNS.OSConfig, error) {
	return c.baseConfig, nil
}

func (c *dnsConfigurtor) Close() error {
	return nil
}

type peerDNSQueryHandler Endpoint

func (t *peerDNSQueryHandler) HandlePeerDNSQuery(ctx context.Context, query []byte, sourceAddress netip.AddrPort, allowName func(name string) bool) ([]byte, error) {
	var message mDNS.Msg
	err := message.Unpack(query)
	if err != nil {
		return nil, err
	}
	if !t.startup.InboundReady() {
		return dns.FixedResponseStatus(&message, mDNS.RcodeRefused).Pack()
	}
	for _, question := range message.Question {
		if allowName != nil && !allowName(question.Name) {
			return dns.FixedResponseStatus(&message, mDNS.RcodeRefused).Pack()
		}
	}
	var metadata adapter.InboundContext
	metadata.Inbound = t.Tag()
	metadata.InboundType = t.Type()
	metadata.Source = M.SocksaddrFromNetIP(sourceAddress)
	response, err := t.dnsRouter.Exchange(adapter.WithContext(ctx, &metadata), &message, adapter.DNSQueryOptions{})
	if err != nil {
		if !R.IsRejected(err) && !E.IsClosedOrCanceled(err) {
			t.logger.ErrorContext(ctx, E.Cause(err, "process peer DNS query"))
		}
		return nil, err
	}
	compressedResponse := response.Copy()
	compressedResponse.Compress = true
	return compressedResponse.Pack()
}

type selfBypassPacketConn struct {
	nettype.PacketConn
	cleanup func()
	once    sync.Once
}

func (c *selfBypassPacketConn) Close() error {
	c.once.Do(func() {
		if c.cleanup != nil {
			c.cleanup()
		}
	})
	return c.PacketConn.Close()
}

type globalNetmonHookEntry struct {
	id              uint64
	interfaceGetter func() ([]netmon.Interface, error)
	defaultRoute    func() (netmon.DefaultRouteDetails, error)
}

type globalNetnsHookEntry struct {
	id           uint64
	controlFunc  control.Func
	listenPacket func(ctx context.Context, network, address string) (nettype.PacketConn, error)
}

var (
	globalHookAccess      sync.Mutex
	globalHookNextID      uint64
	globalNetmonHookStack []globalNetmonHookEntry
	globalNetnsHookStack  []globalNetnsHookEntry
)

func init() {
	// netmon.RegisterInterfaceGetter writes a non-atomic package variable read
	// without locks by netmon.GetInterfaceList. Installing a single immutable
	// dispatcher at init time keeps hot-replace and rollback race-free while
	// preserving system net.Interfaces enumeration when no endpoint is active.
	netmon.RegisterInterfaceGetter(dispatchGlobalNetmonInterfaces)
}

func dispatchGlobalNetmonInterfaces() ([]netmon.Interface, error) {
	globalHookAccess.Lock()
	var getter func() ([]netmon.Interface, error)
	if len(globalNetmonHookStack) > 0 {
		getter = globalNetmonHookStack[len(globalNetmonHookStack)-1].interfaceGetter
	}
	globalHookAccess.Unlock()
	if getter != nil {
		return getter()
	}
	ifs, err := net.Interfaces()
	if err != nil {
		return nil, err
	}
	ret := make([]netmon.Interface, len(ifs))
	for i := range ifs {
		ret[i].Interface = &ifs[i]
	}
	return ret, nil
}

func registerGlobalNetmonHooks(
	interfaceGetter func() ([]netmon.Interface, error),
	defaultRoute func() (netmon.DefaultRouteDetails, error),
) func() {
	globalHookAccess.Lock()
	globalHookNextID++
	id := globalHookNextID
	globalNetmonHookStack = append(globalNetmonHookStack, globalNetmonHookEntry{
		id:              id,
		interfaceGetter: interfaceGetter,
		defaultRoute:    defaultRoute,
	})
	applyGlobalNetmonHooksLocked()
	globalHookAccess.Unlock()

	var once sync.Once
	return func() {
		once.Do(func() {
			globalHookAccess.Lock()
			wasTop := len(globalNetmonHookStack) > 0 && globalNetmonHookStack[len(globalNetmonHookStack)-1].id == id
			globalNetmonHookStack = slices.DeleteFunc(globalNetmonHookStack, func(entry globalNetmonHookEntry) bool {
				return entry.id == id
			})
			if wasTop {
				applyGlobalNetmonHooksLocked()
			}
			globalHookAccess.Unlock()
		})
	}
}

func applyGlobalNetmonHooksLocked() {
	if len(globalNetmonHookStack) == 0 {
		netmon.SetDefaultRouteFunc(nil)
		return
	}
	top := globalNetmonHookStack[len(globalNetmonHookStack)-1]
	netmon.SetDefaultRouteFunc(top.defaultRoute)
}

func registerGlobalNetnsHooks(
	controlFunc control.Func,
	listenPacket func(ctx context.Context, network, address string) (nettype.PacketConn, error),
) func() {
	globalHookAccess.Lock()
	globalHookNextID++
	id := globalHookNextID
	globalNetnsHookStack = append(globalNetnsHookStack, globalNetnsHookEntry{
		id:           id,
		controlFunc:  controlFunc,
		listenPacket: listenPacket,
	})
	applyGlobalNetnsHooksLocked()
	globalHookAccess.Unlock()

	var once sync.Once
	return func() {
		once.Do(func() {
			globalHookAccess.Lock()
			wasTop := len(globalNetnsHookStack) > 0 && globalNetnsHookStack[len(globalNetnsHookStack)-1].id == id
			globalNetnsHookStack = slices.DeleteFunc(globalNetnsHookStack, func(entry globalNetnsHookEntry) bool {
				return entry.id == id
			})
			if wasTop {
				applyGlobalNetnsHooksLocked()
			}
			globalHookAccess.Unlock()
		})
	}
}

func applyGlobalNetnsHooksLocked() {
	if len(globalNetnsHookStack) == 0 {
		netns.SetControlFunc(nil)
		netns.SetListenPacketFunc(nil)
		return
	}
	top := globalNetnsHookStack[len(globalNetnsHookStack)-1]
	netns.SetControlFunc(top.controlFunc)
	netns.SetListenPacketFunc(top.listenPacket)
}
