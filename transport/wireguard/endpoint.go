package wireguard

import (
	"context"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"net"
	"net/netip"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/sagernet/sing-box/adapter/endpoint"
	"github.com/sagernet/sing-box/common/dialer"
	"github.com/sagernet/sing-box/service/powerreport"
	"github.com/sagernet/sing-tun"
	"github.com/sagernet/sing/common"
	E "github.com/sagernet/sing/common/exceptions"
	F "github.com/sagernet/sing/common/format"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"github.com/sagernet/sing/common/x/list"
	"github.com/sagernet/sing/service"
	"github.com/sagernet/sing/service/pause"
	"github.com/sagernet/wireguard-go/conn"
	"github.com/sagernet/wireguard-go/device"

	"go4.org/netipx"
)

const networkPauseGracePeriod = time.Second

var errNetworkPaused = E.New("network is paused")

type Endpoint struct {
	options                EndpointOptions
	peers                  []peerConfig
	ipcConf                string
	allowedAddress         []netip.Prefix
	tunDevice              Device
	returnDevice           *returnDeviceWrapper
	device                 atomic.Pointer[device.Device]
	clientBind             atomic.Pointer[ClientBind]
	allowedIPs             *device.AllowedIPs
	egressPool             *tun.UDPEgressPool
	pause                  pause.Manager
	pauseCallback          *list.Element[pause.Callback]
	stateAccess            sync.Mutex
	idle                   atomic.Bool
	bindUpdateFailed       bool
	bindUpdateFailedAtomic atomic.Bool
	wakeInFlight           atomic.Bool
	pauseAccess            sync.Mutex
	pauseUpdated           chan struct{}
	startAccess            sync.Mutex
	deviceStarted          bool
	cycleAccess            sync.Mutex
	cycleErrors            map[device.NoisePublicKey]cycleErrorEntry
	peerResolved           map[device.NoisePublicKey]bool
	bindConnected          bool
	bindStartupError       cycleErrorEntry
	cycleUpdated           chan struct{}
	resolveCtx             context.Context
	resolveCancel          context.CancelFunc
	done                   chan struct{}
	closeOnce              sync.Once
	closeErr               error
}

func NewEndpoint(options EndpointOptions) (*Endpoint, error) {
	if options.PrivateKey == "" {
		return nil, E.New("missing private key")
	}
	privateKeyBytes, err := base64.StdEncoding.DecodeString(options.PrivateKey)
	if err != nil {
		return nil, E.Cause(err, "decode private key")
	}
	privateKey := hex.EncodeToString(privateKeyBytes)
	ipcConf := "private_key=" + privateKey
	if options.ListenPort != 0 {
		ipcConf += "\nlisten_port=" + F.ToString(options.ListenPort)
	}
	var peers []peerConfig
	for peerIndex, rawPeer := range options.Peers {
		peer := peerConfig{
			allowedIPs: rawPeer.AllowedIPs,
			keepalive:  rawPeer.PersistentKeepaliveInterval,
		}
		if rawPeer.Endpoint.Addr.IsValid() {
			peer.endpoint = rawPeer.Endpoint.AddrPort()
		} else if rawPeer.Endpoint.IsDomain() {
			peer.destination = rawPeer.Endpoint
		}
		publicKeyBytes, err := base64.StdEncoding.DecodeString(rawPeer.PublicKey)
		if err != nil {
			return nil, E.Cause(err, "decode public key for peer ", peerIndex)
		}
		if len(publicKeyBytes) != device.NoisePublicKeySize {
			return nil, E.New("invalid public key for peer ", peerIndex, ", required ", device.NoisePublicKeySize, " bytes, got ", len(publicKeyBytes))
		}
		peer.publicKey = device.NoisePublicKey(publicKeyBytes)
		if rawPeer.PreSharedKey != "" {
			preSharedKeyBytes, err := base64.StdEncoding.DecodeString(rawPeer.PreSharedKey)
			if err != nil {
				return nil, E.Cause(err, "decode pre shared key for peer ", peerIndex)
			}
			peer.preSharedKeyHex = hex.EncodeToString(preSharedKeyBytes)
		}
		if len(rawPeer.AllowedIPs) == 0 {
			return nil, E.New("missing allowed ips for peer ", peerIndex)
		}
		if len(rawPeer.Reserved) > 0 {
			if len(rawPeer.Reserved) != 3 {
				return nil, E.New("invalid reserved value for peer ", peerIndex, ", required 3 bytes, got ", len(rawPeer.Reserved))
			}
			copy(peer.reserved[:], rawPeer.Reserved[:])
		}
		peers = append(peers, peer)
	}
	var allowedPrefixBuilder netipx.IPSetBuilder
	for _, peer := range options.Peers {
		for _, prefix := range peer.AllowedIPs {
			allowedPrefixBuilder.AddPrefix(prefix)
		}
	}
	allowedIPSet, err := allowedPrefixBuilder.IPSet()
	if err != nil {
		return nil, err
	}
	allowedAddresses := allowedIPSet.Prefixes()
	if options.MTU == 0 {
		options.MTU = 1408
	}
	resolveCtx, resolveCancel := context.WithCancel(options.Context)
	return &Endpoint{
		options:        options,
		peers:          peers,
		ipcConf:        ipcConf,
		allowedAddress: allowedAddresses,
		pauseUpdated:   make(chan struct{}),
		cycleErrors:    make(map[device.NoisePublicKey]cycleErrorEntry),
		peerResolved:   make(map[device.NoisePublicKey]bool),
		cycleUpdated:   make(chan struct{}),
		resolveCtx:     resolveCtx,
		resolveCancel:  resolveCancel,
		done:           make(chan struct{}),
	}, nil
}

func (e *Endpoint) Initialize(memoryPressure func() tun.MemoryPressure) error {
	options := e.options
	deviceOptions := DeviceOptions{
		TCPCongestionControl: options.TCPCongestionControl,
		Context:              options.Context,
		Logger:               options.Logger,
		System:               options.System,
		GSO:                  options.GSO,
		Handler:              options.Handler,
		UDPTimeout:           options.UDPTimeout,
		ICMPTimeout:          options.ICMPTimeout,
		UDPMapping:           options.UDPMapping,
		UDPFiltering:         options.UDPFiltering,
		UDPNATMax:            options.UDPNATMax,
		InterfaceFinder:      options.InterfaceFinder,
		MemoryPressure:       memoryPressure,
		CreateDialer:         options.CreateDialer,
		Name:                 options.Name,
		MTU:                  options.MTU,
		Address:              options.Address,
		AllowedAddress:       e.allowedAddress,
		OnSystemPacket:       options.OnSystemPacket,
	}
	tunDevice, err := NewDevice(deviceOptions)
	if err != nil {
		return E.Cause(err, "create WireGuard device")
	}
	e.tunDevice = tunDevice
	e.returnDevice = &returnDeviceWrapper{Device: tunDevice}
	return nil
}

func (e *Endpoint) HasDomainPeer() bool {
	return common.Any(e.peers, func(peer peerConfig) bool {
		return peer.destination.IsDomain()
	})
}

func (e *Endpoint) Start(postStart bool) error {
	if postStart != e.HasDomainPeer() {
		return nil
	}
	return e.StartDevice()
}

func (e *Endpoint) StartDevice() error {
	e.startAccess.Lock()
	defer e.startAccess.Unlock()
	if isDone(e.done) {
		return net.ErrClosed
	}
	if e.deviceStarted {
		return nil
	}
	var bind conn.Bind
	udpListener, isUDPListener := common.Cast[dialer.UDPListener](e.options.Dialer)
	if isUDPListener {
		listenerControl, egressEnabled := udpListener.UDPListenerControl()
		standardBind := conn.NewStdNetBind(listenerControl).(*conn.StdNetBind)
		standardBind.SetDisableGSO(e.options.DisableUDPGSO)
		if e.options.ListenPort == 0 && len(e.peers) == 1 && e.peers[0].endpoint.IsValid() {
			standardBind.SetSinglePeerMode()
		}
		if egressEnabled {
			egressPoolOptions := e.options.EgressPoolOptions
			egressPoolOptions.Control = listenerControl
			e.egressPool = tun.NewUDPEgressPool(egressPoolOptions)
			standardBind.SetEgressProvider(e.egressPool)
		}
		powerManager := service.FromContext[*powerreport.Manager](e.options.Context)
		if powerManager != nil {
			recorder := powerManager.Recorder()
			if recorder != nil {
				attribution := &powerreport.Attribution{Endpoint: e.options.Tag}
				counter := recorder.TrafficCounter(powerreport.TrafficEndpoint, e.options.Tag)
				standardBind.SetIOActivityFuncs(func(size int) {
					counter.CountIn(int64(size))
					recorder.Touch(powerreport.DirectionInbound, size, attribution)
				}, func(size int) {
					counter.CountOut(int64(size))
					recorder.Touch(powerreport.DirectionOutbound, size, attribution)
				})
			}
		}
		bind = standardBind
	} else {
		var (
			destination = M.Socksaddr{Addr: netip.IPv4Unspecified()}
			reserved    [3]uint8
		)
		if len(e.peers) == 1 {
			reserved = e.peers[0].reserved
			if e.peers[0].endpoint.IsValid() {
				destination = M.SocksaddrFromNetIP(e.peers[0].endpoint)
			}
		}
		bindDialer := &startupErrorDialer{
			Dialer:   e.options.Dialer,
			endpoint: e,
		}
		clientBind := NewClientBind(e.resolveCtx, e.options.Logger, bindDialer, destination, reserved)
		e.clientBind.Store(clientBind)
		bind = clientBind
	}
	if isUDPListener || len(e.peers) > 1 {
		for _, peer := range e.peers {
			if peer.endpoint.IsValid() && peer.reserved != [3]uint8{} {
				bind.SetReservedForEndpoint(peer.endpoint, peer.reserved)
			}
		}
	}
	err := e.tunDevice.Start()
	if err != nil {
		return err
	}
	logger := &device.Logger{
		Verbosef: func(format string, args ...any) {
			e.options.Logger.Debug(fmt.Sprintf(strings.ToLower(format), args...))
		},
		Errorf: func(format string, args ...any) {
			e.options.Logger.Error(fmt.Sprintf(strings.ToLower(format), args...))
		},
	}
	wgDevice := device.NewDevice(e.options.Context, e.returnDevice, bind, logger, e.options.Workers)
	domainPeers := make(map[device.NoisePublicKey]*peerConfig)
	for peerIndex, peer := range e.peers {
		if peer.destination.IsDomain() {
			domainPeers[peer.publicKey] = &e.peers[peerIndex]
		}
	}
	if len(domainPeers) > 0 {
		wgDevice.SetEndpointResolverFunc(func(publicKey device.NoisePublicKey) ([]conn.Endpoint, error) {
			peer, found := domainPeers[publicKey]
			if !found {
				return nil, nil
			}
			addresses, lookupErr := e.options.ResolvePeer(e.resolveCtx, peer.destination.Fqdn)
			if lookupErr != nil {
				if endpoint.IsStartupFastFailError(lookupErr) {
					e.setPeerCycleError(publicKey, lookupErr)
				}
				return nil, lookupErr
			}
			if len(addresses) > 0 {
				e.setPeerResolved(publicKey)
			} else {
				e.setPeerCycleError(publicKey, nil)
			}
			endpoints := make([]conn.Endpoint, 0, len(addresses))
			for _, address := range addresses {
				destination := netip.AddrPortFrom(address, peer.destination.Port)
				if peer.reserved != ([3]uint8{}) {
					bind.SetReservedForEndpoint(destination, peer.reserved)
				}
				endpoint, parseErr := bind.ParseEndpoint(destination.String())
				if parseErr != nil {
					return nil, parseErr
				}
				endpoints = append(endpoints, endpoint)
			}
			return endpoints, nil
		})
	}
	var ipcConf strings.Builder
	ipcConf.WriteString(e.ipcConf)
	for _, peer := range e.peers {
		ipcConf.WriteString(peer.GenerateIpcLines())
	}
	err = wgDevice.IpcSet(ipcConf.String())
	if err != nil {
		wgDevice.Close()
		return E.Cause(err, "setup wireguard: \n", ipcConf.String())
	}
	wgPeers := make([]*device.Peer, 0, len(e.peers))
	for _, peer := range e.peers {
		wgPeer, loaded := wgDevice.LookupActivePeer(peer.publicKey)
		if loaded {
			wgPeers = append(wgPeers, wgPeer)
		}
	}
	e.tunDevice.SetDevice(wgDevice, wgPeers)
	e.stateAccess.Lock()
	if isDone(e.done) {
		e.stateAccess.Unlock()
		wgDevice.Close()
		return net.ErrClosed
	}
	e.pause = service.FromContext[pause.Manager](e.options.Context)
	e.device.Store(wgDevice)
	if e.pause != nil {
		e.pauseCallback = e.pause.RegisterCallback(e.onPauseUpdated)
	}
	e.allowedIPs = wgDevice.AllowedIPs()
	e.deviceStarted = true
	if e.idle.Load() {
		wgDevice.Down()
	}
	e.stateAccess.Unlock()
	return nil
}

type cycleErrorEntry struct {
	err error
	at  time.Time
}

func (e *Endpoint) setPeerCycleError(publicKey device.NoisePublicKey, err error) {
	e.cycleAccess.Lock()
	if err == nil {
		delete(e.cycleErrors, publicKey)
	} else {
		e.cycleErrors[publicKey] = cycleErrorEntry{err: err, at: time.Now()}
	}
	close(e.cycleUpdated)
	e.cycleUpdated = make(chan struct{})
	e.cycleAccess.Unlock()
}

func (e *Endpoint) setPeerResolved(publicKey device.NoisePublicKey) {
	e.cycleAccess.Lock()
	e.peerResolved[publicKey] = true
	delete(e.cycleErrors, publicKey)
	close(e.cycleUpdated)
	e.cycleUpdated = make(chan struct{})
	e.cycleAccess.Unlock()
}

func (e *Endpoint) setBindStartupError(err error) {
	e.cycleAccess.Lock()
	if err == nil {
		e.bindConnected = true
		e.bindStartupError = cycleErrorEntry{}
	} else if !e.bindConnected {
		e.bindStartupError = cycleErrorEntry{err: err, at: time.Now()}
	}
	close(e.cycleUpdated)
	e.cycleUpdated = make(chan struct{})
	e.cycleAccess.Unlock()
}

func (e *Endpoint) CancelPeerResolution() {
	if e.resolveCancel != nil {
		e.resolveCancel()
	}
	if clientBind := e.clientBind.Load(); clientBind != nil {
		_ = clientBind.Shutdown()
	}
}

type startupErrorDialer struct {
	N.Dialer
	endpoint *Endpoint
}

func (d *startupErrorDialer) DialContext(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, error) {
	conn, err := d.Dialer.DialContext(ctx, network, destination)
	if err != nil {
		if endpoint.IsStartupFastFailError(err) {
			d.endpoint.setBindStartupError(err)
		}
		return nil, err
	}
	d.endpoint.setBindStartupError(nil)
	return conn, nil
}

func (d *startupErrorDialer) ListenPacket(ctx context.Context, destination M.Socksaddr) (net.PacketConn, error) {
	conn, err := d.Dialer.ListenPacket(ctx, destination)
	if err != nil {
		if endpoint.IsStartupFastFailError(err) {
			d.endpoint.setBindStartupError(err)
		}
		return nil, err
	}
	d.endpoint.setBindStartupError(nil)
	return conn, nil
}

func (d *startupErrorDialer) Upstream() any {
	return d.Dialer
}

func (e *Endpoint) peerCycleError(addr netip.Addr) (error, <-chan struct{}) {
	var targetPeer *peerConfig
	if peer := e.Lookup(addr); peer != nil {
		if wgDevice := e.device.Load(); wgDevice != nil {
			for i := range e.peers {
				if !e.peers[i].destination.IsDomain() {
					continue
				}
				if activePeer, loaded := wgDevice.LookupActivePeer(e.peers[i].publicKey); loaded && activePeer == peer {
					targetPeer = &e.peers[i]
					break
				}
			}
		}
	}
	hasClientBind := e.clientBind.Load() != nil
	e.cycleAccess.Lock()
	defer e.cycleAccess.Unlock()
	if hasClientBind && !e.bindConnected && e.bindStartupError.err != nil && time.Since(e.bindStartupError.at) < device.RekeyTimeout {
		return e.bindStartupError.err, e.cycleUpdated
	}
	if targetPeer != nil && !e.peerResolved[targetPeer.publicKey] {
		entry := e.cycleErrors[targetPeer.publicKey]
		// Only treat a recently recorded cycle error (within WireGuard's
		// handshake retransmit window) as active so a peer that later
		// recovers via inbound handshake is never permanently blocked.
		if entry.err != nil && time.Since(entry.at) < device.RekeyTimeout {
			return entry.err, e.cycleUpdated
		}
		return nil, e.cycleUpdated
	}
	if hasClientBind && !e.bindConnected {
		return nil, e.cycleUpdated
	}
	return nil, nil
}

func (e *Endpoint) withCycleWatch(ctx context.Context, addr netip.Addr) (context.Context, func()) {
	if !e.HasDomainPeer() && e.clientBind.Load() == nil {
		return ctx, func() {}
	}
	err, updated := e.peerCycleError(addr)
	if updated == nil {
		return ctx, func() {}
	}
	watchCtx, cancel := context.WithCancelCause(ctx)
	if err != nil {
		cancel(err)
		return watchCtx, func() { cancel(nil) }
	}
	stop := make(chan struct{})
	go func() {
		for {
			select {
			case <-stop:
				return
			case <-watchCtx.Done():
				return
			case <-updated:
				cycleErr, next := e.peerCycleError(addr)
				if cycleErr != nil {
					cancel(cycleErr)
					return
				}
				if next == nil {
					return
				}
				updated = next
			}
		}
	}()
	return watchCtx, func() {
		close(stop)
		cancel(nil)
	}
}

func (e *Endpoint) DialContext(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, error) {
	if !destination.Addr.IsValid() {
		return nil, E.Cause(os.ErrInvalid, "invalid non-IP destination")
	}
	if err := e.ensureDeviceStarted(ctx); err != nil {
		return nil, err
	}
	dialCtx, stopWatch := e.withCycleWatch(ctx, destination.Addr)
	defer stopWatch()
	conn, err := e.tunDevice.DialContext(dialCtx, network, destination)
	if err != nil {
		if cause := context.Cause(dialCtx); endpoint.IsStartupFastFailError(cause) {
			return nil, cause
		}
		return nil, err
	}
	return conn, nil
}

func (e *Endpoint) ListenPacket(ctx context.Context, destination M.Socksaddr) (net.PacketConn, error) {
	if !destination.Addr.IsValid() {
		return nil, E.Cause(os.ErrInvalid, "invalid non-IP destination")
	}
	if err := e.ensureDeviceStarted(ctx); err != nil {
		return nil, err
	}
	return e.tunDevice.ListenPacket(ctx, destination)
}

func (e *Endpoint) SetIdle(idle bool) {
	e.stateAccess.Lock()
	defer e.stateAccess.Unlock()
	wgDevice := e.device.Load()
	if wgDevice == nil {
		e.idle.Store(idle)
		return
	}
	if idle {
		if !e.idle.Swap(true) {
			e.setBindUpdateFailedLocked(false)
			if clientBind := e.clientBind.Load(); clientBind != nil {
				e.resetBindConnected()
				_ = clientBind.Close()
			}
			wgDevice.Down()
		}
	} else {
		e.resumeLocked(wgDevice)
	}
}

func (e *Endpoint) setBindUpdateFailedLocked(failed bool) {
	e.bindUpdateFailed = failed
	e.bindUpdateFailedAtomic.Store(failed)
}

func (e *Endpoint) resumeLocked(wgDevice *device.Device) {
	if !e.idle.Load() && !e.bindUpdateFailed {
		return
	}
	if !e.isNetworkPaused() {
		if err := wgDevice.Up(); err != nil {
			e.options.Logger.Warn(E.Cause(err, "resume WireGuard device"))
			return
		}
		e.setBindUpdateFailedLocked(false)
	}
	e.idle.Store(false)
}

func (e *Endpoint) ensureDeviceStarted(ctx context.Context) error {
	if err := e.waitNetworkActive(ctx); err != nil {
		return err
	}
	return e.startDevice()
}

func (e *Endpoint) Suspended() bool {
	return e.idle.Load()
}

func (e *Endpoint) NeedsWake() bool {
	return e.idle.Load() || e.bindUpdateFailedAtomic.Load()
}

// WakeForPacket wakes a suspended or bind-failed WireGuard device for a system
// TUN outbound packet without clearing recovery state while the network is paused.
func (e *Endpoint) WakeForPacket() {
	if e.isNetworkPaused() {
		return
	}
	_ = e.startDevice()
}

// WakeForPacketAsync schedules a coalesced non-blocking WakeForPacket call for
// system TUN packet paths that are not managed by an OnDemandController.
func (e *Endpoint) WakeForPacketAsync() {
	if e.isNetworkPaused() || isDone(e.done) {
		return
	}
	if !e.wakeInFlight.CompareAndSwap(false, true) {
		return
	}
	go func() {
		defer e.wakeInFlight.Store(false)
		e.WakeForPacket()
	}()
}

func (e *Endpoint) startDevice() error {
	if isDone(e.done) {
		return net.ErrClosed
	}
	if e.isNetworkPaused() {
		return errNetworkPaused
	}
	e.stateAccess.Lock()
	defer e.stateAccess.Unlock()
	select {
	case <-e.done:
		return net.ErrClosed
	default:
	}
	wgDevice := e.device.Load()
	if wgDevice == nil {
		return net.ErrClosed
	}
	if e.isNetworkPaused() {
		return errNetworkPaused
	}
	err := wgDevice.Up()
	if err != nil {
		return err
	}
	e.setBindUpdateFailedLocked(false)
	e.idle.Store(false)
	return nil
}

func (e *Endpoint) waitNetworkActive(ctx context.Context) error {
	if !e.isNetworkPaused() {
		return nil
	}
	timer := time.NewTimer(networkPauseGracePeriod)
	defer timer.Stop()
	for e.isNetworkPaused() {
		e.pauseAccess.Lock()
		updated := e.pauseUpdated
		e.pauseAccess.Unlock()
		if !e.isNetworkPaused() {
			return nil
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-e.options.Context.Done():
			return net.ErrClosed
		case <-e.done:
			return net.ErrClosed
		case <-updated:
		case <-timer.C:
			if e.isNetworkPaused() {
				return errNetworkPaused
			}
		}
	}
	return nil
}

func (e *Endpoint) isNetworkPaused() bool {
	// Device sleep does not stop WireGuard or block outbound traffic.
	// IsNetworkPaused uses atomic state, unlike the channel-based IsPaused.
	return e.pause != nil && e.pause.IsNetworkPaused()
}

func (e *Endpoint) notifyPauseUpdated() {
	e.pauseAccess.Lock()
	close(e.pauseUpdated)
	e.pauseUpdated = make(chan struct{})
	e.pauseAccess.Unlock()
}

func (e *Endpoint) Close() error {
	e.closeOnce.Do(func() {
		if e.resolveCancel != nil {
			e.resolveCancel()
		}
		close(e.done)
		if clientBind := e.clientBind.Load(); clientBind != nil {
			_ = clientBind.Shutdown()
		}
		if e.pauseCallback != nil {
			e.pause.UnregisterCallback(e.pauseCallback)
			e.pauseCallback = nil
		}
		if e.egressPool != nil {
			e.egressPool.Close()
			e.egressPool = nil
		}
		e.stateAccess.Lock()
		defer e.stateAccess.Unlock()
		wgDevice := e.device.Swap(nil)
		if wgDevice != nil {
			if clientBind := e.clientBind.Load(); clientBind != nil {
				_ = clientBind.Shutdown()
			}
			wgDevice.Down()
			wgDevice.Close()
		} else if e.tunDevice != nil {
			e.closeErr = e.tunDevice.Close()
		}
	})
	return e.closeErr
}

func (e *Endpoint) Lookup(address netip.Addr) *device.Peer {
	if e.allowedIPs == nil {
		return nil
	}
	return e.allowedIPs.LookupFromPacket(netip.Addr{}, address, nil)
}

func (e *Endpoint) resetBindConnected() {
	e.cycleAccess.Lock()
	e.bindConnected = false
	e.cycleAccess.Unlock()
}

func (e *Endpoint) BindUpdate() error {
	if e.isNetworkPaused() {
		return nil
	}
	e.stateAccess.Lock()
	defer e.stateAccess.Unlock()
	wgDevice := e.device.Load()
	if wgDevice == nil || e.idle.Load() || e.isNetworkPaused() {
		return nil
	}
	if e.bindUpdateFailed {
		err := wgDevice.Up()
		if err == nil {
			e.setBindUpdateFailedLocked(false)
		}
		return err
	}
	if clientBind := e.clientBind.Load(); clientBind != nil {
		e.resetBindConnected()
		_ = clientBind.Close()
	}
	err := wgDevice.BindUpdate()
	if err != nil {
		e.setBindUpdateFailedLocked(true)
		_ = wgDevice.Down()
	}
	return err
}

func (e *Endpoint) onPauseUpdated(event int) {
	switch event {
	case pause.EventNetworkPause, pause.EventNetworkWake:
		go e.updateNetworkPause(event == pause.EventNetworkPause)
	}
}

func (e *Endpoint) updateNetworkPause(paused bool) {
	defer e.notifyPauseUpdated()
	e.stateAccess.Lock()
	defer e.stateAccess.Unlock()
	wgDevice := e.device.Load()
	if wgDevice == nil || e.pause == nil || paused != e.pause.IsNetworkPaused() {
		return
	}
	var err error
	if paused {
		e.setBindUpdateFailedLocked(false)
		if clientBind := e.clientBind.Load(); clientBind != nil {
			e.resetBindConnected()
			_ = clientBind.Close()
		}
		err = wgDevice.Down()
	} else if !e.idle.Load() {
		err = wgDevice.Up()
		e.setBindUpdateFailedLocked(err != nil)
	}
	if err != nil {
		e.options.Logger.Warn(E.Cause(err, "update WireGuard device state"))
	}
}

type peerConfig struct {
	destination     M.Socksaddr
	endpoint        netip.AddrPort
	publicKey       device.NoisePublicKey
	preSharedKeyHex string
	allowedIPs      []netip.Prefix
	keepalive       uint16
	reserved        [3]uint8
}

func (c peerConfig) GenerateIpcLines() string {
	var ipcLines strings.Builder
	ipcLines.WriteString("\npublic_key=" + hex.EncodeToString(c.publicKey[:]))
	if c.endpoint.IsValid() {
		ipcLines.WriteString("\nendpoint=" + c.endpoint.String())
	}
	if c.preSharedKeyHex != "" {
		ipcLines.WriteString("\npreshared_key=" + c.preSharedKeyHex)
	}
	for _, allowedIP := range c.allowedIPs {
		ipcLines.WriteString("\nallowed_ip=" + allowedIP.String())
	}
	if c.keepalive > 0 {
		ipcLines.WriteString("\npersistent_keepalive_interval=" + F.ToString(c.keepalive))
	}
	return ipcLines.String()
}
