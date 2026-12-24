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

	"github.com/sagernet/sing-box/common/dialer"
	"github.com/sagernet/sing-box/service/powerreport"
	"github.com/sagernet/sing-tun"
	"github.com/sagernet/sing/common"
	E "github.com/sagernet/sing/common/exceptions"
	F "github.com/sagernet/sing/common/format"
	M "github.com/sagernet/sing/common/metadata"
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
	device                 *device.Device
	clientBind             atomic.Pointer[ClientBind]
	allowedIPs             *device.AllowedIPs
	egressPool             *tun.UDPEgressPool
	pause                  pause.Manager
	pauseCallback          *list.Element[pause.Callback]
	stateAccess            sync.Mutex
	bindUpdateFailed       bool
	bindUpdateFailedAtomic atomic.Bool
	wakeInFlight           atomic.Bool
	pauseAccess            sync.Mutex
	pauseUpdated           chan struct{}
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
		peer.publicKeyHex = hex.EncodeToString(publicKeyBytes)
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
	endpoint := &Endpoint{
		options:        options,
		peers:          peers,
		ipcConf:        ipcConf,
		allowedAddress: allowedAddresses,
		pauseUpdated:   make(chan struct{}),
		done:           make(chan struct{}),
	}
	onSystemPacket := options.OnSystemPacket
	if onSystemPacket == nil {
		onSystemPacket = func() {
			if endpoint.NeedsWake() {
				endpoint.WakeForPacketAsync()
			}
		}
	}
	deviceOptions := DeviceOptions{
		Context:         options.Context,
		Logger:          options.Logger,
		System:          options.System,
		GSO:             options.GSO,
		Handler:         options.Handler,
		UDPTimeout:      options.UDPTimeout,
		ICMPTimeout:     options.ICMPTimeout,
		UDPMapping:      options.UDPMapping,
		UDPFiltering:    options.UDPFiltering,
		UDPNATMax:       options.UDPNATMax,
		InterfaceFinder: options.InterfaceFinder,
		CreateDialer:    options.CreateDialer,
		Name:            options.Name,
		MTU:             options.MTU,
		Address:         options.Address,
		AllowedAddress:  allowedAddresses,
		OnSystemPacket:  onSystemPacket,
	}
	tunDevice, err := NewDevice(deviceOptions)
	if err != nil {
		return nil, E.Cause(err, "create WireGuard device")
	}
	endpoint.tunDevice = tunDevice
	endpoint.returnDevice = &returnDeviceWrapper{Device: tunDevice}
	return endpoint, nil
}

func (e *Endpoint) Start() error {
	var bind conn.Bind
	udpListener, isUDPListener := common.Cast[dialer.UDPListener](e.options.Dialer)
	if isUDPListener {
		listenerControl, egressEnabled := udpListener.UDPListenerControl()
		standardBind := conn.NewStdNetBind(listenerControl).(*conn.StdNetBind)
		if e.options.ListenPort == 0 && len(e.peers) == 1 && e.peers[0].endpoint.IsValid() {
			standardBind.SetSinglePeerMode()
		}
		if egressEnabled {
			egressPoolOptions := e.options.EgressPoolOptions
			egressPoolOptions.Control = udpListener.UDPEgressControl()
			egressPoolOptions.OnMemberCreated = func(conn *net.UDPConn) (func(), error) {
				return udpListener.OnUDPSocketCreated(conn)
			}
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
		clientBind := NewClientBind(e.options.Context, e.options.Logger, e.options.Dialer, destination, reserved)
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
	e.tunDevice.SetDevice(wgDevice)
	domainPeers := make(map[device.NoisePublicKey]*peerConfig)
	for peerIndex, peer := range e.peers {
		if !peer.destination.IsDomain() {
			continue
		}
		var publicKey device.NoisePublicKey
		err = publicKey.FromHex(peer.publicKeyHex)
		if err != nil {
			wgDevice.Close()
			return E.Cause(err, "decode public key for peer ", peerIndex)
		}
		domainPeers[publicKey] = &e.peers[peerIndex]
	}
	if len(domainPeers) > 0 {
		wgDevice.SetEndpointResolverFunc(func(publicKey device.NoisePublicKey) ([]conn.Endpoint, error) {
			peer, found := domainPeers[publicKey]
			if !found {
				return nil, nil
			}
			addresses, lookupErr := e.options.ResolvePeer(peer.destination.Fqdn)
			if lookupErr != nil {
				return nil, lookupErr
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
		if e.egressPool != nil {
			e.egressPool.Close()
		}
		return E.Cause(err, "setup wireguard")
	}
	e.stateAccess.Lock()
	if isDone(e.done) {
		egressPool := e.egressPool
		e.egressPool = nil
		e.clientBind.Store(nil)
		e.stateAccess.Unlock()
		wgDevice.Close()
		if egressPool != nil {
			egressPool.Close()
		}
		return net.ErrClosed
	}
	e.allowedIPs = wgDevice.AllowedIPs()
	e.device = wgDevice
	e.pause = service.FromContext[pause.Manager](e.options.Context)
	if e.pause != nil {
		e.pauseCallback = e.pause.RegisterCallback(e.onPauseUpdated)
	}
	if e.pause == nil || !e.pause.IsNetworkPaused() {
		err = wgDevice.Up()
	}
	if err != nil {
		pauseCallback := e.pauseCallback
		e.pauseCallback = nil
		e.device = nil
		e.allowedIPs = nil
		egressPool := e.egressPool
		e.egressPool = nil
		e.clientBind.Store(nil)
		e.stateAccess.Unlock()
		if pauseCallback != nil {
			e.pause.UnregisterCallback(pauseCallback)
		}
		wgDevice.Close()
		if egressPool != nil {
			egressPool.Close()
		}
		return err
	}
	e.stateAccess.Unlock()
	return nil
}

func (e *Endpoint) DialContext(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, error) {
	if !destination.Addr.IsValid() {
		return nil, E.Cause(os.ErrInvalid, "invalid non-IP destination")
	}
	if err := e.ensureDeviceStarted(ctx); err != nil {
		return nil, err
	}
	return e.tunDevice.DialContext(ctx, network, destination)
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

func (e *Endpoint) ensureDeviceStarted(ctx context.Context) error {
	if err := e.waitNetworkActive(ctx); err != nil {
		return err
	}
	return e.startDevice()
}

func (e *Endpoint) setBindUpdateFailedLocked(failed bool) {
	e.bindUpdateFailed = failed
	e.bindUpdateFailedAtomic.Store(failed)
}

func (e *Endpoint) NeedsWake() bool {
	return e.bindUpdateFailedAtomic.Load()
}

// WakeForPacket wakes a bind-failed WireGuard device for a system TUN outbound
// packet without clearing recovery state while the network is paused.
func (e *Endpoint) WakeForPacket() {
	if e.isNetworkPaused() {
		return
	}
	_ = e.startDevice()
}

// WakeForPacketAsync schedules a coalesced non-blocking WakeForPacket call for
// system TUN packet paths.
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
	if e.device == nil {
		return net.ErrClosed
	}
	if e.isNetworkPaused() {
		return errNetworkPaused
	}
	err := e.device.Up()
	if err != nil {
		return err
	}
	e.setBindUpdateFailedLocked(false)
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
		close(e.done)
		if clientBind := e.clientBind.Load(); clientBind != nil {
			_ = clientBind.Shutdown()
		}
		e.stateAccess.Lock()
		pauseCallback := e.pauseCallback
		e.pauseCallback = nil
		if e.device != nil {
			if clientBind := e.clientBind.Load(); clientBind != nil {
				_ = clientBind.Shutdown()
			}
			e.device.Down()
			e.device.Close()
			e.device = nil
		} else if e.tunDevice != nil {
			e.closeErr = e.tunDevice.Close()
		}
		egressPool := e.egressPool
		e.egressPool = nil
		e.stateAccess.Unlock()
		if pauseCallback != nil {
			e.pause.UnregisterCallback(pauseCallback)
		}
		if egressPool != nil {
			egressPool.Close()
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

func (e *Endpoint) BindUpdate() error {
	if e.isNetworkPaused() {
		return nil
	}
	e.stateAccess.Lock()
	defer e.stateAccess.Unlock()
	if e.device == nil || e.isNetworkPaused() {
		return nil
	}
	if e.bindUpdateFailed {
		err := e.device.Up()
		if err == nil {
			e.setBindUpdateFailedLocked(false)
		}
		return err
	}
	if clientBind := e.clientBind.Load(); clientBind != nil {
		_ = clientBind.Close()
	}
	err := e.device.BindUpdate()
	if err != nil {
		e.setBindUpdateFailedLocked(true)
		_ = e.device.Down()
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
	if e.device == nil || e.pause == nil || paused != e.pause.IsNetworkPaused() {
		return
	}
	var err error
	if paused {
		e.setBindUpdateFailedLocked(false)
		if clientBind := e.clientBind.Load(); clientBind != nil {
			_ = clientBind.Close()
		}
		err = e.device.Down()
	} else {
		err = e.device.Up()
		e.setBindUpdateFailedLocked(err != nil)
	}
	if err != nil {
		e.options.Logger.Warn(E.Cause(err, "update WireGuard device state"))
	}
}

type peerConfig struct {
	destination     M.Socksaddr
	endpoint        netip.AddrPort
	publicKeyHex    string
	preSharedKeyHex string
	allowedIPs      []netip.Prefix
	keepalive       uint16
	reserved        [3]uint8
}

func (c peerConfig) GenerateIpcLines() string {
	var ipcLines strings.Builder
	ipcLines.WriteString("\npublic_key=" + c.publicKeyHex)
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
