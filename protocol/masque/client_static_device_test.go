package masque

import (
	"bufio"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/adapter/endpoint"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing-box/transport/device"
	"github.com/sagernet/sing-box/transport/masque"
	"github.com/sagernet/sing/common/buf"
	M "github.com/sagernet/sing/common/metadata"
	"github.com/sagernet/sing/service"
	"github.com/stretchr/testify/require"
)

type recordingLogger struct {
	log.ContextLogger
	mu    sync.Mutex
	infos []string
}

func newRecordingLogger() *recordingLogger {
	return &recordingLogger{ContextLogger: log.NewNOPFactory().Logger()}
}

func (l *recordingLogger) Info(args ...any) {
	l.mu.Lock()
	l.infos = append(l.infos, fmt.Sprint(args...))
	l.mu.Unlock()
}

func (l *recordingLogger) assignedCount() int {
	l.mu.Lock()
	defer l.mu.Unlock()
	count := 0
	for _, line := range l.infos {
		if strings.HasPrefix(line, "assigned ") {
			count++
		}
	}
	return count
}

type countingDevice struct {
	device.Device
	mu             sync.Mutex
	config         device.Configuration
	startCount     atomic.Int32
	updateCount    atomic.Int32
	inboundWrites  atomic.Int32
	waitWrites     atomic.Int32
	closeCount     atomic.Int32
	startErr       error
	onStart        func() error
	packetWriter   device.PacketWriter
}

func newCountingDevice(cfg device.Configuration) *countingDevice {
	return &countingDevice{
		config: device.Configuration{
			MTU:     cfg.MTU,
			Address: slices.Clone(cfg.Address),
		},
	}
}

func (d *countingDevice) Start() error {
	d.startCount.Add(1)
	if d.onStart != nil {
		return d.onStart()
	}
	return d.startErr
}

func (d *countingDevice) UpdateConfiguration(cfg device.Configuration) error {
	d.updateCount.Add(1)
	d.mu.Lock()
	if cfg.MTU != 0 {
		d.config.MTU = cfg.MTU
	}
	d.config.Address = slices.Clone(cfg.Address)
	d.mu.Unlock()
	return nil
}

func (d *countingDevice) WriteInboundBuffers(packetBuffers []*buf.Buffer) error {
	d.inboundWrites.Add(int32(len(packetBuffers)))
	return nil
}

func (d *countingDevice) WaitWriteInboundBuffers(packetBuffers []*buf.Buffer) error {
	d.waitWrites.Add(int32(len(packetBuffers)))
	return nil
}

func (d *countingDevice) SetPacketWriter(writer device.PacketWriter) {
	d.mu.Lock()
	d.packetWriter = writer
	d.mu.Unlock()
}

func (d *countingDevice) PortAddresses() (netip.Addr, netip.Addr) {
	d.mu.Lock()
	defer d.mu.Unlock()
	var v4, v6 netip.Addr
	for _, prefix := range d.config.Address {
		if prefix.Addr().Is4() && !v4.IsValid() {
			v4 = prefix.Addr()
		} else if prefix.Addr().Is6() && !v6.IsValid() {
			v6 = prefix.Addr()
		}
	}
	return v4, v6
}

func (d *countingDevice) PortMTU() uint32 {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.config.MTU
}

func (d *countingDevice) FrontHeadroom() int { return 0 }

func (d *countingDevice) DialContext(ctx context.Context, _ string, _ M.Socksaddr) (net.Conn, error) {
	c1, c2 := net.Pipe()
	go func() {
		defer c2.Close()
		_, _ = io.Copy(io.Discard, c2)
	}()
	return c1, nil
}

func (d *countingDevice) Close() error {
	d.closeCount.Add(1)
	return nil
}

func (d *countingDevice) lastConfig() device.Configuration {
	d.mu.Lock()
	defer d.mu.Unlock()
	return device.Configuration{
		MTU:     d.config.MTU,
		Address: slices.Clone(d.config.Address),
	}
}

func generateTestWARPOptions(t *testing.T) *option.MASQUEWarpOptions {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	privDER, err := x509.MarshalECPrivateKey(key)
	require.NoError(t, err)
	pubDER, err := x509.MarshalPKIXPublicKey(&key.PublicKey)
	require.NoError(t, err)
	return &option.MASQUEWarpOptions{
		Enabled:       true,
		PrivateKey:    base64.StdEncoding.EncodeToString(privDER),
		PeerPublicKey: base64.StdEncoding.EncodeToString(pubDER),
	}
}

func TestClientEndpointStaticAddressDeviceLifecycle(t *testing.T) {
	staticAddrs := []netip.Prefix{
		netip.MustParsePrefix("10.80.1.5/24"),
		netip.MustParsePrefix("fd80::5/64"),
	}
	route1, err := masque.RangesFromPrefixes([]netip.Prefix{netip.MustParsePrefix("10.80.0.0/16")}, 0)
	require.NoError(t, err)
	route2, err := masque.RangesFromPrefixes([]netip.Prefix{netip.MustParsePrefix("10.80.0.0/16"), netip.MustParsePrefix("fd80::/48")}, 0)
	require.NoError(t, err)

	testCases := []struct {
		name      string
		warp      bool
		addresses []netip.Prefix
		system    bool
		mtu       uint32
		expectMTU uint32
		isStatic  bool
	}{
		{
			name:      "standard_static_system_default_mtu",
			addresses: staticAddrs,
			system:    true,
			expectMTU: masque.DefaultMTU,
			isStatic:  true,
		},
		{
			name:      "standard_static_stack_explicit_mtu",
			addresses: staticAddrs,
			system:    false,
			mtu:       1420,
			expectMTU: 1420,
			isStatic:  true,
		},
		{
			name:      "warp_static_system_default_mtu",
			warp:      true,
			addresses: staticAddrs,
			system:    true,
			expectMTU: masque.DefaultMTU,
			isStatic:  true,
		},
		{
			name:      "warp_static_stack_explicit_mtu",
			warp:      true,
			addresses: staticAddrs,
			system:    false,
			mtu:       1380,
			expectMTU: 1380,
			isStatic:  true,
		},
		{
			name:      "dynamic_nil_system",
			addresses: nil,
			system:    true,
			expectMTU: masque.DefaultMTU,
			isStatic:  false,
		},
		{
			name:      "dynamic_empty_stack",
			addresses: []netip.Prefix{},
			system:    false,
			mtu:       1400,
			expectMTU: 1400,
			isStatic:  false,
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			ctx := service.ContextWith[adapter.NetworkManager](t.Context(), warpTestNetworkManager{})
			recLog := newRecordingLogger()
			callerAddrs := slices.Clone(tc.addresses)
			opts := option.MASQUEClientEndpointOptions{
				ServerOptions: option.ServerOptions{
					Server:     "127.0.0.1",
					ServerPort: 443,
				},
				MASQUEEndpointOptions: option.MASQUEEndpointOptions{
					System: tc.system,
					MTU:    tc.mtu,
				},
				Version:                1,
				DisableVersionFallback: true,
				Address:                callerAddrs,
			}
			if tc.warp {
				opts.Version = 2
				opts.Warp = generateTestWARPOptions(t)
			}

			rawEP, err := NewClientEndpoint(ctx, nil, recLog, "mq-test", opts)
			require.NoError(t, err)
			ep := rawEP.(*ClientEndpoint)
			t.Cleanup(func() { _ = ep.client.Close() })

			// Mutate caller slice to verify NewClientEndpoint cloned Address into deviceOptions.
			if len(callerAddrs) > 0 {
				callerAddrs[0] = netip.MustParsePrefix("198.51.100.9/32")
			}

			require.Equal(t, tc.isStatic, ep.hasStaticAddress)
			require.Equal(t, tc.expectMTU, ep.deviceOptions.MTU)
			require.Equal(t, tc.expectMTU, ep.deviceOptions.Configuration.MTU)
			if tc.isStatic {
				require.Equal(t, staticAddrs, ep.deviceOptions.Configuration.Address)
			} else {
				require.Empty(t, ep.deviceOptions.Configuration.Address)
			}

			// Replace the real device before StartStateStart with a counting stub carrying the exact constructed deviceOptions.Configuration.
			countingDev := newCountingDevice(ep.deviceOptions.Configuration)
			scope := adapter.NewScope(ctx, recLog)
			t.Cleanup(func() { require.NoError(t, scope.Close()) })
			ep.device = countingDev
			ep.deviceOptions = nil
			scope.Add(countingDev.Close)
			scope.Add(ep.client.Close)

			require.NoError(t, ep.Start(adapter.StartStateStart, scope))

			if tc.isStatic {
				require.Equal(t, int32(1), countingDev.startCount.Load(), "static address must start device in StartStateStart")
				devV4, devV6 := countingDev.PortAddresses()
				require.Equal(t, staticAddrs[0].Addr(), devV4, "device itself already holds configured IPv4")
				require.Equal(t, staticAddrs[1].Addr(), devV6, "device itself already holds configured IPv6")
			} else {
				require.Equal(t, int32(0), countingDev.startCount.Load(), "dynamic client must not start device in StartStateStart")
			}

			// Before first UpdateConfiguration: session configuration and L3 PortAddresses remain unpublished.
			require.False(t, ep.state.Load().configured)
			require.Empty(t, ep.state.Load().localAddresses)
			require.Equal(t, 0, recLog.assignedCount())
			portV4, portV6 := ep.PortAddresses()
			require.False(t, portV4.IsValid(), "PortAddresses must remain invalid before first UpdateConfiguration")
			require.False(t, portV6.IsValid(), "PortAddresses must remain invalid before first UpdateConfiguration")

			// Inbound buffers received before configured must be released and not written to device.
			pkt1 := buf.NewPacket()
			_, _ = pkt1.Write([]byte{0x45, 0, 0, 20})
			require.NoError(t, ep.WriteInboundBuffers([]*buf.Buffer{pkt1}))
			pkt2 := buf.NewPacket()
			_, _ = pkt2.Write([]byte{0x45, 0, 0, 20})
			require.NoError(t, ep.WaitWriteInboundBuffers([]*buf.Buffer{pkt2}))
			require.Equal(t, int32(0), countingDev.inboundWrites.Load())
			require.Equal(t, int32(0), countingDev.waitWrites.Load())

			// First UpdateConfiguration publishes session configuration, routes, assigned log, and PortAddresses
			// without calling device.Start() a second time for static clients.
			assignedAddrs := staticAddrs
			if !tc.isStatic {
				assignedAddrs = []netip.Prefix{netip.MustParsePrefix("10.80.1.99/32")}
			}
			require.NoError(t, ep.UpdateConfiguration(masque.Configuration{
				Address:          slices.Clone(assignedAddrs),
				Routes:           route1,
				RoutesAdvertised: true,
			}))

			require.Equal(t, int32(1), countingDev.startCount.Load(), "device.Start must be called exactly once")
			require.Equal(t, int32(1), countingDev.updateCount.Load())
			require.Equal(t, assignedAddrs, countingDev.lastConfig().Address)
			require.Equal(t, tc.expectMTU, countingDev.lastConfig().MTU)
			require.True(t, ep.state.Load().configured)
			require.Equal(t, assignedAddrs, ep.state.Load().localAddresses)
			require.Equal(t, route1, ep.state.Load().routes)
			require.Equal(t, 1, recLog.assignedCount())

			portV4, portV6 = ep.PortAddresses()
			require.Equal(t, assignedAddrs[0].Addr(), portV4)
			if len(assignedAddrs) > 1 {
				require.Equal(t, assignedAddrs[1].Addr(), portV6)
			} else {
				require.False(t, portV6.IsValid())
			}

			// Inbound packets are now forwarded to device.
			pkt3 := buf.NewPacket()
			_, _ = pkt3.Write([]byte{0x45, 0, 0, 20})
			require.NoError(t, ep.WriteInboundBuffers([]*buf.Buffer{pkt3}))
			require.Equal(t, int32(1), countingDev.inboundWrites.Load())

			// Route-only update with identical addresses updates routes, does not restart device, and does not re-log assigned.
			require.NoError(t, ep.UpdateConfiguration(masque.Configuration{
				Address:          slices.Clone(assignedAddrs),
				Routes:           route2,
				RoutesAdvertised: true,
			}))
			require.Equal(t, int32(1), countingDev.startCount.Load())
			require.Equal(t, route2, ep.state.Load().routes)
			require.Equal(t, 1, recLog.assignedCount())
		})
	}
}

func TestClientEndpointStaticStartFailurePropagates(t *testing.T) {
	ctx := service.ContextWith[adapter.NetworkManager](t.Context(), warpTestNetworkManager{})
	recLog := newRecordingLogger()
	rawEP, err := NewClientEndpoint(ctx, nil, recLog, "mq-fail", option.MASQUEClientEndpointOptions{
		ServerOptions: option.ServerOptions{
			Server:     "127.0.0.1",
			ServerPort: 443,
		},
		MASQUEEndpointOptions: option.MASQUEEndpointOptions{
			System: true,
		},
		Version:                1,
		DisableVersionFallback: true,
		Address:                []netip.Prefix{netip.MustParsePrefix("10.80.1.7/32")},
	})
	require.NoError(t, err)
	ep := rawEP.(*ClientEndpoint)

	wantErr := errors.New("tun permission denied")
	countingDev := newCountingDevice(ep.deviceOptions.Configuration)
	countingDev.startErr = wantErr

	scope := adapter.NewScope(ctx, recLog)
	t.Cleanup(func() { require.NoError(t, scope.Close()) })
	ep.device = countingDev
	ep.deviceOptions = nil
	scope.Add(countingDev.Close)
	scope.Add(ep.client.Close)

	startErr := ep.Start(adapter.StartStateStart, scope)
	require.Error(t, startErr)
	require.ErrorIs(t, startErr, wantErr)
	require.Contains(t, startErr.Error(), "start device")
	require.Equal(t, int32(1), countingDev.startCount.Load())
	require.False(t, ep.deviceStarted)
	require.False(t, ep.state.Load().configured)
}

func startFakeStaticUpgradeServer(t *testing.T, onUpgrade func(conn net.Conn, reader *bufio.Reader)) netip.AddrPort {
	t.Helper()
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	require.NoError(t, err)
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			conn, acceptErr := ln.Accept()
			if acceptErr != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				reader := bufio.NewReader(c)
				req, reqErr := http.ReadRequest(reader)
				if reqErr != nil {
					return
				}
				_ = req.Body.Close()
				_, err := io.WriteString(c, "HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: connect-ip\r\nCapsule-Protocol: ?1\r\n\r\n")
				if err != nil {
					return
				}
				if onUpgrade != nil {
					onUpgrade(c, reader)
					return
				}
				_, _ = io.Copy(io.Discard, reader)
			}(conn)
		}
	}()
	return ln.Addr().(*net.TCPAddr).AddrPort()
}

func TestClientEndpointStaticDeviceColdStartRaces(t *testing.T) {
	staticPrefix := netip.MustParsePrefix("10.80.2.5/24")

	for _, order := range []string{"start_before_callback", "callback_before_start", "concurrent_overlap"} {
		t.Run(order, func(t *testing.T) {
			upgradeSent := make(chan struct{}, 1)
			var onUpgrade func(conn net.Conn, reader *bufio.Reader)
			if order == "concurrent_overlap" {
				onUpgrade = func(conn net.Conn, reader *bufio.Reader) {
					select {
					case upgradeSent <- struct{}{}:
					default:
					}
					_, _ = io.Copy(io.Discard, reader)
				}
			}
			serverAddr := startFakeStaticUpgradeServer(t, onUpgrade)

			ctx := service.ContextWith[adapter.NetworkManager](t.Context(), warpTestNetworkManager{})
			ctx = service.ContextWithPtr(ctx, endpoint.NewStartupGraph())
			recLog := newRecordingLogger()

			rawEP, err := NewClientEndpoint(ctx, nil, recLog, "mq-cold", option.MASQUEClientEndpointOptions{
				ServerOptions: option.ServerOptions{
					Server:     serverAddr.Addr().String(),
					ServerPort: serverAddr.Port(),
				},
				MASQUEEndpointOptions: option.MASQUEEndpointOptions{
					System: true,
				},
				Version:                1,
				DisableVersionFallback: true,
				Address:                []netip.Prefix{staticPrefix},
			})
			require.NoError(t, err)
			ep := rawEP.(*ClientEndpoint)

			countingDev := newCountingDevice(ep.deviceOptions.Configuration)
			entered := make(chan struct{})
			release := make(chan struct{})
			var enterOnce, releaseOnce sync.Once
			if order == "concurrent_overlap" {
				countingDev.onStart = func() error {
					enterOnce.Do(func() { close(entered) })
					<-release
					return nil
				}
				t.Cleanup(func() {
					releaseOnce.Do(func() { close(release) })
				})
			}

			scope := adapter.NewScope(ctx, recLog)
			t.Cleanup(func() { require.NoError(t, scope.Close()) })
			ep.device = countingDev
			ep.deviceOptions = nil
			scope.Add(countingDev.Close)
			scope.Add(ep.client.Close)
			ep.startup.Initialize(scope, recLog, true, nil)

			switch order {
			case "start_before_callback":
				require.NoError(t, ep.Start(adapter.StartStateStart, scope))
				require.Equal(t, int32(1), countingDev.startCount.Load())
				conn, dialErr := ep.DialContext(t.Context(), "tcp", M.ParseSocksaddr("10.80.2.1:80"))
				require.NoError(t, dialErr)
				require.NoError(t, conn.Close())
			case "callback_before_start":
				conn, dialErr := ep.DialContext(t.Context(), "tcp", M.ParseSocksaddr("10.80.2.1:80"))
				require.NoError(t, dialErr)
				require.NoError(t, conn.Close())
				require.Equal(t, int32(1), countingDev.startCount.Load())
				require.NoError(t, ep.Start(adapter.StartStateStart, scope))
			case "concurrent_overlap":
				var wg sync.WaitGroup
				var startErr, dialErr error
				var conn net.Conn
				wg.Go(func() {
					startErr = ep.Start(adapter.StartStateStart, scope)
				})
				select {
				case <-entered:
				case <-time.After(5 * time.Second):
					t.Fatal("timed out waiting for StartStateStart to enter device.Start")
				}
				wg.Go(func() {
					conn, dialErr = ep.DialContext(t.Context(), "tcp", M.ParseSocksaddr("10.80.2.1:80"))
				})
				select {
				case <-upgradeSent:
				case <-time.After(5 * time.Second):
					t.Fatal("timed out waiting for cold-start MASQUE upgrade to reach UpdateConfiguration")
				}
				releaseOnce.Do(func() { close(release) })
				wg.Wait()
				require.NoError(t, startErr)
				require.NoError(t, dialErr)
				require.NoError(t, conn.Close())
			}

			require.Equal(t, int32(1), countingDev.startCount.Load(), "device.Start must run exactly once")
			require.True(t, ep.state.Load().configured)
			v4, _ := ep.PortAddresses()
			require.Equal(t, staticPrefix.Addr(), v4)
		})
	}
}

func TestClientEndpointStaticDeviceStartFailureSharedAcrossColdStart(t *testing.T) {
	staticPrefix := netip.MustParsePrefix("10.80.2.9/24")

	for _, first := range []string{"callback_first", "start_first"} {
		t.Run(first, func(t *testing.T) {
			ctx := service.ContextWith[adapter.NetworkManager](t.Context(), warpTestNetworkManager{})
			ctx = service.ContextWithPtr(ctx, endpoint.NewStartupGraph())
			recLog := newRecordingLogger()

			rawEP, err := NewClientEndpoint(ctx, nil, recLog, "mq-cold-fail", option.MASQUEClientEndpointOptions{
				ServerOptions: option.ServerOptions{
					Server:     "127.0.0.1",
					ServerPort: 443,
				},
				MASQUEEndpointOptions: option.MASQUEEndpointOptions{
					System: true,
				},
				Version:                1,
				DisableVersionFallback: true,
				Address:                []netip.Prefix{staticPrefix},
			})
			require.NoError(t, err)
			ep := rawEP.(*ClientEndpoint)

			wantErr := errors.New("system TUN start failed after stack start")
			countingDev := newCountingDevice(ep.deviceOptions.Configuration)
			countingDev.startErr = wantErr

			scope := adapter.NewScope(ctx, recLog)
			ep.device = countingDev
			ep.deviceOptions = nil
			scope.Add(countingDev.Close)
			scope.Add(ep.client.Close)
			ep.startup.Initialize(scope, recLog, true, nil)

			var err1, err2 error
			if first == "callback_first" {
				err1 = ep.UpdateConfiguration(masque.Configuration{Address: []netip.Prefix{staticPrefix}})
				err2 = ep.Start(adapter.StartStateStart, scope)
			} else {
				err1 = ep.Start(adapter.StartStateStart, scope)
				err2 = ep.UpdateConfiguration(masque.Configuration{Address: []netip.Prefix{staticPrefix}})
			}
			require.ErrorIs(t, err1, wantErr)
			require.ErrorIs(t, err2, wantErr)
			require.Equal(t, int32(1), countingDev.startCount.Load(), "failed static device must not be started a second time")
			require.False(t, ep.state.Load().configured)

			closeDone := make(chan error, 1)
			go func() {
				closeDone <- scope.Close()
			}()
			select {
			case closeErr := <-closeDone:
				require.NoError(t, closeErr)
			case <-time.After(3 * time.Second):
				t.Fatal("scope.Close blocked after static device start failure")
			}
		})
	}
}
