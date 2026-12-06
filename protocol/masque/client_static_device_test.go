package masque

import (
	"bufio"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/binary"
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
	warns []string
}

func newRecordingLogger() *recordingLogger {
	return &recordingLogger{ContextLogger: log.NewNOPFactory().Logger()}
}

func (l *recordingLogger) Info(args ...any) {
	l.mu.Lock()
	l.infos = append(l.infos, fmt.Sprint(args...))
	l.mu.Unlock()
}

func (l *recordingLogger) Warn(args ...any) {
	l.mu.Lock()
	l.warns = append(l.warns, fmt.Sprint(args...))
	l.mu.Unlock()
}

func (l *recordingLogger) warnCount() int {
	l.mu.Lock()
	defer l.mu.Unlock()
	return len(l.warns)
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
		name           string
		warp           bool
		addresses      []netip.Prefix
		addressMode    string
		system         bool
		mtu            uint32
		expectMTU      uint32
		expectPrestart bool
		expectRequest  bool
	}{
		{
			name:           "standard_omitted_static_system_default_mtu",
			addresses:      staticAddrs,
			system:         true,
			expectMTU:      masque.DefaultMTU,
			expectPrestart: true,
		},
		{
			name:           "standard_explicit_static_stack_explicit_mtu",
			addresses:      staticAddrs,
			addressMode:    masque.AddressModeStatic,
			system:         false,
			mtu:            1420,
			expectMTU:      1420,
			expectPrestart: true,
		},
		{
			name:           "warp_static_system_default_mtu",
			warp:           true,
			addresses:      staticAddrs,
			system:         true,
			expectMTU:      masque.DefaultMTU,
			expectPrestart: true,
		},
		{
			name:           "warp_static_stack_explicit_mtu",
			warp:           true,
			addresses:      staticAddrs,
			system:         false,
			mtu:            1380,
			expectMTU:      1380,
			expectPrestart: true,
		},
		{
			name:           "request_system_defers_device_start",
			addresses:      staticAddrs,
			addressMode:    masque.AddressModeRequest,
			system:         true,
			expectMTU:      masque.DefaultMTU,
			expectPrestart: false,
			expectRequest:  true,
		},
		{
			name:           "request_stack_defers_device_start",
			addresses:      staticAddrs,
			addressMode:    masque.AddressModeRequest,
			system:         false,
			mtu:            1410,
			expectMTU:      1410,
			expectPrestart: false,
			expectRequest:  true,
		},
		{
			name:           "dynamic_nil_system",
			addresses:      nil,
			system:         true,
			expectMTU:      masque.DefaultMTU,
			expectPrestart: false,
		},
		{
			name:           "dynamic_empty_stack",
			addresses:      []netip.Prefix{},
			system:         false,
			mtu:            1400,
			expectMTU:      1400,
			expectPrestart: false,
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
				AddressMode:            tc.addressMode,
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

			require.Equal(t, tc.expectPrestart, ep.prestartDevice)
			require.Equal(t, tc.expectRequest, ep.requestMode)
			require.Equal(t, tc.expectMTU, ep.deviceOptions.MTU)
			require.Equal(t, tc.expectMTU, ep.deviceOptions.Configuration.MTU)
			if tc.expectPrestart {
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

			if tc.expectPrestart {
				require.Equal(t, int32(1), countingDev.startCount.Load(), "static/WARP address must start device in StartStateStart")
				devV4, devV6 := countingDev.PortAddresses()
				require.Equal(t, staticAddrs[0].Addr(), devV4, "device itself already holds configured IPv4")
				require.Equal(t, staticAddrs[1].Addr(), devV6, "device itself already holds configured IPv6")
			} else {
				require.Equal(t, int32(0), countingDev.startCount.Load(), "request/dynamic client must not start device in StartStateStart")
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
			// without calling device.Start() a second time for prestarted static clients.
			assignedAddrs := staticAddrs
			if !tc.expectPrestart {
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
			if tc.expectRequest {
				// requestMode gates PortAddresses on c.client.Ready(), which is false in this direct callback unit test.
				require.False(t, portV4.IsValid())
				require.False(t, portV6.IsValid())
			} else {
				require.Equal(t, assignedAddrs[0].Addr(), portV4)
				if len(assignedAddrs) > 1 {
					require.Equal(t, assignedAddrs[1].Addr(), portV6)
				} else {
					require.False(t, portV6.IsValid())
				}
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

func readStaticTestCapsule(r *bufio.Reader) (uint64, []byte, error) {
	readVarint := func() (uint64, error) {
		first, err := r.ReadByte()
		if err != nil {
			return 0, err
		}
		prefix := first >> 6
		val := uint64(first & 0x3f)
		switch prefix {
		case 0:
			return val, nil
		case 1:
			b, err := r.ReadByte()
			return (val << 8) | uint64(b), err
		case 2:
			var rest [3]byte
			if _, err := io.ReadFull(r, rest[:]); err != nil {
				return 0, err
			}
			return (val << 24) | uint64(binary.BigEndian.Uint32(append([]byte{0}, rest[:]...))), nil
		default:
			var rest [7]byte
			if _, err := io.ReadFull(r, rest[:]); err != nil {
				return 0, err
			}
			var buf8 [8]byte
			buf8[0] = byte(val)
			copy(buf8[1:], rest[:])
			return binary.BigEndian.Uint64(buf8[:]), nil
		}
	}
	capsuleType, err := readVarint()
	if err != nil {
		return 0, nil, err
	}
	capsuleLen, err := readVarint()
	if err != nil {
		return 0, nil, err
	}
	payload := make([]byte, capsuleLen)
	if _, err := io.ReadFull(r, payload); err != nil {
		return 0, nil, err
	}
	return capsuleType, payload, nil
}

func writeStaticTestCapsule(w io.Writer, capsuleType byte, payload []byte) error {
	if len(payload) >= 64 {
		return errors.New("test capsule payload too large for single-byte varint")
	}
	frame := make([]byte, 0, 2+len(payload))
	frame = append(frame, capsuleType, byte(len(payload)))
	frame = append(frame, payload...)
	_, err := w.Write(frame)
	return err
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
				capsuleType, payload, capErr := readStaticTestCapsule(reader)
				if capErr != nil || capsuleType != 2 {
					return
				}
				if err := writeStaticTestCapsule(c, 1, payload); err != nil {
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
			onUpgrade := func(conn net.Conn, reader *bufio.Reader) {
				select {
				case upgradeSent <- struct{}{}:
				default:
				}
				_, _ = io.Copy(io.Discard, reader)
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
				AddressMode:            masque.AddressModeStatic,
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
				AddressMode:            masque.AddressModeStatic,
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

func TestClientEndpointRequestedAddressDeferredDeviceLifecycle(t *testing.T) {
	v4Prefix := netip.MustParsePrefix("10.80.3.5/24")
	v6Prefix := netip.MustParsePrefix("fd80::5/64")
	v4Initial := []byte{0, 4, 10, 80, 3, 2, 32}
	v4Assign := []byte{1, 4, 10, 80, 3, 5, 32}
	v4Fallback := []byte{0, 4, 10, 80, 3, 2, 32, 1, 4, 0, 0, 0, 0, 32}
	v4OfficialAlt := []byte{1, 4, 10, 80, 9, 2, 32}
	v4LiveReassign := []byte{0, 4, 10, 80, 9, 9, 32}
	v6Addr := v6Prefix.Addr().As16()
	v6Assign := append(append([]byte{2, 6}, v6Addr[:]...), 128)
	bothAssign := append(slices.Clone(v4Assign), v6Assign...)

	t.Run("deferred_start_partial_confirm_live_reassignment_withdrawal_and_recovery", func(t *testing.T) {
		var sessions atomic.Int32
		initialSent := make(chan struct{}, 1)
		partialSent := make(chan struct{}, 1)
		confirmBoth := make(chan struct{})
		withdrawV6 := make(chan struct{})
		withdrawAll := make(chan struct{})
		recoverV4 := make(chan struct{})
		var confirmOnce, withdrawV6Once, withdrawAllOnce, recoverOnce sync.Once
		closeGates := func() {
			confirmOnce.Do(func() { close(confirmBoth) })
			withdrawV6Once.Do(func() { close(withdrawV6) })
			withdrawAllOnce.Do(func() { close(withdrawAll) })
			recoverOnce.Do(func() { close(recoverV4) })
		}
		routeCapsules := make(chan []byte, 8)

		serverAddr := startFakeStaticUpgradeServer(t, func(conn net.Conn, reader *bufio.Reader) {
			sessions.Add(1)
			// Push initial RequestID=0 dynamic IP before answering ADDRESS_REQUEST.
			if err := writeStaticTestCapsule(conn, 1, v4Initial); err != nil {
				return
			}
			capType, _, err := readStaticTestCapsule(reader)
			if err != nil || capType != 2 {
				return
			}
			initialSent <- struct{}{}
			readDone := make(chan struct{})
			go func() {
				defer close(readDone)
				for {
					ct, payload, rErr := readStaticTestCapsule(reader)
					if rErr != nil {
						return
					}
					if ct == 3 {
						routeCapsules <- slices.Clone(payload)
					}
				}
			}()
			// Confirm only IPv4 first; dual-stack client must remain unstarted & unready.
			if err := writeStaticTestCapsule(conn, 1, v4Assign); err != nil {
				return
			}
			partialSent <- struct{}{}
			<-confirmBoth
			if err := writeStaticTestCapsule(conn, 1, bothAssign); err != nil {
				return
			}
			<-withdrawV6
			// Live partial withdrawal: drop IPv6, keep IPv4 on same session.
			if err := writeStaticTestCapsule(conn, 1, v4Assign); err != nil {
				return
			}
			<-withdrawAll
			// Live full withdrawal: empty ADDRESS_ASSIGN keeps session open and hides PortAddresses.
			if err := writeStaticTestCapsule(conn, 1, nil); err != nil {
				return
			}
			<-recoverV4
			// Live recovery with alternate IP on the same session.
			if err := writeStaticTestCapsule(conn, 1, v4LiveReassign); err != nil {
				return
			}
			<-readDone
		})
		t.Cleanup(closeGates)

		ctx := service.ContextWith[adapter.NetworkManager](t.Context(), warpTestNetworkManager{})
		ctx = service.ContextWithPtr(ctx, endpoint.NewStartupGraph())
		recLog := newRecordingLogger()

		rawEP, err := NewClientEndpoint(ctx, nil, recLog, "mq-neg", option.MASQUEClientEndpointOptions{
			ServerOptions: option.ServerOptions{
				Server:     serverAddr.Addr().String(),
				ServerPort: serverAddr.Port(),
			},
			MASQUEEndpointOptions: option.MASQUEEndpointOptions{
				System: true,
			},
			Version:                1,
			DisableVersionFallback: true,
			Address:                []netip.Prefix{v4Prefix, v6Prefix},
			AddressMode:            masque.AddressModeRequest,
			AdvertiseRoutes:        []netip.Prefix{netip.MustParsePrefix("10.99.0.0/24"), netip.MustParsePrefix("fd99::/48")},
		})
		require.NoError(t, err)
		ep := rawEP.(*ClientEndpoint)

		countingDev := newCountingDevice(ep.deviceOptions.Configuration)
		scope := adapter.NewScope(ctx, recLog)
		t.Cleanup(func() { require.NoError(t, scope.Close()) })
		ep.device = countingDev
		ep.deviceOptions = nil
		scope.Add(countingDev.Close)
		scope.Add(ep.client.Close)
		ep.startup.Initialize(scope, recLog, true, nil)

		// Request mode must NOT prestart device at StartStateStart.
		require.NoError(t, ep.Start(adapter.StartStateStart, scope))
		require.Equal(t, int32(0), countingDev.startCount.Load())
		require.NoError(t, ep.Start(adapter.StartStatePostStart, scope))

		<-initialSent
		<-partialSent
		time.Sleep(50 * time.Millisecond)
		require.Equal(t, int32(0), countingDev.startCount.Load(), "partial confirmation must not start device")
		require.Equal(t, int32(0), countingDev.updateCount.Load(), "initial RequestID=0 + partial confirm must not call UpdateConfiguration")
		require.False(t, ep.client.Ready())
		require.False(t, ep.state.Load().configured)
		p4, p6 := ep.PortAddresses()
		require.False(t, p4.IsValid())
		require.False(t, p6.IsValid())
		select {
		case <-routeCapsules:
			t.Fatal("advertise_routes must not be sent before negotiation settles")
		default:
		}

		// Complete both families -> single device.Start and single UpdateConfiguration with configured prefixes.
		confirmOnce.Do(func() { close(confirmBoth) })
		require.Eventually(t, func() bool {
			return ep.client.Ready() && ep.state.Load().configured
		}, 5*time.Second, 10*time.Millisecond)
		select {
		case payload := <-routeCapsules:
			require.NotEmpty(t, payload, "expected dual-stack advertise_routes")
		case <-time.After(5 * time.Second):
			t.Fatal("expected advertise_routes after negotiation settles")
		}
		require.Equal(t, int32(1), countingDev.startCount.Load())
		require.Equal(t, int32(1), countingDev.updateCount.Load())
		require.Equal(t, []netip.Prefix{v4Prefix, v6Prefix}, countingDev.lastConfig().Address)
		p4, p6 = ep.PortAddresses()
		require.Equal(t, v4Prefix.Addr(), p4)
		require.Equal(t, v6Prefix.Addr(), p6)

		// Withdraw IPv6 -> stays on same session, updates device to IPv4-only, re-advertises IPv4-only routes.
		withdrawV6Once.Do(func() { close(withdrawV6) })
		require.Eventually(t, func() bool {
			return slices.Equal(countingDev.lastConfig().Address, []netip.Prefix{v4Prefix})
		}, 5*time.Second, 10*time.Millisecond)
		require.True(t, ep.client.Ready())
		require.Equal(t, int32(1), sessions.Load(), "partial withdrawal must not reconnect")
		require.Equal(t, int32(1), countingDev.startCount.Load())
		select {
		case payload := <-routeCapsules:
			require.NotEmpty(t, payload, "expected IPv4-only route advertisement update")
		case <-time.After(5 * time.Second):
			t.Fatal("expected updated advertise_routes after IPv6 withdrawal")
		}

		// Full withdrawal -> clears ready & hides PortAddresses & withdraws advertised routes without disconnecting.
		withdrawAllOnce.Do(func() { close(withdrawAll) })
		require.Eventually(t, func() bool {
			got4, got6 := ep.PortAddresses()
			return !ep.client.Ready() && !got4.IsValid() && !got6.IsValid()
		}, 5*time.Second, 10*time.Millisecond)
		select {
		case payload := <-routeCapsules:
			require.Empty(t, payload, "full withdrawal must send empty ROUTE_ADVERTISEMENT")
		case <-time.After(5 * time.Second):
			t.Fatal("expected empty ROUTE_ADVERTISEMENT on full withdrawal")
		}
		require.Equal(t, int32(1), sessions.Load(), "full withdrawal must keep session open")

		// Recovery on same session with alternate IP -> strictly uses server /32 prefix and restores ready & PortAddresses.
		recoverOnce.Do(func() { close(recoverV4) })
		wantRecovered := netip.MustParsePrefix("10.80.9.9/32")
		require.Eventually(t, func() bool {
			got4, got6 := ep.PortAddresses()
			return ep.client.Ready() && got4 == wantRecovered.Addr() && !got6.IsValid()
		}, 5*time.Second, 10*time.Millisecond)
		require.Equal(t, []netip.Prefix{wantRecovered}, countingDev.lastConfig().Address)
		require.Equal(t, int32(1), sessions.Load())
		require.Equal(t, int32(1), countingDev.startCount.Load())
		require.Greater(t, recLog.warnCount(), 0)
	})

	t.Run("rejection_with_fallback_and_official_alternate_start_device_with_server_prefix", func(t *testing.T) {
		for _, tc := range []struct {
			name    string
			reply   []byte
			wantPfx netip.Prefix
		}{
			{"fork_server_rejection_with_id0_fallback", v4Fallback, netip.MustParsePrefix("10.80.3.2/32")},
			{"official_server_alternate_same_id", v4OfficialAlt, netip.MustParsePrefix("10.80.9.2/32")},
		} {
			t.Run(tc.name, func(t *testing.T) {
				serverAddr := startFakeStaticUpgradeServer(t, func(conn net.Conn, reader *bufio.Reader) {
					capType, _, err := readStaticTestCapsule(reader)
					if err != nil || capType != 2 {
						return
					}
					_ = writeStaticTestCapsule(conn, 1, tc.reply)
					_, _ = io.Copy(io.Discard, reader)
				})
				ctx := service.ContextWith[adapter.NetworkManager](t.Context(), warpTestNetworkManager{})
				ctx = service.ContextWithPtr(ctx, endpoint.NewStartupGraph())
				recLog := newRecordingLogger()

				rawEP, err := NewClientEndpoint(ctx, nil, recLog, "mq-fb", option.MASQUEClientEndpointOptions{
					ServerOptions:          option.ServerOptions{Server: serverAddr.Addr().String(), ServerPort: serverAddr.Port()},
					MASQUEEndpointOptions:  option.MASQUEEndpointOptions{System: true},
					Version:                1,
					DisableVersionFallback: true,
					Address:                []netip.Prefix{v4Prefix},
					AddressMode:            masque.AddressModeRequest,
				})
				require.NoError(t, err)
				ep := rawEP.(*ClientEndpoint)

				countingDev := newCountingDevice(ep.deviceOptions.Configuration)
				scope := adapter.NewScope(ctx, recLog)
				t.Cleanup(func() { require.NoError(t, scope.Close()) })
				ep.device = countingDev
				ep.deviceOptions = nil
				scope.Add(countingDev.Close)
				scope.Add(ep.client.Close)
				ep.startup.Initialize(scope, recLog, true, nil)

				require.NoError(t, ep.Start(adapter.StartStateStart, scope))
				require.Equal(t, int32(0), countingDev.startCount.Load())
				require.NoError(t, ep.Start(adapter.StartStatePostStart, scope))

				require.Eventually(t, func() bool {
					return ep.client.Ready() && ep.state.Load().configured
				}, 5*time.Second, 10*time.Millisecond)
				require.Equal(t, int32(1), countingDev.startCount.Load())
				require.Equal(t, int32(1), countingDev.updateCount.Load())
				require.Equal(t, []netip.Prefix{tc.wantPfx}, countingDev.lastConfig().Address, "fallback must strictly use server prefix")
				p4, p6 := ep.PortAddresses()
				require.Equal(t, tc.wantPfx.Addr(), p4)
				require.False(t, p6.IsValid())
				require.Greater(t, recLog.warnCount(), 0)
			})
		}
	})

	t.Run("double_rejection_leaves_device_unstarted", func(t *testing.T) {
		bothRejected := make(chan struct{}, 2)
		serverAddr := startFakeStaticUpgradeServer(t, func(conn net.Conn, reader *bufio.Reader) {
			capType, _, err := readStaticTestCapsule(reader)
			if err != nil || capType != 2 {
				return
			}
			// First rejection without fallback triggers wildcard retry (RequestID=3).
			_ = writeStaticTestCapsule(conn, 1, []byte{1, 4, 0, 0, 0, 0, 32})
			capType2, _, err := readStaticTestCapsule(reader)
			if err != nil || capType2 != 2 {
				return
			}
			// Reject wildcard retry too.
			_ = writeStaticTestCapsule(conn, 1, []byte{3, 4, 0, 0, 0, 0, 32})
			select {
			case bothRejected <- struct{}{}:
			default:
			}
			_, _ = io.Copy(io.Discard, reader)
		})

		ctx := service.ContextWith[adapter.NetworkManager](t.Context(), warpTestNetworkManager{})
		ctx = service.ContextWithPtr(ctx, endpoint.NewStartupGraph())
		recLog := newRecordingLogger()

		rawEP, err := NewClientEndpoint(ctx, nil, recLog, "mq-rej", option.MASQUEClientEndpointOptions{
			ServerOptions:          option.ServerOptions{Server: serverAddr.Addr().String(), ServerPort: serverAddr.Port()},
			MASQUEEndpointOptions:  option.MASQUEEndpointOptions{System: true},
			Version:                1,
			DisableVersionFallback: true,
			Address:                []netip.Prefix{v4Prefix},
			AddressMode:            masque.AddressModeRequest,
		})
		require.NoError(t, err)
		ep := rawEP.(*ClientEndpoint)

		countingDev := newCountingDevice(ep.deviceOptions.Configuration)
		scope := adapter.NewScope(ctx, recLog)
		t.Cleanup(func() { require.NoError(t, scope.Close()) })
		ep.device = countingDev
		ep.deviceOptions = nil
		scope.Add(countingDev.Close)
		scope.Add(ep.client.Close)
		ep.startup.Initialize(scope, recLog, true, nil)

		require.NoError(t, ep.Start(adapter.StartStateStart, scope))
		require.Equal(t, int32(0), countingDev.startCount.Load())
		require.NoError(t, ep.Start(adapter.StartStatePostStart, scope))

		select {
		case <-bothRejected:
		case <-time.After(5 * time.Second):
			t.Fatal("timed out waiting for wildcard retry and second rejection")
		}
		time.Sleep(50 * time.Millisecond)
		require.False(t, ep.client.Ready())
		require.False(t, ep.state.Load().configured)
		require.Equal(t, int32(0), countingDev.updateCount.Load())
		require.Equal(t, int32(0), countingDev.startCount.Load(), "device must stay unstarted when all negotiations fail")
		p4, p6 := ep.PortAddresses()
		require.False(t, p4.IsValid())
		require.False(t, p6.IsValid())
	})
}
