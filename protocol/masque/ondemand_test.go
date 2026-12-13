package masque

import (
	"bufio"
	"context"
	"encoding/binary"
	"io"
	"net"
	"net/http"
	"net/netip"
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
	"github.com/sagernet/sing/common/control"
	"github.com/sagernet/sing/common/json/badoption"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"github.com/sagernet/sing/service"
	"github.com/sagernet/sing/service/pause"
	"github.com/stretchr/testify/require"
)

type stubMASQUEDevice struct {
	device.Device
	dialGate func(ctx context.Context) error
	dials    atomic.Int32
}

func (d *stubMASQUEDevice) Start() error { return nil }
func (d *stubMASQUEDevice) Close() error { return nil }
func (d *stubMASQUEDevice) UpdateConfiguration(device.Configuration) error {
	return nil
}
func (d *stubMASQUEDevice) SetPacketWriter(device.PacketWriter) {}
func (d *stubMASQUEDevice) FrontHeadroom() int                  { return 0 }
func (d *stubMASQUEDevice) WriteInboundBuffers(packetBuffers []*buf.Buffer) error {
	buf.ReleaseMulti(packetBuffers)
	return nil
}
func (d *stubMASQUEDevice) WaitWriteInboundBuffers(packetBuffers []*buf.Buffer) error {
	buf.ReleaseMulti(packetBuffers)
	return nil
}
func (d *stubMASQUEDevice) DialContext(ctx context.Context, _ string, _ M.Socksaddr) (net.Conn, error) {
	d.dials.Add(1)
	if d.dialGate != nil {
		if err := d.dialGate(ctx); err != nil {
			return nil, err
		}
	}
	c1, c2 := net.Pipe()
	go func() {
		defer c2.Close()
		_, _ = io.Copy(io.Discard, c2)
	}()
	return c1, nil
}

func startFakeMASQUEUpgradeServer(t *testing.T, onUpgrade func()) string {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	t.Cleanup(func() { _ = listener.Close() })

	go func() {
		for {
			conn, acceptErr := listener.Accept()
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
				if onUpgrade != nil {
					onUpgrade()
				}
				_, err := io.WriteString(c, "HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: connect-ip\r\nCapsule-Protocol: ?1\r\n\r\n")
				if err != nil {
					return
				}
				// Read ADDRESS_REQUEST capsule and reply with ADDRESS_ASSIGN for 10.80.1.2/32.
				capsuleType, err := readTestVarint(reader)
				if err != nil {
					return
				}
				capsuleLen, err := readTestVarint(reader)
				if err != nil {
					return
				}
				payload := make([]byte, capsuleLen)
				if _, err := io.ReadFull(reader, payload); err != nil {
					return
				}
				_ = capsuleType
				// Send ADDRESS_ASSIGN (type=1): requestID=1, ipVersion=4, addr=10.80.1.2, prefixLen=32
				var assignPayload []byte
				assignPayload = append(assignPayload, 1, 4, 10, 80, 1, 2, 32)
				var frame []byte
				frame = append(frame, 1, byte(len(assignPayload)))
				frame = append(frame, assignPayload...)
				_, _ = c.Write(frame)
				_, _ = io.Copy(io.Discard, reader)
			}(conn)
		}
	}()
	return listener.Addr().String()
}

func readTestVarint(r *bufio.Reader) (uint64, error) {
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
		_, err := io.ReadFull(r, rest[:])
		return (val << 24) | uint64(binary.BigEndian.Uint32(append([]byte{0}, rest[:]...))), err
	default:
		var rest [7]byte
		_, err := io.ReadFull(r, rest[:])
		var buf8 [8]byte
		buf8[0] = byte(val)
		copy(buf8[1:], rest[:])
		return binary.BigEndian.Uint64(buf8[:]), err
	}
}

type onDemandTestNetworkManager struct {
	adapter.NetworkManager
}

func (onDemandTestNetworkManager) InterfaceFinder() control.InterfaceFinder { return nil }
func (onDemandTestNetworkManager) DefaultOptions() adapter.NetworkOptions   { return adapter.NetworkOptions{} }
func (onDemandTestNetworkManager) AutoDetectInterface() bool                { return false }
func (onDemandTestNetworkManager) AutoDetectInterfaceFunc(**control.Interface) control.Func {
	return nil
}
func (onDemandTestNetworkManager) AutoRedirectOutputMarkFunc() control.Func { return nil }

func TestMASQUEOnDemandDefersSuspendDuringHandshakeAndActiveConn(t *testing.T) {
	upgradeEntered := make(chan struct{}, 4)
	releaseUpgrade := make(chan struct{})
	var releaseOnce sync.Once
	addr := startFakeMASQUEUpgradeServer(t, func() {
		select {
		case upgradeEntered <- struct{}{}:
		default:
		}
		<-releaseUpgrade
	})
	t.Cleanup(func() { releaseOnce.Do(func() { close(releaseUpgrade) }) })

	host, portStr, err := net.SplitHostPort(addr)
	require.NoError(t, err)
	addrPort := netip.MustParseAddrPort(net.JoinHostPort(host, portStr))

	ctx := service.ContextWith[adapter.NetworkManager](t.Context(), onDemandTestNetworkManager{})
	ctx = service.ContextWithPtr(ctx, endpoint.NewStartupGraph())
	logger := log.NewNOPFactory().Logger()

	rawEP, err := NewClientEndpoint(ctx, nil, logger, "masque-od", option.MASQUEClientEndpointOptions{
		ServerOptions: option.ServerOptions{
			Server:     addrPort.Addr().String(),
			ServerPort: addrPort.Port(),
		},
		Version:                1,
		DisableVersionFallback: true,
		OnDemand:               true,
		HTTPClientTransportOptions: option.HTTPClientTransportOptions{
			HTTP2Options: option.HTTP2Options{
				KeepAlivePeriod: badoption.Duration(time.Minute),
			},
		},
	})
	require.NoError(t, err)
	ep := rawEP.(*ClientEndpoint)

	scope := adapter.NewScope(ctx, logger)
	t.Cleanup(func() { require.NoError(t, scope.Close()) })
	require.NoError(t, scope.Start("masque", ep, adapter.StartStateInitialize))
	// Replace internal TUN stack with stub device so DialContext works without root/network.
	stubDev := &stubMASQUEDevice{}
	ep.device = stubDev
	require.NoError(t, scope.Start("masque", ep, adapter.StartStatePostStart))

	// Simulate ReferenceManager initial unreferenced suspend.
	ep.SetKeepIdleConnections(false)
	require.Eventually(t, func() bool {
		return !ep.client.Ready()
	}, time.Second, 5*time.Millisecond)

	// Start a DialContext that wakes the endpoint; while handshake is in flight,
	// spam SetKeepIdleConnections(false) (simulating concurrent fast leaf completing).
	connCh := make(chan net.Conn, 1)
	errCh := make(chan error, 1)
	go func() {
		conn, dialErr := ep.DialContext(t.Context(), "tcp", M.ParseSocksaddr("10.80.1.1:80"))
		if dialErr != nil {
			errCh <- dialErr
			return
		}
		connCh <- conn
	}()

	select {
	case <-upgradeEntered:
	case dialErr := <-errCh:
		t.Fatalf("unexpected early dial error: %v", dialErr)
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for MASQUE upgrade handshake")
	}

	for range 5 {
		ep.SetKeepIdleConnections(false)
	}
	time.Sleep(40 * time.Millisecond)

	// Allow handshake to complete; DialContext must succeed despite repeated keep=false.
	releaseOnce.Do(func() { close(releaseUpgrade) })
	var conn net.Conn
	select {
	case conn = <-connCh:
	case dialErr := <-errCh:
		t.Fatalf("MASQUE DialContext was interrupted by SetKeepIdleConnections(false): %v", dialErr)
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for DialContext")
	}

	// While conn is still open (simulating active HTTP HEAD probe), repeated keep=false must not suspend client.
	for range 5 {
		ep.SetKeepIdleConnections(false)
	}
	time.Sleep(40 * time.Millisecond)
	require.True(t, ep.client.Ready(), "MASQUE client must stay ready while returned conn is open")

	// Closing the returned conn releases the last lease and suspends MASQUE automatically.
	require.NoError(t, conn.Close())
	require.Eventually(t, func() bool {
		return !ep.client.Ready()
	}, 2*time.Second, 10*time.Millisecond, "MASQUE client must suspend automatically after last conn closes")
	_ = masque.DefaultMTU
}

func TestMASQUEStaticSystemOnDemandEarlyDevicePacketLifecycle(t *testing.T) {
	for _, tc := range []struct {
		name        string
		addressMode string
		expectReq   bool
	}{
		{name: "default_static", addressMode: "", expectReq: false},
		{name: "request_negotiation", addressMode: masque.AddressModeRequest, expectReq: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			staticPrefix := netip.MustParsePrefix("10.80.4.5/32")
			fallbackPrefix := netip.MustParsePrefix("10.80.4.9/32")
			var handshakes atomic.Int32
			serverAddr := startFakeStaticUpgradeServer(t, func(conn net.Conn, reader *bufio.Reader) {
				n := handshakes.Add(1)
				if tc.expectReq {
					capType, payload, err := readStaticTestCapsule(reader)
					if err != nil || capType != 2 {
						return
					}
					if n >= 2 {
						// On resume after suspend, fall back to a different server-assigned IP.
						fallbackPayload := []byte{0, 4, 10, 80, 4, 9, 32, 1, 4, 0, 0, 0, 0, 32}
						if err := writeStaticTestCapsule(conn, 1, fallbackPayload); err != nil {
							return
						}
					} else {
						if err := writeStaticTestCapsule(conn, 1, payload); err != nil {
							return
						}
					}
				}
				_, _ = io.Copy(io.Discard, reader)
			})

			ctx := service.ContextWith[adapter.NetworkManager](t.Context(), onDemandTestNetworkManager{})
			ctx = service.ContextWithPtr(ctx, endpoint.NewStartupGraph())
			logger := log.NewNOPFactory().Logger()

			rawEP, err := NewClientEndpoint(ctx, nil, logger, "masque-static-od", option.MASQUEClientEndpointOptions{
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
				AddressMode:            tc.addressMode,
				OnDemand:               true,
				HTTPClientTransportOptions: option.HTTPClientTransportOptions{
					HTTP2Options: option.HTTP2Options{
						KeepAlivePeriod: badoption.Duration(time.Minute),
					},
				},
			})
			require.NoError(t, err)
			ep := rawEP.(*ClientEndpoint)

			var (
				suspendCount atomic.Int32
				resumeCount  atomic.Int32
				blockMu      sync.Mutex
				suspendEnter chan struct{}
				suspendGate  chan struct{}
			)
			_ = ep.onDemandCtrl.Close()
			ep.onDemandCtrl = endpoint.NewOnDemandController(endpoint.OnDemandOptions{
				Enabled:        true,
				PacketGrace:    150 * time.Millisecond,
				ResumeOnPacket: true,
				Suspend: func() bool {
					blockMu.Lock()
					enter := suspendEnter
					gate := suspendGate
					blockMu.Unlock()
					if enter != nil {
						select {
						case enter <- struct{}{}:
						default:
						}
					}
					if gate != nil {
						<-gate
					}
					ep.client.Suspend()
					suspendCount.Add(1)
					return true
				},
				Resume: func() {
					resumeCount.Add(1)
					ep.client.Resume()
				},
			})

			countingDev := newCountingDevice(ep.deviceOptions.Configuration)
			scope := adapter.NewScope(ctx, logger)
			t.Cleanup(func() { require.NoError(t, scope.Close()) })
			countingDev.SetPacketWriter(ep.writePacketBuffers)
			ep.device = countingDev
			ep.deviceOptions = nil
			scope.Add(countingDev.Close)
			scope.Add(ep.client.Close)
			scope.Add(ep.onDemandCtrl.Close)
			ep.startup.Initialize(scope, logger, true, nil)

			// StartStateStart prestarts only static devices; request mode defers startup until negotiation settles.
			require.NoError(t, ep.Start(adapter.StartStateStart, scope))
			if tc.expectReq {
				require.Equal(t, int32(0), countingDev.startCount.Load(), "request mode must not prestart device at StartStateStart")
			} else {
				require.Equal(t, int32(1), countingDev.startCount.Load(), "static mode must prestart device at StartStateStart")
			}

			sendRawPacketFrom := func(src netip.Addr) {
				a := src.As4()
				pkt := buf.NewPacket()
				_, _ = pkt.Write([]byte{0x45, 0, 0, 20, 0, 0, 0, 0, 64, 17, 0, 0, a[0], a[1], a[2], a[3], 10, 80, 4, 1})
				require.NoError(t, countingDev.packetWriter([]*buf.Buffer{pkt}))
			}
			sendRawPacket := func() {
				sendRawPacketFrom(staticPrefix.Addr())
			}

			if !tc.expectReq {
				// Raw OS packets arriving between StartStateStart and PostStart must be safely consumed without starting HTTP dials.
				sendRawPacket()
				sendRawPacket()
				time.Sleep(30 * time.Millisecond)
				require.Equal(t, int32(0), handshakes.Load(), "pre-PostStart raw packets must not initiate HTTP handshakes")
			}

			// StartStatePostStart begins the MASQUE client loop and brings up the first session.
			require.NoError(t, ep.Start(adapter.StartStatePostStart, scope))
			require.Eventually(t, func() bool {
				return handshakes.Load() >= 1 && ep.client.Ready()
			}, 5*time.Second, 10*time.Millisecond)
			require.Equal(t, int32(1), countingDev.startCount.Load())

			// Transition to unreferenced idle policy -> confirmed physical suspend.
			ep.SetKeepIdleConnections(false)
			require.Eventually(t, func() bool {
				return suspendCount.Load() == 1 && !ep.client.Ready()
			}, 2*time.Second, 10*time.Millisecond)

			// Raw packet on the system TUN wakes the suspended session and keeps it alive across grace renewal.
			hsBeforeWake := handshakes.Load()
			resumesBeforeWake := resumeCount.Load()
			wakeAt := time.Now()
			sendRawPacket()
			require.Eventually(t, func() bool {
				return resumeCount.Load() > resumesBeforeWake && handshakes.Load() > hsBeforeWake && ep.client.Ready()
			}, 5*time.Second, 10*time.Millisecond)
			if tc.expectReq {
				require.Equal(t, []netip.Prefix{fallbackPrefix}, countingDev.lastConfig().Address, "resumed request session must apply server fallback address")
				sendRawPacket = func() {
					sendRawPacketFrom(fallbackPrefix.Addr())
				}
			}

			// Renew grace window once while ready, verify session stays alive past the original 150ms deadline,
			// then let the renewed window expire and confirm physical re-suspend.
			if rem := time.Until(wakeAt.Add(90 * time.Millisecond)); rem > 0 {
				time.Sleep(rem)
			}
			sendRawPacket()
			if rem := time.Until(wakeAt.Add(180 * time.Millisecond)); rem > 0 {
				time.Sleep(rem)
			}
			require.Equal(t, int32(1), suspendCount.Load(), "active grace renewal must keep session alive past original PacketGrace deadline")
			require.True(t, ep.client.Ready(), "session must remain ready inside renewed PacketGrace window")
			require.Eventually(t, func() bool {
				return suspendCount.Load() == 2 && !ep.client.Ready()
			}, 2*time.Second, 10*time.Millisecond)

			// Active lease defers suspension even while raw packets arrive; releasing lease allows suspension.
			releaseLease, err := ep.AcquireOnDemandActivity(t.Context())
			require.NoError(t, err)
			ep.SetKeepIdleConnections(true)
			require.Eventually(t, func() bool {
				return ep.client.Ready()
			}, 5*time.Second, 10*time.Millisecond)
			ep.SetKeepIdleConnections(false)
			sendRawPacket()
			time.Sleep(200 * time.Millisecond)
			require.Equal(t, int32(2), suspendCount.Load(), "held activity lease must block suspension beyond PacketGrace")

			// Block the next physical suspend in flight, inject a raw packet, then release suspend and verify resume runs.
			enterCh := make(chan struct{}, 1)
			gateCh := make(chan struct{})
			blockMu.Lock()
			suspendEnter = enterCh
			suspendGate = gateCh
			blockMu.Unlock()

			releaseLease()
			select {
			case <-enterCh:
			case <-time.After(2 * time.Second):
				t.Fatal("timed out waiting for physical suspend to enter after lease release")
			}

			resumesBeforeInFlight := resumeCount.Load()
			sendRawPacket()

			blockMu.Lock()
			suspendEnter = nil
			suspendGate = nil
			blockMu.Unlock()
			close(gateCh)

			require.Eventually(t, func() bool {
				return suspendCount.Load() == 3 && resumeCount.Load() > resumesBeforeInFlight && ep.client.Ready()
			}, 5*time.Second, 10*time.Millisecond, "raw packet during in-flight suspend must trigger post-suspend resume")

			// Once grace expires again, endpoint suspends cleanly.
			require.Eventually(t, func() bool {
				return suspendCount.Load() == 4 && !ep.client.Ready()
			}, 2*time.Second, 10*time.Millisecond)
			require.Equal(t, int32(1), countingDev.startCount.Load(), "static device must never be restarted across suspend/resume cycles")
		})
	}
}

func TestMASQUEPreMatchFlowICMPRespectsDevicePause(t *testing.T) {
	ctx := pause.WithDefaultManager(t.Context())
	pauseMgr := service.FromContext[pause.Manager](ctx)
	ctx = service.ContextWith[adapter.NetworkManager](ctx, onDemandTestNetworkManager{})
	ctx = service.ContextWithPtr(ctx, endpoint.NewStartupGraph())
	logger := log.NewNOPFactory().Logger()

	rawEP, err := NewClientEndpoint(ctx, nil, logger, "masque-icmp-pause", option.MASQUEClientEndpointOptions{
		ServerOptions: option.ServerOptions{
			Server:     "127.0.0.1",
			ServerPort: 1,
		},
		Version:                1,
		DisableVersionFallback: true,
		OnDemand:               true,
	})
	require.NoError(t, err)
	ep := rawEP.(*ClientEndpoint)

	scope := adapter.NewScope(ctx, logger)
	t.Cleanup(func() { require.NoError(t, scope.Close()) })
	require.NoError(t, scope.Start("masque", ep, adapter.StartStateInitialize))
	ep.device = &stubMASQUEDevice{}
	require.NoError(t, scope.Start("masque", ep, adapter.StartStatePostStart))

	var resumes atomic.Int32
	_ = ep.onDemandCtrl.Close()
	ep.onDemandCtrl = endpoint.NewOnDemandController(endpoint.OnDemandOptions{
		Enabled:        true,
		PacketGrace:    time.Second,
		ResumeOnPacket: true,
		Suspend:        func() bool { return true },
		Resume:         func() { resumes.Add(1) },
	})
	t.Cleanup(func() { _ = ep.onDemandCtrl.Close() })
	ep.SetKeepIdleConnections(false)
	require.False(t, ep.client.Ready())

	remoteIP := netip.MustParseAddr("198.51.100.10")
	pauseMgr.DevicePause()
	require.Equal(t, adapter.PreMatchDrop, ep.PreMatchFlow(N.NetworkICMP, remoteIP))
	time.Sleep(40 * time.Millisecond)
	require.Equal(t, int32(0), resumes.Load(), "ICMP PreMatchFlow must not wake MASQUE while DevicePause is active")

	pauseMgr.DeviceWake()
	require.Equal(t, adapter.PreMatchDrop, ep.PreMatchFlow(N.NetworkICMP, remoteIP))
	require.Eventually(t, func() bool { return resumes.Load() == 1 }, time.Second, 5*time.Millisecond)
}
