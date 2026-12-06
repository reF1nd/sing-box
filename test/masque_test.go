package main

import (
	std_bufio "bufio"
	"context"
	"crypto/tls"
	"encoding/base64"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sagernet/quic-go"
	"github.com/sagernet/quic-go/http3"
	"github.com/sagernet/quic-go/quicvarint"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing-tun/gtcpip/header"
	"github.com/sagernet/sing/common"
	"github.com/sagernet/sing/common/json/badjson"
	"github.com/sagernet/sing/common/json/badoption"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"github.com/sagernet/sing/protocol/socks"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/net/http2"
)

const (
	masqueServerAddress = "10.8.0.1"
	masqueSiteAddress   = "10.9.0.5"
)

type masqueEnvironment struct {
	serverPort      uint16
	serverProxyPort uint16
	clientProxyPort uint16
}

type reservedPort struct {
	port uint16
	tcp  net.Listener
	udp  net.PacketConn
}

func (r *reservedPort) releaseUDP() {
	if r.udp != nil {
		_ = r.udp.Close()
		r.udp = nil
	}
}

func (r *reservedPort) release() {
	r.releaseUDP()
	if r.tcp != nil {
		_ = r.tcp.Close()
		r.tcp = nil
	}
}

type masquePortAllocator struct {
	held []*reservedPort
	used map[uint16]struct{}
}

func newMASQUEPortAllocator(t *testing.T) *masquePortAllocator {
	t.Helper()
	alloc := &masquePortAllocator{
		used: make(map[uint16]struct{}),
	}
	t.Cleanup(alloc.releaseAll)
	return alloc
}

func (a *masquePortAllocator) reserveTCP(t *testing.T) *reservedPort {
	t.Helper()
	for range 32 {
		ln, err := net.Listen("tcp4", "127.0.0.1:0")
		require.NoError(t, err)
		port := uint16(ln.Addr().(*net.TCPAddr).Port)
		if _, exists := a.used[port]; exists {
			_ = ln.Close()
			continue
		}
		a.used[port] = struct{}{}
		res := &reservedPort{port: port, tcp: ln}
		a.held = append(a.held, res)
		return res
	}
	t.Fatal("reserve unique loopback TCP port")
	return nil
}

func (a *masquePortAllocator) reserveTCPUDP(t *testing.T) *reservedPort {
	t.Helper()
	for range 32 {
		ln, err := net.Listen("tcp4", "127.0.0.1:0")
		require.NoError(t, err)
		port := uint16(ln.Addr().(*net.TCPAddr).Port)
		if _, exists := a.used[port]; exists {
			_ = ln.Close()
			continue
		}
		pc, err := net.ListenPacket("udp4", net.JoinHostPort("127.0.0.1", strconv.Itoa(int(port))))
		if err != nil {
			_ = ln.Close()
			continue
		}
		a.used[port] = struct{}{}
		res := &reservedPort{port: port, tcp: ln, udp: pc}
		a.held = append(a.held, res)
		return res
	}
	t.Fatal("reserve unique loopback TCP/UDP port")
	return nil
}

func (a *masquePortAllocator) releaseAll() {
	for _, res := range a.held {
		res.release()
	}
	clear(a.held)
	a.held = nil
}

func startMASQUE(t *testing.T, serverVersions []int, clientVersion int, disableVersionFallback bool, mtu uint32, serverRoutes []netip.Prefix, clientRoutes []netip.Prefix) masqueEnvironment {
	t.Helper()
	return startMASQUEConfigured(t, serverVersions, clientVersion, disableVersionFallback, mtu, serverRoutes, clientRoutes, nil)
}

func startMASQUEConfigured(t *testing.T, serverVersions []int, clientVersion int, disableVersionFallback bool, mtu uint32, serverRoutes []netip.Prefix, clientRoutes []netip.Prefix, configure func(server, client *option.Options)) masqueEnvironment {
	t.Helper()
	_, certPem, keyPem := createSelfSignedCertificate(t, "example.org")
	ports := newMASQUEPortAllocator(t)
	serverProxy := ports.reserveTCP(t)
	clientProxy := ports.reserveTCP(t)
	masqueServer := ports.reserveTCPUDP(t)
	environment := masqueEnvironment{
		serverPort:      masqueServer.port,
		serverProxyPort: serverProxy.port,
		clientProxyPort: clientProxy.port,
	}
	masquePort := masqueServer.port
	users := []option.MASQUEServerUser{{
		VPNServerUser: option.VPNServerUser{Username: "sekai", Password: "password"},
		AllowedRoutes: clientRoutes,
	}}
	serverOptions := masqueInstanceOptions(C.TypeMASQUEServer, &option.MASQUEServerEndpointOptions{
		ListenOptions: option.ListenOptions{
			Listen:     common.Ptr(badoption.Addr(netip.MustParseAddr("127.0.0.1"))),
			ListenPort: masquePort,
		},
		MASQUEEndpointOptions: option.MASQUEEndpointOptions{MTU: mtu},
		Users:                 users,
		Version:               serverVersions,
		InboundTLSOptionsContainer: option.InboundTLSOptionsContainer{
			TLS: &option.InboundTLSOptions{
				Enabled:         true,
				ServerName:      "example.org",
				CertificatePath: certPem,
				KeyPath:         keyPem,
			},
		},
		Address:         []netip.Prefix{netip.MustParsePrefix(masqueServerAddress + "/24")},
		AdvertiseRoutes: serverRoutes,
	}, environment.serverProxyPort, "")
	clientOptions := masqueInstanceOptions(C.TypeMASQUEClient, &option.MASQUEClientEndpointOptions{
		ServerOptions: option.ServerOptions{
			Server:     "127.0.0.1",
			ServerPort: masquePort,
		},
		MASQUEEndpointOptions: option.MASQUEEndpointOptions{MTU: mtu},
		Username:              users[0].Username,
		Password:              users[0].Password,
		OutboundTLSOptionsContainer: option.OutboundTLSOptionsContainer{
			TLS: &option.OutboundTLSOptions{
				Enabled:         true,
				ServerName:      "example.org",
				CertificatePath: certPem,
			},
		},
		Version:                clientVersion,
		DisableVersionFallback: disableVersionFallback,
		AdvertiseRoutes:        clientRoutes,
	}, environment.clientProxyPort, "127.0.0.1")
	if configure != nil {
		// Release only the reserved UDP socket so fallback tests can bind
		// custom UDP listeners on masquePort while keeping TCP ports held.
		masqueServer.releaseUDP()
		configure(&serverOptions, &clientOptions)
	}
	serverProxy.release()
	masqueServer.release()
	startInstance(t, serverOptions)
	clientProxy.release()
	startInstance(t, clientOptions)
	waitForVPNClientReady(t, environment.clientProxyPort, reserveEchoPort(t), masqueServerAddress)
	return environment
}

func masqueInstanceOptions(endpointType string, endpointOptions any, proxyPort uint16, overrideAddress string) option.Options {
	return option.Options{
		Endpoints: []option.Endpoint{
			{
				Type:    endpointType,
				Tag:     "masque",
				Options: endpointOptions,
			},
		},
		Inbounds: []option.Inbound{
			{
				Type: C.TypeSOCKS,
				Tag:  "socks-in",
				Options: &option.SocksInboundOptions{
					ListenOptions: option.ListenOptions{
						Listen:     common.Ptr(badoption.Addr(netip.MustParseAddr("127.0.0.1"))),
						ListenPort: proxyPort,
					},
				},
			},
		},
		Outbounds: []option.Outbound{
			{
				Type: C.TypeDirect,
				Tag:  "direct",
			},
		},
		Route: &option.RouteOptions{
			Rules: []option.Rule{
				{
					Type: C.RuleTypeDefault,
					DefaultOptions: option.DefaultRule{
						RawDefaultRule: option.RawDefaultRule{
							Inbound: []string{"socks-in"},
						},
						RuleAction: option.RuleAction{
							Action: C.RuleActionTypeRoute,
							RouteOptions: option.RouteActionOptions{
								Outbound: option.OutboundReference{Tag: "masque"},
							},
						},
					},
				},
				{
					Type: C.RuleTypeDefault,
					DefaultOptions: option.DefaultRule{
						RawDefaultRule: option.RawDefaultRule{
							Inbound: []string{"masque"},
						},
						RuleAction: option.RuleAction{
							Action: C.RuleActionTypeRoute,
							RouteOptions: option.RouteActionOptions{
								Outbound: option.OutboundReference{Tag: "direct"},
								RawRouteOptionsActionOptions: option.RawRouteOptionsActionOptions{
									OverrideAddress: overrideAddress,
								},
							},
						},
					},
				},
			},
		},
	}
}

func TestMASQUESelfToSelf(t *testing.T) {
	for _, testCase := range []struct {
		name    string
		version int
	}{
		{"HTTP3", 3},
		{"HTTP2", 2},
		{"HTTP1", 1},
	} {
		t.Run(testCase.name, func(t *testing.T) {
			environment := startMASQUE(t, nil, testCase.version, true, 0, nil, nil)
			testSuitVPN(t, environment.clientProxyPort, reserveEchoPort(t), masqueServerAddress)
		})
	}
}

func TestMASQUEVersionFallback(t *testing.T) {
	environment := startMASQUE(t, []int{1, 2}, 0, false, 0, nil, nil)
	testSuitVPN(t, environment.clientProxyPort, reserveEchoPort(t), masqueServerAddress)
}

func TestMASQUEHTTP2ConnectMode(t *testing.T) {
	address := netip.MustParsePrefix("10.8.0.2/32")
	destination := netip.MustParseAddrPort("192.0.2.1:1234")
	for _, mode := range []string{"plain", "extended"} {
		t.Run(mode, func(t *testing.T) {
			server := httptest.NewUnstartedServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
				assert.Equal(t, 2, request.ProtoMajor)
				assert.Equal(t, http.MethodConnect, request.Method)
				if mode == "plain" {
					assert.Equal(t, "example.org:443", request.Host)
					assert.Empty(t, request.URL.Path)
					assert.Empty(t, request.Header.Get(":protocol"))
					assert.Empty(t, request.Header.Get("Capsule-Protocol"))
				} else {
					assert.Equal(t, "example.org", request.Host)
					assert.Equal(t, "/vpn", request.URL.Path)
					assert.Equal(t, "example-ip", request.Header.Get(":protocol"))
					assert.Equal(t, "?1", request.Header.Get("Capsule-Protocol"))
					writer.Header().Set("Capsule-Protocol", "?1")
				}
				assert.Equal(t, "example-ip", request.Header.Get("X-Connect-Proto"))
				writer.(http.Flusher).Flush()

				capsuleType, reader, err := http3.NewCapsuleParser(request.Body).Next()
				if !assert.NoError(t, err) || !assert.Zero(t, capsuleType) {
					return
				}
				packet, err := io.ReadAll(reader)
				if !assert.NoError(t, err) {
					return
				}
				payload, isUDP := endpointUDPPayload(packet)
				if !assert.True(t, isUDP) {
					return
				}
				ipHeader := header.IPv4(packet)
				assert.Equal(t, address.Addr(), ipHeader.SourceAddr())
				source := netip.AddrPortFrom(ipHeader.SourceAddr(), header.UDP(ipHeader.Payload()).SourcePort())
				response := newIPv4UDPPacket(destination, source, payload)
				assert.NoError(t, http3.WriteCapsule(quicvarint.NewWriter(writer), 0, response))
				writer.(http.Flusher).Flush()
				<-request.Context().Done()
			}))
			server.EnableHTTP2 = true
			require.NoError(t, http2.ConfigureServer(server.Config, nil))
			server.StartTLS()
			t.Cleanup(server.Close)

			instance := startInstance(t, masqueInstanceOptions(C.TypeMASQUEClient, &option.MASQUEClientEndpointOptions{
				ServerOptions: option.ServerOptions{
					Server:     "127.0.0.1",
					ServerPort: uint16(server.Listener.Addr().(*net.TCPAddr).Port),
				},
				OutboundTLSOptionsContainer: option.OutboundTLSOptionsContainer{
					TLS: &option.OutboundTLSOptions{Enabled: true, Insecure: true},
				},
				Headers: badoption.HTTPHeader{
					"Host":            {"example.org"},
					"X-Connect-Proto": {"example-ip"},
				},
				Version:                 2,
				DisableVersionFallback:  true,
				Path:                    "/vpn",
				Protocol:                "example-ip",
				HTTP2ConnectMode:        mode,
				DisableCapsuleContextID: true,
				Address:                 []netip.Prefix{address},
				OnDemand:                true,
			}, reserveLoopbackTCPPort(t), ""))
			endpoint, loaded := instance.Outbound().Outbound("masque")
			require.True(t, loaded)
			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()
			conn, err := endpoint.DialContext(ctx, N.NetworkUDP, M.SocksaddrFromNetIP(destination))
			require.NoError(t, err)
			defer conn.Close()
			require.NoError(t, conn.SetDeadline(time.Now().Add(5*time.Second)))
			require.NoError(t, writeAndReadPacketEcho(conn, []byte("ping")))
		})
	}
}

func TestMASQUEVersionFallbackUDPBlackhole(t *testing.T) {
	for _, version := range []int{2, 1} {
		t.Run(strconv.Itoa(version), func(t *testing.T) {
			environment := startMASQUEConfigured(t, []int{version}, 3, false, 1280, nil, nil, func(server, client *option.Options) {
				serverOptions := server.Endpoints[0].Options.(*option.MASQUEServerEndpointOptions)
				// Keep UDP open without responding, so QUIC has to time out
				// rather than receiving an immediate connection-refused error.
				socket, err := net.ListenPacket("udp4", net.JoinHostPort("127.0.0.1", strconv.Itoa(int(serverOptions.ListenPort))))
				require.NoError(t, err)
				t.Cleanup(func() { socket.Close() })
			})
			testSuitVPN(t, environment.clientProxyPort, reserveEchoPort(t), masqueServerAddress)
		})
	}
}

func TestMASQUEVersionFallbackAfterHTTP3Failure(t *testing.T) {
	var requests atomic.Int32
	environment := startMASQUEConfigured(t, []int{2}, 3, false, 1280, nil, nil, func(server, client *option.Options) {
		serverOptions := server.Endpoints[0].Options.(*option.MASQUEServerEndpointOptions)
		certificate, err := tls.LoadX509KeyPair(serverOptions.TLS.CertificatePath, serverOptions.TLS.KeyPath)
		require.NoError(t, err)
		socket, err := net.ListenPacket("udp4", net.JoinHostPort("127.0.0.1", strconv.Itoa(int(serverOptions.ListenPort))))
		require.NoError(t, err)
		t.Cleanup(func() { socket.Close() })
		listener, err := quic.ListenEarly(socket, &tls.Config{
			Certificates: []tls.Certificate{certificate},
			NextProtos:   []string{http3.NextProtoH3},
		}, &quic.Config{EnableDatagrams: true})
		require.NoError(t, err)
		t.Cleanup(func() { listener.Close() })
		type connectionKey struct{}
		h3Server := &http3.Server{
			EnableDatagrams: true,
			ConnContext: func(ctx context.Context, conn *quic.Conn) context.Context {
				return context.WithValue(ctx, connectionKey{}, conn)
			},
			Handler: http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
				requests.Add(1)
				writer.WriteHeader(http.StatusOK)
				writer.(http.Flusher).Flush()
				// Wait for the client's first capsule, proving OpenTunnel already
				// succeeded, then fail the underlying QUIC connection.
				if _, readErr := io.ReadFull(request.Body, make([]byte, 1)); readErr == nil {
					conn := request.Context().Value(connectionKey{}).(*quic.Conn)
					conn.CloseWithError(0x102, "test connection failure")
				}
			}),
		}
		done := make(chan struct{})
		go func() {
			defer close(done)
			h3Server.ServeListener(listener)
		}()
		t.Cleanup(func() {
			h3Server.Close()
			<-done
		})
	})
	require.EqualValues(t, 1, requests.Load(), "a failed H3 session must fall back on reconnect")
	testSuitVPN(t, environment.clientProxyPort, reserveEchoPort(t), masqueServerAddress)
}
func TestMASQUEAdvertiseRoutes(t *testing.T) {
	environment := startMASQUE(t, nil, 0, false, 0, nil, []netip.Prefix{netip.MustParsePrefix("10.9.0.0/24")})
	readinessPort := reserveEchoPort(t)
	closeEcho := startReadinessEcho(t, readinessPort)
	waitForVPNRemoteReady(t, environment.serverProxyPort, masqueSiteAddress, readinessPort, 30*time.Second)
	closeEcho()
	testSuitVPN(t, environment.serverProxyPort, reserveEchoPort(t), masqueSiteAddress)
}

func TestMASQUEInnerDomainResolver(t *testing.T) {
	newHosts := func(tag string, entries map[string]string) option.DNSServerOptions {
		hosts := new(badjson.TypedMap[string, option.HostsDNSPredefinedValue])
		for domain, address := range entries {
			hosts.Put(domain, option.HostsDNSPredefinedValue{Addresses: []netip.Addr{netip.MustParseAddr(address)}})
		}
		return option.DNSServerOptions{Type: C.DNSTypeHosts, Tag: tag, Options: &option.HostsDNSServerOptions{Predefined: hosts}}
	}
	environment := startMASQUEConfigured(t, []int{1}, 1, true, 0, nil,
		[]netip.Prefix{netip.MustParsePrefix("10.9.0.0/24")}, func(server, client *option.Options) {
			for _, options := range []*option.Options{server, client} {
				options.DNS = &option.DNSOptions{RawDNSOptions: option.RawDNSOptions{
					Servers: []option.DNSServerOptions{
						newHosts("default", nil),
						newHosts("outer", map[string]string{"masque.invalid": "127.0.0.1"}),
						newHosts("inner", map[string]string{
							"server.invalid": masqueServerAddress,
							"client.invalid": masqueSiteAddress,
						}),
					},
					Final: "default",
				}}
			}
			server.Endpoints[0].Options.(*option.MASQUEServerEndpointOptions).InnerDomainResolver = &option.DomainResolveOptions{Server: "inner"}
			clientOptions := client.Endpoints[0].Options.(*option.MASQUEClientEndpointOptions)
			clientOptions.InnerDomainResolver = &option.DomainResolveOptions{Server: "inner"}
			clientOptions.DomainResolver = &option.DomainResolveOptions{Server: "outer"}
			clientOptions.Server = "masque.invalid"
		})
	readinessPort := reserveEchoPort(t)
	closeEcho := startReadinessEcho(t, readinessPort)
	waitForVPNRemoteReady(t, environment.serverProxyPort, masqueSiteAddress, readinessPort, 30*time.Second)
	closeEcho()
	// Only the selected inner resolver knows these destinations; only the outer
	// resolver knows the MASQUE server. Both TCP and UDP must traverse the tunnel.
	testSuitVPN(t, environment.clientProxyPort, reserveEchoPort(t), "server.invalid")
	testSuitVPN(t, environment.serverProxyPort, reserveEchoPort(t), "client.invalid")
}

func TestMASQUENoRoute(t *testing.T) {
	environment := startMASQUE(t, nil, 0, false, 0, []netip.Prefix{netip.MustParsePrefix("10.9.0.0/24")}, nil)
	for _, proxyPort := range []uint16{environment.clientProxyPort, environment.serverProxyPort} {
		dialer := socks.NewClient(N.SystemDialer, M.ParseSocksaddrHostPort("127.0.0.1", proxyPort), socks.Version5, "", "")
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		conn, err := dialer.DialContext(ctx, N.NetworkTCP, M.ParseSocksaddrHostPort("10.10.0.1", 80))
		if err == nil {
			conn.Close()
		}
		require.Error(t, err)
		require.NoError(t, ctx.Err())
		cancel()
	}
}

func TestMASQUEPacketTooBig(t *testing.T) {
	environment := startMASQUE(t, nil, 3, true, 1500, nil, nil)
	testSuitVPN(t, environment.clientProxyPort, reserveEchoPort(t), masqueServerAddress)
}

func TestMASQUEReconnectBackoff(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	var accepted atomic.Int32
	go func() {
		for {
			conn, acceptErr := listener.Accept()
			if acceptErr != nil {
				return
			}
			accepted.Add(1)
			conn.Close()
		}
	}()
	t.Cleanup(func() {
		listener.Close()
	})
	startInstance(t, masqueInstanceOptions(C.TypeMASQUEClient, &option.MASQUEClientEndpointOptions{
		ServerOptions: option.ServerOptions{
			Server:     "127.0.0.1",
			ServerPort: uint16(listener.Addr().(*net.TCPAddr).Port),
		},
		Version: 1,
	}, reserveLoopbackTCPPort(t), ""))
	time.Sleep(2500 * time.Millisecond)
	require.Positive(t, accepted.Load())
	require.LessOrEqual(t, accepted.Load(), int32(3))
}

func TestMASQUEStuckClient(t *testing.T) {
	environment := startMASQUE(t, nil, 0, false, 0, nil, nil)
	stuckConn, err := tls.Dial("tcp", "127.0.0.1:"+strconv.Itoa(int(environment.serverPort)), &tls.Config{
		ServerName:         "example.org",
		InsecureSkipVerify: true,
		NextProtos:         []string{"http/1.1"},
	})
	require.NoError(t, err)
	t.Cleanup(func() {
		stuckConn.Close()
	})
	_, err = stuckConn.Write([]byte("GET /.well-known/masque/ip/*/*/ HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: Upgrade\r\nUpgrade: connect-ip\r\nCapsule-Protocol: ?1\r\nAuthorization: Basic " + base64.StdEncoding.EncodeToString([]byte("sekai:password")) + "\r\n\r\n"))
	require.NoError(t, err)
	reader := std_bufio.NewReader(stuckConn)
	response, err := http.ReadResponse(reader, nil)
	require.NoError(t, err)
	require.Equal(t, http.StatusSwitchingProtocols, response.StatusCode)
	require.Equal(t, uint64(1), readVarint(t, reader))
	capsuleLength := readVarint(t, reader)
	capsule := make([]byte, capsuleLength)
	_, err = io.ReadFull(reader, capsule)
	require.NoError(t, err)
	require.Equal(t, byte(4), capsule[1])
	stuckAddress := netip.AddrFrom4([4]byte(capsule[2:6]))

	dialer := socks.NewClient(N.SystemDialer, M.ParseSocksaddrHostPort("127.0.0.1", environment.serverProxyPort), socks.Version5, "", "")
	floodConn, err := dialer.DialContext(context.Background(), N.NetworkUDP, M.SocksaddrFrom(stuckAddress, 9))
	require.NoError(t, err)
	t.Cleanup(func() {
		floodConn.Close()
	})
	floodDone := make(chan struct{})
	go func() {
		defer close(floodDone)
		payload := make([]byte, 1200)
		for range 4096 {
			_, writeErr := floodConn.Write(payload)
			if writeErr != nil {
				return
			}
		}
	}()
	select {
	case <-floodDone:
	case <-time.After(10 * time.Second):
	}

	echoPort := reserveEchoPort(t)
	closeEcho := startReadinessEcho(t, echoPort)
	defer closeEcho()
	require.NoError(t, probeVPNTCPWithTimeout(environment.clientProxyPort, masqueServerAddress, echoPort, 5*time.Second))
}

func TestMASQUEH3CongestionAlgorithms(t *testing.T) {
	for _, pair := range [][2]option.H3CongestionControl{{"new_reno", "new_reno"}, {"cubic", "cubic"}, {"bbr", "bbr"}, {"none", "none"}, {"none", ""}, {"", "none"}, {"bbr", "cubic"}} {
		t.Run(string(pair[0])+"/"+string(pair[1]), func(t *testing.T) {
			environment := startMASQUEConfigured(t, nil, 3, true, 1280, nil, nil, func(server, client *option.Options) {
				server.Endpoints[0].Options.(*option.MASQUEServerEndpointOptions).H3CongestionControl = pair[1]
				client.Endpoints[0].Options.(*option.MASQUEClientEndpointOptions).H3CongestionControl = pair[0]
			})
			testSuitVPN(t, environment.clientProxyPort, reserveEchoPort(t), masqueServerAddress)
		})
	}
}

func TestMASQUEH3CongestionFallback(t *testing.T) {
	for _, algorithm := range []option.H3CongestionControl{"new_reno", "cubic", "bbr", "none"} {
		for _, version := range []int{1, 2} {
			t.Run(string(algorithm)+"/"+strconv.Itoa(version), func(t *testing.T) {
				environment := startMASQUEConfigured(t, []int{version}, 3, false, 1280, nil, nil, func(server, client *option.Options) {
					client.Endpoints[0].Options.(*option.MASQUEClientEndpointOptions).H3CongestionControl = algorithm
				})
				testSuitVPN(t, environment.clientProxyPort, reserveEchoPort(t), masqueServerAddress)
			})
		}
	}
}

func TestMASQUETCPCongestionAlgorithms(t *testing.T) {
	for _, pair := range [][2]option.TCPCongestionControl{{"", ""}, {"reno", "reno"}, {"cubic", "cubic"}, {"bbr", "bbr"}, {"bbr", "cubic"}, {"", "bbr"}} {
		t.Run(string(pair[0])+"/"+string(pair[1]), func(t *testing.T) {
			environment := startMASQUEConfigured(t, nil, 3, true, 1280, nil, nil, func(server, client *option.Options) {
				serverEndpoint := server.Endpoints[0].Options.(*option.MASQUEServerEndpointOptions)
				clientEndpoint := client.Endpoints[0].Options.(*option.MASQUEClientEndpointOptions)
				serverEndpoint.TCPCongestionControl = pair[1]
				clientEndpoint.TCPCongestionControl = pair[0]
				serverEndpoint.H3CongestionControl = option.H3CongestionNone
				clientEndpoint.H3CongestionControl = option.H3CongestionNone
			})
			// Echo and large transfers exercise both TCP senders; UDP remains unaffected.
			testSuitVPN(t, environment.clientProxyPort, reserveEchoPort(t), masqueServerAddress)
		})
	}
}

func TestMASQUETCPCongestionVersions(t *testing.T) {
	for _, algorithm := range []option.TCPCongestionControl{"reno", "cubic", "bbr"} {
		for _, version := range []int{1, 2} {
			for _, fallback := range []bool{false, true} {
				name := string(algorithm) + "/HTTP" + strconv.Itoa(version) + "/fallback=" + strconv.FormatBool(fallback)
				t.Run(name, func(t *testing.T) {
					clientVersion := version
					if fallback {
						clientVersion = 3
					}
					environment := startMASQUEConfigured(t, []int{version}, clientVersion, !fallback, 1280, nil, nil, func(server, client *option.Options) {
						server.Endpoints[0].Options.(*option.MASQUEServerEndpointOptions).TCPCongestionControl = algorithm
						client.Endpoints[0].Options.(*option.MASQUEClientEndpointOptions).TCPCongestionControl = algorithm
					})
					testSuitVPN(t, environment.clientProxyPort, reserveEchoPort(t), masqueServerAddress)
				})
			}
		}
	}
}

func TestMASQUETCPCongestionShadowsocks(t *testing.T) {
	ssPort := reserveEchoPort(t)
	const method = "aes-128-gcm"
	const password = "masque-tcp-congestion-test"
	startInstance(t, option.Options{
		Inbounds: []option.Inbound{{
			Type: C.TypeShadowsocks,
			Options: &option.ShadowsocksInboundOptions{
				ListenOptions: option.ListenOptions{
					Listen:     common.Ptr(badoption.Addr(netip.MustParseAddr("127.0.0.1"))),
					ListenPort: ssPort,
				},
				Method:   method,
				Password: password,
			},
		}},
		Outbounds: []option.Outbound{{Type: C.TypeDirect}},
	})
	environment := startMASQUEConfigured(t, nil, 3, true, 1280, nil, nil, func(server, client *option.Options) {
		serverEndpoint := server.Endpoints[0].Options.(*option.MASQUEServerEndpointOptions)
		clientEndpoint := client.Endpoints[0].Options.(*option.MASQUEClientEndpointOptions)
		serverEndpoint.TCPCongestionControl = option.TCPCongestionBBR
		serverEndpoint.H3CongestionControl = option.H3CongestionNone
		clientEndpoint.H3CongestionControl = option.H3CongestionNone
		server.Outbounds = []option.Outbound{{
			Type: C.TypeShadowsocks,
			Tag:  "ss",
			Options: &option.ShadowsocksOutboundOptions{
				ServerOptions: option.ServerOptions{Server: "127.0.0.1", ServerPort: ssPort},
				Method:        method,
				Password:      password,
			},
		}}
		route := &server.Route.Rules[1].DefaultOptions.RouteOptions
		route.Outbound = option.OutboundReference{Tag: "ss"}
		route.OverrideAddress = "127.0.0.1"
	})
	testSuitVPN(t, environment.clientProxyPort, reserveEchoPort(t), masqueServerAddress)
}

func TestMASQUEReservedAddressModes(t *testing.T) {
	const reservedIP = "10.8.0.8"
	type modeCase struct {
		name        string
		address     []netip.Prefix
		addressMode string
	}
	modes := []modeCase{
		{name: "dynamic"},
		{name: "static_default", address: []netip.Prefix{netip.MustParsePrefix(reservedIP + "/24")}},
		{name: "static_explicit", address: []netip.Prefix{netip.MustParsePrefix(reservedIP + "/24")}, addressMode: "static"},
		{name: "request_match", address: []netip.Prefix{netip.MustParsePrefix(reservedIP + "/24")}, addressMode: "request"},
		{name: "request_fallback_to_reserved", address: []netip.Prefix{netip.MustParsePrefix("10.8.0.99/24")}, addressMode: "request"},
	}
	for _, version := range []int{3, 2, 1} {
		for _, tc := range modes {
			t.Run("HTTP"+strconv.Itoa(version)+"/"+tc.name, func(t *testing.T) {
				environment := startMASQUEConfigured(t, []int{version}, version, true, 1280, nil, nil, func(server, client *option.Options) {
					serverEndpoint := server.Endpoints[0].Options.(*option.MASQUEServerEndpointOptions)
					serverEndpoint.Users = []option.MASQUEServerUser{{
						VPNServerUser: option.VPNServerUser{
							Username: "sekai",
							Password: "password",
							Address:  []netip.Prefix{netip.MustParsePrefix(reservedIP + "/32")},
						},
					}}
					clientEndpoint := client.Endpoints[0].Options.(*option.MASQUEClientEndpointOptions)
					clientEndpoint.Address = tc.address
					clientEndpoint.AddressMode = tc.addressMode
				})
				// Verify bidirectional TCP & UDP: client -> server and server -> client reserved IP.
				testSuitVPN(t, environment.clientProxyPort, reserveEchoPort(t), masqueServerAddress)
				testSuitVPN(t, environment.serverProxyPort, reserveEchoPort(t), reservedIP)
			})
		}
	}
}

func startTaggedEchoServers(t *testing.T, tag string) (uint16, uint16) {
	t.Helper()
	tcpListener, err := net.Listen("tcp4", "127.0.0.1:0")
	require.NoError(t, err)
	t.Cleanup(func() { tcpListener.Close() })
	go func() {
		for {
			conn, acceptErr := tcpListener.Accept()
			if acceptErr != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				buf := make([]byte, 2048)
				for {
					n, readErr := c.Read(buf)
					if n > 0 {
						_, writeErr := c.Write(append([]byte(tag+":"), buf[:n]...))
						if writeErr != nil {
							return
						}
					}
					if readErr != nil {
						return
					}
				}
			}(conn)
		}
	}()

	udpConn, err := net.ListenPacket("udp4", "127.0.0.1:0")
	require.NoError(t, err)
	t.Cleanup(func() { udpConn.Close() })
	go func() {
		buf := make([]byte, 2048)
		for {
			n, addr, readErr := udpConn.ReadFrom(buf)
			if readErr != nil {
				return
			}
			_, _ = udpConn.WriteTo(append([]byte(tag+":"), buf[:n]...), addr)
		}
	}()

	return uint16(tcpListener.Addr().(*net.TCPAddr).Port), uint16(udpConn.LocalAddr().(*net.UDPAddr).Port)
}

func verifyTaggedEchoViaSOCKS(t *testing.T, proxyPort uint16, tcpPort uint16, udpPort uint16, expectedTag string) {
	t.Helper()
	socksClient := socks.NewClient(N.SystemDialer, M.ParseSocksaddrHostPort("127.0.0.1", proxyPort), socks.Version5, "", "")

	// TCP check with retry until tunnel is ready.
	require.Eventually(t, func() bool {
		ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
		defer cancel()
		conn, err := socksClient.DialContext(ctx, N.NetworkTCP, M.ParseSocksaddrHostPort("127.0.0.1", tcpPort))
		if err != nil {
			return false
		}
		defer conn.Close()
		_ = conn.SetDeadline(time.Now().Add(2 * time.Second))
		if _, err = conn.Write([]byte("ping-tcp")); err != nil {
			return false
		}
		reply := make([]byte, 64)
		n, err := conn.Read(reply)
		return err == nil && strings.EqualFold(string(reply[:n]), expectedTag+":ping-tcp")
	}, 20*time.Second, 150*time.Millisecond, "TCP through %s failed", expectedTag)

	// UDP check.
	require.Eventually(t, func() bool {
		ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
		defer cancel()
		conn, err := socksClient.ListenPacket(ctx, M.ParseSocksaddrHostPort("127.0.0.1", udpPort))
		if err != nil {
			return false
		}
		defer conn.Close()
		_ = conn.SetDeadline(time.Now().Add(2 * time.Second))
		target := M.ParseSocksaddrHostPort("127.0.0.1", udpPort)
		if _, err = conn.WriteTo([]byte("ping-udp"), target.UDPAddr()); err != nil {
			return false
		}
		reply := make([]byte, 64)
		n, _, err := conn.ReadFrom(reply)
		return err == nil && string(reply[:n]) == expectedTag+":ping-udp"
	}, 10*time.Second, 150*time.Millisecond, "UDP through %s failed", expectedTag)
}

func TestMASQUEFourNodeShadowsocksTopology(t *testing.T) {
	const (
		ssMethod = "aes-128-gcm"
		ssPort   = uint16(8388)
	)
	_, certPem, keyPem := createSelfSignedCertificate(t, "example.org")

	type nodeSpec struct {
		name         string
		username     string
		masquePass   string
		ssPass       string
		reservedIP   string
		staticClient bool
		socksPortA   uint16
		localSSPort  uint16
		echoTCPPort  uint16
		echoUDPPort  uint16
	}
	nodes := []nodeSpec{
		{name: "B", username: "b", masquePass: "mb", ssPass: "ss-pass-b", reservedIP: "10.80.1.8", staticClient: true},
		{name: "C", username: "c", masquePass: "mc", ssPass: "ss-pass-c", reservedIP: "10.80.1.9", staticClient: true},
		{name: "D", username: "d", masquePass: "md", ssPass: "ss-pass-d", reservedIP: "10.80.1.10", staticClient: false},
	}
	for i := range nodes {
		nodes[i].echoTCPPort, nodes[i].echoUDPPort = startTaggedEchoServers(t, "node-"+nodes[i].name)
	}
	ports := newMASQUEPortAllocator(t)
	masqueServer := ports.reserveTCPUDP(t)
	masquePort := masqueServer.port
	socksRes := make([]*reservedPort, len(nodes))
	ssRes := make([]*reservedPort, len(nodes))
	for i := range nodes {
		socksRes[i] = ports.reserveTCP(t)
		ssRes[i] = ports.reserveTCPUDP(t)
		nodes[i].socksPortA = socksRes[i].port
		nodes[i].localSSPort = ssRes[i].port
	}

	buildServerA := func() option.Options {
		users := make([]option.MASQUEServerUser, 0, len(nodes)+1)
		inbounds := make([]option.Inbound, 0, len(nodes))
		outbounds := make([]option.Outbound, 0, len(nodes)+1)
		rules := make([]option.Rule, 0, len(nodes))
		for _, n := range nodes {
			users = append(users, option.MASQUEServerUser{
				VPNServerUser: option.VPNServerUser{
					Username: n.username,
					Password: n.masquePass,
					Address:  []netip.Prefix{netip.MustParsePrefix(n.reservedIP + "/32")},
				},
			})
			inbounds = append(inbounds, option.Inbound{
				Type: C.TypeSOCKS,
				Tag:  "socks-" + n.username,
				Options: &option.SocksInboundOptions{
					ListenOptions: option.ListenOptions{
						Listen:     common.Ptr(badoption.Addr(netip.MustParseAddr("127.0.0.1"))),
						ListenPort: n.socksPortA,
					},
				},
			})
			outbounds = append(outbounds, option.Outbound{
				Type: C.TypeShadowsocks,
				Tag:  "ss-" + n.username,
				Options: &option.ShadowsocksOutboundOptions{
					DialerOptions: option.DialerOptions{
						Detour: option.OutboundReference{Tag: "mq-hub"},
					},
					ServerOptions: option.ServerOptions{
						Server:     n.reservedIP,
						ServerPort: ssPort,
					},
					Method:   ssMethod,
					Password: n.ssPass,
				},
			})
			rules = append(rules, option.Rule{
				Type: C.RuleTypeDefault,
				DefaultOptions: option.DefaultRule{
					RawDefaultRule: option.RawDefaultRule{
						Inbound: []string{"socks-" + n.username},
					},
					RuleAction: option.RuleAction{
						Action: C.RuleActionTypeRoute,
						RouteOptions: option.RouteActionOptions{
							Outbound: option.OutboundReference{Tag: "ss-" + n.username},
						},
					},
				},
			})
		}
		users = append(users, option.MASQUEServerUser{VPNServerUser: option.VPNServerUser{Username: "other", Password: "mo"}})
		outbounds = append(outbounds, option.Outbound{Type: C.TypeDirect, Tag: "direct"})
		return option.Options{
			Endpoints: []option.Endpoint{{
				Type: C.TypeMASQUEServer,
				Tag:  "mq-hub",
				Options: &option.MASQUEServerEndpointOptions{
					ListenOptions: option.ListenOptions{
						Listen:     common.Ptr(badoption.Addr(netip.MustParseAddr("127.0.0.1"))),
						ListenPort: masquePort,
					},
					Users:   users,
					Version: []int{3},
					InboundTLSOptionsContainer: option.InboundTLSOptionsContainer{
						TLS: &option.InboundTLSOptions{
							Enabled:         true,
							ServerName:      "example.org",
							CertificatePath: certPem,
							KeyPath:         keyPem,
						},
					},
					Address: []netip.Prefix{netip.MustParsePrefix("10.80.1.1/24")},
				},
			}},
			Inbounds:  inbounds,
			Outbounds: outbounds,
			Route:     &option.RouteOptions{Rules: rules},
		}
	}

	buildClientNode := func(n nodeSpec) option.Options {
		clientOpts := &option.MASQUEClientEndpointOptions{
			ServerOptions: option.ServerOptions{
				Server:     "127.0.0.1",
				ServerPort: masquePort,
			},
			Username:               n.username,
			Password:               n.masquePass,
			Version:                3,
			DisableVersionFallback: true,
			HTTPClientTransportOptions: option.HTTPClientTransportOptions{
				HTTP3Options: option.QUICOptions{
					HTTP2Options: option.HTTP2Options{
						IdleTimeout:     badoption.Duration(2 * time.Second),
						KeepAlivePeriod: badoption.Duration(500 * time.Millisecond),
					},
				},
			},
			OutboundTLSOptionsContainer: option.OutboundTLSOptionsContainer{
				TLS: &option.OutboundTLSOptions{
					Enabled:         true,
					ServerName:      "example.org",
					CertificatePath: certPem,
				},
			},
		}
		if n.staticClient {
			clientOpts.Address = []netip.Prefix{netip.MustParsePrefix(n.reservedIP + "/24")}
		}
		return option.Options{
			Endpoints: []option.Endpoint{{
				Type:    C.TypeMASQUEClient,
				Tag:     "mq-" + n.username,
				Options: clientOpts,
			}},
			Inbounds: []option.Inbound{{
				Type: C.TypeShadowsocks,
				Tag:  "ss-in-" + n.username,
				Options: &option.ShadowsocksInboundOptions{
					ListenOptions: option.ListenOptions{
						Listen:     common.Ptr(badoption.Addr(netip.MustParseAddr("127.0.0.1"))),
						ListenPort: n.localSSPort,
					},
					Method:   ssMethod,
					Password: n.ssPass,
				},
			}},
			Outbounds: []option.Outbound{{Type: C.TypeDirect, Tag: "direct"}},
			Route: &option.RouteOptions{
				Rules: []option.Rule{{
					Type: C.RuleTypeDefault,
					DefaultOptions: option.DefaultRule{
						RawDefaultRule: option.RawDefaultRule{
							Inbound: []string{"mq-" + n.username},
						},
						RuleAction: option.RuleAction{
							Action: C.RuleActionTypeRoute,
							RouteOptions: option.RouteActionOptions{
								Outbound: option.OutboundReference{Tag: "direct"},
								RawRouteOptionsActionOptions: option.RawRouteOptionsActionOptions{
									OverrideAddress: "127.0.0.1",
									OverridePort:    n.localSSPort,
								},
							},
						},
					},
				}},
			},
		}
	}

	masqueServer.release()
	for _, res := range socksRes {
		res.release()
	}
	instanceA := startInstance(t, buildServerA())

	// Start in scrambled order: D -> B -> C.
	ssRes[2].release()
	_ = startInstance(t, buildClientNode(nodes[2]))
	ssRes[0].release()
	instanceB := startInstance(t, buildClientNode(nodes[0]))
	ssRes[1].release()
	_ = startInstance(t, buildClientNode(nodes[1]))

	for _, n := range nodes {
		verifyTaggedEchoViaSOCKS(t, n.socksPortA, n.echoTCPPort, n.echoUDPPort, "node-"+n.name)
	}

	// Reconnect B: A's ss-b must still reach B, and C/D remain unaffected.
	require.NoError(t, instanceB.Close())
	_ = startInstance(t, buildClientNode(nodes[0]))
	for _, n := range nodes {
		verifyTaggedEchoViaSOCKS(t, n.socksPortA, n.echoTCPPort, n.echoUDPPort, "node-"+n.name)
	}

	// Restart A: B/C/D reconnect and A's ss-b/ss-c/ss-d still reach the exact right node.
	require.NoError(t, instanceA.Close())
	_ = startInstance(t, buildServerA())
	for _, n := range nodes {
		verifyTaggedEchoViaSOCKS(t, n.socksPortA, n.echoTCPPort, n.echoUDPPort, "node-"+n.name)
	}
}

func TestMASQUEClientRequestedIPMixedTopology(t *testing.T) {
	const (
		ssMethod = "aes-128-gcm"
		ssPort   = uint16(8388)
	)
	_, certPem, keyPem := createSelfSignedCertificate(t, "example.org")

	type nodeSpec struct {
		name           string
		username       string
		masquePass     string
		ssPass         string
		ip             string
		serverReserved bool
		clientStatic   bool
		socksPortA     uint16
		localSSPort    uint16
		echoTCPPort    uint16
		echoUDPPort    uint16
	}
	// B: NO server reservation, client requests 10.80.1.8/24 (adopted by A)
	// C: server reserved 10.80.1.9/32, client requests matching 10.80.1.9/24
	// D: server reserved 10.80.1.10/32, dynamic client (omits address)
	nodes := []nodeSpec{
		{name: "B", username: "b", masquePass: "mb", ssPass: "ss-pass-b", ip: "10.80.1.8", serverReserved: false, clientStatic: true},
		{name: "C", username: "c", masquePass: "mc", ssPass: "ss-pass-c", ip: "10.80.1.9", serverReserved: true, clientStatic: true},
		{name: "D", username: "d", masquePass: "md", ssPass: "ss-pass-d", ip: "10.80.1.10", serverReserved: true, clientStatic: false},
	}
	for i := range nodes {
		nodes[i].echoTCPPort, nodes[i].echoUDPPort = startTaggedEchoServers(t, "mixed-"+nodes[i].name)
	}
	ports := newMASQUEPortAllocator(t)
	masqueServer := ports.reserveTCPUDP(t)
	masquePort := masqueServer.port
	socksRes := make([]*reservedPort, len(nodes))
	ssRes := make([]*reservedPort, len(nodes))
	for i := range nodes {
		socksRes[i] = ports.reserveTCP(t)
		ssRes[i] = ports.reserveTCPUDP(t)
		nodes[i].socksPortA = socksRes[i].port
		nodes[i].localSSPort = ssRes[i].port
	}

	buildServerA := func() option.Options {
		users := make([]option.MASQUEServerUser, 0, len(nodes)+1)
		inbounds := make([]option.Inbound, 0, len(nodes))
		outbounds := make([]option.Outbound, 0, len(nodes)+1)
		rules := make([]option.Rule, 0, len(nodes))
		for _, n := range nodes {
			user := option.MASQUEServerUser{
				VPNServerUser: option.VPNServerUser{
					Username: n.username,
					Password: n.masquePass,
				},
			}
			if n.serverReserved {
				user.Address = []netip.Prefix{netip.MustParsePrefix(n.ip + "/32")}
			}
			users = append(users, user)
			inbounds = append(inbounds, option.Inbound{
				Type: C.TypeSOCKS,
				Tag:  "socks-" + n.username,
				Options: &option.SocksInboundOptions{
					ListenOptions: option.ListenOptions{
						Listen:     common.Ptr(badoption.Addr(netip.MustParseAddr("127.0.0.1"))),
						ListenPort: n.socksPortA,
					},
				},
			})
			outbounds = append(outbounds, option.Outbound{
				Type: C.TypeShadowsocks,
				Tag:  "ss-" + n.username,
				Options: &option.ShadowsocksOutboundOptions{
					DialerOptions: option.DialerOptions{Detour: option.OutboundReference{Tag: "mq-hub"}},
					ServerOptions: option.ServerOptions{Server: n.ip, ServerPort: ssPort},
					Method:        ssMethod,
					Password:      n.ssPass,
				},
			})
			rules = append(rules, option.Rule{
				Type: C.RuleTypeDefault,
				DefaultOptions: option.DefaultRule{
					RawDefaultRule: option.RawDefaultRule{Inbound: []string{"socks-" + n.username}},
					RuleAction: option.RuleAction{
						Action:       C.RuleActionTypeRoute,
						RouteOptions: option.RouteActionOptions{Outbound: option.OutboundReference{Tag: "ss-" + n.username}},
					},
				},
			})
		}
		users = append(users, option.MASQUEServerUser{VPNServerUser: option.VPNServerUser{Username: "conflict", Password: "mcx"}})
		outbounds = append(outbounds, option.Outbound{Type: C.TypeDirect, Tag: "direct"})
		return option.Options{
			Endpoints: []option.Endpoint{{
				Type: C.TypeMASQUEServer,
				Tag:  "mq-hub",
				Options: &option.MASQUEServerEndpointOptions{
					ListenOptions: option.ListenOptions{
						Listen:     common.Ptr(badoption.Addr(netip.MustParseAddr("127.0.0.1"))),
						ListenPort: masquePort,
					},
					Users:   users,
					Version: []int{3},
					InboundTLSOptionsContainer: option.InboundTLSOptionsContainer{
						TLS: &option.InboundTLSOptions{
							Enabled:         true,
							ServerName:      "example.org",
							CertificatePath: certPem,
							KeyPath:         keyPem,
						},
					},
					Address: []netip.Prefix{netip.MustParsePrefix("10.80.1.1/24")},
				},
			}},
			Inbounds:  inbounds,
			Outbounds: outbounds,
			Route:     &option.RouteOptions{Rules: rules},
		}
	}

	buildClientNode := func(n nodeSpec) option.Options {
		clientOpts := &option.MASQUEClientEndpointOptions{
			ServerOptions: option.ServerOptions{
				Server:     "127.0.0.1",
				ServerPort: masquePort,
			},
			Username:               n.username,
			Password:               n.masquePass,
			Version:                3,
			DisableVersionFallback: true,
			HTTPClientTransportOptions: option.HTTPClientTransportOptions{
				HTTP3Options: option.QUICOptions{
					HTTP2Options: option.HTTP2Options{
						IdleTimeout:     badoption.Duration(2 * time.Second),
						KeepAlivePeriod: badoption.Duration(500 * time.Millisecond),
					},
				},
			},
			OutboundTLSOptionsContainer: option.OutboundTLSOptionsContainer{
				TLS: &option.OutboundTLSOptions{
					Enabled:         true,
					ServerName:      "example.org",
					CertificatePath: certPem,
				},
			},
		}
		if n.clientStatic {
			clientOpts.Address = []netip.Prefix{netip.MustParsePrefix(n.ip + "/24")}
			clientOpts.AddressMode = "request"
		}
		return option.Options{
			Endpoints: []option.Endpoint{{
				Type:    C.TypeMASQUEClient,
				Tag:     "mq-" + n.username,
				Options: clientOpts,
			}},
			Inbounds: []option.Inbound{{
				Type: C.TypeShadowsocks,
				Tag:  "ss-in-" + n.username,
				Options: &option.ShadowsocksInboundOptions{
					ListenOptions: option.ListenOptions{
						Listen:     common.Ptr(badoption.Addr(netip.MustParseAddr("127.0.0.1"))),
						ListenPort: n.localSSPort,
					},
					Method:   ssMethod,
					Password: n.ssPass,
				},
			}},
			Outbounds: []option.Outbound{{Type: C.TypeDirect, Tag: "direct"}},
			Route: &option.RouteOptions{
				Rules: []option.Rule{{
					Type: C.RuleTypeDefault,
					DefaultOptions: option.DefaultRule{
						RawDefaultRule: option.RawDefaultRule{Inbound: []string{"mq-" + n.username}},
						RuleAction: option.RuleAction{
							Action: C.RuleActionTypeRoute,
							RouteOptions: option.RouteActionOptions{
								Outbound: option.OutboundReference{Tag: "direct"},
								RawRouteOptionsActionOptions: option.RawRouteOptionsActionOptions{
									OverrideAddress: "127.0.0.1",
									OverridePort:    n.localSSPort,
								},
							},
						},
					},
				}},
			},
		}
	}

	masqueServer.release()
	for _, res := range socksRes {
		res.release()
	}
	instanceA := startInstance(t, buildServerA())
	ssRes[2].release()
	_ = startInstance(t, buildClientNode(nodes[2]))
	ssRes[0].release()
	instanceB := startInstance(t, buildClientNode(nodes[0]))
	ssRes[1].release()
	_ = startInstance(t, buildClientNode(nodes[1]))

	for _, n := range nodes {
		verifyTaggedEchoViaSOCKS(t, n.socksPortA, n.echoTCPPort, n.echoUDPPort, "mixed-"+n.name)
	}

	// Conflicting client requesting B's online 10.80.1.8/24 must fall back to another
	// usable dynamic IP without disturbing B/C/D.
	conflictProxy := reserveLoopbackTCPPort(t)
	conflictClient := startInstance(t, masqueInstanceOptions(C.TypeMASQUEClient, &option.MASQUEClientEndpointOptions{
		ServerOptions:          option.ServerOptions{Server: "127.0.0.1", ServerPort: masquePort},
		Username:               "conflict",
		Password:               "mcx",
		Version:                3,
		DisableVersionFallback: true,
		Address:                []netip.Prefix{netip.MustParsePrefix("10.80.1.8/24")},
		AddressMode:            "request",
		OutboundTLSOptionsContainer: option.OutboundTLSOptionsContainer{
			TLS: &option.OutboundTLSOptions{Enabled: true, ServerName: "example.org", CertificatePath: certPem},
		},
	}, conflictProxy, "127.0.0.1"))
	conflictEndpoint, loaded := conflictClient.Outbound().Outbound("masque")
	require.True(t, loaded)
	conflictPortEP, ok := conflictEndpoint.(interface {
		PortAddresses() (netip.Addr, netip.Addr)
	})
	require.True(t, ok)
	var fallbackIP netip.Addr
	require.Eventually(t, func() bool {
		v4, _ := conflictPortEP.PortAddresses()
		if !v4.IsValid() {
			return false
		}
		fallbackIP = v4
		return true
	}, 10*time.Second, 50*time.Millisecond, "conflicting request client must fall back to a server-assigned IP")
	require.NotEqual(t, netip.MustParseAddr("10.80.1.1"), fallbackIP)
	require.NotEqual(t, netip.MustParseAddr("10.80.1.8"), fallbackIP)
	require.NotEqual(t, netip.MustParseAddr("10.80.1.9"), fallbackIP)
	require.NotEqual(t, netip.MustParseAddr("10.80.1.10"), fallbackIP)
	require.True(t, netip.MustParsePrefix("10.80.1.0/24").Contains(fallbackIP))

	// Verify B/C/D remain completely unaffected while the conflicting client is running on its fallback IP.
	for _, n := range nodes {
		verifyTaggedEchoViaSOCKS(t, n.socksPortA, n.echoTCPPort, n.echoUDPPort, "mixed-"+n.name)
	}
	require.NoError(t, conflictClient.Close())

	// Reconnect B and verify all 3 nodes.
	require.NoError(t, instanceB.Close())
	_ = startInstance(t, buildClientNode(nodes[0]))
	for _, n := range nodes {
		verifyTaggedEchoViaSOCKS(t, n.socksPortA, n.echoTCPPort, n.echoUDPPort, "mixed-"+n.name)
	}

	// Restart A and verify all 3 nodes recover their exact IPs.
	require.NoError(t, instanceA.Close())
	_ = startInstance(t, buildServerA())
	for _, n := range nodes {
		verifyTaggedEchoViaSOCKS(t, n.socksPortA, n.echoTCPPort, n.echoUDPPort, "mixed-"+n.name)
	}
}

func TestMASQUERequestedAddressSingleStackAndFamilyFilter(t *testing.T) {
	t.Run("dual_stack_client_against_ipv4_only_server", func(t *testing.T) {
		environment := startMASQUEConfigured(t, []int{3}, 3, true, 1280, nil, nil, func(server, client *option.Options) {
			clientEndpoint := client.Endpoints[0].Options.(*option.MASQUEClientEndpointOptions)
			clientEndpoint.Address = []netip.Prefix{
				netip.MustParsePrefix("10.8.0.50/24"),
				netip.MustParsePrefix("fd00::50/64"),
			}
			clientEndpoint.AddressMode = "request"
		})
		testSuitVPN(t, environment.clientProxyPort, reserveEchoPort(t), masqueServerAddress)
		testSuitVPN(t, environment.serverProxyPort, reserveEchoPort(t), "10.8.0.50")
	})

	t.Run("ipv4_only_client_against_dual_stack_server", func(t *testing.T) {
		environment := startMASQUEConfigured(t, []int{3}, 3, true, 1280, nil, nil, func(server, client *option.Options) {
			serverEndpoint := server.Endpoints[0].Options.(*option.MASQUEServerEndpointOptions)
			serverEndpoint.Address = []netip.Prefix{
				netip.MustParsePrefix("10.8.0.1/24"),
				netip.MustParsePrefix("fd80:8::1/64"),
			}
			clientEndpoint := client.Endpoints[0].Options.(*option.MASQUEClientEndpointOptions)
			clientEndpoint.Address = []netip.Prefix{netip.MustParsePrefix("10.8.0.51/24")}
			clientEndpoint.AddressMode = "request"
		})
		testSuitVPN(t, environment.clientProxyPort, reserveEchoPort(t), masqueServerAddress)
		testSuitVPN(t, environment.serverProxyPort, reserveEchoPort(t), "10.8.0.51")
	})
}
