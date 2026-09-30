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
	"github.com/sagernet/sing/common/auth"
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

func startMASQUE(t *testing.T, serverVersions []int, clientVersion int, disableVersionFallback bool, mtu uint32, serverRoutes []netip.Prefix, clientRoutes []netip.Prefix) masqueEnvironment {
	t.Helper()
	return startMASQUEConfigured(t, serverVersions, clientVersion, disableVersionFallback, mtu, serverRoutes, clientRoutes, nil)
}

func startMASQUEConfigured(t *testing.T, serverVersions []int, clientVersion int, disableVersionFallback bool, mtu uint32, serverRoutes []netip.Prefix, clientRoutes []netip.Prefix, configure func(server, client *option.Options)) masqueEnvironment {
	t.Helper()
	environment := masqueEnvironment{
		serverProxyPort: reserveOpenVPNTCPPort(t),
		clientProxyPort: reserveOpenVPNTCPPort(t),
	}
	masquePort := reserveOpenVPNEchoPort(t)
	environment.serverPort = masquePort
	_, certPem, keyPem := createSelfSignedCertificate(t, "example.org")
	users := []auth.User{{Username: "sekai", Password: "password"}}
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
		configure(&serverOptions, &clientOptions)
	}
	startInstance(t, serverOptions)
	startInstance(t, clientOptions)
	waitForOpenVPNClientReady(t, environment.clientProxyPort, reserveOpenVPNEchoPort(t), masqueServerAddress)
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
								Outbound: "masque",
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
								Outbound: "direct",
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
			testSuitOpenVPN(t, environment.clientProxyPort, reserveOpenVPNEchoPort(t), masqueServerAddress)
		})
	}
}

func TestMASQUEVersionFallback(t *testing.T) {
	environment := startMASQUE(t, []int{1, 2}, 0, false, 0, nil, nil)
	testSuitOpenVPN(t, environment.clientProxyPort, reserveOpenVPNEchoPort(t), masqueServerAddress)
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
				response := newOpenVPNDataPathUDPPacket(destination, source, payload)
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
				CapsuleIncludeContextID: common.Ptr(false),
				Address:                 []netip.Prefix{address},
				OnDemand:                true,
			}, reserveOpenVPNTCPPort(t), ""))
			endpoint, loaded := instance.Endpoint().Get("masque")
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
			testSuitOpenVPN(t, environment.clientProxyPort, reserveOpenVPNEchoPort(t), masqueServerAddress)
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
	testSuitOpenVPN(t, environment.clientProxyPort, reserveOpenVPNEchoPort(t), masqueServerAddress)
}
func TestMASQUEAdvertiseRoutes(t *testing.T) {
	environment := startMASQUE(t, nil, 0, false, 0, nil, []netip.Prefix{netip.MustParsePrefix("10.9.0.0/24")})
	readinessPort := reserveOpenVPNEchoPort(t)
	closeEcho := startOpenVPNReadinessEcho(t, readinessPort)
	waitForOpenVPNRemoteReady(t, environment.serverProxyPort, masqueSiteAddress, readinessPort, 30*time.Second)
	closeEcho()
	testSuitOpenVPN(t, environment.serverProxyPort, reserveOpenVPNEchoPort(t), masqueSiteAddress)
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
	readinessPort := reserveOpenVPNEchoPort(t)
	closeEcho := startOpenVPNReadinessEcho(t, readinessPort)
	waitForOpenVPNRemoteReady(t, environment.serverProxyPort, masqueSiteAddress, readinessPort, 30*time.Second)
	closeEcho()
	// Only the selected inner resolver knows these destinations; only the outer
	// resolver knows the MASQUE server. Both TCP and UDP must traverse the tunnel.
	testSuitOpenVPN(t, environment.clientProxyPort, reserveOpenVPNEchoPort(t), "server.invalid")
	testSuitOpenVPN(t, environment.serverProxyPort, reserveOpenVPNEchoPort(t), "client.invalid")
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
	testSuitOpenVPN(t, environment.clientProxyPort, reserveOpenVPNEchoPort(t), masqueServerAddress)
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
	}, reserveOpenVPNTCPPort(t), ""))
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

	echoPort := reserveOpenVPNEchoPort(t)
	closeEcho := startOpenVPNReadinessEcho(t, echoPort)
	defer closeEcho()
	require.NoError(t, probeOpenVPNTCPWithTimeout(environment.clientProxyPort, masqueServerAddress, echoPort, 5*time.Second))
}

func TestMASQUEH3CongestionAlgorithms(t *testing.T) {
	for _, pair := range [][2]option.H3CongestionControl{{"new_reno", "new_reno"}, {"cubic", "cubic"}, {"bbr", "bbr"}, {"none", "none"}, {"none", ""}, {"", "none"}, {"bbr", "cubic"}} {
		t.Run(string(pair[0])+"/"+string(pair[1]), func(t *testing.T) {
			environment := startMASQUEConfigured(t, nil, 3, true, 1280, nil, nil, func(server, client *option.Options) {
				server.Endpoints[0].Options.(*option.MASQUEServerEndpointOptions).H3CongestionControl = pair[1]
				client.Endpoints[0].Options.(*option.MASQUEClientEndpointOptions).H3CongestionControl = pair[0]
			})
			testSuitOpenVPN(t, environment.clientProxyPort, reserveOpenVPNEchoPort(t), masqueServerAddress)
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
				testSuitOpenVPN(t, environment.clientProxyPort, reserveOpenVPNEchoPort(t), masqueServerAddress)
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
			testSuitOpenVPN(t, environment.clientProxyPort, reserveOpenVPNEchoPort(t), masqueServerAddress)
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
					testSuitOpenVPN(t, environment.clientProxyPort, reserveOpenVPNEchoPort(t), masqueServerAddress)
				})
			}
		}
	}
}

func TestMASQUETCPCongestionShadowsocks(t *testing.T) {
	ssPort := reserveOpenVPNEchoPort(t)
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
		route.Outbound = "ss"
		route.OverrideAddress = "127.0.0.1"
	})
	testSuitOpenVPN(t, environment.clientProxyPort, reserveOpenVPNEchoPort(t), masqueServerAddress)
}
