package main

import (
	"bufio"
	"context"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sagernet/sing-box"
	"github.com/sagernet/sing-box/adapter"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing-ikev2"
	"github.com/sagernet/sing/common"
	"github.com/sagernet/sing/common/auth"
	"github.com/sagernet/sing/common/json/badjson"
	"github.com/sagernet/sing/common/json/badoption"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"

	mDNS "github.com/miekg/dns"
	"github.com/stretchr/testify/require"
)

const (
	ikev2ServerAddress = "10.8.0.1"
	ikev2ServerID      = "server.test"
	ikev2PreSharedKey  = "sing-box IKEv2 test"
	ikev2Username      = "sekai"
	ikev2Password      = "password"
)

var (
	ikev2ServerPrefix = []netip.Prefix{netip.MustParsePrefix(ikev2ServerAddress + "/24")}
	ikev2Users        = []auth.User{{Username: ikev2Username, Password: ikev2Password}}
)

func TestIKEv2SelfToSelf(t *testing.T) {
	certificates := createOpenVPNCertificateBundle(t)
	for _, testCase := range []struct {
		name          string
		ipv6          bool
		singlePort    bool
		serverOptions option.IKEv2ServerEndpointOptions
		clientOptions option.IKEv2ClientEndpointOptions
	}{
		{
			name: "psk",
			serverOptions: option.IKEv2ServerEndpointOptions{
				LocalID:      ikev2ServerID,
				PreSharedKey: ikev2PreSharedKey,
			},
			clientOptions: option.IKEv2ClientEndpointOptions{
				PreSharedKey: ikev2PreSharedKey,
			},
		},
		{
			name: "psk-ipv6",
			ipv6: true,
			serverOptions: option.IKEv2ServerEndpointOptions{
				LocalID:      ikev2ServerID,
				PreSharedKey: ikev2PreSharedKey,
			},
			clientOptions: option.IKEv2ClientEndpointOptions{
				PreSharedKey: ikev2PreSharedKey,
			},
		},
		{
			name:       "single-port",
			singlePort: true,
			serverOptions: option.IKEv2ServerEndpointOptions{
				LocalID:      ikev2ServerID,
				PreSharedKey: ikev2PreSharedKey,
			},
			clientOptions: option.IKEv2ClientEndpointOptions{
				PreSharedKey: ikev2PreSharedKey,
			},
		},
		{
			name: "udp-encapsulation",
			serverOptions: option.IKEv2ServerEndpointOptions{
				LocalID:      ikev2ServerID,
				PreSharedKey: ikev2PreSharedKey,
			},
			clientOptions: option.IKEv2ClientEndpointOptions{
				Transport:    string(ikev2.TransportUDPEncapsulation),
				PreSharedKey: ikev2PreSharedKey,
			},
		},
		{
			name: "eap-mschapv2",
			serverOptions: option.IKEv2ServerEndpointOptions{
				Users:           ikev2Users,
				CertificatePath: certificates.serverCertPath,
				KeyPath:         certificates.serverKeyPath,
			},
			clientOptions: option.IKEv2ClientEndpointOptions{
				Username:        ikev2Username,
				Password:        ikev2Password,
				CertificatePath: certificates.caPath,
			},
		},
		{
			name: "certificate",
			serverOptions: option.IKEv2ServerEndpointOptions{
				CertificatePath:       certificates.serverCertPath,
				KeyPath:               certificates.serverKeyPath,
				ClientCertificatePath: certificates.caPath,
			},
			clientOptions: option.IKEv2ClientEndpointOptions{
				CertificatePath:       certificates.caPath,
				ClientCertificatePath: certificates.clientCertPath,
				ClientKeyPath:         certificates.clientKeyPath,
			},
		},
		{
			name: "eap-tls",
			serverOptions: option.IKEv2ServerEndpointOptions{
				Certificate: readIKEv2PEMLines(t, certificates.serverCertPath),
				Key:         readIKEv2PEMLines(t, certificates.serverKeyPath),
				EAPTLS: &option.IKEv2ServerEAPTLSOptions{
					ClientCertificatePath: certificates.caPath,
				},
			},
			clientOptions: option.IKEv2ClientEndpointOptions{
				CertificatePath: certificates.caPath,
				EAPTLS: &option.IKEv2ClientEAPTLSOptions{
					CertificatePath:       certificates.caPath,
					ClientCertificatePath: certificates.clientCertPath,
					ClientKeyPath:         certificates.clientKeyPath,
				},
			},
		},
		{
			name: "post-quantum",
			serverOptions: option.IKEv2ServerEndpointOptions{
				LocalID:      ikev2ServerID,
				PreSharedKey: ikev2PreSharedKey,
				IKEv2ProtocolOptions: option.IKEv2ProtocolOptions{
					PostQuantum: string(ikev2.PostQuantumKeyExchangeRequired),
				},
			},
			clientOptions: option.IKEv2ClientEndpointOptions{
				PreSharedKey: ikev2PreSharedKey,
				IKEv2ProtocolOptions: option.IKEv2ProtocolOptions{
					PostQuantum: string(ikev2.PostQuantumKeyExchangeRequired),
				},
			},
		},
		{
			name: "advertise-routes",
			serverOptions: option.IKEv2ServerEndpointOptions{
				LocalID:         ikev2ServerID,
				PreSharedKey:    ikev2PreSharedKey,
				AdvertiseRoutes: []netip.Prefix{netip.MustParsePrefix("10.9.0.0/24")},
			},
			clientOptions: option.IKEv2ClientEndpointOptions{
				PreSharedKey: ikev2PreSharedKey,
			},
		},
		{
			name: "tcp",
			serverOptions: option.IKEv2ServerEndpointOptions{
				TCPEncapsulation: true,
				LocalID:          ikev2ServerID,
				PreSharedKey:     ikev2PreSharedKey,
			},
			clientOptions: option.IKEv2ClientEndpointOptions{
				Transport:    string(ikev2.TransportTCP),
				PreSharedKey: ikev2PreSharedKey,
			},
		},
		{
			name: "tcp-ipv6",
			ipv6: true,
			serverOptions: option.IKEv2ServerEndpointOptions{
				TCPEncapsulation: true,
				LocalID:          ikev2ServerID,
				PreSharedKey:     ikev2PreSharedKey,
			},
			clientOptions: option.IKEv2ClientEndpointOptions{
				Transport:    string(ikev2.TransportTCP),
				PreSharedKey: ikev2PreSharedKey,
			},
		},
	} {
		t.Run(testCase.name, func(t *testing.T) {
			t.Parallel()
			serverOptions := testCase.serverOptions
			clientOptions := testCase.clientOptions
			if testCase.ipv6 {
				setIKEv2Transport(t, &serverOptions, &clientOptions, netip.IPv6Loopback(), "::1")
			} else {
				setIKEv2Transport(t, &serverOptions, &clientOptions, netip.MustParseAddr("127.0.0.1"), "127.0.0.1")
			}
			if testCase.singlePort {
				serverOptions.NATTraversalPort = serverOptions.ListenPort
				clientOptions.NATTraversalPort = serverOptions.ListenPort
			}
			proxyPort := reserveOpenVPNTCPPort(t)
			startInstance(t, ikev2InstanceOptions(C.TypeIKEv2Server, &serverOptions, reserveOpenVPNTCPPort(t)))
			startInstance(t, ikev2InstanceOptions(C.TypeIKEv2Client, &clientOptions, proxyPort))
			waitForOpenVPNClientReady(t, proxyPort, reserveOpenVPNEchoPort(t), ikev2ServerAddress)
			testSuitOpenVPN(t, proxyPort, reserveOpenVPNEchoPort(t), ikev2ServerAddress)
		})
	}
}

func TestIKEv2Status(t *testing.T) {
	t.Parallel()
	serverOptions := option.IKEv2ServerEndpointOptions{
		LocalID:      ikev2ServerID,
		PreSharedKey: ikev2PreSharedKey,
		DNS:          []netip.Addr{netip.MustParseAddr(ikev2ServerAddress)},
	}
	clientOptions := option.IKEv2ClientEndpointOptions{
		PreSharedKey: ikev2PreSharedKey,
	}
	setIKEv2Transport(t, &serverOptions, &clientOptions, netip.MustParseAddr("127.0.0.1"), "127.0.0.1")
	startInstance(t, ikev2InstanceOptions(C.TypeIKEv2Server, &serverOptions, reserveOpenVPNTCPPort(t)))
	clientEndpoint := requireIKEv2Endpoint(t, startInstance(t, ikev2InstanceOptions(C.TypeIKEv2Client, &clientOptions, reserveOpenVPNTCPPort(t))), "ikev2")
	status := waitForIKEv2Status(t, clientEndpoint, time.Minute, func(status adapter.IKEv2Status) bool {
		return status.State == adapter.IKEv2StateConnected
	})
	require.Empty(t, status.Error)
	require.NotNil(t, status.TunnelInfo)
	require.Equal(t, "127.0.0.1", status.TunnelInfo.Server)
	require.Equal(t, string(ikev2.TransportUDPEncapsulation), status.TunnelInfo.Transport)
	require.Equal(t, clientOptions.NATTraversalPort, status.TunnelInfo.RemoteAddress.Port())
	require.Len(t, status.TunnelInfo.IPv4, 1)
	require.True(t, ikev2ServerPrefix[0].Contains(status.TunnelInfo.IPv4[0].Addr()))
	require.Equal(t, serverOptions.DNS, badoption.Listable[netip.Addr](status.TunnelInfo.DNS))
	require.NotZero(t, status.TunnelInfo.MTU)
	require.False(t, status.TunnelInfo.ConnectedSince.IsZero())
}

func TestIKEv2CertificateStore(t *testing.T) {
	t.Parallel()
	certificates := createOpenVPNCertificateBundle(t)
	serverOptions := option.IKEv2ServerEndpointOptions{
		Users:           ikev2Users,
		CertificatePath: certificates.serverCertPath,
		KeyPath:         certificates.serverKeyPath,
	}
	clientOptions := option.IKEv2ClientEndpointOptions{
		Username: ikev2Username,
		Password: ikev2Password,
	}
	setIKEv2Transport(t, &serverOptions, &clientOptions, netip.MustParseAddr("127.0.0.1"), "127.0.0.1")
	proxyPort := reserveOpenVPNTCPPort(t)
	clientInstanceOptions := ikev2InstanceOptions(C.TypeIKEv2Client, &clientOptions, proxyPort)
	clientInstanceOptions.Certificate = &option.CertificateOptions{
		Store:           C.CertificateStoreNone,
		CertificatePath: []string{certificates.caPath},
	}
	startInstance(t, ikev2InstanceOptions(C.TypeIKEv2Server, &serverOptions, reserveOpenVPNTCPPort(t)))
	startInstance(t, clientInstanceOptions)
	waitForOpenVPNClientReady(t, proxyPort, reserveOpenVPNEchoPort(t), ikev2ServerAddress)
}

func TestIKEv2ServerName(t *testing.T) {
	t.Run("match", func(t *testing.T) {
		t.Parallel()
		proxyPort := reserveOpenVPNTCPPort(t)
		startIKEv2ServerName(t, "ikev2.test", proxyPort)
		waitForOpenVPNClientReady(t, proxyPort, reserveOpenVPNEchoPort(t), ikev2ServerAddress)
	})
	t.Run("mismatch", func(t *testing.T) {
		t.Parallel()
		clientEndpoint := startIKEv2ServerName(t, "other.test", reserveOpenVPNTCPPort(t))
		requireIKEv2DialError(t, clientEndpoint, ikev2.ErrClientAuthenticationFailed)
	})
}

func startIKEv2ServerName(t *testing.T, certificateName string, proxyPort uint16) adapter.IKEv2Endpoint {
	t.Helper()
	caPath, certificatePath, keyPath := createSelfSignedCertificate(t, certificateName)
	serverOptions := option.IKEv2ServerEndpointOptions{
		Users:           ikev2Users,
		CertificatePath: certificatePath,
		KeyPath:         keyPath,
	}
	clientOptions := option.IKEv2ClientEndpointOptions{
		Username:        ikev2Username,
		Password:        ikev2Password,
		CertificatePath: caPath,
		OnDemand:        true,
	}
	setIKEv2Transport(t, &serverOptions, &clientOptions, netip.IPv6Unspecified(), "ikev2.test")
	hosts := new(badjson.TypedMap[string, option.HostsDNSPredefinedValue])
	hosts.Put("ikev2.test", option.HostsDNSPredefinedValue{Addresses: []netip.Addr{netip.IPv6Loopback(), netip.MustParseAddr("127.0.0.1")}})
	clientInstanceOptions := ikev2InstanceOptions(C.TypeIKEv2Client, &clientOptions, proxyPort)
	clientInstanceOptions.DNS = &option.DNSOptions{RawDNSOptions: option.RawDNSOptions{
		Servers: []option.DNSServerOptions{{Type: C.DNSTypeHosts, Tag: "hosts", Options: &option.HostsDNSServerOptions{Predefined: hosts}}},
		DNSClientOptions: option.DNSClientOptions{
			Strategy: option.DomainStrategy(C.DomainStrategyPreferIPv6),
		},
	}}
	startInstance(t, ikev2InstanceOptions(C.TypeIKEv2Server, &serverOptions, reserveOpenVPNTCPPort(t)))
	return requireIKEv2Endpoint(t, startInstance(t, clientInstanceOptions), "ikev2")
}

func TestIKEv2RemoteID(t *testing.T) {
	t.Parallel()
	serverOptions := option.IKEv2ServerEndpointOptions{
		LocalID:      ikev2ServerID,
		PreSharedKey: ikev2PreSharedKey,
	}
	clientOptions := option.IKEv2ClientEndpointOptions{
		RemoteID:     "other.test",
		PreSharedKey: ikev2PreSharedKey,
		OnDemand:     true,
	}
	setIKEv2Transport(t, &serverOptions, &clientOptions, netip.MustParseAddr("127.0.0.1"), "127.0.0.1")
	startInstance(t, ikev2InstanceOptions(C.TypeIKEv2Server, &serverOptions, reserveOpenVPNTCPPort(t)))
	clientEndpoint := requireIKEv2Endpoint(t, startInstance(t, ikev2InstanceOptions(C.TypeIKEv2Client, &clientOptions, reserveOpenVPNTCPPort(t))), "ikev2")
	requireIKEv2DialError(t, clientEndpoint, ikev2.ErrClientAuthenticationFailed)
	status := waitForIKEv2Status(t, clientEndpoint, 30*time.Second, func(status adapter.IKEv2Status) bool {
		return status.State == adapter.IKEv2StateError
	})
	require.NotEmpty(t, status.Error)
	require.Nil(t, status.TunnelInfo)
}

func TestIKEv2DNS(t *testing.T) {
	for _, testCase := range []struct {
		name            string
		splitDNSDomains []string
		dnsOptions      option.IKEv2DNSServerOptions
		resolved        []string
		unresolved      []string
	}{
		{
			name:            "split-dns",
			splitDNSDomains: []string{"corp.test"},
			dnsOptions: option.IKEv2DNSServerOptions{
				AcceptDefaultResolvers: true,
				AcceptSearchDomain:     true,
			},
			resolved:   []string{"host", "host.corp.test"},
			unresolved: []string{"other.test"},
		},
		{
			name:       "default-resolvers",
			dnsOptions: option.IKEv2DNSServerOptions{AcceptDefaultResolvers: true},
			resolved:   []string{"host.corp.test", "other.test"},
			unresolved: []string{"host"},
		},
		{
			name:       "default-resolvers-disabled",
			dnsOptions: option.IKEv2DNSServerOptions{},
			unresolved: []string{"host.corp.test", "other.test"},
		},
	} {
		t.Run(testCase.name, func(t *testing.T) {
			t.Parallel()
			serverOptions := option.IKEv2ServerEndpointOptions{
				LocalID:         ikev2ServerID,
				PreSharedKey:    ikev2PreSharedKey,
				DNS:             []netip.Addr{netip.MustParseAddr(ikev2ServerAddress)},
				SplitDNSDomains: testCase.splitDNSDomains,
			}
			clientOptions := option.IKEv2ClientEndpointOptions{
				PreSharedKey: ikev2PreSharedKey,
			}
			setIKEv2Transport(t, &serverOptions, &clientOptions, netip.MustParseAddr("127.0.0.1"), "127.0.0.1")
			hosts := new(badjson.TypedMap[string, option.HostsDNSPredefinedValue])
			hosts.Put("host.corp.test", option.HostsDNSPredefinedValue{Addresses: []netip.Addr{netip.MustParseAddr(ikev2ServerAddress)}})
			hosts.Put("other.test", option.HostsDNSPredefinedValue{Addresses: []netip.Addr{netip.MustParseAddr(ikev2ServerAddress)}})
			serverInstanceOptions := ikev2InstanceOptions(C.TypeIKEv2Server, &serverOptions, reserveOpenVPNTCPPort(t))
			serverInstanceOptions.DNS = &option.DNSOptions{RawDNSOptions: option.RawDNSOptions{
				Servers: []option.DNSServerOptions{{Type: C.DNSTypeHosts, Tag: "hosts", Options: &option.HostsDNSServerOptions{Predefined: hosts}}},
			}}
			serverInstanceOptions.Route.Rules = append([]option.Rule{{
				Type: C.RuleTypeDefault,
				DefaultOptions: option.DefaultRule{
					RawDefaultRule: option.RawDefaultRule{Port: []uint16{53}},
					RuleAction:     option.RuleAction{Action: C.RuleActionTypeHijackDNS},
				},
			}}, serverInstanceOptions.Route.Rules...)
			proxyPort := reserveOpenVPNTCPPort(t)
			clientInstanceOptions := ikev2InstanceOptions(C.TypeIKEv2Client, &clientOptions, proxyPort)
			dnsServerOptions := testCase.dnsOptions
			dnsServerOptions.Endpoint = clientInstanceOptions.Endpoints[0].Tag
			clientInstanceOptions.DNS = &option.DNSOptions{RawDNSOptions: option.RawDNSOptions{
				Servers: []option.DNSServerOptions{{Type: C.DNSTypeIKEv2, Tag: "ikev2", Options: &dnsServerOptions}},
			}}
			startInstance(t, serverInstanceOptions)
			startInstance(t, clientInstanceOptions)
			echoPort := reserveOpenVPNEchoPort(t)
			closeEcho := startOpenVPNReadinessEcho(t, echoPort)
			defer closeEcho()
			waitForOpenVPNRemoteReady(t, proxyPort, ikev2ServerAddress, echoPort, time.Minute)
			for _, domain := range testCase.resolved {
				require.NoError(t, probeOpenVPNTCP(proxyPort, domain, echoPort), domain)
			}
			for _, domain := range testCase.unresolved {
				require.Error(t, probeOpenVPNTCP(proxyPort, domain, echoPort), domain)
			}
		})
	}
}

func TestIKEv2ServerRestart(t *testing.T) {
	t.Parallel()
	serverOptions := option.IKEv2ServerEndpointOptions{
		LocalID:      ikev2ServerID,
		PreSharedKey: ikev2PreSharedKey,
	}
	clientOptions := option.IKEv2ClientEndpointOptions{
		PreSharedKey: ikev2PreSharedKey,
	}
	setIKEv2Transport(t, &serverOptions, &clientOptions, netip.MustParseAddr("127.0.0.1"), "127.0.0.1")
	proxyPort := reserveOpenVPNTCPPort(t)
	serverInstance := startInstance(t, ikev2InstanceOptions(C.TypeIKEv2Server, &serverOptions, reserveOpenVPNTCPPort(t)))
	startInstance(t, ikev2InstanceOptions(C.TypeIKEv2Client, &clientOptions, proxyPort))
	waitForOpenVPNClientReady(t, proxyPort, reserveOpenVPNEchoPort(t), ikev2ServerAddress)
	require.NoError(t, serverInstance.Close())
	restartedServerOptions := serverOptions
	restartedServerOptions.Address = []netip.Prefix{netip.MustParsePrefix("10.8.1.1/24")}
	startInstance(t, ikev2InstanceOptions(C.TypeIKEv2Server, &restartedServerOptions, reserveOpenVPNTCPPort(t)))
	echoPort := reserveOpenVPNEchoPort(t)
	closeEcho := startOpenVPNReadinessEcho(t, echoPort)
	defer closeEcho()
	waitForOpenVPNRemoteReady(t, proxyPort, "10.8.1.1", echoPort, 15*time.Second)
}

func TestIKEv2BackgroundInitialReadyThenDisconnectFastFails(t *testing.T) {
	t.Parallel()
	serverOptions := option.IKEv2ServerEndpointOptions{
		LocalID:      ikev2ServerID,
		PreSharedKey: ikev2PreSharedKey,
	}
	clientOptions := option.IKEv2ClientEndpointOptions{
		PreSharedKey: ikev2PreSharedKey,
	}
	setIKEv2Transport(t, &serverOptions, &clientOptions, netip.MustParseAddr("127.0.0.1"), "127.0.0.1")
	serverInstance := startInstance(t, ikev2InstanceOptions(C.TypeIKEv2Server, &serverOptions, reserveOpenVPNTCPPort(t)))
	clientInstance := startInstance(t, ikev2InstanceOptions(C.TypeIKEv2Client, &clientOptions, reserveOpenVPNTCPPort(t)))
	clientEndpoint := requireIKEv2Endpoint(t, clientInstance, "ikev2")

	// Wait for initial connection ONLY via status observation (no business dial).
	waitForIKEv2Status(t, clientEndpoint, 30*time.Second, func(status adapter.IKEv2Status) bool {
		return status.State == adapter.IKEv2StateConnected
	})

	// Close the server so the tunnel disconnects without ever having received a business dial.
	require.NoError(t, serverInstance.Close())
	waitForIKEv2Status(t, clientEndpoint, 30*time.Second, func(status adapter.IKEv2Status) bool {
		return status.State != adapter.IKEv2StateConnected
	})

	// Non-on_demand client must fail fast instead of entering the 15s cold-start wait.
	start := time.Now()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_, err := clientEndpoint.DialContext(ctx, N.NetworkTCP, M.ParseSocksaddrHostPort(ikev2ServerAddress, 80))
	elapsed := time.Since(start)
	require.Error(t, err)
	require.NotErrorIs(t, err, context.DeadlineExceeded)
	require.Less(t, elapsed, 2*time.Second, "post-ready disconnect should fail fast, took %v", elapsed)
}

func TestIKEv2OnDemandMultiAddressProbeFailover(t *testing.T) {
	t.Run("udp_blackhole", func(t *testing.T) {
		t.Parallel()
		// Bind silent UDP blackhole sockets on [::1] and run the real IKEv2 server
		// on 127.0.0.1 using the exact same ports, so IP #1 (::1) silently drops UDP
		// packets while IP #2 (127.0.0.1) succeeds.
		var (
			blackholeIKE  net.PacketConn
			blackholeNATT net.PacketConn
			ikePort       uint16
			nattPort      uint16
			err           error
		)
		for range 10 {
			blackholeIKE, err = net.ListenPacket("udp6", "[::1]:0")
			if err != nil {
				continue
			}
			ikePort = uint16(blackholeIKE.LocalAddr().(*net.UDPAddr).Port)
			probeV4, probeErr := net.ListenPacket("udp4", netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), ikePort).String())
			if probeErr != nil {
				_ = blackholeIKE.Close()
				blackholeIKE = nil
				continue
			}
			_ = probeV4.Close()
			break
		}
		require.NotNil(t, blackholeIKE)
		defer blackholeIKE.Close()
		for range 10 {
			blackholeNATT, err = net.ListenPacket("udp6", "[::1]:0")
			if err != nil {
				continue
			}
			nattPort = uint16(blackholeNATT.LocalAddr().(*net.UDPAddr).Port)
			if nattPort == ikePort {
				_ = blackholeNATT.Close()
				blackholeNATT = nil
				continue
			}
			probeV4, probeErr := net.ListenPacket("udp4", netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), nattPort).String())
			if probeErr != nil {
				_ = blackholeNATT.Close()
				blackholeNATT = nil
				continue
			}
			_ = probeV4.Close()
			break
		}
		require.NotNil(t, blackholeNATT)
		defer blackholeNATT.Close()

		serverOptions := option.IKEv2ServerEndpointOptions{
			ListenOptions: option.ListenOptions{
				Listen:     common.Ptr(badoption.Addr(netip.MustParseAddr("127.0.0.1"))),
				ListenPort: ikePort,
			},
			NATTraversalPort: nattPort,
			Address:          ikev2ServerPrefix,
			LocalID:          ikev2ServerID,
			PreSharedKey:     ikev2PreSharedKey,
		}
		clientOptions := option.IKEv2ClientEndpointOptions{
			ServerOptions: option.ServerOptions{
				Server:     "ikev2-failover.test",
				ServerPort: ikePort,
			},
			NATTraversalPort: nattPort,
			PreSharedKey:     ikev2PreSharedKey,
			OnDemand:         true,
		}

		hosts := new(badjson.TypedMap[string, option.HostsDNSPredefinedValue])
		hosts.Put("ikev2-failover.test", option.HostsDNSPredefinedValue{
			Addresses: []netip.Addr{netip.IPv6Loopback(), netip.MustParseAddr("127.0.0.1")},
		})
		clientInstanceOptions := ikev2UnreferencedClientInstanceOptions(&clientOptions, reserveOpenVPNTCPPort(t))
		clientInstanceOptions.DNS = &option.DNSOptions{RawDNSOptions: option.RawDNSOptions{
			Servers: []option.DNSServerOptions{{Type: C.DNSTypeHosts, Tag: "hosts", Options: &option.HostsDNSServerOptions{Predefined: hosts}}},
			DNSClientOptions: option.DNSClientOptions{
				Strategy: option.DomainStrategy(C.DomainStrategyPreferIPv6),
			},
		}}

		startInstance(t, ikev2InstanceOptions(C.TypeIKEv2Server, &serverOptions, reserveOpenVPNTCPPort(t)))
		clientInstance := startInstance(t, clientInstanceOptions)
		clientEndpoint := requireIKEv2Endpoint(t, clientInstance, "ikev2")
		time.Sleep(50 * time.Millisecond)

		echoPort := reserveOpenVPNEchoPort(t)
		closeEcho := startOpenVPNReadinessEcho(t, echoPort)
		defer closeEcho()

		// 1. Explicit caller cancellation must NOT exclude the preferred first address.
		cancelCtx, cancel := context.WithCancel(context.Background())
		time.AfterFunc(150*time.Millisecond, cancel)
		_, err = clientEndpoint.DialContext(cancelCtx, N.NetworkTCP, M.ParseSocksaddrHostPort(ikev2ServerAddress, echoPort))
		require.ErrorIs(t, err, context.Canceled)
		time.Sleep(50 * time.Millisecond)

		// 2. First timed-out probe still hits [::1] (blackhole) and suspends on final lease release.
		probe1Ctx, cancelProbe1 := context.WithTimeout(context.Background(), 300*time.Millisecond)
		defer cancelProbe1()
		_, err = clientEndpoint.DialContext(probe1Ctx, N.NetworkTCP, M.ParseSocksaddrHostPort(ikev2ServerAddress, echoPort))
		require.ErrorIs(t, err, context.DeadlineExceeded)
		time.Sleep(50 * time.Millisecond)

		// 3. Next independent probe must exclude [::1], connect via 127.0.0.1, and keep working on subsequent probes.
		for range 2 {
			probeCtx, cancelProbe := context.WithTimeout(context.Background(), 10*time.Second)
			conn, dialErr := clientEndpoint.DialContext(probeCtx, N.NetworkTCP, M.ParseSocksaddrHostPort(ikev2ServerAddress, echoPort))
			cancelProbe()
			require.NoError(t, dialErr)
			status := clientEndpoint.IKEv2Status()
			require.Equal(t, adapter.IKEv2StateConnected, status.State)
			require.NotNil(t, status.TunnelInfo)
			require.Equal(t, netip.MustParseAddr("127.0.0.1"), status.TunnelInfo.RemoteAddress.Addr())
			require.NoError(t, conn.Close())
			time.Sleep(50 * time.Millisecond)
		}
	})

	t.Run("round_robin_cache", func(t *testing.T) {
		t.Parallel()
		// Scenario A: dns.round_robin_cache right-shifts same-family A records [A, B] <-> [B, A].
		// A (198.51.100.1) is blackholed via a local HTTP CONNECT underlay proxy, B (127.0.0.1)
		// forwards to the real TCP IKEv2 server. Filtering failed addresses must not cancel out
		// with round_robin_cache.
		tcpPort := reserveOpenVPNTCPPort(t)
		serverOptions := option.IKEv2ServerEndpointOptions{
			ListenOptions: option.ListenOptions{
				Listen:     common.Ptr(badoption.Addr(netip.MustParseAddr("127.0.0.1"))),
				ListenPort: reserveOpenVPNUDPPort(t),
			},
			NATTraversalPort: reserveOpenVPNUDPPort(t),
			TCPEncapsulation: true,
			TCPPort:          tcpPort,
			Address:          ikev2ServerPrefix,
			LocalID:          ikev2ServerID,
			PreSharedKey:     ikev2PreSharedKey,
		}
		startInstance(t, ikev2InstanceOptions(C.TypeIKEv2Server, &serverOptions, reserveOpenVPNTCPPort(t)))

		// Local UDP DNS server returning two IPv4 A records: [198.51.100.1, 127.0.0.1].
		// Ignore queries until startup suspension settles so Probe 1 is the first cached lookup.
		var dnsReady atomic.Bool
		var dnsQueries atomic.Int32
		dnsConn, err := net.ListenPacket("udp4", "127.0.0.1:0")
		require.NoError(t, err)
		dnsServer := &mDNS.Server{
			PacketConn: dnsConn,
			Handler: mDNS.HandlerFunc(func(w mDNS.ResponseWriter, r *mDNS.Msg) {
				if !dnsReady.Load() {
					return
				}
				dnsQueries.Add(1)
				reply := new(mDNS.Msg)
				reply.SetReply(r)
				for _, q := range r.Question {
					if q.Qtype == mDNS.TypeA && strings.EqualFold(q.Name, "ikev2-rr.test.") {
						reply.Answer = append(reply.Answer,
							&mDNS.A{Hdr: mDNS.RR_Header{Name: q.Name, Rrtype: mDNS.TypeA, Class: mDNS.ClassINET, Ttl: 60}, A: net.IPv4(198, 51, 100, 1)},
							&mDNS.A{Hdr: mDNS.RR_Header{Name: q.Name, Rrtype: mDNS.TypeA, Class: mDNS.ClassINET, Ttl: 60}, A: net.IPv4(127, 0, 0, 1)},
						)
					}
				}
				_ = w.WriteMsg(reply)
			}),
		}
		go func() { _ = dnsServer.ActivateAndServe() }()
		defer dnsServer.Shutdown()
		dnsPort := uint16(dnsConn.LocalAddr().(*net.UDPAddr).Port)

		// Local HTTP CONNECT proxy: silently blackholes 198.51.100.1, forwards 127.0.0.1.
		proxyListener, err := net.Listen("tcp4", "127.0.0.1:0")
		require.NoError(t, err)
		defer proxyListener.Close()
		go func() {
			for {
				conn, acceptErr := proxyListener.Accept()
				if acceptErr != nil {
					return
				}
				go func(c net.Conn) {
					defer c.Close()
					br := bufio.NewReader(c)
					req, readErr := http.ReadRequest(br)
					if readErr != nil || req.Method != http.MethodConnect {
						return
					}
					host, _, _ := net.SplitHostPort(req.Host)
					if host == "198.51.100.1" {
						_, _ = io.WriteString(c, "HTTP/1.1 200 Connection Established\r\n\r\n")
						_, _ = io.Copy(io.Discard, br)
						return
					}
					upstream, dialErr := net.Dial("tcp4", req.Host)
					if dialErr != nil {
						_, _ = io.WriteString(c, "HTTP/1.1 502 Bad Gateway\r\n\r\n")
						return
					}
					defer upstream.Close()
					_, _ = io.WriteString(c, "HTTP/1.1 200 Connection Established\r\n\r\n")
					go func() {
						_, _ = io.Copy(upstream, br)
						_ = upstream.Close()
					}()
					_, _ = io.Copy(c, upstream)
				}(conn)
			}
		}()
		proxyAddr := proxyListener.Addr().(*net.TCPAddr)

		clientOptions := option.IKEv2ClientEndpointOptions{
			ServerOptions: option.ServerOptions{
				Server:     "ikev2-rr.test",
				ServerPort: tcpPort,
			},
			Transport:    string(ikev2.TransportTCP),
			PreSharedKey: ikev2PreSharedKey,
			OnDemand:     true,
			DialerOptions: option.DialerOptions{
				Detour: "http-underlay",
			},
		}
		clientInstanceOptions := ikev2UnreferencedClientInstanceOptions(&clientOptions, reserveOpenVPNTCPPort(t))
		clientInstanceOptions.Outbounds = append(clientInstanceOptions.Outbounds, option.Outbound{
			Type: C.TypeHTTP,
			Tag:  "http-underlay",
			Options: &option.HTTPOutboundOptions{
				ServerOptions: option.ServerOptions{
					Server:     "127.0.0.1",
					ServerPort: uint16(proxyAddr.Port),
				},
			},
		})
		clientInstanceOptions.DNS = &option.DNSOptions{RawDNSOptions: option.RawDNSOptions{
			Servers: []option.DNSServerOptions{{
				Type: C.DNSTypeUDP,
				Tag:  "local-dns",
				Options: &option.RemoteDNSServerOptions{
					DNSServerAddressOptions: option.DNSServerAddressOptions{
						Server:     "127.0.0.1",
						ServerPort: dnsPort,
					},
				},
			}},
			DNSClientOptions: option.DNSClientOptions{
				Strategy:        option.DomainStrategy(C.DomainStrategyIPv4Only),
				RoundRobinCache: true,
			},
		}}

		clientInstance := startInstance(t, clientInstanceOptions)
		clientEndpoint := requireIKEv2Endpoint(t, clientInstance, "ikev2")
		time.Sleep(50 * time.Millisecond)
		dnsReady.Store(true)

		echoPort := reserveOpenVPNEchoPort(t)
		closeEcho := startOpenVPNReadinessEcho(t, echoPort)
		defer closeEcho()

		// Probe 1 hits cached [198.51.100.1, 127.0.0.1] -> 198.51.100.1 blackholes and times out.
		probe1Ctx, cancelProbe1 := context.WithTimeout(context.Background(), 300*time.Millisecond)
		defer cancelProbe1()
		_, err = clientEndpoint.DialContext(probe1Ctx, N.NetworkTCP, M.ParseSocksaddrHostPort(ikev2ServerAddress, echoPort))
		require.ErrorIs(t, err, context.DeadlineExceeded)
		time.Sleep(50 * time.Millisecond)

		// Probe 2 & 3 hit round-robin-rotated cached entries ([127.0.0.1, 198.51.100.1], then
		// [198.51.100.1, 127.0.0.1]); filtering 198.51.100.1 must yield 127.0.0.1 on every probe.
		for range 2 {
			probeCtx, cancelProbe := context.WithTimeout(context.Background(), 10*time.Second)
			conn, dialErr := clientEndpoint.DialContext(probeCtx, N.NetworkTCP, M.ParseSocksaddrHostPort(ikev2ServerAddress, echoPort))
			cancelProbe()
			require.NoError(t, dialErr)
			require.NoError(t, conn.Close())
			time.Sleep(50 * time.Millisecond)
		}
		// Verify subsequent lookups were served from DNS round-robin cache (single upstream query).
		require.Equal(t, int32(1), dnsQueries.Load())
	})

	t.Run("tcp_fast_fail_short_probe", func(t *testing.T) {
		t.Parallel()
		// Scenario B: [::1] refuses TCP immediately (sing-ikev2 finishSession increments
		// addressOffset and enters 1s backoff), 300ms probe times out and suspends.
		// Next probe must still select 127.0.0.1 rather than canceling out addressOffset.
		var tcpPort uint16
		for range 10 {
			l6, err := net.Listen("tcp6", "[::1]:0")
			if err != nil {
				continue
			}
			port := uint16(l6.Addr().(*net.TCPAddr).Port)
			l4, err4 := net.Listen("tcp4", netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), port).String())
			_ = l6.Close()
			if err4 != nil {
				continue
			}
			_ = l4.Close()
			tcpPort = port
			break
		}
		require.NotZero(t, tcpPort)

		serverOptions := option.IKEv2ServerEndpointOptions{
			ListenOptions: option.ListenOptions{
				Listen:     common.Ptr(badoption.Addr(netip.MustParseAddr("127.0.0.1"))),
				ListenPort: reserveOpenVPNUDPPort(t),
			},
			NATTraversalPort: reserveOpenVPNUDPPort(t),
			TCPEncapsulation: true,
			TCPPort:          tcpPort,
			Address:          ikev2ServerPrefix,
			LocalID:          ikev2ServerID,
			PreSharedKey:     ikev2PreSharedKey,
		}
		clientOptions := option.IKEv2ClientEndpointOptions{
			ServerOptions: option.ServerOptions{
				Server:     "ikev2-tcp-failover.test",
				ServerPort: tcpPort,
			},
			Transport:    string(ikev2.TransportTCP),
			PreSharedKey: ikev2PreSharedKey,
			OnDemand:     true,
		}
		var dnsReady atomic.Bool
		dnsConn, err := net.ListenPacket("udp4", "127.0.0.1:0")
		require.NoError(t, err)
		dnsServer := &mDNS.Server{
			PacketConn: dnsConn,
			Handler: mDNS.HandlerFunc(func(w mDNS.ResponseWriter, r *mDNS.Msg) {
				if !dnsReady.Load() {
					return
				}
				reply := new(mDNS.Msg)
				reply.SetReply(r)
				for _, q := range r.Question {
					if strings.EqualFold(q.Name, "ikev2-tcp-failover.test.") {
						switch q.Qtype {
						case mDNS.TypeAAAA:
							reply.Answer = append(reply.Answer,
								&mDNS.AAAA{Hdr: mDNS.RR_Header{Name: q.Name, Rrtype: mDNS.TypeAAAA, Class: mDNS.ClassINET, Ttl: 60}, AAAA: net.IPv6loopback},
							)
						case mDNS.TypeA:
							reply.Answer = append(reply.Answer,
								&mDNS.A{Hdr: mDNS.RR_Header{Name: q.Name, Rrtype: mDNS.TypeA, Class: mDNS.ClassINET, Ttl: 60}, A: net.IPv4(127, 0, 0, 1)},
							)
						}
					}
				}
				_ = w.WriteMsg(reply)
			}),
		}
		go func() { _ = dnsServer.ActivateAndServe() }()
		defer dnsServer.Shutdown()
		dnsPort := uint16(dnsConn.LocalAddr().(*net.UDPAddr).Port)

		clientInstanceOptions := ikev2UnreferencedClientInstanceOptions(&clientOptions, reserveOpenVPNTCPPort(t))
		clientInstanceOptions.DNS = &option.DNSOptions{RawDNSOptions: option.RawDNSOptions{
			Servers: []option.DNSServerOptions{{
				Type: C.DNSTypeUDP,
				Tag:  "local-dns",
				Options: &option.RemoteDNSServerOptions{
					DNSServerAddressOptions: option.DNSServerAddressOptions{
						Server:     "127.0.0.1",
						ServerPort: dnsPort,
					},
				},
			}},
			DNSClientOptions: option.DNSClientOptions{
				Strategy: option.DomainStrategy(C.DomainStrategyPreferIPv6),
			},
		}}

		startInstance(t, ikev2InstanceOptions(C.TypeIKEv2Server, &serverOptions, reserveOpenVPNTCPPort(t)))
		clientInstance := startInstance(t, clientInstanceOptions)
		clientEndpoint := requireIKEv2Endpoint(t, clientInstance, "ikev2")
		time.Sleep(50 * time.Millisecond)
		dnsReady.Store(true)

		echoPort := reserveOpenVPNEchoPort(t)
		closeEcho := startOpenVPNReadinessEcho(t, echoPort)
		defer closeEcho()

		// Probe 1: [::1] refuses immediately -> sing-ikev2 addressOffset++ + 1s backoff -> 300ms timeout.
		probe1Ctx, cancelProbe1 := context.WithTimeout(context.Background(), 300*time.Millisecond)
		defer cancelProbe1()
		_, err = clientEndpoint.DialContext(probe1Ctx, N.NetworkTCP, M.ParseSocksaddrHostPort(ikev2ServerAddress, echoPort))
		require.ErrorIs(t, err, context.DeadlineExceeded)
		time.Sleep(50 * time.Millisecond)

		// Probe 2 must exclude [::1] and connect to 127.0.0.1 immediately.
		probe2Ctx, cancelProbe2 := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancelProbe2()
		conn, err := clientEndpoint.DialContext(probe2Ctx, N.NetworkTCP, M.ParseSocksaddrHostPort(ikev2ServerAddress, echoPort))
		require.NoError(t, err)
		status := clientEndpoint.IKEv2Status()
		require.Equal(t, adapter.IKEv2StateConnected, status.State)
		require.NotNil(t, status.TunnelInfo)
		require.Equal(t, netip.MustParseAddr("127.0.0.1"), status.TunnelInfo.RemoteAddress.Addr())
		require.NoError(t, conn.Close())
	})
}

func ikev2UnreferencedClientInstanceOptions(clientOptions *option.IKEv2ClientEndpointOptions, proxyPort uint16) option.Options {
	options := ikev2InstanceOptions(C.TypeIKEv2Client, clientOptions, proxyPort)
	options.Outbounds = append(options.Outbounds, option.Outbound{
		Type: C.TypeSelector,
		Tag:  "select",
		Options: &option.SelectorOutboundOptions{
			GroupCommonOption: option.GroupCommonOption{
				Outbounds: []string{"direct", "ikev2"},
			},
			Default: "direct",
		},
	})
	options.Route.Rules[0].DefaultOptions.RouteOptions.Outbound = "select"
	return options
}

func setIKEv2Transport(t *testing.T, serverOptions *option.IKEv2ServerEndpointOptions, clientOptions *option.IKEv2ClientEndpointOptions, listenAddress netip.Addr, server string) {
	t.Helper()
	serverOptions.Listen = common.Ptr(badoption.Addr(listenAddress))
	serverOptions.ListenPort = reserveOpenVPNUDPPort(t)
	serverOptions.NATTraversalPort = reserveOpenVPNUDPPort(t)
	serverOptions.TCPPort = reserveOpenVPNTCPPort(t)
	serverOptions.Address = ikev2ServerPrefix
	clientOptions.Server = server
	switch ikev2.Transport(clientOptions.Transport) {
	case ikev2.TransportTCP:
		clientOptions.ServerPort = serverOptions.TCPPort
	case ikev2.TransportUDPEncapsulation:
		clientOptions.ServerPort = serverOptions.NATTraversalPort
	default:
		clientOptions.ServerPort = serverOptions.ListenPort
		clientOptions.NATTraversalPort = serverOptions.NATTraversalPort
	}
}

func requireIKEv2Endpoint(t *testing.T, instance *box.Box, tag string) adapter.IKEv2Endpoint {
	t.Helper()
	endpoint, loaded := instance.Endpoint().Get(tag)
	require.True(t, loaded)
	ikev2Endpoint, supported := endpoint.(adapter.IKEv2Endpoint)
	require.True(t, supported)
	return ikev2Endpoint
}

func waitForIKEv2Status(t *testing.T, endpoint adapter.IKEv2Endpoint, timeout time.Duration, predicate func(status adapter.IKEv2Status) bool) adapter.IKEv2Status {
	t.Helper()
	timeoutChannel := time.After(timeout)
	for {
		statusUpdated := endpoint.StatusUpdated()
		status := endpoint.IKEv2Status()
		if predicate(status) {
			return status
		}
		select {
		case <-statusUpdated:
		case <-timeoutChannel:
			t.Fatalf("timed out waiting for IKEv2 endpoint status, last state %q, error %q, last error %q", status.State, status.Error, status.LastError)
		}
	}
}

func requireIKEv2DialError(t *testing.T, clientEndpoint adapter.Endpoint, target error) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	_, err := clientEndpoint.DialContext(ctx, N.NetworkTCP, M.ParseSocksaddrHostPort(ikev2ServerAddress, 80))
	require.ErrorIs(t, err, target)
}

func readIKEv2PEMLines(t *testing.T, path string) []string {
	content, err := os.ReadFile(path)
	require.NoError(t, err)
	return strings.Split(strings.TrimSpace(string(content)), "\n")
}

func ikev2InstanceOptions(endpointType string, endpointOptions any, proxyPort uint16) option.Options {
	return option.Options{
		Endpoints: []option.Endpoint{
			{
				Type:    endpointType,
				Tag:     "ikev2",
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
								Outbound: "ikev2",
							},
						},
					},
				},
				{
					Type: C.RuleTypeDefault,
					DefaultOptions: option.DefaultRule{
						RawDefaultRule: option.RawDefaultRule{
							Inbound: []string{"ikev2"},
						},
						RuleAction: option.RuleAction{
							Action: C.RuleActionTypeRoute,
							RouteOptions: option.RouteActionOptions{
								Outbound: "direct",
							},
						},
					},
				},
			},
		},
	}
}
