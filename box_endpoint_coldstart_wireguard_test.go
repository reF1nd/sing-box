//go:build with_wireguard

package box_test

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/base64"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"sync/atomic"
	"testing"
	"time"

	box "github.com/sagernet/sing-box"
	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/adapter/endpoint"
	"github.com/sagernet/sing-box/include"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing/common/json"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"github.com/sagernet/sing/service"
	"github.com/stretchr/testify/require"
	"golang.org/x/crypto/curve25519"
)

func generateWGKeyPair(t *testing.T) (privB64, pubB64 string) {
	t.Helper()
	var priv [32]byte
	_, err := rand.Read(priv[:])
	require.NoError(t, err)
	priv[0] &= 248
	priv[31] &= 127
	priv[31] |= 64
	pub, err := curve25519.X25519(priv[:], curve25519.Basepoint)
	require.NoError(t, err)
	return base64.StdEncoding.EncodeToString(priv[:]), base64.StdEncoding.EncodeToString(pub)
}

func allocateFreeUDPPort(t *testing.T) uint16 {
	t.Helper()
	conn, err := net.ListenPacket("udp4", "127.0.0.1:0")
	require.NoError(t, err)
	port := conn.LocalAddr().(*net.UDPAddr).Port
	require.NoError(t, conn.Close())
	return uint16(port)
}

func TestRemoteRuleSetColdStartOverWireGuardEndpoint(t *testing.T) {
	for _, tc := range []struct {
		name       string
		domainPeer bool
		onDemand   bool
	}{
		{name: "ip_peer", domainPeer: false, onDemand: false},
		{name: "domain_peer", domainPeer: true, onDemand: false},
		{name: "domain_peer_on_demand", domainPeer: true, onDemand: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ruleSetURL, hits := startLocalRuleSetHTTPServer(t, "10.77.0.1")
			serverPriv, serverPub := generateWGKeyPair(t)
			clientPriv, clientPub := generateWGKeyPair(t)
			serverPort := allocateFreeUDPPort(t)

			srvCtx := include.Context(t.Context())
			srvCfg := fmt.Sprintf(`{
				"log":{"disabled":true},
				"outbounds":[{"type":"direct","tag":"direct"}],
				"endpoints":[{
					"type":"wireguard",
					"tag":"wg-srv",
					"address":["10.77.0.1/24"],
					"private_key":%q,
					"listen_port":%d,
					"peers":[{"public_key":%q,"allowed_ips":["10.77.0.2/32"]}]
				}]
			}`, serverPriv, serverPort, clientPub)
			srvOpts, err := json.UnmarshalExtendedContext[option.Options](srvCtx, []byte(srvCfg))
			require.NoError(t, err)
			srvBox, err := box.New(box.Options{Context: srvCtx, Options: srvOpts})
			require.NoError(t, err)
			require.NoError(t, srvBox.Start())
			defer srvBox.Close()

			peerAddr := "127.0.0.1"
			dnsBlock := ``
			dialerExtra := ``
			if tc.domainPeer {
				peerAddr = "wg-peer.internal"
				dnsBlock = `"dns":{"servers":[{"type":"hosts","tag":"local-hosts","predefined":{"wg-peer.internal":["127.0.0.1"]}}]},`
				dialerExtra = `,"domain_resolver":"local-hosts"`
			}

			cliCtx := include.Context(t.Context())
			cliCfg := fmt.Sprintf(`{
				"log":{"disabled":true},
				%s
				"outbounds":[{"type":"direct","tag":"direct"}],
				"endpoints":[{
					"type":"wireguard",
					"tag":"wg-cli",
					"address":["10.77.0.2/24"],
					"private_key":%q,
					"on_demand":%t
					%s,
					"peers":[{"address":%q,"port":%d,"public_key":%q,"allowed_ips":["0.0.0.0/0"]}]
				}],
				"route":{
					"rule_set":[{
						"tag":"rs-wg",
						"type":"remote",
						"format":"source",
						"url":%q,
						"http_client":{"detour":"wg-cli"}
					}],
					"rules":[{"rule_set":"rs-wg","outbound":"direct"}]
				}
			}`, dnsBlock, clientPriv, tc.onDemand, dialerExtra, peerAddr, serverPort, serverPub, ruleSetURL)
			cliOpts, err := json.UnmarshalExtendedContext[option.Options](cliCtx, []byte(cliCfg))
			require.NoError(t, err)
			cliBox, err := box.New(box.Options{Context: cliCtx, Options: cliOpts})
			require.NoError(t, err)
			defer cliBox.Close()

			require.NoError(t, cliBox.Start())
			require.Equal(t, int32(1), hits.Load())

			rs, loaded := cliBox.Router().RuleSet("rs-wg")
			require.True(t, loaded)
			require.True(t, rs.Match(&adapter.InboundContext{Domain: "coldstart.example"}))
		})
	}
}

func TestRemoteProviderColdStartOverWireGuardEndpoint(t *testing.T) {
	var hits atomic.Int32
	mux := http.NewServeMux()
	mux.HandleFunc("/sub.json", func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"outbounds":[{"type":"socks","tag":"prov-node","server":"127.0.0.1","server_port":9}]}`))
	})
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	require.NoError(t, err)
	httpSrv := &http.Server{Handler: mux}
	go func() { _ = httpSrv.Serve(ln) }()
	t.Cleanup(func() { _ = httpSrv.Close() })
	subPort := ln.Addr().(*net.TCPAddr).Port
	subURL := fmt.Sprintf("http://10.78.0.1:%d/sub.json", subPort)

	serverPriv, serverPub := generateWGKeyPair(t)
	clientPriv, clientPub := generateWGKeyPair(t)
	serverPort := allocateFreeUDPPort(t)

	srvCtx := include.Context(t.Context())
	srvCfg := fmt.Sprintf(`{
		"log":{"disabled":true},
		"outbounds":[{"type":"direct","tag":"direct"}],
		"endpoints":[{
			"type":"wireguard",
			"tag":"wg-srv",
			"address":["10.78.0.1/24"],
			"private_key":%q,
			"listen_port":%d,
			"peers":[{"public_key":%q,"allowed_ips":["10.78.0.2/32"]}]
		}]
	}`, serverPriv, serverPort, clientPub)
	srvOpts, err := json.UnmarshalExtendedContext[option.Options](srvCtx, []byte(srvCfg))
	require.NoError(t, err)
	srvBox, err := box.New(box.Options{Context: srvCtx, Options: srvOpts})
	require.NoError(t, err)
	require.NoError(t, srvBox.Start())
	defer srvBox.Close()

	cliCtx := include.Context(t.Context())
	cliCfg := fmt.Sprintf(`{
		"log":{"disabled":true},
		"outbounds":[
			{"type":"direct","tag":"direct"},
			{"type":"selector","tag":"select","providers":["sub"]}
		],
		"endpoints":[{
			"type":"wireguard",
			"tag":"wg-cli",
			"address":["10.78.0.2/24"],
			"private_key":%q,
			"peers":[{"address":"127.0.0.1","port":%d,"public_key":%q,"allowed_ips":["0.0.0.0/0"]}]
		}],
		"providers":[{
			"type":"remote",
			"tag":"sub",
			"url":%q,
			"http_client":{"detour":"wg-cli"}
		}]
	}`, clientPriv, serverPort, serverPub, subURL)
	cliOpts, err := json.UnmarshalExtendedContext[option.Options](cliCtx, []byte(cliCfg))
	require.NoError(t, err)
	cliBox, err := box.New(box.Options{Context: cliCtx, Options: cliOpts})
	require.NoError(t, err)
	defer cliBox.Close()

	require.NoError(t, cliBox.Start())
	require.Equal(t, int32(1), hits.Load())
	outMgr := service.FromContext[adapter.OutboundManager](cliCtx)
	sel, found := outMgr.Outbound("select")
	require.True(t, found)
	require.Equal(t, []string{"sub/prov-node"}, sel.(adapter.OutboundGroup).All())
}

func TestWireGuardSelfCycleFailsFast(t *testing.T) {
	clientPriv, _ := generateWGKeyPair(t)
	_, serverPub := generateWGKeyPair(t)

	certPath, keyPath := generateSelfSignedCertFiles(t, t.TempDir())
	cert, err := tls.LoadX509KeyPair(certPath, keyPath)
	require.NoError(t, err)
	tlsLn, err := tls.Listen("tcp4", "127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{cert}})
	require.NoError(t, err)
	defer tlsLn.Close()
	dohPort := tlsLn.Addr().(*net.TCPAddr).Port

	cliCtx := include.Context(t.Context())
	cliCfg := fmt.Sprintf(`{
		"log":{"disabled":true},
		"dns":{
			"servers":[{
				"type":"https",
				"tag":"doh-self",
				"server":"10.79.0.1",
				"server_port":%d,
				"detour":"wg-self",
				"tls":{"enabled":true,"insecure":true}
			}]
		},
		"outbounds":[{"type":"direct","tag":"direct"}],
		"endpoints":[{
			"type":"wireguard",
			"tag":"wg-self",
			"address":["10.79.0.2/24"],
			"private_key":%q,
			"domain_resolver":"doh-self",
			"peers":[{"address":"loop.example","port":51820,"public_key":%q,"allowed_ips":["0.0.0.0/0"]}]
		}]
	}`, dohPort, clientPriv, serverPub)
	cliOpts, err := json.UnmarshalExtendedContext[option.Options](cliCtx, []byte(cliCfg))
	require.NoError(t, err)
	cliBox, err := box.New(box.Options{Context: cliCtx, Options: cliOpts})
	require.NoError(t, err)
	defer cliBox.Close()

	require.NoError(t, cliBox.PreStart())
	ep, ok := cliBox.Outbound().Outbound("wg-self")
	require.True(t, ok)

	dialCtx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	start := time.Now()
	conn, err := ep.DialContext(dialCtx, N.NetworkTCP, M.SocksaddrFrom(netip.MustParseAddr("1.1.1.1"), 443))
	if conn != nil {
		_ = conn.Close()
	}
	require.ErrorIs(t, err, endpoint.ErrCircularStartupDependency)
	require.Less(t, time.Since(start), 3*time.Second)

	// Cold-cache single DNS lookup for the WireGuard peer's own domain through
	// the DoH server detoured over that same WireGuard endpoint must also fail
	// fast instead of deadlocking on dns.Client's in-flight cacheLock.
	cliBox2, err := box.New(box.Options{Context: include.Context(t.Context()), Options: cliOpts})
	require.NoError(t, err)
	defer cliBox2.Close()
	require.NoError(t, cliBox2.PreStart())
	ep2, ok := cliBox2.Outbound().Outbound("wg-self")
	require.True(t, ok)

	lookupCtx, cancelLookup := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancelLookup()
	startLookup := time.Now()
	conn2, err := ep2.DialContext(lookupCtx, N.NetworkTCP, M.ParseSocksaddr("loop.example:443"))
	if conn2 != nil {
		_ = conn2.Close()
	}
	require.ErrorIs(t, err, endpoint.ErrCircularStartupDependency)
	require.Less(t, time.Since(startLookup), 3*time.Second)
}

func TestEndpointInboundGatedDuringPreStartAndOpenedOnStart(t *testing.T) {
	ruleSetURL, hits := startLocalRuleSetHTTPServer(t, "10.80.0.1")

	echoLn, err := net.Listen("tcp4", "127.0.0.1:0")
	require.NoError(t, err)
	defer echoLn.Close()
	echoPort := uint16(echoLn.Addr().(*net.TCPAddr).Port)
	go func() {
		for {
			c, acceptErr := echoLn.Accept()
			if acceptErr != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_, _ = conn.Write([]byte("pong"))
			}(c)
		}
	}()

	serverPriv, serverPub := generateWGKeyPair(t)
	clientPriv, clientPub := generateWGKeyPair(t)
	serverPort := allocateFreeUDPPort(t)

	srvCtx := include.Context(t.Context())
	srvCfg := fmt.Sprintf(`{
		"log":{"disabled":true},
		"outbounds":[{"type":"direct","tag":"direct"}],
		"endpoints":[{
			"type":"wireguard",
			"tag":"wg-srv",
			"address":["10.80.0.1/24"],
			"private_key":%q,
			"listen_port":%d,
			"peers":[{"public_key":%q,"allowed_ips":["10.80.0.2/32"]}]
		}]
	}`, serverPriv, serverPort, clientPub)
	srvOpts, err := json.UnmarshalExtendedContext[option.Options](srvCtx, []byte(srvCfg))
	require.NoError(t, err)
	srvBox, err := box.New(box.Options{Context: srvCtx, Options: srvOpts})
	require.NoError(t, err)
	require.NoError(t, srvBox.Start())
	defer srvBox.Close()

	cliCtx := include.Context(t.Context())
	cliCfg := fmt.Sprintf(`{
		"log":{"disabled":true},
		"outbounds":[{"type":"direct","tag":"direct"}],
		"endpoints":[{
			"type":"wireguard",
			"tag":"wg-cli",
			"address":["10.80.0.2/24"],
			"private_key":%q,
			"peers":[{"address":"127.0.0.1","port":%d,"public_key":%q,"allowed_ips":["0.0.0.0/0"]}]
		}],
		"route":{
			"rule_set":[{
				"tag":"rs-gate",
				"type":"remote",
				"format":"source",
				"url":%q,
				"http_client":{"detour":"wg-cli"}
			}]
		}
	}`, clientPriv, serverPort, serverPub, ruleSetURL)
	cliOpts, err := json.UnmarshalExtendedContext[option.Options](cliCtx, []byte(cliCfg))
	require.NoError(t, err)
	cliBox, err := box.New(box.Options{Context: cliCtx, Options: cliOpts})
	require.NoError(t, err)
	defer cliBox.Close()

	require.NoError(t, cliBox.PreStart())
	require.Equal(t, int32(1), hits.Load())

	srvEP, ok := srvBox.Outbound().Outbound("wg-srv")
	require.True(t, ok)
	probeCtx, cancelProbe := context.WithTimeout(t.Context(), 2*time.Second)
	conn, err := srvEP.DialContext(probeCtx, N.NetworkTCP, M.SocksaddrFrom(netip.MustParseAddr("10.80.0.2"), echoPort))
	cancelProbe()
	if err == nil {
		buf := make([]byte, 4)
		_ = conn.SetReadDeadline(time.Now().Add(time.Second))
		n, readErr := conn.Read(buf)
		_ = conn.Close()
		require.Zero(t, n, "inbound must not deliver payload before PostStart")
		require.Error(t, readErr)
	}

	require.NoError(t, cliBox.Start())
	require.Equal(t, int32(1), hits.Load())

	openCtx, cancelOpen := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancelOpen()
	conn, err = srvEP.DialContext(openCtx, N.NetworkTCP, M.SocksaddrFrom(netip.MustParseAddr("10.80.0.2"), echoPort))
	require.NoError(t, err)
	defer conn.Close()
	buf := make([]byte, 4)
	_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
	n, err := conn.Read(buf)
	require.NoError(t, err)
	require.Equal(t, "pong", string(buf[:n]))
}

func TestRemoteRuleSetColdStartOverWireGuardDerivedPeer(t *testing.T) {
	ruleSetURL, hits := startLocalRuleSetHTTPServer(t, "10.81.0.1")
	serverPriv, serverPub := generateWGKeyPair(t)
	_, unusedPeerPub := generateWGKeyPair(t)
	clientPriv, clientPub := generateWGKeyPair(t)
	serverPort := allocateFreeUDPPort(t)

	srvCtx := include.Context(t.Context())
	srvCfg := fmt.Sprintf(`{
		"log":{"disabled":true},
		"outbounds":[{"type":"direct","tag":"direct"}],
		"endpoints":[{
			"type":"wireguard",
			"tag":"wg-srv",
			"address":["10.81.0.1/24"],
			"private_key":%q,
			"listen_port":%d,
			"peers":[{"public_key":%q,"allowed_ips":["10.81.0.2/32"]}]
		}]
	}`, serverPriv, serverPort, clientPub)
	srvOpts, err := json.UnmarshalExtendedContext[option.Options](srvCtx, []byte(srvCfg))
	require.NoError(t, err)
	srvBox, err := box.New(box.Options{Context: srvCtx, Options: srvOpts})
	require.NoError(t, err)
	require.NoError(t, srvBox.Start())
	defer srvBox.Close()

	cliCtx := include.Context(t.Context())
	cliCfg := fmt.Sprintf(`{
		"log":{"disabled":true},
		"outbounds":[{"type":"direct","tag":"direct"}],
		"endpoints":[{
			"type":"wireguard",
			"tag":"wg-cli",
			"address":["10.81.0.2/24"],
			"private_key":%q,
			"peers":[
				{"tag":"first","address":"127.0.0.1","port":1,"public_key":%q},
				{"tag":"second","address":"127.0.0.1","port":%d,"public_key":%q}
			]
		}],
		"route":{
			"rule_set":[{
				"tag":"rs-wg-peer",
				"type":"remote",
				"format":"source",
				"url":%q,
				"http_client":{"detour":{"tag":"wg-cli","peer":"second"}}
			}],
			"rules":[{"rule_set":"rs-wg-peer","outbound":"direct"}]
		}
	}`, clientPriv, unusedPeerPub, serverPort, serverPub, ruleSetURL)
	cliOpts, err := json.UnmarshalExtendedContext[option.Options](cliCtx, []byte(cliCfg))
	require.NoError(t, err)
	cliBox, err := box.New(box.Options{Context: cliCtx, Options: cliOpts})
	require.NoError(t, err)
	defer cliBox.Close()

	require.NoError(t, cliBox.Start())
	require.Equal(t, int32(1), hits.Load())

	rs, loaded := cliBox.Router().RuleSet("rs-wg-peer")
	require.True(t, loaded)
	require.True(t, rs.Match(&adapter.InboundContext{Domain: "coldstart.example"}))
}
