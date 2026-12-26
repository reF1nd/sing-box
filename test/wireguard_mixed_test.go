//go:build with_wireguard

package main

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/netip"
	"os"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/sagernet/sing-box/adapter"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing-tun"
	"github.com/sagernet/sing-tun/gtcpip/checksum"
	"github.com/sagernet/sing-tun/gtcpip/header"
	"github.com/sagernet/sing/common/json"
	M "github.com/sagernet/sing/common/metadata"

	"github.com/stretchr/testify/require"
)

type rstObserverReturn struct {
	targetSrcPort uint16
	targetDstPort uint16
	rstCount      atomic.Int32
}

func (o *rstObserverReturn) ReturnHeadroom() int { return 0 }

func (o *rstObserverReturn) ReturnPackets(packets [][]byte) [][]byte {
	for _, pkt := range packets {
		if len(pkt) >= header.IPv4MinimumSize+header.TCPMinimumSize && pkt[0]>>4 == 4 && pkt[9] == uint8(header.TCPProtocolNumber) {
			ihl := int(pkt[0]&0x0f) * 4
			if len(pkt) >= ihl+header.TCPMinimumSize {
				tcpHdr := header.TCP(pkt[ihl:])
				if tcpHdr.Flags()&header.TCPFlagRst != 0 &&
					tcpHdr.SourcePort() == o.targetSrcPort &&
					tcpHdr.DestinationPort() == o.targetDstPort {
					o.rstCount.Add(1)
				}
			}
		}
	}
	return packets
}

func buildFragmentedIPv4TCPAck(src, dst netip.Addr, srcPort, dstPort uint16, fragID uint16) [][]byte {
	payload := bytes.Repeat([]byte("A"), 64)
	tcpLen := header.TCPMinimumSize + len(payload)
	full := make([]byte, header.IPv4MinimumSize+tcpLen)
	full[0] = 0x45
	binary.BigEndian.PutUint16(full[2:4], uint16(len(full)))
	full[8] = 64
	full[9] = uint8(header.TCPProtocolNumber)
	src4 := src.As4()
	dst4 := dst.As4()
	copy(full[12:16], src4[:])
	copy(full[16:20], dst4[:])
	ip := header.IPv4(full)
	ip.SetChecksum(^ip.CalculateChecksum())
	tcpHdr := header.TCP(full[header.IPv4MinimumSize:])
	tcpHdr.Encode(&header.TCPFields{
		SrcPort:    srcPort,
		DstPort:    dstPort,
		SeqNum:     1000,
		AckNum:     2000,
		DataOffset: header.TCPMinimumSize,
		Flags:      header.TCPFlagAck,
		WindowSize: 65535,
	})
	copy(tcpHdr[header.TCPMinimumSize:], payload)
	pseudo := header.PseudoHeaderChecksum(header.TCPProtocolNumber, src4[:], dst4[:], uint16(tcpLen))
	tcpHdr.SetChecksum(^checksum.Checksum(payload, tcpHdr.CalculateChecksum(pseudo)))

	// Split into two 8-byte-aligned fragments (first 40 bytes covers full 20-byte TCP header + 20 bytes payload).
	var frags [][]byte
	for off := 0; off < tcpLen; off += 40 {
		end := min(off+40, tcpLen)
		more := end < tcpLen
		f := make([]byte, header.IPv4MinimumSize+(end-off))
		copy(f[:header.IPv4MinimumSize], full[:header.IPv4MinimumSize])
		binary.BigEndian.PutUint16(f[2:4], uint16(len(f)))
		binary.BigEndian.PutUint16(f[4:6], fragID)
		flagsOff := uint16(off / 8)
		if more {
			flagsOff |= 0x2000
		}
		binary.BigEndian.PutUint16(f[6:8], flagsOff)
		binary.BigEndian.PutUint16(f[10:12], 0)
		fip := header.IPv4(f)
		fip.SetChecksum(^fip.CalculateChecksum())
		copy(f[header.IPv4MinimumSize:], full[header.IPv4MinimumSize+off:header.IPv4MinimumSize+end])
		frags = append(frags, f)
	}
	return frags
}

func reserveLocalUDPPort(t *testing.T) uint16 {
	t.Helper()
	conn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4zero})
	require.NoError(t, err)
	port := uint16(conn.LocalAddr().(*net.UDPAddr).Port)
	require.NoError(t, conn.Close())
	return port
}

func startTaggedEchoServices(t *testing.T, prefix string) (tcpPort, udpPort uint16) {
	t.Helper()
	tcpLn, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	require.NoError(t, err)
	t.Cleanup(func() { _ = tcpLn.Close() })
	go func() {
		for {
			conn, acceptErr := tcpLn.Accept()
			if acceptErr != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				_ = c.SetDeadline(time.Now().Add(5 * time.Second))
				buf := make([]byte, 1024)
				n, readErr := c.Read(buf)
				if readErr != nil && n == 0 {
					return
				}
				_, _ = c.Write(append([]byte(prefix), buf[:n]...))
			}(conn)
		}
	}()

	udpConn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	require.NoError(t, err)
	t.Cleanup(func() { _ = udpConn.Close() })
	go func() {
		buf := make([]byte, 65535)
		for {
			n, remote, readErr := udpConn.ReadFromUDP(buf)
			if readErr != nil {
				return
			}
			_, _ = udpConn.WriteToUDP(append([]byte(prefix), buf[:n]...), remote)
		}
	}()

	return uint16(tcpLn.Addr().(*net.TCPAddr).Port), uint16(udpConn.LocalAddr().(*net.UDPAddr).Port)
}

func TestWireGuardMixedPeerDataPlane(t *testing.T) {
	genKey := func() (string, string) {
		k, err := ecdh.X25519().GenerateKey(rand.Reader)
		require.NoError(t, err)
		return base64.StdEncoding.EncodeToString(k.Bytes()), base64.StdEncoding.EncodeToString(k.PublicKey().Bytes())
	}

	clientPriv, clientPub := genKey()
	bPriv, bPub := genKey()
	cPriv, cPub := genKey()
	exitPriv, exitPub := genKey()
	spoofPriv, spoofPub := genKey()

	clientPort := reserveLocalUDPPort(t)
	bPort := reserveLocalUDPPort(t)
	cPort := reserveLocalUDPPort(t)
	exitPort := reserveLocalUDPPort(t)
	spoofPort := reserveLocalUDPPort(t)

	bTCPPort, bUDPPort := startTaggedEchoServices(t, "B:")
	cTCPPort, cUDPPort := startTaggedEchoServices(t, "C:")
	exitTCPPort, exitUDPPort := startTaggedEchoServices(t, "EXIT:")
	spoofTCPPort, _ := startTaggedEchoServices(t, "SPOOF-OUT:")

	// Also start a local TCP listener for verifying client inbound reachability vs outbound-only blocking.
	clientTargetLn, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	require.NoError(t, err)
	t.Cleanup(func() { _ = clientTargetLn.Close() })
	go func() {
		for {
			c, acceptErr := clientTargetLn.Accept()
			if acceptErr != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_, _ = conn.Write([]byte("OK"))
			}(c)
		}
	}()
	clientTargetPort := uint16(clientTargetLn.Addr().(*net.TCPAddr).Port)

	clientV4 := netip.MustParsePrefix("198.18.20.1/24")
	bSelfV4 := netip.MustParsePrefix("198.18.20.2/32")
	bAllowedV4 := netip.MustParsePrefix("198.18.20.16/28")
	cSelfV4 := netip.MustParsePrefix("198.18.20.3/32")
	cAllowedV4 := netip.MustParsePrefix("198.18.20.32/28")
	exitV4 := netip.MustParsePrefix("198.18.20.4/32")
	spoofAllowedV4 := netip.MustParsePrefix("198.18.20.99/32")
	spoofActualV4 := netip.MustParsePrefix("198.51.100.99/32")

	instance := startInstance(t, option.Options{
		Endpoints: []option.Endpoint{
			{
				Type: C.TypeWireGuard,
				Tag:  "server-b",
				Options: &option.WireGuardEndpointOptions{
					MTU:        1280,
					Address:    []netip.Prefix{bSelfV4},
					PrivateKey: bPriv,
					ListenPort: bPort,
					UDPMapping: option.UDPNATBehaviorAddressAndPortDependent,
					Peers: []option.WireGuardPeer{{
						PublicKey:  clientPub,
						AllowedIPs: []netip.Prefix{netip.MustParsePrefix("198.18.20.1/32")},
					}},
				},
			},
			{
				Type: C.TypeWireGuard,
				Tag:  "server-spoof",
				Options: &option.WireGuardEndpointOptions{
					MTU:        1280,
					Address:    []netip.Prefix{spoofActualV4},
					PrivateKey: spoofPriv,
					ListenPort: spoofPort,
					Peers: []option.WireGuardPeer{{
						Address:    "127.0.0.1",
						Port:       clientPort,
						PublicKey:  clientPub,
						AllowedIPs: []netip.Prefix{netip.MustParsePrefix("198.18.20.1/32")},
					}},
				},
			},
			{
				Type: C.TypeWireGuard,
				Tag:  "server-c",
				Options: &option.WireGuardEndpointOptions{
					MTU:        1280,
					Address:    []netip.Prefix{cSelfV4},
					PrivateKey: cPriv,
					ListenPort: cPort,
					Peers: []option.WireGuardPeer{{
						PublicKey:  clientPub,
						AllowedIPs: []netip.Prefix{netip.MustParsePrefix("198.18.20.1/32")},
					}},
				},
			},
			{
				Type: C.TypeWireGuard,
				Tag:  "server-exit",
				Options: &option.WireGuardEndpointOptions{
					MTU:        1280,
					Address:    []netip.Prefix{exitV4},
					PrivateKey: exitPriv,
					ListenPort: exitPort,
					Peers: []option.WireGuardPeer{{
						PublicKey:  clientPub,
						AllowedIPs: []netip.Prefix{netip.MustParsePrefix("198.18.20.1/32")},
					}},
				},
			},
			{
				Type: C.TypeWireGuard,
				Tag:  "client",
				Options: &option.WireGuardEndpointOptions{
					MTU:        1280,
					Address:    []netip.Prefix{clientV4},
					PrivateKey: clientPriv,
					ListenPort: clientPort,
					Peers: []option.WireGuardPeer{
						{
							Tag:        "b",
							Address:    "127.0.0.1",
							Port:       bPort,
							PublicKey:  bPub,
							AllowedIPs: []netip.Prefix{bSelfV4, bAllowedV4},
						},
						{
							Tag:        "c",
							Address:    "127.0.0.1",
							Port:       cPort,
							PublicKey:  cPub,
							AllowedIPs: []netip.Prefix{cSelfV4, cAllowedV4},
						},
						{
							Tag:       "exit",
							Address:   "127.0.0.1",
							Port:      exitPort,
							PublicKey: exitPub,
						},
						{
							Tag:        "spoof",
							Address:    "127.0.0.1",
							Port:       spoofPort,
							PublicKey:  spoofPub,
							AllowedIPs: []netip.Prefix{spoofAllowedV4},
						},
					},
				},
			},
		},
		Outbounds: []option.Outbound{
			{Type: C.TypeDirect, Tag: "direct", Options: &option.DirectOutboundOptions{}},
		},
		Route: &option.RouteOptions{
			Rules: []option.Rule{
				{
					Type: C.RuleTypeDefault,
					DefaultOptions: option.DefaultRule{
						RawDefaultRule: option.RawDefaultRule{
							Inbound: []string{"server-b"},
							Network: []string{"tcp"},
						},
						RuleAction: option.RuleAction{
							Action: C.RuleActionTypeRoute,
							RouteOptions: option.RouteActionOptions{
								Outbound: option.OutboundReference{Tag: "direct"},
								RawRouteOptionsActionOptions: option.RawRouteOptionsActionOptions{
									OverrideAddress: "127.0.0.1",
									OverridePort:    bTCPPort,
								},
							},
						},
					},
				},
				{
					Type: C.RuleTypeDefault,
					DefaultOptions: option.DefaultRule{
						RawDefaultRule: option.RawDefaultRule{
							Inbound: []string{"server-b"},
							Network: []string{"udp"},
							Port:    []uint16{9000},
						},
						RuleAction: option.RuleAction{
							Action: C.RuleActionTypeRoute,
							RouteOptions: option.RouteActionOptions{
								Outbound: option.OutboundReference{Tag: "direct"},
								RawRouteOptionsActionOptions: option.RawRouteOptionsActionOptions{
									OverrideAddress: "127.0.0.1",
									OverridePort:    bUDPPort,
								},
							},
						},
					},
				},
				{
					Type: C.RuleTypeDefault,
					DefaultOptions: option.DefaultRule{
						RawDefaultRule: option.RawDefaultRule{
							Inbound: []string{"server-c"},
							Network: []string{"tcp"},
						},
						RuleAction: option.RuleAction{
							Action: C.RuleActionTypeRoute,
							RouteOptions: option.RouteActionOptions{
								Outbound: option.OutboundReference{Tag: "direct"},
								RawRouteOptionsActionOptions: option.RawRouteOptionsActionOptions{
									OverrideAddress: "127.0.0.1",
									OverridePort:    cTCPPort,
								},
							},
						},
					},
				},
				{
					Type: C.RuleTypeDefault,
					DefaultOptions: option.DefaultRule{
						RawDefaultRule: option.RawDefaultRule{
							Inbound: []string{"server-c"},
							Network: []string{"udp"},
						},
						RuleAction: option.RuleAction{
							Action: C.RuleActionTypeRoute,
							RouteOptions: option.RouteActionOptions{
								Outbound: option.OutboundReference{Tag: "direct"},
								RawRouteOptionsActionOptions: option.RawRouteOptionsActionOptions{
									OverrideAddress: "127.0.0.1",
									OverridePort:    cUDPPort,
								},
							},
						},
					},
				},
				{
					Type: C.RuleTypeDefault,
					DefaultOptions: option.DefaultRule{
						RawDefaultRule: option.RawDefaultRule{
							Inbound: []string{"server-exit"},
							Network: []string{"tcp"},
						},
						RuleAction: option.RuleAction{
							Action: C.RuleActionTypeRoute,
							RouteOptions: option.RouteActionOptions{
								Outbound: option.OutboundReference{Tag: "direct"},
								RawRouteOptionsActionOptions: option.RawRouteOptionsActionOptions{
									OverrideAddress: "127.0.0.1",
									OverridePort:    exitTCPPort,
								},
							},
						},
					},
				},
				{
					Type: C.RuleTypeDefault,
					DefaultOptions: option.DefaultRule{
						RawDefaultRule: option.RawDefaultRule{
							Inbound: []string{"server-exit"},
							Network: []string{"udp"},
						},
						RuleAction: option.RuleAction{
							Action: C.RuleActionTypeRoute,
							RouteOptions: option.RouteActionOptions{
								Outbound: option.OutboundReference{Tag: "direct"},
								RawRouteOptionsActionOptions: option.RawRouteOptionsActionOptions{
									OverrideAddress: "127.0.0.1",
									OverridePort:    exitUDPPort,
								},
							},
						},
					},
				},
				{
					Type: C.RuleTypeDefault,
					DefaultOptions: option.DefaultRule{
						RawDefaultRule: option.RawDefaultRule{
							Inbound: []string{"server-spoof"},
							Network: []string{"tcp"},
						},
						RuleAction: option.RuleAction{
							Action: C.RuleActionTypeRoute,
							RouteOptions: option.RouteActionOptions{
								Outbound: option.OutboundReference{Tag: "direct"},
								RawRouteOptionsActionOptions: option.RawRouteOptionsActionOptions{
									OverrideAddress: "127.0.0.1",
									OverridePort:    spoofTCPPort,
								},
							},
						},
					},
				},
			},
			Final: option.OutboundReference{Tag: "direct"},
		},
	})

	clientEP, loaded := instance.Outbound().Outbound("client")
	require.True(t, loaded)
	paramEP, ok := clientEP.(adapter.ParameterizedOutbound)
	require.True(t, ok)

	outB, err := paramEP.DeriveOutbound(json.RawMessage(`{"peer":"b"}`))
	require.NoError(t, err)
	outC, err := paramEP.DeriveOutbound(json.RawMessage(`{"peer":"c"}`))
	require.NoError(t, err)
	outExit, err := paramEP.DeriveOutbound(json.RawMessage(`{"peer":"exit"}`))
	require.NoError(t, err)

	tcpEcho := func(out adapter.Outbound, dst string, msg string) string {
		ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
		defer cancel()
		conn, dialErr := out.DialContext(ctx, "tcp", M.ParseSocksaddr(dst))
		require.NoError(t, dialErr)
		defer conn.Close()
		require.NoError(t, conn.SetDeadline(time.Now().Add(5*time.Second)))
		_, writeErr := io.WriteString(conn, msg)
		require.NoError(t, writeErr)
		reply, readErr := io.ReadAll(conn)
		require.NoError(t, readErr)
		return string(reply)
	}

	// 1. Default endpoint outbound routes strictly by allowed_ips.
	require.Equal(t, "B:plain-b", tcpEcho(clientEP, "198.18.20.2:8080", "plain-b"))
	require.Equal(t, "C:plain-c", tcpEcho(clientEP, "198.18.20.3:8080", "plain-c"))

	// 2. Peer-selected TCP:
	//    - peer "b" to b's own IP (main device) -> B
	//    - peer "b" to c's IP (b's outbound-only peerStack) -> B (never C!)
	//    - peer "b" to public IP (b's outbound-only peerStack) -> B
	//    - peer "c" to b's IP (c's outbound-only peerStack) -> C
	//    - peer "exit" (pure-tag peer without allowed_ips) -> EXIT
	require.Equal(t, "B:sel-b-self", tcpEcho(outB, "198.18.20.2:8080", "sel-b-self"))
	require.Equal(t, "B:sel-b-to-c", tcpEcho(outB, "198.18.20.3:8080", "sel-b-to-c"))
	require.Equal(t, "B:sel-b-pub", tcpEcho(outB, "203.0.113.77:8080", "sel-b-pub"))
	require.Equal(t, "C:sel-c-to-b", tcpEcho(outC, "198.18.20.2:8080", "sel-c-to-b"))
	require.Equal(t, "EXIT:sel-exit", tcpEcho(outExit, "203.0.113.77:8080", "sel-exit"))
	require.Equal(t, "EXIT:sel-exit-b", tcpEcho(outExit, "198.18.20.2:8080", "sel-exit-b"))

	// 3. Single unconnected UDP PacketConn via peer "b" switches seamlessly across:
	//    - b's own WG IP (main device, direct port)
	//    - b's routed subnet IP (main device)
	//    - c's subnet IP (forced via b's outbound-only peerStack, never hits C!)
	//    - public IP (b's outbound-only peerStack)
	//    - back to b's routed subnet IP (main device)
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	pc, err := outB.ListenPacket(ctx, M.ParseSocksaddr("198.18.20.20:9000"))
	require.NoError(t, err)
	defer pc.Close()
	require.NoError(t, pc.SetDeadline(time.Now().Add(5*time.Second)))

	udpSteps := []struct {
		target string
		msg    string
		want   string
	}{
		{"198.18.20.20:9000", "u1", "B:u1"},
		{netip.AddrPortFrom(bSelfV4.Addr(), bUDPPort).String(), "u1-self", "B:u1-self"},
		{"198.18.20.36:9000", "u2", "B:u2"},
		{"203.0.113.77:9000", "u3", "B:u3"},
		{"198.18.20.20:9000", "u4", "B:u4"},
	}
	rbuf := make([]byte, 2048)
	for _, step := range udpSteps {
		dstAddr := net.UDPAddrFromAddrPort(netip.MustParseAddrPort(step.target))
		_, err = pc.WriteTo([]byte(step.msg), dstAddr)
		require.NoError(t, err)
		n, src, readErr := pc.ReadFrom(rbuf)
		require.NoError(t, readErr, "step=%+v", step)
		require.Equal(t, step.target, src.String())
		require.Equal(t, step.want, string(rbuf[:n]))
	}

	// 3b. Connected UDP via peer "b" across main device (b's subnet) and b's outbound-only peerStack (c's subnet & public IP).
	for _, step := range []struct {
		target string
		msg    string
		want   string
	}{
		{"198.18.20.20:9000", "cu1", "B:cu1"},
		{"198.18.20.36:9000", "cu2", "B:cu2"},
		{"203.0.113.77:9000", "cu3", "B:cu3"},
	} {
		uCtx, uCancel := context.WithTimeout(t.Context(), 5*time.Second)
		uConn, dialErr := outB.DialContext(uCtx, "udp", M.ParseSocksaddr(step.target))
		uCancel()
		require.NoError(t, dialErr, "connected udp step=%+v", step)
		require.NoError(t, uConn.SetDeadline(time.Now().Add(5*time.Second)))
		_, writeErr := io.WriteString(uConn, step.msg)
		require.NoError(t, writeErr)
		n, readErr := uConn.Read(rbuf)
		require.NoError(t, readErr, "connected udp read step=%+v", step)
		require.Equal(t, step.want, string(rbuf[:n]))
		require.NoError(t, uConn.Close())
	}

	// 4. Reverse inbound from server-b (allowed source 198.18.20.2) reaches client's target port,
	//    whereas server-spoof (source IP 198.51.100.99 outside allowed_ips 198.18.20.99/32) is
	//    silently dropped (timeout, never ECONNREFUSED) both BEFORE and AFTER client actively loads
	//    spoof's outbound-only peerStack for outbound traffic.
	serverB, loaded := instance.Outbound().Outbound("server-b")
	require.True(t, loaded)
	revCtx, revCancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer revCancel()
	revConn, err := serverB.DialContext(revCtx, "tcp", M.SocksaddrFrom(clientV4.Addr(), clientTargetPort))
	require.NoError(t, err)
	defer revConn.Close()
	gotRev, err := io.ReadAll(revConn)
	require.NoError(t, err)
	require.Equal(t, "OK", string(gotRev))

	serverSpoof, loaded := instance.Outbound().Outbound("server-spoof")
	require.True(t, loaded)
	assertSilentDrop := func(stage string) {
		sCtx, sCancel := context.WithTimeout(t.Context(), 600*time.Millisecond)
		defer sCancel()
		_, sErr := serverSpoof.DialContext(sCtx, "tcp", M.SocksaddrFrom(clientV4.Addr(), clientTargetPort))
		require.Error(t, sErr, "%s: unmatched source IP must be rejected", stage)
		require.True(t, errors.Is(sErr, context.DeadlineExceeded) || errors.Is(sErr, os.ErrDeadlineExceeded), "%s: expected timeout/deadline exceeded on silent drop, got: %v", stage, sErr)
		require.False(t, errors.Is(sErr, syscall.ECONNREFUSED), "%s: outbound-only peerStack must silently drop, got ECONNREFUSED: %v", stage, sErr)
	}
	assertSilentDrop("before peerStack load")

	outSpoof, err := paramEP.DeriveOutbound(json.RawMessage(`{"peer":"spoof"}`))
	require.NoError(t, err)
	require.Equal(t, "SPOOF-OUT:out-ok", tcpEcho(outSpoof, "203.0.113.77:8080", "out-ok"))
	assertSilentDrop("after peerStack load")

	// 5. Real cross-WireGuard fragmented unknown non-SYN TCP ACK:
	//    - Positive control: server-b (matched allowed_ips -> client main Go stack) emits RST back to server-b.
	//    - Outbound-only peerStack: server-spoof (unmatched source -> client native OutboundOnly Go stack) emits ZERO RST.
	serverBPort, ok := serverB.(tun.Port)
	require.True(t, ok)
	posObs := &rstObserverReturn{targetSrcPort: 41010, targetDstPort: 51010}
	require.NoError(t, serverBPort.AttachReturn(posObs))
	defer func() { _ = serverBPort.DetachReturn(posObs) }()
	posFrags := buildFragmentedIPv4TCPAck(bSelfV4.Addr(), clientV4.Addr(), 51010, 41010, 0x4101)
	require.NoError(t, serverBPort.WritePackets(posFrags))
	require.Eventually(t, func() bool {
		return posObs.rstCount.Load() >= 1
	}, 3*time.Second, 20*time.Millisecond, "positive control: normal main stack must return RST for fragmented unknown TCP ACK")

	serverSpoofPort, ok := serverSpoof.(tun.Port)
	require.True(t, ok)
	spoofObs := &rstObserverReturn{targetSrcPort: 41020, targetDstPort: 51020}
	require.NoError(t, serverSpoofPort.AttachReturn(spoofObs))
	defer func() { _ = serverSpoofPort.DetachReturn(spoofObs) }()
	spoofFrags := buildFragmentedIPv4TCPAck(netip.MustParseAddr("198.51.100.99"), clientV4.Addr(), 51020, 41020, 0x4102)
	require.NoError(t, serverSpoofPort.WritePackets(spoofFrags))
	// Confirm the WireGuard tunnel is still healthy and flushed via a real outbound roundtrip after fragment injection.
	require.Equal(t, "SPOOF-OUT:after-frag", tcpEcho(outSpoof, "203.0.113.77:8080", "after-frag"))
	require.Zero(t, spoofObs.rstCount.Load(), "outbound-only peerStack must emit zero RST for fragmented unknown TCP ACK over real WireGuard")
}
