package device

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"testing"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/log"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"github.com/sagernet/sing/service"

	"github.com/stretchr/testify/require"
)

type peerTestBaseOutbound struct {
	adapter.Outbound
}

func (peerTestBaseOutbound) Type() string { return "wireguard" }
func (peerTestBaseOutbound) Tag() string  { return "wg" }

type peerTestDNSRouter struct {
	adapter.DNSRouter
	lastDomain  string
	lastOptions adapter.DNSQueryOptions
	addresses   []netip.Addr
}

func (r *peerTestDNSRouter) Lookup(_ context.Context, domain string, options adapter.DNSQueryOptions) ([]netip.Addr, error) {
	r.lastDomain = domain
	r.lastOptions = options
	return r.addresses, nil
}

type peerTestDialer struct {
	lastDialDest   M.Socksaddr
	lastListenDest M.Socksaddr
}

func (d *peerTestDialer) DialContext(_ context.Context, _ string, destination M.Socksaddr) (net.Conn, error) {
	d.lastDialDest = destination
	return nil, errors.New("stop-after-resolve")
}

func (d *peerTestDialer) ListenPacket(_ context.Context, destination M.Socksaddr) (net.PacketConn, error) {
	d.lastListenDest = destination
	return nil, errors.New("stop-after-resolve")
}

func TestPeerOutboundUsesInnerDNSQueryOptions(t *testing.T) {
	dnsRouter := &peerTestDNSRouter{addresses: []netip.Addr{netip.MustParseAddr("198.51.100.7")}}
	dialer := &peerTestDialer{}
	ctx := service.ContextWith[log.Factory](t.Context(), log.NewNOPFactory())
	ctx = service.ContextWith[adapter.DNSRouter](ctx, dnsRouter)

	expected := adapter.DNSQueryOptions{DisableCache: true}
	out := NewPeerOutbound(ctx, peerTestBaseOutbound{}, "wg[peer=second]", expected, func(context.Context) (N.Dialer, error) {
		return dialer, nil
	})

	_, err := out.DialContext(ctx, N.NetworkTCP, M.ParseSocksaddrHostPort("inner.invalid", 443))
	require.ErrorContains(t, err, "stop-after-resolve")
	require.Equal(t, "inner.invalid", dnsRouter.lastDomain)
	require.Equal(t, expected, dnsRouter.lastOptions)
	require.Equal(t, M.ParseSocksaddrHostPort("198.51.100.7", 443), dialer.lastDialDest)

	dnsRouter.lastDomain = ""
	dnsRouter.lastOptions = adapter.DNSQueryOptions{}
	_, err = out.ListenPacket(ctx, M.ParseSocksaddrHostPort("udp.invalid", 53))
	require.ErrorContains(t, err, "stop-after-resolve")
	require.Equal(t, "udp.invalid", dnsRouter.lastDomain)
	require.Equal(t, expected, dnsRouter.lastOptions)
	require.Equal(t, M.ParseSocksaddrHostPort("198.51.100.7", 53), dialer.lastListenDest)
}
