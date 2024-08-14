package tun

import (
	"context"
	"net"
	"net/netip"
	"testing"

	"github.com/sagernet/sing-box/adapter"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing/common/logger"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"

	"github.com/stretchr/testify/require"
)

type autoRedirectTestRouter struct {
	adapter.Router
	metadata adapter.InboundContext
}

func (r *autoRedirectTestRouter) RouteConnectionEx(ctx context.Context, conn net.Conn, metadata adapter.InboundContext, onClose N.CloseHandlerFunc) {
	r.metadata = metadata
}

func TestAutoRedirectInboundType(t *testing.T) {
	router := &autoRedirectTestRouter{}

	// Explicit dns_address or disabled hijack leaves dnsHijackAddress empty so
	// redirected TCP traffic flows through route rules as TypeRedirect.
	explicitHandler := (*autoRedirectHandler)(&Inbound{
		tag:    "tun-explicit",
		router: router,
		logger: logger.NOP(),
	})
	for _, testCase := range []struct {
		source      string
		destination string
		inboundType string
		protocol    string
	}{
		{"[fe80::1]:10000", "[fdfe:dcba:9876::2]:53", C.TypeRedirect, ""},
		{"172.18.0.1:10000", "192.0.2.1:443", C.TypeRedirect, ""},
	} {
		explicitHandler.NewConnectionEx(context.Background(), nil, M.ParseSocksaddr(testCase.source), M.ParseSocksaddr(testCase.destination), nil)
		require.Equal(t, testCase.destination, router.metadata.Destination.String(), testCase.destination)
		require.Equal(t, testCase.inboundType, router.metadata.InboundType, testCase.destination)
		require.Equal(t, testCase.protocol, router.metadata.Protocol, testCase.destination)
	}

	// Implicit dns_address populates dnsHijackAddress from TUN prefixes;
	// destinations rewritten by RedirectServer to those addresses get
	// TypeTun/ProtocolDNS while other TCP connections stay TypeRedirect.
	hijackHandler := (*autoRedirectHandler)(&Inbound{
		tag:              "tun-implicit-hijack",
		router:           router,
		logger:           logger.NOP(),
		dnsHijackAddress: []netip.Addr{netip.MustParseAddr("172.18.0.2"), netip.MustParseAddr("fdfe:dcba:9876::2")},
	})
	for _, testCase := range []struct {
		source      string
		destination string
		inboundType string
		protocol    string
	}{
		{"172.18.0.1:10000", "172.18.0.2:53", C.TypeTun, C.ProtocolDNS},
		{"[fe80::1]:10000", "[fdfe:dcba:9876::2]:53", C.TypeTun, C.ProtocolDNS},
		{"172.18.0.1:10000", "8.8.8.8:53", C.TypeRedirect, ""},
		{"172.18.0.1:10000", "8.8.8.8:443", C.TypeRedirect, ""},
	} {
		hijackHandler.NewConnectionEx(context.Background(), nil, M.ParseSocksaddr(testCase.source), M.ParseSocksaddr(testCase.destination), nil)
		require.Equal(t, testCase.destination, router.metadata.Destination.String(), testCase.destination)
		require.Equal(t, testCase.inboundType, router.metadata.InboundType, testCase.destination)
		require.Equal(t, testCase.protocol, router.metadata.Protocol, testCase.destination)
	}
}
