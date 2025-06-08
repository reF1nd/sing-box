//go:build with_quic

package group

import (
	"context"
	"net"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sagernet/quic-go"
	"github.com/sagernet/sing-box/adapter"
	adapterOutbound "github.com/sagernet/sing-box/adapter/outbound"
	"github.com/sagernet/sing-box/common/urltest"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/log"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"

	"github.com/stretchr/testify/require"
)

type quicFailureTestOutbound struct {
	adapterOutbound.Adapter
	err           atomic.Pointer[error]
	healthChecked chan struct{}
}

func (o *quicFailureTestOutbound) DialContext(_ context.Context, _ string, destination M.Socksaddr) (net.Conn, error) {
	if destination.Fqdn == "healthcheck.example" {
		select {
		case o.healthChecked <- struct{}{}:
		default:
		}
	}
	return nil, *o.err.Load()
}

func (o *quicFailureTestOutbound) ListenPacket(_ context.Context, _ M.Socksaddr) (net.PacketConn, error) {
	return nil, *o.err.Load()
}

func TestLoadBalanceDialQUICFailureTriggersHealthCheck(t *testing.T) {
	var tlsAccessDenied error = &quic.TransportError{
		Remote:    true,
		ErrorCode: 0x100 + 49,
	}
	var gracefulClose error = &quic.TransportError{
		Remote:    true,
		ErrorCode: quic.NoError,
	}

	leaf := &quicFailureTestOutbound{
		Adapter:       adapterOutbound.NewAdapter(C.TypeHTTP, "h3-leaf", []string{N.NetworkTCP, N.NetworkUDP}, nil),
		healthChecked: make(chan struct{}, 4),
	}
	manager := &loadBalanceURLTestOutboundManager{
		outbounds: map[string]adapter.Outbound{leaf.Tag(): leaf},
	}
	history := urltest.NewHistoryStorage()
	lbGroup := &LoadBalanceGroup{
		ctx:       t.Context(),
		tag:       "lb",
		outbound:  manager,
		logger:    log.NewNOPFactory().Logger(),
		outbounds: []adapter.Outbound{leaf},
		link:      "http://healthcheck.example/generate_204",
		interval:  time.Hour,
		history:   history,
	}
	lbGroup.strategyFn = strategyRoundRobin(lbGroup, "")
	balance := &LoadBalance{
		Adapter: adapterOutbound.NewAdapter(C.TypeLoadBalance, "lb", []string{N.NetworkTCP, N.NetworkUDP}, []string{leaf.Tag()}),
		logger:  log.NewNOPFactory().Logger(),
		group:   lbGroup,
	}

	// Graceful QUIC close must not trigger an immediate health check.
	leaf.err.Store(&gracefulClose)
	_, err := balance.DialContext(t.Context(), N.NetworkTCP, M.ParseSocksaddr("target.example:443"))
	require.ErrorIs(t, err, gracefulClose)
	_, err = balance.ListenPacket(t.Context(), M.ParseSocksaddr("target.example:443"))
	require.ErrorIs(t, err, gracefulClose)
	select {
	case <-leaf.healthChecked:
		t.Fatal("graceful QUIC close must not trigger immediate health check")
	case <-time.After(100 * time.Millisecond):
	}

	// Remote TLS access_denied must trigger an immediate health check on DialContext.
	leaf.err.Store(&tlsAccessDenied)
	_, err = balance.DialContext(t.Context(), N.NetworkTCP, M.ParseSocksaddr("target.example:443"))
	require.ErrorIs(t, err, tlsAccessDenied)
	select {
	case <-leaf.healthChecked:
	case <-time.After(2 * time.Second):
		t.Fatal("expected immediate health check after QUIC TLS alert on DialContext")
	}

	// Wait for the in-flight health check lock to release before testing ListenPacket.
	lbGroup.checking.Lock()
	lbGroup.checking.Unlock()

	_, err = balance.ListenPacket(t.Context(), M.ParseSocksaddr("target.example:443"))
	require.ErrorIs(t, err, tlsAccessDenied)
	select {
	case <-leaf.healthChecked:
	case <-time.After(2 * time.Second):
		t.Fatal("expected immediate health check after QUIC TLS alert on ListenPacket")
	}
	lbGroup.checking.Lock()
	lbGroup.checking.Unlock()
}
