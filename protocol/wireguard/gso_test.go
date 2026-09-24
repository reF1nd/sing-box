package wireguard

import (
	"encoding/base64"
	"net/netip"
	"testing"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	N "github.com/sagernet/sing/common/network"
	"github.com/sagernet/sing/service"
)

func TestUDPGSOPerEndpoint(t *testing.T) {
	ctx := service.ContextWith[adapter.NetworkManager](t.Context(), &recoveryTestNetworkManager{})
	for _, enabled := range []*bool{nil, new(true), new(false)} {
		raw, err := NewEndpoint(ctx, nil, log.NewNOPFactory().Logger(), "wg", option.WireGuardEndpointOptions{
			PrivateKey: base64.StdEncoding.EncodeToString(make([]byte, 32)),
			Address:    []netip.Prefix{netip.MustParsePrefix("172.16.0.2/32")},
			DialerOptions: option.DialerOptions{
				AbstractDialerOptions: option.AbstractDialerOptions{
					UDPGSO: enabled,
				},
			},
		})
		if err != nil {
			t.Fatal(err)
		}
		ep := raw.(*Endpoint)
		want := enabled != nil && !*enabled
		if N.IsGSODisabled(ep.udpDialer) != want {
			t.Fatalf("udp_gso=%v: udpDialer DisableGSO=%v, want %v", enabled, N.IsGSODisabled(ep.udpDialer), want)
		}
		if N.IsGSODisabled(ep.outboundDialer) != want {
			t.Fatalf("udp_gso=%v: outboundDialer DisableGSO=%v, want %v", enabled, N.IsGSODisabled(ep.outboundDialer), want)
		}
	}
}
