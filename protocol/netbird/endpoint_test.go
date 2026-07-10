//go:build with_netbird

package netbird

import (
	"testing"

	"github.com/sagernet/sing-box/adapter"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing-netbird"
	"github.com/sagernet/sing/common/control"
	"github.com/sagernet/sing/common/json"
	M "github.com/sagernet/sing/common/metadata"
	"github.com/sagernet/sing/service"

	"github.com/stretchr/testify/require"
)

type gsoTestNetworkManager struct {
	adapter.NetworkManager
}

func (gsoTestNetworkManager) InterfaceFinder() control.InterfaceFinder {
	return nil
}

func TestNetBirdGSOConfiguration(t *testing.T) {
	for _, testCase := range []struct {
		name   string
		config string
		system bool
		gso    bool
	}{
		{"internal_default", `{}`, false, false},
		{"system_default", `{"system":true}`, true, true},
		{"system_disabled", `{"system":true,"gso":false}`, true, false},
		{"system_enabled", `{"system":true,"gso":true}`, true, true},
		{"internal_explicit", `{"system":false,"gso":true}`, false, true},
	} {
		t.Run(testCase.name, func(t *testing.T) {
			ctx := service.ContextWith[adapter.NetworkManager](t.Context(), gsoTestNetworkManager{})
			var options option.NetBirdEndpointOptions
			require.NoError(t, json.UnmarshalContext(ctx, []byte(testCase.config), &options))
			encoded, err := json.Marshal(options)
			require.NoError(t, err)
			var input, output map[string]json.RawMessage
			require.NoError(t, json.Unmarshal([]byte(testCase.config), &input))
			require.NoError(t, json.Unmarshal(encoded, &output))
			require.Equal(t, input["gso"], output["gso"], "preserve omitted and explicit false values")
			deviceOptions := newDeviceOptions(ctx, log.NewNOPFactory().Logger(), nil, nil, gsoTestNetworkManager{}, options, 1280)
			require.Equal(t, testCase.system, deviceOptions.System, "GSO must not enable a system interface")
			require.Equal(t, testCase.gso, deviceOptions.GSO)
		})
	}
}

type fakePreferredDomainSnapshot struct {
	preferred string
	routed    string
}

func (f fakePreferredDomainSnapshot) PreferredDomain(name string, _ bool) bool {
	return name == f.preferred
}

func (f fakePreferredDomainSnapshot) RoutesDomain(name string) bool {
	return adapter.NormalizeDomainForMatch(name) == f.routed
}

func TestNetBirdPreferredDomainStrategyAndNilGuard(t *testing.T) {
	// Real netbird client must not panic when metadata is nil.
	ep := &Endpoint{client: netbird.NewClient(netbird.Options{Hostname: "test", AppName: "sing-box", AppVersion: "test"})}
	require.False(t, ep.PreferredDomain(nil, "example.com"))
	require.False(t, ep.PreferredDomainWithStrategy(nil, "example.com", C.DomainMatchStrategySniffHostOnly))

	snap := fakePreferredDomainSnapshot{
		preferred: "peer.netbird.cloud",
		routed:    "corp.example.com",
	}
	meta := &adapter.InboundContext{
		SniffHost:   "Other.Example.COM.",
		Destination: M.ParseSocksaddrHostPort("Corp.Example.COM.", 443),
	}
	// Default strategy preserves upstream dynamic domain routing on unresolved Destination.Fqdn.
	require.True(t, matchNetBirdPreferredDomain(snap, meta, "other.example.com", C.DomainMatchStrategyAsIS))
	// Strict sniff_host_only must NOT allow raw Destination.Fqdn to bypass mismatched SniffHost.
	require.False(t, matchNetBirdPreferredDomain(snap, meta, "other.example.com", C.DomainMatchStrategySniffHostOnly))
	// Strict sniff_host_only still matches when SniffHost equals the unresolved dynamic-route domain.
	sameMeta := &adapter.InboundContext{
		SniffHost:   "CORP.Example.COM.",
		Destination: M.ParseSocksaddrHostPort("corp.example.com.", 443),
	}
	require.True(t, matchNetBirdPreferredDomain(snap, sameMeta, "corp.example.com", C.DomainMatchStrategySniffHostOnly))
	// Direct DNS preferred match always works under any strategy, even with nil metadata.
	require.True(t, matchNetBirdPreferredDomain(snap, nil, "peer.netbird.cloud", C.DomainMatchStrategySniffHostOnly))
}
