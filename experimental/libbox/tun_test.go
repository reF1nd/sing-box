package libbox

import (
	"net/netip"
	"slices"
	"testing"

	"github.com/sagernet/sing-box/option"
	tun "github.com/sagernet/sing-tun"
)

func TestAndroidVPNRouteBypassPreservesRouteAddress(t *testing.T) {
	prefixes := func(values ...string) []netip.Prefix {
		var result []netip.Prefix
		for _, value := range values {
			result = append(result, netip.MustParsePrefix(value))
		}
		return result
	}
	for _, test := range []struct {
		name    string
		include []netip.Prefix
		exclude []netip.Prefix
	}{
		{"implicit default", nil, nil},
		{"explicit defaults", prefixes("0.0.0.0/0", "::/0"), nil},
		{"partial routes", prefixes("192.0.2.0/24", "2001:db8::/32"), nil},
		{"overlapping exclusions", prefixes("0.0.0.0/0", "10.0.0.0/8", "::/0"), prefixes("0.0.0.0/1", "::/0")},
	} {
		t.Run(test.name, func(t *testing.T) {
			options := &tun.Options{
				AutoRoute:    true,
				Inet4Address: prefixes("172.19.0.1/30"),
				Inet6Address: prefixes("fdfe:dcba:9876::1/126"),
			}
			for _, prefix := range test.include {
				if prefix.Addr().Is4() {
					options.Inet4RouteAddress = append(options.Inet4RouteAddress, prefix)
				} else {
					options.Inet6RouteAddress = append(options.Inet6RouteAddress, prefix)
				}
			}
			for _, prefix := range test.exclude {
				if prefix.Addr().Is4() {
					options.Inet4RouteExcludeAddress = append(options.Inet4RouteExcludeAddress, prefix)
				} else {
					options.Inet6RouteExcludeAddress = append(options.Inet6RouteExcludeAddress, prefix)
				}
			}
			routeRanges, err := options.BuildAutoRouteRanges(true)
			if err != nil {
				t.Fatal(err)
			}
			read := func(values []RoutePrefix) []netip.Prefix {
				var result []netip.Prefix
				for _, value := range values {
					addr := netip.MustParseAddr(value.Address)
					result = append(result, netip.PrefixFrom(addr, int(value.Prefix)))
				}
				return result
			}
			for _, bypass := range []bool{false, true} {
				platform, err := newTunOptions(options, option.TunPlatformOptions{}, bypass)
				if err != nil {
					t.Fatal(err)
				}
				if platform.AndroidVPNRouteBypass != bypass {
					t.Fatal("lost platform route bypass flag")
				}
				for _, pair := range []struct {
					got  []netip.Prefix
					want []netip.Prefix
				}{
					{read(platform.Inet4RouteAddress), options.Inet4RouteAddress},
					{read(platform.Inet6RouteAddress), options.Inet6RouteAddress},
					{read(platform.Inet4RouteExcludeAddress), options.Inet4RouteExcludeAddress},
					{read(platform.Inet6RouteExcludeAddress), options.Inet6RouteExcludeAddress},
					{append(read(platform.Inet4RouteRange), read(platform.Inet6RouteRange)...), routeRanges},
				} {
					if !slices.Equal(pair.got, pair.want) {
						t.Fatalf("bypass=%v: routes %v, want %v", bypass, pair.got, pair.want)
					}
				}
			}
		})
	}
}
