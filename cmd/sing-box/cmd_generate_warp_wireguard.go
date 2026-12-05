package main

import (
	"cmp"
	"context"
	"encoding/base64"
	"fmt"
	"net/netip"
	"strings"

	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	E "github.com/sagernet/sing/common/exceptions"

	"github.com/spf13/cobra"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

const (
	warpWireGuardDefaultPort = 2408
	warpWireGuardDefaultMTU  = 1280
)

var (
	warpWGIPv6        bool
	warpWGName        string
	warpWGJWT         string
	warpWGLicense     string
	warpWGAccountFile string
	warpWGReEnroll    bool
	warpWGDelete      bool
	warpWGTag         string
	warpWGModel       string
	warpWGLocale      string
	warpWGAcceptTOS   bool
)

var commandGenerateWARPWireGuard = &cobra.Command{
	Use:   "warp-wireguard",
	Short: "Register and generate Cloudflare WARP WireGuard endpoint configuration",
	Args:  cobra.NoArgs,
	Run: func(cmd *cobra.Command, args []string) {
		err := runCommandGenerateWARPWireGuard(globalCtx, cmd, warpGenerateDeps{})
		if err != nil {
			log.Fatal(err)
		}
	},
}

func init() {
	commandGenerateWARPWireGuard.Flags().BoolVarP(&warpWGIPv6, "ipv6", "6", false, "Use IPv6 outer endpoint")
	commandGenerateWARPWireGuard.Flags().StringVarP(&warpWGName, "name", "n", "", "Registered device name")
	commandGenerateWARPWireGuard.Flags().StringVar(&warpWGJWT, "jwt", "", "Cloudflare Zero Trust team JWT token")
	commandGenerateWARPWireGuard.Flags().StringVar(&warpWGLicense, "license", "", "Cloudflare WARP+ license key")
	commandGenerateWARPWireGuard.Flags().StringVar(&warpWGAccountFile, "account-file", "", "Optional path to persist or reuse WARP account credentials")
	commandGenerateWARPWireGuard.Flags().BoolVar(&warpWGReEnroll, "re-enroll", false, "Rotate device key or switch existing account file to WireGuard")
	commandGenerateWARPWireGuard.Flags().BoolVar(&warpWGDelete, "delete", false, "Delete the cloud device stored in --account-file and remove the local file")
	commandGenerateWARPWireGuard.Flags().StringVar(&warpWGTag, "tag", "warp", "Generated endpoint tag")
	commandGenerateWARPWireGuard.Flags().StringVarP(&warpWGModel, "model", "m", warpDefaultModel, "Registered device model")
	commandGenerateWARPWireGuard.Flags().StringVarP(&warpWGLocale, "locale", "l", warpDefaultLocale, "Registered device locale")
	commandGenerateWARPWireGuard.Flags().BoolVarP(&warpWGAcceptTOS, "accept-tos", "a", false, "Accept Cloudflare Terms of Service without prompting")

	commandGenerate.AddCommand(commandGenerateWARPWireGuard)
}

func runCommandGenerateWARPWireGuard(ctx context.Context, cmd *cobra.Command, deps warpGenerateDeps) error {
	flags := cmd.Flags()
	return generateWARPWireGuard(ctx, warpWireGuardGenerateParams{
		warpCommonParams: warpCommonParams{
			IPv6:           warpWGIPv6,
			DeviceName:     warpWGName,
			JWT:            warpWGJWT,
			License:        warpWGLicense,
			AccountFile:    warpWGAccountFile,
			ReEnroll:       warpWGReEnroll,
			Delete:         warpWGDelete,
			Tag:            warpWGTag,
			Model:          warpWGModel,
			Locale:         warpWGLocale,
			AcceptTOS:      warpWGAcceptTOS,
			AccountFileSet: flags.Changed("account-file"),
			JWTSet:         flags.Changed("jwt"),
			LicenseSet:     flags.Changed("license"),
			NameSet:        flags.Changed("name"),
			ModelSet:       flags.Changed("model"),
			LocaleSet:      flags.Changed("locale"),
			IPv6Set:        flags.Changed("ipv6"),
			TagSet:         flags.Changed("tag"),
		},
	}, deps)
}

type warpWireGuardGenerateParams struct {
	warpCommonParams
}

func generateWARPWireGuard(ctx context.Context, params warpWireGuardGenerateParams, deps warpGenerateDeps) (retErr error) {
	ignoreWARPSIGPIPE()
	_, stdout, stderr, _, _, _ := resolveWARPDeps(deps)

	result, err := runWARPAccountLifecycle(ctx, warpTunnelTypeWireGuard, params.warpCommonParams, deps)
	if err != nil {
		return err
	}
	if result.Deleted {
		return nil
	}
	defer func() {
		if retErr != nil {
			result.CleanupOnError()
		}
	}()

	clientPrivKey, err := wgtypes.ParseKey(result.Account.PrivateKey)
	if err != nil || clientPrivKey == (wgtypes.Key{}) {
		return E.New("invalid WireGuard client private key")
	}

	resp := result.Response
	if len(resp.Config.Peers) == 0 {
		return E.New("register WARP WireGuard device: response missing peer configuration")
	}
	peer := resp.Config.Peers[0]
	peerPubKey, err := wgtypes.ParseKey(strings.TrimSpace(peer.PublicKey))
	if err != nil || peerPubKey == (wgtypes.Key{}) {
		return E.New("invalid peer public key in WARP WireGuard response")
	}

	var reserved []uint8
	if rawClientID := strings.TrimSpace(resp.Config.ClientID); rawClientID != "" {
		decoded, err := base64.StdEncoding.DecodeString(rawClientID)
		if err != nil || len(decoded) != 3 {
			return E.New("invalid client_id in WARP WireGuard response")
		}
		reserved = decoded
	}

	var (
		epV4Addr, epV6Addr netip.Addr
		epV4Port, epV6Port uint16
		epHost             string
		epHostPort         uint16
	)
	if strings.TrimSpace(peer.Endpoint.V4) != "" {
		epV4Addr, epV4Port, err = parseWARPEndpointAddr(peer.Endpoint.V4, false, warpWireGuardDefaultPort)
		if err != nil {
			return E.Cause(err, "invalid IPv4 endpoint in WARP WireGuard response")
		}
	}
	if strings.TrimSpace(peer.Endpoint.V6) != "" {
		epV6Addr, epV6Port, err = parseWARPEndpointAddr(peer.Endpoint.V6, true, warpWireGuardDefaultPort)
		if err != nil {
			return E.Cause(err, "invalid IPv6 endpoint in WARP WireGuard response")
		}
	}
	if strings.TrimSpace(peer.Endpoint.Host) != "" {
		epHost, epHostPort, err = parseWARPEndpointHost(peer.Endpoint.Host, warpWireGuardDefaultPort)
		if err != nil {
			return E.Cause(err, "invalid host endpoint in WARP WireGuard response")
		}
	}

	addresses, err := parseWARPInterfaceAddresses(resp)
	if err != nil {
		return E.Cause(err, "WARP WireGuard configuration")
	}

	var (
		selectedServer string
		selectedPort   uint16
	)
	if params.IPv6 {
		if !epV6Addr.IsValid() {
			return E.New("WARP WireGuard response missing IPv6 endpoint")
		}
		selectedServer = epV6Addr.String()
		selectedPort = epV6Port
	} else {
		if !epV4Addr.IsValid() {
			return E.New("WARP WireGuard response missing IPv4 endpoint")
		}
		selectedServer = epV4Addr.String()
		selectedPort = epV4Port
	}

	wgOptions := &option.WireGuardEndpointOptions{
		MTU:        warpWireGuardDefaultMTU,
		Address:    addresses,
		PrivateKey: clientPrivKey.String(),
		Peers: []option.WireGuardPeer{
			{
				Address:   selectedServer,
				Port:      selectedPort,
				PublicKey: peerPubKey.String(),
				AllowedIPs: option.LegacyListable[netip.Prefix]{
					netip.MustParsePrefix("0.0.0.0/0"),
					netip.MustParsePrefix("::/0"),
				},
				Reserved: reserved,
			},
		},
	}

	endpoint := option.Endpoint{
		Type:    C.TypeWireGuard,
		Tag:     cmp.Or(params.Tag, "warp"),
		Options: wgOptions,
	}
	if err := writeWARPEndpointJSON(ctx, stdout, endpoint); err != nil {
		return err
	}
	result.statelessCleanup = nil

	v4Desc := "unavailable"
	if epV4Addr.IsValid() {
		v4Desc = netip.AddrPortFrom(epV4Addr, epV4Port).String()
	}
	v6Desc := "unavailable"
	if epV6Addr.IsValid() {
		v6Desc = netip.AddrPortFrom(epV6Addr, epV6Port).String()
	}
	hostDesc := "unavailable"
	if epHost != "" {
		hostDesc = fmt.Sprintf("%s:%d", epHost, epHostPort)
	}
	verb := "Registered"
	if result.Reused {
		verb = "Loaded"
	}
	fmt.Fprintf(stderr, "%s WARP WireGuard device: device_id=%s account_type=%s\n", verb, result.Account.DeviceID, formatWARPAccountType(result.Account, resp))
	fmt.Fprintf(stderr, "Alternate endpoints:\n")
	fmt.Fprintf(stderr, "  IPv4: %s\n", v4Desc)
	fmt.Fprintf(stderr, "  IPv6: %s\n", v6Desc)
	fmt.Fprintf(stderr, "  Host: %s\n", hostDesc)
	return nil
}
