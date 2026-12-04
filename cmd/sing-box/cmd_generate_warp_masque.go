package main

import (
	"cmp"
	"context"
	"fmt"
	"net/netip"
	"strings"

	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	E "github.com/sagernet/sing/common/exceptions"

	"github.com/spf13/cobra"
)

const (
	warpConsumerSNI           = "consumer-masque.cloudflareclient.com"
	warpZeroTrustSNI          = "zt-masque.cloudflareclient.com"
	warpDefaultEndpointH2V4   = "162.159.198.2"
	warpDefaultEndpointZTH2V4 = "162.159.197.2"
	warpDefaultPort           = 443
)

var (
	warpMASQUEVersion      int
	warpMASQUEIPv6         bool
	warpMASQUEH2EndpointV6 string
	warpMASQUEName         string
	warpMASQUEJWT          string
	warpMASQUELicense      string
	warpMASQUEAccountFile  string
	warpMASQUEReEnroll     bool
	warpMASQUEDelete       bool
	warpMASQUESNI          string
	warpMASQUETag          string
	warpMASQUEModel        string
	warpMASQUELocale       string
	warpMASQUEAcceptTOS    bool
)

var commandGenerateWARPMASQUE = &cobra.Command{
	Use:   "warp-masque",
	Short: "Register and generate Cloudflare WARP MASQUE endpoint configuration",
	Args:  cobra.NoArgs,
	Run: func(cmd *cobra.Command, args []string) {
		err := runCommandGenerateWARPMASQUE(globalCtx, cmd, warpGenerateDeps{})
		if err != nil {
			log.Fatal(err)
		}
	},
}

func init() {
	commandGenerateWARPMASQUE.Flags().IntVar(&warpMASQUEVersion, "version", 3, "HTTP version (2 or 3)")
	commandGenerateWARPMASQUE.Flags().BoolVarP(&warpMASQUEIPv6, "ipv6", "6", false, "Use IPv6 outer endpoint")
	commandGenerateWARPMASQUE.Flags().StringVar(&warpMASQUEH2EndpointV6, "h2-endpoint-v6", "", "Explicit IPv6 endpoint address for HTTP/2 mode")
	commandGenerateWARPMASQUE.Flags().StringVarP(&warpMASQUEName, "name", "n", "", "Registered device name")
	commandGenerateWARPMASQUE.Flags().StringVar(&warpMASQUEJWT, "jwt", "", "Cloudflare Zero Trust team JWT token")
	commandGenerateWARPMASQUE.Flags().StringVar(&warpMASQUELicense, "license", "", "Cloudflare WARP+ license key")
	commandGenerateWARPMASQUE.Flags().StringVar(&warpMASQUEAccountFile, "account-file", "", "Optional path to persist or reuse WARP account credentials")
	commandGenerateWARPMASQUE.Flags().BoolVar(&warpMASQUEReEnroll, "re-enroll", false, "Rotate device key or switch existing account file to MASQUE")
	commandGenerateWARPMASQUE.Flags().BoolVar(&warpMASQUEDelete, "delete", false, "Delete the cloud device stored in --account-file and remove the local file")
	commandGenerateWARPMASQUE.Flags().StringVar(&warpMASQUESNI, "sni", "", "Override TLS server_name")
	commandGenerateWARPMASQUE.Flags().StringVar(&warpMASQUETag, "tag", "warp", "Generated endpoint tag")
	commandGenerateWARPMASQUE.Flags().StringVarP(&warpMASQUEModel, "model", "m", warpDefaultModel, "Registered device model")
	commandGenerateWARPMASQUE.Flags().StringVarP(&warpMASQUELocale, "locale", "l", warpDefaultLocale, "Registered device locale")
	commandGenerateWARPMASQUE.Flags().BoolVarP(&warpMASQUEAcceptTOS, "accept-tos", "a", false, "Accept Cloudflare Terms of Service without prompting")

	commandGenerate.AddCommand(commandGenerateWARPMASQUE)
}

func runCommandGenerateWARPMASQUE(ctx context.Context, cmd *cobra.Command, deps warpGenerateDeps) error {
	flags := cmd.Flags()
	return generateWARPMASQUE(ctx, warpMASQUEGenerateParams{
		Version:      warpMASQUEVersion,
		H2EndpointV6: warpMASQUEH2EndpointV6,
		SNI:          warpMASQUESNI,
		warpCommonParams: warpCommonParams{
			IPv6:                warpMASQUEIPv6,
			DeviceName:          warpMASQUEName,
			JWT:                 warpMASQUEJWT,
			License:             warpMASQUELicense,
			AccountFile:         warpMASQUEAccountFile,
			ReEnroll:            warpMASQUEReEnroll,
			Delete:              warpMASQUEDelete,
			Tag:                 warpMASQUETag,
			Model:               warpMASQUEModel,
			Locale:              warpMASQUELocale,
			AcceptTOS:           warpMASQUEAcceptTOS,
			AccountFileSet:      flags.Changed("account-file"),
			JWTSet:              flags.Changed("jwt"),
			LicenseSet:          flags.Changed("license"),
			NameSet:             flags.Changed("name"),
			ModelSet:            flags.Changed("model"),
			LocaleSet:           flags.Changed("locale"),
			IPv6Set:             flags.Changed("ipv6"),
			TagSet:              flags.Changed("tag"),
			ExtraOutputFlagsSet: flags.Changed("version") || flags.Changed("h2-endpoint-v6") || flags.Changed("sni"),
		},
	}, deps)
}

type warpMASQUEGenerateParams struct {
	warpCommonParams
	Version      int
	H2EndpointV6 string
	SNI          string
}

type warpMASQUEGenerateDeps = warpGenerateDeps

func generateWARPMASQUE(ctx context.Context, params warpMASQUEGenerateParams, deps warpGenerateDeps) (retErr error) {
	ignoreWARPSIGPIPE()
	if !params.Delete {
		if params.Version != 2 && params.Version != 3 {
			return E.New("unsupported --version ", params.Version, ": only 2 or 3 is supported")
		}
	} else {
		if params.H2EndpointV6 != "" || params.SNI != "" {
			params.ExtraOutputFlagsSet = true
		}
	}

	var explicitH2V6 netip.Addr
	var explicitH2V6Port uint16 = warpDefaultPort
	if !params.Delete && params.H2EndpointV6 != "" {
		addr, port, err := parseWARPEndpointAddr(params.H2EndpointV6, true, warpDefaultPort)
		if err != nil {
			return E.Cause(err, "invalid --h2-endpoint-v6")
		}
		explicitH2V6 = addr
		explicitH2V6Port = port
	}

	_, stdout, stderr, _, _, _ := resolveWARPDeps(deps)

	result, err := runWARPAccountLifecycle(ctx, warpTunnelTypeMASQUE, params.warpCommonParams, deps)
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

	enrollResp := result.Response
	if len(enrollResp.Config.Peers) == 0 {
		return E.New("enroll MASQUE key: response missing peer configuration")
	}
	peer := enrollResp.Config.Peers[0]
	peerPubKey := strings.TrimSpace(peer.PublicKey)
	if err := validateWARPPublicKey(peerPubKey); err != nil {
		return E.Cause(err, "invalid peer public key in enroll response")
	}

	var h3V4Addr, h3V6Addr netip.Addr
	var h3V4Port, h3V6Port uint16
	if strings.TrimSpace(peer.Endpoint.V4) != "" {
		h3V4Addr, h3V4Port, err = parseWARPEndpointAddr(peer.Endpoint.V4, false, warpDefaultPort)
		if err != nil {
			return E.Cause(err, "invalid IPv4 endpoint in enroll response")
		}
	}
	if strings.TrimSpace(peer.Endpoint.V6) != "" {
		h3V6Addr, h3V6Port, err = parseWARPEndpointAddr(peer.Endpoint.V6, true, warpDefaultPort)
		if err != nil {
			return E.Cause(err, "invalid IPv6 endpoint in enroll response")
		}
	}

	addresses, err := parseWARPInterfaceAddresses(enrollResp)
	if err != nil {
		return E.Cause(err, "enroll MASQUE key")
	}

	isZeroTrust := result.Account.ZeroTrust
	var (
		h2V4Server string
		h2V4Port   uint16
		h2V4Source string
	)
	if h3V4Addr.IsValid() && h3V4Addr.As4()[3] != 1 {
		h2V4Server = h3V4Addr.String()
		h2V4Port = h3V4Port
		h2V4Source = "from registration API"
	} else if isZeroTrust {
		h2V4Server = warpDefaultEndpointZTH2V4
		h2V4Port = warpDefaultPort
		h2V4Source = "Zero Trust default"
	} else {
		h2V4Server = warpDefaultEndpointH2V4
		h2V4Port = warpDefaultPort
		h2V4Source = "default"
	}

	var (
		h2V6Addr   netip.Addr
		h2V6Port   uint16
		h2V6Source string
	)
	if explicitH2V6.IsValid() {
		h2V6Addr = explicitH2V6
		h2V6Port = explicitH2V6Port
		h2V6Source = "from --h2-endpoint-v6"
	} else if h3V6Addr.IsValid() && h3V6Addr.As16()[15] != 1 {
		h2V6Addr = h3V6Addr
		h2V6Port = h3V6Port
		h2V6Source = "from registration API"
	}

	var (
		selectedServer string
		selectedPort   uint16
	)
	switch {
	case params.Version == 3 && !params.IPv6:
		if !h3V4Addr.IsValid() {
			return E.New("enroll MASQUE key: response missing IPv4 endpoint")
		}
		selectedServer = h3V4Addr.String()
		selectedPort = h3V4Port
	case params.Version == 3 && params.IPv6:
		if !h3V6Addr.IsValid() {
			return E.New("enroll MASQUE key: response missing IPv6 endpoint")
		}
		selectedServer = h3V6Addr.String()
		selectedPort = h3V6Port
	case params.Version == 2 && !params.IPv6:
		selectedServer = h2V4Server
		selectedPort = h2V4Port
	default:
		if !h2V6Addr.IsValid() {
			return E.New("--version 2 with --ipv6 requires --h2-endpoint-v6 (registration API did not provide an HTTP/2-capable IPv6 endpoint)")
		}
		selectedServer = h2V6Addr.String()
		selectedPort = h2V6Port
	}

	clientOptions := &option.MASQUEClientEndpointOptions{
		ServerOptions: option.ServerOptions{
			Server:     selectedServer,
			ServerPort: selectedPort,
		},
		Version: params.Version,
		Address: addresses,
		Warp: &option.MASQUEWarpOptions{
			Enabled:       true,
			PrivateKey:    result.Account.PrivateKey,
			PeerPublicKey: peerPubKey,
		},
	}

	effectiveSNI := strings.TrimSpace(params.SNI)
	if effectiveSNI == "" && isZeroTrust {
		effectiveSNI = warpZeroTrustSNI
	}
	if effectiveSNI != "" && effectiveSNI != warpConsumerSNI {
		clientOptions.TLS = &option.OutboundTLSOptions{
			Enabled:    true,
			ServerName: effectiveSNI,
		}
	} else if strings.TrimSpace(params.SNI) != "" {
		clientOptions.TLS = &option.OutboundTLSOptions{
			Enabled:    true,
			ServerName: effectiveSNI,
		}
	}

	endpoint := option.Endpoint{
		Type:    C.TypeMASQUEClient,
		Tag:     cmp.Or(params.Tag, "warp"),
		Options: clientOptions,
	}
	if err := writeWARPEndpointJSON(ctx, stdout, endpoint); err != nil {
		return err
	}
	// Endpoint JSON is already written to stdout; do not delete the cloud device after output.
	result.statelessCleanup = nil

	h3V4Desc := "unavailable"
	if h3V4Addr.IsValid() {
		h3V4Desc = netip.AddrPortFrom(h3V4Addr, h3V4Port).String()
	}
	h3V6Desc := "unavailable"
	if h3V6Addr.IsValid() {
		h3V6Desc = netip.AddrPortFrom(h3V6Addr, h3V6Port).String()
	}
	h2V6Desc := "not provided"
	if h2V6Addr.IsValid() {
		h2V6Desc = fmt.Sprintf("%s (%s)", netip.AddrPortFrom(h2V6Addr, h2V6Port).String(), h2V6Source)
	}
	verb := "Registered"
	if result.Reused {
		verb = "Loaded"
	}
	fmt.Fprintf(stderr, "%s WARP MASQUE device: device_id=%s account_type=%s\n", verb, result.Account.DeviceID, formatWARPAccountType(result.Account, enrollResp))
	fmt.Fprintf(stderr, "Alternate endpoints:\n")
	fmt.Fprintf(stderr, "  HTTP/3 IPv4: %s (from registration API)\n", h3V4Desc)
	fmt.Fprintf(stderr, "  HTTP/3 IPv6: %s (from registration API)\n", h3V6Desc)
	fmt.Fprintf(stderr, "  HTTP/2 IPv4: %s:%d (%s)\n", h2V4Server, h2V4Port, h2V4Source)
	fmt.Fprintf(stderr, "  HTTP/2 IPv6: %s\n", h2V6Desc)
	if params.Version == 3 {
		dualExampleHost := warpDefaultEndpointH2V4
		if isZeroTrust {
			dualExampleHost = warpDefaultEndpointZTH2V4
		}
		fmt.Fprintf(stderr, "Tip: set server/server_port to an endpoint supporting both QUIC/UDP and WARP HTTP/2/TCP (e.g. %s:%d) to enable automatic HTTP/3 -> HTTP/2 fallback.\n", dualExampleHost, warpDefaultPort)
	}
	return nil
}
