package main

import (
	"bufio"
	"bytes"
	"cmp"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	stdJSON "encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"os"
	"strconv"
	"strings"
	"time"

	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	E "github.com/sagernet/sing/common/exceptions"
	"github.com/sagernet/sing/common/json"

	"github.com/spf13/cobra"
)

const (
	warpAPIBaseURL             = "https://api.cloudflareclient.com/v0a4471"
	warpAPIUserAgent           = "WARP for Android"
	warpAPIClientVersion       = "a-6.35-4471"
	warpConsumerSNI            = "consumer-masque.cloudflareclient.com"
	warpZeroTrustSNI           = "zt-masque.cloudflareclient.com"
	warpDefaultEndpointH2V4    = "162.159.198.2"
	warpDefaultEndpointZTH2V4  = "162.159.197.2"
	warpDefaultPort            = 443
	warpDefaultModel           = "PC"
	warpDefaultLocale          = "en_US"
	warpMaxAPIResponseBodySize = 1 << 20
)

var (
	warpMASQUEVersion      int
	warpMASQUEIPv6         bool
	warpMASQUEH2EndpointV6 string
	warpMASQUEName         string
	warpMASQUEJWT          string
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
		err := generateWARPMASQUE(globalCtx, warpMASQUEGenerateParams{
			Version:      warpMASQUEVersion,
			IPv6:         warpMASQUEIPv6,
			H2EndpointV6: warpMASQUEH2EndpointV6,
			DeviceName:   warpMASQUEName,
			JWT:          warpMASQUEJWT,
			SNI:          warpMASQUESNI,
			Tag:          warpMASQUETag,
			Model:        warpMASQUEModel,
			Locale:       warpMASQUELocale,
			AcceptTOS:    warpMASQUEAcceptTOS,
		}, warpMASQUEGenerateDeps{})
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
	commandGenerateWARPMASQUE.Flags().StringVar(&warpMASQUESNI, "sni", "", "Override TLS server_name")
	commandGenerateWARPMASQUE.Flags().StringVar(&warpMASQUETag, "tag", "warp", "Generated endpoint tag")
	commandGenerateWARPMASQUE.Flags().StringVarP(&warpMASQUEModel, "model", "m", warpDefaultModel, "Registered device model")
	commandGenerateWARPMASQUE.Flags().StringVarP(&warpMASQUELocale, "locale", "l", warpDefaultLocale, "Registered device locale")
	commandGenerateWARPMASQUE.Flags().BoolVarP(&warpMASQUEAcceptTOS, "accept-tos", "a", false, "Accept Cloudflare Terms of Service without prompting")

	commandGenerate.AddCommand(commandGenerateWARPMASQUE)
}

type warpMASQUEGenerateParams struct {
	Version      int
	IPv6         bool
	H2EndpointV6 string
	DeviceName   string
	JWT          string
	SNI          string
	Tag          string
	Model        string
	Locale       string
	AcceptTOS    bool
}

type warpMASQUEGenerateDeps struct {
	HTTPClient *http.Client
	APIBase    string
	Now        func() time.Time
	Stdin      io.Reader
	Stdout     io.Writer
	Stderr     io.Writer
}

type warpRegistrationRequest struct {
	Key       string `json:"key"`
	InstallID string `json:"install_id"`
	FcmToken  string `json:"fcm_token"`
	Tos       string `json:"tos"`
	Model     string `json:"model"`
	Serial    string `json:"serial_number"`
	OsVersion string `json:"os_version"`
	KeyType   string `json:"key_type"`
	TunType   string `json:"tunnel_type"`
	Locale    string `json:"locale"`
}

type warpDeviceUpdateRequest struct {
	Key     string `json:"key"`
	KeyType string `json:"key_type"`
	TunType string `json:"tunnel_type"`
	Name    string `json:"name,omitempty"`
}

type warpAccountResponse struct {
	ID     string `json:"id"`
	Token  string `json:"token"`
	Config struct {
		Peers []struct {
			PublicKey string `json:"public_key"`
			Endpoint  struct {
				V4 string `json:"v4"`
				V6 string `json:"v6"`
			} `json:"endpoint"`
		} `json:"peers"`
		Interface struct {
			Addresses struct {
				V4 string `json:"v4"`
				V6 string `json:"v6"`
			} `json:"addresses"`
		} `json:"interface"`
	} `json:"config"`
}

type warpAPIErrorResponse struct {
	Errors []struct {
		Code int `json:"code"`
	} `json:"errors"`
}

func generateWARPMASQUE(ctx context.Context, params warpMASQUEGenerateParams, deps warpMASQUEGenerateDeps) error {
	if params.Version != 2 && params.Version != 3 {
		return E.New("unsupported --version ", params.Version, ": only 2 or 3 is supported")
	}
	var explicitH2V6 netip.Addr
	var explicitH2V6Port uint16 = warpDefaultPort
	if params.H2EndpointV6 != "" {
		addr, port, err := parseWARPEndpointAddr(params.H2EndpointV6, true)
		if err != nil {
			return E.Cause(err, "invalid --h2-endpoint-v6")
		}
		explicitH2V6 = addr
		explicitH2V6Port = port
	}

	stdin := deps.Stdin
	if stdin == nil {
		stdin = os.Stdin
	}
	stdout := deps.Stdout
	if stdout == nil {
		stdout = os.Stdout
	}
	stderr := deps.Stderr
	if stderr == nil {
		stderr = os.Stderr
	}
	nowFn := deps.Now
	if nowFn == nil {
		nowFn = time.Now
	}
	apiBase := strings.TrimRight(cmp.Or(deps.APIBase, warpAPIBaseURL), "/")
	httpClient := deps.HTTPClient
	if httpClient == nil {
		httpClient = &http.Client{
			Timeout: 30 * time.Second,
		}
	}

	if !params.AcceptTOS {
		fmt.Fprint(stderr, "You must accept the Cloudflare Terms of Service (https://www.cloudflare.com/application/terms/) to register. Do you agree? [y/N]: ")
		line, err := bufio.NewReader(stdin).ReadString('\n')
		if err != nil && len(line) == 0 {
			return E.New("terms of service not accepted (pass --accept-tos for non-interactive use)")
		}
		answer := strings.ToLower(strings.TrimSpace(line))
		if answer != "y" && answer != "yes" {
			return E.New("terms of service not accepted")
		}
	}

	wgPubKeyBytes := make([]byte, 32)
	if _, err := rand.Read(wgPubKeyBytes); err != nil {
		return E.Cause(err, "generate initial registration key")
	}
	serialBytes := make([]byte, 8)
	if _, err := rand.Read(serialBytes); err != nil {
		return E.Cause(err, "generate device serial")
	}

	regPayload := warpRegistrationRequest{
		Key:       base64.StdEncoding.EncodeToString(wgPubKeyBytes),
		InstallID: "",
		FcmToken:  "",
		Tos:       nowFn().Format("2006-01-02T15:04:05.000-07:00"),
		Model:     cmp.Or(params.Model, warpDefaultModel),
		Serial:    hex.EncodeToString(serialBytes),
		OsVersion: "",
		KeyType:   "curve25519",
		TunType:   "wireguard",
		Locale:    cmp.Or(params.Locale, warpDefaultLocale),
	}
	regResp, err := doWARPAPIRequest(ctx, httpClient, http.MethodPost, apiBase+"/reg", regPayload, params.JWT, "")
	if err != nil {
		return E.Cause(err, "register WARP device")
	}
	if regResp.ID == "" || regResp.Token == "" {
		return E.New("register WARP device: response missing device id or token")
	}

	ecKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return E.Cause(err, "generate ECDSA P-256 key pair")
	}
	privDER, err := x509.MarshalECPrivateKey(ecKey)
	if err != nil {
		return E.Cause(err, "marshal ECDSA private key")
	}
	pubDER, err := x509.MarshalPKIXPublicKey(&ecKey.PublicKey)
	if err != nil {
		return E.Cause(err, "marshal ECDSA public key")
	}

	enrollPayload := warpDeviceUpdateRequest{
		Key:     base64.StdEncoding.EncodeToString(pubDER),
		KeyType: "secp256r1",
		TunType: "masque",
		Name:    params.DeviceName,
	}
	enrollResp, err := doWARPAPIRequest(ctx, httpClient, http.MethodPatch, apiBase+"/reg/"+regResp.ID, enrollPayload, "", regResp.Token)
	if err != nil {
		fmt.Fprintf(stderr, "WARP device registered (device_id=%s), but MASQUE key enrollment failed.\n", regResp.ID)
		return E.Cause(err, "enroll MASQUE key")
	}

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
		h3V4Addr, h3V4Port, err = parseWARPEndpointAddr(peer.Endpoint.V4, false)
		if err != nil {
			return E.Cause(err, "invalid IPv4 endpoint in enroll response")
		}
	}
	if strings.TrimSpace(peer.Endpoint.V6) != "" {
		h3V6Addr, h3V6Port, err = parseWARPEndpointAddr(peer.Endpoint.V6, true)
		if err != nil {
			return E.Cause(err, "invalid IPv6 endpoint in enroll response")
		}
	}

	var addresses []netip.Prefix
	if v4Str := strings.TrimSpace(enrollResp.Config.Interface.Addresses.V4); v4Str != "" {
		v4Addr, parseErr := netip.ParseAddr(v4Str)
		if parseErr != nil || !v4Addr.Is4() {
			return E.New("invalid IPv4 interface address in enroll response: ", v4Str)
		}
		addresses = append(addresses, netip.PrefixFrom(v4Addr, 32))
	}
	if v6Str := strings.TrimSpace(enrollResp.Config.Interface.Addresses.V6); v6Str != "" {
		v6Addr, parseErr := netip.ParseAddr(v6Str)
		if parseErr != nil || !v6Addr.Is6() || v6Addr.Is4In6() {
			return E.New("invalid IPv6 interface address in enroll response: ", v6Str)
		}
		addresses = append(addresses, netip.PrefixFrom(v6Addr, 128))
	}
	if len(addresses) == 0 {
		return E.New("enroll MASQUE key: response missing interface IPv4/IPv6 addresses")
	}

	var (
		h2V4Server string
		h2V4Port   uint16
		h2V4Source string
	)
	if h3V4Addr.IsValid() && h3V4Addr.As4()[3] != 1 {
		h2V4Server = h3V4Addr.String()
		h2V4Port = h3V4Port
		h2V4Source = "from registration API"
	} else if params.JWT != "" {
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
			PrivateKey:    base64.StdEncoding.EncodeToString(privDER),
			PeerPublicKey: peerPubKey,
		},
	}

	effectiveSNI := strings.TrimSpace(params.SNI)
	if effectiveSNI == "" && params.JWT != "" {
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
	if ctx == nil {
		ctx = context.Background()
	}
	encoded, err := json.MarshalContext(ctx, &endpoint)
	if err != nil {
		return E.Cause(err, "marshal endpoint configuration")
	}
	var formatted bytes.Buffer
	if err := stdJSON.Indent(&formatted, encoded, "", "  "); err != nil {
		return E.Cause(err, "format endpoint configuration")
	}
	formatted.WriteByte('\n')

	if _, err := stdout.Write(formatted.Bytes()); err != nil {
		return err
	}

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
	fmt.Fprintf(stderr, "Registered WARP MASQUE device: device_id=%s\n", cmp.Or(enrollResp.ID, regResp.ID))
	fmt.Fprintf(stderr, "Alternate endpoints:\n")
	fmt.Fprintf(stderr, "  HTTP/3 IPv4: %s (from registration API)\n", h3V4Desc)
	fmt.Fprintf(stderr, "  HTTP/3 IPv6: %s (from registration API)\n", h3V6Desc)
	fmt.Fprintf(stderr, "  HTTP/2 IPv4: %s:%d (%s)\n", h2V4Server, h2V4Port, h2V4Source)
	fmt.Fprintf(stderr, "  HTTP/2 IPv6: %s\n", h2V6Desc)
	return nil
}

func doWARPAPIRequest(ctx context.Context, client *http.Client, method string, endpointURL string, payload any, jwt string, bearerToken string) (*warpAccountResponse, error) {
	bodyBytes, err := json.Marshal(payload)
	if err != nil {
		return nil, E.Cause(err, "marshal request")
	}
	reqCtx := ctx
	if client.Timeout > 0 {
		var cancel context.CancelFunc
		reqCtx, cancel = context.WithTimeout(ctx, client.Timeout)
		defer cancel()
	}
	req, err := http.NewRequestWithContext(reqCtx, method, endpointURL, bytes.NewReader(bodyBytes))
	if err != nil {
		return nil, E.Cause(err, "create request")
	}
	req.Header.Set("User-Agent", warpAPIUserAgent)
	req.Header.Set("CF-Client-Version", warpAPIClientVersion)
	req.Header.Set("Content-Type", "application/json; charset=UTF-8")
	if jwt != "" {
		req.Header.Set("CF-Access-Jwt-Assertion", jwt)
	}
	if bearerToken != "" {
		req.Header.Set("Authorization", "Bearer "+bearerToken)
	}

	transport := client.Transport
	if transport == nil {
		transport = http.DefaultTransport
	}
	// Call RoundTrip directly so net/http never follows redirects or parses
	// untrusted Location headers into returned errors.
	resp, err := transport.RoundTrip(req)
	if err != nil {
		return nil, E.Cause(err, "send request")
	}
	defer resp.Body.Close()

	respBody, err := io.ReadAll(io.LimitReader(resp.Body, warpMaxAPIResponseBodySize+1))
	if err != nil {
		return nil, E.Cause(err, "read response")
	}
	if len(respBody) > warpMaxAPIResponseBodySize {
		return nil, E.New("API response exceeded maximum size")
	}
	if resp.StatusCode >= http.StatusMultipleChoices && resp.StatusCode < http.StatusBadRequest {
		return nil, E.New("unexpected HTTP redirect from Cloudflare WARP API (status ", resp.StatusCode, ")")
	}
	if resp.StatusCode != http.StatusOK {
		var apiErr warpAPIErrorResponse
		if json.Unmarshal(respBody, &apiErr) == nil && len(apiErr.Errors) > 0 {
			codes := make([]string, 0, len(apiErr.Errors))
			for _, item := range apiErr.Errors {
				codes = append(codes, strconv.Itoa(item.Code))
			}
			return nil, E.New("API status ", resp.StatusCode, " (error codes: ", strings.Join(codes, ", "), ")")
		}
		return nil, E.New("unexpected API status: ", resp.StatusCode)
	}

	var account warpAccountResponse
	if err := json.Unmarshal(respBody, &account); err != nil {
		return nil, E.Cause(err, "decode response")
	}
	return &account, nil
}

func parseWARPEndpointAddr(raw string, wantIPv6 bool) (netip.Addr, uint16, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return netip.Addr{}, 0, E.New("empty endpoint address")
	}
	var (
		addr netip.Addr
		port uint16 = warpDefaultPort
	)
	if ap, err := netip.ParseAddrPort(trimmed); err == nil {
		addr = ap.Addr()
		if ap.Port() != 0 {
			port = ap.Port()
		}
	} else if a, err := netip.ParseAddr(strings.TrimPrefix(strings.TrimSuffix(trimmed, "]"), "[")); err == nil {
		addr = a
	} else {
		return netip.Addr{}, 0, E.New("invalid IP endpoint: ", raw)
	}
	if addr.Zone() != "" || addr.IsUnspecified() {
		return netip.Addr{}, 0, E.New("invalid IP endpoint: ", raw)
	}
	if wantIPv6 {
		if !addr.Is6() || addr.Is4In6() {
			return netip.Addr{}, 0, E.New("expected IPv6 endpoint, got ", addr)
		}
	} else {
		if !addr.Is4() {
			return netip.Addr{}, 0, E.New("expected IPv4 endpoint, got ", addr)
		}
	}
	return addr, port, nil
}

func validateWARPPublicKey(input string) error {
	if input == "" {
		return E.New("empty public key")
	}
	var der []byte
	if strings.HasPrefix(input, "-----BEGIN ") {
		block, rest := pem.Decode([]byte(input))
		if block == nil || len(bytes.TrimSpace(rest)) > 0 || block.Type != "PUBLIC KEY" {
			return E.New("invalid PEM public key")
		}
		der = block.Bytes
	} else {
		var err error
		der, err = base64.StdEncoding.DecodeString(input)
		if err != nil {
			return E.Cause(err, "decode base64 public key")
		}
	}
	if _, err := x509.ParsePKIXPublicKey(der); err != nil {
		return err
	}
	return nil
}
