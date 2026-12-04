package parser

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/x509"
	"encoding/base64"
	"math"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"time"

	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing-vmess"
	"github.com/sagernet/sing/common"
	"github.com/sagernet/sing/common/byteformats"
	E "github.com/sagernet/sing/common/exceptions"
	F "github.com/sagernet/sing/common/format"
	"github.com/sagernet/sing/common/json/badoption"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"

	"golang.org/x/net/http/httpguts"
	"gopkg.in/yaml.v3"
)

type ClashConfig struct {
	Proxies []ClashProxy `yaml:"proxies"`
}

type _ClashProxy struct {
	Name    string `yaml:"name"`
	Type    string `yaml:"type"`
	Options Proxy  `yaml:"-"`

	SingType string `yaml:"-"`
}
type ClashProxy _ClashProxy

type Proxy interface {
	Build() any
}

func (c *ClashProxy) UnmarshalYAML(value *yaml.Node) error {
	if isClashMASQUEProxyNode(value) {
		resolved, err := resolveClashYAMLMapping(value, nil)
		if err != nil {
			c.SingType = ""
			c.Options = nil
			return nil
		}
		normalized, err := normalizeClashMASQUENode(resolved)
		if err != nil || !hasValidClashMASQUEName(normalized) {
			c.SingType = ""
			c.Options = nil
			return nil
		}
		if err := normalized.Decode((*_ClashProxy)(c)); err != nil {
			c.SingType = ""
			c.Options = nil
			return nil
		}
		c.SingType = C.TypeMASQUEClient
		options := &ClashMASQUEOption{}
		if err := normalized.Decode(options); err != nil {
			c.SingType = ""
			c.Options = nil
			return nil
		}
		c.Options = options
		return nil
	}
	err := value.Decode((*_ClashProxy)(c))
	if err != nil {
		return err
	}
	c.SingType = ""
	c.Options = nil
	var options Proxy
	switch c.Type {
	case "ss":
		if stlsOpt, matched, valid := parseClashShadowTLSProxy(value, c.Type); matched {
			if valid {
				c.SingType = C.TypeShadowsocks
				c.Options = stlsOpt
			}
			return nil
		}
		c.SingType = C.TypeShadowsocks
		options = &ShadowSocksOption{}
	case "tuic":
		c.SingType = C.TypeTUIC
		options = &TuicOption{}
	case "vmess":
		c.SingType = C.TypeVMess
		options = &VmessOption{}
	case "vless":
		c.SingType = ""
		c.Options = nil
		var decoded struct {
			VlessOption `yaml:",inline"`
			Encryption  yaml.Node `yaml:"encryption"`
		}
		err = value.Decode(&decoded)
		if err != nil {
			return err
		}
		if !isSupportedClashVLESSEncryption(&decoded.Encryption) {
			return nil
		}
		c.SingType = C.TypeVLESS
		c.Options = &decoded.VlessOption
		return nil
	case "socks5":
		c.SingType = C.TypeSOCKS
		options = &Socks5Option{}
	case "http":
		c.SingType = C.TypeHTTP
		options = &HttpOption{}
	case "trojan":
		c.SingType = C.TypeTrojan
		options = &TrojanOption{}
	case "hysteria":
		c.SingType = C.TypeHysteria
		options = &HysteriaOption{}
	case "hysteria2":
		c.SingType = C.TypeHysteria2
		options = &Hysteria2Option{}
	case "ssh":
		c.SingType = C.TypeSSH
		options = &SSHOption{}
	case "snell":
		if stlsOpt, matched, valid := parseClashShadowTLSProxy(value, c.Type); matched {
			if valid {
				c.SingType = C.TypeSnell
				c.Options = stlsOpt
			}
			return nil
		}
		c.SingType = C.TypeSnell
		options = &SnellOption{}
	case "anytls":
		c.SingType = C.TypeAnyTLS
		options = &AnyTLSOption{}
	case "wireguard":
		c.SingType = C.TypeWireGuard
		options = &ClashWireGuardOption{}
	case "tailscale":
		c.SingType = C.TypeTailscale
		options = &ClashTailscaleOption{}
	default:
		return nil
	}
	err = value.Decode(options)
	if err != nil {
		return err
	}
	c.Options = options
	return nil
}

func isSupportedClashVLESSEncryption(node *yaml.Node) bool {
	for range 16 {
		if node == nil || node.Kind != yaml.AliasNode {
			break
		}
		node = node.Alias
	}
	if node == nil || node.Kind == 0 {
		return true
	}
	if node.Kind != yaml.ScalarNode {
		return false
	}
	switch node.ShortTag() {
	case "!!null":
		return true
	case "!!str":
		return isSupportedVLESSEncryption(node.Value)
	default:
		return false
	}
}

func (c *ClashProxy) Build() option.Outbound {
	outbound := option.Outbound{
		Tag:  c.Name,
		Type: c.SingType,
	}
	if c.Options != nil {
		outbound.Options = c.Options.Build()
	}
	return outbound
}

func (c *ClashProxy) BuildEndpoint() option.Endpoint {
	endpoint := option.Endpoint{
		Tag:  c.Name,
		Type: c.SingType,
	}
	if c.Options != nil {
		endpoint.Options = c.Options.Build()
	}
	return endpoint
}

func ParseClashSubscription(ctx context.Context, content string) ([]option.Outbound, []option.Endpoint, error) {
	parsed, err := parseClashSubscription(ctx, content)
	if err != nil {
		return nil, nil, err
	}
	return parsed.outbounds, parsed.endpoints, nil
}

func parseClashSubscription(ctx context.Context, content string) (parsedSubscription, error) {
	var config ClashConfig
	err := yaml.Unmarshal([]byte(content), &config)
	if err != nil {
		return parsedSubscription{}, E.Cause(err, "parse clash config")
	}
	rejectCertPaths := rejectSubscriptionCertPaths(ctx)
	usedTags := make(map[string]bool, len(config.Proxies))
	for _, proxy := range config.Proxies {
		if proxy.SingType != "" && proxy.Name != "" {
			usedTags[proxy.Name] = true
		}
	}
	var (
		outbounds               []option.Outbound
		shadowTLSOutbounds      []option.Outbound
		endpoints               []option.Endpoint
		generatedShadowTLSUsers map[int]bool
	)
	for _, proxy := range config.Proxies {
		switch proxy.SingType {
		case "":
			continue
		case C.TypeWireGuard:
			if wgOpt, ok := proxy.Options.(*ClashWireGuardOption); ok && wgOpt.AmneziaWGOption != nil {
				continue
			}
			endpoints = append(endpoints, proxy.BuildEndpoint())
		case C.TypeTailscale:
			endpoints = append(endpoints, proxy.BuildEndpoint())
		case C.TypeMASQUEClient:
			endpoint := proxy.BuildEndpoint()
			if endpoint.Options == nil {
				continue
			}
			endpoints = append(endpoints, endpoint)
		default:
			if expander, ok := proxy.Options.(clashShadowTLSExpander); ok {
				if rejectCertPaths && expander.hasSubscriptionCertFilePath() {
					continue
				}
				helperTag := allocateClashShadowTLSTag(proxy.Name, usedTags)
				primary, shadowTLS := expander.buildWithShadowTLS(proxy.Name, helperTag)
				if generatedShadowTLSUsers == nil {
					generatedShadowTLSUsers = make(map[int]bool)
				}
				generatedShadowTLSUsers[len(outbounds)] = true
				outbounds = append(outbounds, primary)
				shadowTLSOutbounds = append(shadowTLSOutbounds, shadowTLS)
				continue
			}
			outbounds = append(outbounds, proxy.Build())
		}
	}
	if len(shadowTLSOutbounds) > 0 {
		outbounds = append(outbounds, shadowTLSOutbounds...)
	}
	return parsedSubscription{
		outbounds:               outbounds,
		endpoints:               endpoints,
		generatedShadowTLSUsers: generatedShadowTLSUsers,
	}, nil
}

type ShadowSocksOption struct {
	DialerOptions     `yaml:",inline"`
	ServerOptions     `yaml:",inline"`
	Password          string         `yaml:"password"`
	Cipher            string         `yaml:"cipher"`
	UDP               bool           `yaml:"udp,omitempty"`
	Plugin            string         `yaml:"plugin,omitempty"`
	PluginOpts        map[string]any `yaml:"plugin-opts,omitempty"`
	UDPOverTCP        bool           `yaml:"udp-over-tcp,omitempty"`
	UDPOverTCPVersion int            `yaml:"udp-over-tcp-version,omitempty"`
	ClientFingerprint string         `yaml:"client-fingerprint,omitempty"`
	MuxOpts           *MuxOptions    `yaml:"smux,omitempty"`
}

func (s *ShadowSocksOption) Build() any {
	return &option.ShadowsocksOutboundOptions{
		DialerOptions: s.DialerOptions.Build(),
		ServerOptions: s.ServerOptions.Build(),
		Password:      s.Password,
		Method:        clashShadowsocksCipher(s.Cipher),
		Plugin:        clashPluginName(s.Plugin),
		PluginOptions: clashPluginOptions(s.Plugin, s.PluginOpts),
		Network:       clashNetworks(s.UDP),
		UDPOverTCP: &option.UDPOverTCPOptions{
			Enabled: s.UDPOverTCP,
			Version: uint8(s.UDPOverTCPVersion),
		},
		Multiplex: s.MuxOpts.Build(),
	}
}

type TuicOption struct {
	DialerOptions        `yaml:",inline"`
	ServerOptions        `yaml:",inline"`
	TLSOptions           `yaml:",inline"`
	UUID                 string           `yaml:"uuid,omitempty"`
	Password             string           `yaml:"password,omitempty"`
	Ip                   string           `yaml:"ip,omitempty"`
	HeartbeatInterval    clashDurationInt `yaml:"heartbeat-interval,omitempty"`
	DisableSni           bool             `yaml:"disable-sni,omitempty"`
	ReduceRtt            bool             `yaml:"reduce-rtt,omitempty"`
	UdpRelayMode         string           `yaml:"udp-relay-mode,omitempty"`
	CongestionController string           `yaml:"congestion-controller,omitempty"`
	FastOpen             bool             `yaml:"fast-open,omitempty"`
	DisableMTUDiscovery  bool             `yaml:"disable-mtu-discovery,omitempty"`
	UDPOverStream        bool             `yaml:"udp-over-stream,omitempty"`
}

func (t *TuicOption) Build() any {
	t.TLS = true
	t.TFO = t.FastOpen
	options := &option.TUICOutboundOptions{
		DialerOptions:               t.DialerOptions.Build(),
		ServerOptions:               t.ServerOptions.Build(),
		UUID:                        t.UUID,
		Password:                    t.Password,
		CongestionControl:           t.CongestionController,
		UDPRelayMode:                t.UdpRelayMode,
		UDPOverStream:               t.UDPOverStream,
		ZeroRTTHandshake:            t.ReduceRtt,
		Heartbeat:                   clashDuration(int64(t.HeartbeatInterval), time.Millisecond),
		OutboundTLSOptionsContainer: clashTLSOptions(t.Server, &t.TLSOptions),
	}
	if t.Ip != "" {
		options.Server = t.Ip
	}
	if t.DisableSni {
		options.TLS.DisableSNI = true
	}
	return options
}

type VmessOption struct {
	DialerOptions       `yaml:",inline"`
	ServerOptions       `yaml:",inline"`
	*TLSOptions         `yaml:",inline"`
	UUID                string       `yaml:"uuid"`
	AlterID             int          `yaml:"alterId"`
	Cipher              string       `yaml:"cipher"`
	UDP                 bool         `yaml:"udp,omitempty"`
	Network             string       `yaml:"network,omitempty"`
	ServerName          string       `yaml:"servername,omitempty"`
	HTTPOpts            HTTPOptions  `yaml:"http-opts,omitempty"`
	HTTP2Opts           HTTP2Options `yaml:"h2-opts,omitempty"`
	GrpcOpts            GrpcOptions  `yaml:"grpc-opts,omitempty"`
	WSOpts              WSOptions    `yaml:"ws-opts,omitempty"`
	PacketAddr          bool         `yaml:"packet-addr,omitempty"`
	XUDP                bool         `yaml:"xudp,omitempty"`
	PacketEncoding      string       `yaml:"packet-encoding,omitempty"`
	GlobalPadding       bool         `yaml:"global-padding,omitempty"`
	AuthenticatedLength bool         `yaml:"authenticated-length,omitempty"`
	MuxOpts             *MuxOptions  `yaml:"smux,omitempty"`
}

func (v *VmessOption) Build() any {
	if v.TLSOptions != nil {
		v.SNI = v.ServerName
	}
	security := v.Cipher
	if security == "auto" {
		// Clash selects an AEAD cipher even with TLS, while sing-box's auto
		// uses zero with TLS. Resolve it here to preserve Clash semantics.
		if vmess.AutoSecurityType() == vmess.SecurityTypeAes128Gcm {
			security = "aes-128-gcm"
		} else {
			security = "chacha20-poly1305"
		}
	}
	switch v.PacketEncoding {
	case "":
		if v.XUDP {
			v.PacketEncoding = "xudp"
		} else if v.PacketAddr {
			v.PacketEncoding = "packetaddr"
		}
	case "packet":
		v.PacketEncoding = "packetaddr"
	}
	return &option.VMessOutboundOptions{
		DialerOptions:               v.DialerOptions.Build(),
		ServerOptions:               v.ServerOptions.Build(),
		UUID:                        v.UUID,
		Security:                    security,
		AlterId:                     v.AlterID,
		GlobalPadding:               v.GlobalPadding,
		AuthenticatedLength:         v.AuthenticatedLength,
		Network:                     clashNetworks(v.UDP),
		OutboundTLSOptionsContainer: clashTLSOptions(v.Server, v.TLSOptions),
		PacketEncoding:              v.PacketEncoding,
		Multiplex:                   v.MuxOpts.Build(),
		Transport:                   clashTransport(v.Network, v.HTTPOpts, v.HTTP2Opts, v.GrpcOpts, v.WSOpts),
	}
}

type VlessOption struct {
	DialerOptions  `yaml:",inline"`
	ServerOptions  `yaml:",inline"`
	*TLSOptions    `yaml:",inline"`
	UUID           string       `yaml:"uuid"`
	Flow           string       `yaml:"flow,omitempty"`
	UDP            bool         `yaml:"udp,omitempty"`
	PacketAddr     bool         `yaml:"packet-addr,omitempty"`
	XUDP           bool         `yaml:"xudp,omitempty"`
	PacketEncoding string       `yaml:"packet-encoding,omitempty"`
	Network        string       `yaml:"network,omitempty"`
	ServerName     string       `yaml:"servername,omitempty"`
	HTTPOpts       HTTPOptions  `yaml:"http-opts,omitempty"`
	HTTP2Opts      HTTP2Options `yaml:"h2-opts,omitempty"`
	GrpcOpts       GrpcOptions  `yaml:"grpc-opts,omitempty"`
	WSOpts         WSOptions    `yaml:"ws-opts,omitempty"`
	MuxOpts        *MuxOptions  `yaml:"smux,omitempty"`
}

func (v *VlessOption) Build() any {
	if v.TLSOptions != nil {
		v.SNI = v.ServerName
	}
	switch v.PacketEncoding {
	case "":
		if v.PacketAddr {
			v.PacketEncoding = "packetaddr"
		} else {
			v.PacketEncoding = "xudp"
		}
	case "packet":
		v.PacketEncoding = "packetaddr"
	}
	return &option.VLESSOutboundOptions{
		DialerOptions:               v.DialerOptions.Build(),
		ServerOptions:               v.ServerOptions.Build(),
		UUID:                        v.UUID,
		Flow:                        v.Flow,
		Network:                     clashNetworks(v.UDP),
		OutboundTLSOptionsContainer: clashTLSOptions(v.Server, v.TLSOptions),
		Multiplex:                   v.MuxOpts.Build(),
		Transport:                   clashTransport(v.Network, v.HTTPOpts, v.HTTP2Opts, v.GrpcOpts, v.WSOpts),
		PacketEncoding:              &v.PacketEncoding,
	}
}

type Socks5Option struct {
	DialerOptions `yaml:",inline"`
	ServerOptions `yaml:",inline"`
	UserName      string `yaml:"username,omitempty"`
	Password      string `yaml:"password,omitempty"`
	UDP           bool   `yaml:"udp,omitempty"`
}

func (s *Socks5Option) Build() any {
	return &option.SOCKSOutboundOptions{
		DialerOptions: s.DialerOptions.Build(),
		ServerOptions: s.ServerOptions.Build(),
		Username:      s.UserName,
		Password:      s.Password,
		Network:       clashNetworks(s.UDP),
	}
}

type HttpOption struct {
	DialerOptions `yaml:",inline"`
	ServerOptions `yaml:",inline"`
	*TLSOptions   `yaml:",inline"`
	UserName      string            `yaml:"username,omitempty"`
	Password      string            `yaml:"password,omitempty"`
	Headers       map[string]string `yaml:"headers,omitempty"`
}

func (h *HttpOption) Build() any {
	return &option.HTTPOutboundOptions{
		DialerOptions:               h.DialerOptions.Build(),
		ServerOptions:               h.ServerOptions.Build(),
		Username:                    h.UserName,
		Password:                    h.Password,
		OutboundTLSOptionsContainer: clashTLSOptions(h.Server, h.TLSOptions),
		Headers:                     clashHeaders(h.Headers),
	}
}

type TrojanOption struct {
	DialerOptions `yaml:",inline"`
	ServerOptions `yaml:",inline"`
	TLSOptions    `yaml:",inline"`
	Password      string      `yaml:"password"`
	UDP           bool        `yaml:"udp,omitempty"`
	Network       string      `yaml:"network,omitempty"`
	GrpcOpts      GrpcOptions `yaml:"grpc-opts,omitempty"`
	WSOpts        WSOptions   `yaml:"ws-opts,omitempty"`
	MuxOpts       *MuxOptions `yaml:"smux,omitempty"`
}

func (t *TrojanOption) Build() any {
	t.TLS = true
	return &option.TrojanOutboundOptions{
		DialerOptions:               t.DialerOptions.Build(),
		ServerOptions:               t.ServerOptions.Build(),
		Password:                    t.Password,
		Network:                     clashNetworks(t.UDP),
		OutboundTLSOptionsContainer: clashTLSOptions(t.Server, &t.TLSOptions),
		Multiplex:                   t.MuxOpts.Build(),
		Transport:                   clashTransport(t.Network, HTTPOptions{}, HTTP2Options{}, t.GrpcOpts, t.WSOpts),
	}
}

type HysteriaOption struct {
	DialerOptions       `yaml:",inline"`
	ServerOptions       `yaml:",inline"`
	TLSOptions          `yaml:",inline"`
	Ports               string           `yaml:"ports,omitempty"`
	Up                  string           `yaml:"up"`
	UpSpeed             int              `yaml:"up-speed,omitempty"` // compatible with Stash
	Down                string           `yaml:"down"`
	DownSpeed           int              `yaml:"down-speed,omitempty"` // compatible with Stash
	Auth                string           `yaml:"auth,omitempty"`
	AuthString          string           `yaml:"auth-str,omitempty"`
	Obfs                string           `yaml:"obfs,omitempty"`
	ReceiveWindowConn   int              `yaml:"recv-window-conn,omitempty"`
	ReceiveWindow       int              `yaml:"recv-window,omitempty"`
	DisableMTUDiscovery bool             `yaml:"disable-mtu-discovery,omitempty"`
	FastOpen            bool             `yaml:"fast-open,omitempty"`
	HopInterval         clashDurationInt `yaml:"hop-interval,omitempty"`
}

func (h *HysteriaOption) Build() any {
	h.TLS = true
	h.TFO = h.FastOpen
	outbound := &option.HysteriaOutboundOptions{
		DialerOptions: h.DialerOptions.Build(),
		ServerOptions: h.ServerOptions.Build(),
		ServerPorts:   clashPorts(h.Ports),
		HopInterval:   clashHysteriaHopInterval(int64(h.HopInterval)),
		Up:            clashSpeedToNetworkBytes(h.Up),
		UpMbps:        h.UpSpeed,
		Down:          clashSpeedToNetworkBytes(h.Down),
		DownMbps:      h.DownSpeed,
		Obfs:          h.Obfs,
		Auth:          []byte(h.Auth),
		AuthString:    h.AuthString,
		QUICOptions: option.QUICOptions{
			HTTP2Options: option.HTTP2Options{
				ReceiveWindowOptions: option.ReceiveWindowOptions{
					ConnectionReceiveWindow: clashMemoryBytes(h.ReceiveWindowConn),
					StreamReceiveWindow:     clashMemoryBytes(h.ReceiveWindow),
				},
			},
			DisablePathMTUDiscovery: h.DisableMTUDiscovery,
		},
		OutboundTLSOptionsContainer: clashTLSOptions(h.Server, &h.TLSOptions),
	}
	return outbound
}

func clashMemoryBytes(value int) *byteformats.MemoryBytes {
	if value == 0 {
		return nil
	}
	var result byteformats.MemoryBytes
	_ = result.UnmarshalJSON(strconv.AppendInt(nil, int64(value), 10))
	return &result
}

type Hysteria2Option struct {
	DialerOptions `yaml:",inline"`
	ServerOptions `yaml:",inline"`
	TLSOptions    `yaml:",inline"`
	Ports         string                    `yaml:"ports,omitempty"`
	HopInterval   clashHysteria2HopInterval `yaml:"hop-interval,omitempty"`
	Up            string                    `yaml:"up,omitempty"`
	Down          string                    `yaml:"down,omitempty"`
	Password      string                    `yaml:"password,omitempty"`
	Obfs          string                    `yaml:"obfs,omitempty"`
	ObfsPassword  string                    `yaml:"obfs-password,omitempty"`
}

func (h *Hysteria2Option) Build() any {
	h.TLS = true
	return &option.Hysteria2OutboundOptions{
		DialerOptions:               h.DialerOptions.Build(),
		ServerOptions:               h.ServerOptions.Build(),
		ServerPorts:                 clashPorts(h.Ports),
		HopInterval:                 h.HopInterval.Min,
		HopIntervalMax:              h.HopInterval.Max,
		UpMbps:                      clashSpeedToIntMbps(h.Up),
		DownMbps:                    clashSpeedToIntMbps(h.Down),
		Obfs:                        clashHysteria2Obfs(h.Obfs, h.ObfsPassword),
		Password:                    h.Password,
		OutboundTLSOptionsContainer: clashTLSOptions(h.Server, &h.TLSOptions),
	}
}

type SSHOption struct {
	DialerOptions        `yaml:",inline"`
	ServerOptions        `yaml:",inline"`
	UserName             string   `yaml:"username"`
	Password             string   `yaml:"password,omitempty"`
	PrivateKey           string   `yaml:"private-key,omitempty"`
	PrivateKeyPassphrase string   `yaml:"private-key-passphrase,omitempty"`
	HostKey              []string `yaml:"host-key,omitempty"`
	HostKeyAlgorithms    []string `yaml:"host-key-algorithms,omitempty"`
}

func (s *SSHOption) Build() any {
	options := &option.SSHOutboundOptions{
		DialerOptions:        s.DialerOptions.Build(),
		ServerOptions:        s.ServerOptions.Build(),
		User:                 s.UserName,
		Password:             s.Password,
		PrivateKeyPassphrase: s.PrivateKeyPassphrase,
		HostKey:              s.HostKey,
		HostKeyAlgorithms:    s.HostKeyAlgorithms,
	}
	if strings.Contains(s.PrivateKey, "PRIVATE KEY") {
		options.PrivateKey = trimStringArray(strings.Split(s.PrivateKey, "\n"))
	} else {
		options.PrivateKeyPath = s.PrivateKey
	}
	return options
}

type SnellOption struct {
	DialerOptions     `yaml:",inline"`
	ServerOptions     `yaml:",inline"`
	PSK               string         `yaml:"psk"`
	UDP               bool           `yaml:"udp,omitempty"`
	Version           int            `yaml:"version,omitempty"`
	Reuse             bool           `yaml:"reuse,omitempty"`
	ObfsOpts          map[string]any `yaml:"obfs-opts,omitempty"`
	ClientFingerprint string         `yaml:"client-fingerprint,omitempty"`
}

func (s *SnellOption) Build() any {
	return &option.SnellOutboundOptions{
		Version: s.Version,
		AbstractSnellOutboundOptions: option.AbstractSnellOutboundOptions{
			DialerOptions: s.DialerOptions.Build(),
			ServerOptions: s.ServerOptions.Build(),
			PSK:           s.PSK,
			Reuse:         s.Reuse,
			Network:       clashSnellNetworks(s.UDP),
		},
		ObfsOptions: option.SnellObfsClientOptions{
			ObfsMode: clashStringOption(s.ObfsOpts, "mode"),
			ObfsHost: clashStringOption(s.ObfsOpts, "host"),
		},
	}
}

type AnyTLSOption struct {
	DialerOptions            `yaml:",inline"`
	ServerOptions            `yaml:",inline"`
	TLSOptions               `yaml:",inline"`
	Password                 string              `yaml:"password"`
	UDP                      bool                `yaml:"udp,omitempty"`
	IdleSessionCheckInterval clashDurationInt    `yaml:"idle-session-check-interval,omitempty"`
	IdleSessionTimeout       clashDurationInt    `yaml:"idle-session-timeout,omitempty"`
	MinIdleSession           int                 `yaml:"min-idle-session,omitempty"`
	ClientMetadata           clashOptionalString `yaml:"client-metadata,omitempty"`
	DisableReuse             bool                `yaml:"disable-reuse,omitempty"`
}

func (a *AnyTLSOption) Build() any {
	a.TLS = true
	return &option.AnyTLSOutboundOptions{
		DialerOptions:               a.DialerOptions.Build(),
		ServerOptions:               a.ServerOptions.Build(),
		OutboundTLSOptionsContainer: clashTLSOptions(a.Server, &a.TLSOptions),
		Password:                    a.Password,
		IdleSessionCheckInterval:    clashDuration(int64(a.IdleSessionCheckInterval), time.Second),
		IdleSessionTimeout:          clashDuration(int64(a.IdleSessionTimeout), time.Second),
		MinIdleSession:              a.MinIdleSession,
		ClientMetadata:              a.ClientMetadata.Value,
		DisableReuse:                a.DisableReuse,
	}
}

const (
	clashHysteriaMinHopInterval      = 5
	clashHysteria2DefaultHopInterval = 30
)

type clashOptionalString struct {
	Value *string
}

func (s *clashOptionalString) UnmarshalYAML(value *yaml.Node) error {
	s.Value = nil
	node := derefClashYAMLNode(value)
	if node == nil || node.Kind != yaml.ScalarNode || node.ShortTag() == "!!null" {
		return nil
	}
	var decoded string
	if err := node.Decode(&decoded); err != nil {
		return nil
	}
	s.Value = &decoded
	return nil
}

func clashHysteriaHopInterval(seconds int64) badoption.Duration {
	if seconds < clashHysteriaMinHopInterval {
		return 0
	}
	return clashDuration(seconds, time.Second)
}

func derefClashYAMLNode(node *yaml.Node) *yaml.Node {
	for range 16 {
		if node == nil || node.Kind != yaml.AliasNode {
			break
		}
		node = node.Alias
	}
	if node != nil && node.Kind == yaml.AliasNode {
		return nil
	}
	return node
}

func clashDuration(value int64, unit time.Duration) badoption.Duration {
	if value <= 0 {
		return 0
	}
	return clashDurationUint(uint64(value), unit)
}

func clashDurationUint(value uint64, unit time.Duration) badoption.Duration {
	if value == 0 || value > uint64(math.MaxInt64/int64(unit)) {
		return 0
	}
	return badoption.Duration(time.Duration(value) * unit)
}

type clashDurationInt int64

func (d *clashDurationInt) UnmarshalYAML(value *yaml.Node) error {
	*d = 0
	node := derefClashYAMLNode(value)
	if node == nil || node.Kind != yaml.ScalarNode {
		return nil
	}
	switch node.ShortTag() {
	case "!!int":
		var parsed int64
		if err := node.Decode(&parsed); err != nil || parsed <= 0 {
			return nil
		}
		*d = clashDurationInt(parsed)
	case "!!str":
		parsed, err := strconv.ParseUint(strings.TrimSpace(node.Value), 10, 64)
		if err != nil || parsed == 0 || parsed > math.MaxInt64 {
			return nil
		}
		*d = clashDurationInt(parsed)
	}
	return nil
}

type clashHysteria2HopInterval struct {
	Min badoption.Duration
	Max badoption.Duration
}

func (h *clashHysteria2HopInterval) UnmarshalYAML(value *yaml.Node) error {
	*h = clashHysteria2HopInterval{}
	node := derefClashYAMLNode(value)
	if node == nil || node.Kind != yaml.ScalarNode {
		return nil
	}
	switch node.ShortTag() {
	case "!!int":
		var parsed int64
		if err := node.Decode(&parsed); err != nil || parsed <= 0 {
			return nil
		}
		parsed = max(parsed, clashHysteriaMinHopInterval)
		h.Min = clashDuration(parsed, time.Second)
	case "!!str":
		h.Min, h.Max = parseClashHysteria2HopInterval(node.Value)
	}
	return nil
}

func parseClashHysteria2HopInterval(raw string) (badoption.Duration, badoption.Duration) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return 0, 0
	}
	const maxSeconds = uint64(math.MaxInt64 / int64(time.Second))
	startRaw, endRaw, isRange := strings.Cut(raw, "-")
	if !isRange {
		value, err := strconv.ParseUint(startRaw, 10, 64)
		if err != nil || value == 0 || value > maxSeconds {
			return 0, 0
		}
		value = max(value, clashHysteriaMinHopInterval)
		return clashDurationUint(value, time.Second), 0
	}
	startRaw = strings.TrimSpace(startRaw)
	endRaw = strings.TrimSpace(endRaw)
	if startRaw == "" || endRaw == "" {
		return 0, 0
	}
	start, err := strconv.ParseUint(startRaw, 10, 64)
	if err != nil || start > maxSeconds {
		return 0, 0
	}
	end, err := strconv.ParseUint(endRaw, 10, 64)
	if err != nil || end > maxSeconds {
		return 0, 0
	}
	if start > end {
		start, end = end, start
	}
	if start == 0 && end == 0 {
		return 0, 0
	}
	if start == 0 {
		start = clashHysteria2DefaultHopInterval
	} else {
		start = max(start, clashHysteriaMinHopInterval)
	}
	end = max(end, start)
	return clashDurationUint(start, time.Second), clashDurationUint(end, time.Second)
}

type ClashTailscaleOption struct {
	DialerOptions          `yaml:",inline"`
	Hostname               string `yaml:"hostname,omitempty"`
	AuthKey                string `yaml:"auth-key,omitempty"`
	ControlURL             string `yaml:"control-url,omitempty"`
	StateDir               string `yaml:"state-dir,omitempty"`
	Ephemeral              bool   `yaml:"ephemeral,omitempty"`
	UDP                    bool   `yaml:"udp,omitempty"`
	AcceptRoutes           *bool  `yaml:"accept-routes,omitempty"`
	ExitNode               string `yaml:"exit-node,omitempty"`
	ExitNodeAllowLANAccess *bool  `yaml:"exit-node-allow-lan-access,omitempty"`
}

func (t *ClashTailscaleOption) Build() any {
	var acceptRoutes bool
	if t.AcceptRoutes != nil {
		acceptRoutes = *t.AcceptRoutes
	}
	var exitNodeAllowLANAccess bool
	if t.ExitNodeAllowLANAccess != nil {
		exitNodeAllowLANAccess = *t.ExitNodeAllowLANAccess
	}
	return &option.TailscaleEndpointOptions{
		DialerOptions:          t.DialerOptions.Build(),
		StateDirectory:         t.StateDir,
		AuthKey:                t.AuthKey,
		ControlURL:             t.ControlURL,
		Ephemeral:              t.Ephemeral,
		Hostname:               t.Hostname,
		AcceptRoutes:           acceptRoutes,
		ExitNode:               t.ExitNode,
		ExitNodeAllowLANAccess: exitNodeAllowLANAccess,
	}
}

type ClashWireGuardReserved []uint8

func (r *ClashWireGuardReserved) UnmarshalYAML(value *yaml.Node) error {
	if value.Kind == yaml.ScalarNode {
		decoded, err := base64.StdEncoding.DecodeString(value.Value)
		if err != nil {
			return E.Cause(err, "decode reserved")
		}
		*r = decoded
		return nil
	}
	var reserved []uint8
	if err := value.Decode(&reserved); err != nil {
		return err
	}
	*r = reserved
	return nil
}

type ClashWireGuardPeerOption struct {
	Server       string                 `yaml:"server"`
	Port         int                    `yaml:"port"`
	PublicKey    string                 `yaml:"public-key,omitempty"`
	PreSharedKey string                 `yaml:"pre-shared-key,omitempty"`
	Reserved     ClashWireGuardReserved `yaml:"reserved,omitempty"`
	AllowedIPs   []string               `yaml:"allowed-ips,omitempty"`
}

type ClashWireGuardOption struct {
	DialerOptions            `yaml:",inline"`
	ClashWireGuardPeerOption `yaml:",inline"`
	Ip                       string                     `yaml:"ip,omitempty"`
	Ipv6                     string                     `yaml:"ipv6,omitempty"`
	PrivateKey               string                     `yaml:"private-key"`
	MTU                      int                        `yaml:"mtu,omitempty"`
	Workers                  int                        `yaml:"workers,omitempty"`
	PersistentKeepalive      int                        `yaml:"persistent-keepalive,omitempty"`
	Peers                    []ClashWireGuardPeerOption `yaml:"peers,omitempty"`
	AmneziaWGOption          map[string]any             `yaml:"amnezia-wg-option,omitempty"`
}

func (w *ClashWireGuardOption) Build() any {
	var address badoption.Listable[netip.Prefix]
	if w.Ip != "" {
		ip := w.Ip
		if !strings.Contains(ip, "/") {
			ip += "/32"
		}
		if prefix, err := netip.ParsePrefix(ip); err == nil {
			address = append(address, prefix)
		}
	}
	if w.Ipv6 != "" {
		ipv6 := w.Ipv6
		if !strings.Contains(ipv6, "/") {
			ipv6 += "/128"
		}
		if prefix, err := netip.ParsePrefix(ipv6); err == nil {
			address = append(address, prefix)
		}
	}
	var peers []option.WireGuardPeer
	if len(w.Peers) > 0 {
		for _, peer := range w.Peers {
			peers = append(peers, clashWireGuardPeer(peer, w.PersistentKeepalive))
		}
	} else {
		peers = append(peers, clashWireGuardPeer(w.ClashWireGuardPeerOption, w.PersistentKeepalive))
	}
	return &option.WireGuardEndpointOptions{
		Address:       address,
		PrivateKey:    w.PrivateKey,
		MTU:           uint32(w.MTU),
		Workers:       w.Workers,
		Peers:         peers,
		DialerOptions: w.DialerOptions.Build(),
	}
}

func clashWireGuardPeer(peer ClashWireGuardPeerOption, persistentKeepalive int) option.WireGuardPeer {
	var allowedIPs option.LegacyListable[netip.Prefix]
	for _, ip := range peer.AllowedIPs {
		if prefix, err := netip.ParsePrefix(ip); err == nil {
			allowedIPs = append(allowedIPs, prefix)
		}
	}
	return option.WireGuardPeer{
		Address:                     peer.Server,
		Port:                        uint16(peer.Port),
		PublicKey:                   peer.PublicKey,
		PreSharedKey:                peer.PreSharedKey,
		AllowedIPs:                  allowedIPs,
		PersistentKeepaliveInterval: uint16(persistentKeepalive),
		Reserved:                    []uint8(peer.Reserved),
	}
}

var clashMASQUECanonicalKeys = map[string]struct{}{
	"name":                  {},
	"server":                {},
	"port":                  {},
	"private-key":           {},
	"public-key":            {},
	"ip":                    {},
	"ipv6":                  {},
	"uri":                   {},
	"sni":                   {},
	"mtu":                   {},
	"udp":                   {},
	"handshake-timeout":     {},
	"skip-cert-verify":      {},
	"name-cert-verify":      {},
	"network":               {},
	"congestion-controller": {},
	"cwnd":                  {},
	"bbr-profile":           {},
	"ip-stack":              {},
	"remote-dns-resolve":    {},
	"dns":                   {},
	"tfo":                   {},
	"mptcp":                 {},
	"interface-name":        {},
	"routing-mark":          {},
	"dialer-proxy":          {},
}

var clashMASQUEIPStackCanonicalKeys = map[string]struct{}{
	"mode":                  {},
	"congestion-controller": {},
}

func derefYAMLAlias(node *yaml.Node) *yaml.Node {
	for visited := 0; node != nil && node.Kind == yaml.AliasNode && node.Alias != nil && visited < 32; visited++ {
		node = node.Alias
	}
	return node
}

const maxClashYAMLWalkSteps = 4096

func isClashYAMLMergeKey(node *yaml.Node) bool {
	return node != nil && node.Kind == yaml.ScalarNode && node.Value == "<<" && (node.Tag == "" || node.Tag == "!" || node.ShortTag() == "!!merge")
}

func isClashMASQUEProxyNode(value *yaml.Node) bool {
	budget := maxClashYAMLWalkSteps
	res := lookupClashYAMLType(value, nil, nil, &budget)
	return res.found && res.val == "masque"
}

type clashYAMLTypeResult struct {
	val   string
	found bool
}

func lookupClashYAMLType(node *yaml.Node, visiting map[*yaml.Node]bool, memo map[*yaml.Node]clashYAMLTypeResult, budget *int) clashYAMLTypeResult {
	node = derefYAMLAlias(node)
	if node == nil || node.Kind != yaml.MappingNode {
		return clashYAMLTypeResult{}
	}
	if memo == nil {
		memo = make(map[*yaml.Node]clashYAMLTypeResult)
	}
	if cached, ok := memo[node]; ok {
		return cached
	}
	if *budget <= 0 {
		return clashYAMLTypeResult{}
	}
	*budget--
	if visiting == nil {
		visiting = make(map[*yaml.Node]bool)
	}
	if visiting[node] {
		return clashYAMLTypeResult{}
	}
	visiting[node] = true
	defer delete(visiting, node)

	var merges []*yaml.Node
	for i := 0; i+1 < len(node.Content); i += 2 {
		k := derefYAMLAlias(node.Content[i])
		v := derefYAMLAlias(node.Content[i+1])
		if k == nil || k.Kind != yaml.ScalarNode {
			continue
		}
		if k.Value == "type" && k.Tag == "!!str" {
			var res clashYAMLTypeResult
			if v != nil && v.Kind == yaml.ScalarNode && v.Tag == "!!str" {
				res = clashYAMLTypeResult{val: v.Value, found: true}
			} else {
				res = clashYAMLTypeResult{found: true}
			}
			memo[node] = res
			return res
		}
		if isClashYAMLMergeKey(k) {
			merges = append(merges, v)
		}
	}
	for _, mergeVal := range merges {
		if mergeVal == nil {
			continue
		}
		switch mergeVal.Kind {
		case yaml.MappingNode:
			if res := lookupClashYAMLType(mergeVal, visiting, memo, budget); res.found {
				memo[node] = res
				return res
			}
		case yaml.SequenceNode:
			for _, elem := range mergeVal.Content {
				if res := lookupClashYAMLType(elem, visiting, memo, budget); res.found {
					memo[node] = res
					return res
				}
			}
		}
	}
	memo[node] = clashYAMLTypeResult{}
	return clashYAMLTypeResult{}
}

type clashYAMLResolveResult struct {
	node *yaml.Node
	err  error
}

func resolveClashYAMLMapping(node *yaml.Node, visiting map[*yaml.Node]bool) (*yaml.Node, error) {
	budget := maxClashYAMLWalkSteps
	return resolveClashYAMLMappingMemo(node, visiting, make(map[*yaml.Node]clashYAMLResolveResult), &budget)
}

func resolveClashYAMLMappingMemo(node *yaml.Node, visiting map[*yaml.Node]bool, memo map[*yaml.Node]clashYAMLResolveResult, budget *int) (*yaml.Node, error) {
	node = derefYAMLAlias(node)
	if node == nil || node.Kind != yaml.MappingNode {
		return nil, E.New("expected mapping node")
	}
	if cached, ok := memo[node]; ok {
		return cached.node, cached.err
	}
	if *budget <= 0 {
		return nil, E.New("yaml merge expansion limit exceeded")
	}
	*budget--
	if visiting == nil {
		visiting = make(map[*yaml.Node]bool)
	}
	if visiting[node] {
		return nil, E.New("cyclic yaml merge")
	}
	visiting[node] = true
	defer delete(visiting, node)

	seenLocal := make(map[string]bool)
	seenMerge := false
	seenResolved := make(map[string]bool)
	resolved := &yaml.Node{
		Kind: yaml.MappingNode,
		Tag:  "!!map",
	}
	var merges []*yaml.Node
	for i := 0; i+1 < len(node.Content); i += 2 {
		k := derefYAMLAlias(node.Content[i])
		v := node.Content[i+1]
		if k == nil || k.Kind != yaml.ScalarNode {
			err := E.New("non-scalar mapping key")
			memo[node] = clashYAMLResolveResult{err: err}
			return nil, err
		}
		if isClashYAMLMergeKey(k) {
			if seenMerge {
				err := E.New("duplicate merge key")
				memo[node] = clashYAMLResolveResult{err: err}
				return nil, err
			}
			seenMerge = true
			merges = append(merges, derefYAMLAlias(v))
			continue
		}
		if seenLocal[k.Value] {
			err := E.New("duplicate key: ", k.Value)
			memo[node] = clashYAMLResolveResult{err: err}
			return nil, err
		}
		seenLocal[k.Value] = true
		seenResolved[k.Value] = true
		resolved.Content = append(resolved.Content, k, derefYAMLAlias(v))
	}

	mergeFrom := func(target *yaml.Node) error {
		sub, err := resolveClashYAMLMappingMemo(target, visiting, memo, budget)
		if err != nil {
			return err
		}
		for i := 0; i+1 < len(sub.Content); i += 2 {
			k, v := sub.Content[i], sub.Content[i+1]
			if seenResolved[k.Value] {
				continue
			}
			seenResolved[k.Value] = true
			resolved.Content = append(resolved.Content, k, v)
		}
		return nil
	}

	for _, mergeVal := range merges {
		if mergeVal == nil {
			err := E.New("invalid yaml merge target")
			memo[node] = clashYAMLResolveResult{err: err}
			return nil, err
		}
		switch mergeVal.Kind {
		case yaml.MappingNode:
			if err := mergeFrom(mergeVal); err != nil {
				memo[node] = clashYAMLResolveResult{err: err}
				return nil, err
			}
		case yaml.SequenceNode:
			for _, elem := range mergeVal.Content {
				if err := mergeFrom(elem); err != nil {
					memo[node] = clashYAMLResolveResult{err: err}
					return nil, err
				}
			}
		default:
			err := E.New("invalid yaml merge target")
			memo[node] = clashYAMLResolveResult{err: err}
			return nil, err
		}
	}
	memo[node] = clashYAMLResolveResult{node: resolved}
	return resolved, nil
}

func normalizeClashMappingKeys(node *yaml.Node, canonicalKeys map[string]struct{}, normalizeNested func(canonicalKey string, val *yaml.Node) (*yaml.Node, error)) (*yaml.Node, error) {
	if node == nil || node.Kind != yaml.MappingNode {
		return node, nil
	}
	exactPresent := make(map[string]bool)
	for i := 0; i+1 < len(node.Content); i += 2 {
		k := node.Content[i]
		if k.Kind != yaml.ScalarNode {
			continue
		}
		if _, ok := canonicalKeys[k.Value]; ok {
			exactPresent[k.Value] = true
		}
	}
	emitted := make(map[string]bool)
	cloned := *node
	cloned.Content = make([]*yaml.Node, 0, len(node.Content))
	for i := 0; i+1 < len(node.Content); i += 2 {
		k, v := node.Content[i], node.Content[i+1]
		if k.Kind != yaml.ScalarNode {
			cloned.Content = append(cloned.Content, k, v)
			continue
		}
		keyStr := k.Value
		if keyStr == "type" {
			cloned.Content = append(cloned.Content, k, v)
			continue
		}
		norm := strings.ReplaceAll(strings.ToLower(keyStr), "_", "-")
		if _, isCanonical := canonicalKeys[norm]; isCanonical {
			if keyStr != norm && exactPresent[norm] {
				continue
			}
			if emitted[norm] {
				continue
			}
			emitted[norm] = true
			newKey := *k
			newKey.Value = norm
			newVal := v
			if normalizeNested != nil {
				var err error
				newVal, err = normalizeNested(norm, v)
				if err != nil {
					return nil, err
				}
			}
			cloned.Content = append(cloned.Content, &newKey, newVal)
			continue
		}
		cloned.Content = append(cloned.Content, k, v)
	}
	return &cloned, nil
}

func normalizeClashMASQUENode(value *yaml.Node) (*yaml.Node, error) {
	return normalizeClashMappingKeys(value, clashMASQUECanonicalKeys, func(canonicalKey string, val *yaml.Node) (*yaml.Node, error) {
		val = derefYAMLAlias(val)
		if canonicalKey == "ip-stack" && val != nil && val.Kind == yaml.MappingNode {
			resolved, err := resolveClashYAMLMapping(val, nil)
			if err != nil {
				return nil, err
			}
			return normalizeClashMappingKeys(resolved, clashMASQUEIPStackCanonicalKeys, nil)
		}
		return val, nil
	})
}

func hasValidClashMASQUEName(node *yaml.Node) bool {
	if node == nil || node.Kind != yaml.MappingNode {
		return false
	}
	for i := 0; i+1 < len(node.Content); i += 2 {
		k, v := node.Content[i], derefYAMLAlias(node.Content[i+1])
		if k.Kind == yaml.ScalarNode && k.Value == "name" {
			return v != nil && v.Kind == yaml.ScalarNode && v.Tag == "!!str" && v.Value != ""
		}
	}
	return false
}

type clashMASQUEInt int

func (i *clashMASQUEInt) UnmarshalYAML(value *yaml.Node) error {
	var v clashMASQUEInt64
	if err := v.UnmarshalYAML(value); err != nil {
		return err
	}
	if int64(int(v)) != int64(v) {
		return E.New("integer out of range")
	}
	*i = clashMASQUEInt(v)
	return nil
}

type clashMASQUEInt64 int64

func (i *clashMASQUEInt64) UnmarshalYAML(value *yaml.Node) error {
	value = derefYAMLAlias(value)
	if value == nil || value.Kind != yaml.ScalarNode {
		return E.New("expected scalar integer")
	}
	switch value.Tag {
	case "!!null":
		*i = 0
		return nil
	case "!!int":
		var parsed int64
		if err := value.Decode(&parsed); err != nil {
			return err
		}
		*i = clashMASQUEInt64(parsed)
		return nil
	case "!!str":
		parsed, err := strconv.ParseInt(strings.TrimSpace(value.Value), 0, 64)
		if err != nil {
			return err
		}
		*i = clashMASQUEInt64(parsed)
		return nil
	default:
		return E.New("invalid integer value: ", value.Value)
	}
}

type clashMASQUEBool bool

func (b *clashMASQUEBool) UnmarshalYAML(value *yaml.Node) error {
	value = derefYAMLAlias(value)
	if value == nil || value.Kind != yaml.ScalarNode {
		return E.New("expected scalar boolean")
	}
	switch value.Tag {
	case "!!null":
		*b = false
		return nil
	case "!!bool":
		parsed, err := strconv.ParseBool(strings.ToLower(strings.TrimSpace(value.Value)))
		if err != nil {
			return err
		}
		*b = clashMASQUEBool(parsed)
		return nil
	case "!!int":
		var parsed int64
		if err := value.Decode(&parsed); err != nil {
			return err
		}
		*b = clashMASQUEBool(parsed != 0)
		return nil
	case "!!str":
		parsed, err := strconv.ParseBool(strings.TrimSpace(value.Value))
		if err != nil {
			return err
		}
		*b = clashMASQUEBool(parsed)
		return nil
	default:
		return E.New("invalid boolean value: ", value.Value)
	}
}

type ClashMASQUEIPStackOption struct {
	Mode                 string `yaml:"mode,omitempty"`
	CongestionController string `yaml:"congestion-controller,omitempty"`
}

func (o *ClashMASQUEIPStackOption) UnmarshalYAML(value *yaml.Node) error {
	if value.Kind == yaml.ScalarNode {
		if value.Tag == "!!null" {
			return nil
		}
		if value.Tag != "!!str" {
			return E.New("invalid ip-stack value")
		}
		o.Mode = value.Value
		return nil
	}
	if value.Kind != yaml.MappingNode {
		return E.New("invalid ip-stack value")
	}
	type rawClashMASQUEIPStackOption ClashMASQUEIPStackOption
	return value.Decode((*rawClashMASQUEIPStackOption)(o))
}

type ClashMASQUEOption struct {
	TFO                  clashMASQUEBool           `yaml:"tfo,omitempty"`
	MPTCP                clashMASQUEBool           `yaml:"mptcp,omitempty"`
	Interface            string                    `yaml:"interface-name,omitempty"`
	RoutingMark          clashMASQUEInt            `yaml:"routing-mark,omitempty"`
	DialerProxy          string                    `yaml:"dialer-proxy,omitempty"`
	Server               string                    `yaml:"server"`
	Port                 clashMASQUEInt            `yaml:"port"`
	PrivateKey           string                    `yaml:"private-key"`
	PublicKey            string                    `yaml:"public-key,omitempty"`
	IP                   string                    `yaml:"ip,omitempty"`
	IPv6                 string                    `yaml:"ipv6,omitempty"`
	URI                  string                    `yaml:"uri,omitempty"`
	SNI                  string                    `yaml:"sni,omitempty"`
	MTU                  clashMASQUEInt64          `yaml:"mtu,omitempty"`
	UDP                  clashMASQUEBool           `yaml:"udp,omitempty"`
	HandshakeTimeout     clashMASQUEInt            `yaml:"handshake-timeout,omitempty"`
	SkipCertVerify       clashMASQUEBool           `yaml:"skip-cert-verify,omitempty"`
	NameCertVerify       string                    `yaml:"name-cert-verify,omitempty"`
	Network              string                    `yaml:"network,omitempty"`
	CongestionController string                    `yaml:"congestion-controller,omitempty"`
	CWND                 clashMASQUEInt            `yaml:"cwnd,omitempty"`
	BBRProfile           string                    `yaml:"bbr-profile,omitempty"`
	IPStack              *ClashMASQUEIPStackOption `yaml:"ip-stack,omitempty"`
	RemoteDNSResolve     clashMASQUEBool           `yaml:"remote-dns-resolve,omitempty"`
	DNS                  []string                  `yaml:"dns,omitempty"`
}

func (m *ClashMASQUEOption) Build() any {
	server := strings.TrimSpace(m.Server)
	if !isValidClashMASQUEServer(server) || m.Port < 1 || m.Port > math.MaxUint16 {
		return nil
	}
	if m.MTU < 0 || m.MTU > math.MaxUint32 {
		return nil
	}
	if m.HandshakeTimeout < 0 {
		return nil
	}

	var version int
	switch strings.ToLower(strings.TrimSpace(m.Network)) {
	case "":
		version = 0
	case "h3", "quic":
		version = 3
	case "h2":
		version = 2
	default:
		return nil
	}

	privateKey := strings.TrimSpace(m.PrivateKey)
	if !isValidClashMASQUEPrivateKey(privateKey) {
		return nil
	}

	publicKey := strings.TrimSpace(m.PublicKey)
	if publicKey != "" && !isValidClashMASQUEPublicKey(publicKey) {
		return nil
	}

	skipCertVerify := bool(m.SkipCertVerify)
	warpOptions := &option.MASQUEWarpOptions{
		Enabled:    true,
		PrivateKey: privateKey,
	}
	if !skipCertVerify {
		if publicKey == "" {
			return nil
		}
		warpOptions.PeerPublicKey = publicKey
	}

	address, ok := parseClashMASQUEAddresses(m.IP, m.IPv6)
	if !ok {
		return nil
	}

	headers, path, ok := parseClashMASQUEURI(m.URI, version == 2)
	if !ok {
		return nil
	}

	var h3Congestion option.H3CongestionControl
	if version != 2 {
		switch strings.ToLower(strings.TrimSpace(m.CongestionController)) {
		case "cubic":
			h3Congestion = option.H3CongestionCubic
		case "new_reno":
			h3Congestion = option.H3CongestionNewReno
		case "bbr", "bbr_meta_v1", "bbr_meta_v2":
			h3Congestion = option.H3CongestionBBR
		}
	}

	var tcpCongestion option.TCPCongestionControl
	if m.IPStack != nil {
		mode := strings.ToLower(strings.TrimSpace(m.IPStack.Mode))
		if mode == "" || mode == "auto" || mode == "mips" {
			switch strings.ToLower(strings.TrimSpace(m.IPStack.CongestionController)) {
			case "reno":
				tcpCongestion = option.TCPCongestionReno
			case "cubic":
				tcpCongestion = option.TCPCongestionCubic
			case "bbr":
				tcpCongestion = option.TCPCongestionBBR
			}
		}
	}

	dialerOpts := (&DialerOptions{
		TFO:         bool(m.TFO),
		MPTCP:       bool(m.MPTCP),
		Interface:   m.Interface,
		RoutingMark: int(m.RoutingMark),
		DialerProxy: m.DialerProxy,
	}).Build()

	options := &option.MASQUEClientEndpointOptions{
		H3CongestionControl: h3Congestion,
		DialerOptions:       dialerOpts,
		ServerOptions: option.ServerOptions{
			Server:     server,
			ServerPort: uint16(m.Port),
		},
		MASQUEEndpointOptions: option.MASQUEEndpointOptions{
			TCPCongestionControl: tcpCongestion,
			MTU:                  uint32(m.MTU),
		},
		OutboundTLSOptionsContainer: option.OutboundTLSOptionsContainer{
			TLS: &option.OutboundTLSOptions{
				Enabled:    true,
				ServerName: strings.TrimSpace(m.SNI),
				Insecure:   skipCertVerify,
			},
		},
		Path:    path,
		Headers: headers,
		Version: version,
		Address: address,
		Warp:    warpOptions,
	}
	if err := options.Validate(); err != nil {
		return nil
	}
	return options
}

func isValidClashMASQUEServer(server string) bool {
	if server == "" {
		return false
	}
	if addr, err := netip.ParseAddr(server); err == nil {
		return !addr.IsUnspecified() && addr.Zone() == ""
	}
	if strings.ContainsAny(server, ":[]") {
		return false
	}
	return M.IsDomainName(server)
}

func isValidClashMASQUEPrivateKey(encoded string) bool {
	if encoded == "" {
		return false
	}
	der, err := base64.StdEncoding.DecodeString(encoded)
	if err != nil {
		return false
	}
	key, err := x509.ParseECPrivateKey(der)
	if err != nil {
		parsed, pkcs8Err := x509.ParsePKCS8PrivateKey(der)
		if pkcs8Err != nil {
			return false
		}
		var ok bool
		key, ok = parsed.(*ecdsa.PrivateKey)
		if !ok {
			return false
		}
	}
	return key.Curve == elliptic.P256()
}

func isValidClashMASQUEPublicKey(encoded string) bool {
	der, err := base64.StdEncoding.DecodeString(encoded)
	if err != nil {
		return false
	}
	pub, err := x509.ParsePKIXPublicKey(der)
	if err != nil {
		return false
	}
	_, ok := pub.(*ecdsa.PublicKey)
	return ok
}

func parseClashMASQUEAddresses(rawIPv4, rawIPv6 string) (badoption.Listable[netip.Prefix], bool) {
	var address badoption.Listable[netip.Prefix]
	if raw := strings.TrimSpace(rawIPv4); raw != "" {
		if !strings.Contains(raw, "/") {
			raw += "/32"
		}
		prefix, err := netip.ParsePrefix(raw)
		if err != nil || !prefix.IsValid() || !prefix.Addr().Is4() || prefix.Addr().IsUnspecified() || prefix.Addr().Zone() != "" {
			return nil, false
		}
		address = append(address, prefix)
	}
	if raw := strings.TrimSpace(rawIPv6); raw != "" {
		if !strings.Contains(raw, "/") {
			raw += "/128"
		}
		prefix, err := netip.ParsePrefix(raw)
		if err != nil || !prefix.IsValid() || !prefix.Addr().Is6() || prefix.Addr().Is4In6() || prefix.Addr().IsUnspecified() || prefix.Addr().Zone() != "" {
			return nil, false
		}
		address = append(address, prefix)
	}
	if len(address) == 0 {
		return nil, false
	}
	return address, true
}

func parseClashMASQUEURI(rawURI string, isH2 bool) (badoption.HTTPHeader, string, bool) {
	trimmed := strings.TrimSpace(rawURI)
	if trimmed == "" {
		return nil, "", true
	}
	if strings.ContainsAny(trimmed, "{}") {
		return nil, "", false
	}
	parsed, err := url.Parse(trimmed)
	if err != nil || !strings.EqualFold(parsed.Scheme, "https") || parsed.Opaque != "" || parsed.Host == "" || parsed.User != nil || parsed.Fragment != "" {
		return nil, "", false
	}
	if parsed.Hostname() == "" || strings.HasSuffix(parsed.Host, ":") || !httpguts.ValidHostHeader(parsed.Host) {
		return nil, "", false
	}
	if portStr := parsed.Port(); portStr != "" {
		port, err := strconv.Atoi(portStr)
		if err != nil || port < 1 || port > math.MaxUint16 {
			return nil, "", false
		}
	}
	if !isH2 && parsed.ForceQuery {
		return nil, "", false
	}
	if parsed.RawQuery != "" {
		if _, err := url.QueryUnescape(parsed.RawQuery); err != nil {
			return nil, "", false
		}
	}

	var headers badoption.HTTPHeader
	if !strings.EqualFold(parsed.Host, "cloudflareaccess.com") {
		headers = badoption.HTTPHeader{
			"Host": badoption.Listable[string]{parsed.Host},
		}
	}
	if isH2 {
		return headers, "", true
	}

	var path string
	escapedPath := parsed.EscapedPath()
	if parsed.RawQuery != "" {
		if escapedPath == "" {
			escapedPath = "/"
		}
		path = escapedPath + "?" + parsed.RawQuery
	} else if escapedPath != "" && escapedPath != "/" {
		path = escapedPath
	}
	for _, ch := range []byte(path) {
		if ch < 0x21 || ch > 0x7E {
			return nil, "", false
		}
	}
	return headers, path, true
}

type HTTPOptions struct {
	Method  string               `yaml:"method,omitempty"`
	Path    []string             `yaml:"path,omitempty"`
	Headers badoption.HTTPHeader `yaml:"headers,omitempty"`
}

type HTTP2Options struct {
	Host []string `yaml:"host,omitempty"`
	Path string   `yaml:"path,omitempty"`
}

type GrpcOptions struct {
	GrpcServiceName string `yaml:"grpc-service-name,omitempty"`
}

type WSOptions struct {
	Path                string            `yaml:"path,omitempty"`
	Headers             map[string]string `yaml:"headers,omitempty"`
	MaxEarlyData        int               `yaml:"max-early-data,omitempty"`
	EarlyDataHeaderName string            `yaml:"early-data-header-name,omitempty"`
	V2rayHttpUpgrade    bool              `yaml:"v2ray-http-upgrade,omitempty"`
}

type MuxOptions struct {
	Enabled        bool           `yaml:"enabled,omitempty"`
	Protocol       string         `yaml:"protocol,omitempty"`
	MaxConnections int            `yaml:"max-connections,omitempty"`
	MinStreams     int            `yaml:"min-streams,omitempty"`
	MaxStreams     int            `yaml:"max-streams,omitempty"`
	Padding        bool           `yaml:"padding,omitempty"`
	BrutalOpts     *BrutalOptions `yaml:"brutal-opts,omitempty"`
}

func (s *MuxOptions) Build() *option.OutboundMultiplexOptions {
	if s == nil {
		return nil
	}
	return &option.OutboundMultiplexOptions{
		Enabled:        s.Enabled,
		Protocol:       s.Protocol,
		MaxConnections: s.MaxConnections,
		MinStreams:     s.MinStreams,
		MaxStreams:     s.MaxStreams,
		Padding:        s.Padding,
		Brutal:         s.BrutalOpts.Build(),
	}
}

type BrutalOptions struct {
	Enabled bool   `yaml:"enabled,omitempty"`
	Up      string `yaml:"up,omitempty"`
	Down    string `yaml:"down,omitempty"`
}

func (b *BrutalOptions) Build() *option.BrutalOptions {
	if b == nil {
		return nil
	}
	return &option.BrutalOptions{
		Enabled:  b.Enabled,
		UpMbps:   clashSpeedToIntMbps(b.Up),
		DownMbps: clashSpeedToIntMbps(b.Down),
	}
}

type RealityOptions struct {
	PublicKey string `yaml:"public-key"`
	ShortID   string `yaml:"short-id"`
}

func (r *RealityOptions) Build() *option.OutboundRealityOptions {
	if r == nil {
		return nil
	}
	return &option.OutboundRealityOptions{
		Enabled:   true,
		PublicKey: r.PublicKey,
		ShortID:   r.ShortID,
	}
}

type ECHOptions struct {
	Enable bool   `yaml:"enable,omitempty"`
	Config string `yaml:"config,omitempty"`
}

func (e *ECHOptions) Build() *option.OutboundECHOptions {
	if e == nil {
		return nil
	}
	list, err := base64.StdEncoding.DecodeString(e.Config)
	if err != nil {
		return nil
	}
	return &option.OutboundECHOptions{
		Enabled: e.Enable,
		Config:  trimStringArray(strings.Split(string(list), "\n")),
	}
}

type TLSOptions struct {
	TLS               bool            `yaml:"tls,omitempty"`
	SNI               string          `yaml:"sni,omitempty"`
	SkipCertVerify    bool            `yaml:"skip-cert-verify,omitempty"`
	Fingerprint       string          `yaml:"fingerprint,omitempty"`
	ALPN              []string        `yaml:"alpn,omitempty"`
	ClientFingerprint string          `yaml:"client-fingerprint,omitempty"`
	CustomCA          string          `yaml:"ca,omitempty"`
	CustomCAString    string          `yaml:"ca-str,omitempty"`
	ECHOpts           *ECHOptions     `yaml:"ech-opts,omitempty"`
	RealityOpts       *RealityOptions `yaml:"reality-opts,omitempty"`
	KernelTx          bool            `yaml:"kernel-tx,omitempty"`
	KernelRx          bool            `yaml:"kernel-rx,omitempty"`
}

func (t *TLSOptions) Build() *option.OutboundTLSOptions {
	if t == nil || !t.TLS {
		return nil
	}
	return &option.OutboundTLSOptions{
		Enabled:              t.TLS,
		ServerName:           t.SNI,
		Insecure:             t.SkipCertVerify,
		CertificatePinSHA256: t.Fingerprint,
		ALPN:                 t.ALPN,
		UTLS:                 clashClientFingerprint(t.ClientFingerprint),
		Certificate:          trimStringArray(strings.Split(t.CustomCAString, "\n")),
		CertificatePath:      t.CustomCA,
		ECH:                  t.ECHOpts.Build(),
		Reality:              t.RealityOpts.Build(),
		KernelTx:             t.KernelTx,
		KernelRx:             t.KernelRx,
	}
}

type DialerOptions struct {
	TFO         bool   `yaml:"tfo,omitempty"`
	MPTCP       bool   `yaml:"mptcp,omitempty"`
	Interface   string `yaml:"interface-name,omitempty"`
	RoutingMark int    `yaml:"routing-mark,omitempty"`
	DialerProxy string `yaml:"dialer-proxy,omitempty"`
}

func (b *DialerOptions) Build() option.DialerOptions {
	return option.DialerOptions{
		Detour: option.OutboundReference{Tag: b.DialerProxy},
		AbstractDialerOptions: option.AbstractDialerOptions{
			BindInterface: b.Interface,
			TCPFastOpen:   b.TFO,
			TCPMultiPath:  b.MPTCP,
			RoutingMark:   option.FwMark(b.RoutingMark),
		},
	}
}

type ServerOptions struct {
	Server string `yaml:"server"`
	Port   int    `yaml:"port"`
}

func (s *ServerOptions) Build() option.ServerOptions {
	return option.ServerOptions{
		Server:     s.Server,
		ServerPort: uint16(s.Port),
	}
}

type shadowsocksPluginOptionsBuilder map[string]any

func (o shadowsocksPluginOptionsBuilder) Build() string {
	var opts []string
	for key, value := range o {
		if value == nil {
			continue
		}
		opts = append(opts, F.ToString(key, "=", value))
	}
	return strings.Join(opts, ";")
}

func clashClientFingerprint(clientFingerprint string) *option.OutboundUTLSOptions {
	if clientFingerprint == "" {
		return nil
	}
	return &option.OutboundUTLSOptions{
		Enabled:     true,
		Fingerprint: clientFingerprint,
	}
}

func clashHeaders(headers map[string]string) map[string]badoption.Listable[string] {
	if headers == nil {
		return nil
	}
	result := make(map[string]badoption.Listable[string])
	for key, value := range headers {
		result[key] = []string{value}
	}
	return result
}

func clashHysteria2Obfs(obfs string, password string) *option.Hysteria2Obfs {
	if obfs == "" {
		return nil
	}
	return &option.Hysteria2Obfs{
		Type:     obfs,
		Password: password,
	}
}

func clashNetworks(udpEnabled bool) option.NetworkList {
	if !udpEnabled {
		return N.NetworkTCP
	}
	return ""
}

func clashSnellNetworks(udpEnabled bool) option.NetworkList {
	if !udpEnabled {
		return N.NetworkTCP
	}
	return option.NetworkList(strings.Join([]string{N.NetworkTCP, N.NetworkUDP}, "\n"))
}

func clashStringOption(options map[string]any, key string) string {
	if options == nil {
		return ""
	}
	value, loaded := options[key]
	if !loaded || value == nil {
		return ""
	}
	return F.ToString(value)
}

func clashPluginName(plugin string) string {
	switch plugin {
	case "obfs":
		return "obfs-local"
	}
	return plugin
}

func clashPluginOptions(plugin string, opts map[string]any) string {
	options := make(shadowsocksPluginOptionsBuilder)
	switch plugin {
	case "obfs":
		options["obfs"] = opts["mode"]
		options["obfs-host"] = opts["host"]
	case "v2ray-plugin":
		options["mode"] = opts["mode"]
		options["tls"] = opts["tls"]
		options["host"] = opts["host"]
		options["path"] = opts["path"]
	}
	return options.Build()
}

func clashPorts(ports string) option.LegacyListable[string] {
	if ports == "" {
		return nil
	}
	serverPorts := option.LegacyListable[string]{}
	ports = strings.ReplaceAll(ports, "/", ",")
	for port := range strings.SplitSeq(ports, ",") {
		if port == "" {
			continue
		}
		port = strings.Replace(port, "-", ":", 1)
		serverPorts = append(serverPorts, port)
	}
	return serverPorts
}

func clashShadowsocksCipher(cipher string) string {
	switch cipher {
	case "dummy":
		return "none"
	}
	return cipher
}

func clashStringList(list []string) string {
	if len(list) > 0 {
		return list[0]
	}
	return ""
}

func clashSpeedToIntMbps(speed string) int {
	if speed == "" {
		return 0
	}
	if num, err := strconv.Atoi(speed); err == nil {
		return num
	}
	networkBytes := byteformats.NetworkBytesCompat{}
	if err := networkBytes.UnmarshalJSON([]byte(speed)); err != nil {
		return 0
	}
	return int(networkBytes.Value() / byteformats.MByte * 8)
}

func clashSpeedToNetworkBytes(speed string) *byteformats.NetworkBytesCompat {
	if speed == "" {
		return nil
	}
	networkBytes := &byteformats.NetworkBytesCompat{}
	if num, err := strconv.Atoi(speed); err == nil {
		speed = F.ToString(num, "Mbps")
	}
	if err := networkBytes.UnmarshalJSON([]byte(speed)); err != nil {
		return nil
	}
	return networkBytes
}

func clashTransport(network string, httpOpts HTTPOptions, h2Opts HTTP2Options, grpcOpts GrpcOptions, wsOpts WSOptions) *option.V2RayTransportOptions {
	switch network {
	case "http":
		return &option.V2RayTransportOptions{
			Type: C.V2RayTransportTypeHTTP,
			HTTPOptions: option.V2RayHTTPOptions{
				Method:  httpOpts.Method,
				Path:    clashStringList(httpOpts.Path),
				Headers: httpOpts.Headers,
			},
		}
	case "h2":
		return &option.V2RayTransportOptions{
			Type: C.V2RayTransportTypeHTTP,
			HTTPOptions: option.V2RayHTTPOptions{
				Path: h2Opts.Path,
				Host: h2Opts.Host,
			},
		}
	case "grpc":
		return &option.V2RayTransportOptions{
			Type: C.V2RayTransportTypeGRPC,
			GRPCOptions: option.V2RayGRPCOptions{
				ServiceName: grpcOpts.GrpcServiceName,
			},
		}
	case "ws":
		headers := clashHeaders(wsOpts.Headers)
		if wsOpts.V2rayHttpUpgrade {
			var host string
			if headers != nil && headers["Host"] != nil {
				host = headers["Host"][0]
			}
			return &option.V2RayTransportOptions{
				Type: C.V2RayTransportTypeHTTPUpgrade,
				HTTPUpgradeOptions: option.V2RayHTTPUpgradeOptions{
					Host:    host,
					Path:    wsOpts.Path,
					Headers: headers,
				},
			}
		}
		return &option.V2RayTransportOptions{
			Type: C.V2RayTransportTypeWebsocket,
			WebsocketOptions: option.V2RayWebsocketOptions{
				Path:                wsOpts.Path,
				Headers:             headers,
				MaxEarlyData:        uint32(wsOpts.MaxEarlyData),
				EarlyDataHeaderName: wsOpts.EarlyDataHeaderName,
			},
		}
	default:
		return nil
	}
}

func clashTLSOptions(server string, tlsOptions *TLSOptions) option.OutboundTLSOptionsContainer {
	if tlsOptions != nil && tlsOptions.SNI == "" {
		tlsOptions.SNI = server
	}
	return option.OutboundTLSOptionsContainer{
		TLS: tlsOptions.Build(),
	}
}

func trimStringArray(array []string) []string {
	return common.Filter(array, func(it string) bool {
		return strings.TrimSpace(it) != ""
	})
}
