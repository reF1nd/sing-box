package parser

import (
	"context"
	"math"
	"strconv"
	"strings"

	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/option"
	E "github.com/sagernet/sing/common/exceptions"
	F "github.com/sagernet/sing/common/format"
	"github.com/sagernet/sing/common/json/badoption"
	N "github.com/sagernet/sing/common/network"
	"github.com/sagernet/sing/common/uot"

	"gopkg.in/yaml.v3"
)

type rejectSubscriptionCertPathsKey struct{}

// WithRejectSubscriptionCertPaths marks a parse context as untrusted for
// subscription-supplied local client certificate/key file paths (used by remote
// providers). User-configured override_tls paths are applied afterwards and
// remain allowed.
func WithRejectSubscriptionCertPaths(ctx context.Context) context.Context {
	if ctx == nil {
		ctx = context.Background()
	}
	return context.WithValue(ctx, rejectSubscriptionCertPathsKey{}, true)
}

func rejectSubscriptionCertPaths(ctx context.Context) bool {
	if ctx == nil {
		return false
	}
	rejected, _ := ctx.Value(rejectSubscriptionCertPathsKey{}).(bool)
	return rejected
}

type clashShadowTLSExpander interface {
	Proxy
	hasSubscriptionCertFilePath() bool
	buildWithShadowTLS(tag string, shadowTLSTag string) (option.Outbound, option.Outbound)
}

var defaultClashShadowTLSALPN = badoption.Listable[string]{"h2", "http/1.1"}

func isClashShadowTLSPluginName(value string) bool {
	trimmed := strings.TrimSpace(value)
	return strings.EqualFold(trimmed, "shadow-tls") || strings.EqualFold(trimmed, "shadowtls")
}

func shadowTLSDetourRef(tag string) option.OutboundReference {
	return option.OutboundReference{Tag: tag}
}

type clashShadowTLSPluginOptions struct {
	host              string
	password          string
	version           int
	alpn              badoption.Listable[string]
	skipCertVerify    bool
	fingerprint       string
	nameCertVerify    string
	clientCert        badoption.Listable[string]
	clientCertPath    string
	clientKey         badoption.Listable[string]
	clientKeyPath     string
	hasCertFilePath   bool
	clientFingerprint string
}

func (o clashShadowTLSPluginOptions) buildOutbound(tag string, server option.ServerOptions, dialer option.DialerOptions) option.Outbound {
	insecure := o.skipCertVerify
	if o.nameCertVerify != "" && o.fingerprint == "" {
		insecure = false
	}
	tlsOptions := &option.OutboundTLSOptions{
		Enabled:               true,
		ServerName:            o.host,
		CertificateServerName: o.nameCertVerify,
		Insecure:              insecure,
		CertificatePinSHA256:  o.fingerprint,
		ClientCertificate:     o.clientCert,
		ClientCertificatePath: o.clientCertPath,
		ClientKey:             o.clientKey,
		ClientKeyPath:         o.clientKeyPath,
	}
	if o.alpn != nil {
		alpn := make(badoption.Listable[string], len(o.alpn))
		copy(alpn, o.alpn)
		tlsOptions.ALPN = alpn
	}
	if o.version != 1 && o.clientFingerprint != "" && !strings.EqualFold(o.clientFingerprint, "none") {
		tlsOptions.UTLS = clashClientFingerprint(o.clientFingerprint)
	}
	return option.Outbound{
		Tag:  tag,
		Type: C.TypeShadowTLS,
		Options: &option.ShadowTLSOutboundOptions{
			DialerOptions: dialer,
			ServerOptions: server,
			Version:       o.version,
			Password:      o.password,
			OutboundTLSOptionsContainer: option.OutboundTLSOptionsContainer{
				TLS: tlsOptions,
			},
		},
	}
}

type clashShadowTLSShadowsocksOption struct {
	dialer            DialerOptions
	server            option.ServerOptions
	cipher            string
	password          string
	udp               bool
	udpOverTCP        bool
	udpOverTCPVersion uint8
	mux               *MuxOptions
	muxOnlyTCP        bool
	shadowTLS         clashShadowTLSPluginOptions
}

func (s *clashShadowTLSShadowsocksOption) Build() any {
	return nil
}

func (s *clashShadowTLSShadowsocksOption) hasSubscriptionCertFilePath() bool {
	return s.shadowTLS.hasCertFilePath
}

func (s *clashShadowTLSShadowsocksOption) buildWithShadowTLS(tag string, shadowTLSTag string) (option.Outbound, option.Outbound) {
	network := option.NetworkList(N.NetworkTCP)
	if s.udp && (s.udpOverTCP || (s.mux != nil && s.mux.Enabled && !s.muxOnlyTCP)) {
		network = ""
	}
	var uotOptions *option.UDPOverTCPOptions
	if s.udpOverTCP {
		uotOptions = &option.UDPOverTCPOptions{
			Enabled: true,
			Version: s.udpOverTCPVersion,
		}
	}
	primary := option.Outbound{
		Tag:  tag,
		Type: C.TypeShadowsocks,
		Options: &option.ShadowsocksOutboundOptions{
			DialerOptions: option.DialerOptions{
				Detour: shadowTLSDetourRef(shadowTLSTag),
			},
			Method:     clashShadowsocksCipher(s.cipher),
			Password:   s.password,
			Network:    network,
			UDPOverTCP: uotOptions,
			Multiplex:  s.mux.Build(),
		},
	}
	shadowTLS := s.shadowTLS.buildOutbound(shadowTLSTag, s.server, s.dialer.Build())
	return primary, shadowTLS
}

type clashShadowTLSSnellOption struct {
	dialer    DialerOptions
	server    option.ServerOptions
	psk       string
	userKey   string
	version   int
	reuse     bool
	udp       bool
	mode      string
	shadowTLS clashShadowTLSPluginOptions
}

func (s *clashShadowTLSSnellOption) Build() any {
	return nil
}

func (s *clashShadowTLSSnellOption) hasSubscriptionCertFilePath() bool {
	return s.shadowTLS.hasCertFilePath
}

func (s *clashShadowTLSSnellOption) buildWithShadowTLS(tag string, shadowTLSTag string) (option.Outbound, option.Outbound) {
	version := s.version
	if version == 5 {
		// Snell v5's only outbound difference from v4 is direct UDP QUIC proxy
		// mode, which cannot traverse TCP-only ShadowTLS; Snell v5 servers are
		// wire-compatible with v4 clients (matching mihomo's snell handling).
		version = 4
	}
	snellOptions := &option.SnellOutboundOptions{
		Version: version,
		AbstractSnellOutboundOptions: option.AbstractSnellOutboundOptions{
			DialerOptions: option.DialerOptions{
				Detour: shadowTLSDetourRef(shadowTLSTag),
			},
			PSK:     s.psk,
			UserKey: s.userKey,
			Reuse:   version >= 4 && s.reuse,
			Network: clashSnellNetworks(s.udp && version >= 3),
		},
	}
	if version == 6 {
		snellOptions.V6Options = option.SnellV6OutboundOptions{
			Mode: s.mode,
		}
	}
	primary := option.Outbound{
		Tag:     tag,
		Type:    C.TypeSnell,
		Options: snellOptions,
	}
	shadowTLS := s.shadowTLS.buildOutbound(shadowTLSTag, s.server, s.dialer.Build())
	return primary, shadowTLS
}

func parseClashShadowTLSProxy(value *yaml.Node, proxyType string) (Proxy, bool, bool) {
	mapping, err := resolveShadowTLSYAMLMapping(value)
	if err != nil {
		return nil, false, false
	}
	switch proxyType {
	case "ss":
		pluginNode, found := lookupShadowTLSYAMLField(mapping, "plugin")
		if !found {
			return nil, false, false
		}
		pluginName, present, ok := parseShadowTLSYAMLString(pluginNode, true)
		if !ok || !present || !isClashShadowTLSPluginName(pluginName) {
			return nil, false, false
		}
		opt, valid := decodeClashShadowTLSShadowsocks(mapping)
		return opt, true, valid
	case "snell":
		obfsNode, found := lookupShadowTLSYAMLField(mapping, "obfs-opts")
		if !found {
			return nil, false, false
		}
		obfsMapping, err := resolveShadowTLSYAMLMapping(obfsNode)
		if err != nil {
			return nil, false, false
		}
		modeNode, found := lookupShadowTLSYAMLField(obfsMapping, "mode")
		if !found {
			return nil, false, false
		}
		modeName, present, ok := parseShadowTLSYAMLString(modeNode, true)
		if !ok || !present || !isClashShadowTLSPluginName(modeName) {
			return nil, false, false
		}
		opt, valid := decodeClashShadowTLSSnell(mapping, obfsMapping)
		return opt, true, valid
	default:
		return nil, false, false
	}
}

func decodeClashShadowTLSCommon(mapping *yaml.Node) (name string, server option.ServerOptions, dialer DialerOptions, clientFingerprint string, ok bool) {
	nameNode, found := lookupShadowTLSYAMLField(mapping, "name")
	if !found {
		return "", option.ServerOptions{}, DialerOptions{}, "", false
	}
	rawName, present, valid := parseShadowTLSYAMLString(nameNode, false)
	if !valid || !present || strings.TrimSpace(rawName) == "" {
		return "", option.ServerOptions{}, DialerOptions{}, "", false
	}
	serverNode, found := lookupShadowTLSYAMLField(mapping, "server")
	if !found {
		return "", option.ServerOptions{}, DialerOptions{}, "", false
	}
	serverHost, present, valid := parseShadowTLSYAMLString(serverNode, true)
	if !valid || !present || serverHost == "" {
		return "", option.ServerOptions{}, DialerOptions{}, "", false
	}
	portNode, found := lookupShadowTLSYAMLField(mapping, "port")
	if !found {
		return "", option.ServerOptions{}, DialerOptions{}, "", false
	}
	port, present, valid := parseShadowTLSYAMLInt(portNode)
	if !valid || !present || port < 1 || port > math.MaxUint16 {
		return "", option.ServerOptions{}, DialerOptions{}, "", false
	}
	if tfoNode, found := lookupShadowTLSYAMLField(mapping, "tfo"); found {
		v, _, valid := parseShadowTLSYAMLBool(tfoNode)
		if !valid {
			return "", option.ServerOptions{}, DialerOptions{}, "", false
		}
		dialer.TFO = v
	}
	if mptcpNode, found := lookupShadowTLSYAMLField(mapping, "mptcp"); found {
		v, _, valid := parseShadowTLSYAMLBool(mptcpNode)
		if !valid {
			return "", option.ServerOptions{}, DialerOptions{}, "", false
		}
		dialer.MPTCP = v
	}
	if ifaceNode, found := lookupShadowTLSYAMLField(mapping, "interface-name"); found {
		v, _, valid := parseShadowTLSYAMLString(ifaceNode, true)
		if !valid {
			return "", option.ServerOptions{}, DialerOptions{}, "", false
		}
		dialer.Interface = v
	}
	if markNode, found := lookupShadowTLSYAMLField(mapping, "routing-mark"); found {
		v, present, valid := parseShadowTLSYAMLInt(markNode)
		if !valid || (present && (v < 0 || v > math.MaxUint32)) {
			return "", option.ServerOptions{}, DialerOptions{}, "", false
		}
		dialer.RoutingMark = int(v)
	}
	if detourNode, found := lookupShadowTLSYAMLField(mapping, "dialer-proxy"); found {
		v, _, valid := parseShadowTLSYAMLString(detourNode, true)
		if !valid {
			return "", option.ServerOptions{}, DialerOptions{}, "", false
		}
		dialer.DialerProxy = v
	}
	if fpNode, found := lookupShadowTLSYAMLField(mapping, "client-fingerprint"); found {
		v, _, valid := parseShadowTLSYAMLString(fpNode, true)
		if !valid {
			return "", option.ServerOptions{}, DialerOptions{}, "", false
		}
		clientFingerprint = v
	}
	return rawName, option.ServerOptions{
		Server:     serverHost,
		ServerPort: uint16(port),
	}, dialer, clientFingerprint, true
}

func decodeClashShadowTLSShadowsocks(mapping *yaml.Node) (*clashShadowTLSShadowsocksOption, bool) {
	_, server, dialer, clientFingerprint, ok := decodeClashShadowTLSCommon(mapping)
	if !ok {
		return nil, false
	}
	cipherNode, found := lookupShadowTLSYAMLField(mapping, "cipher")
	if !found {
		return nil, false
	}
	cipher, present, valid := parseShadowTLSYAMLString(cipherNode, true)
	if !valid || !present || cipher == "" {
		return nil, false
	}
	var password string
	if passwordNode, found := lookupShadowTLSYAMLField(mapping, "password"); found {
		v, _, valid := parseShadowTLSYAMLString(passwordNode, false)
		if !valid {
			return nil, false
		}
		password = v
	}
	var udp bool
	if udpNode, found := lookupShadowTLSYAMLField(mapping, "udp"); found {
		v, _, valid := parseShadowTLSYAMLBool(udpNode)
		if !valid {
			return nil, false
		}
		udp = v
	}
	var udpOverTCP bool
	if uotNode, found := lookupShadowTLSYAMLField(mapping, "udp-over-tcp"); found {
		v, _, valid := parseShadowTLSYAMLBool(uotNode)
		if !valid {
			return nil, false
		}
		udpOverTCP = v
	}
	var uotVersion uint8
	if uotVerNode, found := lookupShadowTLSYAMLField(mapping, "udp-over-tcp-version"); found {
		v, present, valid := parseShadowTLSYAMLInt(uotVerNode)
		if !valid {
			return nil, false
		}
		if present {
			switch v {
			case 0:
				uotVersion = 0
			case uot.LegacyVersion, uot.Version:
				uotVersion = uint8(v)
			default:
				return nil, false
			}
		}
	}
	if udpOverTCP && uotVersion == 0 {
		uotVersion = uot.LegacyVersion
	}
	var (
		muxOpts    *MuxOptions
		muxOnlyTCP bool
	)
	if smuxNode, found := lookupShadowTLSYAMLField(mapping, "smux"); found {
		resolvedSmux := derefShadowTLSYAMLAlias(smuxNode)
		if resolvedSmux != nil && !(resolvedSmux.Kind == yaml.ScalarNode && resolvedSmux.ShortTag() == "!!null") {
			parsedMux, onlyTCP, valid := decodeClashShadowTLSMux(resolvedSmux)
			if !valid {
				return nil, false
			}
			muxOpts = parsedMux
			muxOnlyTCP = onlyTCP
		}
	}
	pluginOptsNode, found := lookupShadowTLSYAMLField(mapping, "plugin-opts")
	if !found {
		return nil, false
	}
	pluginOptsMapping, err := resolveShadowTLSYAMLMapping(pluginOptsNode)
	if err != nil {
		return nil, false
	}
	shadowTLS, valid := decodeClashShadowTLSOpts(pluginOptsMapping, clientFingerprint)
	if !valid {
		return nil, false
	}
	return &clashShadowTLSShadowsocksOption{
		dialer:            dialer,
		server:            server,
		cipher:            cipher,
		password:          password,
		udp:               udp,
		udpOverTCP:        udpOverTCP,
		udpOverTCPVersion: uotVersion,
		mux:               muxOpts,
		muxOnlyTCP:        muxOnlyTCP,
		shadowTLS:         shadowTLS,
	}, true
}

func decodeClashShadowTLSSnell(mapping *yaml.Node, obfsMapping *yaml.Node) (*clashShadowTLSSnellOption, bool) {
	_, server, dialer, clientFingerprint, ok := decodeClashShadowTLSCommon(mapping)
	if !ok {
		return nil, false
	}
	pskNode, found := lookupShadowTLSYAMLField(mapping, "psk")
	if !found {
		return nil, false
	}
	psk, present, valid := parseShadowTLSYAMLString(pskNode, false)
	if !valid || !present || psk == "" {
		return nil, false
	}
	var userKey string
	if userKeyNode, found := lookupShadowTLSYAMLField(mapping, "userkey"); found {
		v, _, valid := parseShadowTLSYAMLString(userKeyNode, false)
		if !valid {
			return nil, false
		}
		userKey = v
	}
	version := 1
	if versionNode, found := lookupShadowTLSYAMLField(mapping, "version"); found {
		v, present, valid := parseShadowTLSYAMLInt(versionNode)
		if !valid {
			return nil, false
		}
		if present {
			if v < 1 || v > 6 {
				return nil, false
			}
			version = int(v)
		}
	}
	var reuse bool
	if reuseNode, found := lookupShadowTLSYAMLField(mapping, "reuse"); found {
		v, _, valid := parseShadowTLSYAMLBool(reuseNode)
		if !valid {
			return nil, false
		}
		reuse = v
	}
	var udp bool
	if udpNode, found := lookupShadowTLSYAMLField(mapping, "udp"); found {
		v, _, valid := parseShadowTLSYAMLBool(udpNode)
		if !valid {
			return nil, false
		}
		udp = v
	}
	var mode string
	if modeNode, found := lookupShadowTLSYAMLField(mapping, "mode"); found {
		v, _, valid := parseShadowTLSYAMLString(modeNode, true)
		if !valid {
			return nil, false
		}
		mode = v
	}
	if version == 6 {
		switch mode {
		case "", "default", "unshaped", "unsafe-raw":
		default:
			return nil, false
		}
	}
	shadowTLS, valid := decodeClashShadowTLSOpts(obfsMapping, clientFingerprint)
	if !valid {
		return nil, false
	}
	return &clashShadowTLSSnellOption{
		dialer:    dialer,
		server:    server,
		psk:       psk,
		userKey:   userKey,
		version:   version,
		reuse:     reuse,
		udp:       udp,
		mode:      mode,
		shadowTLS: shadowTLS,
	}, true
}

func decodeClashShadowTLSMux(node *yaml.Node) (*MuxOptions, bool, bool) {
	mapping, err := resolveShadowTLSYAMLMapping(node)
	if err != nil {
		return nil, false, false
	}
	mux := &MuxOptions{}
	onlyTCP := false
	if n, found := lookupShadowTLSYAMLField(mapping, "enabled"); found {
		v, _, ok := parseShadowTLSYAMLBool(n)
		if !ok {
			return nil, false, false
		}
		mux.Enabled = v
	}
	if n, found := lookupShadowTLSYAMLField(mapping, "protocol"); found {
		v, _, ok := parseShadowTLSYAMLString(n, true)
		if !ok {
			return nil, false, false
		}
		mux.Protocol = v
	}
	if n, found := lookupShadowTLSYAMLField(mapping, "max-connections"); found {
		v, present, ok := parseShadowTLSYAMLInt(n)
		if !ok || (present && (v < 0 || v > math.MaxInt)) {
			return nil, false, false
		}
		mux.MaxConnections = int(v)
	}
	if n, found := lookupShadowTLSYAMLField(mapping, "min-streams"); found {
		v, present, ok := parseShadowTLSYAMLInt(n)
		if !ok || (present && (v < 0 || v > math.MaxInt)) {
			return nil, false, false
		}
		mux.MinStreams = int(v)
	}
	if n, found := lookupShadowTLSYAMLField(mapping, "max-streams"); found {
		v, present, ok := parseShadowTLSYAMLInt(n)
		if !ok || (present && (v < 0 || v > math.MaxInt)) {
			return nil, false, false
		}
		mux.MaxStreams = int(v)
	}
	if n, found := lookupShadowTLSYAMLField(mapping, "padding"); found {
		v, _, ok := parseShadowTLSYAMLBool(n)
		if !ok {
			return nil, false, false
		}
		mux.Padding = v
	}
	if n, found := lookupShadowTLSYAMLField(mapping, "only-tcp"); found {
		v, _, ok := parseShadowTLSYAMLBool(n)
		if !ok {
			return nil, false, false
		}
		onlyTCP = v
	}
	if n, found := lookupShadowTLSYAMLField(mapping, "brutal-opts"); found {
		resolved := derefShadowTLSYAMLAlias(n)
		if resolved != nil && !(resolved.Kind == yaml.ScalarNode && resolved.ShortTag() == "!!null") {
			brutalMapping, err := resolveShadowTLSYAMLMapping(resolved)
			if err != nil {
				return nil, false, false
			}
			brutal := &BrutalOptions{}
			if bn, found := lookupShadowTLSYAMLField(brutalMapping, "enabled"); found {
				v, _, ok := parseShadowTLSYAMLBool(bn)
				if !ok {
					return nil, false, false
				}
				brutal.Enabled = v
			}
			if bn, found := lookupShadowTLSYAMLField(brutalMapping, "up"); found {
				v, _, ok := parseShadowTLSYAMLString(bn, true)
				if !ok {
					return nil, false, false
				}
				brutal.Up = v
			}
			if bn, found := lookupShadowTLSYAMLField(brutalMapping, "down"); found {
				v, _, ok := parseShadowTLSYAMLString(bn, true)
				if !ok {
					return nil, false, false
				}
				brutal.Down = v
			}
			mux.BrutalOpts = brutal
		}
	}
	return mux, onlyTCP, true
}

func decodeClashShadowTLSOpts(mapping *yaml.Node, topLevelClientFingerprint string) (clashShadowTLSPluginOptions, bool) {
	result := clashShadowTLSPluginOptions{
		version:           2,
		alpn:              defaultClashShadowTLSALPN,
		clientFingerprint: topLevelClientFingerprint,
	}
	hostNode, found := lookupShadowTLSYAMLField(mapping, "host")
	if !found {
		return clashShadowTLSPluginOptions{}, false
	}
	host, present, ok := parseShadowTLSYAMLString(hostNode, true)
	if !ok || !present || host == "" {
		return clashShadowTLSPluginOptions{}, false
	}
	result.host = host

	if passwordNode, found := lookupShadowTLSYAMLField(mapping, "password"); found {
		password, _, ok := parseShadowTLSYAMLString(passwordNode, false)
		if !ok {
			return clashShadowTLSPluginOptions{}, false
		}
		result.password = password
	}
	if versionNode, found := lookupShadowTLSYAMLField(mapping, "version"); found {
		v, present, ok := parseShadowTLSYAMLInt(versionNode)
		if !ok {
			return clashShadowTLSPluginOptions{}, false
		}
		if present {
			if v < 1 || v > 3 {
				return clashShadowTLSPluginOptions{}, false
			}
			result.version = int(v)
		}
	}
	if alpnNode, found := lookupShadowTLSYAMLField(mapping, "alpn"); found {
		alpn, ok := parseShadowTLSYAMLALPN(alpnNode)
		if !ok {
			return clashShadowTLSPluginOptions{}, false
		}
		result.alpn = alpn
	}
	if skipNode, found := lookupShadowTLSYAMLField(mapping, "skip-cert-verify"); found {
		v, _, ok := parseShadowTLSYAMLBool(skipNode)
		if !ok {
			return clashShadowTLSPluginOptions{}, false
		}
		result.skipCertVerify = v
	}
	if fpNode, found := lookupShadowTLSYAMLField(mapping, "fingerprint"); found {
		v, _, ok := parseShadowTLSYAMLString(fpNode, true)
		if !ok {
			return clashShadowTLSPluginOptions{}, false
		}
		result.fingerprint = v
	}
	if nameVerifyNode, found := lookupShadowTLSYAMLField(mapping, "name-cert-verify"); found {
		v, _, ok := parseShadowTLSYAMLString(nameVerifyNode, true)
		if !ok || v == "*" {
			return clashShadowTLSPluginOptions{}, false
		}
		result.nameCertVerify = v
	}
	if result.clientFingerprint == "" {
		if cfpNode, found := lookupShadowTLSYAMLField(mapping, "client-fingerprint"); found {
			v, _, ok := parseShadowTLSYAMLString(cfpNode, true)
			if !ok {
				return clashShadowTLSPluginOptions{}, false
			}
			result.clientFingerprint = v
		}
	}

	var certRaw, keyRaw string
	if certNode, found := lookupShadowTLSYAMLField(mapping, "certificate"); found {
		v, _, ok := parseShadowTLSYAMLString(certNode, false)
		if !ok {
			return clashShadowTLSPluginOptions{}, false
		}
		certRaw = v
	}
	if keyNode, found := lookupShadowTLSYAMLField(mapping, "private-key"); found {
		v, _, ok := parseShadowTLSYAMLString(keyNode, false)
		if !ok {
			return clashShadowTLSPluginOptions{}, false
		}
		keyRaw = v
	}
	certTrimmed := strings.TrimSpace(certRaw)
	keyTrimmed := strings.TrimSpace(keyRaw)
	if (certTrimmed == "") != (keyTrimmed == "") {
		return clashShadowTLSPluginOptions{}, false
	}
	if certTrimmed != "" {
		if strings.Contains(certRaw, "-----BEGIN ") {
			result.clientCert = trimStringArray(strings.Split(certRaw, "\n"))
			if len(result.clientCert) == 0 {
				return clashShadowTLSPluginOptions{}, false
			}
		} else {
			result.clientCertPath = certTrimmed
			result.hasCertFilePath = true
		}
		if strings.Contains(keyRaw, "-----BEGIN ") {
			result.clientKey = trimStringArray(strings.Split(keyRaw, "\n"))
			if len(result.clientKey) == 0 {
				return clashShadowTLSPluginOptions{}, false
			}
		} else {
			result.clientKeyPath = keyTrimmed
			result.hasCertFilePath = true
		}
	}
	return result, true
}

func allocateClashShadowTLSTag(baseName string, usedTags map[string]bool) string {
	candidate := F.ToString(baseName, " [shadowtls]")
	if !usedTags[candidate] {
		usedTags[candidate] = true
		return candidate
	}
	for n := 2; ; n++ {
		candidate = F.ToString(baseName, " [shadowtls #", n, "]")
		if !usedTags[candidate] {
			usedTags[candidate] = true
			return candidate
		}
	}
}

const maxShadowTLSYAMLWalkSteps = 4096

func derefShadowTLSYAMLAlias(node *yaml.Node) *yaml.Node {
	for range 32 {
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

func isShadowTLSYAMLMergeKey(node *yaml.Node) bool {
	return node != nil && node.Kind == yaml.ScalarNode && node.Value == "<<" && (node.Tag == "" || node.Tag == "!" || node.ShortTag() == "!!merge")
}

type shadowTLSYAMLResolveResult struct {
	node *yaml.Node
	err  error
}

func resolveShadowTLSYAMLMapping(node *yaml.Node) (*yaml.Node, error) {
	budget := maxShadowTLSYAMLWalkSteps
	return resolveShadowTLSYAMLMappingMemo(node, make(map[*yaml.Node]bool), make(map[*yaml.Node]shadowTLSYAMLResolveResult), &budget)
}

func resolveShadowTLSYAMLMappingMemo(node *yaml.Node, visiting map[*yaml.Node]bool, memo map[*yaml.Node]shadowTLSYAMLResolveResult, budget *int) (*yaml.Node, error) {
	node = derefShadowTLSYAMLAlias(node)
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
		k := derefShadowTLSYAMLAlias(node.Content[i])
		v := node.Content[i+1]
		if k == nil || k.Kind != yaml.ScalarNode {
			err := E.New("non-scalar mapping key")
			memo[node] = shadowTLSYAMLResolveResult{err: err}
			return nil, err
		}
		if isShadowTLSYAMLMergeKey(k) {
			if seenMerge {
				err := E.New("duplicate merge key")
				memo[node] = shadowTLSYAMLResolveResult{err: err}
				return nil, err
			}
			seenMerge = true
			merges = append(merges, derefShadowTLSYAMLAlias(v))
			continue
		}
		if seenLocal[k.Value] {
			err := E.New("duplicate key: ", k.Value)
			memo[node] = shadowTLSYAMLResolveResult{err: err}
			return nil, err
		}
		seenLocal[k.Value] = true
		seenResolved[k.Value] = true
		resolved.Content = append(resolved.Content, k, derefShadowTLSYAMLAlias(v))
	}

	mergeFrom := func(target *yaml.Node) error {
		sub, err := resolveShadowTLSYAMLMappingMemo(target, visiting, memo, budget)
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
			memo[node] = shadowTLSYAMLResolveResult{err: err}
			return nil, err
		}
		switch mergeVal.Kind {
		case yaml.MappingNode:
			if err := mergeFrom(mergeVal); err != nil {
				memo[node] = shadowTLSYAMLResolveResult{err: err}
				return nil, err
			}
		case yaml.SequenceNode:
			for _, elem := range mergeVal.Content {
				if err := mergeFrom(elem); err != nil {
					memo[node] = shadowTLSYAMLResolveResult{err: err}
					return nil, err
				}
			}
		default:
			err := E.New("invalid yaml merge target")
			memo[node] = shadowTLSYAMLResolveResult{err: err}
			return nil, err
		}
	}
	memo[node] = shadowTLSYAMLResolveResult{node: resolved}
	return resolved, nil
}

func lookupShadowTLSYAMLField(mapping *yaml.Node, canonicalKey string) (*yaml.Node, bool) {
	if mapping == nil || mapping.Kind != yaml.MappingNode {
		return nil, false
	}
	var fallback *yaml.Node
	var hasFallback bool
	for i := 0; i+1 < len(mapping.Content); i += 2 {
		k := mapping.Content[i]
		v := mapping.Content[i+1]
		if k == nil || k.Kind != yaml.ScalarNode {
			continue
		}
		if k.Value == canonicalKey {
			return derefShadowTLSYAMLAlias(v), true
		}
		if !hasFallback && strings.ReplaceAll(strings.ToLower(k.Value), "_", "-") == canonicalKey {
			fallback = derefShadowTLSYAMLAlias(v)
			hasFallback = true
		}
	}
	return fallback, hasFallback
}

func parseShadowTLSYAMLString(node *yaml.Node, trim bool) (string, bool, bool) {
	node = derefShadowTLSYAMLAlias(node)
	if node == nil || node.Kind == 0 {
		return "", false, true
	}
	if node.Kind != yaml.ScalarNode {
		return "", false, false
	}
	if node.ShortTag() == "!!null" {
		return "", false, true
	}
	value := node.Value
	if trim {
		value = strings.TrimSpace(value)
	}
	return value, true, true
}

func parseShadowTLSYAMLInt(node *yaml.Node) (int64, bool, bool) {
	node = derefShadowTLSYAMLAlias(node)
	if node == nil || node.Kind == 0 {
		return 0, false, true
	}
	if node.Kind != yaml.ScalarNode {
		return 0, false, false
	}
	switch node.ShortTag() {
	case "!!null":
		return 0, false, true
	case "!!int":
		var parsed int64
		if err := node.Decode(&parsed); err != nil {
			return 0, false, false
		}
		return parsed, true, true
	case "!!str":
		trimmed := strings.TrimSpace(node.Value)
		if trimmed == "" {
			return 0, false, false
		}
		parsed, err := strconv.ParseInt(trimmed, 10, 64)
		if err != nil {
			return 0, false, false
		}
		return parsed, true, true
	default:
		return 0, false, false
	}
}

func parseShadowTLSYAMLBool(node *yaml.Node) (bool, bool, bool) {
	node = derefShadowTLSYAMLAlias(node)
	if node == nil || node.Kind == 0 {
		return false, false, true
	}
	if node.Kind != yaml.ScalarNode {
		return false, false, false
	}
	switch node.ShortTag() {
	case "!!null":
		return false, false, true
	case "!!bool":
		var parsed bool
		if err := node.Decode(&parsed); err != nil {
			return false, false, false
		}
		return parsed, true, true
	case "!!int":
		var parsed int64
		if err := node.Decode(&parsed); err != nil {
			return false, false, false
		}
		return parsed != 0, true, true
	case "!!str":
		parsed, err := strconv.ParseBool(strings.TrimSpace(node.Value))
		if err != nil {
			return false, false, false
		}
		return parsed, true, true
	default:
		return false, false, false
	}
}

func parseShadowTLSYAMLALPN(node *yaml.Node) (badoption.Listable[string], bool) {
	node = derefShadowTLSYAMLAlias(node)
	if node == nil || node.Kind == 0 {
		return defaultClashShadowTLSALPN, true
	}
	if node.Kind == yaml.ScalarNode {
		if node.ShortTag() == "!!null" {
			return defaultClashShadowTLSALPN, true
		}
		if node.ShortTag() != "!!str" {
			return nil, false
		}
		trimmed := strings.TrimSpace(node.Value)
		if trimmed == "" {
			return nil, false
		}
		return badoption.Listable[string]{trimmed}, true
	}
	if node.Kind != yaml.SequenceNode {
		return nil, false
	}
	result := make(badoption.Listable[string], 0, len(node.Content))
	for _, elem := range node.Content {
		elem = derefShadowTLSYAMLAlias(elem)
		if elem == nil || elem.Kind != yaml.ScalarNode || elem.ShortTag() != "!!str" {
			return nil, false
		}
		trimmed := strings.TrimSpace(elem.Value)
		if trimmed == "" {
			return nil, false
		}
		result = append(result, trimmed)
	}
	return result, true
}
