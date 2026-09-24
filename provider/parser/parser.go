package parser

import (
	"context"
	"reflect"
	"slices"

	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing/common"
	E "github.com/sagernet/sing/common/exceptions"
	"github.com/sagernet/sing/common/json/badoption"
)

type parsedSubscription struct {
	outbounds               []option.Outbound
	endpoints               []option.Endpoint
	generatedShadowTLSUsers map[int]bool
}

var subscriptionParsers = []func(ctx context.Context, content string) (parsedSubscription, error){
	wrapSubscriptionParser(ParseBoxSubscription),
	parseClashSubscription,
	wrapSubscriptionParser(ParseSIP008Subscription),
	wrapSubscriptionParser(ParseRawSubscription),
}

func wrapSubscriptionParser(fn func(ctx context.Context, content string) ([]option.Outbound, []option.Endpoint, error)) func(ctx context.Context, content string) (parsedSubscription, error) {
	return func(ctx context.Context, content string) (parsedSubscription, error) {
		outbounds, endpoints, err := fn(ctx, content)
		if err != nil {
			return parsedSubscription{}, err
		}
		return parsedSubscription{
			outbounds: outbounds,
			endpoints: endpoints,
		}, nil
	}
}

func ParseSubscription(ctx context.Context, content string, overrideDialerOptions *option.OverrideDialerOptions, overrideTLSOptions *option.OverrideTLSOptions, overrideAnyTLSOptions *option.OverrideAnyTLSOptions, overrideEndpointOptions *option.OverrideEndpointOptions, providerTag string) ([]option.Outbound, []option.Endpoint, error) {
	var pErr error
	for _, parser := range subscriptionParsers {
		parsed, err := parser(ctx, content)
		if len(parsed.outbounds) > 0 || len(parsed.endpoints) > 0 {
			tags := providerTags(parsed.outbounds, parsed.endpoints)
			return overrideOutboundsWithMeta(parsed.outbounds, overrideDialerOptions, overrideTLSOptions, overrideAnyTLSOptions, tags, providerTag, parsed.generatedShadowTLSUsers),
				overrideEndpoints(parsed.endpoints, overrideDialerOptions, overrideEndpointOptions, tags, providerTag),
				nil
		}
		pErr = E.Errors(pErr, err)
	}
	return nil, nil, E.Cause(pErr, "no servers found")
}

func providerTags(outbounds []option.Outbound, endpoints []option.Endpoint) []string {
	tags := make([]string, 0, len(outbounds)+len(endpoints))
	for _, outbound := range outbounds {
		tags = append(tags, outbound.Tag)
	}
	for _, endpoint := range endpoints {
		tags = append(tags, endpoint.Tag)
	}
	return tags
}

func overrideOutbounds(outbounds []option.Outbound, overrideDialerOptions *option.OverrideDialerOptions, overrideTLSOptions *option.OverrideTLSOptions, overrideAnyTLSOptions *option.OverrideAnyTLSOptions, tags []string, providerTag string) []option.Outbound {
	return overrideOutboundsWithMeta(outbounds, overrideDialerOptions, overrideTLSOptions, overrideAnyTLSOptions, tags, providerTag, nil)
}

func overrideOutboundsWithMeta(outbounds []option.Outbound, overrideDialerOptions *option.OverrideDialerOptions, overrideTLSOptions *option.OverrideTLSOptions, overrideAnyTLSOptions *option.OverrideAnyTLSOptions, tags []string, providerTag string, generatedShadowTLSUsers map[int]bool) []option.Outbound {
	var parsedOutbounds []option.Outbound
	for i, outbound := range outbounds {
		dialerOverride := overrideDialerOptions
		if generatedShadowTLSUsers[i] {
			dialerOverride = nil
		}
		switch outbound.Type {
		case C.TypeHTTP:
			options := outbound.Options.(*option.HTTPOutboundOptions)
			options.DialerOptions = overrideDialerOption(options.DialerOptions, dialerOverride, tags, providerTag)
			options.OutboundTLSOptionsContainer.TLS = overrideTLSOption(options.OutboundTLSOptionsContainer.TLS, overrideTLSOptions)
			outbound.Options = options
		case C.TypeSOCKS:
			options := outbound.Options.(*option.SOCKSOutboundOptions)
			options.DialerOptions = overrideDialerOption(options.DialerOptions, dialerOverride, tags, providerTag)
			outbound.Options = options
		case C.TypeTUIC:
			options := outbound.Options.(*option.TUICOutboundOptions)
			options.DialerOptions = overrideDialerOption(options.DialerOptions, dialerOverride, tags, providerTag)
			options.OutboundTLSOptionsContainer.TLS = overrideTLSOption(options.OutboundTLSOptionsContainer.TLS, overrideTLSOptions)
			outbound.Options = options
		case C.TypeVMess:
			options := outbound.Options.(*option.VMessOutboundOptions)
			options.DialerOptions = overrideDialerOption(options.DialerOptions, dialerOverride, tags, providerTag)
			options.OutboundTLSOptionsContainer.TLS = overrideTLSOption(options.OutboundTLSOptionsContainer.TLS, overrideTLSOptions)
			outbound.Options = options
		case C.TypeVLESS:
			options := outbound.Options.(*option.VLESSOutboundOptions)
			options.DialerOptions = overrideDialerOption(options.DialerOptions, dialerOverride, tags, providerTag)
			options.OutboundTLSOptionsContainer.TLS = overrideTLSOption(options.OutboundTLSOptionsContainer.TLS, overrideTLSOptions)
			outbound.Options = options
		case C.TypeTrojan:
			options := outbound.Options.(*option.TrojanOutboundOptions)
			options.DialerOptions = overrideDialerOption(options.DialerOptions, dialerOverride, tags, providerTag)
			options.OutboundTLSOptionsContainer.TLS = overrideTLSOption(options.OutboundTLSOptionsContainer.TLS, overrideTLSOptions)
			outbound.Options = options
		case C.TypeHysteria:
			options := outbound.Options.(*option.HysteriaOutboundOptions)
			options.DialerOptions = overrideDialerOption(options.DialerOptions, dialerOverride, tags, providerTag)
			options.OutboundTLSOptionsContainer.TLS = overrideTLSOption(options.OutboundTLSOptionsContainer.TLS, overrideTLSOptions)
			outbound.Options = options
		case C.TypeShadowTLS:
			options := outbound.Options.(*option.ShadowTLSOutboundOptions)
			options.DialerOptions = overrideDialerOption(options.DialerOptions, dialerOverride, tags, providerTag)
			options.OutboundTLSOptionsContainer.TLS = overrideTLSOption(options.OutboundTLSOptionsContainer.TLS, overrideTLSOptions)
			outbound.Options = options
		case C.TypeHysteria2:
			options := outbound.Options.(*option.Hysteria2OutboundOptions)
			options.DialerOptions = overrideDialerOption(options.DialerOptions, dialerOverride, tags, providerTag)
			options.OutboundTLSOptionsContainer.TLS = overrideTLSOption(options.OutboundTLSOptionsContainer.TLS, overrideTLSOptions)
			outbound.Options = options
		case C.TypeAnyTLS:
			options := outbound.Options.(*option.AnyTLSOutboundOptions)
			options.DialerOptions = overrideDialerOption(options.DialerOptions, dialerOverride, tags, providerTag)
			options.OutboundTLSOptionsContainer.TLS = overrideTLSOption(options.OutboundTLSOptionsContainer.TLS, overrideTLSOptions)
			if overrideAnyTLSOptions != nil {
				if overrideAnyTLSOptions.ClientMetadata != nil {
					options.ClientMetadata = overrideAnyTLSOptions.ClientMetadata
				}
				if overrideAnyTLSOptions.DisableReuse != nil {
					options.DisableReuse = *overrideAnyTLSOptions.DisableReuse
				}
			}
			outbound.Options = options
		case C.TypeShadowsocks:
			options := outbound.Options.(*option.ShadowsocksOutboundOptions)
			options.DialerOptions = overrideDialerOption(options.DialerOptions, dialerOverride, tags, providerTag)
			outbound.Options = options
		case C.TypeSnell:
			options := outbound.Options.(*option.SnellOutboundOptions)
			options.DialerOptions = overrideDialerOption(options.DialerOptions, dialerOverride, tags, providerTag)
			outbound.Options = options
		case C.TypeNaive:
			options := outbound.Options.(*option.NaiveOutboundOptions)
			options.DialerOptions = overrideDialerOption(options.DialerOptions, dialerOverride, tags, providerTag)
			options.OutboundTLSOptionsContainer.TLS = overrideTLSOption(options.OutboundTLSOptionsContainer.TLS, overrideTLSOptions)
			outbound.Options = options
		}
		parsedOutbounds = append(parsedOutbounds, outbound)
	}
	return parsedOutbounds
}

func isProviderTag(detour string, tags []string, providerTag string) bool {
	if common.Any(tags, func(tag string) bool {
		return detour == tag
	}) {
		return true
	}
	if providerTag != "" && common.Any(tags, func(tag string) bool {
		return detour == providerTag+"/"+tag
	}) {
		return true
	}
	return false
}

func overrideEndpoints(endpoints []option.Endpoint, overrideDialerOptions *option.OverrideDialerOptions, overrideEndpointOptions *option.OverrideEndpointOptions, tags []string, providerTag string) []option.Endpoint {
	if len(endpoints) == 0 {
		return nil
	}
	parsedEndpoints := make([]option.Endpoint, 0, len(endpoints))
	for _, ep := range endpoints {
		var (
			dialerOptions          *option.DialerOptions
			onDemand               *bool
			preserveExternalDetour bool
		)
		switch options := ep.Options.(type) {
		case *option.WireGuardEndpointOptions:
			if options != nil {
				dialerOptions = &options.DialerOptions
				onDemand = &options.OnDemand
			}
		case *option.TailscaleEndpointOptions:
			if options != nil {
				dialerOptions = &options.DialerOptions
				onDemand = &options.OnDemand
				for _, nested := range []*option.DialerOptions{options.DERPDialer, options.WireGuardDialer} {
					if nested != nil && nested.Detour.Tag != "" {
						if common.Any(tags, func(tag string) bool {
							return nested.Detour.Tag == tag
						}) {
							if providerTag != "" {
								nested.Detour.Tag = providerTag + "/" + nested.Detour.Tag
							}
						}
					}
				}
			}
		case *option.NetBirdEndpointOptions:
			if options != nil {
				dialerOptions = &options.DialerOptions
				onDemand = &options.OnDemand
				preserveExternalDetour = true
				for _, nested := range []*option.DialerOptions{options.RelayDialer, options.WireGuardDialer} {
					if nested != nil && nested.Detour.Tag != "" {
						if common.Any(tags, func(tag string) bool {
							return nested.Detour.Tag == tag
						}) {
							if providerTag != "" {
								nested.Detour.Tag = providerTag + "/" + nested.Detour.Tag
							}
						}
					}
				}
			}
		case *option.MASQUEClientEndpointOptions:
			if options != nil {
				dialerOptions = &options.DialerOptions
				onDemand = &options.OnDemand
				preserveExternalDetour = true
			}
		case *option.OpenVPNClientEndpointOptions:
			if options != nil {
				dialerOptions = &options.DialerOptions
				onDemand = &options.OnDemand
				preserveExternalDetour = true
			}
		case *option.OpenConnectEndpointOptions:
			if options != nil {
				dialerOptions = &options.DialerOptions
				onDemand = &options.OnDemand
				preserveExternalDetour = true
			}
		case *option.IKEv2ClientEndpointOptions:
			if options != nil {
				dialerOptions = &options.DialerOptions
				onDemand = &options.OnDemand
				preserveExternalDetour = true
			}
		case *option.SSTPClientEndpointOptions:
			if options != nil {
				dialerOptions = &options.DialerOptions
				onDemand = &options.OnDemand
				preserveExternalDetour = true
			}
		}
		if dialerOptions != nil {
			var externalDetour option.OutboundReference
			if preserveExternalDetour && dialerOptions.Detour.Tag != "" && !isProviderTag(dialerOptions.Detour.Tag, tags, providerTag) {
				externalDetour = dialerOptions.Detour
				dialerOptions.Detour = option.OutboundReference{}
			}
			*dialerOptions = overrideDialerOption(*dialerOptions, overrideDialerOptions, tags, providerTag)
			if externalDetour.Tag != "" {
				dialerOptions.Detour = externalDetour
			}
		}
		if onDemand != nil && overrideEndpointOptions != nil && overrideEndpointOptions.OnDemand != nil {
			*onDemand = *overrideEndpointOptions.OnDemand
		}
		parsedEndpoints = append(parsedEndpoints, ep)
	}
	return parsedEndpoints
}

func overrideDialerOption(options option.DialerOptions, overrideDialerOptions *option.OverrideDialerOptions, tags []string, providerTag string) option.DialerOptions {
	if options.Detour.Tag != "" {
		if common.Any(tags, func(tag string) bool {
			return options.Detour.Tag == tag
		}) {
			if providerTag != "" {
				options.Detour.Tag = providerTag + "/" + options.Detour.Tag
			}
		} else if providerTag == "" || !common.Any(tags, func(tag string) bool {
			return options.Detour.Tag == providerTag+"/"+tag
		}) {
			if len(options.Detour.Parameters) == 0 {
				options.Detour = option.OutboundReference{}
			}
		}
	}
	var defaultOptions option.OverrideDialerOptions
	if overrideDialerOptions == nil || reflect.DeepEqual(*overrideDialerOptions, defaultOptions) {
		return options
	}
	if overrideDialerOptions.Detour != nil && options.Detour.Tag == "" {
		options.Detour = *overrideDialerOptions.Detour
	}
	if overrideDialerOptions.BindInterface != nil {
		options.BindInterface = *overrideDialerOptions.BindInterface
	}
	if overrideDialerOptions.Inet4BindAddress != nil {
		options.Inet4BindAddress = overrideDialerOptions.Inet4BindAddress
	}
	if overrideDialerOptions.Inet6BindAddress != nil {
		options.Inet6BindAddress = overrideDialerOptions.Inet6BindAddress
	}
	if overrideDialerOptions.ProtectPath != nil {
		options.ProtectPath = *overrideDialerOptions.ProtectPath
	}
	if overrideDialerOptions.RoutingMark != nil {
		options.RoutingMark = *overrideDialerOptions.RoutingMark
	}
	if overrideDialerOptions.ReuseAddr != nil {
		options.ReuseAddr = *overrideDialerOptions.ReuseAddr
	}
	if overrideDialerOptions.ConnectTimeout != nil {
		options.ConnectTimeout = *overrideDialerOptions.ConnectTimeout
	}
	if overrideDialerOptions.TCPFastOpen != nil {
		options.TCPFastOpen = *overrideDialerOptions.TCPFastOpen
	}
	if overrideDialerOptions.TCPMultiPath != nil {
		options.TCPMultiPath = *overrideDialerOptions.TCPMultiPath
	}
	if overrideDialerOptions.TCPKeepAlive != nil {
		options.TCPKeepAlive = *overrideDialerOptions.TCPKeepAlive
	}
	if overrideDialerOptions.TCPKeepAliveInterval != nil {
		options.TCPKeepAliveInterval = *overrideDialerOptions.TCPKeepAliveInterval
	}
	if overrideDialerOptions.UDPGSO != nil {
		options.UDPGSO = overrideDialerOptions.UDPGSO
	}
	if overrideDialerOptions.UDPFragment != nil {
		options.UDPFragment = overrideDialerOptions.UDPFragment
	}
	if overrideDialerOptions.DomainResolver != nil {
		options.DomainResolver = overrideDialerOptions.DomainResolver
	}
	if overrideDialerOptions.NetworkStrategy != nil {
		options.NetworkStrategy = overrideDialerOptions.NetworkStrategy
	}
	if overrideDialerOptions.NetworkType != nil {
		options.NetworkType = *overrideDialerOptions.NetworkType
	}
	if overrideDialerOptions.FallbackNetworkType != nil {
		options.FallbackNetworkType = *overrideDialerOptions.FallbackNetworkType
	}
	if overrideDialerOptions.FallbackDelay != nil {
		options.FallbackDelay = *overrideDialerOptions.FallbackDelay
	}
	if overrideDialerOptions.TCPKeepAliveCount != nil {
		options.TCPKeepAliveCount = *overrideDialerOptions.TCPKeepAliveCount
	}
	if overrideDialerOptions.DisableTCPKeepAlive != nil {
		options.DisableTCPKeepAlive = *overrideDialerOptions.DisableTCPKeepAlive
	}

	//nolint:staticcheck
	if overrideDialerOptions.DomainStrategy != nil {
		options.DomainStrategy = *overrideDialerOptions.DomainStrategy
	}
	return options
}

func overrideTLSOption(options *option.OutboundTLSOptions, overrideTLSOptions *option.OverrideTLSOptions) *option.OutboundTLSOptions {
	var defaultOptions option.OverrideTLSOptions
	if overrideTLSOptions == nil || reflect.DeepEqual(*overrideTLSOptions, defaultOptions) {
		return options
	}
	if options == nil {
		if overrideTLSOptions.Enabled == nil || !*overrideTLSOptions.Enabled {
			return nil
		}
		options = &option.OutboundTLSOptions{Enabled: true}
	}
	if overrideTLSOptions.Enabled != nil {
		if !*overrideTLSOptions.Enabled {
			return &option.OutboundTLSOptions{}
		}
		options.Enabled = true
	}
	if overrideTLSOptions.DisableSNI != nil {
		options.DisableSNI = *overrideTLSOptions.DisableSNI
	}
	if overrideTLSOptions.ServerName != nil {
		options.ServerName = *overrideTLSOptions.ServerName
	}
	if overrideTLSOptions.CertificateServerName != nil {
		options.CertificateServerName = *overrideTLSOptions.CertificateServerName
	}
	if overrideTLSOptions.Insecure != nil {
		options.Insecure = *overrideTLSOptions.Insecure
	}
	if overrideTLSOptions.ALPN != nil {
		options.ALPN = slices.Clone(*overrideTLSOptions.ALPN)
	}
	if overrideTLSOptions.MinVersion != nil {
		options.MinVersion = *overrideTLSOptions.MinVersion
	}
	if overrideTLSOptions.MaxVersion != nil {
		options.MaxVersion = *overrideTLSOptions.MaxVersion
	}
	if overrideTLSOptions.CipherSuites != nil {
		options.CipherSuites = option.LegacyListable[string](slices.Clone(*overrideTLSOptions.CipherSuites))
	}
	if overrideTLSOptions.CurvePreferences != nil {
		options.CurvePreferences = option.LegacyListable[option.CurvePreference](slices.Clone(*overrideTLSOptions.CurvePreferences))
	}
	if overrideTLSOptions.Certificate != nil {
		options.Certificate = slices.Clone(*overrideTLSOptions.Certificate)
		if overrideTLSOptions.CertificatePath == nil {
			options.CertificatePath = ""
		}
	}
	if overrideTLSOptions.CertificatePath != nil {
		options.CertificatePath = *overrideTLSOptions.CertificatePath
		if overrideTLSOptions.Certificate == nil {
			options.Certificate = nil
		}
	}
	if overrideTLSOptions.CertificatePublicKeySHA256 != nil {
		hashes := make(badoption.Listable[[]byte], len(*overrideTLSOptions.CertificatePublicKeySHA256))
		for i, hash := range *overrideTLSOptions.CertificatePublicKeySHA256 {
			hashes[i] = slices.Clone(hash)
		}
		options.CertificatePublicKeySHA256 = hashes
		options.CertificateSHA256 = nil
		if overrideTLSOptions.CertificatePinSHA256 == nil {
			options.CertificatePinSHA256 = ""
		}
	}
	if overrideTLSOptions.ClientCertificate != nil {
		options.ClientCertificate = slices.Clone(*overrideTLSOptions.ClientCertificate)
		if overrideTLSOptions.ClientCertificatePath == nil {
			options.ClientCertificatePath = ""
		}
	}
	if overrideTLSOptions.ClientCertificatePath != nil {
		options.ClientCertificatePath = *overrideTLSOptions.ClientCertificatePath
		if overrideTLSOptions.ClientCertificate == nil {
			options.ClientCertificate = nil
		}
	}
	if overrideTLSOptions.ClientKey != nil {
		options.ClientKey = slices.Clone(*overrideTLSOptions.ClientKey)
		if overrideTLSOptions.ClientKeyPath == nil {
			options.ClientKeyPath = ""
		}
	}
	if overrideTLSOptions.ClientKeyPath != nil {
		options.ClientKeyPath = *overrideTLSOptions.ClientKeyPath
		if overrideTLSOptions.ClientKey == nil {
			options.ClientKey = nil
		}
	}
	if overrideTLSOptions.CertificatePinSHA256 != nil {
		options.CertificatePinSHA256 = *overrideTLSOptions.CertificatePinSHA256
		if overrideTLSOptions.CertificatePublicKeySHA256 == nil {
			options.CertificatePublicKeySHA256 = nil
			options.CertificateSHA256 = nil
		}
	}
	if overrideTLSOptions.Fragment != nil {
		options.Fragment = *overrideTLSOptions.Fragment
	}
	if overrideTLSOptions.FragmentFallbackDelay != nil {
		options.FragmentFallbackDelay = *overrideTLSOptions.FragmentFallbackDelay
	}
	if overrideTLSOptions.KernelTx != nil {
		options.KernelTx = *overrideTLSOptions.KernelTx
	}
	if overrideTLSOptions.KernelRx != nil {
		options.KernelRx = *overrideTLSOptions.KernelRx
	}
	if overrideTLSOptions.ECH != nil {
		if overrideTLSOptions.ECH.Enabled != nil && !*overrideTLSOptions.ECH.Enabled {
			options.ECH = &option.OutboundECHOptions{}
		} else {
			if options.ECH == nil {
				options.ECH = &option.OutboundECHOptions{}
			}
			if overrideTLSOptions.ECH.Enabled != nil {
				options.ECH.Enabled = *overrideTLSOptions.ECH.Enabled
			}
			if overrideTLSOptions.ECH.Config != nil {
				options.ECH.Config = slices.Clone(*overrideTLSOptions.ECH.Config)
				if overrideTLSOptions.ECH.ConfigPath == nil {
					options.ECH.ConfigPath = ""
				}
			}
			if overrideTLSOptions.ECH.ConfigPath != nil {
				options.ECH.ConfigPath = *overrideTLSOptions.ECH.ConfigPath
				if overrideTLSOptions.ECH.Config == nil {
					options.ECH.Config = nil
				}
			}
			//nolint:staticcheck
			if overrideTLSOptions.ECH.PQSignatureSchemesEnabled != nil {
				options.ECH.PQSignatureSchemesEnabled = *overrideTLSOptions.ECH.PQSignatureSchemesEnabled
			}
			//nolint:staticcheck
			if overrideTLSOptions.ECH.DynamicRecordSizingDisabled != nil {
				options.ECH.DynamicRecordSizingDisabled = *overrideTLSOptions.ECH.DynamicRecordSizingDisabled
			}
		}
	}
	if overrideTLSOptions.UTLS != nil {
		if overrideTLSOptions.UTLS.Enabled != nil && !*overrideTLSOptions.UTLS.Enabled {
			options.UTLS = &option.OutboundUTLSOptions{}
		} else {
			if options.UTLS == nil {
				options.UTLS = &option.OutboundUTLSOptions{}
			}
			if overrideTLSOptions.UTLS.Enabled != nil {
				options.UTLS.Enabled = *overrideTLSOptions.UTLS.Enabled
			}
			if overrideTLSOptions.UTLS.Fingerprint != nil {
				options.UTLS.Fingerprint = *overrideTLSOptions.UTLS.Fingerprint
			}
		}
	}
	if overrideTLSOptions.Reality != nil {
		if overrideTLSOptions.Reality.Enabled != nil && !*overrideTLSOptions.Reality.Enabled {
			options.Reality = &option.OutboundRealityOptions{}
		} else {
			if options.Reality == nil {
				options.Reality = &option.OutboundRealityOptions{}
			}
			if overrideTLSOptions.Reality.Enabled != nil {
				options.Reality.Enabled = *overrideTLSOptions.Reality.Enabled
			}
			if overrideTLSOptions.Reality.PublicKey != nil {
				options.Reality.PublicKey = *overrideTLSOptions.Reality.PublicKey
			}
			if overrideTLSOptions.Reality.ShortID != nil {
				options.Reality.ShortID = *overrideTLSOptions.Reality.ShortID
			}
		}
	}
	return options
}
