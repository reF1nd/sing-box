package parser

import (
	"context"
	"reflect"

	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing/common"
	E "github.com/sagernet/sing/common/exceptions"
)

var subscriptionParsers = []func(ctx context.Context, content string) ([]option.Outbound, []option.Endpoint, error){
	ParseBoxSubscription,
	ParseClashSubscription,
	ParseSIP008Subscription,
	ParseRawSubscription,
}

func ParseSubscription(ctx context.Context, content string, overrideDialerOptions *option.OverrideDialerOptions, overrideTLSOptions *option.OverrideTLSOptions, overrideAnyTLSOptions *option.OverrideAnyTLSOptions, overrideEndpointOptions *option.OverrideEndpointOptions, providerTag string) ([]option.Outbound, []option.Endpoint, error) {
	var pErr error
	for _, parser := range subscriptionParsers {
		outbounds, endpoints, err := parser(ctx, content)
		if len(outbounds) > 0 || len(endpoints) > 0 {
			tags := providerTags(outbounds, endpoints)
			return overrideOutbounds(outbounds, overrideDialerOptions, overrideTLSOptions, overrideAnyTLSOptions, tags, providerTag),
				overrideEndpoints(endpoints, overrideDialerOptions, overrideEndpointOptions, tags, providerTag),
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
	var parsedOutbounds []option.Outbound
	for _, outbound := range outbounds {
		switch outbound.Type {
		case C.TypeHTTP:
			options := outbound.Options.(*option.HTTPOutboundOptions)
			options.DialerOptions = overrideDialerOption(options.DialerOptions, overrideDialerOptions, tags, providerTag)
			options.OutboundTLSOptionsContainer.TLS = overrideTLSOption(options.OutboundTLSOptionsContainer.TLS, overrideTLSOptions)
			outbound.Options = options
		case C.TypeSOCKS:
			options := outbound.Options.(*option.SOCKSOutboundOptions)
			options.DialerOptions = overrideDialerOption(options.DialerOptions, overrideDialerOptions, tags, providerTag)
			outbound.Options = options
		case C.TypeTUIC:
			options := outbound.Options.(*option.TUICOutboundOptions)
			options.DialerOptions = overrideDialerOption(options.DialerOptions, overrideDialerOptions, tags, providerTag)
			options.OutboundTLSOptionsContainer.TLS = overrideTLSOption(options.OutboundTLSOptionsContainer.TLS, overrideTLSOptions)
			outbound.Options = options
		case C.TypeVMess:
			options := outbound.Options.(*option.VMessOutboundOptions)
			options.DialerOptions = overrideDialerOption(options.DialerOptions, overrideDialerOptions, tags, providerTag)
			options.OutboundTLSOptionsContainer.TLS = overrideTLSOption(options.OutboundTLSOptionsContainer.TLS, overrideTLSOptions)
			outbound.Options = options
		case C.TypeVLESS:
			options := outbound.Options.(*option.VLESSOutboundOptions)
			options.DialerOptions = overrideDialerOption(options.DialerOptions, overrideDialerOptions, tags, providerTag)
			options.OutboundTLSOptionsContainer.TLS = overrideTLSOption(options.OutboundTLSOptionsContainer.TLS, overrideTLSOptions)
			outbound.Options = options
		case C.TypeTrojan:
			options := outbound.Options.(*option.TrojanOutboundOptions)
			options.DialerOptions = overrideDialerOption(options.DialerOptions, overrideDialerOptions, tags, providerTag)
			options.OutboundTLSOptionsContainer.TLS = overrideTLSOption(options.OutboundTLSOptionsContainer.TLS, overrideTLSOptions)
			outbound.Options = options
		case C.TypeHysteria:
			options := outbound.Options.(*option.HysteriaOutboundOptions)
			options.DialerOptions = overrideDialerOption(options.DialerOptions, overrideDialerOptions, tags, providerTag)
			options.OutboundTLSOptionsContainer.TLS = overrideTLSOption(options.OutboundTLSOptionsContainer.TLS, overrideTLSOptions)
			outbound.Options = options
		case C.TypeShadowTLS:
			options := outbound.Options.(*option.ShadowTLSOutboundOptions)
			options.DialerOptions = overrideDialerOption(options.DialerOptions, overrideDialerOptions, tags, providerTag)
			options.OutboundTLSOptionsContainer.TLS = overrideTLSOption(options.OutboundTLSOptionsContainer.TLS, overrideTLSOptions)
			outbound.Options = options
		case C.TypeHysteria2:
			options := outbound.Options.(*option.Hysteria2OutboundOptions)
			options.DialerOptions = overrideDialerOption(options.DialerOptions, overrideDialerOptions, tags, providerTag)
			options.OutboundTLSOptionsContainer.TLS = overrideTLSOption(options.OutboundTLSOptionsContainer.TLS, overrideTLSOptions)
			outbound.Options = options
		case C.TypeAnyTLS:
			options := outbound.Options.(*option.AnyTLSOutboundOptions)
			options.DialerOptions = overrideDialerOption(options.DialerOptions, overrideDialerOptions, tags, providerTag)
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
			options.DialerOptions = overrideDialerOption(options.DialerOptions, overrideDialerOptions, tags, providerTag)
			outbound.Options = options
		case C.TypeSnell:
			options := outbound.Options.(*option.SnellOutboundOptions)
			options.DialerOptions = overrideDialerOption(options.DialerOptions, overrideDialerOptions, tags, providerTag)
			outbound.Options = options
		case C.TypeNaive:
			options := outbound.Options.(*option.NaiveOutboundOptions)
			options.DialerOptions = overrideDialerOption(options.DialerOptions, overrideDialerOptions, tags, providerTag)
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
			dialerOptions         *option.DialerOptions
			onDemand              *bool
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
		}
		if dialerOptions != nil {
			var externalDetour string
			if preserveExternalDetour && dialerOptions.Detour != "" && !isProviderTag(dialerOptions.Detour, tags, providerTag) {
				externalDetour = dialerOptions.Detour
				dialerOptions.Detour = ""
			}
			*dialerOptions = overrideDialerOption(*dialerOptions, overrideDialerOptions, tags, providerTag)
			if externalDetour != "" {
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
	if options.Detour != "" {
		if common.Any(tags, func(tag string) bool {
			return options.Detour == tag
		}) {
			if providerTag != "" {
				options.Detour = providerTag + "/" + options.Detour
			}
		} else if providerTag == "" || !common.Any(tags, func(tag string) bool {
			return options.Detour == providerTag+"/"+tag
		}) {
			options.Detour = ""
		}
	}
	var defaultOptions option.OverrideDialerOptions
	if overrideDialerOptions == nil || reflect.DeepEqual(*overrideDialerOptions, defaultOptions) {
		return options
	}
	if overrideDialerOptions.Detour != nil && options.Detour == "" {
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
	if options == nil {
		return options
	}
	var defaultOptions option.OverrideTLSOptions
	if overrideTLSOptions == nil || reflect.DeepEqual(*overrideTLSOptions, defaultOptions) {
		return options
	}
	if overrideTLSOptions.Enabled != nil && !*overrideTLSOptions.Enabled {
		return &option.OutboundTLSOptions{}
	}
	// if override.OverrideTLSOptions.Enabled != nil {
	// options.Enabled = *override.OverrideTLSOptions.Enabled
	// }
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
	if overrideTLSOptions.CertificatePinSHA256 != nil {
		options.CertificatePinSHA256 = *overrideTLSOptions.CertificatePinSHA256
	}
	if overrideTLSOptions.KernelTx != nil {
		options.KernelTx = *overrideTLSOptions.KernelTx
	}
	if overrideTLSOptions.KernelRx != nil {
		options.KernelRx = *overrideTLSOptions.KernelRx
	}
	return options
}
