package option

import (
	"context"
	"reflect"

	"github.com/sagernet/sing-box/schema"
	E "github.com/sagernet/sing/common/exceptions"
	"github.com/sagernet/sing/common/json"
	"github.com/sagernet/sing/common/json/badjson"
	"github.com/sagernet/sing/common/json/badoption"
	"github.com/sagernet/sing/service"
)

type ProviderOptionsRegistry interface {
	OptionTypes() []string
	CreateOptions(providerType string) (any, bool)
}
type _Provider struct {
	Type    string `json:"type"`
	Tag     string `json:"tag,omitempty"`
	Options any    `json:"-"`
}

type Provider _Provider

func (h *Provider) MarshalJSONContext(ctx context.Context) ([]byte, error) {
	return badjson.MarshallObjectsContext(ctx, (*_Provider)(h), h.Options)
}

func (h *Provider) UnmarshalJSONContext(ctx context.Context, content []byte) error {
	err := json.UnmarshalContext(ctx, content, (*_Provider)(h))
	if err != nil {
		return err
	}
	registry := service.FromContext[ProviderOptionsRegistry](ctx)
	if registry == nil {
		return E.New("missing provider options registry in context")
	}
	options, loaded := registry.CreateOptions(h.Type)
	if !loaded {
		return E.New("unknown provider type: ", h.Type)
	}
	err = badjson.UnmarshallExcludedContext(ctx, content, (*_Provider)(h), options)
	if err != nil {
		return err
	}
	h.Options = options
	return nil
}

func (h Provider) DescribeSchema(builder schema.Builder) (*schema.Node, error) {
	return builder.Define("Provider", func() (*schema.Node, error) {
		registry := service.FromContext[ProviderOptionsRegistry](builder.Context())
		if registry == nil {
			return nil, E.New("missing provider options registry in context")
		}
		return registryUnion(builder, registry, nil, true)
	})
}

type ProviderLocalOptions struct {
	Path        string                     `json:"path"`
	HealthCheck ProviderHealthCheckOptions `json:"health_check,omitempty"`

	OverrideDialer   *OverrideDialerOptions   `json:"override_dialer,omitempty"`
	OverrideEndpoint *OverrideEndpointOptions `json:"override_endpoint,omitempty"`
	OverrideTLS      *OverrideTLSOptions      `json:"override_tls,omitempty"`
	OverrideAnyTLS   *OverrideAnyTLSOptions   `json:"override_anytls,omitempty"`
}

type ProviderRemoteOptions struct {
	URL            string             `json:"url"`
	Path           string             `json:"path,omitempty"`
	InitialPath    string             `json:"initial_path,omitempty"`
	UserAgent      string             `json:"user_agent,omitempty"`
	HTTPClient     *HTTPClientOptions `json:"http_client,omitempty"`
	UpdateInterval badoption.Duration `json:"update_interval,omitempty"`

	Exclude     *badoption.Regexp          `json:"exclude,omitempty"`
	Include     *badoption.Regexp          `json:"include,omitempty"`
	HealthCheck ProviderHealthCheckOptions `json:"health_check,omitempty"`

	OverrideDialer   *OverrideDialerOptions   `json:"override_dialer,omitempty"`
	OverrideEndpoint *OverrideEndpointOptions `json:"override_endpoint,omitempty"`
	OverrideTLS      *OverrideTLSOptions      `json:"override_tls,omitempty"`
	OverrideAnyTLS   *OverrideAnyTLSOptions   `json:"override_anytls,omitempty"`

	// Deprecated: use http_client instead
	DownloadDetour string `json:"download_detour,omitempty" reference:"outbound" schema:"omit"`
}

type providerRemoteOptionsSchema ProviderRemoteOptions

func (o *ProviderRemoteOptions) UnmarshalJSONContext(ctx context.Context, content []byte) error {
	err := json.UnmarshalContextDisallowUnknownFields(ctx, content, (*providerRemoteOptionsSchema)(o))
	if err != nil {
		return err
	}
	if o.Path != "" && o.InitialPath != "" {
		return E.New("provider path and initial_path are mutually exclusive")
	}
	return nil
}

func (o ProviderRemoteOptions) DescribeSchema(builder schema.Builder) (*schema.Node, error) {
	buildVariant := func(pathField string) (*schema.Node, error) {
		variant := schema.StrictObject()
		err := builder.FlattenStruct(variant, reflect.TypeFor[providerRemoteOptionsSchema]())
		if err != nil {
			return nil, err
		}
		switch pathField {
		case "path":
			variant.Properties.Remove("initial_path")
			variant.Required = append(variant.Required, "path")
		case "initial_path":
			variant.Properties.Remove("path")
			variant.Required = append(variant.Required, "initial_path")
		default:
			variant.Properties.Remove("path")
			variant.Properties.Remove("initial_path")
		}
		return variant, nil
	}
	noPathVariant, err := buildVariant("")
	if err != nil {
		return nil, err
	}
	pathVariant, err := buildVariant("path")
	if err != nil {
		return nil, err
	}
	initialPathVariant, err := buildVariant("initial_path")
	if err != nil {
		return nil, err
	}
	return schema.OneOf(noPathVariant, pathVariant, initialPathVariant), nil
}

type ProviderInlineOptions struct {
	Outbounds   []Outbound                 `json:"outbounds,omitempty"`
	Endpoints   []Endpoint                 `json:"endpoints,omitempty"`
	HealthCheck ProviderHealthCheckOptions `json:"health_check,omitempty"`
}

type ProviderHealthCheckOptions struct {
	Enabled  bool               `json:"enabled,omitempty"`
	URL      string             `json:"url,omitempty"`
	Interval badoption.Duration `json:"interval,omitempty"`
	Timeout  badoption.Duration `json:"timeout,omitempty"`
}

type OverrideAnyTLSOptions struct {
	ClientMetadata *string `json:"client_metadata,omitempty"`
	DisableReuse   *bool   `json:"disable_reuse,omitempty"`
}

type _OverrideEndpointOptions struct {
	OnDemand *bool `json:"on_demand,omitempty"`
}

type OverrideEndpointOptions _OverrideEndpointOptions

func (o *OverrideEndpointOptions) UnmarshalJSON(content []byte) error {
	return json.UnmarshalDisallowUnknownFields(content, (*_OverrideEndpointOptions)(o))
}

func (o OverrideEndpointOptions) DescribeSchema(builder schema.Builder) (*schema.Node, error) {
	return builder.Define("OverrideEndpointOptions", func() (*schema.Node, error) {
		node := schema.StrictObject()
		err := builder.FlattenStruct(node, reflect.TypeFor[_OverrideEndpointOptions]())
		if err != nil {
			return nil, err
		}
		return node, nil
	})
}

type OverrideDialerOptions struct {
	Detour               *string                            `json:"detour,omitempty" reference:"outbound"`
	BindInterface        *string                            `json:"bind_interface,omitempty"`
	Inet4BindAddress     *BindAddress                       `json:"inet4_bind_address,omitempty"`
	Inet6BindAddress     *BindAddress                       `json:"inet6_bind_address,omitempty"`
	ProtectPath          *string                            `json:"protect_path,omitempty"`
	RoutingMark          *FwMark                            `json:"routing_mark,omitempty"`
	ReuseAddr            *bool                              `json:"reuse_addr,omitempty"`
	ConnectTimeout       *badoption.Duration                `json:"connect_timeout,omitempty"`
	TCPFastOpen          *bool                              `json:"tcp_fast_open,omitempty"`
	TCPMultiPath         *bool                              `json:"tcp_multi_path,omitempty"`
	TCPKeepAlive         *badoption.Duration                `json:"tcp_keep_alive,omitempty"`
	TCPKeepAliveInterval *badoption.Duration                `json:"tcp_keep_alive_interval,omitempty"`
	UDPGSO               *bool                              `json:"udp_gso,omitempty"`
	UDPFragment          *bool                              `json:"udp_fragment,omitempty"`
	DomainResolver       *DomainResolveOptions              `json:"domain_resolver,omitempty"`
	NetworkStrategy      *NetworkStrategy                   `json:"network_strategy,omitempty"`
	NetworkType          *badoption.Listable[InterfaceType] `json:"network_type,omitempty"`
	FallbackNetworkType  *badoption.Listable[InterfaceType] `json:"fallback_network_type,omitempty"`
	FallbackDelay        *badoption.Duration                `json:"fallback_delay,omitempty"`

	TCPKeepAliveCount   *int  `json:"tcp_keep_alive_count,omitempty"`
	DisableTCPKeepAlive *bool `json:"disable_tcp_keep_alive,omitempty"`

	// Deprecated: migrated to domain resolver
	DomainStrategy *DomainStrategy `json:"domain_strategy,omitempty" schema:"omit"`
}

type _OverrideTLSOptions struct {
	Enabled                    *bool                                `json:"enabled,omitempty"`
	DisableSNI                 *bool                                `json:"disable_sni,omitempty"`
	ServerName                 *string                              `json:"server_name,omitempty"`
	CertificateServerName      *string                              `json:"certificate_server_name,omitempty"`
	Insecure                   *bool                                `json:"insecure,omitempty"`
	ALPN                       *badoption.Listable[string]          `json:"alpn,omitempty"`
	MinVersion                 *string                              `json:"min_version,omitempty"`
	MaxVersion                 *string                              `json:"max_version,omitempty"`
	CipherSuites               *badoption.Listable[string]          `json:"cipher_suites,omitempty"`
	CurvePreferences           *badoption.Listable[CurvePreference] `json:"curve_preferences,omitempty"`
	Certificate                *badoption.Listable[string]          `json:"certificate,omitempty"`
	CertificatePath            *string                              `json:"certificate_path,omitempty"`
	CertificatePublicKeySHA256 *badoption.Listable[[]byte]          `json:"certificate_public_key_sha256,omitempty"`
	ClientCertificate          *badoption.Listable[string]          `json:"client_certificate,omitempty"`
	ClientCertificatePath      *string                              `json:"client_certificate_path,omitempty"`
	ClientKey                  *badoption.Listable[string]          `json:"client_key,omitempty"`
	ClientKeyPath              *string                              `json:"client_key_path,omitempty"`
	CertificatePinSHA256       *string                              `json:"certificate_pin_sha256,omitempty"`
	Fragment                   *TLSFragment                         `json:"fragment,omitempty"`
	FragmentFallbackDelay      *badoption.Duration                  `json:"fragment_fallback_delay,omitempty"`
	KernelTx                   *bool                                `json:"kernel_tx,omitempty"`
	KernelRx                   *bool                                `json:"kernel_rx,omitempty"`
	ECH                        *OverrideECHOptions                  `json:"ech,omitempty"`
	UTLS                       *OverrideUTLSOptions                 `json:"utls,omitempty"`
	Reality                    *OverrideRealityOptions              `json:"reality,omitempty"`
}

type OverrideTLSOptions _OverrideTLSOptions

func (o *OverrideTLSOptions) UnmarshalJSONContext(ctx context.Context, data []byte) error {
	options := struct {
		*_OverrideTLSOptions
		RecordFragment *bool `json:"record_fragment,omitempty"`
	}{_OverrideTLSOptions: (*_OverrideTLSOptions)(o)}
	err := json.UnmarshalContextDisallowUnknownFields(ctx, data, &options)
	if err != nil {
		return err
	}
	if options.RecordFragment != nil {
		if *options.RecordFragment {
			var fragment TLSFragment
			if o.Fragment != nil {
				fragment = *o.Fragment
			}
			err = fragment.mergeRecordFragment(ctx, true, "")
			if err != nil {
				return err
			}
			o.Fragment = &fragment
		} else if o.Fragment == nil {
			var disabled TLSFragment
			o.Fragment = &disabled
		}
	}
	return nil
}

func (o OverrideTLSOptions) DescribeSchema(builder schema.Builder) (*schema.Node, error) {
	return builder.Define("OverrideTLSOptions", func() (*schema.Node, error) {
		node := schema.StrictObject()
		err := builder.FlattenStruct(node, reflect.TypeFor[OverrideTLSOptions]())
		if err != nil {
			return nil, err
		}
		return node, nil
	})
}

type OverrideECHOptions struct {
	Enabled    *bool                       `json:"enabled,omitempty"`
	Config     *badoption.Listable[string] `json:"config,omitempty"`
	ConfigPath *string                     `json:"config_path,omitempty"`

	// Deprecated: not supported by stdlib
	PQSignatureSchemesEnabled *bool `json:"pq_signature_schemes_enabled,omitempty"`
	// Deprecated: added by fault
	DynamicRecordSizingDisabled *bool `json:"dynamic_record_sizing_disabled,omitempty"`
}

type OverrideUTLSOptions struct {
	Enabled     *bool   `json:"enabled,omitempty"`
	Fingerprint *string `json:"fingerprint,omitempty"`
}

type OverrideRealityOptions struct {
	Enabled   *bool   `json:"enabled,omitempty"`
	PublicKey *string `json:"public_key,omitempty"`
	ShortID   *string `json:"short_id,omitempty"`
}
