package option

import (
	"bytes"
	"context"
	"net/netip"
	"reflect"
	"slices"
	"strings"

	"github.com/sagernet/sing-box/schema"
	E "github.com/sagernet/sing/common/exceptions"
	"github.com/sagernet/sing/common/json"
	"github.com/sagernet/sing/common/json/badjson"
	"github.com/sagernet/sing/common/json/badoption"
)

type MASQUEEndpointOptions struct {
	TCPCongestionControl TCPCongestionControl  `json:"tcp_congestion_control,omitempty" enum:"reno,cubic,bbr"`
	InnerDomainResolver  *DomainResolveOptions `json:"inner_domain_resolver,omitempty"`
	System               bool                  `json:"system,omitempty"`
	GSO                  *bool                 `json:"gso,omitempty"`
	Name                 string                `json:"name,omitempty"`
	MTU                  uint32                `json:"mtu,omitempty"`
	UDPMapping           UDPNATBehavior        `json:"udp_mapping,omitempty"`
	UDPFiltering         UDPNATBehavior        `json:"udp_filtering,omitempty"`
	UDPNATMax            uint32                `json:"udp_nat_max,omitempty"`
}

func (o *MASQUEEndpointOptions) TakeInnerDomainResolverOptions() *DomainResolveOptions {
	return o.InnerDomainResolver
}

type _MASQUEWarpOptions struct {
	Enabled       bool   `json:"enabled,omitempty"`
	PrivateKey    string `json:"private_key,omitempty"`
	PeerPublicKey string `json:"peer_public_key,omitempty"`
}

type MASQUEWarpOptions _MASQUEWarpOptions

func (o *MASQUEWarpOptions) UnmarshalJSONContext(ctx context.Context, content []byte) error {
	return json.UnmarshalContextDisallowUnknownFields(ctx, content, (*_MASQUEWarpOptions)(o))
}

func (o MASQUEWarpOptions) DescribeSchema(builder schema.Builder) (*schema.Node, error) {
	return builder.Define("MASQUEWarpOptions", func() (*schema.Node, error) {
		node := schema.StrictObject()
		err := builder.FlattenStruct(node, reflect.TypeFor[_MASQUEWarpOptions]())
		if err != nil {
			return nil, err
		}
		return node, nil
	})
}

type _MASQUEClientEndpointOptions struct {
	H3CongestionControl H3CongestionControl `json:"h3_congestion_control,omitempty" enum:"new_reno,cubic,bbr,none"`
	DialerOptions
	ServerOptions
	MASQUEEndpointOptions
	Username string `json:"username,omitempty"`
	Password string `json:"password,omitempty"`
	OutboundTLSOptionsContainer
	Protocol                string                           `json:"protocol,omitempty"`
	Path                    string                           `json:"path,omitempty"`
	Headers                 badoption.HTTPHeader             `json:"headers,omitempty"`
	Version                 int                              `json:"version,omitempty" enum:"0,1,2,3"`
	DisableVersionFallback  bool                             `json:"disable_version_fallback,omitempty"`
	HTTP2ConnectMode        string                           `json:"http2_connect_mode,omitempty" enum:"extended,plain"`
	CapsuleIncludeContextID *bool                            `json:"capsule_include_context_id,omitempty"`
	Address                 badoption.Listable[netip.Prefix] `json:"address,omitempty"`
	AddressMode             string                           `json:"address_mode,omitempty" enum:"static,request"`
	AdvertiseRoutes         []netip.Prefix                   `json:"advertise_routes,omitempty"`
	Warp                    *MASQUEWarpOptions               `json:"warp,omitempty"`
	UDPTimeout              badoption.Duration               `json:"udp_timeout,omitempty"`
	OnDemand                bool                             `json:"on_demand,omitempty"`
	HTTP2Options            HTTP2Options                     `json:"-"`
	HTTP3Options            QUICOptions                      `json:"-"`
}

type MASQUEClientEndpointOptions _MASQUEClientEndpointOptions

func (o MASQUEClientEndpointOptions) ResolvedVersion() int {
	if o.Version == 0 {
		return 3
	}
	return o.Version
}

func (o MASQUEClientEndpointOptions) MarshalJSON() ([]byte, error) {
	variant := httpVersionVariant(o.ResolvedVersion(), o.HTTP2Options, o.HTTP3Options)
	if variant == nil {
		return json.Marshal(_MASQUEClientEndpointOptions(o))
	}
	return badjson.MarshallObjects(_MASQUEClientEndpointOptions(o), variant)
}

func (o *MASQUEClientEndpointOptions) Validate() error {
	if err := o.TCPCongestionControl.Validate(); err != nil {
		return err
	}
	if err := o.H3CongestionControl.Validate([]int{o.ResolvedVersion()}, true); err != nil {
		return err
	}
	warpEnabled := o.Warp != nil && o.Warp.Enabled
	switch o.AddressMode {
	case "", "static", "request":
	default:
		return E.New("unknown address_mode: ", o.AddressMode)
	}
	if o.AddressMode != "" && len(o.Address) == 0 {
		return E.New("address_mode requires address")
	}
	requestAddressMode := !warpEnabled && o.AddressMode == "request"
	var hasStaticV4, hasStaticV6 bool
	for _, prefix := range o.Address {
		if !prefix.IsValid() || prefix.Addr().IsUnspecified() || prefix.Addr().Zone() != "" {
			return E.New("invalid address: ", prefix)
		}
		if requestAddressMode {
			if prefix.Addr().Is4In6() {
				return E.New("invalid address: ", prefix)
			}
			if prefix.Addr().Is4() {
				if hasStaticV4 {
					return E.New("multiple IPv4 addresses are not supported")
				}
				hasStaticV4 = true
			} else {
				if hasStaticV6 {
					return E.New("multiple IPv6 addresses are not supported")
				}
				hasStaticV6 = true
			}
		}
	}
	if warpEnabled {
		version := o.ResolvedVersion()
		if version != 2 && version != 3 {
			return E.New("warp only supports HTTP version 2 or 3")
		}
		if len(o.Address) == 0 {
			return E.New("warp requires address")
		}
		if o.Username != "" || o.Password != "" {
			return E.New("warp does not support username or password")
		}
		if o.Protocol != "" {
			return E.New("warp does not support protocol")
		}
		if o.HTTP2ConnectMode != "" {
			return E.New("warp does not support http2_connect_mode")
		}
		if o.CapsuleIncludeContextID != nil {
			return E.New("warp does not support capsule_include_context_id")
		}
		if o.AddressMode != "" {
			return E.New("warp does not support address_mode")
		}
		if version == 2 && len(o.AdvertiseRoutes) > 0 {
			return E.New("warp HTTP/2 does not support advertise_routes")
		}
		if strings.TrimSpace(o.Warp.PrivateKey) == "" {
			return E.New("warp requires private_key")
		}
		hasNonEmptyBytes := func(list [][]byte) bool {
			return slices.ContainsFunc(list, func(b []byte) bool { return len(b) > 0 })
		}
		hasPeerPubKey := strings.TrimSpace(o.Warp.PeerPublicKey) != ""
		hasTLSInsecure := o.TLS != nil && o.TLS.Insecure
		hasTLSHashPin := o.TLS != nil && (hasNonEmptyBytes(o.TLS.CertificateSHA256) || hasNonEmptyBytes(o.TLS.CertificatePublicKeySHA256))
		if o.TLS != nil {
			if o.TLS.Engine != "" && o.TLS.Engine != "go" {
				return E.New("warp requires go TLS engine")
			}
			if o.TLS.Reality != nil && o.TLS.Reality.Enabled {
				return E.New("warp does not support reality")
			}
			if version == 3 && o.TLS.UTLS != nil && o.TLS.UTLS.Enabled {
				return E.New("warp HTTP/3 does not support utls")
			}
			if len(o.TLS.ClientCertificate) > 0 || o.TLS.ClientCertificatePath != "" || len(o.TLS.ClientKey) > 0 || o.TLS.ClientKeyPath != "" {
				return E.New("warp private_key conflicts with tls client_certificate or client_key")
			}
		}
		if hasPeerPubKey {
			if o.TLS != nil && (len(o.TLS.Certificate) > 0 || o.TLS.CertificatePath != "" || len(o.TLS.CertificateSHA256) > 0 || len(o.TLS.CertificatePublicKeySHA256) > 0 || o.TLS.CertificatePinSHA256 != "") {
				return E.New("warp peer_public_key conflicts with tls certificate or certificate pin options")
			}
		} else if hasTLSHashPin {
			if len(o.TLS.Certificate) > 0 || o.TLS.CertificatePath != "" || o.TLS.CertificatePinSHA256 != "" {
				return E.New("tls certificate hash pin conflicts with certificate, certificate_path, or certificate_pin_sha256")
			}
		} else if !hasTLSInsecure {
			return E.New("warp requires peer_public_key unless tls.insecure or tls certificate hash pin is set")
		}
	}
	return nil
}

func (o *MASQUEClientEndpointOptions) UnmarshalJSONContext(ctx context.Context, content []byte) error {
	err := json.UnmarshalContext(ctx, content, (*_MASQUEClientEndpointOptions)(o))
	if err != nil {
		return err
	}
	if err := o.Validate(); err != nil {
		return err
	}
	return unmarshalHTTPVersionOptions(ctx, content, (*_MASQUEClientEndpointOptions)(o), o.ResolvedVersion(), &o.HTTP2Options, &o.HTTP3Options)
}

func (o MASQUEClientEndpointOptions) DescribeSchema(builder schema.Builder) (*schema.Node, error) {
	node := schema.StrictObject()
	err := builder.FlattenStruct(node, reflect.TypeFor[MASQUEClientEndpointOptions]())
	if err != nil {
		return nil, err
	}
	err = builder.FlattenStruct(node, reflect.TypeFor[QUICOptions]())
	if err != nil {
		return nil, err
	}
	describeH3Congestion(node, false, true)
	describeMASQUEWarp(node)
	return node, nil
}

func describeMASQUEWarp(node *schema.Node) {
	nonBlankString := &schema.Node{Type: "string", Pattern: `\S`}
	emptyArray := &schema.Node{Enum: []any{[]any{}}}
	nonEmptyListableString := schema.AnyOf(
		nonBlankString,
		&schema.Node{Type: "array", Contains: nonBlankString},
	)
	nonEmptyListableBytes := schema.AnyOf(
		nonBlankString,
		&schema.Node{
			Type: "array",
			Contains: schema.AnyOf(
				nonBlankString,
				&schema.Node{Type: "integer"},
				&schema.Node{Type: "array", Contains: &schema.Node{Type: "integer"}},
			),
		},
	)
	nodeMap := func(pairs ...any) *badjson.TypedMap[string, *schema.Node] {
		m := new(badjson.TypedMap[string, *schema.Node])
		for i := 0; i < len(pairs); i += 2 {
			m.Put(pairs[i].(string), pairs[i+1].(*schema.Node))
		}
		return m
	}

	warpEnabledIf := &schema.Node{
		Properties: nodeMap(
			"warp", &schema.Node{
				Properties: nodeMap("enabled", &schema.Node{Const: true}),
				Required:   []string{"enabled"},
			},
		),
		Required: []string{"warp"},
	}

	warpThen := &schema.Node{
		Required: []string{"address"},
		Properties: nodeMap(
			"version", &schema.Node{Enum: []any{0, 2, 3}},
			"address", nonEmptyListableString,
			"username", &schema.Node{Const: ""},
			"password", &schema.Node{Const: ""},
			"protocol", &schema.Node{Const: ""},
			"http2_connect_mode", &schema.Node{Const: ""},
			"capsule_include_context_id", &schema.Node{Type: "null"},
			"address_mode", &schema.Node{Const: ""},
			"warp", &schema.Node{
				Properties: nodeMap("private_key", nonBlankString),
				Required:   []string{"private_key"},
			},
			"tls", &schema.Node{
				Properties: nodeMap(
					"engine", &schema.Node{Const: "go"},
					"reality", &schema.Node{Properties: nodeMap("enabled", &schema.Node{Const: false})},
					"client_certificate", emptyArray,
					"client_certificate_path", &schema.Node{Const: ""},
					"client_key", emptyArray,
					"client_key_path", &schema.Node{Const: ""},
				),
			},
		),
		AnyOf: []*schema.Node{
			{
				Properties: nodeMap(
					"warp", &schema.Node{
						Properties: nodeMap("peer_public_key", nonBlankString),
						Required:   []string{"peer_public_key"},
					},
				),
			},
			{
				Required: []string{"tls"},
				Properties: nodeMap(
					"tls", &schema.Node{
						Properties: nodeMap("insecure", &schema.Node{Const: true}),
						Required:   []string{"insecure"},
					},
				),
			},
			{
				Required: []string{"tls"},
				Properties: nodeMap(
					"tls", &schema.Node{
						Properties: nodeMap("certificate_public_key_sha256", nonEmptyListableBytes),
						Required:   []string{"certificate_public_key_sha256"},
					},
				),
			},
			{
				Required: []string{"tls"},
				Properties: nodeMap(
					"tls", &schema.Node{
						Properties: nodeMap("certificate_sha256", nonEmptyListableBytes),
						Required:   []string{"certificate_sha256"},
					},
				),
			},
		},
		AllOf: []*schema.Node{
			{
				If: &schema.Node{
					Properties: nodeMap("version", &schema.Node{Const: 2}),
					Required:   []string{"version"},
				},
				Then: &schema.Node{
					Properties: nodeMap("advertise_routes", emptyArray),
				},
			},
			{
				If: &schema.Node{
					Properties: nodeMap("version", &schema.Node{Enum: []any{0, 3}}),
				},
				Then: &schema.Node{
					Properties: nodeMap(
						"tls", &schema.Node{
							Properties: nodeMap(
								"utls", &schema.Node{
									Properties: nodeMap("enabled", &schema.Node{Const: false}),
								},
							),
						},
					),
				},
			},
			{
				If: &schema.Node{
					Properties: nodeMap(
						"warp", &schema.Node{
							Properties: nodeMap("peer_public_key", nonBlankString),
							Required:   []string{"peer_public_key"},
						},
					),
				},
				Then: &schema.Node{
					Properties: nodeMap(
						"tls", &schema.Node{
							Properties: nodeMap(
								"certificate", emptyArray,
								"certificate_path", &schema.Node{Const: ""},
								"certificate_sha256", emptyArray,
								"certificate_public_key_sha256", emptyArray,
								"certificate_pin_sha256", &schema.Node{Const: ""},
							),
						},
					),
				},
			},
			{
				If: &schema.Node{
					Required: []string{"tls"},
					Properties: nodeMap(
						"tls", schema.AnyOf(
							&schema.Node{
								Required:   []string{"certificate_public_key_sha256"},
								Properties: nodeMap("certificate_public_key_sha256", nonEmptyListableBytes),
							},
							&schema.Node{
								Required:   []string{"certificate_sha256"},
								Properties: nodeMap("certificate_sha256", nonEmptyListableBytes),
							},
						),
					),
				},
				Then: &schema.Node{
					Properties: nodeMap(
						"tls", &schema.Node{
							Properties: nodeMap(
								"certificate", emptyArray,
								"certificate_path", &schema.Node{Const: ""},
								"certificate_pin_sha256", &schema.Node{Const: ""},
							),
						},
					),
				},
			},
		},
	}

	node.AllOf = append(node.AllOf,
		&schema.Node{
			If:   warpEnabledIf,
			Then: warpThen,
		},
		&schema.Node{
			If: &schema.Node{
				Properties: nodeMap("address_mode", nonBlankString),
				Required:   []string{"address_mode"},
			},
			Then: &schema.Node{
				Required:   []string{"address"},
				Properties: nodeMap("address", nonEmptyListableString),
			},
		},
	)
}

type _MASQUEServerUser struct {
	Username string                         `json:"username"`
	Password string                         `json:"password"`
	Address  badoption.Listable[netip.Addr] `json:"address,omitempty"`
}

type MASQUEServerUser _MASQUEServerUser

func (u *MASQUEServerUser) UnmarshalJSONContext(ctx context.Context, content []byte) error {
	var raw map[string]json.RawMessage
	if err := json.UnmarshalContext(ctx, content, &raw); err == nil {
		for key, addrRaw := range raw {
			if !strings.EqualFold(key, "address") {
				continue
			}
			trimmed := bytes.TrimSpace(addrRaw)
			if bytes.Equal(trimmed, []byte("null")) {
				return E.New("invalid address: null")
			}
			if len(trimmed) > 0 && trimmed[0] == '[' {
				var items []json.RawMessage
				if err := json.UnmarshalContext(ctx, trimmed, &items); err == nil {
					for _, item := range items {
						if bytes.Equal(bytes.TrimSpace(item), []byte("null")) {
							return E.New("invalid address: null")
						}
					}
				}
			}
		}
	}
	return json.UnmarshalContextDisallowUnknownFields(ctx, content, (*_MASQUEServerUser)(u))
}

func (u MASQUEServerUser) DescribeSchema(builder schema.Builder) (*schema.Node, error) {
	return builder.Define("MASQUEServerUser", func() (*schema.Node, error) {
		node := schema.StrictObject()
		err := builder.FlattenStruct(node, reflect.TypeFor[_MASQUEServerUser]())
		if err != nil {
			return nil, err
		}
		return node, nil
	})
}

type _MASQUEServerEndpointOptions struct {
	H3CongestionControl H3CongestionControl `json:"h3_congestion_control,omitempty" enum:"new_reno,cubic,bbr,none"`
	ListenOptions
	MASQUEEndpointOptions
	Users   []MASQUEServerUser      `json:"users,omitempty"`
	Version badoption.Listable[int] `json:"version,omitempty" enum:"1,2,3"`
	InboundTLSOptionsContainer
	Path            string                           `json:"path,omitempty"`
	Address         badoption.Listable[netip.Prefix] `json:"address"`
	AdvertiseRoutes []netip.Prefix                   `json:"advertise_routes,omitempty"`
	HTTP2Options    HTTP2Options                     `json:"-"`
	HTTP3Options    QUICOptions                      `json:"-"`
}

type MASQUEServerEndpointOptions _MASQUEServerEndpointOptions

func (o MASQUEServerEndpointOptions) Versions() []int {
	if len(o.Version) > 0 {
		return o.Version
	}
	return []int{1, 2, 3}
}

func (o MASQUEServerEndpointOptions) MarshalJSON() ([]byte, error) {
	variant := httpVersionsVariant(o.Versions(), o.HTTP2Options, o.HTTP3Options)
	if variant == nil {
		return json.Marshal(_MASQUEServerEndpointOptions(o))
	}
	return badjson.MarshallObjects(_MASQUEServerEndpointOptions(o), variant)
}

func (o *MASQUEServerEndpointOptions) UnmarshalJSONContext(ctx context.Context, content []byte) error {
	err := json.UnmarshalContext(ctx, content, (*_MASQUEServerEndpointOptions)(o))
	if err != nil {
		return err
	}
	if err := o.H3CongestionControl.Validate(o.Versions(), true); err != nil {
		return err
	}
	return unmarshalHTTPVersionsOptions(ctx, content, (*_MASQUEServerEndpointOptions)(o), o.Versions(), &o.HTTP2Options, &o.HTTP3Options)
}

func (o MASQUEServerEndpointOptions) DescribeSchema(builder schema.Builder) (*schema.Node, error) {
	node := schema.StrictObject()
	err := builder.FlattenStruct(node, reflect.TypeFor[MASQUEServerEndpointOptions]())
	if err != nil {
		return nil, err
	}
	err = builder.FlattenStruct(node, reflect.TypeFor[QUICOptions]())
	if err != nil {
		return nil, err
	}
	describeH3Congestion(node, true, true)
	return node, nil
}
