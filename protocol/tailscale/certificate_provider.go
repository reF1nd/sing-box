//go:build with_tailscale

package tailscale

import (
	"context"
	"crypto/tls"
	"net"
	"net/http"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/adapter/certificate"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing-tailscale"
	E "github.com/sagernet/sing/common/exceptions"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"github.com/sagernet/sing/service"
)

func RegisterCertificateProvider(registry *certificate.Registry) {
	certificate.Register[option.TailscaleCertificateProviderOptions](registry, C.TypeTailscale, NewCertificateProvider)
}

var (
	_ adapter.CertificateProviderService = (*CertificateProvider)(nil)
	_ adapter.Referrer                   = (*CertificateProvider)(nil)
)

type CertificateProvider struct {
	certificate.Adapter
	endpointTag     string
	outboundManager adapter.OutboundManager
	endpoint        *Endpoint
}

func NewCertificateProvider(ctx context.Context, _ log.ContextLogger, tag string, options option.TailscaleCertificateProviderOptions) (adapter.CertificateProviderService, error) {
	if options.Endpoint == "" {
		return nil, E.New("missing tailscale endpoint tag")
	}
	return &CertificateProvider{
		Adapter:         certificate.NewAdapter(C.TypeTailscale, tag),
		endpointTag:     options.Endpoint,
		outboundManager: service.FromContext[adapter.OutboundManager](ctx),
	}, nil
}

func (p *CertificateProvider) References() ([]string, []string) {
	return []string{p.endpointTag}, nil
}

func (p *CertificateProvider) Start(stage adapter.StartStage, scope *adapter.Scope) error {
	if stage != adapter.StartStateInitialize {
		return nil
	}
	rawEndpoint, loaded := p.outboundManager.Outbound(p.endpointTag)
	if !loaded {
		return E.New("endpoint not found: ", p.endpointTag)
	}
	endpoint, isTailscale := rawEndpoint.(*Endpoint)
	if !isTailscale {
		return E.New("endpoint is not Tailscale: ", p.endpointTag)
	}
	p.endpoint = endpoint
	return nil
}

func (p *CertificateProvider) GetCertificate(clientHello *tls.ClientHelloInfo) (*tls.Certificate, error) {
	if clientHello.ServerName == "" {
		return nil, E.New("missing SNI server name")
	}
	if p.endpoint == nil {
		return nil, tailscale.ErrNotReady
	}
	ctx, cancel := context.WithTimeout(clientHello.Context(), time.Minute)
	defer cancel()
	if p.endpoint != nil {
		release, err := p.endpoint.AcquireOnDemandActivity(ctx)
		if err != nil {
			return nil, err
		}
		defer release()
	}
	if err := p.endpoint.waitReady(ctx, M.Socksaddr{}, false); err != nil {
		return nil, err
	}
	certificates := p.endpoint.certificates
	if certificates == nil {
		return nil, tailscale.ErrNotReady
	}
	pair, err := certificates.Get(ctx, clientHello.ServerName, 0)
	if err != nil {
		return nil, err
	}
	return &pair.Certificate, nil
}

func newCertificateHTTPTransport(controlDialer N.Dialer, tlsConfig *tls.Config) *http.Transport {
	var clonedTLSConfig *tls.Config
	if tlsConfig != nil {
		clonedTLSConfig = tlsConfig.Clone()
	}
	return &http.Transport{
		ForceAttemptHTTP2: true,
		DialContext: func(ctx context.Context, network, address string) (net.Conn, error) {
			return controlDialer.DialContext(ctx, network, M.ParseSocksaddr(address))
		},
		TLSClientConfig: clonedTLSConfig,
	}
}
