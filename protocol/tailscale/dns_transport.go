//go:build with_tailscale

package tailscale

import (
	"context"
	"net/http"
	"net/netip"
	"os"
	"slices"
	"strings"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/common/tls"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/dns"
	"github.com/sagernet/sing-box/dns/transport"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing-tailscale"
	"github.com/sagernet/sing/common"
	E "github.com/sagernet/sing/common/exceptions"
	"github.com/sagernet/sing/common/logger"
	M "github.com/sagernet/sing/common/metadata"
	"github.com/sagernet/sing/service"

	mDNS "github.com/miekg/dns"
)

var (
	_ adapter.DNSTransportWithPreferredDomain = (*DNSTransport)(nil)
	_ adapter.DNSTransportWithConfiguration   = (*DNSTransport)(nil)
)

func RegistryTransport(registry *dns.TransportRegistry) {
	dns.RegisterTransport[option.TailscaleDNSServerOptions](registry, C.DNSTypeTailscale, NewDNSTransport)
}

type DNSTransport struct {
	dns.TransportAdapter
	logger                 logger.ContextLogger
	endpointTag            string
	acceptDefaultResolvers bool
	acceptSearchDomain     bool
	endpointManager        adapter.EndpointManager
	endpoint               *Endpoint
}

func NewDNSTransport(ctx context.Context, logger log.ContextLogger, tag string, options option.TailscaleDNSServerOptions) (adapter.DNSTransport, error) {
	if options.Endpoint == "" {
		return nil, E.New("missing tailscale endpoint tag")
	}
	return &DNSTransport{
		TransportAdapter:       dns.NewTransportAdapter(C.DNSTypeTailscale, tag, nil),
		logger:                 logger,
		endpointTag:            options.Endpoint,
		acceptDefaultResolvers: options.AcceptDefaultResolvers,
		acceptSearchDomain:     options.AcceptSearchDomain,
		endpointManager:        service.FromContext[adapter.EndpointManager](ctx),
	}, nil
}

func (t *DNSTransport) Start(stage adapter.StartStage, scope *adapter.Scope) error {
	if stage != adapter.StartStateInitialize {
		return nil
	}
	rawEndpoint, loaded := t.endpointManager.Get(t.endpointTag)
	if !loaded {
		return E.New("endpoint not found: ", t.endpointTag)
	}
	endpoint, isTailscale := rawEndpoint.(*Endpoint)
	if !isTailscale {
		return E.New("endpoint is not Tailscale: ", t.endpointTag)
	}
	t.endpoint = endpoint
	return nil
}

func (t *DNSTransport) References() ([]string, []string) {
	return []string{t.endpointTag}, nil
}

func (t *DNSTransport) Reset() {
	t.endpoint.resetResolvers()
}

func (t *DNSTransport) Raw() bool {
	return true
}

func (t *DNSTransport) ServerAddresses() []netip.Addr {
	var addresses []netip.Addr
	for _, resolver := range t.endpoint.client.Snapshot().DNS.Resolvers() {
		if resolver.Server.IsIP() {
			addresses = append(addresses, resolver.Server.Addr)
		}
	}
	return common.Uniq(addresses)
}

func (t *DNSTransport) SearchDomains() []string {
	return t.endpoint.client.Snapshot().DNS.SearchDomains
}

func (t *DNSTransport) PreferredDomain(domain string) bool {
	return t.endpoint.client.Snapshot().DNS.Preferred(domain, t.acceptSearchDomain)
}

func (t *DNSTransport) Exchange(ctx context.Context, message *mDNS.Msg) (*mDNS.Msg, error) {
	done := make(chan struct{})
	var (
		response *mDNS.Msg
		err      error
	)
	t.ExchangeAsync(ctx, message, func(callbackResponse *mDNS.Msg, callbackErr error) {
		response = callbackResponse
		err = callbackErr
		close(done)
	})
	<-done
	return response, err
}

func (t *DNSTransport) ExchangeAsync(ctx context.Context, message *mDNS.Msg, callback func(response *mDNS.Msg, err error)) {
	if len(message.Question) != 1 {
		callback(nil, os.ErrInvalid)
		return
	}
	if t.endpoint != nil && t.endpoint.onDemand {
		release, ok := t.endpoint.onDemandCtrl.TryAcquire()
		if !ok || !t.endpoint.isReadyForDestination(t.endpoint.currentSnapshot(), M.Socksaddr{}, false) {
			go func() {
				if !ok {
					var acquireErr error
					release, acquireErr = t.endpoint.onDemandCtrl.Acquire(ctx)
					if acquireErr != nil {
						callback(nil, acquireErr)
						return
					}
				}
				if !t.endpoint.isReadyForDestination(t.endpoint.currentSnapshot(), M.Socksaddr{}, false) {
					if err := t.endpoint.waitReady(ctx, M.Socksaddr{}, false); err != nil {
						release()
						callback(nil, err)
						return
					}
				}
				t.exchangeReadyAsync(ctx, message, func(response *mDNS.Msg, err error) {
					release()
					callback(response, err)
				})
			}()
			return
		}
		t.exchangeReadyAsync(ctx, message, func(response *mDNS.Msg, err error) {
			release()
			callback(response, err)
		})
		return
	}
	if t.endpoint != nil && !t.endpoint.isReadyForDestination(t.endpoint.client.Snapshot(), M.Socksaddr{}, false) {
		go func() {
			if err := t.endpoint.waitReady(ctx, M.Socksaddr{}, false); err != nil {
				callback(nil, err)
				return
			}
			t.exchangeReadyAsync(ctx, message, callback)
		}()
		return
	}
	t.exchangeReadyAsync(ctx, message, callback)
}

func (t *DNSTransport) exchangeReadyAsync(ctx context.Context, message *mDNS.Msg, callback func(response *mDNS.Msg, err error)) {
	config := t.endpoint.client.Snapshot().DNS
	if t.acceptSearchDomain && mDNS.CountLabel(message.Question[0].Name) == 1 {
		t.exchangeWithSearchDomains(ctx, config, message, callback)
		return
	}
	t.exchangeOnce(ctx, config, message, t.acceptDefaultResolvers, callback)
}

func (t *DNSTransport) exchangeWithSearchDomains(ctx context.Context, config *tailscale.DNS, message *mDNS.Msg, callback func(response *mDNS.Msg, err error)) {
	originalQuestion := message.Question[0]
	searchNames := config.SearchNames(originalQuestion.Name, true)
	if len(searchNames) == 0 {
		callback(nil, dns.RcodeNameError)
		return
	}
	exchangers := common.Map(searchNames, func(expandedName string) transport.AsyncExchanger {
		return func(exchangeCtx context.Context, exchangeCallback func(response *mDNS.Msg, err error)) {
			question := originalQuestion
			question.Name = expandedName
			rewritten := *message
			rewritten.Question = []mDNS.Question{question}
			t.exchangeOnce(exchangeCtx, config, &rewritten, false, func(response *mDNS.Msg, err error) {
				if err == nil {
					restoreOriginalQuestion(response, expandedName, originalQuestion)
				}
				exchangeCallback(response, err)
			})
		}
	})
	transport.ExchangeSequential(ctx, exchangers, func(response *mDNS.Msg, err error) bool {
		return err == nil && response.Rcode != mDNS.RcodeNameError
	}, callback)
}

// RFC 1035 §4.1.1 requires the response Question to match the request byte-for-byte,
// and stub resolvers discard Answer RRs whose owner name does not match the question.
func restoreOriginalQuestion(response *mDNS.Msg, expandedName string, originalQuestion mDNS.Question) {
	response.Question = []mDNS.Question{originalQuestion}
	for _, rr := range response.Answer {
		if strings.EqualFold(rr.Header().Name, expandedName) {
			rr.Header().Name = originalQuestion.Name
		}
	}
}

func (t *DNSTransport) exchangeOnce(ctx context.Context, config *tailscale.DNS, message *mDNS.Msg, useDefault bool, callback func(response *mDNS.Msg, err error)) {
	response, resolvers := config.Exchange(message, useDefault)
	if response != nil {
		callback(response, nil)
		return
	}
	transports := t.endpoint.resolverTransports(config, resolvers)
	exchangers := common.Map(transports, func(resolver adapter.DNSTransport) transport.AsyncExchanger {
		return func(ctx context.Context, callback func(response *mDNS.Msg, err error)) {
			resolver.ExchangeAsync(ctx, message, callback)
		}
	})
	transport.ExchangeSequential(ctx, exchangers, nil, callback)
}

type resolverTransport struct {
	transport adapter.DNSTransport
	scope     *adapter.Scope
}

func (t *Endpoint) resolverTransports(config *tailscale.DNS, resolvers []*tailscale.Resolver) []adapter.DNSTransport {
	t.resolverAccess.Lock()
	defer t.resolverAccess.Unlock()
	if t.resolverDNS != config {
		active := config.Resolvers()
		for resolver, entry := range t.resolvers {
			if !slices.Contains(active, resolver) {
				entry.scope.Close()
				delete(t.resolvers, resolver)
			}
		}
		t.resolverDNS = config
	}
	transports := make([]adapter.DNSTransport, 0, len(resolvers))
	for _, resolver := range resolvers {
		entry, loaded := t.resolvers[resolver]
		if !loaded {
			var err error
			entry, err = t.newResolverTransport(resolver)
			if err != nil {
				t.logger.Error(E.Cause(err, "create DNS resolver ", resolver))
				continue
			}
			t.resolvers[resolver] = entry
		}
		transports = append(transports, entry.transport)
	}
	return transports
}

func (t *Endpoint) newResolverTransport(resolver *tailscale.Resolver) (*resolverTransport, error) {
	transportAdapter := t.magicDNS.TransportAdapter
	var dnsTransport adapter.DNSTransport
	if resolver.URL != nil {
		var tlsConfig tls.Config
		if resolver.URL.Scheme == "https" {
			var err error
			tlsConfig, err = tls.NewClient(t.ctx, t.logger, resolver.Server.AddrString(), option.OutboundTLSOptions{
				Enabled: true,
				ALPN:    []string{"h2", "http/1.1"},
			})
			if err != nil {
				return nil, err
			}
		}
		dnsTransport = transport.NewHTTPSRaw(transportAdapter, t.logger, resolver, resolver.URL, http.MethodPost, http.Header{}, resolver.Server, tlsConfig)
	} else {
		dnsTransport = transport.NewUDPRaw(t.logger, transportAdapter, resolver, resolver.Server)
	}
	scope := adapter.NewScope(t.ctx, t.logger)
	err := dnsTransport.Start(adapter.StartStateStart, scope)
	if err != nil {
		return nil, E.Errors(err, scope.Close())
	}
	if t.onDemand && t.onDemandCtrl != nil {
		if keeper, ok := dnsTransport.(adapter.IdleConnectionKeeper); ok {
			keeper.SetKeepIdleConnections(t.onDemandCtrl.KeepIdle())
		}
	}
	return &resolverTransport{transport: dnsTransport, scope: scope}, nil
}

func (t *Endpoint) syncResolverKeepIdleConnections() {
	t.resolverPolicyAccess.Lock()
	defer t.resolverPolicyAccess.Unlock()
	if !t.onDemand || t.onDemandCtrl == nil {
		return
	}
	keep := t.onDemandCtrl.KeepIdle()
	t.resolverAccess.Lock()
	transports := make([]adapter.DNSTransport, 0, len(t.resolvers))
	for _, entry := range t.resolvers {
		transports = append(transports, entry.transport)
	}
	t.resolverAccess.Unlock()
	for _, resolver := range transports {
		if keeper, ok := resolver.(adapter.IdleConnectionKeeper); ok {
			keeper.SetKeepIdleConnections(keep)
		}
	}
}

func (t *Endpoint) resetResolvers() {
	t.resolverAccess.Lock()
	defer t.resolverAccess.Unlock()
	for _, entry := range t.resolvers {
		entry.transport.Reset()
	}
}

func (t *Endpoint) closeResolvers() error {
	t.resolverAccess.Lock()
	defer t.resolverAccess.Unlock()
	var errs []error
	for resolver, entry := range t.resolvers {
		errs = append(errs, entry.scope.Close())
		delete(t.resolvers, resolver)
	}
	t.resolverDNS = nil
	return E.Errors(errs...)
}
