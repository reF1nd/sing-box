package transport

import (
	"context"
	"strconv"

	"github.com/sagernet/sing-box/adapter"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/dns"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	E "github.com/sagernet/sing/common/exceptions"
	"github.com/sagernet/sing/service"

	mDNS "github.com/miekg/dns"
)

var (
	_ adapter.DNSTransport                = (*GroupTransport)(nil)
	_ adapter.DNSTransportWithEnvironment = (*GroupTransport)(nil)
)

func RegisterGroup(registry *dns.TransportRegistry) {
	dns.RegisterTransport[option.GroupDNSServerOptions](registry, C.DNSTypeGroup, NewGroup)
}

type GroupTransport struct {
	dns.TransportAdapter

	ctx        context.Context
	logger     log.ContextLogger
	serverTags []string
}

func NewGroup(ctx context.Context, logger log.ContextLogger, tag string, options option.GroupDNSServerOptions) (adapter.DNSTransport, error) {
	if len(options.Servers) == 0 {
		return nil, E.New("missing servers")
	}
	return &GroupTransport{
		TransportAdapter: dns.NewTransportAdapter(C.DNSTypeGroup, tag, options.Servers),
		ctx:              ctx,
		logger:           logger,
		serverTags:       options.Servers,
	}, nil
}

func (t *GroupTransport) Start(stage adapter.StartStage, scope *adapter.Scope) error {
	if stage != adapter.StartStateStart {
		return nil
	}
	transportManager := service.FromContext[adapter.DNSTransportManager](t.ctx)
	if transportManager == nil {
		return E.New("missing DNS transport manager")
	}
	for _, tag := range t.serverTags {
		transport, loaded := transportManager.Transport(tag)
		if !loaded {
			return E.New("DNS server not found: ", tag)
		}
		if transport.Type() == C.DNSTypeGroup {
			return E.New("group cannot contain another group: ", tag)
		}
		if transport.Type() == C.DNSTypeFakeIP {
			return E.New("group cannot contain fakeip server: ", tag)
		}
	}
	return nil
}

func (t *GroupTransport) Reset() {
}

func (t *GroupTransport) Environment() []string {
	transportManager := service.FromContext[adapter.DNSTransportManager](t.ctx)
	if transportManager == nil {
		return nil
	}
	var environment []string
	for _, tag := range t.serverTags {
		member, loaded := transportManager.Transport(tag)
		if !loaded {
			continue
		}
		environmentTransport, withEnvironment := member.(adapter.DNSTransportWithEnvironment)
		if !withEnvironment {
			continue
		}
		memberEnvironment := environmentTransport.Environment()
		environment = append(environment, tag, strconv.Itoa(len(memberEnvironment)))
		environment = append(environment, memberEnvironment...)
	}
	return environment
}

func (t *GroupTransport) Exchange(ctx context.Context, message *mDNS.Msg) (*mDNS.Msg, error) {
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

func (t *GroupTransport) ExchangeAsync(ctx context.Context, message *mDNS.Msg, callback func(response *mDNS.Msg, err error)) {
	transportManager := service.FromContext[adapter.DNSTransportManager](t.ctx)
	if transportManager == nil {
		callback(nil, E.New("missing DNS transport manager"))
		return
	}

	type result struct {
		response *mDNS.Msg
		tag      string
		err      error
	}

	resultCh := make(chan result, len(t.serverTags))
	ctx, cancel := context.WithCancel(ctx)

	for _, tag := range t.serverTags {
		transport, loaded := transportManager.Transport(tag)
		if !loaded {
			resultCh <- result{nil, tag, E.New("DNS server not found: ", tag)}
			continue
		}
		childContext := adapter.OverrideContext(ctx)
		childMessage := message.Copy()
		go transport.ExchangeAsync(childContext, childMessage, func(response *mDNS.Msg, err error) {
			resultCh <- result{response, tag, err}
		})
	}

	go func() {
		defer cancel()
		var firstErr error
		for range t.serverTags {
			var r result
			select {
			case <-ctx.Done():
				callback(nil, ctx.Err())
				return
			case r = <-resultCh:
			}
			if r.err == nil && r.response != nil {
				t.logger.DebugContext(ctx, "fastest response from ", r.tag)
				cancel()
				callback(r.response, nil)
				return
			}
			if firstErr == nil && r.err != nil {
				firstErr = r.err
			}
		}

		cancel()
		if firstErr != nil {
			callback(nil, firstErr)
		} else {
			callback(nil, E.New("all DNS servers failed"))
		}
	}()
}
