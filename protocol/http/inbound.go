package http

import (
	"context"
	"net"
	"slices"
	"sync/atomic"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/adapter/inbound"
	"github.com/sagernet/sing-box/common/listener"
	"github.com/sagernet/sing-box/common/tls"
	"github.com/sagernet/sing-box/common/uot"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing-box/transport/http"
	"github.com/sagernet/sing/common"
	"github.com/sagernet/sing/common/auth"
	E "github.com/sagernet/sing/common/exceptions"
	N "github.com/sagernet/sing/common/network"
)

func RegisterInbound(registry *inbound.Registry) {
	inbound.Register[option.HTTPInboundOptions](registry, C.TypeHTTP, NewInbound)
}

var _ adapter.TCPInjectableInbound = (*Inbound)(nil)

type Inbound struct {
	inbound.Adapter
	ctx                 context.Context
	router              adapter.ConnectionRouterEx
	logger              log.ContextLogger
	listener            *listener.Listener
	server              *http.Server
	requireAuth         bool
	tlsConfig           tls.ServerConfig
	http3               bool
	quicOptions         option.QUICOptions
	h3CongestionControl option.H3CongestionControl
	shutdownCtx         atomic.Pointer[context.Context]
}

func (h *Inbound) shutdownContext() context.Context {
	if ptr := h.shutdownCtx.Load(); ptr != nil {
		return *ptr
	}
	return nil
}

func NewInbound(ctx context.Context, router adapter.Router, logger log.ContextLogger, tag string, options option.HTTPInboundOptions) (adapter.Inbound, error) {
	if err := options.H3CongestionControl.Validate(options.Versions(), false); err != nil {
		return nil, err
	}
	if options.H3CongestionControl != "" && http.ConfigureHTTP3ListenerFunc == nil {
		return nil, E.New("h3_congestion_control requires QUIC support in this build")
	}
	versions := options.Versions()
	serveHTTP1 := slices.Contains(versions, 1)
	serveHTTP2 := slices.Contains(versions, 2)
	serveHTTP3 := slices.Contains(versions, 3)
	if serveHTTP3 && (options.TLS == nil || !options.TLS.Enabled) {
		return nil, E.New("TLS is required for HTTP/3")
	}
	if !serveHTTP1 && !serveHTTP2 && options.SetSystemProxy {
		return nil, E.New("set_system_proxy requires HTTP/1 or HTTP/2")
	}
	inbound := &Inbound{
		Adapter: inbound.NewAdapter(C.TypeHTTP, tag),
		ctx:     ctx,
		router:  uot.NewRouter(router, logger),
		logger:  logger,
		server: http.NewServer(http.ServerOptions{
			Authenticator: auth.NewAuthenticator(options.Users),
			Logger:        logger,
			HTTP1:         serveHTTP1,
			HTTP2:         serveHTTP2,
			HTTP2Options:  options.HTTP2Options,
			UDP:           true,
		}),
		requireAuth:         len(options.Users) > 0,
		http3:               serveHTTP3,
		quicOptions:         options.HTTP3Options,
		h3CongestionControl: options.H3CongestionControl,
	}
	if options.TLS != nil {
		tlsConfig, err := tls.NewServerWithOptions(tls.ServerOptions{
			Context:        ctx,
			Logger:         logger,
			Options:        common.PtrValueOrDefault(options.TLS),
			KTLSCompatible: true,
		})
		if err != nil {
			return nil, err
		}
		if tlsConfig != nil {
			inbound.server.ConfigureTLS(tlsConfig)
		}
		inbound.tlsConfig = tlsConfig
	}
	var network []string
	if serveHTTP1 || serveHTTP2 {
		network = []string{N.NetworkTCP}
	}
	inbound.listener = listener.New(listener.Options{
		Context:           ctx,
		Logger:            logger,
		Network:           network,
		Listen:            options.ListenOptions,
		ConnectionHandler: inbound,
		SetSystemProxy:    options.SetSystemProxy,
		SystemProxySOCKS:  false,
	})
	return inbound, nil
}

func (h *Inbound) Start(stage adapter.StartStage, scope *adapter.Scope) error {
	switch stage {
	case adapter.StartStateInitialize:
		scopeCtx := scope.Context()
		h.shutdownCtx.Store(&scopeCtx)
		h.server.SetShutdownContext(scopeCtx)
		return nil
	case adapter.StartStateStart:
		if h.tlsConfig != nil {
			err := h.tlsConfig.Start()
			if err != nil {
				return E.Cause(err, "create TLS config")
			}
			scope.Add(h.tlsConfig.Close)
		}
		err := h.listener.Start()
		if err != nil {
			return err
		}
		scope.Add(h.listener.Close)
		if h.http3 {
			return h.startHTTP3(scope)
		}
		return nil
	default:
		return nil
	}
}

func (h *Inbound) startHTTP3(scope *adapter.Scope) error {
	var metadata adapter.InboundContext
	//nolint:staticcheck
	metadata.InboundDetour = h.listener.ListenOptions().Detour
	http3Server, err := h.server.ListenHTTP3(h.ctx, h.logger, h.listener, adapter.NewUpstreamHandler(metadata, h.newUserConnection, h.streamUserPacketConnection), h.tlsConfig, h.quicOptions, h.h3CongestionControl)
	if err != nil {
		return err
	}
	scope.Add(http3Server.Close)
	return nil
}

func (h *Inbound) NewConnection(ctx context.Context, conn net.Conn, metadata adapter.InboundContext, onClose N.CloseHandlerFunc) {
	if h.tlsConfig != nil {
		handshakeCtx, cancelHandshake := withShutdownContext(ctx, h.shutdownContext())
		tlsConn, err := tls.ServerHandshake(handshakeCtx, conn, h.tlsConfig)
		cancelHandshake()
		if err != nil {
			N.CloseOnHandshakeFailure(conn, onClose, err)
			if E.IsClosedOrCanceled(err) {
				h.logger.DebugContext(ctx, "connection closed: ", err)
			} else {
				h.logger.ErrorContext(ctx, E.Cause(err, "process connection from ", metadata.Source, ": TLS handshake"))
			}
			return
		}
		conn = tlsConn
	}
	h.server.ServeConnection(ctx, conn, http.NewReader(conn), adapter.NewUpstreamHandler(metadata, h.newUserConnection, h.streamUserPacketConnection), metadata.Source, onClose)
}

func withShutdownContext(ctx context.Context, shutdownCtx context.Context) (context.Context, context.CancelFunc) {
	if shutdownCtx == nil || shutdownCtx == ctx {
		return ctx, func() {}
	}
	merged, cancel := context.WithCancelCause(ctx)
	stop := context.AfterFunc(shutdownCtx, func() {
		cancel(context.Cause(shutdownCtx))
	})
	return merged, func() {
		stop()
		cancel(nil)
	}
}

func (h *Inbound) newUserConnection(ctx context.Context, conn net.Conn, metadata adapter.InboundContext, onClose N.CloseHandlerFunc) {
	metadata.Inbound = h.Tag()
	metadata.InboundType = h.Type()
	user, loaded := auth.UserFromContext[string](ctx)
	if !h.requireAuth || !loaded {
		h.logger.InfoContext(ctx, "inbound connection to ", metadata.Destination)
		h.router.RouteConnectionEx(ctx, conn, metadata, onClose)
		return
	}
	metadata.User = user
	h.logger.InfoContext(ctx, "[", user, "] inbound connection to ", metadata.Destination)
	h.router.RouteConnectionEx(ctx, conn, metadata, onClose)
}

func (h *Inbound) streamUserPacketConnection(ctx context.Context, conn N.PacketConn, metadata adapter.InboundContext, onClose N.CloseHandlerFunc) {
	metadata.Inbound = h.Tag()
	metadata.InboundType = h.Type()
	user, loaded := auth.UserFromContext[string](ctx)
	if !h.requireAuth || !loaded {
		h.logger.InfoContext(ctx, "inbound packet connection to ", metadata.Destination)
		h.router.RoutePacketConnectionEx(ctx, conn, metadata, onClose)
		return
	}
	metadata.User = user
	h.logger.InfoContext(ctx, "[", user, "] inbound packet connection to ", metadata.Destination)
	h.router.RoutePacketConnectionEx(ctx, conn, metadata, onClose)
}
