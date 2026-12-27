package clashapi

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/sagernet/cors"
	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/adapter/endpoint"
	"github.com/sagernet/sing-box/common/trafficcontrol"
	"github.com/sagernet/sing-box/common/urltest"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/experimental"
	"github.com/sagernet/sing-box/experimental/clashmode"
	"github.com/sagernet/sing-box/experimental/observability"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	E "github.com/sagernet/sing/common/exceptions"
	"github.com/sagernet/sing/common/json"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"github.com/sagernet/sing/service"
	"github.com/sagernet/sing/service/filemanager"
	"github.com/sagernet/ws"
	"github.com/sagernet/ws/wsutil"

	"github.com/go-chi/chi/v5"
	"github.com/go-chi/render"
)

func init() {
	experimental.RegisterClashServerConstructor(NewServer)
}

var _ adapter.LifecycleService = (*Server)(nil)

type Server struct {
	ctx            context.Context
	network        adapter.NetworkManager
	router         adapter.Router
	dnsRouter      adapter.DNSRouter
	outbound       adapter.OutboundManager
	provider       adapter.ProviderManager
	logger         log.Logger
	httpServer     *http.Server
	trafficManager *trafficcontrol.Manager
	observability  observability.Service
	urlTestHistory *urltest.HistoryStorage
	clashMode      *clashmode.Manager
	logDebug       bool

	externalController        bool
	externalUI                string
	externalUIDownloadURL     string
	externalUIDownloadURLHash [32]byte
	externalUIHTTPClient      *option.HTTPClientOptions
	externalUITransport       adapter.HTTPTransport
	externalUIDownloadDetour  string
	externalUIUpdateInterval  time.Duration
	cacheFile                 adapter.CacheFile
	lastEtag                  string
	lastUpdated               time.Time
	updateAccess              sync.Mutex
	updateCancel              context.CancelFunc
	updateDone                chan struct{}
	started                   atomic.Bool
	listenerAddr              net.Addr
}

func NewServer(ctx context.Context, logFactory log.ObservableFactory, options option.ClashAPIOptions) (adapter.LifecycleService, error) {
	trafficManager := service.PtrFromContext[trafficcontrol.Manager](ctx)
	if trafficManager == nil {
		return nil, E.New("missing traffic manager")
	}
	urlTestHistory := service.PtrFromContext[urltest.HistoryStorage](ctx)
	if urlTestHistory == nil {
		return nil, E.New("missing URL test history storage")
	}
	clashMode := service.PtrFromContext[clashmode.Manager](ctx)
	if clashMode == nil {
		return nil, E.New("missing clash mode manager")
	}
	chiRouter := chi.NewRouter()
	updateInterval := max(time.Duration(options.ExternalUIUpdateInterval), 0)
	if updateInterval > 0 && updateInterval < time.Hour {
		updateInterval = time.Hour
	}
	downloadURL := options.ExternalUIDownloadURL
	if downloadURL == "" {
		downloadURL = defaultExternalUIDownloadURL
	}
	s := &Server{
		ctx:       ctx,
		network:   service.FromContext[adapter.NetworkManager](ctx),
		router:    service.FromContext[adapter.Router](ctx),
		dnsRouter: service.FromContext[adapter.DNSRouter](ctx),
		outbound:  service.FromContext[adapter.OutboundManager](ctx),
		provider:  service.FromContext[adapter.ProviderManager](ctx),
		logger:    logFactory.NewLogger("clash-api"),
		httpServer: &http.Server{
			Addr:    options.ExternalController,
			Handler: chiRouter,
		},
		trafficManager:            trafficManager,
		observability:             service.FromContext[observability.Service](ctx),
		urlTestHistory:            urlTestHistory,
		clashMode:                 clashMode,
		logDebug:                  logFactory.Level() >= log.LevelDebug,
		externalController:        options.ExternalController != "",
		externalUIDownloadURL:     downloadURL,
		externalUIDownloadURLHash: sha256.Sum256([]byte(downloadURL)),
		externalUIHTTPClient:      options.ExternalUIHTTPClient,
		externalUIUpdateInterval:  updateInterval,
		cacheFile:                 service.FromContext[adapter.CacheFile](ctx),
	}
	err := adapter.BindOutboundReference(ctx, options.ExternalUIDownloadDetour, &s.externalUIDownloadDetour) //nolint:staticcheck
	if err != nil {
		return nil, err
	}
	if options.ExternalUIHTTPClient != nil {
		err = adapter.BindOutboundReference(ctx, options.ExternalUIHTTPClient.Detour, nil)
		if err != nil {
			return nil, err
		}
	}
	//goland:noinspection GoDeprecation
	//nolint:staticcheck
	if options.StoreMode || options.StoreSelected || options.StoreFakeIP || options.CacheFile != "" || options.CacheID != "" {
		return nil, E.New("cache_file and related fields in Clash API is deprecated in sing-box 1.8.0, use experimental.cache_file instead.")
	}
	allowedOrigins := options.AccessControlAllowOrigin
	if len(allowedOrigins) == 0 {
		allowedOrigins = []string{"*"}
	}
	cors := cors.New(cors.Options{
		AllowedOrigins:      allowedOrigins,
		AllowedMethods:      []string{"GET", "POST", "PUT", "PATCH", "DELETE"},
		AllowedHeaders:      []string{"Content-Type", "Authorization"},
		AllowPrivateNetwork: options.AccessControlAllowPrivateNetwork,
		MaxAge:              300,
	})
	chiRouter.Use(cors.Handler, webSocketOrigin)
	chiRouter.Group(func(r chi.Router) {
		r.Use(authentication(options.Secret))
		r.Get("/", hello(options.ExternalUI != ""))
		r.Get("/logs", getLogs(logFactory))
		r.Get("/traffic", traffic(trafficManager))
		r.Get("/version", version)
		r.Mount("/configs", configRouter(s, logFactory))
		r.Mount("/proxies", proxyRouter(s, s.router))
		r.Mount("/rules", ruleRouter(s.router, s.dnsRouter))
		r.Mount("/connections", connectionRouter(s.ctx, s.network, trafficManager))
		if s.observability != nil {
			r.Mount("/observability/v1", s.observability.Handler())
		}
		r.Mount("/providers/proxies", proxyProviderRouter(s))
		r.Mount("/providers/rules", ruleProviderRouter(s.router))
		r.Mount("/script", scriptRouter())
		r.Mount("/profile", profileRouter())
		r.Mount("/cache", cacheRouter(ctx))
		r.Mount("/dns", dnsRouter(s.dnsRouter))

		if service.FromContext[adapter.PlatformInterface](ctx) == nil {
			r.Mount("/restart", restartRouter(ctx, logFactory))
		}

		s.setupMetaAPI(r)
	})
	if options.ExternalUI != "" {
		s.externalUI = filemanager.BasePath(ctx, os.ExpandEnv(options.ExternalUI))
		_, err := filemanager.ReadDir(ctx, s.externalUI)
		if err != nil && !os.IsNotExist(err) {
			return nil, E.Cause(err, "read external UI directory")
		}
		chiRouter.Group(func(r chi.Router) {
			r.Get("/ui", http.RedirectHandler("/ui/", http.StatusMovedPermanently).ServeHTTP)
			r.Handle("/ui/*", http.StripPrefix("/ui/", http.FileServer(Dir(s.externalUI))))
		})
	}
	return s, nil
}

func (s *Server) Name() string {
	return "clash server"
}

func (s *Server) Start(stage adapter.StartStage, scope *adapter.Scope) error {
	switch stage {
	case adapter.StartStateStart:
		if s.externalController && s.externalUI != "" {
			transport, err := s.resolveExternalUITransport()
			if err != nil {
				return E.Cause(err, "create external UI http client")
			}
			s.externalUITransport = transport
		}
	case adapter.StartStateStarted:
		if !s.externalController {
			break
		}
		serveCtx := scope.Context()
		if err := serveCtx.Err(); err != nil {
			return err
		}
		if !s.started.CompareAndSwap(false, true) {
			return E.New("clash server already started")
		}
		s.httpServer.BaseContext = func(net.Listener) context.Context {
			return serveCtx
		}
		s.ctx, s.updateCancel = context.WithCancel(serveCtx)
		scope.Add(s.closeUpdate)
		var forceUpdate bool
		if s.externalUI != "" && s.cacheFile != nil {
			if savedExternalUI := s.cacheFile.LoadExternalUI("ExternalUI"); savedExternalUI != nil {
				if !externalUICacheMatchesURL(savedExternalUI, s.externalUIDownloadURLHash) {
					s.logger.Info("cached external UI was downloaded from another URL, will refetch")
					forceUpdate = true
				} else {
					s.lastUpdated = savedExternalUI.LastUpdated
					s.lastEtag = savedExternalUI.LastEtag
				}
			}
		}
		_ = s.checkAndDownloadExternalUI(endpoint.ContextWithStartupDial(s.ctx), forceUpdate)
		if err := serveCtx.Err(); err != nil {
			return err
		}
		if s.externalUI != "" && s.externalUIUpdateInterval > 0 {
			s.updateDone = make(chan struct{})
			go s.loopUpdate()
		}
		var (
			listener net.Listener
			err      error
		)
		for range 3 {
			listener, err = net.Listen(M.NetworkFromNetAddr(N.NetworkTCP, M.ParseSocksaddr(s.httpServer.Addr).Addr), s.httpServer.Addr)
			if runtime.GOOS == "android" && errors.Is(err, syscall.EADDRINUSE) {
				time.Sleep(100 * time.Millisecond)
				continue
			}
			break
		}
		if err != nil {
			return E.Cause(err, "external controller listen error")
		}
		if err = serveCtx.Err(); err != nil {
			_ = listener.Close()
			return err
		}
		s.listenerAddr = listener.Addr()
		scope.Add(s.httpServer.Close)
		s.logger.Info("restful api listening at ", listener.Addr())
		go func() {
			err = s.httpServer.Serve(listener)
			if err != nil && !errors.Is(err, http.ErrServerClosed) {
				s.logger.Error("external controller serve error: ", err)
			}
		}()
	}
	return nil
}

func webSocketOrigin(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		origin := r.Header.Get("Origin")
		if r.Header.Get("Upgrade") == "websocket" && origin != "" && w.Header().Get("Access-Control-Allow-Origin") == "" {
			originURL, err := url.Parse(origin)
			if err != nil || !strings.EqualFold(originURL.Host, r.Host) {
				render.Status(r, http.StatusForbidden)
				render.JSON(w, r, ErrForbidden)
				return
			}
		}
		next.ServeHTTP(w, r)
	})
}

func externalUICacheMatchesURL(savedExternalUI *adapter.SavedBinary, downloadURLHash [32]byte) bool {
	return len(savedExternalUI.URLHash) == 0 || bytes.Equal(savedExternalUI.URLHash, downloadURLHash[:])
}

func (s *Server) loopUpdate() {
	defer close(s.updateDone)
	ticker := time.NewTicker(s.externalUIUpdateInterval)
	defer ticker.Stop()
	s.updateAccess.Lock()
	due := time.Since(s.lastUpdated) > s.externalUIUpdateInterval
	s.updateAccess.Unlock()
	if due {
		_ = s.checkAndDownloadExternalUI(s.ctx, true)
	}
	for {
		select {
		case <-s.ctx.Done():
			return
		case <-ticker.C:
			_ = s.checkAndDownloadExternalUI(s.ctx, true)
		}
	}
}

func (s *Server) closeUpdate() error {
	if s.updateCancel != nil {
		s.updateCancel()
	}
	if s.updateDone != nil {
		<-s.updateDone
	}
	return nil
}

func authentication(serverSecret string) func(next http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		fn := func(w http.ResponseWriter, r *http.Request) {
			if serverSecret == "" {
				next.ServeHTTP(w, r)
				return
			}

			// Browser websocket not support custom header
			if r.Header.Get("Upgrade") == "websocket" && r.URL.Query().Get("token") != "" {
				token := r.URL.Query().Get("token")
				if token != serverSecret {
					render.Status(r, http.StatusUnauthorized)
					render.JSON(w, r, ErrUnauthorized)
					return
				}
				next.ServeHTTP(w, r)
				return
			}

			header := r.Header.Get("Authorization")
			bearer, token, found := strings.Cut(header, " ")

			hasInvalidHeader := bearer != "Bearer"
			hasInvalidSecret := !found || token != serverSecret
			if hasInvalidHeader || hasInvalidSecret {
				render.Status(r, http.StatusUnauthorized)
				render.JSON(w, r, ErrUnauthorized)
				return
			}
			next.ServeHTTP(w, r)
		}
		return http.HandlerFunc(fn)
	}
}

func hello(redirect bool) func(w http.ResponseWriter, r *http.Request) {
	return func(w http.ResponseWriter, r *http.Request) {
		contentType := r.Header.Get("Content-Type")
		if !redirect || contentType == "application/json" {
			render.JSON(w, r, render.M{"hello": "clash"})
		} else {
			http.Redirect(w, r, "/ui/", http.StatusTemporaryRedirect)
		}
	}
}

type Traffic struct {
	Up   int64 `json:"up"`
	Down int64 `json:"down"`
}

func traffic(trafficManager *trafficcontrol.Manager) func(w http.ResponseWriter, r *http.Request) {
	return func(w http.ResponseWriter, r *http.Request) {
		var (
			stream     *wsStream
			httpStream *httpStreamWriter
			ctx        = r.Context()
		)
		if r.Header.Get("Upgrade") == "websocket" {
			var err error
			stream, err = upgradeWebSocket(w, r)
			if err != nil {
				return
			}
			defer stream.Close()
			ctx = stream.Context()
		} else {
			httpStream = newHTTPStreamWriter(w)
			w.Header().Set("Content-Type", "application/json")
			render.Status(r, http.StatusOK)
		}

		tick := time.NewTicker(time.Second)
		defer tick.Stop()
		buf := &bytes.Buffer{}
		uploadTotal, downloadTotal := trafficManager.Total()
		for {
			select {
			case <-ctx.Done():
				return
			case <-tick.C:
			}
			buf.Reset()
			uploadTotalNew, downloadTotalNew := trafficManager.Total()
			err := json.NewEncoder(buf).Encode(Traffic{
				Up:   uploadTotalNew - uploadTotal,
				Down: downloadTotalNew - downloadTotal,
			})
			if err != nil {
				break
			}
			if stream == nil {
				err = httpStream.Write(buf.Bytes())
			} else {
				err = stream.WriteText(buf.Bytes())
			}
			if err != nil {
				break
			}

			uploadTotal = uploadTotalNew
			downloadTotal = downloadTotalNew
		}
	}
}

type Log struct {
	Type    string `json:"type"`
	Payload string `json:"payload"`
}

func getLogs(logFactory log.ObservableFactory) func(w http.ResponseWriter, r *http.Request) {
	return func(w http.ResponseWriter, r *http.Request) {
		levelText := r.URL.Query().Get("level")
		if levelText == "" {
			levelText = "info"
		}

		level, ok := log.ParseLevel(levelText)
		if ok != nil {
			render.Status(r, http.StatusBadRequest)
			render.JSON(w, r, ErrBadRequest)
			return
		}

		subscription, done, err := logFactory.Subscribe()
		if err != nil {
			render.Status(r, http.StatusNoContent)
			return
		}
		defer logFactory.UnSubscribe(subscription)

		var (
			stream     *wsStream
			httpStream *httpStreamWriter
			controls   chan wsutil.Message
			ctx        = r.Context()
		)
		if r.Header.Get("Upgrade") == "websocket" {
			stream, err = upgradeWebSocket(w, r)
			if err != nil {
				return
			}
			ctx = stream.Context()
			var source io.Reader = stream.conn
			if stream.rw != nil && stream.rw.Reader != nil {
				source = stream.rw.Reader
			}
			controls = make(chan wsutil.Message)
			readDone := make(chan struct{})
			go func() {
				defer close(readDone)
				readLogFrames(ctx, source, controls)
			}()
			defer func() {
				stream.Close()
				<-readDone
			}()
		} else {
			httpStream = newHTTPStreamWriter(w)
			w.Header().Set("Content-Type", "application/json")
			render.Status(r, http.StatusOK)
		}

		buf := &bytes.Buffer{}
		var logEntry log.Entry
		for {
			select {
			case <-ctx.Done():
				return
			case <-done:
				return
			case message, open := <-controls:
				if !open || stream.handleClientControlMessage(message) != nil {
					return
				}
				continue
			case logEntry = <-subscription:
			}
			if logEntry.Level > level {
				continue
			}
			buf.Reset()
			err = json.NewEncoder(buf).Encode(Log{
				Type:    log.FormatLevel(logEntry.Level),
				Payload: logEntry.Message,
			})
			if err != nil {
				break
			}
			if stream == nil {
				err = httpStream.Write(buf.Bytes())
			} else {
				err = stream.WriteText(buf.Bytes())
			}

			if err != nil {
				break
			}
		}
	}
}

func readLogFrames(ctx context.Context, source io.Reader, controls chan<- wsutil.Message) {
	defer close(controls)
	handleControl := func(header ws.Header, reader io.Reader) error {
		payload := make([]byte, header.Length)
		_, err := io.ReadFull(reader, payload)
		if err != nil {
			return err
		}
		select {
		case controls <- wsutil.Message{OpCode: header.OpCode, Payload: payload}:
			return nil
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	reader := wsutil.NewServerSideReader(source)
	reader.OnIntermediate = handleControl
	for {
		header, err := reader.NextFrame()
		if err != nil {
			return
		}
		if header.OpCode.IsControl() {
			err = handleControl(header, reader)
		} else {
			err = reader.Discard()
		}
		if err != nil {
			return
		}
	}
}

func version(w http.ResponseWriter, r *http.Request) {
	render.JSON(w, r, render.M{"version": "sing-box " + C.Version, "premium": true, "meta": true})
}
