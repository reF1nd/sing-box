package clashapi

import (
	"bytes"
	"net/http"
	"runtime"
	"runtime/debug"
	"time"

	"github.com/sagernet/sing/common/json"

	"github.com/go-chi/chi/v5"
	"github.com/go-chi/chi/v5/middleware"
	"github.com/go-chi/render"
)

// API created by Clash.Meta

func (s *Server) setupMetaAPI(r chi.Router) {
	if s.logDebug {
		r := chi.NewRouter()
		r.Put("/gc", func(w http.ResponseWriter, r *http.Request) {
			debug.FreeOSMemory()
		})
		r.Mount("/", middleware.Profiler())
	}
	r.Get("/memory", memory)
	r.Mount("/group", groupRouter(s))
	r.Mount("/upgrade", upgradeRouter(s))
}

type Memory struct {
	Inuse   uint64 `json:"inuse"`
	OSLimit uint64 `json:"oslimit"` // maybe we need it in the future
}

func inuseMemory() uint64 {
	var memStats runtime.MemStats
	runtime.ReadMemStats(&memStats)
	return memStats.StackInuse + memStats.HeapInuse + memStats.HeapIdle - memStats.HeapReleased
}

func memory(w http.ResponseWriter, r *http.Request) {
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
	var err error
	first := true
	for {
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
		}
		buf.Reset()

		inuse := inuseMemory()

		// make chat.js begin with zero
		// this is shit var,but we need output 0 for first time
		if first {
			first = false
			inuse = 0
		}
		if err := json.NewEncoder(buf).Encode(Memory{
			Inuse:   inuse,
			OSLimit: 0,
		}); err != nil {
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
