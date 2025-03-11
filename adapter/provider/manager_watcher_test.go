package provider

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing/common/x/list"
)

type stubLocalFileProvider struct {
	tag          string
	watchPath    string
	reloads      atomic.Int32
	closed       atomic.Bool
	startErr     error
	onStart      func()
	notify       chan struct{}
	mu           sync.Mutex
	lastContent  string
}

func (p *stubLocalFileProvider) Type() string                                           { return "local" }
func (p *stubLocalFileProvider) Tag() string                                            { return p.tag }
func (p *stubLocalFileProvider) Outbounds() []adapter.Outbound                          { return nil }
func (p *stubLocalFileProvider) Outbound(string) (adapter.Outbound, bool)               { return nil, false }
func (p *stubLocalFileProvider) UpdatedAt() time.Time                                   { return time.Time{} }
func (p *stubLocalFileProvider) HealthCheck(context.Context) (map[string]uint16, error) { return nil, nil }
func (p *stubLocalFileProvider) RegisterCallback(adapter.ProviderUpdateCallback) *list.Element[adapter.ProviderUpdateCallback] {
	return nil
}
func (p *stubLocalFileProvider) UnregisterCallback(*list.Element[adapter.ProviderUpdateCallback]) {}
func (p *stubLocalFileProvider) WatchPath() string                                                { return p.watchPath }
func (p *stubLocalFileProvider) Close() error {
	p.closed.Store(true)
	return nil
}

func (p *stubLocalFileProvider) StartContext(_ context.Context, _ *adapter.HTTPStartContext) error {
	if p.onStart != nil {
		p.onStart()
	}
	if p.watchPath != "" {
		if data, err := os.ReadFile(p.watchPath); err == nil {
			p.mu.Lock()
			p.lastContent = string(data)
			p.mu.Unlock()
		}
	}
	return p.startErr
}

func (p *stubLocalFileProvider) ReloadFile() {
	if p.watchPath != "" {
		if data, err := os.ReadFile(p.watchPath); err == nil {
			p.mu.Lock()
			p.lastContent = string(data)
			p.mu.Unlock()
		}
	}
	p.reloads.Add(1)
	if p.notify != nil {
		select {
		case p.notify <- struct{}{}:
		default:
		}
	}
}

func (p *stubLocalFileProvider) ReloadFileIfChanged() {
	if p.watchPath == "" {
		return
	}
	data, err := os.ReadFile(p.watchPath)
	if err != nil {
		return
	}
	p.mu.Lock()
	changed := string(data) != p.lastContent
	if changed {
		p.lastContent = string(data)
	}
	p.mu.Unlock()
	if changed {
		p.reloads.Add(1)
		if p.notify != nil {
			select {
			case p.notify <- struct{}{}:
			default:
			}
		}
	}
}

func (p *stubLocalFileProvider) content() string {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.lastContent
}

type stubProviderRegistry struct {
	option.ProviderOptionsRegistry
	providers map[string]adapter.Provider
}

func (r *stubProviderRegistry) CreateProvider(_ context.Context, _ adapter.Router, _ log.Factory, tag string, _ string, _ any) (adapter.Provider, error) {
	return r.providers[tag], nil
}

func TestManagerSharedWatcherFanoutAndLifecycle(t *testing.T) {
	dirA := t.TempDir()
	dirB := t.TempDir()
	fileA := filepath.Join(dirA, "sub.yaml")
	fileB := filepath.Join(dirB, "sub.yaml")
	if err := os.WriteFile(fileA, []byte("v1"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(fileB, []byte("v1"), 0o600); err != nil {
		t.Fatal(err)
	}

	pA1 := &stubLocalFileProvider{tag: "a1", watchPath: fileA, notify: make(chan struct{}, 4)}
	pA2 := &stubLocalFileProvider{tag: "a2", watchPath: fileA, notify: make(chan struct{}, 4)}
	pB := &stubLocalFileProvider{tag: "b1", watchPath: fileB, notify: make(chan struct{}, 4)}
	reg := &stubProviderRegistry{
		providers: map[string]adapter.Provider{
			"a1": pA1,
			"a2": pA2,
			"b1": pB,
		},
	}

	ctx := context.Background()
	logger := log.NewNOPFactory().NewLogger("provider")
	manager := NewManager(ctx, logger, reg)
	for _, tag := range []string{"a1", "a2", "b1"} {
		if err := manager.Create(ctx, nil, log.NewNOPFactory(), tag, "local", nil); err != nil {
			t.Fatalf("create %s: %v", tag, err)
		}
	}

	scope := adapter.NewScope(ctx, logger)
	defer scope.Close()
	if err := manager.Start(adapter.StartStateInitialize, scope); err != nil {
		t.Fatalf("initialize: %v", err)
	}
	if err := manager.Start(adapter.StartStateStart, scope); err != nil {
		t.Fatalf("start: %v", err)
	}

	manager.access.Lock()
	sharedWatcher := manager.watcher
	manager.access.Unlock()
	if sharedWatcher == nil {
		t.Fatal("expected shared watcher to be started")
	}

	// Atomic rename replacement on fileA should fan out to both a1 and a2, without touching b1.
	tmpFile := filepath.Join(dirA, "sub.yaml.tmp")
	if err := os.WriteFile(tmpFile, []byte("v2"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(tmpFile, fileA); err != nil {
		t.Fatal(err)
	}

	waitNotify := func(name string, ch <-chan struct{}) {
		t.Helper()
		select {
		case <-ch:
		case <-time.After(3 * time.Second):
			t.Fatalf("timed out waiting for %s reload", name)
		}
	}
	waitNotify("a1", pA1.notify)
	waitNotify("a2", pA2.notify)
	if got := pB.reloads.Load(); got != 0 {
		t.Fatalf("b1 unexpectedly reloaded %d times on dirA change", got)
	}

	// Closing manager must stop the shared watcher and prevent further reloads.
	if err := manager.Close(); err != nil {
		t.Fatalf("close: %v", err)
	}
	before := pB.reloads.Load()
	if err := os.WriteFile(fileB, []byte("v2"), 0o600); err != nil {
		t.Fatal(err)
	}
	time.Sleep(300 * time.Millisecond)
	if got := pB.reloads.Load(); got != before {
		t.Fatalf("b1 reloaded after Close: before=%d after=%d", before, got)
	}
}

func TestManagerWatcherHandoffCatchesStartupAndRebuildChanges(t *testing.T) {
	dirA := t.TempDir()
	dirB := t.TempDir()
	fileA := filepath.Join(dirA, "sub.yaml")
	fileB := filepath.Join(dirB, "sub.yaml")
	if err := os.WriteFile(fileA, []byte("v1"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(fileB, []byte("b1"), 0o600); err != nil {
		t.Fatal(err)
	}

	pA := &stubLocalFileProvider{tag: "a", watchPath: fileA, notify: make(chan struct{}, 4)}
	pB := &stubLocalFileProvider{tag: "b", watchPath: fileB, notify: make(chan struct{}, 4)}
	pSlowRemote := &stubLocalFileProvider{
		tag: "remote",
		onStart: func() {
			// Replace fileA after pA has started, while a slow remote provider is still starting.
			tmp := fileA + ".tmp"
			if err := os.WriteFile(tmp, []byte("v2"), 0o600); err != nil {
				t.Errorf("write tmp: %v", err)
				return
			}
			if err := os.Rename(tmp, fileA); err != nil {
				t.Errorf("rename tmp: %v", err)
			}
		},
	}

	reg := &stubProviderRegistry{
		providers: map[string]adapter.Provider{
			"a":      pA,
			"b":      pB,
			"remote": pSlowRemote,
		},
	}

	ctx := context.Background()
	logger := log.NewNOPFactory().NewLogger("provider")
	manager := NewManager(ctx, logger, reg)
	for _, tag := range []string{"a", "b", "remote"} {
		if err := manager.Create(ctx, nil, log.NewNOPFactory(), tag, "local", nil); err != nil {
			t.Fatalf("create %s: %v", tag, err)
		}
	}

	scope := adapter.NewScope(ctx, logger)
	defer scope.Close()
	if err := manager.Start(adapter.StartStateInitialize, scope); err != nil {
		t.Fatalf("initialize: %v", err)
	}
	if err := manager.Start(adapter.StartStateStart, scope); err != nil {
		t.Fatalf("start: %v", err)
	}
	if got := pA.content(); got != "v2" {
		t.Fatalf("pA content after startup handoff = %q, want %q", got, "v2")
	}

	// Update fileA and immediately Remove b so the shared watcher is rebuilt during debounce.
	tmp := fileA + ".tmp"
	if err := os.WriteFile(tmp, []byte("v3"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(tmp, fileA); err != nil {
		t.Fatal(err)
	}
	if err := manager.Remove("b"); err != nil {
		t.Fatalf("remove b: %v", err)
	}
	if got := pA.content(); got != "v3" {
		t.Fatalf("pA content after watcher rebuild = %q, want %q", got, "v3")
	}
}

func TestManagerCreateClosesProviderOnStartFailure(t *testing.T) {
	pExisting := &stubLocalFileProvider{tag: "p"}
	pReplacement := &stubLocalFileProvider{tag: "p", startErr: errors.New("duplicate node")}
	reg := &stubProviderRegistry{
		providers: map[string]adapter.Provider{},
	}

	ctx := context.Background()
	logger := log.NewNOPFactory().NewLogger("provider")
	manager := NewManager(ctx, logger, reg)
	reg.providers["p"] = pExisting
	if err := manager.Create(ctx, nil, log.NewNOPFactory(), "p", "local", nil); err != nil {
		t.Fatalf("initial create: %v", err)
	}
	scope := adapter.NewScope(ctx, logger)
	defer scope.Close()
	if err := manager.Start(adapter.StartStateInitialize, scope); err != nil {
		t.Fatalf("initialize: %v", err)
	}
	if err := manager.Start(adapter.StartStateStart, scope); err != nil {
		t.Fatalf("start: %v", err)
	}

	reg.providers["p"] = pReplacement
	if err := manager.Create(ctx, nil, log.NewNOPFactory(), "p", "local", nil); err == nil {
		t.Fatal("expected replacement Create to fail")
	}
	if !pReplacement.closed.Load() {
		t.Fatal("expected failed replacement provider to be closed")
	}
	got, ok := manager.Get("p")
	if !ok || got != pExisting {
		t.Fatalf("expected original provider to remain registered")
	}
}
