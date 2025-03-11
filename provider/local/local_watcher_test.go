package provider

import (
	"context"
	"errors"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/adapter/endpoint"
	"github.com/sagernet/sing-box/adapter/outbound"
	"github.com/sagernet/sing-box/common/urltest"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	M "github.com/sagernet/sing/common/metadata"
	"github.com/sagernet/sing/service"
	"github.com/sagernet/sing/service/filemanager"
)

func TestProviderLocalWatchPathNormalized(t *testing.T) {
	baseDir := t.TempDir()
	ctx := filemanager.WithDefault(context.Background(), baseDir, "", 0, 0)
	p, err := NewProviderLocal(ctx, nil, log.NewNOPFactory(), "sub", option.ProviderLocalOptions{
		Path: "./nested/../sub.yaml",
	})
	if err != nil {
		t.Fatalf("NewProviderLocal: %v", err)
	}
	localProvider := p.(*ProviderLocal)
	want, err := filepath.Abs(filepath.Join(baseDir, "sub.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	if got := localProvider.WatchPath(); got != want {
		t.Fatalf("WatchPath = %q, want %q", got, want)
	}
}

type testProviderOutbound struct {
	outbound.Adapter
}

func (*testProviderOutbound) DialContext(context.Context, string, M.Socksaddr) (net.Conn, error) {
	return nil, errors.New("unsupported")
}

func (*testProviderOutbound) ListenPacket(context.Context, M.Socksaddr) (net.PacketConn, error) {
	return nil, errors.New("unsupported")
}

func newTestProviderContext(t *testing.T) (context.Context, adapter.OutboundManager) {
	t.Helper()
	ctx := service.ContextWithPtr(context.Background(), urltest.NewHistoryStorage())
	ctx = filemanager.WithDefault(ctx, t.TempDir(), "", 0, 0)
	logger := log.NewNOPFactory().Logger()
	outRegistry := outbound.NewRegistry()
	outbound.Register[option.DirectOutboundOptions](outRegistry, "direct", func(_ context.Context, _ adapter.Router, _ log.ContextLogger, tag string, _ option.DirectOutboundOptions) (adapter.Outbound, error) {
		return &testProviderOutbound{Adapter: outbound.NewAdapter("direct", tag, []string{"tcp"}, nil)}, nil
	})
	outbound.Register[option.SOCKSOutboundOptions](outRegistry, "socks", func(_ context.Context, _ adapter.Router, _ log.ContextLogger, tag string, _ option.SOCKSOutboundOptions) (adapter.Outbound, error) {
		return &testProviderOutbound{Adapter: outbound.NewAdapter("socks", tag, []string{"tcp"}, nil)}, nil
	})
	epMgr := endpoint.NewManager(endpoint.NewRegistry())
	outMgr := outbound.NewManager(outRegistry, epMgr, option.OutboundReference{})
	scope := adapter.NewScope(ctx, logger)
	t.Cleanup(func() { _ = scope.Close() })
	for _, stage := range adapter.ListStartStages {
		if err := scope.Start("endpoint", epMgr, stage); err != nil {
			t.Fatalf("start endpoint manager: %v", err)
		}
		if err := scope.Start("outbound", outMgr, stage); err != nil {
			t.Fatalf("start outbound manager: %v", err)
		}
	}
	ctx = service.ContextWith[adapter.OutboundManager](ctx, outMgr)
	ctx = service.ContextWith[adapter.EndpointManager](ctx, epMgr)
	ctx = service.ContextWith[adapter.OutboundRegistry](ctx, outRegistry)
	ctx = service.ContextWith[option.OutboundOptionsRegistry](ctx, outRegistry)
	return ctx, outMgr
}

func TestProviderLocalReloadIfChangedUpdatesModTimeWithoutReparse(t *testing.T) {
	ctx, _ := newTestProviderContext(t)
	dir := t.TempDir()
	filePath := filepath.Join(dir, "sub.json")
	content := `{"outbounds":[{"type":"socks","tag":"node-a","server":"127.0.0.1","server_port":1080}]}`

	t1 := time.Now().Add(-10 * time.Second).Truncate(time.Second)
	t2 := time.Now().Truncate(time.Second)
	if err := os.WriteFile(filePath, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chtimes(filePath, t1, t1); err != nil {
		t.Fatal(err)
	}

	p, err := NewProviderLocal(ctx, nil, log.NewNOPFactory(), "sub", option.ProviderLocalOptions{
		Path: filePath,
	})
	if err != nil {
		t.Fatalf("NewProviderLocal: %v", err)
	}
	localProvider := p.(*ProviderLocal)
	t.Cleanup(func() { _ = localProvider.Close() })
	if err := localProvider.StartContext(ctx, nil); err != nil {
		t.Fatalf("StartContext: %v", err)
	}
	beforeNode, ok := localProvider.Outbound("sub/node-a")
	if !ok {
		t.Fatal("expected sub/node-a to be registered")
	}
	if !localProvider.UpdatedAt().Equal(t1) {
		t.Fatalf("initial UpdatedAt = %v, want %v", localProvider.UpdatedAt(), t1)
	}

	// Atomically replace with identical bytes but newer mtime.
	tmp := filePath + ".tmp"
	if err := os.WriteFile(tmp, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chtimes(tmp, t2, t2); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(tmp, filePath); err != nil {
		t.Fatal(err)
	}

	localProvider.ReloadFileIfChanged()
	if !localProvider.UpdatedAt().Equal(t2) {
		t.Fatalf("UpdatedAt after same-content replace = %v, want %v", localProvider.UpdatedAt(), t2)
	}
	afterNode, ok := localProvider.Outbound("sub/node-a")
	if !ok || afterNode != beforeNode {
		t.Fatal("expected same-content ReloadFileIfChanged to keep existing outbound instance")
	}
}

func TestNewProviderInlineFailureCleansUpRegisteredNodes(t *testing.T) {
	ctx, outMgr := newTestProviderContext(t)
	factory := log.NewNOPFactory()

	existing, err := NewProviderInline(ctx, nil, factory, "p", option.ProviderInlineOptions{
		Outbounds: []option.Outbound{
			{Type: "direct", Tag: "a", Options: &option.DirectOutboundOptions{}},
		},
	})
	if err != nil {
		t.Fatalf("initial NewProviderInline: %v", err)
	}
	t.Cleanup(func() { _ = existing.(*ProviderLocal).Close() })

	// Creating another inline provider with the same tag conflicts on p/a, and must not leave p/b registered.
	if _, err := NewProviderInline(ctx, nil, factory, "p", option.ProviderInlineOptions{
		Outbounds: []option.Outbound{
			{Type: "direct", Tag: "a", Options: &option.DirectOutboundOptions{}},
			{Type: "direct", Tag: "b", Options: &option.DirectOutboundOptions{}},
		},
	}); err == nil {
		t.Fatal("expected duplicate inline provider creation to fail")
	}
	if _, found := outMgr.Outbound("p/a"); !found {
		t.Fatal("expected existing p/a to remain registered")
	}
	if _, found := outMgr.Outbound("p/b"); found {
		t.Fatal("expected failed inline provider node p/b to be cleaned up")
	}
}
