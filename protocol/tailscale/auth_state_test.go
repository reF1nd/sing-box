//go:build with_tailscale

package tailscale

import (
	"context"
	"crypto/tls"
	"errors"
	"net"
	"strings"
	"testing"

	"github.com/sagernet/sing-box/adapter/endpoint"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-tailscale"
	M "github.com/sagernet/sing/common/metadata"
)

func TestStartupPendingAuthErrorStates(t *testing.T) {
	ep := &Endpoint{
		Adapter:      endpoint.NewAdapter(C.TypeTailscale, "ts-test", nil, nil),
		startup:      endpoint.NewStartupCoordinator("ts-test"),
		readyUpdated: make(chan struct{}),
	}
	startupCtx := endpoint.ContextWithStartupDial(context.Background())

	err := ep.startupPendingAuthError(startupCtx, &tailscale.Snapshot{
		State:   tailscale.StateNeedsLogin,
		AuthURL: "https://login.example/step1",
	})
	if !errors.Is(err, endpoint.ErrInteractiveAuthRequired) || !strings.Contains(err.Error(), "https://login.example/step1") {
		t.Fatalf("NeedsLogin: got err=%v, want ErrInteractiveAuthRequired with step1 URL", err)
	}

	err = ep.startupPendingAuthError(startupCtx, &tailscale.Snapshot{
		State: tailscale.StateNeedsMachineAuth,
	})
	if !errors.Is(err, endpoint.ErrInteractiveAuthRequired) {
		t.Fatalf("NeedsMachineAuth: got err=%v, want ErrInteractiveAuthRequired", err)
	}

	lockErr := errors.New("node key unsigned")
	err = ep.startupPendingAuthError(startupCtx, &tailscale.Snapshot{
		State:     tailscale.StateNeedsTailnetLock,
		LockError: lockErr,
	})
	if !errors.Is(err, endpoint.ErrInteractiveAuthRequired) || !strings.Contains(err.Error(), "node key unsigned") {
		t.Fatalf("NeedsTailnetLock: got err=%v, want ErrInteractiveAuthRequired with lock error", err)
	}

	// Online with a reauthentication URL must not block startup dials.
	if err := ep.startupPendingAuthError(startupCtx, &tailscale.Snapshot{
		State:   tailscale.StateNeedsLogin,
		AuthURL: "https://login.example/reauth",
		Online:  true,
	}); err != nil {
		t.Fatalf("Online with reauth URL: got err=%v, want nil", err)
	}

	// Normal starting state without interactive auth must wait instead of failing fast.
	if err := ep.startupPendingAuthError(startupCtx, &tailscale.Snapshot{
		State: tailscale.StateStarting,
	}); err != nil {
		t.Fatalf("Starting: got err=%v, want nil", err)
	}
}

type cycleFailDialer struct {
	owner *endpoint.StartupNode
	err   error
}

func (d cycleFailDialer) DialContext(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, error) {
	if got := endpoint.StartupOwnerFromContext(ctx); got != d.owner {
		return nil, errors.New("missing or mismatched startup owner in certificate HTTP transport dial context")
	}
	return nil, d.err
}

func (d cycleFailDialer) ListenPacket(ctx context.Context, destination M.Socksaddr) (net.PacketConn, error) {
	return nil, d.err
}

func TestCertificateHTTPTransportClonesTLSAndWrapsControlDialer(t *testing.T) {
	ep := &Endpoint{
		Adapter:      endpoint.NewAdapter(C.TypeTailscale, "ts-cert-test", nil, nil),
		startup:      endpoint.NewStartupCoordinator("ts-cert-test"),
		readyUpdated: make(chan struct{}),
	}
	baseTLS := &tls.Config{
		MinVersion: tls.VersionTLS12,
		NextProtos: []string{"http/1.1"},
	}
	cycleErr := endpoint.ErrCircularStartupDependency
	wrappedDialer := ep.wrapUnderlayDialer(cycleFailDialer{
		owner: ep.startup.Node(),
		err:   cycleErr,
	})

	transport := newCertificateHTTPTransport(wrappedDialer, baseTLS)
	if transport.TLSClientConfig == nil || transport.TLSClientConfig == baseTLS {
		t.Fatal("expected cloned TLSClientConfig distinct from environment.TLSConfig")
	}
	transport.TLSClientConfig.NextProtos = append(transport.TLSClientConfig.NextProtos, "h2")
	if len(baseTLS.NextProtos) != 1 || baseTLS.NextProtos[0] != "http/1.1" {
		t.Fatalf("mutating certificate transport TLSClientConfig polluted base TLSConfig: %v", baseTLS.NextProtos)
	}

	_, err := transport.DialContext(t.Context(), "tcp", "127.0.0.1:443")
	if !errors.Is(err, cycleErr) {
		t.Fatalf("DialContext err = %v, want %v", err, cycleErr)
	}
	ep.readyAccess.Lock()
	gotCycleErr := ep.cycleError
	ep.readyAccess.Unlock()
	if !errors.Is(gotCycleErr, cycleErr) {
		t.Fatalf("cycleError = %v, want %v", gotCycleErr, cycleErr)
	}
}
