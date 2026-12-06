//go:build with_tailscale

package tailscale

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/sagernet/sing-box/adapter/endpoint"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/tailscale/ipn"
)

func TestUpdateBlockedAuthURLClearsOnMachineAuthAndRunning(t *testing.T) {
	ep := &Endpoint{
		Adapter:      endpoint.NewAdapter(C.TypeTailscale, "ts-test", nil, nil),
		startup:      endpoint.NewStartupCoordinator("ts-test"),
		readyUpdated: make(chan struct{}),
	}
	startupCtx := endpoint.ContextWithStartupDial(context.Background())

	ep.updateBlockedAuthURL(ipn.NeedsLogin.String(), "https://login.example/step1")
	err := ep.startupPendingAuthError(startupCtx)
	if !errors.Is(err, endpoint.ErrInteractiveAuthRequired) || !strings.Contains(err.Error(), "https://login.example/step1") {
		t.Fatalf("after NeedsLogin: got err=%v, want ErrInteractiveAuthRequired with step1 URL", err)
	}

	// Interactive login succeeded; tailnet now waits for machine approval with empty AuthURL.
	ep.updateBlockedAuthURL(ipn.NeedsMachineAuth.String(), "")
	if err := ep.startupPendingAuthError(startupCtx); err != nil {
		t.Fatalf("after NeedsMachineAuth: got err=%v, want nil", err)
	}

	// Running with a reauthentication URL must not block startup dials.
	ep.updateBlockedAuthURL(ipn.NeedsLogin.String(), "https://login.example/step2")
	ep.updateBlockedAuthURL(ipn.Running.String(), "https://login.example/reauth")
	if err := ep.startupPendingAuthError(startupCtx); err != nil {
		t.Fatalf("after Running with reauth URL: got err=%v, want nil", err)
	}
}
