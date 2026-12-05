package main

import (
	"bytes"
	"encoding/base64"
	stdJSON "encoding/json"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/sagernet/sing-box/include"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing/common/json"

	"github.com/stretchr/testify/require"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

func TestGenerateWARPWireGuardFlowsAndDecode(t *testing.T) {
	ctx := include.Context(t.Context())
	fixedNow := func() time.Time { return time.Date(2026, 12, 5, 12, 0, 0, 0, time.UTC) }

	t.Run("consumer_default_ipv4_single_post_and_roundtrip_decode", func(t *testing.T) {
		mock := newMockWARPRegServer(t)
		var stdout, stderr bytes.Buffer
		err := generateWARPWireGuard(ctx, warpWireGuardGenerateParams{
			warpCommonParams: warpCommonParams{
				AcceptTOS: true,
			},
		}, warpGenerateDeps{
			APIBase: mock.server.URL + "/v0a4471",
			Now:     fixedNow,
			Stdout:  &stdout,
			Stderr:  &stderr,
		})
		require.NoError(t, err)
		require.Len(t, mock.requests, 1)
		require.Equal(t, http.MethodPost, mock.requests[0].Method)

		var ep option.Endpoint
		require.NoError(t, json.UnmarshalContext(ctx, stdout.Bytes(), &ep))
		require.Equal(t, "wireguard", ep.Type)
		require.Equal(t, "warp", ep.Tag)
		opts := ep.Options.(*option.WireGuardEndpointOptions)
		require.Equal(t, uint32(1280), opts.MTU)
		require.Equal(t, []netip.Prefix{
			netip.MustParsePrefix("172.16.0.2/32"),
			netip.MustParsePrefix("2606:4700:110:8a00::2/128"),
		}, []netip.Prefix(opts.Address))
		require.Len(t, opts.Peers, 1)
		peer := opts.Peers[0]
		require.Equal(t, "162.159.192.1", peer.Address)
		require.Equal(t, uint16(2408), peer.Port)
		require.Equal(t, mock.wgPeerPubKey, peer.PublicKey)
		require.Equal(t, []netip.Prefix{
			netip.MustParsePrefix("0.0.0.0/0"),
			netip.MustParsePrefix("::/0"),
		}, []netip.Prefix(peer.AllowedIPs))
		require.Equal(t, []uint8{1, 2, 3}, peer.Reserved)

		clientPriv, err := wgtypes.ParseKey(opts.PrivateKey)
		require.NoError(t, err)
		require.Equal(t, mock.deviceKey, clientPriv.PublicKey().String())

		require.Contains(t, stderr.String(), "Registered WARP WireGuard device: device_id=dev-12345 account_type=Free")
		require.Contains(t, stderr.String(), "IPv4: 162.159.192.1:2408")
		require.Contains(t, stderr.String(), "IPv6: [2606:4700:d0::a29f:c001]:2408")
		require.Contains(t, stderr.String(), "Host: engage.cloudflareclient.com:2408")
		require.NotContains(t, stdout.String()+stderr.String(), "secret-bearer-token-xyz")
	})

	t.Run("ipv6_zero_trust_and_post_without_config_fetches_get", func(t *testing.T) {
		mock := newMockWARPRegServer(t)
		mock.postOmitsCfg = true
		mock.wgEndpointV6 = "[2606:4700:d0::a29f:c001]:0"
		mock.endpointHost = "engage.cloudflareclient.com"
		const jwtSecret = "zt-wg-secret-jwt-123"
		var stdout, stderr bytes.Buffer
		err := generateWARPWireGuard(ctx, warpWireGuardGenerateParams{
			warpCommonParams: warpCommonParams{
				IPv6:      true,
				JWT:       jwtSecret,
				Tag:       "warp-zt-wg",
				AcceptTOS: true,
			},
		}, warpGenerateDeps{
			APIBase: mock.server.URL + "/v0a4471",
			Now:     fixedNow,
			Stdout:  &stdout,
			Stderr:  &stderr,
		})
		require.NoError(t, err)
		require.Len(t, mock.requests, 2)
		require.Equal(t, http.MethodPost, mock.requests[0].Method)
		require.Equal(t, http.MethodGet, mock.requests[1].Method)
		require.Equal(t, jwtSecret, mock.requests[0].JWT)
		require.Empty(t, mock.requests[1].JWT)
		require.NotContains(t, stdout.String()+stderr.String(), jwtSecret)

		var ep option.Endpoint
		require.NoError(t, json.UnmarshalContext(ctx, stdout.Bytes(), &ep))
		require.Equal(t, "warp-zt-wg", ep.Tag)
		opts := ep.Options.(*option.WireGuardEndpointOptions)
		require.Equal(t, "2606:4700:d0::a29f:c001", opts.Peers[0].Address)
		require.Equal(t, uint16(2408), opts.Peers[0].Port)
		require.Contains(t, stderr.String(), "account_type=Zero Trust")
		require.Contains(t, stderr.String(), "Host: engage.cloudflareclient.com:2408")
	})

	t.Run("license_and_name_use_post_put_patch_get_and_apply_refreshed_config", func(t *testing.T) {
		mock := newMockWARPRegServer(t)
		mock.wgEndpointV4 = "162.159.192.9:500"
		const licenseSecret = "WARP-PLUS-WG-SECRET"
		mock.onBeforePut = func() {
			// Simulate Cloudflare rotating client_id after WARP+ license bind.
			mock.mu.Lock()
			mock.clientID = base64.StdEncoding.EncodeToString([]byte{9, 8, 7})
			mock.mu.Unlock()
		}
		var stdout, stderr bytes.Buffer
		err := generateWARPWireGuard(ctx, warpWireGuardGenerateParams{
			warpCommonParams: warpCommonParams{
				License:    licenseSecret,
				DeviceName: "MyWGDevice",
				AcceptTOS:  true,
			},
		}, warpGenerateDeps{
			APIBase: mock.server.URL + "/v0a4471",
			Now:     fixedNow,
			Stdout:  &stdout,
			Stderr:  &stderr,
		})
		require.NoError(t, err)
		require.Len(t, mock.requests, 4)
		require.Equal(t, http.MethodPost, mock.requests[0].Method)
		require.Equal(t, http.MethodPut, mock.requests[1].Method)
		require.Equal(t, http.MethodPatch, mock.requests[2].Method)
		require.Equal(t, http.MethodGet, mock.requests[3].Method)
		var patchMap map[string]any
		require.NoError(t, stdJSON.Unmarshal([]byte(mock.requests[2].RawBody), &patchMap))
		require.Equal(t, map[string]any{"name": "MyWGDevice"}, patchMap)

		var ep option.Endpoint
		require.NoError(t, json.UnmarshalContext(ctx, stdout.Bytes(), &ep))
		opts := ep.Options.(*option.WireGuardEndpointOptions)
		require.Equal(t, uint16(500), opts.Peers[0].Port)
		require.Equal(t, []uint8{9, 8, 7}, opts.Peers[0].Reserved)
		require.Contains(t, stderr.String(), "account_type=WARP+")
		require.NotContains(t, stdout.String()+stderr.String(), licenseSecret)
	})
}

func TestGenerateWARPWireGuardEdgeCasesAndValidation(t *testing.T) {
	ctx := include.Context(t.Context())

	t.Run("single_family_interfaces_and_optional_client_id", func(t *testing.T) {
		// IPv4-only interface, omitted client_id -> Reserved nil, AllowedIPs still dual-stack.
		mock := newMockWARPRegServer(t)
		mock.addrV6 = ""
		mock.clientID = ""
		mock.endpointHost = ""
		var stdout, stderr bytes.Buffer
		err := generateWARPWireGuard(ctx, warpWireGuardGenerateParams{
			warpCommonParams: warpCommonParams{AcceptTOS: true},
		}, warpGenerateDeps{APIBase: mock.server.URL + "/v0a4471", Stdout: &stdout, Stderr: &stderr})
		require.NoError(t, err)
		var ep option.Endpoint
		require.NoError(t, json.UnmarshalContext(ctx, stdout.Bytes(), &ep))
		opts := ep.Options.(*option.WireGuardEndpointOptions)
		require.Equal(t, []netip.Prefix{netip.MustParsePrefix("172.16.0.2/32")}, []netip.Prefix(opts.Address))
		require.Nil(t, opts.Peers[0].Reserved)
		require.Len(t, opts.Peers[0].AllowedIPs, 2)
		require.Contains(t, stderr.String(), "Host: unavailable")

		// IPv6-only interface, AAAA -> explicit 3 zero bytes reserved.
		mock2 := newMockWARPRegServer(t)
		mock2.addrV4 = ""
		mock2.clientID = "AAAA"
		stdout.Reset()
		stderr.Reset()
		err = generateWARPWireGuard(ctx, warpWireGuardGenerateParams{
			warpCommonParams: warpCommonParams{IPv6: true, AcceptTOS: true},
		}, warpGenerateDeps{APIBase: mock2.server.URL + "/v0a4471", Stdout: &stdout, Stderr: &stderr})
		require.NoError(t, err)
		var ep2 option.Endpoint
		require.NoError(t, json.UnmarshalContext(ctx, stdout.Bytes(), &ep2))
		opts2 := ep2.Options.(*option.WireGuardEndpointOptions)
		require.Equal(t, []netip.Prefix{netip.MustParsePrefix("2606:4700:110:8a00::2/128")}, []netip.Prefix(opts2.Address))
		require.Equal(t, []uint8{0, 0, 0}, opts2.Peers[0].Reserved)
	})

	t.Run("invalid_peer_endpoints_and_client_id_rejected", func(t *testing.T) {
		for _, tc := range []struct {
			name    string
			mutate  func(*mockWARPRegServer)
			ipv6    bool
			wantErr string
		}{
			{"missing_ipv4_endpoint", func(m *mockWARPRegServer) { m.wgEndpointV4 = "" }, false, "missing IPv4 endpoint"},
			{"missing_ipv6_endpoint", func(m *mockWARPRegServer) { m.wgEndpointV6 = "" }, true, "missing IPv6 endpoint"},
			{"invalid_unselected_host", func(m *mockWARPRegServer) { m.endpointHost = "bad..host:2408" }, false, "invalid endpoint hostname"},
			{"invalid_peer_public_key", func(m *mockWARPRegServer) { m.wgPeerPubKey = "not-a-wg-key" }, false, "invalid peer public key"},
			{"all_zero_peer_public_key", func(m *mockWARPRegServer) { m.wgPeerPubKey = (wgtypes.Key{}).String() }, false, "invalid peer public key"},
			{"malformed_client_id", func(m *mockWARPRegServer) { m.clientID = "!!!invalid!!!" }, false, "invalid client_id"},
			{"client_id_2_bytes", func(m *mockWARPRegServer) { m.clientID = base64.StdEncoding.EncodeToString([]byte{1, 2}) }, false, "invalid client_id"},
			{"client_id_4_bytes", func(m *mockWARPRegServer) { m.clientID = base64.StdEncoding.EncodeToString([]byte{1, 2, 3, 4}) }, false, "invalid client_id"},
		} {
			t.Run(tc.name, func(t *testing.T) {
				mock := newMockWARPRegServer(t)
				tc.mutate(mock)
				var stdout, stderr bytes.Buffer
				err := generateWARPWireGuard(ctx, warpWireGuardGenerateParams{
					warpCommonParams: warpCommonParams{IPv6: tc.ipv6, AcceptTOS: true},
				}, warpGenerateDeps{APIBase: mock.server.URL + "/v0a4471", Stdout: &stdout, Stderr: &stderr})
				require.ErrorContains(t, err, tc.wantErr)
				require.Empty(t, stdout.String())
				require.Equal(t, 1, mock.deleteCount, "stateless WireGuard error after registration must clean up device")
			})
		}
	})

	t.Run("partial_post_missing_selected_ipv6_endpoint_fetches_get", func(t *testing.T) {
		mock := newMockWARPRegServer(t)
		// POST returns complete IPv4 endpoint + peer key + addresses, but omits selected IPv6 endpoint;
		// GET returns the full IPv6 endpoint.
		mock.postBodyOver = `{"id":"dev-12345","token":"secret-bearer-token-xyz","tunnel_type":"wireguard","config":{"client_id":"` + mock.clientID + `","peers":[{"public_key":"` + mock.wgPeerPubKey + `","endpoint":{"v4":"162.159.192.1:2408","host":"engage.cloudflareclient.com:2408"}}],"interface":{"addresses":{"v4":"172.16.0.2","v6":"2606:4700:110:8a00::2"}}}}`
		var stdout, stderr bytes.Buffer
		err := generateWARPWireGuard(ctx, warpWireGuardGenerateParams{
			warpCommonParams: warpCommonParams{
				IPv6:      true,
				AcceptTOS: true,
			},
		}, warpGenerateDeps{
			APIBase: mock.server.URL + "/v0a4471",
			Stdout:  &stdout,
			Stderr:  &stderr,
		})
		require.NoError(t, err)
		require.Equal(t, 1, mock.postCount)
		require.Equal(t, 1, mock.getCount)
		var ep option.Endpoint
		require.NoError(t, json.UnmarshalContext(ctx, stdout.Bytes(), &ep))
		opts := ep.Options.(*option.WireGuardEndpointOptions)
		require.Equal(t, "2606:4700:d0::a29f:c001", opts.Peers[0].Address)
	})

	t.Run("cross_tunnel_unresolved_pending_preserves_original_pending_on_failure", func(t *testing.T) {
		mock := newMockWARPRegServer(t)
		dir := t.TempDir()
		accountFile := filepath.Join(dir, "cross-pending.json")
		wgPriv, _, _, err := generateWARPClientKeyPair(warpTunnelTypeWireGuard)
		require.NoError(t, err)
		masquePriv, _, _, err := generateWARPClientKeyPair(warpTunnelTypeMASQUE)
		require.NoError(t, err)
		_, err = writeWARPAccountFileAtomic(accountFile, &warpAccountFile{
			Version:    1,
			DeviceID:   "dev-12345",
			Token:      "secret-bearer-token-xyz",
			TunnelType: warpTunnelTypeWireGuard,
			PrivateKey: wgPriv,
		}, false, nil, warpGenerateDeps{})
		require.NoError(t, err)
		_, err = writeWARPAccountFileAtomic(warpPendingPath(accountFile), &warpAccountFile{
			Version:    1,
			DeviceID:   "dev-12345",
			Token:      "secret-bearer-token-xyz",
			TunnelType: warpTunnelTypeMASQUE,
			PrivateKey: masquePriv,
		}, false, nil, warpGenerateDeps{})
		require.NoError(t, err)

		// Server omits key on GET and returns 400 on PATCH: original MASQUE .pending must remain intact,
		// while temporary .pending.next is cleaned up on definite 400 rejection.
		mock.omitsGetKey = true
		mock.patchStatus = http.StatusBadRequest
		var stdout, stderr bytes.Buffer
		err = generateWARPWireGuard(ctx, warpWireGuardGenerateParams{
			warpCommonParams: warpCommonParams{
				AccountFile: accountFile,
				ReEnroll:    true,
			},
		}, warpGenerateDeps{
			APIBase: mock.server.URL + "/v0a4471",
			Stdout:  &stdout,
			Stderr:  &stderr,
		})
		require.ErrorContains(t, err, "400")
		preserved, _, err := loadWARPAccountFile(warpPendingPath(accountFile))
		require.NoError(t, err)
		require.Equal(t, masquePriv, preserved.PrivateKey)
		_, nextErr := os.Stat(accountFile + ".pending.next")
		require.True(t, os.IsNotExist(nextErr))

		// When PATCH fails with 500 (uncertain outcome), BOTH .pending and .pending.next remain on disk;
		// if Cloudflare actually applied .pending.next, a subsequent run reconciles it on startup.
		mock.patchStatus = http.StatusInternalServerError
		stdout.Reset()
		stderr.Reset()
		err = generateWARPWireGuard(ctx, warpWireGuardGenerateParams{
			warpCommonParams: warpCommonParams{
				AccountFile: accountFile,
				ReEnroll:    true,
			},
		}, warpGenerateDeps{
			APIBase: mock.server.URL + "/v0a4471",
			Stdout:  &stdout,
			Stderr:  &stderr,
		})
		require.ErrorContains(t, err, "500")
		nextAcc, _, err := loadWARPAccountFile(warpPendingNextPath(accountFile))
		require.NoError(t, err)
		nextPub, err := deriveWARPClientPublicKey(nextAcc.TunnelType, nextAcc.PrivateKey)
		require.NoError(t, err)

		// Even if a second --re-enroll runs while GET still omits key and PATCH fails with 400,
		// it reuses .pending.next in place and does NOT overwrite or delete it.
		mock.patchStatus = http.StatusBadRequest
		err = generateWARPWireGuard(ctx, warpWireGuardGenerateParams{
			warpCommonParams: warpCommonParams{
				AccountFile: accountFile,
				ReEnroll:    true,
			},
		}, warpGenerateDeps{
			APIBase: mock.server.URL + "/v0a4471",
			Stdout:  &stdout,
			Stderr:  &stderr,
		})
		require.ErrorContains(t, err, "400")
		stillNext, _, err := loadWARPAccountFile(warpPendingNextPath(accountFile))
		require.NoError(t, err)
		require.Equal(t, nextAcc.PrivateKey, stillNext.PrivateKey)

		// Now suppose Cloudflare reports nextPub on GET: plain reuse promotes .pending.next and cleans up both sidecars!
		mock.omitsGetKey = false
		mock.deviceKey = nextPub
		mock.deviceTunType = warpTunnelTypeWireGuard
		mock.patchStatus = http.StatusOK
		stdout.Reset()
		stderr.Reset()
		err = generateWARPWireGuard(ctx, warpWireGuardGenerateParams{
			warpCommonParams: warpCommonParams{
				AccountFile: accountFile,
			},
		}, warpGenerateDeps{
			APIBase: mock.server.URL + "/v0a4471",
			Stdout:  &stdout,
			Stderr:  &stderr,
		})
		require.NoError(t, err)
		promotedWG, _, err := loadWARPAccountFile(accountFile)
		require.NoError(t, err)
		require.Equal(t, nextAcc.PrivateKey, promotedWG.PrivateKey)
		_, pendErr := os.Stat(warpPendingPath(accountFile))
		require.True(t, os.IsNotExist(pendErr))
		_, nextErr = os.Stat(warpPendingNextPath(accountFile))
		require.True(t, os.IsNotExist(nextErr))

		// Broken stdout pipe on stateless WireGuard returns error without SIGPIPE crash and cleans up cloud device.
		mockPipe := newMockWARPRegServer(t)
		pr, pw, err := os.Pipe()
		require.NoError(t, err)
		require.NoError(t, pr.Close())
		defer pw.Close()
		stderr.Reset()
		err = generateWARPWireGuard(ctx, warpWireGuardGenerateParams{
			warpCommonParams: warpCommonParams{AcceptTOS: true},
		}, warpGenerateDeps{
			APIBase: mockPipe.server.URL + "/v0a4471",
			Stdout:  pw,
			Stderr:  &stderr,
		})
		require.Error(t, err)
		require.Equal(t, 1, mockPipe.deleteCount)
	})
}

func TestGenerateWARPCrossCommandAccountLifecycle(t *testing.T) {
	ctx := include.Context(t.Context())
	mock := newMockWARPRegServer(t)
	accountFile := filepath.Join(t.TempDir(), "shared-warp.json")
	deps := func(stdout, stderr *bytes.Buffer) warpGenerateDeps {
		return warpGenerateDeps{
			APIBase: mock.server.URL + "/v0a4471",
			Stdin:   errReader{},
			Stdout:  stdout,
			Stderr:  stderr,
		}
	}

	// 1. Fresh WireGuard registration saved to account file.
	var stdout, stderr bytes.Buffer
	err := generateWARPWireGuard(ctx, warpWireGuardGenerateParams{
		warpCommonParams: warpCommonParams{
			AccountFile: accountFile,
			AcceptTOS:   true,
		},
	}, deps(&stdout, &stderr))
	require.NoError(t, err)
	require.Equal(t, 1, mock.postCount)
	wgAcc1, _, err := loadWARPAccountFile(accountFile)
	require.NoError(t, err)
	require.Equal(t, warpTunnelTypeWireGuard, wgAcc1.TunnelType)

	// 2. Same-type WireGuard rotation with --re-enroll changes key without extra POST.
	stdout.Reset()
	stderr.Reset()
	err = generateWARPWireGuard(ctx, warpWireGuardGenerateParams{
		warpCommonParams: warpCommonParams{
			AccountFile: accountFile,
			ReEnroll:    true,
		},
	}, deps(&stdout, &stderr))
	require.NoError(t, err)
	require.Equal(t, 1, mock.postCount)
	wgAcc2, _, err := loadWARPAccountFile(accountFile)
	require.NoError(t, err)
	require.Equal(t, wgAcc1.DeviceID, wgAcc2.DeviceID)
	require.NotEqual(t, wgAcc1.PrivateKey, wgAcc2.PrivateKey)

	// 3. Passing WireGuard account file to warp-masque without --re-enroll fails cleanly.
	stdout.Reset()
	stderr.Reset()
	err = generateWARPMASQUE(ctx, warpMASQUEGenerateParams{
		Version:          3,
		warpCommonParams: warpCommonParams{AccountFile: accountFile},
	}, deps(&stdout, &stderr))
	require.ErrorContains(t, err, "pass --re-enroll")

	// 4. Switch WireGuard -> MASQUE with --re-enroll.
	stdout.Reset()
	stderr.Reset()
	err = generateWARPMASQUE(ctx, warpMASQUEGenerateParams{
		Version: 3,
		warpCommonParams: warpCommonParams{
			AccountFile: accountFile,
			ReEnroll:    true,
		},
	}, deps(&stdout, &stderr))
	require.NoError(t, err)
	require.Equal(t, 1, mock.postCount)
	masqueAcc, _, err := loadWARPAccountFile(accountFile)
	require.NoError(t, err)
	require.Equal(t, warpTunnelTypeMASQUE, masqueAcc.TunnelType)
	require.Equal(t, wgAcc1.DeviceID, masqueAcc.DeviceID)

	var masqueEP option.Endpoint
	require.NoError(t, json.UnmarshalContext(ctx, stdout.Bytes(), &masqueEP))
	require.Equal(t, "masque-client", masqueEP.Type)

	// 5. Passing MASQUE account file to warp-wireguard without --re-enroll fails cleanly.
	stdout.Reset()
	stderr.Reset()
	err = generateWARPWireGuard(ctx, warpWireGuardGenerateParams{
		warpCommonParams: warpCommonParams{AccountFile: accountFile},
	}, deps(&stdout, &stderr))
	require.ErrorContains(t, err, "pass --re-enroll")

	// 6. Switch MASQUE -> WireGuard with --re-enroll.
	stdout.Reset()
	stderr.Reset()
	err = generateWARPWireGuard(ctx, warpWireGuardGenerateParams{
		warpCommonParams: warpCommonParams{
			AccountFile: accountFile,
			ReEnroll:    true,
		},
	}, deps(&stdout, &stderr))
	require.NoError(t, err)
	require.Equal(t, 1, mock.postCount)
	wgAcc3, _, err := loadWARPAccountFile(accountFile)
	require.NoError(t, err)
	require.Equal(t, warpTunnelTypeWireGuard, wgAcc3.TunnelType)
	require.Equal(t, wgAcc1.DeviceID, wgAcc3.DeviceID)
	require.NotEqual(t, wgAcc2.PrivateKey, wgAcc3.PrivateKey)

	var wgEP option.Endpoint
	require.NoError(t, json.UnmarshalContext(ctx, stdout.Bytes(), &wgEP))
	require.Equal(t, "wireguard", wgEP.Type)
	wgOpts := wgEP.Options.(*option.WireGuardEndpointOptions)
	require.Equal(t, wgAcc3.PrivateKey, wgOpts.PrivateKey)

	// 7. Delete via warp-wireguard removes cloud device and local file.
	stdout.Reset()
	stderr.Reset()
	err = generateWARPWireGuard(ctx, warpWireGuardGenerateParams{
		warpCommonParams: warpCommonParams{
			AccountFile: accountFile,
			Delete:      true,
		},
	}, deps(&stdout, &stderr))
	require.NoError(t, err)
	require.Equal(t, 1, mock.deleteCount)
	require.Empty(t, stdout.String())
	_, err = os.Stat(accountFile)
	require.True(t, os.IsNotExist(err))
}
