package main

import (
	"bytes"
	"context"
	"encoding/base64"
	stdJSON "encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sagernet/sing-box/include"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing/common/json"

	"github.com/spf13/cobra"
	"github.com/stretchr/testify/require"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

func generatePeerWGPublicKey(t *testing.T) string {
	t.Helper()
	key, err := wgtypes.GeneratePrivateKey()
	require.NoError(t, err)
	return key.PublicKey().String()
}

type recordedWARPRequest struct {
	Method      string
	Path        string
	ContentType string
	HasBody     bool
	RawBody     string
	JWT         string
	Auth        string
}

type mockWARPRegServer struct {
	server *httptest.Server
	mu     sync.Mutex

	requests []recordedWARPRequest

	postCount   int
	getCount    int
	patchCount  int
	putCount    int
	deleteCount int

	postJWT        string
	patchJWT       string
	patchAuth      string
	enrolledPubKey string
	enrolledDevice string
	deviceKey      string
	deviceTunType  string
	deviceName     string
	accountType    string
	warpPlus       bool
	boundLicense   string

	wgPeerPubKey   string
	clientID       string
	endpointHost   string
	wgEndpointV4   string
	wgEndpointV6   string
	addrV4         string
	addrV6         string
	omitsGetKey    bool
	postOmitsCfg   bool
	postStatus     int
	getStatus      int
	patchStatus    int
	putStatus      int
	deleteStatus   int
	postBodyOver   string
	getBodyOver    string
	patchBodyOver  string
	putBodyOver    string
	deleteBodyOver string
	redirectTo     string
	onBeforePut    func()
	onBeforePatch  func()
	onBeforeDelete func()
}

func newMockWARPRegServer(t *testing.T) *mockWARPRegServer {
	t.Helper()
	m := &mockWARPRegServer{
		wgPeerPubKey:  generatePeerWGPublicKey(t),
		clientID:      base64.StdEncoding.EncodeToString([]byte{1, 2, 3}),
		deviceTunType: warpTunnelTypeWireGuard,
		postStatus:    http.StatusOK,
		getStatus:     http.StatusOK,
		patchStatus:   http.StatusOK,
		putStatus:     http.StatusOK,
		deleteStatus:  http.StatusNoContent,
		endpointHost:  "engage.cloudflareclient.com:2408",
		wgEndpointV4:  "162.159.192.1:2408",
		wgEndpointV6:  "[2606:4700:d0::a29f:c001]:2408",
		addrV4:        "172.16.0.2",
		addrV6:        "2606:4700:110:8a00::2",
		accountType:   "free",
	}
	m.server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		m.mu.Lock()
		if m.redirectTo != "" {
			loc := m.redirectTo
			m.mu.Unlock()
			w.Header().Set("Location", loc)
			w.WriteHeader(http.StatusTemporaryRedirect)
			return
		}
		require.Equal(t, warpAPIUserAgent, r.Header.Get("User-Agent"))
		require.Equal(t, warpAPIClientVersion, r.Header.Get("CF-Client-Version"))
		body, err := io.ReadAll(r.Body)
		require.NoError(t, err)

		m.requests = append(m.requests, recordedWARPRequest{
			Method:      r.Method,
			Path:        r.URL.Path,
			ContentType: r.Header.Get("Content-Type"),
			HasBody:     len(body) > 0,
			RawBody:     string(body),
			JWT:         r.Header.Get("CF-Access-Jwt-Assertion"),
			Auth:        r.Header.Get("Authorization"),
		})

		buildDeviceResp := func(includeToken bool) map[string]any {
			resp := map[string]any{
				"id":          "dev-12345",
				"tunnel_type": m.deviceTunType,
				"account": map[string]any{
					"id":           "acc-99999",
					"account_type": m.accountType,
					"warp_plus":    m.warpPlus,
					"license":      m.boundLicense,
				},
				"config": map[string]any{
					"client_id": m.clientID,
					"peers": []map[string]any{
						{
							"public_key": m.wgPeerPubKey,
							"endpoint": map[string]any{
								"v4":   m.wgEndpointV4,
								"v6":   m.wgEndpointV6,
								"host": m.endpointHost,
							},
						},
					},
					"interface": map[string]any{
						"addresses": map[string]any{
							"v4": m.addrV4,
							"v6": m.addrV6,
						},
					},
				},
			}
			if !m.omitsGetKey {
				resp["key"] = m.deviceKey
			}
			if includeToken {
				resp["token"] = "secret-bearer-token-xyz"
			}
			return resp
		}

		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/v0a4471/reg":
			m.postCount++
			m.postJWT = r.Header.Get("CF-Access-Jwt-Assertion")
			require.Empty(t, r.Header.Get("Authorization"))
			var req warpRegistrationRequest
			require.NoError(t, json.Unmarshal(body, &req))
			require.Equal(t, warpKeyTypeCurve25519, req.KeyType)
			require.Equal(t, warpTunnelTypeWireGuard, req.TunType)
			require.Len(t, req.Serial, 16)
			if m.postStatus != http.StatusOK {
				status := m.postStatus
				over := m.postBodyOver
				m.mu.Unlock()
				w.WriteHeader(status)
				if over != "" {
					_, _ = w.Write([]byte(over))
					return
				}
				_, _ = w.Write([]byte(`{"errors":[{"code":1001,"message":"denied"}]}`))
				return
			}
			m.deviceKey = req.Key
			m.deviceTunType = req.TunType
			if m.postJWT != "" {
				m.accountType = "team"
			}
			over := m.postBodyOver
			omitsCfg := m.postOmitsCfg
			var payload []byte
			if over != "" {
				payload = []byte(over)
			} else if omitsCfg {
				payload = []byte(`{"id":"dev-12345","token":"secret-bearer-token-xyz"}`)
			} else {
				payload, err = json.Marshal(buildDeviceResp(true))
				require.NoError(t, err)
			}
			m.mu.Unlock()
			_, _ = w.Write(payload)

		case r.Method == http.MethodGet && r.URL.Path == "/v0a4471/reg/dev-12345":
			m.getCount++
			require.Empty(t, r.Header.Get("CF-Access-Jwt-Assertion"))
			require.Equal(t, "Bearer secret-bearer-token-xyz", r.Header.Get("Authorization"))
			if m.getStatus != http.StatusOK {
				status := m.getStatus
				over := m.getBodyOver
				m.mu.Unlock()
				w.WriteHeader(status)
				if over != "" {
					_, _ = w.Write([]byte(over))
					return
				}
				_, _ = w.Write([]byte(`{"errors":[{"code":3001,"message":"get failed"}]}`))
				return
			}
			over := m.getBodyOver
			var payload []byte
			if over != "" {
				payload = []byte(over)
			} else {
				payload, err = json.Marshal(buildDeviceResp(false))
				require.NoError(t, err)
			}
			m.mu.Unlock()
			_, _ = w.Write(payload)

		case r.Method == http.MethodPut && r.URL.Path == "/v0a4471/reg/dev-12345/account":
			m.putCount++
			require.Empty(t, r.Header.Get("CF-Access-Jwt-Assertion"))
			require.Equal(t, "Bearer secret-bearer-token-xyz", r.Header.Get("Authorization"))
			var req warpAccountLicenseRequest
			require.NoError(t, json.Unmarshal(body, &req))
			hook := m.onBeforePut
			m.mu.Unlock()
			if hook != nil {
				hook()
			}
			m.mu.Lock()
			if m.putStatus != http.StatusOK {
				status := m.putStatus
				over := m.putBodyOver
				m.mu.Unlock()
				w.WriteHeader(status)
				if over != "" {
					_, _ = w.Write([]byte(over))
					return
				}
				if status != http.StatusNoContent {
					_, _ = w.Write([]byte(`{"errors":[{"code":2009,"message":"license rejected"}]}`))
				}
				return
			}
			m.boundLicense = req.License
			m.accountType = "unlimited"
			m.warpPlus = true
			over := m.putBodyOver
			var payload []byte
			if over != "" {
				payload = []byte(over)
			} else {
				payload, err = json.Marshal(map[string]any{
					"id":           "acc-unrelated-777",
					"account_type": m.accountType,
					"warp_plus":    m.warpPlus,
					"license":      m.boundLicense,
				})
				require.NoError(t, err)
			}
			m.mu.Unlock()
			_, _ = w.Write(payload)

		case r.Method == http.MethodPatch && r.URL.Path == "/v0a4471/reg/dev-12345":
			m.patchCount++
			m.patchJWT = r.Header.Get("CF-Access-Jwt-Assertion")
			m.patchAuth = r.Header.Get("Authorization")
			var req warpDeviceUpdateRequest
			require.NoError(t, json.Unmarshal(body, &req))
			hook := m.onBeforePatch
			m.mu.Unlock()
			if hook != nil {
				hook()
			}
			m.mu.Lock()
			if m.patchStatus != http.StatusOK {
				status := m.patchStatus
				over := m.patchBodyOver
				m.mu.Unlock()
				w.WriteHeader(status)
				if over != "" {
					_, _ = w.Write([]byte(over))
					return
				}
				if status != http.StatusNoContent {
					_, _ = w.Write([]byte(`{"errors":[{"code":2002,"message":"enroll rejected"}]}`))
				}
				return
			}
			if req.Key != "" {
				m.enrolledPubKey = req.Key
				m.deviceKey = req.Key
				m.deviceTunType = req.TunType
			}
			if req.Name != "" {
				m.enrolledDevice = req.Name
				m.deviceName = req.Name
			}
			over := m.patchBodyOver
			var payload []byte
			if over != "" {
				payload = []byte(over)
			} else {
				payload, err = json.Marshal(buildDeviceResp(false))
				require.NoError(t, err)
			}
			m.mu.Unlock()
			_, _ = w.Write(payload)

		case r.Method == http.MethodDelete && r.URL.Path == "/v0a4471/reg/dev-12345":
			m.deleteCount++
			require.Empty(t, r.Header.Get("CF-Access-Jwt-Assertion"))
			require.Equal(t, "Bearer secret-bearer-token-xyz", r.Header.Get("Authorization"))
			hook := m.onBeforeDelete
			m.mu.Unlock()
			if hook != nil {
				hook()
			}
			m.mu.Lock()
			status := m.deleteStatus
			over := m.deleteBodyOver
			m.mu.Unlock()
			w.WriteHeader(status)
			if over != "" {
				_, _ = w.Write([]byte(over))
			}

		default:
			m.mu.Unlock()
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	t.Cleanup(m.server.Close)
	return m
}

type recordingRoundTripper struct {
	base http.RoundTripper
	mu   sync.Mutex
	reqs []struct {
		Method      string
		BodyNil     bool
		ContentType string
	}
}

func (rt *recordingRoundTripper) RoundTrip(req *http.Request) (*http.Response, error) {
	rt.mu.Lock()
	rt.reqs = append(rt.reqs, struct {
		Method      string
		BodyNil     bool
		ContentType string
	}{
		Method:      req.Method,
		BodyNil:     req.Body == nil,
		ContentType: req.Header.Get("Content-Type"),
	})
	rt.mu.Unlock()
	base := rt.base
	if base == nil {
		base = http.DefaultTransport
	}
	return base.RoundTrip(req)
}

type errReader struct{}

func (errReader) Read([]byte) (int, error) {
	return 0, errors.New("stdin must not be read")
}

func writeTestRawWARPFile(t *testing.T, path string, content string) {
	t.Helper()
	tmpFile, err := createWARPTempFile(filepath.Dir(path))
	require.NoError(t, err)
	tmpPath := tmpFile.Name()
	_, err = tmpFile.WriteString(content)
	require.NoError(t, err)
	require.NoError(t, tmpFile.Close())
	require.NoError(t, os.Rename(tmpPath, path))
}

func TestGenerateWARPAccountLifecycleAndDelete(t *testing.T) {
	ctx := include.Context(t.Context())
	fixedNow := func() time.Time { return time.Date(2026, 12, 5, 10, 0, 0, 0, time.UTC) }

	t.Run("fresh_with_license_and_name_checkpoints_before_put_then_reuses_rotates_and_deletes", func(t *testing.T) {
		mock := newMockWARPRegServer(t)
		accountFile := filepath.Join(t.TempDir(), "warp-wg.json")
		const licenseSecret = "LIC-SECRET-1111-2222"

		var checkpointedWGKey string
		mock.onBeforePut = func() {
			mock.onBeforePut = nil
			acc, _, err := loadWARPAccountFile(accountFile)
			require.NoError(t, err)
			require.Equal(t, warpTunnelTypeWireGuard, acc.TunnelType)
			require.Equal(t, "dev-12345", acc.DeviceID)
			pub, err := deriveWARPClientPublicKey(acc.PrivateKey)
			require.NoError(t, err)
			checkpointedWGKey = pub
		}

		rt := &recordingRoundTripper{}
		var stdout, stderr bytes.Buffer
		err := generateWARPWireGuard(ctx, warpWireGuardGenerateParams{
			warpCommonParams: warpCommonParams{
				License:     licenseSecret,
				DeviceName:  "LicensedBox",
				AccountFile: accountFile,
				AcceptTOS:   true,
			},
		}, warpGenerateDeps{
			HTTPClient: &http.Client{Transport: rt, Timeout: 10 * time.Second},
			APIBase:    mock.server.URL + "/v0a4471",
			Now:        fixedNow,
			Stdout:     &stdout,
			Stderr:     &stderr,
		})
		require.NoError(t, err)
		require.NotEmpty(t, checkpointedWGKey)

		// Request order: POST -> PUT -> PATCH -> GET
		require.Len(t, mock.requests, 4)
		require.Equal(t, http.MethodPost, mock.requests[0].Method)
		require.Equal(t, http.MethodPut, mock.requests[1].Method)
		require.Equal(t, http.MethodPatch, mock.requests[2].Method)
		require.Equal(t, http.MethodGet, mock.requests[3].Method)
		require.True(t, rt.reqs[3].BodyNil)
		require.Empty(t, rt.reqs[3].ContentType)

		info, err := os.Stat(accountFile)
		require.NoError(t, err)
		if runtime.GOOS != "windows" {
			require.Equal(t, os.FileMode(0o600), info.Mode().Perm())
		}
		rawFile, err := os.ReadFile(accountFile)
		require.NoError(t, err)
		require.NotContains(t, string(rawFile), licenseSecret)
		require.NotContains(t, stdout.String()+stderr.String(), licenseSecret)
		require.Contains(t, stderr.String(), "account_type=WARP+")

		acc, _, err := loadWARPAccountFile(accountFile)
		require.NoError(t, err)
		require.Equal(t, warpTunnelTypeWireGuard, acc.TunnelType)
		require.Equal(t, "dev-12345", acc.DeviceID)
		require.False(t, acc.ZeroTrust)

		// Plain reuse: single GET, no stdin read, preserves key, switches to IPv6.
		mock.requests = nil
		stdout.Reset()
		stderr.Reset()
		failReader := errReader{}
		err = generateWARPWireGuard(ctx, warpWireGuardGenerateParams{
			warpCommonParams: warpCommonParams{
				IPv6:        true,
				AccountFile: accountFile,
				AcceptTOS:   false,
			},
		}, warpGenerateDeps{
			APIBase: mock.server.URL + "/v0a4471",
			Stdin:   failReader,
			Stdout:  &stdout,
			Stderr:  &stderr,
		})
		require.NoError(t, err)
		require.Len(t, mock.requests, 1)
		require.Equal(t, http.MethodGet, mock.requests[0].Method)
		require.Contains(t, stderr.String(), "Loaded WARP WireGuard device: device_id=dev-12345 account_type=WARP+")

		var ep option.Endpoint
		require.NoError(t, json.UnmarshalContext(ctx, stdout.Bytes(), &ep))
		opts := ep.Options.(*option.WireGuardEndpointOptions)
		require.Equal(t, "2606:4700:d0::a29f:c001", opts.Peers[0].Address)
		require.Equal(t, acc.PrivateKey, opts.PrivateKey)

		// Reuse with license + name + re-enroll: GET -> PUT -> PATCH (key+name) -> GET
		mock.requests = nil
		stdout.Reset()
		stderr.Reset()
		oldKey := acc.PrivateKey
		err = generateWARPWireGuard(ctx, warpWireGuardGenerateParams{
			warpCommonParams: warpCommonParams{
				AccountFile: accountFile,
				License:     "NEW-LIC-3333",
				DeviceName:  "RotatedBox",
				ReEnroll:    true,
			},
		}, warpGenerateDeps{
			APIBase: mock.server.URL + "/v0a4471",
			Stdin:   failReader,
			Stdout:  &stdout,
			Stderr:  &stderr,
		})
		require.NoError(t, err)
		require.Len(t, mock.requests, 4)
		require.Equal(t, http.MethodGet, mock.requests[0].Method)
		require.Equal(t, http.MethodPut, mock.requests[1].Method)
		require.Equal(t, http.MethodPatch, mock.requests[2].Method)
		require.Equal(t, http.MethodGet, mock.requests[3].Method)
		acc2, _, err := loadWARPAccountFile(accountFile)
		require.NoError(t, err)
		require.NotEqual(t, oldKey, acc2.PrivateKey)

		// Rename-only PATCH sends ONLY {"name":"..."}.
		mock.requests = nil
		stdout.Reset()
		stderr.Reset()
		err = generateWARPWireGuard(ctx, warpWireGuardGenerateParams{
			warpCommonParams: warpCommonParams{
				AccountFile: accountFile,
				DeviceName:  "OnlyRenamed",
			},
		}, warpGenerateDeps{
			APIBase: mock.server.URL + "/v0a4471",
			Stdin:   failReader,
			Stdout:  &stdout,
			Stderr:  &stderr,
		})
		require.NoError(t, err)
		require.Len(t, mock.requests, 3)
		require.Equal(t, http.MethodPatch, mock.requests[1].Method)
		var patchKeys map[string]any
		require.NoError(t, stdJSON.Unmarshal([]byte(mock.requests[1].RawBody), &patchKeys))
		require.Equal(t, map[string]any{"name": "OnlyRenamed"}, patchKeys)

		// Delete succeeds with 204, removes local account file, emits empty stdout.
		mock.requests = nil
		stdout.Reset()
		stderr.Reset()
		rtDel := &recordingRoundTripper{}
		err = generateWARPWireGuard(ctx, warpWireGuardGenerateParams{
			warpCommonParams: warpCommonParams{
				AccountFile: accountFile,
				Delete:      true,
			},
		}, warpGenerateDeps{
			HTTPClient: &http.Client{Transport: rtDel, Timeout: 10 * time.Second},
			APIBase:    mock.server.URL + "/v0a4471",
			Stdin:      failReader,
			Stdout:     &stdout,
			Stderr:     &stderr,
		})
		require.NoError(t, err)
		require.Len(t, mock.requests, 1)
		require.Equal(t, http.MethodDelete, mock.requests[0].Method)
		require.True(t, rtDel.reqs[0].BodyNil)
		require.Empty(t, rtDel.reqs[0].ContentType)
		require.Empty(t, stdout.String())
		require.Contains(t, stderr.String(), "Deleted WARP device: device_id=dev-12345")
		_, err = os.Stat(accountFile)
		require.True(t, os.IsNotExist(err))
	})

	t.Run("zero_trust_account_file_persists_and_rejects_license", func(t *testing.T) {
		mock := newMockWARPRegServer(t)
		accountFile := filepath.Join(t.TempDir(), "zt.json")
		var stdout, stderr bytes.Buffer
		err := generateWARPWireGuard(ctx, warpWireGuardGenerateParams{
			warpCommonParams: warpCommonParams{
				JWT:         "zt-jwt-secret",
				AccountFile: accountFile,
				AcceptTOS:   true,
			},
		}, warpGenerateDeps{
			APIBase: mock.server.URL + "/v0a4471",
			Stdout:  &stdout,
			Stderr:  &stderr,
		})
		require.NoError(t, err)
		saved, _, err := loadWARPAccountFile(accountFile)
		require.NoError(t, err)
		require.True(t, saved.ZeroTrust)

		// Reuse without --jwt preserves Zero Trust status even if account metadata is absent.
		mock.accountType = ""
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
		require.Contains(t, stderr.String(), "account_type=Zero Trust")

		// --license on saved Zero Trust account is rejected before any PUT.
		putBefore := mock.putCount
		err = generateWARPWireGuard(ctx, warpWireGuardGenerateParams{
			warpCommonParams: warpCommonParams{
				AccountFile: accountFile,
				License:     "LIC-ZT-FORBIDDEN",
			},
		}, warpGenerateDeps{
			APIBase: mock.server.URL + "/v0a4471",
			Stdout:  &stdout,
			Stderr:  &stderr,
		})
		require.ErrorContains(t, err, "Zero Trust")
		require.Equal(t, putBefore, mock.putCount)
	})

	t.Run("pending_key_reconciliation_and_delete_error_retention", func(t *testing.T) {
		mock := newMockWARPRegServer(t)
		accountFile := filepath.Join(t.TempDir(), "recover.json")
		var stdout, stderr bytes.Buffer

		// Initial fresh WireGuard registration succeeds and saves active file.
		require.NoError(t, generateWARPWireGuard(ctx, warpWireGuardGenerateParams{
			warpCommonParams: warpCommonParams{
				AccountFile: accountFile,
				AcceptTOS:   true,
			},
		}, warpGenerateDeps{
			APIBase: mock.server.URL + "/v0a4471",
			Stdout:  &stdout,
			Stderr:  &stderr,
		}))

		// Rotation fails on PATCH with 500 (uncertain outcome), keeping active file and .pending.
		mock.patchStatus = http.StatusInternalServerError
		stdout.Reset()
		stderr.Reset()
		err := generateWARPWireGuard(ctx, warpWireGuardGenerateParams{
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
		require.Empty(t, stdout.String())
		_, statErr := os.Stat(accountFile)
		require.NoError(t, statErr)
		_, statErr = os.Stat(warpPendingPath(accountFile))
		require.NoError(t, statErr)

		// Suppose cloud actually applied the pending WireGuard key before returning 500.
		pendingAcc, _, err := loadWARPAccountFile(warpPendingPath(accountFile))
		require.NoError(t, err)
		pendingPub, err := deriveWARPClientPublicKey(pendingAcc.PrivateKey)
		require.NoError(t, err)
		mock.mu.Lock()
		mock.deviceKey = pendingPub
		mock.patchStatus = http.StatusOK
		mock.mu.Unlock()

		// Next run reconciles .pending -> active and removes .pending.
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
		_, statErr = os.Stat(warpPendingPath(accountFile))
		require.True(t, os.IsNotExist(statErr))
		activeAcc, _, err := loadWARPAccountFile(accountFile)
		require.NoError(t, err)
		require.Equal(t, pendingAcc.PrivateKey, activeAcc.PrivateKey)

		// Obsolete .pending is cleaned up when remote key matches active key.
		obsoletePriv, _, _, err := generateWARPClientKeyPair()
		require.NoError(t, err)
		_, err = writeWARPAccountFileAtomic(warpPendingPath(accountFile), &warpAccountFile{
			Version:    1,
			DeviceID:   "dev-12345",
			Token:      "secret-bearer-token-xyz",
			TunnelType: warpTunnelTypeWireGuard,
			PrivateKey: obsoletePriv,
		}, false, nil, warpGenerateDeps{})
		require.NoError(t, err)
		stdout.Reset()
		stderr.Reset()
		require.NoError(t, generateWARPWireGuard(ctx, warpWireGuardGenerateParams{
			warpCommonParams: warpCommonParams{AccountFile: accountFile},
		}, warpGenerateDeps{
			APIBase: mock.server.URL + "/v0a4471",
			Stdout:  &stdout,
			Stderr:  &stderr,
		}))
		_, statErr = os.Stat(warpPendingPath(accountFile))
		require.True(t, os.IsNotExist(statErr))

		// Delete returning 404 retains the local account file.
		mock.deleteStatus = http.StatusNotFound
		stdout.Reset()
		stderr.Reset()
		err = generateWARPWireGuard(ctx, warpWireGuardGenerateParams{
			warpCommonParams: warpCommonParams{
				AccountFile: accountFile,
				Delete:      true,
			},
		}, warpGenerateDeps{
			APIBase: mock.server.URL + "/v0a4471",
			Stdout:  &stdout,
			Stderr:  &stderr,
		})
		require.ErrorContains(t, err, "404")
		require.Empty(t, stdout.String())
		_, statErr = os.Stat(accountFile)
		require.NoError(t, statErr)

		// Delete returning 200 OK with empty body succeeds, and unlink failure reports cloud deletion.
		mock.deleteStatus = http.StatusOK
		stdout.Reset()
		stderr.Reset()
		err = generateWARPWireGuard(ctx, warpWireGuardGenerateParams{
			warpCommonParams: warpCommonParams{
				AccountFile: accountFile,
				Delete:      true,
			},
		}, warpGenerateDeps{
			APIBase:    mock.server.URL + "/v0a4471",
			Stdout:     &stdout,
			Stderr:     &stderr,
			RemoveFile: func(string) error { return errors.New("unlink denied") },
		})
		require.ErrorContains(t, err, "remove local account file")
		require.Contains(t, stderr.String(), "Deleted WARP device on Cloudflare")
		require.Empty(t, stdout.String())
	})

	t.Run("account_file_security_checks_lock_and_cobra_flag_conflicts", func(t *testing.T) {
		dir := t.TempDir()
		validWGKey, _, _, err := generateWARPClientKeyPair()
		require.NoError(t, err)

		// Symlink rejected.
		target := filepath.Join(dir, "real.json")
		require.NoError(t, os.WriteFile(target, []byte("{}"), 0o600))
		link := filepath.Join(dir, "link.json")
		require.NoError(t, os.Symlink(target, link))
		err = generateWARPWireGuard(ctx, warpWireGuardGenerateParams{
			warpCommonParams: warpCommonParams{AccountFile: link, AcceptTOS: true},
		}, warpGenerateDeps{})
		require.ErrorContains(t, err, "symbolic link")

		// Directory rejected.
		err = generateWARPWireGuard(ctx, warpWireGuardGenerateParams{
			warpCommonParams: warpCommonParams{AccountFile: dir, AcceptTOS: true},
		}, warpGenerateDeps{})
		require.ErrorContains(t, err, "regular file")

		// Permissive POSIX mode rejected.
		if runtime.GOOS != "windows" {
			permFile := filepath.Join(dir, "perm.json")
			require.NoError(t, os.WriteFile(permFile, []byte("{}"), 0o644))
			err = generateWARPWireGuard(ctx, warpWireGuardGenerateParams{
				warpCommonParams: warpCommonParams{AccountFile: permFile, AcceptTOS: true},
			}, warpGenerateDeps{})
			require.ErrorContains(t, err, "chmod 600")
		}

		// Strict JSON validation starting from a valid WireGuard v1 payload and breaking one field at a time.
		_, unknownErr := decodeStrictWARPAccountFile([]byte(`{"version":1,"device_id":"dev-1","token":"tok-1","tunnel_type":"wireguard","private_key":"` + validWGKey + `","zero_trust":false,"secret_field_xyz":1}`))
		require.ErrorContains(t, unknownErr, "unknown field")
		require.NotContains(t, unknownErr.Error(), "secret_field_xyz")

		for _, tc := range []struct {
			name    string
			raw     string
			wantErr string
		}{
			{
				"duplicate_field",
				`{"version":1,"version":1,"device_id":"dev-1","token":"tok-1","tunnel_type":"wireguard","private_key":"` + validWGKey + `","zero_trust":false}`,
				"duplicate field",
			},
			{
				"null_field",
				`{"version":1,"device_id":null,"token":"tok-1","tunnel_type":"wireguard","private_key":"` + validWGKey + `","zero_trust":false}`,
				"must not be null",
			},
			{
				"unsupported_version",
				`{"version":2,"device_id":"dev-1","token":"tok-1","tunnel_type":"wireguard","private_key":"` + validWGKey + `","zero_trust":false}`,
				"unsupported account file version",
			},
			{
				"trailing_content",
				`{"version":1,"device_id":"dev-1","token":"tok-1","tunnel_type":"wireguard","private_key":"` + validWGKey + `","zero_trust":false}{}`,
				"trailing content",
			},
			{
				"non_wireguard_tunnel_type",
				`{"version":1,"device_id":"dev-1","token":"tok-1","tunnel_type":"other","private_key":"` + validWGKey + `","zero_trust":false}`,
				"unsupported tunnel_type",
			},
			{
				"all_zero_wg_key",
				`{"version":1,"device_id":"dev-1","token":"tok-1","tunnel_type":"wireguard","private_key":"` + (wgtypes.Key{}).String() + `","zero_trust":false}`,
				"invalid WireGuard private key",
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				_, decErr := decodeStrictWARPAccountFile([]byte(tc.raw))
				require.ErrorContains(t, decErr, tc.wantErr)
			})
		}

		// Non-WireGuard main account file and sidecars are rejected before any HTTP call (including --re-enroll and --delete).
		var hits atomic.Int32
		noHitSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			hits.Add(1)
			w.WriteHeader(http.StatusInternalServerError)
		}))
		defer noHitSrv.Close()

		nonWGJSON := `{"version":1,"device_id":"dev-1","token":"tok-1","tunnel_type":"other","private_key":"` + validWGKey + `","zero_trust":false}`
		nonWGPath := filepath.Join(dir, "non-wg.json")
		writeTestRawWARPFile(t, nonWGPath, nonWGJSON)
		for _, params := range []warpCommonParams{
			{AccountFile: nonWGPath},
			{AccountFile: nonWGPath, ReEnroll: true},
			{AccountFile: nonWGPath, Delete: true},
		} {
			err = generateWARPWireGuard(ctx, warpWireGuardGenerateParams{warpCommonParams: params}, warpGenerateDeps{APIBase: noHitSrv.URL + "/v0a4471"})
			require.ErrorContains(t, err, "unsupported tunnel_type")
		}

		validAccPath := filepath.Join(dir, "valid-with-bad-sidecar.json")
		_, err = writeWARPAccountFileAtomic(validAccPath, &warpAccountFile{
			Version:    1,
			DeviceID:   "dev-1",
			Token:      "tok-1",
			TunnelType: warpTunnelTypeWireGuard,
			PrivateKey: validWGKey,
		}, false, nil, warpGenerateDeps{})
		require.NoError(t, err)
		for _, sidecar := range []string{warpPendingPath(validAccPath), warpPendingNextPath(validAccPath)} {
			writeTestRawWARPFile(t, sidecar, nonWGJSON)
			err = generateWARPWireGuard(ctx, warpWireGuardGenerateParams{
				warpCommonParams: warpCommonParams{AccountFile: validAccPath},
			}, warpGenerateDeps{APIBase: noHitSrv.URL + "/v0a4471"})
			require.ErrorContains(t, err, "unsupported tunnel_type")
			require.NoError(t, os.Remove(sidecar))
		}
		require.Zero(t, hits.Load())

		// Lock contention rejected cleanly.
		lockedAcc := filepath.Join(dir, "locked.json")
		lock, lockErr := acquireWARPAccountLock(warpLockPath(lockedAcc))
		require.NoError(t, lockErr)
		defer releaseWARPAccountLock(lock)
		err = generateWARPWireGuard(ctx, warpWireGuardGenerateParams{
			warpCommonParams: warpCommonParams{AccountFile: lockedAcc, AcceptTOS: true},
		}, warpGenerateDeps{})
		require.ErrorContains(t, err, "locked")

		// Explicit --model=PC rejected on reuse via Cobra Changed(), and explicit --ipv6=false / --tag=warp rejected with --delete.
		cmd := &cobra.Command{Use: "test"}
		var dummyModel, dummyAcc, dummyTag string
		var dummyIPv6 bool
		cmd.Flags().StringVar(&dummyModel, "model", warpDefaultModel, "")
		cmd.Flags().StringVar(&dummyAcc, "account-file", "", "")
		cmd.Flags().BoolVarP(&dummyIPv6, "ipv6", "6", false, "")
		cmd.Flags().StringVar(&dummyTag, "tag", "warp", "")
		require.NoError(t, cmd.ParseFlags([]string{"--model", warpDefaultModel, "--account-file", validAccPath}))
		err = generateWARPWireGuard(ctx, warpWireGuardGenerateParams{
			warpCommonParams: warpCommonParams{
				AccountFile:    dummyAcc,
				Model:          dummyModel,
				ModelSet:       cmd.Flags().Changed("model"),
				AccountFileSet: cmd.Flags().Changed("account-file"),
			},
		}, warpGenerateDeps{APIBase: noHitSrv.URL + "/v0a4471"})
		require.ErrorContains(t, err, "--model can only be used during initial registration")

		cmdDel := &cobra.Command{Use: "test-del"}
		cmdDel.Flags().BoolVarP(&dummyIPv6, "ipv6", "6", false, "")
		cmdDel.Flags().StringVar(&dummyTag, "tag", "warp", "")
		require.NoError(t, cmdDel.ParseFlags([]string{"--ipv6=false"}))
		err = generateWARPWireGuard(ctx, warpWireGuardGenerateParams{
			warpCommonParams: warpCommonParams{
				AccountFile: validAccPath,
				Delete:      true,
				IPv6:        dummyIPv6,
				IPv6Set:     cmdDel.Flags().Changed("ipv6"),
			},
		}, warpGenerateDeps{APIBase: noHitSrv.URL + "/v0a4471"})
		require.ErrorContains(t, err, "--delete cannot be combined with endpoint output flags")

		cmdTag := &cobra.Command{Use: "test-tag"}
		cmdTag.Flags().StringVar(&dummyTag, "tag", "warp", "")
		require.NoError(t, cmdTag.ParseFlags([]string{"--tag=warp"}))
		err = generateWARPWireGuard(ctx, warpWireGuardGenerateParams{
			warpCommonParams: warpCommonParams{
				AccountFile: validAccPath,
				Delete:      true,
				Tag:         dummyTag,
				TagSet:      cmdTag.Flags().Changed("tag"),
			},
		}, warpGenerateDeps{APIBase: noHitSrv.URL + "/v0a4471"})
		require.ErrorContains(t, err, "--delete cannot be combined with endpoint output flags")
		require.Zero(t, hits.Load())
	})

	t.Run("first_save_rename_failure_keeps_recovery_and_no_copy_triggers_cleanup", func(t *testing.T) {
		mock := newMockWARPRegServer(t)
		dir := t.TempDir()
		accPath := filepath.Join(dir, "fail-rename.json")
		var stdout, stderr bytes.Buffer
		err := generateWARPWireGuard(ctx, warpWireGuardGenerateParams{
			warpCommonParams: warpCommonParams{
				AccountFile: accPath,
				AcceptTOS:   true,
			},
		}, warpGenerateDeps{
			APIBase:    mock.server.URL + "/v0a4471",
			Stdout:     &stdout,
			Stderr:     &stderr,
			RenameFile: func(string, string) error { return errors.New("rename blocked") },
			SyncDir:    func(string) error { return nil },
		})
		require.ErrorContains(t, err, "replace account file")
		require.Empty(t, stdout.String())
		require.Contains(t, stderr.String(), "durable recovery copy retained at")
		require.Equal(t, 0, mock.deleteCount, "must NOT delete cloud device when durable recovery copy exists")

		if runtime.GOOS == "windows" {
			stdout.Reset()
			stderr.Reset()
			err = generateWARPWireGuard(ctx, warpWireGuardGenerateParams{
				warpCommonParams: warpCommonParams{
					AccountFile: filepath.Join(dir, "fail-rename-win-default.json"),
					AcceptTOS:   true,
				},
			}, warpGenerateDeps{
				APIBase:    mock.server.URL + "/v0a4471",
				Stdout:     &stdout,
				Stderr:     &stderr,
				RenameFile: func(string, string) error { return errors.New("rename blocked") },
			})
			require.ErrorContains(t, err, "replace account file")
			require.Contains(t, stderr.String(), "directory sync not confirmed")
			require.NotContains(t, stderr.String(), "durable recovery copy")
		}

		// If directory sync fails on the recovery copy, do NOT claim it is durable.
		stdout.Reset()
		stderr.Reset()
		err = generateWARPWireGuard(ctx, warpWireGuardGenerateParams{
			warpCommonParams: warpCommonParams{
				AccountFile: filepath.Join(dir, "fail-rename-nosync.json"),
				AcceptTOS:   true,
			},
		}, warpGenerateDeps{
			APIBase:    mock.server.URL + "/v0a4471",
			Stdout:     &stdout,
			Stderr:     &stderr,
			RenameFile: func(string, string) error { return errors.New("rename blocked") },
			SyncDir:    func(string) error { return errors.New("dir sync failed") },
		})
		require.ErrorContains(t, err, "replace account file")
		require.Contains(t, stderr.String(), "directory sync failed")
		require.NotContains(t, stderr.String(), "durable recovery copy")

		// No-copy first-save failure (CreateTemp fails) triggers best-effort DELETE cleanup.
		stdout.Reset()
		stderr.Reset()
		err = generateWARPWireGuard(ctx, warpWireGuardGenerateParams{
			warpCommonParams: warpCommonParams{
				AccountFile: filepath.Join(dir, "fail-temp.json"),
				AcceptTOS:   true,
			},
		}, warpGenerateDeps{
			APIBase:    mock.server.URL + "/v0a4471",
			Stdout:     &stdout,
			Stderr:     &stderr,
			CreateTemp: func(string) (*os.File, error) { return nil, errors.New("disk full") },
		})
		require.ErrorContains(t, err, "save registered account file")
		require.Equal(t, 1, mock.deleteCount)
		require.Contains(t, stderr.String(), "Cleaned up newly registered WARP device (device_id=dev-12345)")

		// No-copy first-save cleanup failure reports device_id without leaking bearer token.
		mock.deleteStatus = http.StatusInternalServerError
		stdout.Reset()
		stderr.Reset()
		err = generateWARPWireGuard(ctx, warpWireGuardGenerateParams{
			warpCommonParams: warpCommonParams{
				AccountFile: filepath.Join(dir, "fail-temp-del-fail.json"),
				AcceptTOS:   true,
			},
		}, warpGenerateDeps{
			APIBase:    mock.server.URL + "/v0a4471",
			Stdout:     &stdout,
			Stderr:     &stderr,
			CreateTemp: func(string) (*os.File, error) { return nil, errors.New("disk full") },
		})
		require.ErrorContains(t, err, "save registered account file")
		require.Equal(t, 2, mock.deleteCount)
		require.Contains(t, stderr.String(), "WARP device registered (device_id=dev-12345), but best-effort cloud cleanup failed.")
		require.NotContains(t, stderr.String(), "secret-bearer-token-xyz")
	})

	t.Run("unresolved_pending_preserved_on_reenroll_and_delete_safety_checks", func(t *testing.T) {
		mock := newMockWARPRegServer(t)
		dir := t.TempDir()
		accountFile := filepath.Join(dir, "unresolved.json")

		activePriv, _, _, err := generateWARPClientKeyPair()
		require.NoError(t, err)
		pendingPriv, pendingPub, _, err := generateWARPClientKeyPair()
		require.NoError(t, err)
		_, err = writeWARPAccountFileAtomic(accountFile, &warpAccountFile{
			Version:    1,
			DeviceID:   "dev-12345",
			Token:      "secret-bearer-token-xyz",
			TunnelType: warpTunnelTypeWireGuard,
			PrivateKey: activePriv,
		}, false, nil, warpGenerateDeps{})
		require.NoError(t, err)
		_, err = writeWARPAccountFileAtomic(warpPendingPath(accountFile), &warpAccountFile{
			Version:    1,
			DeviceID:   "dev-12345",
			Token:      "secret-bearer-token-xyz",
			TunnelType: warpTunnelTypeWireGuard,
			PrivateKey: pendingPriv,
		}, false, nil, warpGenerateDeps{})
		require.NoError(t, err)

		// Server omits key on GET and rejects PATCH with 400: --re-enroll reuses .pending and preserves it on failure.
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
		require.Contains(t, stderr.String(), "existing pending key preserved")
		stillPending, _, err := loadWARPAccountFile(warpPendingPath(accountFile))
		require.NoError(t, err)
		require.Equal(t, pendingPriv, stillPending.PrivateKey)

		// Definite 400 rejection on a newly staged candidate cleans up the newly staged .pending.
		require.NoError(t, os.Remove(warpPendingPath(accountFile)))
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
		_, statErr := os.Stat(warpPendingPath(accountFile))
		require.True(t, os.IsNotExist(statErr))

		// Restore unresolved .pending and let PATCH succeed while GET omits key -> promotes pendingPub and removes .pending.
		_, err = writeWARPAccountFileAtomic(warpPendingPath(accountFile), &warpAccountFile{
			Version:    1,
			DeviceID:   "dev-12345",
			Token:      "secret-bearer-token-xyz",
			TunnelType: warpTunnelTypeWireGuard,
			PrivateKey: pendingPriv,
		}, false, nil, warpGenerateDeps{})
		require.NoError(t, err)
		mock.patchStatus = http.StatusOK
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
		require.NoError(t, err)
		require.Equal(t, pendingPub, mock.enrolledPubKey)
		_, statErr = os.Stat(warpPendingPath(accountFile))
		require.True(t, os.IsNotExist(statErr))
		mock.omitsGetKey = false

		// Foreign .pending blocks --delete before issuing DELETE.
		_, err = writeWARPAccountFileAtomic(warpPendingPath(accountFile), &warpAccountFile{
			Version:    1,
			DeviceID:   "dev-other-999",
			Token:      "other-token",
			TunnelType: warpTunnelTypeWireGuard,
			PrivateKey: activePriv,
		}, false, nil, warpGenerateDeps{})
		require.NoError(t, err)
		err = generateWARPWireGuard(ctx, warpWireGuardGenerateParams{
			warpCommonParams: warpCommonParams{
				AccountFile: accountFile,
				Delete:      true,
			},
		}, warpGenerateDeps{APIBase: mock.server.URL + "/v0a4471"})
		require.ErrorContains(t, err, "different device_id")
		require.Equal(t, 0, mock.deleteCount)

		// Replace with owned .pending, then swap active file during DELETE -> unlink refused!
		_, err = writeWARPAccountFileAtomic(warpPendingPath(accountFile), &warpAccountFile{
			Version:    1,
			DeviceID:   "dev-12345",
			Token:      "secret-bearer-token-xyz",
			TunnelType: warpTunnelTypeWireGuard,
			PrivateKey: activePriv,
		}, false, nil, warpGenerateDeps{})
		require.NoError(t, err)
		mock.onBeforeDelete = func() {
			mock.onBeforeDelete = nil
			_, swapErr := writeWARPAccountFileAtomic(accountFile, &warpAccountFile{
				Version:    1,
				DeviceID:   "dev-swapped",
				Token:      "other-token",
				TunnelType: warpTunnelTypeWireGuard,
				PrivateKey: activePriv,
			}, false, nil, warpGenerateDeps{})
			require.NoError(t, swapErr)
		}
		stdout.Reset()
		stderr.Reset()
		err = generateWARPWireGuard(ctx, warpWireGuardGenerateParams{
			warpCommonParams: warpCommonParams{
				AccountFile: accountFile,
				Delete:      true,
			},
		}, warpGenerateDeps{
			APIBase: mock.server.URL + "/v0a4471",
			Stdout:  &stdout,
			Stderr:  &stderr,
		})
		require.ErrorContains(t, err, "account file changed before removal")
		swappedAcc, _, err := loadWARPAccountFile(accountFile)
		require.NoError(t, err)
		require.Equal(t, "dev-swapped", swappedAcc.DeviceID)

		// Restore matching account and verify owned .pending unlink failure is propagated.
		_, err = writeWARPAccountFileAtomic(accountFile, &warpAccountFile{
			Version:    1,
			DeviceID:   "dev-12345",
			Token:      "secret-bearer-token-xyz",
			TunnelType: warpTunnelTypeWireGuard,
			PrivateKey: activePriv,
		}, false, nil, warpGenerateDeps{})
		require.NoError(t, err)
		err = generateWARPWireGuard(ctx, warpWireGuardGenerateParams{
			warpCommonParams: warpCommonParams{
				AccountFile: accountFile,
				Delete:      true,
			},
		}, warpGenerateDeps{
			APIBase: mock.server.URL + "/v0a4471",
			Stdout:  &stdout,
			Stderr:  &stderr,
			RemoveFile: func(p string) error {
				if strings.HasSuffix(p, ".pending") {
					return errors.New("pending unlink denied")
				}
				return os.Remove(p)
			},
		})
		require.ErrorContains(t, err, "remove pending recovery file")
	})

	t.Run("create_only_collision_trailing_space_path_stale_key_zt_persist_and_204", func(t *testing.T) {
		mock := newMockWARPRegServer(t)
		dir := t.TempDir()

		// Create-only atomic publish must NOT clobber an existing file.
		existingPath := filepath.Join(dir, "collide.json")
		origPriv, _, _, err := generateWARPClientKeyPair()
		require.NoError(t, err)
		_, err = writeWARPAccountFileAtomic(existingPath, &warpAccountFile{
			Version:    1,
			DeviceID:   "dev-orig",
			Token:      "orig-token",
			TunnelType: warpTunnelTypeWireGuard,
			PrivateKey: origPriv,
		}, true, nil, warpGenerateDeps{})
		require.NoError(t, err)
		out, err := writeWARPAccountFileAtomic(existingPath, &warpAccountFile{
			Version:    1,
			DeviceID:   "dev-new",
			Token:      "new-token",
			TunnelType: warpTunnelTypeWireGuard,
			PrivateKey: origPriv,
		}, true, nil, warpGenerateDeps{})
		require.Error(t, err)
		require.False(t, out.Published)
		require.NotEmpty(t, out.RecoveryPath)
		kept, _, err := loadWARPAccountFile(existingPath)
		require.NoError(t, err)
		require.Equal(t, "dev-orig", kept.DeviceID)

		// Literal trailing-space filename is preserved on Unix and rejected on Windows.
		spacePath := filepath.Join(dir, "spaced.json ")
		var stdout, stderr bytes.Buffer
		err = generateWARPWireGuard(ctx, warpWireGuardGenerateParams{
			warpCommonParams: warpCommonParams{
				AccountFile: spacePath,
				AcceptTOS:   true,
			},
		}, warpGenerateDeps{
			APIBase: mock.server.URL + "/v0a4471",
			Stdout:  &stdout,
			Stderr:  &stderr,
		})
		if runtime.GOOS == "windows" {
			require.ErrorContains(t, err, "spaces or periods")
			spacePath = filepath.Join(dir, "spaced.json")
			require.NoError(t, generateWARPWireGuard(ctx, warpWireGuardGenerateParams{
				warpCommonParams: warpCommonParams{
					AccountFile: spacePath,
					AcceptTOS:   true,
				},
			}, warpGenerateDeps{
				APIBase: mock.server.URL + "/v0a4471",
				Stdout:  &stdout,
				Stderr:  &stderr,
			}))
		} else {
			require.NoError(t, err)
			_, err = os.Stat(spacePath)
			require.NoError(t, err)
			_, err = os.Stat(strings.TrimSpace(spacePath))
			require.True(t, os.IsNotExist(err))
		}

		// Stale remote key rejected on --name and --license reuse.
		mock.mu.Lock()
		mock.deviceKey = "different-remote-public-key"
		mock.mu.Unlock()
		err = generateWARPWireGuard(ctx, warpWireGuardGenerateParams{
			warpCommonParams: warpCommonParams{
				AccountFile: spacePath,
				DeviceName:  "RenameBlocked",
			},
		}, warpGenerateDeps{APIBase: mock.server.URL + "/v0a4471"})
		require.ErrorContains(t, err, "does not match")
		err = generateWARPWireGuard(ctx, warpWireGuardGenerateParams{
			warpCommonParams: warpCommonParams{
				AccountFile: spacePath,
				License:     "LIC-BLOCKED",
			},
		}, warpGenerateDeps{APIBase: mock.server.URL + "/v0a4471"})
		require.ErrorContains(t, err, "does not match")

		// Restore key, accept 204 No Content on PUT license & name-only PATCH.
		accSpaced, _, err := loadWARPAccountFile(spacePath)
		require.NoError(t, err)
		spacedPub, err := deriveWARPClientPublicKey(accSpaced.PrivateKey)
		require.NoError(t, err)
		mock.mu.Lock()
		mock.deviceKey = spacedPub
		mock.putStatus = http.StatusNoContent
		mock.patchStatus = http.StatusNoContent
		mock.mu.Unlock()
		stdout.Reset()
		stderr.Reset()
		err = generateWARPWireGuard(ctx, warpWireGuardGenerateParams{
			warpCommonParams: warpCommonParams{
				AccountFile: spacePath,
				License:     "LIC-204-OK",
				DeviceName:  "Renamed204",
			},
		}, warpGenerateDeps{
			APIBase: mock.server.URL + "/v0a4471",
			Stdout:  &stdout,
			Stderr:  &stderr,
		})
		require.NoError(t, err)

		// Zero Trust discovered on GET persists zero_trust=true to disk.
		mock.mu.Lock()
		mock.putStatus = http.StatusOK
		mock.patchStatus = http.StatusOK
		mock.accountType = "team"
		mock.mu.Unlock()
		stdout.Reset()
		stderr.Reset()
		err = generateWARPWireGuard(ctx, warpWireGuardGenerateParams{
			warpCommonParams: warpCommonParams{
				AccountFile: spacePath,
			},
		}, warpGenerateDeps{
			APIBase: mock.server.URL + "/v0a4471",
			Stdout:  &stdout,
			Stderr:  &stderr,
		})
		require.NoError(t, err)
		updatedAcc, _, err := loadWARPAccountFile(spacePath)
		require.NoError(t, err)
		require.True(t, updatedAcc.ZeroTrust)

		// Mismatched response device id is rejected.
		mock.getBodyOver = `{"id":"dev-wrong-999","config":{"peers":[]}}`
		err = generateWARPWireGuard(ctx, warpWireGuardGenerateParams{
			warpCommonParams: warpCommonParams{
				AccountFile: spacePath,
			},
		}, warpGenerateDeps{APIBase: mock.server.URL + "/v0a4471"})
		require.ErrorContains(t, err, "device_id mismatch")
		mock.getBodyOver = ""

		// Malformed optional POST fields still checkpoint identity and recover via GET.
		mock2 := newMockWARPRegServer(t)
		mock2.postBodyOver = `{"id":"dev-12345","token":"secret-bearer-token-xyz","config":"bad-type"}`
		recoverPath := filepath.Join(dir, "recover-post.json")
		stdout.Reset()
		stderr.Reset()
		err = generateWARPWireGuard(ctx, warpWireGuardGenerateParams{
			warpCommonParams: warpCommonParams{
				AccountFile: recoverPath,
				AcceptTOS:   true,
			},
		}, warpGenerateDeps{
			APIBase: mock2.server.URL + "/v0a4471",
			Stdout:  &stdout,
			Stderr:  &stderr,
		})
		require.NoError(t, err)
		require.Equal(t, 1, mock2.getCount)

		// Fresh POST returning team with --license is rejected before PUT and cleaned up when stateless.
		mock3 := newMockWARPRegServer(t)
		mock3.accountType = "team"
		stdout.Reset()
		stderr.Reset()
		err = generateWARPWireGuard(ctx, warpWireGuardGenerateParams{
			warpCommonParams: warpCommonParams{
				License:   "LIC-ON-TEAM",
				AcceptTOS: true,
			},
		}, warpGenerateDeps{
			APIBase: mock3.server.URL + "/v0a4471",
			Stdout:  &stdout,
			Stderr:  &stderr,
		})
		require.ErrorContains(t, err, "Zero Trust")
		require.Equal(t, 0, mock3.putCount)
		require.Equal(t, 1, mock3.deleteCount)
	})

	t.Run("pending_next_reconciliation_token_preservation_rotation_mismatch_zt_patch_and_residual_link", func(t *testing.T) {
		dir := t.TempDir()

		// 1. .pending.next reconciled on startup, preserving the active authenticated token
		// and removing both sidecars.
		mock := newMockWARPRegServer(t)
		accPath := filepath.Join(dir, "pend-next.json")
		activePriv, _, _, err := generateWARPClientKeyPair()
		require.NoError(t, err)
		pend1Priv, _, _, err := generateWARPClientKeyPair()
		require.NoError(t, err)
		pend2Priv, pend2Pub, _, err := generateWARPClientKeyPair()
		require.NoError(t, err)
		_, err = writeWARPAccountFileAtomic(accPath, &warpAccountFile{
			Version:    1,
			DeviceID:   "dev-12345",
			Token:      "secret-bearer-token-xyz",
			TunnelType: warpTunnelTypeWireGuard,
			PrivateKey: activePriv,
		}, false, nil, warpGenerateDeps{})
		require.NoError(t, err)
		_, err = writeWARPAccountFileAtomic(warpPendingPath(accPath), &warpAccountFile{
			Version:    1,
			DeviceID:   "dev-12345",
			Token:      "stale-token-1",
			TunnelType: warpTunnelTypeWireGuard,
			PrivateKey: pend1Priv,
		}, false, nil, warpGenerateDeps{})
		require.NoError(t, err)
		_, err = writeWARPAccountFileAtomic(warpPendingNextPath(accPath), &warpAccountFile{
			Version:    1,
			DeviceID:   "dev-12345",
			Token:      "stale-token-2",
			TunnelType: warpTunnelTypeWireGuard,
			PrivateKey: pend2Priv,
		}, false, nil, warpGenerateDeps{})
		require.NoError(t, err)
		mock.deviceKey = pend2Pub

		var stdout, stderr bytes.Buffer
		err = generateWARPWireGuard(ctx, warpWireGuardGenerateParams{
			warpCommonParams: warpCommonParams{AccountFile: accPath},
		}, warpGenerateDeps{
			APIBase: mock.server.URL + "/v0a4471",
			Stdout:  &stdout,
			Stderr:  &stderr,
		})
		require.NoError(t, err)
		promoted, _, err := loadWARPAccountFile(accPath)
		require.NoError(t, err)
		require.Equal(t, pend2Priv, promoted.PrivateKey)
		require.Equal(t, "secret-bearer-token-xyz", promoted.Token, "must preserve active authenticated token")
		_, err = os.Stat(warpPendingPath(accPath))
		require.True(t, os.IsNotExist(err))
		_, err = os.Stat(warpPendingNextPath(accPath))
		require.True(t, os.IsNotExist(err))

		// 2. --re-enroll preserves BOTH previous active key and staged .pending when final GET still reports old key.
		oldPub := pend2Pub
		mock.onBeforePatch = func() {
			mock.onBeforePatch = nil
			mock.mu.Lock()
			mock.patchBodyOver = `{"id":"dev-12345","tunnel_type":"wireguard"}`
			mock.getBodyOver = `{"id":"dev-12345","key":"` + oldPub + `","tunnel_type":"wireguard","config":{"peers":[{"public_key":"` + mock.wgPeerPubKey + `","endpoint":{"v4":"162.159.192.1:2408","v6":"[2606:4700:d0::a29f:c001]:2408","host":"engage.cloudflareclient.com:2408"}}],"interface":{"addresses":{"v4":"172.16.0.2","v6":"2606:4700:110:8a00::2"}}}}`
			mock.mu.Unlock()
		}
		stdout.Reset()
		stderr.Reset()
		err = generateWARPWireGuard(ctx, warpWireGuardGenerateParams{
			warpCommonParams: warpCommonParams{
				AccountFile: accPath,
				ReEnroll:    true,
			},
		}, warpGenerateDeps{
			APIBase: mock.server.URL + "/v0a4471",
			Stdout:  &stdout,
			Stderr:  &stderr,
		})
		require.ErrorContains(t, err, "does not match")
		stillActive, _, err := loadWARPAccountFile(accPath)
		require.NoError(t, err)
		require.Equal(t, pend2Priv, stillActive.PrivateKey, "previous active key must NOT be discarded before final GET confirms new key")
		_, pendStatErr := os.Stat(warpPendingPath(accPath))
		require.NoError(t, pendStatErr, "new candidate key must remain in .pending")

		mock.patchBodyOver = ""
		mock.getBodyOver = ""
		mock.deviceKey = oldPub
		require.NoError(t, os.Remove(warpPendingPath(accPath)))

		// 3. Zero Trust metadata from rename PATCH persists immediately even if final GET fails.
		mock.patchBodyOver = `{"id":"dev-12345","account":{"account_type":"team"}}`
		mock.onBeforePatch = func() {
			mock.onBeforePatch = nil
			mock.mu.Lock()
			mock.getStatus = http.StatusInternalServerError
			mock.mu.Unlock()
		}
		stdout.Reset()
		stderr.Reset()
		err = generateWARPWireGuard(ctx, warpWireGuardGenerateParams{
			warpCommonParams: warpCommonParams{
				AccountFile: accPath,
				DeviceName:  "TeamRenamed",
			},
		}, warpGenerateDeps{
			APIBase: mock.server.URL + "/v0a4471",
			Stdout:  &stdout,
			Stderr:  &stderr,
		})
		require.ErrorContains(t, err, "500")
		ztAcc, _, err := loadWARPAccountFile(accPath)
		require.NoError(t, err)
		require.True(t, ztAcc.ZeroTrust, "team metadata from PATCH must persist even when final GET fails")
		mock.patchBodyOver = ""
		mock.getStatus = http.StatusOK

		// 4. Contradictory tunnel_type in GET response is rejected without echoing untrusted value (both plain reuse and --re-enroll).
		const secretTunSentinel = "sentinel-tun-secret-777"
		mock.getBodyOver = `{"id":"dev-12345","tunnel_type":"` + secretTunSentinel + `","config":{"peers":[{"public_key":"` + mock.wgPeerPubKey + `","endpoint":{"v4":"162.159.192.1:2408","v6":"[2606:4700:d0::a29f:c001]:2408","host":"engage.cloudflareclient.com:2408"}}],"interface":{"addresses":{"v4":"172.16.0.2","v6":"2606:4700:110:8a00::2"}}}}`
		err = generateWARPWireGuard(ctx, warpWireGuardGenerateParams{
			warpCommonParams: warpCommonParams{AccountFile: accPath},
		}, warpGenerateDeps{APIBase: mock.server.URL + "/v0a4471"})
		require.ErrorContains(t, err, "tunnel_type")
		require.NotContains(t, err.Error(), secretTunSentinel)
		patchBefore := mock.patchCount
		err = generateWARPWireGuard(ctx, warpWireGuardGenerateParams{
			warpCommonParams: warpCommonParams{AccountFile: accPath, ReEnroll: true},
		}, warpGenerateDeps{APIBase: mock.server.URL + "/v0a4471"})
		require.ErrorContains(t, err, "tunnel_type")
		require.NotContains(t, err.Error(), secretTunSentinel)
		require.Equal(t, patchBefore, mock.patchCount, "--re-enroll must not PATCH a cloud device reporting another tunnel_type")
		mock.getBodyOver = ""

		// 4b. Fresh registration rejects contradictory POST key/tunnel_type with empty stdout and stateless cleanup.
		mockMismatch := newMockWARPRegServer(t)
		mockMismatch.postBodyOver = `{"id":"dev-12345","token":"secret-bearer-token-xyz","key":"different-key","tunnel_type":"wireguard","config":{"peers":[{"public_key":"` + mockMismatch.wgPeerPubKey + `","endpoint":{"v4":"162.159.192.1:2408","v6":"[2606:4700:d0::a29f:c001]:2408","host":"engage.cloudflareclient.com:2408"}}],"interface":{"addresses":{"v4":"172.16.0.2","v6":"2606:4700:110:8a00::2"}}}}`
		stdout.Reset()
		stderr.Reset()
		err = generateWARPWireGuard(ctx, warpWireGuardGenerateParams{
			warpCommonParams: warpCommonParams{License: "LIC-NOT-SENT", AcceptTOS: true},
		}, warpGenerateDeps{
			APIBase: mockMismatch.server.URL + "/v0a4471",
			Stdout:  &stdout,
			Stderr:  &stderr,
		})
		require.ErrorContains(t, err, "does not match")
		require.Empty(t, stdout.String())
		require.Equal(t, 0, mockMismatch.putCount)
		require.Equal(t, 1, mockMismatch.deleteCount)

		// 4c. Existing account with stale .pending discovering team on GET before rejecting --license still persists zero_trust=true.
		mockZT := newMockWARPRegServer(t)
		ztLicPath := filepath.Join(dir, "zt-on-license.json")
		ztPriv, ztPub, _, err := generateWARPClientKeyPair()
		require.NoError(t, err)
		stalePendPriv, _, _, err := generateWARPClientKeyPair()
		require.NoError(t, err)
		_, err = writeWARPAccountFileAtomic(ztLicPath, &warpAccountFile{
			Version:    1,
			DeviceID:   "dev-12345",
			Token:      "secret-bearer-token-xyz",
			TunnelType: warpTunnelTypeWireGuard,
			PrivateKey: ztPriv,
			ZeroTrust:  false,
		}, false, nil, warpGenerateDeps{})
		require.NoError(t, err)
		_, err = writeWARPAccountFileAtomic(warpPendingPath(ztLicPath), &warpAccountFile{
			Version:    1,
			DeviceID:   "dev-12345",
			Token:      "secret-bearer-token-xyz",
			TunnelType: warpTunnelTypeWireGuard,
			PrivateKey: stalePendPriv,
			ZeroTrust:  false,
		}, false, nil, warpGenerateDeps{})
		require.NoError(t, err)
		mockZT.deviceKey = ztPub
		mockZT.accountType = "team"
		err = generateWARPWireGuard(ctx, warpWireGuardGenerateParams{
			warpCommonParams: warpCommonParams{AccountFile: ztLicPath, License: "LIC-ZT-DISCOVERED"},
		}, warpGenerateDeps{APIBase: mockZT.server.URL + "/v0a4471"})
		require.ErrorContains(t, err, "Zero Trust")
		require.Equal(t, 0, mockZT.putCount)
		persistedZT, _, err := loadWARPAccountFile(ztLicPath)
		require.NoError(t, err)
		require.True(t, persistedZT.ZeroTrust, "team discovered on reconciliation GET before rejecting --license must persist")

		// 4e. Dual recovery files where .pending matches active key selects .pending.next on --re-enroll retry
		// (never reverting to the already-promoted active key), and two distinct unresolved candidates refuse to guess.
		mockDual := newMockWARPRegServer(t)
		mockDual.omitsGetKey = true
		dualPath := filepath.Join(dir, "dual-retry.json")
		dualActPriv, _, _, err := generateWARPClientKeyPair()
		require.NoError(t, err)
		dualNextPriv, dualNextPub, _, err := generateWARPClientKeyPair()
		require.NoError(t, err)
		dualThirdPriv, _, _, err := generateWARPClientKeyPair()
		require.NoError(t, err)
		_, err = writeWARPAccountFileAtomic(dualPath, &warpAccountFile{
			Version:    1,
			DeviceID:   "dev-12345",
			Token:      "secret-bearer-token-xyz",
			TunnelType: warpTunnelTypeWireGuard,
			PrivateKey: dualActPriv,
		}, false, nil, warpGenerateDeps{})
		require.NoError(t, err)
		_, err = writeWARPAccountFileAtomic(warpPendingPath(dualPath), &warpAccountFile{
			Version:    1,
			DeviceID:   "dev-12345",
			Token:      "secret-bearer-token-xyz",
			TunnelType: warpTunnelTypeWireGuard,
			PrivateKey: dualActPriv, // leftover already-promoted key
		}, false, nil, warpGenerateDeps{})
		require.NoError(t, err)
		_, err = writeWARPAccountFileAtomic(warpPendingNextPath(dualPath), &warpAccountFile{
			Version:    1,
			DeviceID:   "dev-12345",
			Token:      "secret-bearer-token-xyz",
			TunnelType: warpTunnelTypeWireGuard,
			PrivateKey: dualNextPriv,
		}, false, nil, warpGenerateDeps{})
		require.NoError(t, err)
		stdout.Reset()
		stderr.Reset()
		require.NoError(t, generateWARPWireGuard(ctx, warpWireGuardGenerateParams{
			warpCommonParams: warpCommonParams{AccountFile: dualPath, ReEnroll: true},
		}, warpGenerateDeps{
			APIBase: mockDual.server.URL + "/v0a4471",
			Stdout:  &stdout,
			Stderr:  &stderr,
		}))
		require.Equal(t, dualNextPub, mockDual.enrolledPubKey, "must retry .pending.next instead of leftover active key in .pending")

		// Two distinct unresolved candidates refuse to guess and preserve both files.
		_, err = writeWARPAccountFileAtomic(warpPendingPath(dualPath), &warpAccountFile{
			Version:    1,
			DeviceID:   "dev-12345",
			Token:      "secret-bearer-token-xyz",
			TunnelType: warpTunnelTypeWireGuard,
			PrivateKey: dualActPriv,
		}, false, nil, warpGenerateDeps{})
		require.NoError(t, err)
		_, err = writeWARPAccountFileAtomic(warpPendingNextPath(dualPath), &warpAccountFile{
			Version:    1,
			DeviceID:   "dev-12345",
			Token:      "secret-bearer-token-xyz",
			TunnelType: warpTunnelTypeWireGuard,
			PrivateKey: dualThirdPriv,
		}, false, nil, warpGenerateDeps{})
		require.NoError(t, err)
		patchDualBefore := mockDual.patchCount
		putDualBefore := mockDual.putCount
		err = generateWARPWireGuard(ctx, warpWireGuardGenerateParams{
			warpCommonParams: warpCommonParams{AccountFile: dualPath, ReEnroll: true, License: "LIC-NOT-PUT"},
		}, warpGenerateDeps{APIBase: mockDual.server.URL + "/v0a4471"})
		require.ErrorContains(t, err, "multiple unresolved pending")
		require.Equal(t, putDualBefore, mockDual.putCount)
		require.Equal(t, patchDualBefore, mockDual.patchCount)

		// 4d. If removing an obsolete .pending fails during reconciliation, --re-enroll uses .pending.next instead of colliding.
		mockSlot := newMockWARPRegServer(t)
		slotPath := filepath.Join(dir, "slot-fallback.json")
		slotPriv, slotPub, _, err := generateWARPClientKeyPair()
		require.NoError(t, err)
		obsoletePriv, _, _, err := generateWARPClientKeyPair()
		require.NoError(t, err)
		_, err = writeWARPAccountFileAtomic(slotPath, &warpAccountFile{
			Version:    1,
			DeviceID:   "dev-12345",
			Token:      "secret-bearer-token-xyz",
			TunnelType: warpTunnelTypeWireGuard,
			PrivateKey: slotPriv,
		}, false, nil, warpGenerateDeps{})
		require.NoError(t, err)
		_, err = writeWARPAccountFileAtomic(warpPendingPath(slotPath), &warpAccountFile{
			Version:    1,
			DeviceID:   "dev-12345",
			Token:      "secret-bearer-token-xyz",
			TunnelType: warpTunnelTypeWireGuard,
			PrivateKey: obsoletePriv,
		}, false, nil, warpGenerateDeps{})
		require.NoError(t, err)
		mockSlot.deviceKey = slotPub
		stdout.Reset()
		stderr.Reset()
		err = generateWARPWireGuard(ctx, warpWireGuardGenerateParams{
			warpCommonParams: warpCommonParams{AccountFile: slotPath, ReEnroll: true},
		}, warpGenerateDeps{
			APIBase: mockSlot.server.URL + "/v0a4471",
			Stdout:  &stdout,
			Stderr:  &stderr,
			RemoveFile: func(p string) error {
				if filepath.Base(p) == filepath.Base(warpPendingPath(slotPath)) {
					return errors.New("busy pending file")
				}
				return os.Remove(p)
			},
		})
		require.NoError(t, err)
		require.Contains(t, stderr.String(), "failed to remove obsolete recovery file")

		// 5. Owned .pending.next is removed by --delete, and foreign .pending.next blocks --delete.
		_, err = writeWARPAccountFileAtomic(warpPendingNextPath(accPath), &warpAccountFile{
			Version:    1,
			DeviceID:   "dev-other-888",
			Token:      "other",
			TunnelType: warpTunnelTypeWireGuard,
			PrivateKey: pend1Priv,
		}, false, nil, warpGenerateDeps{})
		require.NoError(t, err)
		err = generateWARPWireGuard(ctx, warpWireGuardGenerateParams{
			warpCommonParams: warpCommonParams{AccountFile: accPath, Delete: true},
		}, warpGenerateDeps{APIBase: mock.server.URL + "/v0a4471"})
		require.ErrorContains(t, err, "different device_id")
		require.Equal(t, 0, mock.deleteCount)

		_, err = writeWARPAccountFileAtomic(warpPendingNextPath(accPath), &warpAccountFile{
			Version:    1,
			DeviceID:   "dev-12345",
			Token:      "secret-bearer-token-xyz",
			TunnelType: warpTunnelTypeWireGuard,
			PrivateKey: pend1Priv,
		}, false, nil, warpGenerateDeps{})
		require.NoError(t, err)
		err = generateWARPWireGuard(ctx, warpWireGuardGenerateParams{
			warpCommonParams: warpCommonParams{AccountFile: accPath, Delete: true},
		}, warpGenerateDeps{
			APIBase: mock.server.URL + "/v0a4471",
			Stdout:  &stdout,
			Stderr:  &stderr,
		})
		require.NoError(t, err)
		require.Equal(t, 1, mock.deleteCount)
		_, err = os.Stat(accPath)
		require.True(t, os.IsNotExist(err))
		_, err = os.Stat(warpPendingNextPath(accPath))
		require.True(t, os.IsNotExist(err))

		// 6. Residual temporary hard-link unlink failure warns user on Unix while succeeding.
		if runtime.GOOS != "windows" {
			mockLink := newMockWARPRegServer(t)
			linkAccPath := filepath.Join(dir, "residual-link.json")
			stdout.Reset()
			stderr.Reset()
			err = generateWARPWireGuard(ctx, warpWireGuardGenerateParams{
				warpCommonParams: warpCommonParams{
					AccountFile: linkAccPath,
					AcceptTOS:   true,
				},
			}, warpGenerateDeps{
				APIBase: mockLink.server.URL + "/v0a4471",
				Stdout:  &stdout,
				Stderr:  &stderr,
				RemoveFile: func(p string) error {
					if strings.Contains(filepath.Base(p), ".warp-account-") {
						return errors.New("cannot unlink temp hard link")
					}
					return os.Remove(p)
				},
			})
			require.NoError(t, err)
			require.Contains(t, stderr.String(), "failed to remove temporary link at")
		}
	})
}

func TestGenerateWARPValidationAndErrorPaths(t *testing.T) {
	ctx := include.Context(t.Context())

	t.Run("preflight_errors_never_hit_api", func(t *testing.T) {
		var hits atomic.Int32
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			hits.Add(1)
			w.WriteHeader(http.StatusInternalServerError)
		}))
		defer srv.Close()

		for _, tc := range []struct {
			name   string
			params warpWireGuardGenerateParams
			stdin  string
			want   string
		}{
			{"jwt_and_license_conflict", warpWireGuardGenerateParams{warpCommonParams: warpCommonParams{JWT: "j", License: "l", AcceptTOS: true}}, "", "mutually exclusive"},
			{"re_enroll_without_account_file", warpWireGuardGenerateParams{warpCommonParams: warpCommonParams{ReEnroll: true, AcceptTOS: true}}, "", "requires an existing --account-file"},
			{"delete_without_account_file", warpWireGuardGenerateParams{warpCommonParams: warpCommonParams{Delete: true}}, "", "--delete requires --account-file"},
			{"delete_with_license", warpWireGuardGenerateParams{warpCommonParams: warpCommonParams{Delete: true, AccountFile: "a.json", License: "l"}}, "", "--delete cannot be combined with --license"},
			{"blank_license_flag", warpWireGuardGenerateParams{warpCommonParams: warpCommonParams{License: "   ", LicenseSet: true, AcceptTOS: true}}, "", "--license must not be empty"},
			{"blank_jwt_flag", warpWireGuardGenerateParams{warpCommonParams: warpCommonParams{JWT: "   ", JWTSet: true, AcceptTOS: true}}, "", "--jwt must not be empty"},
			{"blank_account_file_flag", warpWireGuardGenerateParams{warpCommonParams: warpCommonParams{AccountFile: "   ", AccountFileSet: true, AcceptTOS: true}}, "", "--account-file must not be empty"},
			{"tos_declined", warpWireGuardGenerateParams{warpCommonParams: warpCommonParams{AcceptTOS: false}}, "n\n", "terms of service not accepted"},
			{"tos_eof", warpWireGuardGenerateParams{warpCommonParams: warpCommonParams{AcceptTOS: false}}, "", "terms of service not accepted"},
		} {
			t.Run(tc.name, func(t *testing.T) {
				var stdout, stderr bytes.Buffer
				err := generateWARPWireGuard(ctx, tc.params, warpGenerateDeps{
					APIBase: srv.URL + "/v0a4471",
					Stdin:   strings.NewReader(tc.stdin),
					Stdout:  &stdout,
					Stderr:  &stderr,
				})
				require.ErrorContains(t, err, tc.want)
				require.Empty(t, stdout.String())
			})
		}
		require.Zero(t, hits.Load())
	})

	t.Run("post_401_put_403_and_patch_403_never_leak_echoed_secrets", func(t *testing.T) {
		const sentinelJWT = "sentinel-jwt-secret-999"
		const sentinelBearer = "secret-bearer-token-xyz"
		const sentinelLicense = "sentinel-license-777"

		mock := newMockWARPRegServer(t)
		mock.postStatus = http.StatusUnauthorized
		mock.postBodyOver = `{"errors":[{"code":1001,"message":"invalid assertion ` + sentinelJWT + `"}]}`
		var stdout, stderr bytes.Buffer
		err := generateWARPWireGuard(ctx, warpWireGuardGenerateParams{warpCommonParams: warpCommonParams{JWT: sentinelJWT, AcceptTOS: true}}, warpGenerateDeps{
			APIBase: mock.server.URL + "/v0a4471",
			Stdout:  &stdout,
			Stderr:  &stderr,
		})
		require.ErrorContains(t, err, "401")
		require.ErrorContains(t, err, "1001")
		require.NotContains(t, err.Error(), sentinelJWT)
		require.NotContains(t, stdout.String()+stderr.String(), sentinelJWT)
		require.Empty(t, stdout.String())

		mock.postStatus = http.StatusOK
		mock.postBodyOver = ""
		mock.putStatus = http.StatusForbidden
		mock.putBodyOver = `{"errors":[{"code":2009,"message":"bad license ` + sentinelLicense + `"}]}`
		stdout.Reset()
		stderr.Reset()
		err = generateWARPWireGuard(ctx, warpWireGuardGenerateParams{warpCommonParams: warpCommonParams{License: sentinelLicense, AcceptTOS: true}}, warpGenerateDeps{
			APIBase: mock.server.URL + "/v0a4471",
			Stdout:  &stdout,
			Stderr:  &stderr,
		})
		require.ErrorContains(t, err, "403")
		require.ErrorContains(t, err, "2009")
		require.NotContains(t, err.Error(), sentinelLicense)
		require.NotContains(t, stdout.String()+stderr.String(), sentinelLicense)

		mock.putStatus = http.StatusOK
		mock.putBodyOver = ""
		mock.patchStatus = http.StatusForbidden
		mock.patchBodyOver = `{"errors":[{"code":2002,"message":"bad bearer ` + sentinelBearer + `"}]}`
		stdout.Reset()
		stderr.Reset()
		err = generateWARPWireGuard(ctx, warpWireGuardGenerateParams{warpCommonParams: warpCommonParams{DeviceName: "BadPatchBox", AcceptTOS: true}}, warpGenerateDeps{
			APIBase: mock.server.URL + "/v0a4471",
			Stdout:  &stdout,
			Stderr:  &stderr,
		})
		require.ErrorContains(t, err, "403")
		require.ErrorContains(t, err, "2002")
		require.NotContains(t, err.Error(), sentinelBearer)
		require.Empty(t, stdout.String())
		require.Contains(t, stderr.String(), "device_id=dev-12345")
		require.NotContains(t, stderr.String(), sentinelBearer)
		require.Equal(t, 2, mock.deleteCount, "stateless PUT/PATCH failures should trigger best-effort cleanup")
	})

	t.Run("malformed_responses_and_redirect_blocked_without_leaking_location", func(t *testing.T) {
		const sentinelJWT = "sentinel-redirect-jwt-888"
		mock := newMockWARPRegServer(t)
		mock.postBodyOver = `{"id":"dev-12345","token":"secret-bearer-token-xyz","config":{"peers":[]}}`
		mock.getBodyOver = `{"id":"dev-12345","config":{"peers":[]}}`
		var stdout, stderr bytes.Buffer
		err := generateWARPWireGuard(ctx, warpWireGuardGenerateParams{warpCommonParams: warpCommonParams{AcceptTOS: true}}, warpGenerateDeps{
			APIBase: mock.server.URL + "/v0a4471",
			Stdout:  &stdout,
			Stderr:  &stderr,
		})
		require.ErrorContains(t, err, "missing peer")

		mock.postBodyOver = `not-json`
		mock.getBodyOver = ""
		err = generateWARPWireGuard(ctx, warpWireGuardGenerateParams{warpCommonParams: warpCommonParams{AcceptTOS: true}}, warpGenerateDeps{
			APIBase: mock.server.URL + "/v0a4471",
			Stdout:  &stdout,
			Stderr:  &stderr,
		})
		require.ErrorContains(t, err, "decode response")

		mock.postBodyOver = ""
		for _, loc := range []string{
			"https://evil.example.invalid/steal?jwt=" + sentinelJWT,
			"https://evil.example.invalid/%zz?jwt=" + sentinelJWT,
		} {
			mock.redirectTo = loc
			stdout.Reset()
			stderr.Reset()
			err = generateWARPWireGuard(ctx, warpWireGuardGenerateParams{warpCommonParams: warpCommonParams{JWT: sentinelJWT, AcceptTOS: true}}, warpGenerateDeps{
				APIBase: mock.server.URL + "/v0a4471",
				Stdout:  &stdout,
				Stderr:  &stderr,
			})
			require.ErrorContains(t, err, "redirect")
			require.ErrorContains(t, err, "307")
			require.NotContains(t, err.Error(), sentinelJWT)
			require.NotContains(t, err.Error(), "evil.example.invalid")
			require.NotContains(t, stdout.String()+stderr.String(), sentinelJWT)
			require.NotContains(t, stdout.String()+stderr.String(), "evil.example.invalid")
		}
	})

	t.Run("context_cancellation_and_1mib_limit", func(t *testing.T) {
		mock := newMockWARPRegServer(t)
		mock.postBodyOver = `{"id":"dev-12345","token":"t","pad":"` + strings.Repeat("a", warpMaxAPIResponseBodySize+10) + `"}`
		err := generateWARPWireGuard(ctx, warpWireGuardGenerateParams{
			warpCommonParams: warpCommonParams{AcceptTOS: true},
		}, warpGenerateDeps{APIBase: mock.server.URL + "/v0a4471"})
		require.ErrorContains(t, err, "exceeded maximum size")

		cancelCtx, cancel := context.WithCancel(ctx)
		cancel()
		err = generateWARPWireGuard(cancelCtx, warpWireGuardGenerateParams{
			warpCommonParams: warpCommonParams{AcceptTOS: true},
		}, warpGenerateDeps{APIBase: mock.server.URL + "/v0a4471"})
		require.ErrorIs(t, err, context.Canceled)
	})
}
