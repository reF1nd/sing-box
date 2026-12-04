package main

import (
	"bufio"
	"bytes"
	"cmp"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	stdJSON "encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing-box/protocol/masque"
	E "github.com/sagernet/sing/common/exceptions"
	"github.com/sagernet/sing/common/json"
	M "github.com/sagernet/sing/common/metadata"

	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

const (
	warpAPIBaseURL             = "https://api.cloudflareclient.com/v0a4471"
	warpAPIUserAgent           = "WARP for Android"
	warpAPIClientVersion       = "a-6.35-4471"
	warpDefaultModel           = "PC"
	warpDefaultLocale          = "en_US"
	warpMaxAPIResponseBodySize = 1 << 20
	warpMaxAccountFileSize     = 64 << 10
	warpAccountFileVersion     = 1
	warpTunnelTypeWireGuard    = "wireguard"
	warpTunnelTypeMASQUE       = "masque"
	warpKeyTypeCurve25519      = "curve25519"
	warpKeyTypeSecp256r1       = "secp256r1"
)

type warpCommonParams struct {
	IPv6        bool
	DeviceName  string
	JWT         string
	License     string
	AccountFile string
	ReEnroll    bool
	Delete      bool
	Tag         string
	Model       string
	Locale      string
	AcceptTOS   bool

	// Explicit flag-presence metadata populated by Cobra commands.
	AccountFileSet      bool
	JWTSet              bool
	LicenseSet          bool
	NameSet             bool
	ModelSet            bool
	LocaleSet           bool
	IPv6Set             bool
	TagSet              bool
	ExtraOutputFlagsSet bool
}

type warpGenerateDeps struct {
	HTTPClient *http.Client
	APIBase    string
	Now        func() time.Time
	Stdin      io.Reader
	Stdout     io.Writer
	Stderr     io.Writer

	// Optional filesystem hooks for tests.
	CreateTemp func(string) (*os.File, error)
	SyncDir    func(string) error
	RemoveFile func(string) error
	RenameFile func(string, string) error
}

type warpRegistrationRequest struct {
	Key       string `json:"key"`
	InstallID string `json:"install_id"`
	FcmToken  string `json:"fcm_token"`
	Tos       string `json:"tos"`
	Model     string `json:"model"`
	Serial    string `json:"serial_number"`
	OsVersion string `json:"os_version"`
	KeyType   string `json:"key_type"`
	TunType   string `json:"tunnel_type"`
	Locale    string `json:"locale"`
}

type warpDeviceUpdateRequest struct {
	Key     string `json:"key,omitempty"`
	KeyType string `json:"key_type,omitempty"`
	TunType string `json:"tunnel_type,omitempty"`
	Name    string `json:"name,omitempty"`
}

type warpAccountLicenseRequest struct {
	License string `json:"license"`
}

type warpAccountInfo struct {
	AccountType string `json:"account_type"`
	WarpPlus    bool   `json:"warp_plus"`
	License     string `json:"license"`
}

type warpAccountIdentity struct {
	ID    string `json:"id"`
	Token string `json:"token"`
}

type warpAccountResponse struct {
	ID      string           `json:"id"`
	Token   string           `json:"token"`
	Key     string           `json:"key"`
	TunType string           `json:"tunnel_type"`
	Account *warpAccountInfo `json:"account"`
	Config  struct {
		ClientID string `json:"client_id"`
		Peers    []struct {
			PublicKey string `json:"public_key"`
			Endpoint  struct {
				V4   string `json:"v4"`
				V6   string `json:"v6"`
				Host string `json:"host"`
			} `json:"endpoint"`
		} `json:"peers"`
		Interface struct {
			Addresses struct {
				V4 string `json:"v4"`
				V6 string `json:"v6"`
			} `json:"addresses"`
		} `json:"interface"`
	} `json:"config"`
}

type warpAPIErrorResponse struct {
	Errors []struct {
		Code int `json:"code"`
	} `json:"errors"`
}

type warpAccountFile struct {
	Version    int    `json:"version"`
	DeviceID   string `json:"device_id"`
	Token      string `json:"token"`
	TunnelType string `json:"tunnel_type"`
	PrivateKey string `json:"private_key"`
	ZeroTrust  bool   `json:"zero_trust"`
}

type warpLifecycleResult struct {
	Account  *warpAccountFile
	Response *warpAccountResponse
	Reused   bool
	Deleted  bool

	statelessCleanup func()
}

func (r *warpLifecycleResult) CleanupOnError() {
	if r != nil && r.statelessCleanup != nil {
		fn := r.statelessCleanup
		r.statelessCleanup = nil
		fn()
	}
}

func resolveWARPDeps(deps warpGenerateDeps) (io.Reader, io.Writer, io.Writer, func() time.Time, string, *http.Client) {
	stdin := deps.Stdin
	if stdin == nil {
		stdin = os.Stdin
	}
	stdout := deps.Stdout
	if stdout == nil {
		stdout = os.Stdout
	}
	stderr := deps.Stderr
	if stderr == nil {
		stderr = os.Stderr
	}
	nowFn := deps.Now
	if nowFn == nil {
		nowFn = time.Now
	}
	apiBase := strings.TrimRight(cmp.Or(deps.APIBase, warpAPIBaseURL), "/")
	httpClient := deps.HTTPClient
	if httpClient == nil {
		httpClient = &http.Client{
			Timeout: 30 * time.Second,
		}
	}
	return stdin, stdout, stderr, nowFn, apiBase, httpClient
}

func validateWARPDeviceID(id string) error {
	if id == "" || id == "." || id == ".." || len(id) > 128 {
		return E.New("invalid WARP device id")
	}
	for i := 0; i < len(id); i++ {
		ch := id[i]
		if !((ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') || (ch >= '0' && ch <= '9') || ch == '-' || ch == '_' || ch == '.') {
			return E.New("invalid WARP device id")
		}
	}
	return nil
}

func validateWARPResponseDeviceID(expectedID string, resp *warpAccountResponse) error {
	if resp == nil || resp.ID == "" {
		return nil
	}
	if resp.ID != expectedID {
		return E.New("API response device_id mismatch")
	}
	return nil
}

func validateWARPBearerToken(token string) error {
	if token == "" || len(token) > 4096 {
		return E.New("invalid WARP bearer token")
	}
	for i := 0; i < len(token); i++ {
		ch := token[i]
		if ch <= 0x20 || ch >= 0x7f {
			return E.New("invalid WARP bearer token")
		}
	}
	return nil
}

func validateWARPClientPrivateKey(tunnelType string, privateKey string) error {
	switch tunnelType {
	case warpTunnelTypeWireGuard:
		key, err := wgtypes.ParseKey(privateKey)
		if err != nil || key == (wgtypes.Key{}) {
			return E.New("invalid WireGuard private key in account file")
		}
		return nil
	case warpTunnelTypeMASQUE:
		if _, err := masque.ParseWARPPrivateKey(privateKey); err != nil {
			return E.New("invalid MASQUE private key in account file")
		}
		return nil
	default:
		return E.New("unsupported tunnel_type in account file")
	}
}

func deriveWARPClientPublicKey(tunnelType string, privateKey string) (string, error) {
	switch tunnelType {
	case warpTunnelTypeWireGuard:
		key, err := wgtypes.ParseKey(privateKey)
		if err != nil || key == (wgtypes.Key{}) {
			return "", E.New("invalid WireGuard private key")
		}
		return key.PublicKey().String(), nil
	case warpTunnelTypeMASQUE:
		ecKey, err := masque.ParseWARPPrivateKey(privateKey)
		if err != nil {
			return "", E.New("invalid MASQUE private key")
		}
		pubDER, err := x509.MarshalPKIXPublicKey(&ecKey.PublicKey)
		if err != nil {
			return "", E.New("marshal MASQUE public key")
		}
		return base64.StdEncoding.EncodeToString(pubDER), nil
	default:
		return "", E.New("unsupported tunnel type")
	}
}

func verifyWARPRemoteKey(acc *warpAccountFile, resp *warpAccountResponse) error {
	if acc == nil || resp == nil {
		return nil
	}
	remoteTunType := strings.TrimSpace(resp.TunType)
	if remoteTunType != "" && !strings.EqualFold(remoteTunType, acc.TunnelType) {
		return E.New("saved tunnel_type (", acc.TunnelType, ") does not match the device tunnel_type on Cloudflare")
	}
	remoteKey := strings.TrimSpace(resp.Key)
	if remoteKey == "" {
		return nil
	}
	localPub, err := deriveWARPClientPublicKey(acc.TunnelType, acc.PrivateKey)
	if err != nil {
		return err
	}
	if remoteKey != localPub {
		return E.New("saved private key does not match the device public key on Cloudflare (pass --re-enroll to rotate the key)")
	}
	return nil
}

func generateWARPClientKeyPair(tunnelType string) (privateKey string, publicKey string, keyType string, err error) {
	switch tunnelType {
	case warpTunnelTypeWireGuard:
		wgKey, genErr := wgtypes.GeneratePrivateKey()
		if genErr != nil {
			return "", "", "", E.New("generate WireGuard key pair")
		}
		return wgKey.String(), wgKey.PublicKey().String(), warpKeyTypeCurve25519, nil
	case warpTunnelTypeMASQUE:
		ecKey, genErr := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if genErr != nil {
			return "", "", "", E.New("generate ECDSA P-256 key pair")
		}
		privDER, marshalErr := x509.MarshalECPrivateKey(ecKey)
		if marshalErr != nil {
			return "", "", "", E.New("marshal ECDSA private key")
		}
		pubDER, pubErr := x509.MarshalPKIXPublicKey(&ecKey.PublicKey)
		if pubErr != nil {
			return "", "", "", E.New("marshal ECDSA public key")
		}
		return base64.StdEncoding.EncodeToString(privDER), base64.StdEncoding.EncodeToString(pubDER), warpKeyTypeSecp256r1, nil
	default:
		return "", "", "", E.New("unsupported tunnel type")
	}
}

func warpPendingPath(accountPath string) string {
	return accountPath + ".pending"
}

func warpPendingNextPath(accountPath string) string {
	return accountPath + ".pending.next"
}

func warpRecoveryPaths(accountPath string) []string {
	return []string{warpPendingPath(accountPath), warpPendingNextPath(accountPath)}
}

func warpLockPath(accountPath string) string {
	return accountPath + ".lock"
}

type warpRecoveryCandidate struct {
	Path    string
	Account *warpAccountFile
	Info    os.FileInfo
}

func inspectWARPAccountPath(path string) (bool, os.FileInfo, error) {
	info, err := os.Lstat(path)
	if err != nil {
		if os.IsNotExist(err) {
			return false, nil, nil
		}
		return false, nil, E.New("inspect account file path")
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return false, nil, E.New("account file must not be a symbolic link")
	}
	if !info.Mode().IsRegular() {
		return false, nil, E.New("account file must be a regular file")
	}
	if err := checkWARPAccountFilePermissions(nil, info); err != nil {
		return false, nil, err
	}
	return true, info, nil
}

func loadWARPAccountFile(path string) (*warpAccountFile, os.FileInfo, error) {
	exists, lstatInfo, err := inspectWARPAccountPath(path)
	if err != nil {
		return nil, nil, err
	}
	if !exists {
		return nil, nil, os.ErrNotExist
	}
	file, err := os.Open(path)
	if err != nil {
		return nil, nil, E.New("open account file")
	}
	defer file.Close()

	fstatInfo, err := file.Stat()
	if err != nil {
		return nil, nil, E.New("stat account file")
	}
	if !fstatInfo.Mode().IsRegular() || !os.SameFile(lstatInfo, fstatInfo) {
		return nil, nil, E.New("account file changed during open")
	}
	if err := checkWARPAccountFilePermissions(file, fstatInfo); err != nil {
		return nil, nil, err
	}
	data, err := io.ReadAll(io.LimitReader(file, warpMaxAccountFileSize+1))
	if err != nil {
		return nil, nil, E.New("read account file")
	}
	if len(data) > warpMaxAccountFileSize {
		return nil, nil, E.New("account file exceeds maximum supported size")
	}
	acc, err := decodeStrictWARPAccountFile(data)
	if err != nil {
		return nil, nil, err
	}
	return acc, fstatInfo, nil
}

func decodeStrictWARPAccountFile(data []byte) (*warpAccountFile, error) {
	dec := stdJSON.NewDecoder(bytes.NewReader(data))
	tok, err := dec.Token()
	if err != nil {
		return nil, E.New("invalid account file JSON")
	}
	delim, ok := tok.(stdJSON.Delim)
	if !ok || delim != '{' {
		return nil, E.New("account file must be a JSON object")
	}
	var (
		acc  warpAccountFile
		seen = make(map[string]bool, 6)
	)
	for dec.More() {
		keyTok, err := dec.Token()
		if err != nil {
			return nil, E.New("invalid account file JSON")
		}
		key, ok := keyTok.(string)
		if !ok {
			return nil, E.New("invalid account file JSON")
		}
		var knownKey string
		switch key {
		case "version", "device_id", "token", "tunnel_type", "private_key", "zero_trust":
			knownKey = key
		default:
			return nil, E.New("unknown field in account file")
		}
		if seen[knownKey] {
			return nil, E.New("duplicate field in account file: ", knownKey)
		}
		seen[knownKey] = true

		var raw stdJSON.RawMessage
		if err := dec.Decode(&raw); err != nil {
			return nil, E.New("invalid account file JSON")
		}
		if bytes.Equal(bytes.TrimSpace(raw), []byte("null")) {
			return nil, E.New("account file field must not be null: ", knownKey)
		}
		switch knownKey {
		case "version":
			if err := stdJSON.Unmarshal(raw, &acc.Version); err != nil {
				return nil, E.New("invalid version field in account file")
			}
		case "device_id":
			if err := stdJSON.Unmarshal(raw, &acc.DeviceID); err != nil {
				return nil, E.New("invalid device_id field in account file")
			}
		case "token":
			if err := stdJSON.Unmarshal(raw, &acc.Token); err != nil {
				return nil, E.New("invalid token field in account file")
			}
		case "tunnel_type":
			if err := stdJSON.Unmarshal(raw, &acc.TunnelType); err != nil {
				return nil, E.New("invalid tunnel_type field in account file")
			}
		case "private_key":
			if err := stdJSON.Unmarshal(raw, &acc.PrivateKey); err != nil {
				return nil, E.New("invalid private_key field in account file")
			}
		case "zero_trust":
			if err := stdJSON.Unmarshal(raw, &acc.ZeroTrust); err != nil {
				return nil, E.New("invalid zero_trust field in account file")
			}
		}
	}
	endTok, err := dec.Token()
	if err != nil || endTok != stdJSON.Delim('}') {
		return nil, E.New("invalid account file JSON")
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return nil, E.New("unexpected trailing content in account file")
	}
	for _, required := range []string{"version", "device_id", "token", "tunnel_type", "private_key", "zero_trust"} {
		if !seen[required] {
			return nil, E.New("account file missing required field: ", required)
		}
	}
	if acc.Version != warpAccountFileVersion {
		return nil, E.New("unsupported account file version: ", acc.Version)
	}
	if err := validateWARPDeviceID(acc.DeviceID); err != nil {
		return nil, err
	}
	if err := validateWARPBearerToken(acc.Token); err != nil {
		return nil, err
	}
	if acc.TunnelType != warpTunnelTypeWireGuard && acc.TunnelType != warpTunnelTypeMASQUE {
		return nil, E.New("unsupported tunnel_type in account file")
	}
	if err := validateWARPClientPrivateKey(acc.TunnelType, acc.PrivateKey); err != nil {
		return nil, err
	}
	return &acc, nil
}

type warpSaveOutcome struct {
	RecoveryPath     string
	RecoveryDurable  bool
	SyncFailed       bool
	ResidualTempPath string
	Published        bool
}

func syncWARPDirWithHook(dir string, hook func(string) error) (bool, error) {
	if hook != nil {
		if err := hook(dir); err != nil {
			return false, err
		}
		return true, nil
	}
	return syncWARPDir(dir)
}

func writeWARPAccountFileAtomic(path string, acc *warpAccountFile, createOnly bool, expectedExisting os.FileInfo, deps warpGenerateDeps) (warpSaveOutcome, error) {
	if acc == nil {
		return warpSaveOutcome{}, E.New("empty account state")
	}
	exists, curInfo, inspectErr := inspectWARPAccountPath(path)
	if inspectErr != nil {
		return warpSaveOutcome{}, inspectErr
	}
	if expectedExisting != nil {
		if !exists || !os.SameFile(expectedExisting, curInfo) {
			return warpSaveOutcome{}, E.New("account file changed concurrently")
		}
	}

	var buf bytes.Buffer
	enc := stdJSON.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	if err := enc.Encode(acc); err != nil {
		return warpSaveOutcome{}, E.New("encode account file")
	}

	dir := filepath.Dir(path)
	createTempFn := deps.CreateTemp
	if createTempFn == nil {
		createTempFn = createWARPTempFile
	}
	tmpFile, err := createTempFn(dir)
	if err != nil {
		return warpSaveOutcome{}, err
	}
	tmpPath := tmpFile.Name()
	cleanupTmp := true
	defer func() {
		if cleanupTmp {
			_ = os.Remove(tmpPath)
		}
	}()

	if _, err := tmpFile.Write(buf.Bytes()); err != nil {
		_ = tmpFile.Close()
		return warpSaveOutcome{}, E.New("write temporary account file")
	}
	if err := tmpFile.Sync(); err != nil {
		_ = tmpFile.Close()
		return warpSaveOutcome{}, E.New("sync temporary account file")
	}
	if err := tmpFile.Close(); err != nil {
		return warpSaveOutcome{}, E.New("close temporary account file")
	}

	var (
		residualTmp string
		pubErr      error
	)
	if createOnly {
		residualTmp, pubErr = publishWARPAccountFileCreateOnly(tmpPath, path, deps.RenameFile, deps.RemoveFile)
	} else {
		renameFn := deps.RenameFile
		if renameFn == nil {
			renameFn = os.Rename
		}
		pubErr = renameFn(tmpPath, path)
	}
	if pubErr != nil {
		// Retain the synced owner-only recovery file when publication fails so credentials are not lost.
		cleanupTmp = false
		synced, syncErr := syncWARPDirWithHook(dir, deps.SyncDir)
		out := warpSaveOutcome{
			RecoveryPath:    tmpPath,
			RecoveryDurable: synced && syncErr == nil,
			SyncFailed:      syncErr != nil,
			Published:       false,
		}
		if createOnly && os.IsExist(pubErr) {
			return out, E.New("account file appeared concurrently during registration")
		}
		return out, E.New("replace account file")
	}
	cleanupTmp = false

	if _, err := syncWARPDirWithHook(dir, deps.SyncDir); err != nil {
		return warpSaveOutcome{Published: true, ResidualTempPath: residualTmp, SyncFailed: true}, E.New("sync account directory after saving account file")
	}
	return warpSaveOutcome{Published: true, ResidualTempPath: residualTmp}, nil
}

func doWARPRawRequest(ctx context.Context, client *http.Client, method string, endpointURL string, payload any, jwt string, bearerToken string, acceptedStatuses ...int) (int, []byte, error) {
	var bodyReader io.Reader
	hasBody := payload != nil
	if hasBody {
		bodyBytes, err := json.Marshal(payload)
		if err != nil {
			return 0, nil, E.New("marshal request")
		}
		bodyReader = bytes.NewReader(bodyBytes)
	}

	reqCtx := ctx
	if client.Timeout > 0 {
		var cancel context.CancelFunc
		reqCtx, cancel = context.WithTimeout(ctx, client.Timeout)
		defer cancel()
	}
	req, err := http.NewRequestWithContext(reqCtx, method, endpointURL, bodyReader)
	if err != nil {
		return 0, nil, E.New("create request")
	}
	req.Header.Set("User-Agent", warpAPIUserAgent)
	req.Header.Set("CF-Client-Version", warpAPIClientVersion)
	if hasBody {
		req.Header.Set("Content-Type", "application/json; charset=UTF-8")
	}
	if jwt != "" {
		req.Header.Set("CF-Access-Jwt-Assertion", jwt)
	}
	if bearerToken != "" {
		req.Header.Set("Authorization", "Bearer "+bearerToken)
	}

	transport := client.Transport
	if transport == nil {
		transport = http.DefaultTransport
	}
	// Call RoundTrip directly so net/http never follows redirects or parses
	// untrusted Location headers into returned errors.
	resp, err := transport.RoundTrip(req)
	if err != nil {
		switch {
		case errors.Is(err, context.Canceled) || errors.Is(ctx.Err(), context.Canceled):
			return 0, nil, E.Cause(context.Canceled, "send request")
		case errors.Is(err, context.DeadlineExceeded) || errors.Is(reqCtx.Err(), context.DeadlineExceeded):
			return 0, nil, E.Cause(context.DeadlineExceeded, "send request")
		default:
			return 0, nil, E.New("send request failed")
		}
	}
	defer resp.Body.Close()

	respBody, err := io.ReadAll(io.LimitReader(resp.Body, warpMaxAPIResponseBodySize+1))
	if err != nil {
		switch {
		case errors.Is(err, context.Canceled) || errors.Is(ctx.Err(), context.Canceled):
			return resp.StatusCode, nil, E.Cause(context.Canceled, "read response")
		case errors.Is(err, context.DeadlineExceeded) || errors.Is(reqCtx.Err(), context.DeadlineExceeded):
			return resp.StatusCode, nil, E.Cause(context.DeadlineExceeded, "read response")
		default:
			return resp.StatusCode, nil, E.New("read response failed")
		}
	}
	if len(respBody) > warpMaxAPIResponseBodySize {
		return resp.StatusCode, nil, E.New("API response exceeded maximum size")
	}
	if resp.StatusCode >= http.StatusMultipleChoices && resp.StatusCode < http.StatusBadRequest {
		return resp.StatusCode, nil, E.New("unexpected HTTP redirect from Cloudflare WARP API (status ", resp.StatusCode, ")")
	}
	accepted := false
	for _, code := range acceptedStatuses {
		if resp.StatusCode == code {
			accepted = true
			break
		}
	}
	if !accepted {
		var apiErr warpAPIErrorResponse
		if json.Unmarshal(respBody, &apiErr) == nil && len(apiErr.Errors) > 0 {
			codes := make([]string, 0, len(apiErr.Errors))
			for _, item := range apiErr.Errors {
				codes = append(codes, strconv.Itoa(item.Code))
			}
			return resp.StatusCode, nil, E.New("API status ", resp.StatusCode, " (error codes: ", strings.Join(codes, ", "), ")")
		}
		return resp.StatusCode, nil, E.New("unexpected API status: ", resp.StatusCode)
	}
	return resp.StatusCode, respBody, nil
}

// warpRegisterDevice decodes the mandatory {id, token} identity first so that a
// malformed optional field in config/account does not orphan a newly created
// device before checkpointing or cleanup can run.
func warpRegisterDevice(ctx context.Context, client *http.Client, apiBase string, payload warpRegistrationRequest, jwt string) (*warpAccountResponse, error, error) {
	_, body, err := doWARPRawRequest(ctx, client, http.MethodPost, apiBase+"/reg", payload, jwt, "", http.StatusOK)
	if err != nil {
		return nil, err, nil
	}
	var identity warpAccountIdentity
	if err := json.Unmarshal(body, &identity); err != nil {
		return nil, E.New("decode response"), nil
	}
	var resp warpAccountResponse
	if err := json.Unmarshal(body, &resp); err != nil {
		return &warpAccountResponse{
			ID:    identity.ID,
			Token: identity.Token,
		}, nil, E.New("decode registration response details")
	}
	return &resp, nil, nil
}

func warpGetDevice(ctx context.Context, client *http.Client, apiBase string, deviceID string, bearerToken string) (*warpAccountResponse, error) {
	if err := validateWARPDeviceID(deviceID); err != nil {
		return nil, err
	}
	_, body, err := doWARPRawRequest(ctx, client, http.MethodGet, apiBase+"/reg/"+deviceID, nil, "", bearerToken, http.StatusOK)
	if err != nil {
		return nil, err
	}
	var resp warpAccountResponse
	if err := json.Unmarshal(body, &resp); err != nil {
		return nil, E.New("decode response")
	}
	if err := validateWARPResponseDeviceID(deviceID, &resp); err != nil {
		return nil, err
	}
	return &resp, nil
}

func warpUpdateDevice(ctx context.Context, client *http.Client, apiBase string, deviceID string, bearerToken string, payload warpDeviceUpdateRequest, allowNoContent bool) (int, *warpAccountResponse, error) {
	if err := validateWARPDeviceID(deviceID); err != nil {
		return 0, nil, err
	}
	statuses := []int{http.StatusOK}
	if allowNoContent {
		statuses = append(statuses, http.StatusNoContent)
	}
	status, body, err := doWARPRawRequest(ctx, client, http.MethodPatch, apiBase+"/reg/"+deviceID, payload, "", bearerToken, statuses...)
	if err != nil {
		return status, nil, err
	}
	if status == http.StatusNoContent || len(bytes.TrimSpace(body)) == 0 {
		if allowNoContent {
			return status, &warpAccountResponse{ID: deviceID}, nil
		}
		return status, nil, E.New("decode response")
	}
	var resp warpAccountResponse
	if err := json.Unmarshal(body, &resp); err != nil {
		return status, nil, E.New("decode response")
	}
	if err := validateWARPResponseDeviceID(deviceID, &resp); err != nil {
		return status, nil, err
	}
	return status, &resp, nil
}

func warpBindLicense(ctx context.Context, client *http.Client, apiBase string, deviceID string, bearerToken string, license string) (int, *warpAccountInfo, error) {
	if err := validateWARPDeviceID(deviceID); err != nil {
		return 0, nil, err
	}
	status, body, err := doWARPRawRequest(ctx, client, http.MethodPut, apiBase+"/reg/"+deviceID+"/account", warpAccountLicenseRequest{License: license}, "", bearerToken, http.StatusOK, http.StatusNoContent)
	if err != nil {
		return status, nil, err
	}
	if status == http.StatusNoContent || len(bytes.TrimSpace(body)) == 0 {
		return status, &warpAccountInfo{}, nil
	}
	var info warpAccountInfo
	if err := json.Unmarshal(body, &info); err != nil {
		return status, nil, E.New("decode response")
	}
	return status, &info, nil
}

func warpDeleteDevice(ctx context.Context, client *http.Client, apiBase string, deviceID string, bearerToken string) (int, error) {
	if err := validateWARPDeviceID(deviceID); err != nil {
		return 0, err
	}
	status, _, err := doWARPRawRequest(ctx, client, http.MethodDelete, apiBase+"/reg/"+deviceID, nil, "", bearerToken, http.StatusNoContent, http.StatusOK)
	return status, err
}

func cleanupStatelessWARPDevice(client *http.Client, apiBase string, deviceID string, token string, stderr io.Writer) {
	cleanupCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if _, delErr := warpDeleteDevice(cleanupCtx, client, apiBase, deviceID, token); delErr != nil {
		fmt.Fprintf(stderr, "WARP device registered (device_id=%s), but best-effort cloud cleanup failed.\n", deviceID)
	} else {
		fmt.Fprintf(stderr, "Cleaned up newly registered WARP device (device_id=%s).\n", deviceID)
	}
}

func reportRecoveryCopy(stderr io.Writer, prefix string, out warpSaveOutcome) {
	if out.RecoveryPath == "" {
		return
	}
	if out.RecoveryDurable {
		fmt.Fprintf(stderr, "%s durable recovery copy retained at %s.\n", prefix, out.RecoveryPath)
	} else if out.SyncFailed {
		fmt.Fprintf(stderr, "%s recovery copy retained at %s (directory sync failed).\n", prefix, out.RecoveryPath)
	} else {
		fmt.Fprintf(stderr, "%s recovery copy retained at %s (directory sync not confirmed on this platform/filesystem).\n", prefix, out.RecoveryPath)
	}
}

func reportResidualTemp(stderr io.Writer, out warpSaveOutcome) {
	if out.ResidualTempPath == "" {
		return
	}
	fmt.Fprintf(stderr, "Warning: account file was published, but failed to remove temporary link at %s; remove it manually.\n", out.ResidualTempPath)
}

func isWARPZeroTrustResponse(resp *warpAccountResponse) bool {
	return resp != nil && resp.Account != nil && strings.EqualFold(strings.TrimSpace(resp.Account.AccountType), "team")
}

func promptWARPTOS(stdin io.Reader, stderr io.Writer) error {
	fmt.Fprint(stderr, "You must accept the Cloudflare Terms of Service (https://www.cloudflare.com/application/terms/) to register. Do you agree? [y/N]: ")
	line, err := bufio.NewReader(stdin).ReadString('\n')
	if err != nil && len(line) == 0 {
		return E.New("terms of service not accepted (pass --accept-tos for non-interactive use)")
	}
	answer := strings.ToLower(strings.TrimSpace(line))
	if answer != "y" && answer != "yes" {
		return E.New("terms of service not accepted")
	}
	return nil
}

func isDefiniteHTTPRejection(status int) bool {
	return status >= 400 && status < 500 && status != http.StatusRequestTimeout && status != http.StatusTooManyRequests
}

func hasCompleteWARPConfig(resp *warpAccountResponse, wantIPv6 bool) bool {
	if resp == nil || len(resp.Config.Peers) == 0 {
		return false
	}
	peer := resp.Config.Peers[0]
	hasAddr := strings.TrimSpace(resp.Config.Interface.Addresses.V4) != "" || strings.TrimSpace(resp.Config.Interface.Addresses.V6) != ""
	hasEndpoint := strings.TrimSpace(peer.Endpoint.V4) != ""
	if wantIPv6 {
		hasEndpoint = strings.TrimSpace(peer.Endpoint.V6) != ""
	}
	return hasAddr && strings.TrimSpace(peer.PublicKey) != "" && hasEndpoint
}

func formatWARPAccountType(acc *warpAccountFile, resp *warpAccountResponse) string {
	if acc != nil && acc.ZeroTrust {
		return "Zero Trust"
	}
	if resp != nil && resp.Account != nil {
		accType := strings.ToLower(strings.TrimSpace(resp.Account.AccountType))
		switch accType {
		case "team":
			return "Zero Trust"
		case "unlimited", "limited":
			return "WARP+"
		case "free":
			if resp.Account.WarpPlus {
				return "WARP+"
			}
			return "Free"
		default:
			if resp.Account.WarpPlus {
				return "WARP+"
			}
			if accType != "" {
				return "Unknown"
			}
		}
	}
	return "Free"
}

func runWARPAccountLifecycle(ctx context.Context, targetTunnelType string, params warpCommonParams, deps warpGenerateDeps) (*warpLifecycleResult, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	stdin, _, stderr, nowFn, apiBase, httpClient := resolveWARPDeps(deps)

	// Validate blank inputs without mutating the literal filesystem path.
	if params.AccountFileSet && strings.TrimSpace(params.AccountFile) == "" {
		return nil, E.New("--account-file must not be empty")
	}
	if params.AccountFile != "" && strings.TrimSpace(params.AccountFile) == "" {
		return nil, E.New("--account-file must not be empty")
	}
	if params.JWTSet && strings.TrimSpace(params.JWT) == "" {
		return nil, E.New("--jwt must not be empty")
	}
	if params.LicenseSet && strings.TrimSpace(params.License) == "" {
		return nil, E.New("--license must not be empty")
	}
	jwt := strings.TrimSpace(params.JWT)
	license := strings.TrimSpace(params.License)
	accountPath := params.AccountFile

	if jwt != "" && license != "" {
		return nil, E.New("--jwt and --license are mutually exclusive")
	}
	if params.Delete {
		if accountPath == "" {
			return nil, E.New("--delete requires --account-file")
		}
		if jwt != "" || params.JWTSet {
			return nil, E.New("--delete cannot be combined with --jwt")
		}
		if license != "" || params.LicenseSet {
			return nil, E.New("--delete cannot be combined with --license")
		}
		if params.ReEnroll {
			return nil, E.New("--delete cannot be combined with --re-enroll")
		}
		if params.NameSet || params.DeviceName != "" {
			return nil, E.New("--delete cannot be combined with --name")
		}
		if params.ModelSet {
			return nil, E.New("--delete cannot be combined with --model")
		}
		if params.LocaleSet {
			return nil, E.New("--delete cannot be combined with --locale")
		}
		if params.IPv6Set || params.IPv6 || params.TagSet || params.ExtraOutputFlagsSet {
			return nil, E.New("--delete cannot be combined with endpoint output flags")
		}
	}
	if params.ReEnroll && accountPath == "" {
		return nil, E.New("--re-enroll requires an existing --account-file")
	}

	var (
		lockFile           *os.File
		accountExists      bool
		existingAcc        *warpAccountFile
		existingInfo       os.FileInfo
		recoveryCandidates []warpRecoveryCandidate
	)

	if accountPath != "" {
		if err := validateWARPAccountPath(accountPath); err != nil {
			return nil, err
		}
		var canonErr error
		accountPath, canonErr = canonicalizeWARPAccountPath(accountPath)
		if canonErr != nil {
			return nil, canonErr
		}
		parentDir := filepath.Dir(accountPath)
		dirInfo, statErr := os.Stat(parentDir)
		if statErr != nil || !dirInfo.IsDir() {
			return nil, E.New("account file directory does not exist")
		}
		var lockErr error
		lockFile, lockErr = acquireWARPAccountLock(warpLockPath(accountPath))
		if lockErr != nil {
			return nil, lockErr
		}
		defer releaseWARPAccountLock(lockFile)

		var err error
		accountExists, _, err = inspectWARPAccountPath(accountPath)
		if err != nil {
			return nil, err
		}
		if accountExists {
			existingAcc, existingInfo, err = loadWARPAccountFile(accountPath)
			if err != nil {
				return nil, err
			}
		}
		for _, candPath := range warpRecoveryPaths(accountPath) {
			candExists, _, inspectErr := inspectWARPAccountPath(candPath)
			if inspectErr != nil {
				return nil, E.Cause(inspectErr, "inspect pending account recovery file")
			}
			if candExists {
				candAcc, candInfo, loadErr := loadWARPAccountFile(candPath)
				if loadErr != nil {
					return nil, E.Cause(loadErr, "load pending account recovery file")
				}
				recoveryCandidates = append(recoveryCandidates, warpRecoveryCandidate{
					Path:    candPath,
					Account: candAcc,
					Info:    candInfo,
				})
			}
		}
	}

	// Branch 1: --delete
	if params.Delete {
		if !accountExists {
			return nil, E.New("--delete requires an existing --account-file")
		}
		for _, cand := range recoveryCandidates {
			if cand.Account.DeviceID != existingAcc.DeviceID {
				return nil, E.New("pending recovery file belongs to a different device_id; resolve it manually before deleting")
			}
		}
		status, err := warpDeleteDevice(ctx, httpClient, apiBase, existingAcc.DeviceID, existingAcc.Token)
		if err != nil {
			if status == http.StatusNotFound {
				return nil, E.Cause(err, "delete WARP device (device not found; local account file retained)")
			}
			return nil, E.Cause(err, "delete WARP device")
		}
		changed, retainedStage, rmErr := removeVerifiedWARPAccountFile(accountPath, existingInfo, existingAcc.DeviceID, existingAcc.Token, deps.RemoveFile)
		if changed {
			if retainedStage != "" {
				fmt.Fprintf(stderr, "Deleted WARP device on Cloudflare (device_id=%s), but local account file changed concurrently (unrelated entry moved to %s).\n", existingAcc.DeviceID, retainedStage)
			} else {
				fmt.Fprintf(stderr, "Deleted WARP device on Cloudflare (device_id=%s), but local account file changed concurrently and was not removed.\n", existingAcc.DeviceID)
			}
			return nil, E.New("account file changed before removal")
		}
		if rmErr != nil {
			fmt.Fprintf(stderr, "Deleted WARP device on Cloudflare (device_id=%s), but failed to remove local account file.\n", existingAcc.DeviceID)
			return nil, E.New("remove local account file after cloud deletion")
		}
		for _, cand := range recoveryCandidates {
			candChanged, candRetained, candRmErr := removeVerifiedWARPAccountFile(cand.Path, cand.Info, existingAcc.DeviceID, cand.Account.Token, deps.RemoveFile)
			if candChanged {
				if candRetained != "" {
					fmt.Fprintf(stderr, "Deleted WARP device on Cloudflare (device_id=%s), but pending recovery file changed concurrently (unrelated entry moved to %s).\n", existingAcc.DeviceID, candRetained)
				} else {
					fmt.Fprintf(stderr, "Deleted WARP device on Cloudflare (device_id=%s), but pending recovery file changed concurrently and was not removed.\n", existingAcc.DeviceID)
				}
				return nil, E.New("pending recovery file changed before removal")
			}
			if candRmErr != nil {
				fmt.Fprintf(stderr, "Deleted WARP device on Cloudflare (device_id=%s), but failed to remove pending recovery file.\n", existingAcc.DeviceID)
				return nil, E.New("remove pending recovery file after cloud deletion")
			}
		}
		fmt.Fprintf(stderr, "Deleted WARP device: device_id=%s\n", existingAcc.DeviceID)
		return &warpLifecycleResult{
			Account: existingAcc,
			Reused:  true,
			Deleted: true,
		}, nil
	}

	// Branch 2: Existing account file reuse / mutation
	if accountExists || len(recoveryCandidates) > 0 {
		if !accountExists {
			return nil, E.New("found pending recovery file without active account file")
		}
		if jwt != "" || params.JWTSet {
			return nil, E.New("--jwt cannot be used with an existing --account-file")
		}
		if params.ModelSet {
			return nil, E.New("--model can only be used during initial registration")
		}
		if params.LocaleSet {
			return nil, E.New("--locale can only be used during initial registration")
		}

		acc := *existingAcc
		persistedZeroTrust := existingAcc.ZeroTrust
		unresolvedPending := false
		var getResp *warpAccountResponse
		if len(recoveryCandidates) > 0 {
			for _, cand := range recoveryCandidates {
				if cand.Account.DeviceID != acc.DeviceID {
					return nil, E.New("pending recovery file device_id does not match active account file")
				}
			}
			var err error
			getResp, err = warpGetDevice(ctx, httpClient, apiBase, acc.DeviceID, acc.Token)
			if err != nil {
				return nil, E.Cause(err, "reconcile pending key change with Cloudflare")
			}
			if isWARPZeroTrustResponse(getResp) {
				acc.ZeroTrust = true
			}
			activePub, _ := deriveWARPClientPublicKey(acc.TunnelType, acc.PrivateKey)
			remoteKey := strings.TrimSpace(getResp.Key)
			var matchedCand *warpRecoveryCandidate
			persistActiveZeroTrust := func() error {
				if acc.ZeroTrust == persistedZeroTrust {
					return nil
				}
				if out, saveErr := writeWARPAccountFileAtomic(accountPath, &acc, false, existingInfo, deps); saveErr != nil {
					if !out.Published {
						reportRecoveryCopy(stderr, fmt.Sprintf("Failed to persist Zero Trust status for device_id=%s;", acc.DeviceID), out)
					}
					return E.Cause(saveErr, "save account file")
				}
				_, existingInfo, _ = inspectWARPAccountPath(accountPath)
				persistedZeroTrust = acc.ZeroTrust
				return nil
			}
			remoteTunType := strings.TrimSpace(getResp.TunType)
			if remoteKey != "" {
				for i := range recoveryCandidates {
					candPub, _ := deriveWARPClientPublicKey(recoveryCandidates[i].Account.TunnelType, recoveryCandidates[i].Account.PrivateKey)
					if candPub != "" && remoteKey == candPub {
						if remoteTunType != "" && !strings.EqualFold(remoteTunType, recoveryCandidates[i].Account.TunnelType) {
							if saveErr := persistActiveZeroTrust(); saveErr != nil {
								return nil, saveErr
							}
							return nil, E.New("saved tunnel_type (", recoveryCandidates[i].Account.TunnelType, ") does not match the device tunnel_type on Cloudflare")
						}
						matchedCand = &recoveryCandidates[i]
						break
					}
				}
			}
			switch {
			case matchedCand != nil:
				// Promote only the matched tunnel type and private key, keeping the
				// currently authenticated management token and accumulated Zero Trust status.
				acc.TunnelType = matchedCand.Account.TunnelType
				acc.PrivateKey = matchedCand.Account.PrivateKey
				acc.ZeroTrust = acc.ZeroTrust || matchedCand.Account.ZeroTrust
				if out, saveErr := writeWARPAccountFileAtomic(accountPath, &acc, false, existingInfo, deps); saveErr != nil {
					if !out.Published {
						reportRecoveryCopy(stderr, fmt.Sprintf("Recovered pending key for device_id=%s, but failed to update account file;", acc.DeviceID), out)
					}
					return nil, E.Cause(saveErr, "promote pending account recovery file")
				}
				_, existingInfo, _ = inspectWARPAccountPath(accountPath)
				persistedZeroTrust = acc.ZeroTrust
				var remaining []warpRecoveryCandidate
				for _, cand := range recoveryCandidates {
					if changed, retained, rmErr := removeVerifiedWARPAccountFile(cand.Path, cand.Info, acc.DeviceID, cand.Account.Token, deps.RemoveFile); changed || rmErr != nil {
						remaining = append(remaining, cand)
						if retained != "" {
							fmt.Fprintf(stderr, "Warning: recovery file %s changed concurrently (unrelated entry moved to %s).\n", cand.Path, retained)
						} else {
							fmt.Fprintf(stderr, "Warning: failed to remove resolved recovery file %s.\n", cand.Path)
						}
					}
				}
				recoveryCandidates = remaining
			case remoteKey != "" && remoteKey == activePub:
				if remoteTunType != "" && !strings.EqualFold(remoteTunType, acc.TunnelType) {
					if saveErr := persistActiveZeroTrust(); saveErr != nil {
						return nil, saveErr
					}
					return nil, E.New("saved tunnel_type (", acc.TunnelType, ") does not match the device tunnel_type on Cloudflare")
				}
				var remaining []warpRecoveryCandidate
				for _, cand := range recoveryCandidates {
					if changed, retained, rmErr := removeVerifiedWARPAccountFile(cand.Path, cand.Info, acc.DeviceID, cand.Account.Token, deps.RemoveFile); changed || rmErr != nil {
						remaining = append(remaining, cand)
						if retained != "" {
							fmt.Fprintf(stderr, "Warning: recovery file %s changed concurrently (unrelated entry moved to %s).\n", cand.Path, retained)
						} else {
							fmt.Fprintf(stderr, "Warning: failed to remove obsolete recovery file %s.\n", cand.Path)
						}
					}
				}
				recoveryCandidates = remaining
			default:
				if saveErr := persistActiveZeroTrust(); saveErr != nil {
					return nil, saveErr
				}
				if !params.ReEnroll {
					return nil, E.New("account file has an unresolved pending key change; re-run with --re-enroll to establish a fresh key")
				}
				unresolvedPending = true
			}
		}

		// Persist any Zero Trust metadata already observed during reconciliation before tunnel-type early returns.
		if acc.ZeroTrust != persistedZeroTrust {
			if out, saveErr := writeWARPAccountFileAtomic(accountPath, &acc, false, existingInfo, deps); saveErr != nil {
				if !out.Published {
					reportRecoveryCopy(stderr, fmt.Sprintf("Failed to persist Zero Trust status for device_id=%s;", acc.DeviceID), out)
				}
				return nil, E.Cause(saveErr, "save account file")
			}
			_, existingInfo, _ = inspectWARPAccountPath(accountPath)
			persistedZeroTrust = acc.ZeroTrust
		}

		if acc.TunnelType != targetTunnelType && !params.ReEnroll {
			return nil, E.New("account file is configured for ", acc.TunnelType, ", not ", targetTunnelType, " (pass --re-enroll to switch tunnel type and replace the device key)")
		}
		if license != "" && persistedZeroTrust {
			return nil, E.New("--license cannot be used with a Zero Trust account")
		}

		hasMutation := license != "" || params.DeviceName != "" || params.ReEnroll
		if getResp == nil {
			var err error
			getResp, err = warpGetDevice(ctx, httpClient, apiBase, acc.DeviceID, acc.Token)
			if err != nil {
				return nil, E.Cause(err, "fetch WARP device")
			}
		}
		if isWARPZeroTrustResponse(getResp) {
			acc.ZeroTrust = true
		}
		// Persist newly learned Zero Trust metadata before rejecting --license or running fallible requests.
		if acc.ZeroTrust != persistedZeroTrust {
			if out, saveErr := writeWARPAccountFileAtomic(accountPath, &acc, false, existingInfo, deps); saveErr != nil {
				if !out.Published {
					reportRecoveryCopy(stderr, fmt.Sprintf("Failed to persist Zero Trust status for device_id=%s;", acc.DeviceID), out)
				}
				return nil, E.Cause(saveErr, "save account file")
			}
			_, existingInfo, _ = inspectWARPAccountPath(accountPath)
			persistedZeroTrust = acc.ZeroTrust
		}
		if license != "" && acc.ZeroTrust {
			return nil, E.New("--license cannot be used with a Zero Trust account")
		}
		if !params.ReEnroll {
			if err := verifyWARPRemoteKey(&acc, getResp); err != nil {
				return nil, err
			}
		}

		if !hasMutation {
			return &warpLifecycleResult{
				Account:  &acc,
				Response: getResp,
				Reused:   true,
			}, nil
		}

		// Pre-validate unresolved candidate selection and recovery slot availability before issuing any cloud mutation (including license PUT).
		var (
			selectedReuse *warpRecoveryCandidate
			preStageSlot  string
		)
		if params.ReEnroll {
			if unresolvedPending && len(recoveryCandidates) > 0 {
				activePub, _ := deriveWARPClientPublicKey(acc.TunnelType, acc.PrivateKey)
				seenPubs := make(map[string]bool, len(recoveryCandidates))
				var distinct []warpRecoveryCandidate
				for _, cand := range recoveryCandidates {
					if cand.Account.TunnelType != targetTunnelType {
						continue
					}
					candPub, pubErr := deriveWARPClientPublicKey(cand.Account.TunnelType, cand.Account.PrivateKey)
					if pubErr != nil {
						return nil, pubErr
					}
					if (cand.Account.TunnelType == acc.TunnelType && candPub == activePub) || seenPubs[candPub] {
						continue
					}
					seenPubs[candPub] = true
					distinct = append(distinct, cand)
				}
				if len(distinct) > 1 {
					return nil, E.New("multiple unresolved pending recovery files exist; resolve them manually before retrying --re-enroll")
				}
				if len(distinct) == 1 {
					selectedReuse = &distinct[0]
				}
			}
			if selectedReuse == nil {
				usedPaths := make(map[string]bool, len(recoveryCandidates))
				for _, cand := range recoveryCandidates {
					usedPaths[cand.Path] = true
				}
				for _, slot := range warpRecoveryPaths(accountPath) {
					if !usedPaths[slot] {
						preStageSlot = slot
						break
					}
				}
				if preStageSlot == "" {
					return nil, E.New("all pending recovery file slots are already occupied; resolve pending recovery files manually before retrying --re-enroll")
				}
			}
		}

		// Step A: optional license bind
		if license != "" {
			if _, _, err := warpBindLicense(ctx, httpClient, apiBase, acc.DeviceID, acc.Token, license); err != nil {
				return nil, E.Cause(err, "bind WARP+ license")
			}
		}

		// Step B: at most one PATCH (key rotation / tunnel switch and/or rename)
		var (
			pendingPromotion *warpAccountFile
			stagingPath      string
			stagingInfo      os.FileInfo
		)
		if params.ReEnroll {
			var (
				candidate  warpAccountFile
				newPub     string
				newKeyType string
				reusePath  string
			)
			if selectedReuse != nil {
				reusePath = selectedReuse.Path
				candidate = acc
				candidate.TunnelType = selectedReuse.Account.TunnelType
				candidate.PrivateKey = selectedReuse.Account.PrivateKey
				candidate.ZeroTrust = acc.ZeroTrust || selectedReuse.Account.ZeroTrust
			}
			if reusePath != "" {
				var pubErr error
				newPub, pubErr = deriveWARPClientPublicKey(candidate.TunnelType, candidate.PrivateKey)
				if pubErr != nil {
					return nil, pubErr
				}
				if candidate.TunnelType == warpTunnelTypeWireGuard {
					newKeyType = warpKeyTypeCurve25519
				} else {
					newKeyType = warpKeyTypeSecp256r1
				}
			} else {
				newPriv, genPub, genKeyType, err := generateWARPClientKeyPair(targetTunnelType)
				if err != nil {
					return nil, err
				}
				candidate = acc
				candidate.TunnelType = targetTunnelType
				candidate.PrivateKey = newPriv
				newPub = genPub
				newKeyType = genKeyType
				stagingPath = preStageSlot
				if stageOut, err := writeWARPAccountFileAtomic(stagingPath, &candidate, true, nil, deps); err != nil {
					if !stageOut.Published {
						reportRecoveryCopy(stderr, fmt.Sprintf("Failed to publish staged key for device_id=%s;", acc.DeviceID), stageOut)
					}
					return nil, E.Cause(err, "stage pending key change")
				} else {
					reportResidualTemp(stderr, stageOut)
					stagedAcc, stagedInfo, loadErr := loadWARPAccountFile(stagingPath)
					if loadErr != nil || stagedInfo == nil || *stagedAcc != candidate {
						return nil, E.New("verify staged pending key file before rotation")
					}
					stagingInfo = stagedInfo
				}
			}

			patchPayload := warpDeviceUpdateRequest{
				Key:     newPub,
				KeyType: newKeyType,
				TunType: targetTunnelType,
				Name:    params.DeviceName,
			}
			status, patchResp, patchErr := warpUpdateDevice(ctx, httpClient, apiBase, acc.DeviceID, acc.Token, patchPayload, false)
			if patchErr != nil {
				if reusePath == "" && stagingPath != "" {
					if isDefiniteHTTPRejection(status) {
						if changed, retained, rmErr := removeVerifiedWARPAccountFile(stagingPath, stagingInfo, candidate.DeviceID, candidate.Token, deps.RemoveFile); changed || rmErr != nil {
							if retained != "" {
								fmt.Fprintf(stderr, "Warning: staged recovery file %s changed concurrently (unrelated entry moved to %s).\n", stagingPath, retained)
							} else {
								fmt.Fprintf(stderr, "Warning: failed to remove rejected staged recovery file %s.\n", stagingPath)
							}
						}
					} else {
						fmt.Fprintf(stderr, "Key update outcome uncertain for device_id=%s; pending key kept at %s.\n", acc.DeviceID, stagingPath)
					}
				} else if reusePath != "" {
					fmt.Fprintf(stderr, "Retry of pending key update failed for device_id=%s; existing pending key preserved at %s.\n", acc.DeviceID, reusePath)
				}
				return nil, E.Cause(patchErr, "update WARP device key")
			}
			if isWARPZeroTrustResponse(patchResp) {
				acc.ZeroTrust = true
				candidate.ZeroTrust = true
				if acc.ZeroTrust != persistedZeroTrust {
					// Persist newly learned Zero Trust flag against the current active key before fallible final GET.
					if out, saveErr := writeWARPAccountFileAtomic(accountPath, &acc, false, existingInfo, deps); saveErr != nil {
						if !out.Published {
							reportRecoveryCopy(stderr, fmt.Sprintf("Failed to persist Zero Trust status for device_id=%s;", acc.DeviceID), out)
						}
						return nil, E.Cause(saveErr, "save account file")
					}
					_, existingInfo, _ = inspectWARPAccountPath(accountPath)
					persistedZeroTrust = acc.ZeroTrust
				}
			}
			// Check PATCH response key/tunnel_type (when present) before discarding the previous active key.
			if err := verifyWARPRemoteKey(&candidate, patchResp); err != nil {
				return nil, err
			}
			pendingPromotion = &candidate
		} else if params.DeviceName != "" {
			_, patchResp, patchErr := warpUpdateDevice(ctx, httpClient, apiBase, acc.DeviceID, acc.Token, warpDeviceUpdateRequest{
				Name: params.DeviceName,
			}, true)
			if patchErr != nil {
				return nil, E.Cause(patchErr, "update WARP device name")
			}
			if isWARPZeroTrustResponse(patchResp) {
				acc.ZeroTrust = true
				if acc.ZeroTrust != persistedZeroTrust {
					if out, saveErr := writeWARPAccountFileAtomic(accountPath, &acc, false, existingInfo, deps); saveErr != nil {
						if !out.Published {
							reportRecoveryCopy(stderr, fmt.Sprintf("Failed to persist Zero Trust status for device_id=%s;", acc.DeviceID), out)
						}
						return nil, E.Cause(saveErr, "save account file")
					}
					_, existingInfo, _ = inspectWARPAccountPath(accountPath)
					persistedZeroTrust = acc.ZeroTrust
				}
			}
		}

		// Step C: final GET for authoritative config and account info.
		// For --re-enroll, verify the final GET key/tunnel_type matches the candidate BEFORE overwriting
		// the active account file or deleting recovery files so the previous key is never lost.
		finalResp, err := warpGetDevice(ctx, httpClient, apiBase, acc.DeviceID, acc.Token)
		if err != nil {
			fmt.Fprintf(stderr, "Applied requested update(s) for device_id=%s, but failed to fetch refreshed configuration; re-run with --account-file to retrieve it.\n", acc.DeviceID)
			return nil, E.Cause(err, "fetch refreshed WARP device")
		}
		targetAcc := &acc
		if pendingPromotion != nil {
			targetAcc = pendingPromotion
		}
		if err := verifyWARPRemoteKey(targetAcc, finalResp); err != nil {
			return nil, err
		}
		if isWARPZeroTrustResponse(finalResp) {
			targetAcc.ZeroTrust = true
		}
		if pendingPromotion != nil {
			acc = *pendingPromotion
			if out, saveErr := writeWARPAccountFileAtomic(accountPath, &acc, false, existingInfo, deps); saveErr != nil {
				if !out.Published {
					reportRecoveryCopy(stderr, fmt.Sprintf("Updated WARP key on Cloudflare (device_id=%s), but failed to update account file;", acc.DeviceID), out)
				}
				return nil, E.Cause(saveErr, "save updated account file")
			}
			_, existingInfo, _ = inspectWARPAccountPath(accountPath)
			persistedZeroTrust = acc.ZeroTrust
			if stagingPath != "" {
				if changed, retained, rmErr := removeVerifiedWARPAccountFile(stagingPath, stagingInfo, acc.DeviceID, acc.Token, deps.RemoveFile); changed || rmErr != nil {
					if retained != "" {
						fmt.Fprintf(stderr, "Warning: recovery file %s changed concurrently (unrelated entry moved to %s).\n", stagingPath, retained)
					} else {
						fmt.Fprintf(stderr, "Warning: failed to remove staging recovery file %s.\n", stagingPath)
					}
				}
			}
			for _, cand := range recoveryCandidates {
				if changed, retained, rmErr := removeVerifiedWARPAccountFile(cand.Path, cand.Info, acc.DeviceID, cand.Account.Token, deps.RemoveFile); changed || rmErr != nil {
					if retained != "" {
						fmt.Fprintf(stderr, "Warning: recovery file %s changed concurrently (unrelated entry moved to %s).\n", cand.Path, retained)
					} else {
						fmt.Fprintf(stderr, "Warning: failed to remove resolved recovery file %s.\n", cand.Path)
					}
				}
			}
		} else if acc.ZeroTrust != persistedZeroTrust {
			if out, saveErr := writeWARPAccountFileAtomic(accountPath, &acc, false, existingInfo, deps); saveErr != nil {
				if !out.Published {
					reportRecoveryCopy(stderr, fmt.Sprintf("Failed to persist Zero Trust status for device_id=%s;", acc.DeviceID), out)
				}
				return nil, E.Cause(saveErr, "save account file")
			}
		}
		return &warpLifecycleResult{
			Account:  &acc,
			Response: finalResp,
			Reused:   true,
		}, nil
	}

	// Branch 3: Fresh registration (stateless or absent --account-file)
	if params.ReEnroll {
		return nil, E.New("--re-enroll requires an existing --account-file")
	}
	if !params.AcceptTOS {
		if err := promptWARPTOS(stdin, stderr); err != nil {
			return nil, err
		}
	}

	wgPrivKey, wgPubKey, wgKeyType, err := generateWARPClientKeyPair(warpTunnelTypeWireGuard)
	if err != nil {
		return nil, err
	}
	serialBytes := make([]byte, 8)
	if _, err := rand.Read(serialBytes); err != nil {
		return nil, E.New("generate device serial")
	}

	regPayload := warpRegistrationRequest{
		Key:       wgPubKey,
		InstallID: "",
		FcmToken:  "",
		Tos:       nowFn().Format("2006-01-02T15:04:05.000-07:00"),
		Model:     cmp.Or(params.Model, warpDefaultModel),
		Serial:    hex.EncodeToString(serialBytes),
		OsVersion: "",
		KeyType:   wgKeyType,
		TunType:   warpTunnelTypeWireGuard,
		Locale:    cmp.Or(params.Locale, warpDefaultLocale),
	}
	regResp, regErr, regDetailsErr := warpRegisterDevice(ctx, httpClient, apiBase, regPayload, jwt)
	if regErr != nil {
		return nil, E.Cause(regErr, "register WARP device")
	}
	if err := validateWARPDeviceID(regResp.ID); err != nil || validateWARPBearerToken(regResp.Token) != nil {
		return nil, E.New("register WARP device: response missing valid device id or token")
	}

	isZeroTrust := jwt != "" || isWARPZeroTrustResponse(regResp)
	persistedZeroTrust := isZeroTrust
	acc := &warpAccountFile{
		Version:    warpAccountFileVersion,
		DeviceID:   regResp.ID,
		Token:      regResp.Token,
		TunnelType: warpTunnelTypeWireGuard,
		PrivateKey: wgPrivKey,
		ZeroTrust:  isZeroTrust,
	}

	cleanupIfStateless := func() {
		if accountPath == "" {
			cleanupStatelessWARPDevice(httpClient, apiBase, acc.DeviceID, acc.Token, stderr)
		}
	}

	var savedInfo os.FileInfo
	if accountPath != "" {
		out, saveErr := writeWARPAccountFileAtomic(accountPath, acc, true, nil, deps)
		reportResidualTemp(stderr, out)
		if saveErr != nil {
			if out.Published {
				fmt.Fprintf(stderr, "WARP device registered (device_id=%s) and saved to account file, but directory sync failed.\n", acc.DeviceID)
				return nil, E.Cause(saveErr, "save registered account file")
			}
			if out.RecoveryPath != "" {
				reportRecoveryCopy(stderr, fmt.Sprintf("WARP device registered (device_id=%s), but failed to publish account file;", acc.DeviceID), out)
				return nil, E.Cause(saveErr, "save registered account file")
			}
			// No durable copy on disk: best-effort cleanup of the just-created device.
			cleanupStatelessWARPDevice(httpClient, apiBase, acc.DeviceID, acc.Token, stderr)
			return nil, E.Cause(saveErr, "save registered account file")
		}
		_, savedInfo, _ = inspectWARPAccountPath(accountPath)
	}

	if regDetailsErr != nil {
		// Identity was already checkpointed (or will be cleaned up if stateless); try GET to recover config or fail cleanly.
		if refreshed, getErr := warpGetDevice(ctx, httpClient, apiBase, acc.DeviceID, acc.Token); getErr == nil {
			regResp = refreshed
			if isWARPZeroTrustResponse(regResp) && !acc.ZeroTrust {
				acc.ZeroTrust = true
				if accountPath != "" {
					if _, saveErr := writeWARPAccountFileAtomic(accountPath, acc, false, savedInfo, deps); saveErr != nil {
						return nil, E.Cause(saveErr, "save registered account file")
					}
					_, savedInfo, _ = inspectWARPAccountPath(accountPath)
					persistedZeroTrust = acc.ZeroTrust
				}
			}
		} else {
			cleanupIfStateless()
			return nil, E.Cause(regDetailsErr, "register WARP device")
		}
	}

	if err := verifyWARPRemoteKey(acc, regResp); err != nil {
		cleanupIfStateless()
		return nil, err
	}

	if license != "" && acc.ZeroTrust {
		cleanupIfStateless()
		return nil, E.New("--license cannot be used with a Zero Trust account")
	}

	// Optional license binding right after registration checkpoint.
	if license != "" {
		if _, _, err := warpBindLicense(ctx, httpClient, apiBase, acc.DeviceID, acc.Token, license); err != nil {
			if accountPath != "" {
				fmt.Fprintf(stderr, "WARP device registered (device_id=%s), but WARP+ license binding failed.\n", acc.DeviceID)
			} else {
				cleanupIfStateless()
			}
			return nil, E.Cause(err, "bind WARP+ license")
		}
	}

	if targetTunnelType == warpTunnelTypeMASQUE {
		masquePriv, masquePub, masqueKeyType, err := generateWARPClientKeyPair(warpTunnelTypeMASQUE)
		if err != nil {
			cleanupIfStateless()
			return nil, err
		}
		candidate := *acc
		candidate.TunnelType = warpTunnelTypeMASQUE
		candidate.PrivateKey = masquePriv
		var freshPendingInfo os.FileInfo
		if accountPath != "" {
			pendingPath := warpPendingPath(accountPath)
			if stageOut, err := writeWARPAccountFileAtomic(pendingPath, &candidate, true, nil, deps); err != nil {
				if !stageOut.Published {
					reportRecoveryCopy(stderr, fmt.Sprintf("Failed to publish staged MASQUE key for device_id=%s;", acc.DeviceID), stageOut)
				}
				return nil, E.Cause(err, "stage pending MASQUE key")
			} else {
				reportResidualTemp(stderr, stageOut)
				stagedAcc, stagedInfo, loadErr := loadWARPAccountFile(pendingPath)
				if loadErr != nil || stagedInfo == nil || *stagedAcc != candidate {
					return nil, E.New("verify staged pending MASQUE key file before enrollment")
				}
				freshPendingInfo = stagedInfo
			}
		}
		status, enrollResp, err := warpUpdateDevice(ctx, httpClient, apiBase, acc.DeviceID, acc.Token, warpDeviceUpdateRequest{
			Key:     masquePub,
			KeyType: masqueKeyType,
			TunType: warpTunnelTypeMASQUE,
			Name:    params.DeviceName,
		}, false)
		if err != nil {
			if accountPath != "" {
				if isDefiniteHTTPRejection(status) {
					if changed, retained, rmErr := removeVerifiedWARPAccountFile(warpPendingPath(accountPath), freshPendingInfo, candidate.DeviceID, candidate.Token, deps.RemoveFile); changed || rmErr != nil {
						if retained != "" {
							fmt.Fprintf(stderr, "Warning: staged recovery file %s changed concurrently (unrelated entry moved to %s).\n", warpPendingPath(accountPath), retained)
						} else {
							fmt.Fprintf(stderr, "Warning: failed to remove rejected staged recovery file %s.\n", warpPendingPath(accountPath))
						}
					}
				} else {
					fmt.Fprintf(stderr, "WARP device registered (device_id=%s), MASQUE key enrollment outcome uncertain; pending key kept at %s.\n", acc.DeviceID, warpPendingPath(accountPath))
				}
				fmt.Fprintf(stderr, "WARP device registered (device_id=%s), but MASQUE key enrollment failed.\n", acc.DeviceID)
			} else {
				fmt.Fprintf(stderr, "WARP device registered (device_id=%s), but MASQUE key enrollment failed.\n", acc.DeviceID)
				cleanupIfStateless()
			}
			return nil, E.Cause(err, "enroll MASQUE key")
		}
		if err := verifyWARPRemoteKey(&candidate, enrollResp); err != nil {
			cleanupIfStateless()
			return nil, err
		}
		if isWARPZeroTrustResponse(enrollResp) {
			acc.ZeroTrust = true
			candidate.ZeroTrust = true
			if acc.ZeroTrust != persistedZeroTrust && accountPath != "" && license != "" {
				if out, saveErr := writeWARPAccountFileAtomic(accountPath, acc, false, savedInfo, deps); saveErr != nil {
					if !out.Published {
						reportRecoveryCopy(stderr, fmt.Sprintf("Failed to persist Zero Trust status for device_id=%s;", acc.DeviceID), out)
					}
					return nil, E.Cause(saveErr, "save registered account file")
				}
				_, savedInfo, _ = inspectWARPAccountPath(accountPath)
				persistedZeroTrust = acc.ZeroTrust
			}
		}
		finalResp := enrollResp
		if license != "" {
			refreshed, err := warpGetDevice(ctx, httpClient, apiBase, acc.DeviceID, acc.Token)
			if err != nil {
				if accountPath != "" {
					fmt.Fprintf(stderr, "WARP MASQUE device registered and licensed (device_id=%s), but failed to fetch refreshed configuration.\n", acc.DeviceID)
				} else {
					cleanupIfStateless()
				}
				return nil, E.Cause(err, "fetch refreshed WARP device")
			}
			if err := verifyWARPRemoteKey(&candidate, refreshed); err != nil {
				cleanupIfStateless()
				return nil, err
			}
			if isWARPZeroTrustResponse(refreshed) {
				candidate.ZeroTrust = true
			}
			finalResp = refreshed
		}
		*acc = candidate
		if accountPath != "" {
			if out, saveErr := writeWARPAccountFileAtomic(accountPath, acc, false, savedInfo, deps); saveErr != nil {
				if !out.Published {
					reportRecoveryCopy(stderr, fmt.Sprintf("Enrolled MASQUE key (device_id=%s), but failed to update account file;", acc.DeviceID), out)
				}
				return nil, E.Cause(saveErr, "save enrolled MASQUE account file")
			}
			if changed, retained, rmErr := removeVerifiedWARPAccountFile(warpPendingPath(accountPath), freshPendingInfo, acc.DeviceID, acc.Token, deps.RemoveFile); changed || rmErr != nil {
				if retained != "" {
					fmt.Fprintf(stderr, "Warning: recovery file %s changed concurrently (unrelated entry moved to %s).\n", warpPendingPath(accountPath), retained)
				} else {
					fmt.Fprintf(stderr, "Warning: failed to remove resolved recovery file %s.\n", warpPendingPath(accountPath))
				}
			}
		}
		res := &warpLifecycleResult{
			Account:  acc,
			Response: finalResp,
		}
		if accountPath == "" {
			res.statelessCleanup = cleanupIfStateless
		}
		return res, nil
	}

	// WireGuard fresh registration: optional rename PATCH, then GET if mutated or POST omitted selected config.
	if params.DeviceName != "" {
		_, patchResp, err := warpUpdateDevice(ctx, httpClient, apiBase, acc.DeviceID, acc.Token, warpDeviceUpdateRequest{
			Name: params.DeviceName,
		}, true)
		if err != nil {
			if accountPath != "" {
				fmt.Fprintf(stderr, "WARP device registered (device_id=%s), but setting device name failed.\n", acc.DeviceID)
			} else {
				cleanupIfStateless()
			}
			return nil, E.Cause(err, "update WARP device name")
		}
		if isWARPZeroTrustResponse(patchResp) {
			acc.ZeroTrust = true
			if acc.ZeroTrust != persistedZeroTrust && accountPath != "" {
				if out, saveErr := writeWARPAccountFileAtomic(accountPath, acc, false, savedInfo, deps); saveErr != nil {
					if !out.Published {
						reportRecoveryCopy(stderr, fmt.Sprintf("Failed to persist Zero Trust status for device_id=%s;", acc.DeviceID), out)
					}
					return nil, E.Cause(saveErr, "save registered account file")
				}
				_, savedInfo, _ = inspectWARPAccountPath(accountPath)
				persistedZeroTrust = acc.ZeroTrust
			}
		}
	}
	finalResp := regResp
	if license != "" || params.DeviceName != "" || !hasCompleteWARPConfig(regResp, params.IPv6) {
		refreshed, err := warpGetDevice(ctx, httpClient, apiBase, acc.DeviceID, acc.Token)
		if err != nil {
			if accountPath != "" {
				fmt.Fprintf(stderr, "WARP device registered (device_id=%s), but failed to fetch configuration.\n", acc.DeviceID)
			} else {
				cleanupIfStateless()
			}
			return nil, E.Cause(err, "fetch WARP device")
		}
		if isWARPZeroTrustResponse(refreshed) {
			acc.ZeroTrust = true
			if acc.ZeroTrust != persistedZeroTrust && accountPath != "" {
				if out, saveErr := writeWARPAccountFileAtomic(accountPath, acc, false, savedInfo, deps); saveErr != nil {
					if !out.Published {
						reportRecoveryCopy(stderr, fmt.Sprintf("Failed to persist Zero Trust status for device_id=%s;", acc.DeviceID), out)
					}
					return nil, E.Cause(saveErr, "save registered account file")
				}
				_, savedInfo, _ = inspectWARPAccountPath(accountPath)
				persistedZeroTrust = acc.ZeroTrust
			}
		}
		if err := verifyWARPRemoteKey(acc, refreshed); err != nil {
			cleanupIfStateless()
			return nil, err
		}
		finalResp = refreshed
	}
	if isWARPZeroTrustResponse(finalResp) {
		acc.ZeroTrust = true
	}
	if acc.ZeroTrust != persistedZeroTrust && accountPath != "" {
		if out, saveErr := writeWARPAccountFileAtomic(accountPath, acc, false, savedInfo, deps); saveErr != nil {
			if !out.Published {
				reportRecoveryCopy(stderr, fmt.Sprintf("Failed to persist Zero Trust status for device_id=%s;", acc.DeviceID), out)
			}
			return nil, E.Cause(saveErr, "save registered account file")
		}
	}
	res := &warpLifecycleResult{
		Account:  acc,
		Response: finalResp,
	}
	if accountPath == "" {
		res.statelessCleanup = cleanupIfStateless
	}
	return res, nil
}

func parseWARPEndpointAddr(raw string, wantIPv6 bool, defaultPort uint16) (netip.Addr, uint16, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return netip.Addr{}, 0, E.New("empty endpoint address")
	}
	var (
		addr netip.Addr
		port = defaultPort
	)
	if ap, err := netip.ParseAddrPort(trimmed); err == nil {
		addr = ap.Addr()
		if ap.Port() != 0 {
			port = ap.Port()
		}
	} else {
		candidate := trimmed
		if strings.HasPrefix(candidate, "[") || strings.HasSuffix(candidate, "]") {
			if !strings.HasPrefix(candidate, "[") || !strings.HasSuffix(candidate, "]") {
				return netip.Addr{}, 0, E.New("invalid IP endpoint")
			}
			candidate = candidate[1 : len(candidate)-1]
			if candidate == "" || !strings.Contains(candidate, ":") {
				return netip.Addr{}, 0, E.New("invalid IP endpoint")
			}
		}
		a, err := netip.ParseAddr(candidate)
		if err != nil {
			return netip.Addr{}, 0, E.New("invalid IP endpoint")
		}
		addr = a
	}
	if addr.Zone() != "" || addr.IsUnspecified() {
		return netip.Addr{}, 0, E.New("invalid IP endpoint")
	}
	if wantIPv6 {
		if !addr.Is6() || addr.Is4In6() {
			return netip.Addr{}, 0, E.New("expected IPv6 endpoint")
		}
	} else {
		if !addr.Is4() {
			return netip.Addr{}, 0, E.New("expected IPv4 endpoint")
		}
	}
	return addr, port, nil
}

func parseWARPEndpointHost(raw string, defaultPort uint16) (string, uint16, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return "", 0, E.New("empty endpoint host")
	}
	host := trimmed
	port := defaultPort
	if idx := strings.LastIndexByte(trimmed, ':'); idx != -1 {
		host = trimmed[:idx]
		portStr := trimmed[idx+1:]
		if portStr == "" {
			return "", 0, E.New("invalid endpoint host port")
		}
		parsedPort, err := strconv.Atoi(portStr)
		if err != nil || parsedPort < 0 || parsedPort > 65535 {
			return "", 0, E.New("invalid endpoint host port")
		}
		if parsedPort > 0 {
			port = uint16(parsedPort)
		}
	}
	if host == "" || strings.ContainsAny(host, ":[]") || !M.IsDomainName(host) {
		return "", 0, E.New("invalid endpoint hostname")
	}
	if _, err := netip.ParseAddr(host); err == nil {
		return "", 0, E.New("invalid endpoint hostname")
	}
	return host, port, nil
}

func parseWARPInterfaceAddresses(resp *warpAccountResponse) ([]netip.Prefix, error) {
	var addresses []netip.Prefix
	if v4Str := strings.TrimSpace(resp.Config.Interface.Addresses.V4); v4Str != "" {
		v4Addr, err := netip.ParseAddr(v4Str)
		if err != nil || !v4Addr.Is4() || v4Addr.IsUnspecified() || v4Addr.Zone() != "" {
			return nil, E.New("invalid IPv4 interface address in API response")
		}
		addresses = append(addresses, netip.PrefixFrom(v4Addr, 32))
	}
	if v6Str := strings.TrimSpace(resp.Config.Interface.Addresses.V6); v6Str != "" {
		v6Addr, err := netip.ParseAddr(v6Str)
		if err != nil || !v6Addr.Is6() || v6Addr.Is4In6() || v6Addr.IsUnspecified() || v6Addr.Zone() != "" {
			return nil, E.New("invalid IPv6 interface address in API response")
		}
		addresses = append(addresses, netip.PrefixFrom(v6Addr, 128))
	}
	if len(addresses) == 0 {
		return nil, E.New("API response missing interface IPv4/IPv6 addresses")
	}
	return addresses, nil
}

func validateWARPPublicKey(input string) error {
	if input == "" {
		return E.New("empty public key")
	}
	var der []byte
	if strings.HasPrefix(input, "-----BEGIN ") {
		block, rest := pem.Decode([]byte(input))
		if block == nil || len(bytes.TrimSpace(rest)) > 0 || block.Type != "PUBLIC KEY" {
			return E.New("invalid PEM public key")
		}
		der = block.Bytes
	} else {
		var err error
		der, err = base64.StdEncoding.DecodeString(input)
		if err != nil {
			return E.New("invalid base64 public key")
		}
	}
	if _, err := x509.ParsePKIXPublicKey(der); err != nil {
		return E.New("invalid PKIX public key")
	}
	return nil
}

func writeWARPEndpointJSON(ctx context.Context, stdout io.Writer, endpoint option.Endpoint) error {
	if ctx == nil {
		ctx = context.Background()
	}
	encoded, err := json.MarshalContext(ctx, &endpoint)
	if err != nil {
		return E.Cause(err, "marshal endpoint configuration")
	}
	var formatted bytes.Buffer
	if err := stdJSON.Indent(&formatted, encoded, "", "  "); err != nil {
		return E.Cause(err, "format endpoint configuration")
	}
	formatted.WriteByte('\n')
	_, err = stdout.Write(formatted.Bytes())
	return err
}
