//go:build darwin && cgo

package httpclient

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	stdtls "crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/sagernet/sing-box/adapter"
	boxTLS "github.com/sagernet/sing-box/common/tls"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing-box/route"
	"github.com/sagernet/sing/common/json/badoption"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"github.com/sagernet/sing/service"
)

const appleHTTPTestTimeout = 5 * time.Second

const appleHTTPRecoveryLoops = 5

type appleHTTPTestDialer struct {
	dialer   net.Dialer
	listener net.ListenConfig
	hostMap  map[string]string
}

type appleHTTPObservedRequest struct {
	method     string
	body       string
	host       string
	values     []string
	protoMajor int
}

type appleHTTPTestServer struct {
	baseURL         string
	dialHost        string
	certificatePEM  string
	publicKeyHash   []byte
	certificateHash []byte
}

func TestAppleTransportRoundTripHTTPS(t *testing.T) {
	requests := make(chan appleHTTPObservedRequest, 1)
	server := startAppleHTTPTestServer(t, func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(r.Body)
		if err != nil {
			t.Error(err)
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		requests <- appleHTTPObservedRequest{
			method:     r.Method,
			body:       string(body),
			host:       r.Host,
			values:     append([]string(nil), r.Header.Values("X-Test")...),
			protoMajor: r.ProtoMajor,
		}
		w.Header().Set("X-Reply", "apple")
		w.WriteHeader(http.StatusCreated)
		_, _ = w.Write([]byte("response body"))
	})

	transport := newAppleHTTPTestTransport(t, server, option.HTTPClientOptions{
		Version: 2,
		OutboundTLSOptionsContainer: option.OutboundTLSOptionsContainer{
			TLS: appleHTTPServerTLSOptions(server),
		},
	})

	request, err := http.NewRequest(http.MethodPost, server.URL("/roundtrip"), bytes.NewReader([]byte("request body")))
	if err != nil {
		t.Fatal(err)
	}
	request.Header.Add("X-Test", "one")
	request.Header.Add("X-Test", "two")
	request.Host = "custom.example"

	response, err := transport.RoundTrip(request)
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()

	responseBody := readResponseBody(t, response)
	if response.StatusCode != http.StatusCreated {
		t.Fatalf("unexpected status code: %d", response.StatusCode)
	}
	if response.Status != "201 Created" {
		t.Fatalf("unexpected status: %q", response.Status)
	}
	if response.Header.Get("X-Reply") != "apple" {
		t.Fatalf("unexpected response header: %q", response.Header.Get("X-Reply"))
	}
	if responseBody != "response body" {
		t.Fatalf("unexpected response body: %q", responseBody)
	}
	if response.ContentLength != int64(len(responseBody)) {
		t.Fatalf("unexpected content length: %d", response.ContentLength)
	}

	observed := waitObservedRequest(t, requests)
	if observed.method != http.MethodPost {
		t.Fatalf("unexpected method: %q", observed.method)
	}
	if observed.body != "request body" {
		t.Fatalf("unexpected request body: %q", observed.body)
	}
	if observed.host != "custom.example" {
		t.Fatalf("unexpected host: %q", observed.host)
	}
	if observed.protoMajor != 2 {
		t.Fatalf("expected HTTP/2 request, got HTTP/%d", observed.protoMajor)
	}
	var normalizedValues []string
	for _, value := range observed.values {
		for part := range strings.SplitSeq(value, ",") {
			normalizedValues = append(normalizedValues, strings.TrimSpace(part))
		}
	}
	slices.Sort(normalizedValues)
	if !slices.Equal(normalizedValues, []string{"one", "two"}) {
		t.Fatalf("unexpected header values: %#v", observed.values)
	}
}

func TestAppleTransportCertificateServerNameDoesNotChangeSNI(t *testing.T) {
	serverSNI := make(chan string, 1)
	server := startAppleHTTPTestServerWithCertificateName(t, "certificate.example", func(w http.ResponseWriter, r *http.Request) {
		serverSNI <- r.TLS.ServerName
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok"))
	})
	transport := newAppleHTTPTestTransport(t, server, option.HTTPClientOptions{
		Version: 2,
		OutboundTLSOptionsContainer: option.OutboundTLSOptionsContainer{
			TLS: &option.OutboundTLSOptions{
				Enabled:               true,
				ServerName:            "localhost",
				CertificateServerName: "certificate.example",
				Certificate:           badoption.Listable[string]{server.certificatePEM},
			},
		},
	})

	assertAppleHTTPSucceeds(t, transport, server.URL("/certificate-server-name"))
	select {
	case actualSNI := <-serverSNI:
		if actualSNI != "localhost" {
			t.Fatalf("expected SNI localhost, got %q", actualSNI)
		}
	case <-time.After(appleHTTPTestTimeout):
		t.Fatal("timed out waiting for server SNI")
	}
}

func TestAppleTransportPinnedPublicKey(t *testing.T) {
	server := startAppleHTTPTestServer(t, func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("pinned"))
	})

	goodTransport := newAppleHTTPTestTransport(t, server, option.HTTPClientOptions{
		Version: 2,
		OutboundTLSOptionsContainer: option.OutboundTLSOptionsContainer{
			TLS: &option.OutboundTLSOptions{
				Enabled:                    true,
				ServerName:                 "localhost",
				Insecure:                   true,
				CertificatePublicKeySHA256: badoption.Listable[[]byte]{server.publicKeyHash},
			},
		},
	})

	response, err := goodTransport.RoundTrip(newAppleHTTPRequest(t, http.MethodGet, server.URL("/good"), nil))
	if err != nil {
		t.Fatalf("expected pinned request to succeed: %v", err)
	}
	response.Body.Close()

	badHash := append([]byte(nil), server.publicKeyHash...)
	badHash[0] ^= 0xff
	badTransport := newAppleHTTPTestTransport(t, server, option.HTTPClientOptions{
		Version: 2,
		OutboundTLSOptionsContainer: option.OutboundTLSOptionsContainer{
			TLS: &option.OutboundTLSOptions{
				Enabled:                    true,
				ServerName:                 "localhost",
				Insecure:                   true,
				CertificatePublicKeySHA256: badoption.Listable[[]byte]{badHash},
			},
		},
	})

	response, err = badTransport.RoundTrip(newAppleHTTPRequest(t, http.MethodGet, server.URL("/bad"), nil))
	if err == nil {
		response.Body.Close()
		t.Fatal("expected incorrect pinned public key to fail")
	}
}

func TestAppleTransportPinnedCertificate(t *testing.T) {
	server := startAppleHTTPTestServer(t, func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("pinned"))
	})

	goodTransport := newAppleHTTPTestTransport(t, server, option.HTTPClientOptions{
		Version: 2,
		OutboundTLSOptionsContainer: option.OutboundTLSOptionsContainer{
			TLS: &option.OutboundTLSOptions{
				Enabled:           true,
				ServerName:        "localhost",
				CertificateSHA256: badoption.Listable[[]byte]{server.certificateHash},
			},
		},
	})

	response, err := goodTransport.RoundTrip(newAppleHTTPRequest(t, http.MethodGet, server.URL("/good"), nil))
	if err != nil {
		t.Fatalf("expected pinned request to succeed: %v", err)
	}
	response.Body.Close()

	badHash := append([]byte(nil), server.certificateHash...)
	badHash[0] ^= 0xff
	badTransport := newAppleHTTPTestTransport(t, server, option.HTTPClientOptions{
		Version: 2,
		OutboundTLSOptionsContainer: option.OutboundTLSOptionsContainer{
			TLS: &option.OutboundTLSOptions{
				Enabled:           true,
				ServerName:        "localhost",
				CertificateSHA256: badoption.Listable[[]byte]{badHash},
			},
		},
	})

	response, err = badTransport.RoundTrip(newAppleHTTPRequest(t, http.MethodGet, server.URL("/bad"), nil))
	if err == nil {
		response.Body.Close()
		t.Fatal("expected incorrect pinned certificate to fail")
	}
}

func TestAppleTransportGuardrails(t *testing.T) {
	testCases := []struct {
		name          string
		options       option.HTTPClientOptions
		buildRequest  func(t *testing.T) *http.Request
		wantErrSubstr string
	}{
		{
			name: "websocket upgrade rejected",
			options: option.HTTPClientOptions{
				Version: 2,
			},
			buildRequest: func(t *testing.T) *http.Request {
				t.Helper()
				request := newAppleHTTPRequest(t, http.MethodGet, "https://localhost/socket", nil)
				request.Header.Set("Connection", "Upgrade")
				request.Header.Set("Upgrade", "websocket")
				return request
			},
			wantErrSubstr: "HTTP upgrade requests are unsupported in Apple HTTP engine",
		},
		{
			name: "unsupported scheme rejected",
			options: option.HTTPClientOptions{
				Version: 2,
			},
			buildRequest: func(t *testing.T) *http.Request {
				t.Helper()
				return newAppleHTTPRequest(t, http.MethodGet, "ftp://localhost/file", nil)
			},
			wantErrSubstr: "unsupported URL scheme: ftp",
		},
		{
			name: "server name mismatch rejected",
			options: option.HTTPClientOptions{
				Version: 2,
				OutboundTLSOptionsContainer: option.OutboundTLSOptionsContainer{
					TLS: &option.OutboundTLSOptions{
						Enabled:    true,
						ServerName: "example.com",
					},
				},
			},
			buildRequest: func(t *testing.T) *http.Request {
				t.Helper()
				return newAppleHTTPRequest(t, http.MethodGet, "https://localhost/path", nil)
			},
			wantErrSubstr: "tls.server_name is unsupported in Apple HTTP engine unless it matches request host",
		},
	}

	for _, testCase := range testCases {
		t.Run(testCase.name, func(t *testing.T) {
			transport := newAppleHTTPTestTransport(t, nil, testCase.options)
			response, err := transport.RoundTrip(testCase.buildRequest(t))
			if err == nil {
				response.Body.Close()
				t.Fatal("expected error")
			}
			if !strings.Contains(err.Error(), testCase.wantErrSubstr) {
				t.Fatalf("unexpected error: %v", err)
			}
		})
	}
}

func TestAppleTransportCancellationRecovery(t *testing.T) {
	server := startAppleHTTPTestServer(t, func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/block":
			select {
			case <-r.Context().Done():
				return
			case <-time.After(appleHTTPTestTimeout):
				http.Error(w, "request was not canceled", http.StatusGatewayTimeout)
			}
		default:
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("ok"))
		}
	})

	transport := newAppleHTTPTestTransport(t, server, option.HTTPClientOptions{
		Version: 2,
		OutboundTLSOptionsContainer: option.OutboundTLSOptionsContainer{
			TLS: appleHTTPServerTLSOptions(server),
		},
	})

	for index := range appleHTTPRecoveryLoops {
		ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
		request := newAppleHTTPRequestWithContext(t, ctx, http.MethodGet, server.URL("/block"), nil)
		response, err := transport.RoundTrip(request)
		cancel()
		if err == nil {
			response.Body.Close()
			t.Fatalf("iteration %d: expected cancellation error", index)
		}
		if !errors.Is(err, context.DeadlineExceeded) && !errors.Is(err, context.Canceled) {
			t.Fatalf("iteration %d: unexpected cancellation error: %v", index, err)
		}

		response, err = transport.RoundTrip(newAppleHTTPRequest(t, http.MethodGet, server.URL("/ok"), nil))
		if err != nil {
			t.Fatalf("iteration %d: follow-up request failed: %v", index, err)
		}
		if body := readResponseBody(t, response); body != "ok" {
			response.Body.Close()
			t.Fatalf("iteration %d: unexpected follow-up body: %q", index, body)
		}
		response.Body.Close()
	}
}

func TestAppleTransportLifecycle(t *testing.T) {
	server := startAppleHTTPTestServer(t, func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok"))
	})

	transport := newAppleHTTPTestTransport(t, server, option.HTTPClientOptions{
		Version: 2,
		OutboundTLSOptionsContainer: option.OutboundTLSOptionsContainer{
			TLS: appleHTTPServerTLSOptions(server),
		},
	})

	assertAppleHTTPSucceeds(t, transport, server.URL("/original"))

	transport.CloseIdleConnections()
	assertAppleHTTPSucceeds(t, transport, server.URL("/reset"))

	err := transport.Close()
	if err != nil {
		t.Fatal(err)
	}

	response, err := transport.RoundTrip(newAppleHTTPRequest(t, http.MethodGet, server.URL("/closed"), nil))
	if err == nil {
		response.Body.Close()
		t.Fatal("expected closed transport to fail")
	}
	if !errors.Is(err, net.ErrClosed) {
		t.Fatalf("unexpected closed transport error: %v", err)
	}
}

func startAppleHTTPTestServer(t *testing.T, handler http.HandlerFunc) *appleHTTPTestServer {
	return startAppleHTTPTestServerWithCertificateName(t, "localhost", handler)
}

func startAppleHTTPTestServerWithCertificateName(t *testing.T, certificateServerName string, handler http.HandlerFunc) *appleHTTPTestServer {
	t.Helper()

	serverCertificate, serverCertificatePEM := newAppleHTTPTestCertificate(t, certificateServerName)
	return startAppleHTTPTestServerWithCertificate(t, handler, serverCertificate, serverCertificatePEM)
}

func startAppleHTTPTestServerWithCertificate(t *testing.T, handler http.HandlerFunc, serverCertificate stdtls.Certificate, serverCertificatePEM string) *appleHTTPTestServer {
	t.Helper()
	server := httptest.NewUnstartedServer(handler)
	server.EnableHTTP2 = true
	server.TLS = &stdtls.Config{
		Certificates: []stdtls.Certificate{serverCertificate},
		MinVersion:   stdtls.VersionTLS12,
	}
	server.StartTLS()
	t.Cleanup(server.Close)

	parsedURL, err := url.Parse(server.URL)
	if err != nil {
		t.Fatal(err)
	}
	baseURL := *parsedURL
	baseURL.Host = net.JoinHostPort("localhost", parsedURL.Port())

	return &appleHTTPTestServer{
		baseURL:         baseURL.String(),
		dialHost:        parsedURL.Hostname(),
		certificatePEM:  serverCertificatePEM,
		publicKeyHash:   certificatePublicKeySHA256(t, serverCertificate.Certificate[0]),
		certificateHash: certificateSHA256(serverCertificate.Certificate[0]),
	}
}

func (s *appleHTTPTestServer) URL(path string) string {
	return s.baseURL + path
}

func newAppleHTTPTestTransport(t *testing.T, server *appleHTTPTestServer, options option.HTTPClientOptions) innerTransport {
	t.Helper()

	ctx := newAppleHTTPTestContext()
	dialer := &appleHTTPTestDialer{
		hostMap: make(map[string]string),
	}
	if server != nil {
		dialer.hostMap["localhost"] = server.dialHost
	}

	transport, err := newAppleTransport(ctx, log.NewNOPFactory().NewLogger("httpclient"), dialer, options)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = transport.Close()
	})
	return transport
}

func newAppleHTTPTestContext() context.Context {
	return service.ContextWith[adapter.ConnectionManager](
		context.Background(),
		route.NewConnectionManager(context.Background(), log.NewNOPFactory().NewLogger("connection")),
	)
}

func (d *appleHTTPTestDialer) DialContext(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, error) {
	host := destination.AddrString()
	if destination.IsDomain() {
		host = destination.Fqdn
		if mappedHost, loaded := d.hostMap[host]; loaded {
			host = mappedHost
		}
	}
	return d.dialer.DialContext(ctx, network, net.JoinHostPort(host, strconv.Itoa(int(destination.Port))))
}

func (d *appleHTTPTestDialer) ListenPacket(ctx context.Context, destination M.Socksaddr) (net.PacketConn, error) {
	host := destination.AddrString()
	if destination.IsDomain() {
		host = destination.Fqdn
		if mappedHost, loaded := d.hostMap[host]; loaded {
			host = mappedHost
		}
	}
	if host == "" {
		host = "127.0.0.1"
	}
	return d.listener.ListenPacket(ctx, N.NetworkUDP, net.JoinHostPort(host, strconv.Itoa(int(destination.Port))))
}

func newAppleHTTPTestCertificate(t *testing.T, serverName string) (stdtls.Certificate, string) {
	t.Helper()

	privateKeyPEM, certificatePEM, err := boxTLS.GenerateCertificate(nil, nil, time.Now, serverName, time.Now().Add(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	certificate, err := stdtls.X509KeyPair(certificatePEM, privateKeyPEM)
	if err != nil {
		t.Fatal(err)
	}
	return certificate, string(certificatePEM)
}

func certificateSHA256(certificateDER []byte) []byte {
	hashValue := sha256.Sum256(certificateDER)
	return append([]byte(nil), hashValue[:]...)
}

func certificatePublicKeySHA256(t *testing.T, certificateDER []byte) []byte {
	t.Helper()

	certificate, err := x509.ParseCertificate(certificateDER)
	if err != nil {
		t.Fatal(err)
	}
	publicKeyDER, err := x509.MarshalPKIXPublicKey(certificate.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	hashValue := sha256.Sum256(publicKeyDER)
	return append([]byte(nil), hashValue[:]...)
}

func appleHTTPServerTLSOptions(server *appleHTTPTestServer) *option.OutboundTLSOptions {
	return &option.OutboundTLSOptions{
		Enabled:     true,
		ServerName:  "localhost",
		Certificate: badoption.Listable[string]{server.certificatePEM},
	}
}

func newAppleHTTPRequest(t *testing.T, method string, rawURL string, body []byte) *http.Request {
	t.Helper()
	return newAppleHTTPRequestWithContext(t, context.Background(), method, rawURL, body)
}

func newAppleHTTPRequestWithContext(t *testing.T, ctx context.Context, method string, rawURL string, body []byte) *http.Request {
	t.Helper()
	request, err := http.NewRequestWithContext(ctx, method, rawURL, bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	return request
}

func waitObservedRequest(t *testing.T, requests <-chan appleHTTPObservedRequest) appleHTTPObservedRequest {
	t.Helper()

	select {
	case request := <-requests:
		return request
	case <-time.After(appleHTTPTestTimeout):
		t.Fatal("timed out waiting for observed request")
		return appleHTTPObservedRequest{}
	}
}

func readResponseBody(t *testing.T, response *http.Response) string {
	t.Helper()

	body, err := io.ReadAll(response.Body)
	if err != nil {
		t.Fatal(err)
	}
	return string(body)
}

func assertAppleHTTPSucceeds(t *testing.T, transport http.RoundTripper, rawURL string) {
	t.Helper()

	response, err := transport.RoundTrip(newAppleHTTPRequest(t, http.MethodGet, rawURL, nil))
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	if body := readResponseBody(t, response); body != "ok" {
		t.Fatalf("unexpected response body: %q", body)
	}
}

func TestAppleTransportCertificatePin(t *testing.T) {
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	caTemplate := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "pin test CA"},
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign,
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTemplate, caTemplate, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	ca, err := x509.ParseCertificate(caDER)
	if err != nil {
		t.Fatal(err)
	}
	for _, host := range []string{"localhost", "wrong-host"} {
		for _, expired := range []bool{false, true} {
			expiry := time.Now().Add(time.Hour)
			if expired {
				expiry = time.Now().Add(-time.Minute)
			}
			keyPEM, certPEM, err := boxTLS.GenerateCertificate(ca, caKey, time.Now, host, expiry)
			if err != nil {
				t.Fatal(err)
			}
			cert, err := stdtls.X509KeyPair(certPEM, keyPEM)
			if err != nil {
				t.Fatal(err)
			}
			cert.Certificate = append(cert.Certificate, caDER)
			server := startAppleHTTPTestServerWithCertificate(t, func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusOK) }, cert, string(certPEM))
			for _, pinKind := range []string{"leaf", "ca", "wrong"} {
				pin := certificateSHA256(cert.Certificate[0])
				if pinKind == "ca" {
					pin = certificateSHA256(caDER)
				}
				if pinKind == "wrong" {
					pin = bytes.Repeat([]byte{0xff}, 32)
				}
				for _, insecure := range []bool{false, true} {
					transport := newAppleHTTPTestTransport(t, server, option.HTTPClientOptions{
						Version: 2, OutboundTLSOptionsContainer: option.OutboundTLSOptionsContainer{TLS: &option.OutboundTLSOptions{
							Enabled: true, Insecure: insecure, CertificatePinSHA256: hex.EncodeToString(pin),
						}},
					})
					response, requestErr := transport.RoundTrip(newAppleHTTPRequest(t, http.MethodGet, server.URL("/"), nil))
					if response != nil {
						response.Body.Close()
					}
					wantOK := pinKind == "leaf" || (pinKind == "ca" && host == "localhost" && !expired)
					if (requestErr == nil) != wantOK {
						t.Fatalf("host=%s expired=%v pin=%s insecure=%v: %v", host, expired, pinKind, insecure, requestErr)
					}
				}
			}
			if host == "wrong-host" && !expired {
				transport := newAppleHTTPTestTransport(t, server, option.HTTPClientOptions{
					Version: 2, OutboundTLSOptionsContainer: option.OutboundTLSOptionsContainer{TLS: &option.OutboundTLSOptions{
						Enabled: true, CertificateServerName: host, CertificatePinSHA256: hex.EncodeToString(certificateSHA256(caDER)),
					}},
				})
				response, err := transport.RoundTrip(newAppleHTTPRequest(t, http.MethodGet, server.URL("/ca-name-override"), nil))
				if err != nil {
					t.Fatal(err)
				}
				response.Body.Close()
			}
			if host == "localhost" {
				transport := newAppleHTTPTestTransport(t, server, option.HTTPClientOptions{
					Version: 2, OutboundTLSOptionsContainer: option.OutboundTLSOptionsContainer{TLS: &option.OutboundTLSOptions{
						Enabled: true, CertificatePinSHA256: hex.EncodeToString(certificateSHA256(caDER)),
					}},
				})
				// The Go verifier must receive the request's custom verification time.
				transport.(*appleTransport).shared.timeFunc = func() time.Time {
					if expired {
						return time.Now().Add(-30 * time.Minute)
					}
					return time.Now().Add(2 * time.Hour)
				}
				response, requestErr := transport.RoundTrip(newAppleHTTPRequest(t, http.MethodGet, server.URL("/clock"), nil))
				if response != nil {
					response.Body.Close()
				}
				if (requestErr == nil) != expired {
					t.Fatalf("custom time expired=%v: %v", expired, requestErr)
				}
			}
		}
	}
	// Reject incompatible verification modes before opening a session.
	_, err = newAppleSessionConfig(context.Background(), option.HTTPClientOptions{
		OutboundTLSOptionsContainer: option.OutboundTLSOptionsContainer{TLS: &option.OutboundTLSOptions{
			CertificatePinSHA256: hex.EncodeToString(certificateSHA256(caDER)),
			Certificate:          []string{string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER}))},
		}},
	})
	if err == nil || !strings.Contains(err.Error(), "conflict") {
		t.Fatalf("expected pin conflict, got %v", err)
	}
}
