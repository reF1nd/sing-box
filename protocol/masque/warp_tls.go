package masque

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	stdTLS "crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"math/big"
	"strings"
	"sync"
	"time"

	E "github.com/sagernet/sing/common/exceptions"
)

const (
	DefaultWARPServerName   = "consumer-masque.cloudflareclient.com"
	ZeroTrustWARPServerName = "zt-masque.cloudflareclient.com"
	DefaultWARPAuthority    = "cloudflareaccess.com"

	warpCertBackdate    = 5 * time.Minute
	warpCertLifetime    = 24 * time.Hour
	warpCertRenewBefore = time.Hour
)

func ParseWARPPrivateKey(input string) (*ecdsa.PrivateKey, error) {
	trimmed := strings.TrimSpace(input)
	if trimmed == "" {
		return nil, E.New("empty WARP private key")
	}
	var (
		key *ecdsa.PrivateKey
		err error
	)
	if strings.HasPrefix(trimmed, "-----BEGIN ") {
		block, rest := pem.Decode([]byte(trimmed))
		if block == nil || len(bytes.TrimSpace(rest)) > 0 {
			return nil, E.New("invalid WARP private key PEM")
		}
		switch block.Type {
		case "EC PRIVATE KEY":
			key, err = x509.ParseECPrivateKey(block.Bytes)
		case "PRIVATE KEY":
			key, err = parsePKCS8ECDSAPrivateKey(block.Bytes)
		default:
			return nil, E.New("unsupported WARP private key PEM type: ", block.Type)
		}
		if err != nil {
			return nil, E.New("invalid WARP private key")
		}
	} else {
		der, decodeErr := base64.StdEncoding.DecodeString(trimmed)
		if decodeErr != nil {
			return nil, E.New("invalid WARP private key base64")
		}
		key, err = x509.ParseECPrivateKey(der)
		if err != nil {
			key, err = parsePKCS8ECDSAPrivateKey(der)
			if err != nil {
				return nil, E.New("invalid WARP private key DER")
			}
		}
	}
	if key.Curve != elliptic.P256() {
		return nil, E.New("WARP private key must use P-256 curve")
	}
	return key, nil
}

func parsePKCS8ECDSAPrivateKey(der []byte) (*ecdsa.PrivateKey, error) {
	parsed, err := x509.ParsePKCS8PrivateKey(der)
	if err != nil {
		return nil, err
	}
	ecKey, ok := parsed.(*ecdsa.PrivateKey)
	if !ok {
		return nil, E.New("WARP private key must be ECDSA")
	}
	return ecKey, nil
}

func ParseWARPPublicKeySHA256(input string) ([]byte, error) {
	trimmed := strings.TrimSpace(input)
	if trimmed == "" {
		return nil, E.New("empty WARP peer public key")
	}
	var der []byte
	if strings.HasPrefix(trimmed, "-----BEGIN ") {
		block, rest := pem.Decode([]byte(trimmed))
		if block == nil || len(bytes.TrimSpace(rest)) > 0 {
			return nil, E.New("invalid WARP peer public key PEM")
		}
		if block.Type != "PUBLIC KEY" {
			return nil, E.New("unsupported WARP peer public key PEM type: ", block.Type)
		}
		der = block.Bytes
	} else {
		var decodeErr error
		der, decodeErr = base64.StdEncoding.DecodeString(trimmed)
		if decodeErr != nil {
			return nil, E.New("invalid WARP peer public key base64")
		}
	}
	pubKey, err := x509.ParsePKIXPublicKey(der)
	if err != nil {
		return nil, E.Cause(err, "parse WARP peer public key")
	}
	canonicalDER, err := x509.MarshalPKIXPublicKey(pubKey)
	if err != nil {
		return nil, E.Cause(err, "marshal WARP peer public key")
	}
	sum := sha256.Sum256(canonicalDER)
	return sum[:], nil
}

type warpClientCertCache struct {
	privateKey *ecdsa.PrivateKey
	now        func() time.Time
	generate   func(privateKey *ecdsa.PrivateKey, now time.Time) (*stdTLS.Certificate, error)
	access     sync.Mutex
	cert       *stdTLS.Certificate
	notAfter   time.Time
}

func newWARPClientCertCache(privateKey *ecdsa.PrivateKey, timeFunc func() time.Time) *warpClientCertCache {
	if timeFunc == nil {
		timeFunc = time.Now
	}
	return &warpClientCertCache{
		privateKey: privateKey,
		now:        timeFunc,
		generate:   generateWARPSelfSignedCertificate,
	}
}

func (c *warpClientCertCache) GetCertificate() (*stdTLS.Certificate, error) {
	c.access.Lock()
	defer c.access.Unlock()

	now := c.now()
	if c.cert != nil && now.Add(warpCertRenewBefore).Before(c.notAfter) {
		return c.cert, nil
	}
	cert, err := c.generate(c.privateKey, now)
	if err != nil {
		if c.cert != nil && now.Before(c.notAfter) {
			return c.cert, nil
		}
		return nil, err
	}
	notAfter := now.Add(warpCertLifetime)
	if cert.Leaf != nil {
		notAfter = cert.Leaf.NotAfter
	}
	c.cert = cert
	c.notAfter = notAfter
	return cert, nil
}

func generateWARPSelfSignedCertificate(privateKey *ecdsa.PrivateKey, now time.Time) (*stdTLS.Certificate, error) {
	template := &x509.Certificate{
		SerialNumber: big.NewInt(0),
		NotBefore:    now.Add(-warpCertBackdate),
		NotAfter:     now.Add(warpCertLifetime),
	}
	der, err := x509.CreateCertificate(rand.Reader, template, &x509.Certificate{}, &privateKey.PublicKey, privateKey)
	if err != nil {
		return nil, E.Cause(err, "create WARP client certificate")
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, E.Cause(err, "parse WARP client certificate")
	}
	return &stdTLS.Certificate{
		Certificate: [][]byte{der},
		PrivateKey:  privateKey,
		Leaf:        leaf,
	}, nil
}
