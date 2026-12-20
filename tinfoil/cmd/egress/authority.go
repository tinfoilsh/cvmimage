package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"os"
	"sync"
	"time"

	"tinfoil/internal/boot"
)

const (
	authorityName     = "Tinfoil CVM egress"
	authorityLifetime = 10 * 365 * 24 * time.Hour
	serialBits        = 128
	// measuredRoots are the roots in the measured image; upstream certificates are verified against them.
	measuredRoots = "/etc/ssl/certs/ca-certificates.crt"
	bundleMode    = 0o644
)

// authority signs the leaves for authenticated allowlist entries; its key never leaves this process.
type authority struct {
	key         *ecdsa.PrivateKey
	certificate *x509.Certificate
	leafKey     *ecdsa.PrivateKey
	leaves      sync.Map
}

func newAuthority(names []string) (*authority, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	leafKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	now := time.Now()
	template := &x509.Certificate{
		SerialNumber:                serial(),
		Subject:                     pkix.Name{CommonName: authorityName},
		NotBefore:                   now,
		NotAfter:                    now.Add(authorityLifetime),
		KeyUsage:                    x509.KeyUsageCertSign,
		BasicConstraintsValid:       true,
		IsCA:                        true,
		MaxPathLenZero:              true,
		PermittedDNSDomains:         names,
		PermittedDNSDomainsCritical: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		return nil, err
	}
	certificate, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, err
	}
	return &authority{key: key, certificate: certificate, leafKey: leafKey}, nil
}

func serial() *big.Int {
	value, _ := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), serialBits))
	return value
}

// writeBundle publishes the authority beside the measured roots, for containers that replace their trust store.
func (a *authority) writeBundle() error {
	roots, err := os.ReadFile(measuredRoots)
	if err != nil {
		return err
	}
	bundle := append(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: a.certificate.Raw}), roots...)
	if err := os.MkdirAll(boot.EgressCADir, 0o755); err != nil {
		return err
	}
	temporary, err := os.CreateTemp(boot.EgressCADir, ".bundle-*")
	if err != nil {
		return err
	}
	defer os.Remove(temporary.Name())
	if _, err := temporary.Write(bundle); err != nil {
		temporary.Close()
		return err
	}
	if err := temporary.Chmod(bundleMode); err != nil {
		temporary.Close()
		return err
	}
	if err := temporary.Close(); err != nil {
		return err
	}
	return os.Rename(temporary.Name(), boot.EgressCABundle)
}

func (a *authority) leaf(host string) (*tls.Certificate, error) {
	if cached, ok := a.leaves.Load(host); ok {
		return cached.(*tls.Certificate), nil
	}
	template := &x509.Certificate{
		SerialNumber: serial(),
		Subject:      pkix.Name{CommonName: host},
		DNSNames:     []string{host},
		NotBefore:    a.certificate.NotBefore,
		NotAfter:     a.certificate.NotAfter,
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, template, a.certificate, &a.leafKey.PublicKey, a.key)
	if err != nil {
		return nil, err
	}
	certificate := &tls.Certificate{Certificate: [][]byte{der, a.certificate.Raw}, PrivateKey: a.leafKey}
	a.leaves.Store(host, certificate)
	return certificate, nil
}
