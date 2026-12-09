package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"fmt"
	"log"
	"os"

	"github.com/tinfoilsh/encrypted-http-body-protocol/identity"
	envelope "github.com/tinfoilsh/tinfoil-go/verify/document"

	"tinfoil/internal/attestation"
	"tinfoil/internal/boot"
	shimconfig "tinfoil/internal/config"
)

// NodeIdentity holds the cryptographic identity generated during boot.
type NodeIdentity struct {
	TLSKey *ecdsa.PrivateKey
	// HPKEKey is the MLKEM768-X25519 key that the attestation document
	// endorses.
	HPKEKey [attestation.MLKEM768X25519PublicKeySize]byte
	// LegacyHPKEKey is the X25519 key that the certificate's hpke SANs
	// carry for clients that predate the hybrid KEM.
	LegacyHPKEKey [attestation.X25519PublicKeySize]byte
	Domain        string
	WorkloadKeys  []envelope.CryptoMaterialItem
}

func generateIdentity(shimCfg *shimconfig.Config, externalConfig *shimconfig.ExternalConfig) (*NodeIdentity, error) {
	domain := ""
	if externalConfig.Env != nil {
		domain = externalConfig.Env["DOMAIN"]
	}
	if domain == "" && !shimCfg.DummyAttestation {
		return nil, fmt.Errorf("DOMAIN not set in external config (set dummy-attestation: true for local dev)")
	}
	if domain == "" {
		domain = "localhost"
	}

	serverIdentity, err := loadOrCreateHPKEIdentity(boot.HPKEKeyPath)
	if err != nil {
		return nil, fmt.Errorf("loading HPKE identity: %w", err)
	}

	hpkeKey, legacyHPKEKey, err := attestation.HPKEPublicKeys(serverIdentity)
	if err != nil {
		return nil, err
	}

	privateKey, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("generating TLS key: %w", err)
	}

	log.Printf("Identity generated: domain=%s", domain)
	return &NodeIdentity{
		TLSKey:        privateKey,
		HPKEKey:       hpkeKey,
		LegacyHPKEKey: legacyHPKEKey,
		Domain:        domain,
	}, nil
}

// loadOrCreateHPKEIdentity returns the HPKE identity at path, generating and
// persisting a new one with mode 0600 when the file does not yet exist.
// identity.FromFile would create a fresh key world-readable (0644).
//
// The key lives on the ramdisk, which does not survive a reboot: an existing
// file was written by this image earlier in the same boot. generateIdentity rejects an identity
// without both the MLKEM768-X25519 key and the X25519 legacy key, such as
// one that an older image wrote, instead of replacing it: the shim loads
// the same file, and boot and shim must serve the same keys.
func loadOrCreateHPKEIdentity(path string) (*identity.Identity, error) {
	if _, err := os.Stat(path); os.IsNotExist(err) {
		// An MLKEM768-X25519 key with an X25519 legacy key.
		i, err := identity.NewIdentity()
		if err != nil {
			return nil, fmt.Errorf("creating HPKE identity: %w", err)
		}
		b, err := i.Export()
		if err != nil {
			return nil, fmt.Errorf("exporting HPKE identity: %w", err)
		}
		if err := os.WriteFile(path, b, 0o600); err != nil {
			return nil, fmt.Errorf("writing HPKE identity: %w", err)
		}
		return i, nil
	}
	return identity.FromFile(path)
}
