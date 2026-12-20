package main

import (
	"bytes"
	"reflect"
	"testing"

	shimconfig "tinfoil/internal/config"
	"tinfoil/internal/dcode"
)

func TestCertificateDomainsKeepHPKEWithoutLegacyAttestation(t *testing.T) {
	id := &NodeIdentity{Domain: "enclave.example.com"}
	copy(id.HPKEKey[:], bytes.Repeat([]byte{0xaa}, len(id.HPKEKey)))
	copy(id.HPKEPQKey[:], bytes.Repeat([]byte{0xbb}, len(id.HPKEPQKey)))
	for _, ownDomain := range []bool{false, true} {
		for _, wildcard := range []bool{false, true} {
			config := &shimconfig.Config{TLSMode: "cert-proxy", TLSChallengeMode: "dns", TLSOwnSANDomain: ownDomain, TLSWildcard: wildcard, PublishAttestation: true}
			domains, err := certificateDomains(id, config)
			if err != nil {
				t.Fatal(err)
			}
			suffix := "hpke.tinfoil.sh"
			if ownDomain {
				suffix = "hpke.example.com"
			}
			// The SANs carry the X25519 key, not the hybrid key.
			encoded, err := dcode.Encode(id.HPKEKey[:], suffix)
			if err != nil {
				t.Fatal(err)
			}
			want := []string{id.Domain}
			if wildcard {
				want = append(want, "*."+id.Domain)
			}
			want = append(want, encoded...)
			if !reflect.DeepEqual(domains, want) {
				t.Fatalf("certificate domains = %v, want %v", domains, want)
			}
			config.TLSMode, config.TLSChallengeMode = "acme", "http"
			domains, err = certificateDomains(id, config)
			if err != nil || !reflect.DeepEqual(domains, []string{id.Domain}) {
				t.Fatalf("HTTP-01 certificate domains = %v, %v", domains, err)
			}
		}
	}
}
