package main

import (
	"encoding/binary"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/tinfoilsh/encrypted-http-body-protocol/client"
	"github.com/tinfoilsh/encrypted-http-body-protocol/identity"
	ehbpProtocol "github.com/tinfoilsh/encrypted-http-body-protocol/protocol"

	tinfoilattestation "tinfoil/internal/attestation"
	"tinfoil/internal/config"
	legacydoc "tinfoil/internal/legacy"
)

// TestShimServesAndDecryptsBothHPKEKeys checks that the keys endpoint serves
// the X25519 legacy config before the MLKEM768-X25519 one, and that the shim
// decrypts requests sealed to either key.
func TestShimServesAndDecryptsBothHPKEKeys(t *testing.T) {
	id, err := identity.NewIdentity()
	if err != nil {
		t.Fatal(err)
	}
	hybrid, legacy, err := tinfoilattestation.HPKEPublicKeys(id)
	if err != nil {
		t.Fatal(err)
	}
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(w, r.Body)
	}))
	defer upstream.Close()
	handler := NewShimServer(nil, nil, &legacydoc.Document{Format: legacydoc.DummyV2}, tinfoilattestation.Identity{HPKEKey: legacy, HPKEPQKey: hybrid}, 0, id, nil, staticCollateralSource{},
		&config.Config{}, &config.ExternalConfig{}, upstream.Listener.Addr().String(), nil)
	server := httptest.NewServer(handler)
	defer server.Close()

	resp, err := http.Get(server.URL + ehbpProtocol.KeysPath)
	if err != nil {
		t.Fatal(err)
	}
	configs, err := io.ReadAll(resp.Body)
	resp.Body.Close()
	if err != nil {
		t.Fatal(err)
	}
	if got := resp.Header.Get("Content-Type"); got != ehbpProtocol.KeysMediaType {
		t.Fatalf("keys content type = %q", got)
	}
	// key_id(1) kem(2) public_key(Npk) suites_len(2) kdf(2) aead(2)
	legacyLen := 1 + 2 + len(legacy) + 6
	if len(configs) != legacyLen+1+2+len(hybrid)+6 {
		t.Fatalf("keys body is %d bytes, want an X25519 and an MLKEM768-X25519 config", len(configs))
	}
	if kem := binary.BigEndian.Uint16(configs[1:3]); kem != identity.KEMX25519 || string(configs[3:3+len(legacy)]) != string(legacy[:]) {
		t.Fatalf("first config has KEM 0x%04x or another key, want the X25519 legacy key", kem)
	}
	second := configs[legacyLen:]
	if kem := binary.BigEndian.Uint16(second[1:3]); kem != identity.KEMMLKEM768X25519 || string(second[3:3+len(hybrid)]) != string(hybrid[:]) {
		t.Fatalf("second config has KEM 0x%04x or another key, want the attested hybrid key", kem)
	}

	for name, key := range map[string][]byte{"mlkem768-x25519": hybrid[:], "x25519": legacy[:]} {
		t.Run(name, func(t *testing.T) {
			serverIdentity, err := identity.FromPublicKeyBytes(key)
			if err != nil {
				t.Fatal(err)
			}
			transport, err := client.NewTransportWithIdentity(serverIdentity)
			if err != nil {
				t.Fatal(err)
			}
			resp, err := (&http.Client{Transport: transport}).Post(server.URL+"/echo", "text/plain", strings.NewReader("sealed"))
			if err != nil {
				t.Fatal(err)
			}
			defer resp.Body.Close()
			body, err := io.ReadAll(resp.Body)
			if err != nil {
				t.Fatal(err)
			}
			if resp.StatusCode != http.StatusOK || string(body) != "sealed" {
				t.Fatalf("response = %d %q, want 200 %q", resp.StatusCode, body, "sealed")
			}
		})
	}
}
