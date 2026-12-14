package main

import (
	"crypto/ecdh"
	"crypto/hpke"
	"os"
	"path/filepath"
	"testing"

	"github.com/tinfoilsh/encrypted-http-body-protocol/identity"

	"tinfoil/internal/attestation"
)

func TestLoadOrCreateHPKEIdentityPersistsBothKeys(t *testing.T) {
	path := filepath.Join(t.TempDir(), "hpke_key.json")
	created, err := loadOrCreateHPKEIdentity(path)
	if err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if mode := info.Mode().Perm(); mode != 0o600 {
		t.Fatalf("key file mode = %o, want 600", mode)
	}
	hybrid, legacy, err := attestation.HPKEPublicKeys(created)
	if err != nil {
		t.Fatal(err)
	}

	loaded, err := loadOrCreateHPKEIdentity(path)
	if err != nil {
		t.Fatal(err)
	}
	loadedHybrid, loadedLegacy, err := attestation.HPKEPublicKeys(loaded)
	if err != nil {
		t.Fatal(err)
	}
	if loadedHybrid != hybrid || loadedLegacy != legacy {
		t.Fatal("reloaded identity has different keys")
	}
}

func TestX25519OnlyHPKEIdentityIsRejected(t *testing.T) {
	old, err := identity.NewIdentityForKEM(hpke.DHKEM(ecdh.X25519()))
	if err != nil {
		t.Fatal(err)
	}
	exported, err := old.Export()
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "hpke_key.json")
	if err := os.WriteFile(path, exported, 0o600); err != nil {
		t.Fatal(err)
	}
	loaded, err := loadOrCreateHPKEIdentity(path)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := attestation.HPKEPublicKeys(loaded); err == nil {
		t.Fatal("X25519-only identity accepted")
	}
	after, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if string(after) != string(exported) {
		t.Fatal("key file was replaced")
	}
}
