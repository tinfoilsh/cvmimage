package main

import (
	"os"
	"path/filepath"
	"testing"
)

func TestVerifyFixedResolverAcceptsExactRegularFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "resolv.conf")
	if err := os.WriteFile(path, []byte(fixedResolver), 0644); err != nil {
		t.Fatal(err)
	}
	if err := verifyFixedResolver(path); err != nil {
		t.Fatalf("verifyFixedResolver() = %v", err)
	}
}

func TestVerifyFixedResolverFailsClosed(t *testing.T) {
	tests := []struct {
		name  string
		setup func(*testing.T, string)
	}{
		{
			name: "missing",
			setup: func(_ *testing.T, _ string) {
			},
		},
		{
			name: "symlink",
			setup: func(t *testing.T, path string) {
				t.Helper()
				target := filepath.Join(filepath.Dir(path), "target")
				if err := os.WriteFile(target, []byte(fixedResolver), 0644); err != nil {
					t.Fatal(err)
				}
				if err := os.Symlink(target, path); err != nil {
					t.Fatal(err)
				}
			},
		},
		{
			name: "directory",
			setup: func(t *testing.T, path string) {
				t.Helper()
				if err := os.Mkdir(path, 0755); err != nil {
					t.Fatal(err)
				}
			},
		},
		{
			name: "mismatch",
			setup: func(t *testing.T, path string) {
				t.Helper()
				contents := "nameserver 1.1.1.1\nnameserver 8.8.8.8\n"
				if err := os.WriteFile(path, []byte(contents), 0644); err != nil {
					t.Fatal(err)
				}
			},
		},
		{
			name: "extra bytes",
			setup: func(t *testing.T, path string) {
				t.Helper()
				if err := os.WriteFile(path, []byte(fixedResolver+"search example.com\n"), 0644); err != nil {
					t.Fatal(err)
				}
			},
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "resolv.conf")
			test.setup(t, path)
			if err := verifyFixedResolver(path); err == nil {
				t.Fatal("verifyFixedResolver() accepted invalid resolver")
			}
		})
	}
}

func TestMeasuredResolverAssetMatchesFixedContract(t *testing.T) {
	path := "../../../image/rootfs/etc/resolv.conf"
	if err := verifyFixedResolver(path); err != nil {
		t.Fatalf("measured resolver asset: %v", err)
	}
}
