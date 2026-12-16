package attestation

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	wire "github.com/tinfoilsh/tinfoil-go/collaterals"
	envelope "github.com/tinfoilsh/tinfoil-go/verify/document"
	"github.com/tinfoilsh/tinfoil-go/verify/document/collateral"

	"tinfoil/internal/configtest"
)

func TestBuildRuntimeVersions(t *testing.T) {
	for _, version := range []string{"v0.15.1-rc.13", "v0.15.1-rc.13+gpu", "v0.15.1-rc.13+mini"} {
		t.Run(version, func(t *testing.T) {
			manifest, err := json.Marshal(map[string]string{"version": version})
			require.NoError(t, err)
			sum := sha256.Sum256(manifest)
			digest := hex.EncodeToString(sum[:])
			data, err := json.Marshal(map[string]any{
				"repo": collateral.RuntimeRepo, "tag": version, "digest": digest,
				"manifest_base64": base64.StdEncoding.EncodeToString(manifest),
				"sigstore_bundle": map[string]any{},
			})
			require.NoError(t, err)
			nonce := make([]byte, envelope.NonceSize)
			encoded, err := envelope.Build(envelope.BuildInput{
				Nonce: nonce, CollateralFormat: collateral.FormatV3,
				Collateral: []collateral.Entry{{
					ID: collateral.RuntimeID, Role: collateral.RoleReferenceValues,
					Format: collateral.RuntimeV1Format, Data: data,
				}},
			}, func([64]byte) (string, []byte, error) {
				return envelope.SEVSNPReportV1Format, []byte("report"), nil
			})
			require.NoError(t, err)
			doc, err := envelope.Parse(encoded, nonce)
			require.NoError(t, err)
			runtime, err := doc.Runtime()
			require.NoError(t, err)
			require.Equal(t, version, runtime.Tag)
			require.Equal(t, digest, runtime.Digest)
			require.Equal(t, manifest, runtime.Manifest)
		})
	}
}

func TestBuildBindsANonceOrTheTime(t *testing.T) {
	quote := func([64]byte) (string, []byte, error) {
		return envelope.SEVSNPReportV1Format, []byte("report"), nil
	}
	keys := []envelope.CryptoMaterialItem{
		{ID: envelope.CryptoMaterialIDTLS, Format: envelope.KeySPKIFPSHA256V1Format, Data: strings.Repeat("0a", 32)},
		{ID: envelope.CryptoMaterialIDHPKE, Format: envelope.KeyX25519HPKEV1Format, Data: strings.Repeat("0b", 32)},
	}
	issuedAt := time.Date(2026, 12, 12, 1, 2, 3, 999, time.UTC)

	encoded, err := build(envelope.BuildInput{IssuedAt: issuedAt, CryptoMaterial: keys}, wire.Response{}, quote)
	require.NoError(t, err)
	doc, err := envelope.ParseTimestamped(encoded)
	require.NoError(t, err)
	bound, ok := doc.IssuedAt()
	require.True(t, ok)
	require.Equal(t, issuedAt.Truncate(time.Second), bound)
	require.Equal(t, keys, doc.CryptoMaterialItems(), "a timestamped document endorses the keys and nothing else")

	nonce := make([]byte, envelope.NonceSize)
	encoded, err = build(envelope.BuildInput{Nonce: nonce, CryptoMaterial: keys}, wire.Response{}, quote)
	require.NoError(t, err)
	_, err = envelope.Parse(encoded, nonce)
	require.NoError(t, err)
	_, err = envelope.ParseTimestamped(encoded)
	require.Error(t, err, "a document that answers a nonce binds no time")
}

func TestBuildInternalBindsTheNonceAndTheTime(t *testing.T) {
	quote := func([64]byte) (string, []byte, error) {
		return envelope.SEVSNPReportV1Format, []byte("report"), nil
	}
	keys := []envelope.CryptoMaterialItem{
		{ID: envelope.CryptoMaterialIDTLS, Format: envelope.KeySPKIFPSHA256V1Format, Data: strings.Repeat("0a", 32)},
		{ID: envelope.CryptoMaterialIDHPKE, Format: envelope.KeyX25519HPKEV1Format, Data: strings.Repeat("0b", 32)},
	}
	issuedAt := time.Date(2026, 12, 12, 1, 2, 3, 999, time.UTC)
	nonce := bytes.Repeat([]byte{0x5a}, envelope.NonceSize)

	encoded, err := build(envelope.BuildInput{Internal: true, Nonce: nonce, IssuedAt: issuedAt, CryptoMaterial: keys}, wire.Response{}, quote)
	require.NoError(t, err)
	doc, err := envelope.ParseInternal(encoded, nonce)
	require.NoError(t, err)
	bound, ok := doc.IssuedAt()
	require.True(t, ok)
	require.Equal(t, issuedAt.Truncate(time.Second), bound)
	require.Equal(t, keys, doc.CryptoMaterialItems())

	_, err = envelope.ParseInternal(encoded, bytes.Repeat([]byte{0xa5}, envelope.NonceSize))
	require.Error(t, err, "an internal document answers only its own nonce")
	_, err = envelope.Parse(encoded, nonce)
	require.Error(t, err, "an internal document is not a nonce-bound document")
	_, err = envelope.ParseTimestamped(encoded)
	require.Error(t, err, "an internal document is not a timestamped document")
}

func TestConfigAttachmentFollowsMeasuredDisclosurePolicy(t *testing.T) {
	for _, include := range []string{"", "false", "true"} {
		for _, local := range []bool{false, true} {
			t.Run(fmt.Sprintf("include=%s/local=%t", include, local), func(t *testing.T) {
				config := []byte(`{"cvm-version":"` + configtest.CVMVersion + `"}`)
				if include != "" {
					config = []byte(`{"cvm-version":"` + configtest.CVMVersion + `","security":{"include-config-in-attestation":` + include + `}}`)
				}
				path := filepath.Join(t.TempDir(), "config.json")
				require.NoError(t, os.WriteFile(path, config, 0600))
				entries := []collateral.Entry{{ID: collateral.RuntimeID, Role: collateral.RoleReferenceValues, Format: collateral.RuntimeV1Format, Data: json.RawMessage(`{}`)}}
				if !local {
					data, err := json.Marshal(map[string]any{"endorsement_ref": "sha256:" + strings.Repeat("b", 64), "sigstore_bundle": map[string]string{"mediaType": "fixture"}, "issuer_certificate_der": []byte("issuer"), "config_base64": []byte("unsolicited config")})
					require.NoError(t, err)
					entries = append(entries, collateral.Entry{ID: collateral.ConfigID, Role: collateral.RoleReferenceValues, Format: collateral.ConfigEndorsementV2Format, Data: data})
				}
				original := slices.Clone(entries)
				attached, err := withConfigAttachment(entries, path)
				require.NoError(t, err)
				require.Equal(t, original, entries, "attachment must not mutate cached collateral")
				require.Equal(t, entries[0], attached[0], "runtime evidence must be preserved")
				if local && include != "true" {
					require.Len(t, attached, 1)
					return
				}
				set, err := collateral.Decode(attached[1:])
				require.NoError(t, err)
				if include == "true" {
					require.Equal(t, config, set.Config.Config)
				} else {
					require.Empty(t, set.Config.Config)
				}
				if !local {
					require.Equal(t, "sha256:"+strings.Repeat("b", 64), set.Config.Reference)
					require.Equal(t, []byte("issuer"), set.Config.Issuer)
					require.JSONEq(t, `{"mediaType":"fixture"}`, string(set.Config.Bundle))
				}
			})
		}
	}
}

func TestConfigAttachmentCarriesJSONConfigBytes(t *testing.T) {
	entries := []collateral.Entry{{ID: collateral.RuntimeID, Role: collateral.RoleReferenceValues, Format: collateral.RuntimeV1Format, Data: json.RawMessage(`{}`)}}
	path := filepath.Join(t.TempDir(), "config.json")

	disclosed := configtest.JSON(t, configtest.Workload)
	require.NoError(t, os.WriteFile(path, disclosed, 0600))
	attached, err := withConfigAttachment(entries, path)
	require.NoError(t, err)
	set, err := collateral.Decode(attached[1:])
	require.NoError(t, err)
	require.Equal(t, disclosed, set.Config.Config)

	require.NoError(t, os.WriteFile(path, []byte(configtest.Workload), 0600))
	_, err = withConfigAttachment(entries, path)
	require.Error(t, err, "YAML config accepted")
}

func TestConfigAttachmentPreservesPreflightAndLegacyCollateral(t *testing.T) {
	missingPath := filepath.Join(t.TempDir(), "missing.yml")
	entries, err := withConfigAttachment(nil, missingPath)
	require.NoError(t, err)
	require.Empty(t, entries)
	for _, format := range []string{collateral.ConfigV1Format, collateral.ConfigEndorsementV1Format} {
		legacy := []collateral.Entry{{ID: collateral.ConfigID, Role: collateral.RoleReferenceValues, Format: format, Data: json.RawMessage(`{"config_base64":"Y29uZmln"}`)}}
		entries, err := withConfigAttachment(legacy, missingPath)
		require.NoError(t, err)
		require.Equal(t, legacy, entries)
	}
}
