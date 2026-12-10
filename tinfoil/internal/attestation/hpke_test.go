package attestation

import (
	"crypto/ecdh"
	"crypto/hpke"
	"encoding/binary"
	"encoding/hex"
	"testing"

	"github.com/stretchr/testify/require"
	"github.com/tinfoilsh/encrypted-http-body-protocol/identity"
	envelope "github.com/tinfoilsh/tinfoil-go/verify/document"
)

func TestHPKEPublicKeysOfDualIdentity(t *testing.T) {
	id, err := identity.NewIdentity()
	require.NoError(t, err)
	hybrid, legacy, err := HPKEPublicKeys(id)
	require.NoError(t, err)
	require.Equal(t, id.MarshalPublicKey(), hybrid[:])

	// The keys endpoint serves the legacy X25519 config first, then the
	// hybrid one, so that the legacy key is the one that old clients use.
	config, err := id.MarshalConfig()
	require.NoError(t, err)
	require.Equal(t, identity.KEMX25519, binary.BigEndian.Uint16(config[1:3]))
	require.Equal(t, legacy[:], config[3:3+X25519PublicKeySize])
	preferred, err := identity.UnmarshalPublicConfig(config)
	require.NoError(t, err)
	require.Equal(t, identity.KEMMLKEM768X25519, preferred.KEM().ID())
	require.Equal(t, hybrid[:], preferred.MarshalPublicKey())

	// A reloaded identity keeps both keys.
	exported, err := id.Export()
	require.NoError(t, err)
	reloaded, err := identity.Import(exported)
	require.NoError(t, err)
	reloadedHybrid, reloadedLegacy, err := HPKEPublicKeys(reloaded)
	require.NoError(t, err)
	require.Equal(t, hybrid, reloadedHybrid)
	require.Equal(t, legacy, reloadedLegacy)
}

func TestHPKEPublicKeysRejectsSingleKeyIdentity(t *testing.T) {
	for name, kem := range map[string]hpke.KEM{
		"x25519":          hpke.DHKEM(ecdh.X25519()),
		"mlkem768-x25519": hpke.MLKEM768X25519(),
	} {
		t.Run(name, func(t *testing.T) {
			id, err := identity.NewIdentityForKEM(kem)
			require.NoError(t, err)
			_, _, err = HPKEPublicKeys(id)
			require.Error(t, err)
		})
	}
}

// TestReleasedVerifierReadsX25519HPKEItem checks that a document with both
// HPKE items passes the envelope checks of the tinfoil-go release that this
// module pins, that its hpke item is the X25519 key in the X25519 format,
// which is the id and format that the released verifier's HPKEPublicKey and
// its EHBP client select, and that its hpke-pq item is the hybrid key.
func TestReleasedVerifierReadsX25519HPKEItem(t *testing.T) {
	id, err := identity.NewIdentity()
	require.NoError(t, err)
	hybrid, legacy, err := HPKEPublicKeys(id)
	require.NoError(t, err)
	body := Identity{HPKEKey: legacy, HPKEPQKey: hybrid}

	nonce := make([]byte, envelope.NonceSize)
	encoded, err := envelope.Build(envelope.BuildInput{Nonce: nonce, CryptoMaterial: body.CryptoMaterial()},
		func([64]byte) (string, []byte, error) {
			return envelope.SEVSNPReportV1Format, []byte("report"), nil
		})
	require.NoError(t, err)
	doc, err := envelope.Parse(encoded, nonce)
	require.NoError(t, err)

	item, ok := doc.CryptoMaterialItem(envelope.CryptoMaterialIDHPKE)
	require.True(t, ok, "document has no hpke item")
	require.Equal(t, envelope.KeyX25519HPKEV1Format, item.Format)
	require.Equal(t, hex.EncodeToString(legacy[:]), item.Data)

	pq, ok := doc.CryptoMaterialItem("hpke-pq")
	require.True(t, ok, "document has no hpke-pq item")
	require.Equal(t, "https://tinfoil.sh/key/mlkem768-x25519-hpke/v1", pq.Format)
	data, err := hex.DecodeString(pq.Data)
	require.NoError(t, err)
	require.Len(t, data, 1216)
	require.Equal(t, id.MarshalPublicKey(), data)
}
