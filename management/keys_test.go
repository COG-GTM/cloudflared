package management

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	stdjson "encoding/json"
	"encoding/pem"
	"os"
	"path/filepath"
	"testing"

	"github.com/go-jose/go-jose/v4"
	"github.com/stretchr/testify/require"
)

func TestLoadPublicKeys(t *testing.T) {
	t.Parallel()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	jwks := jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{
		Key:       &key.PublicKey,
		KeyID:     "1",
		Algorithm: string(jose.ES256),
		Use:       "sig",
	}}}
	jwksData, err := stdjson.Marshal(jwks)
	require.NoError(t, err)
	publicKeyData, err := x509.MarshalPKIXPublicKey(&key.PublicKey)
	require.NoError(t, err)
	pemData := pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: publicKeyData})

	tests := []struct {
		name string
		data []byte
	}{
		{name: "JWKS", data: jwksData},
		{name: "PEM", data: pemData},
	}
	for _, test := range tests {
		test := test
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()
			path := filepath.Join(t.TempDir(), "keys")
			require.NoError(t, os.WriteFile(path, test.data, 0600))
			keys, err := LoadPublicKeys(path)
			require.NoError(t, err)
			require.Len(t, keys.Keys, 1)
			require.True(t, isUsableVerificationKey(keys.Keys[0]))
		})
	}
}

func TestLoadPublicKeysRejectsInvalidKey(t *testing.T) {
	t.Parallel()
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	rsaData, err := x509.MarshalPKIXPublicKey(&rsaKey.PublicKey)
	require.NoError(t, err)
	privateData, err := x509.MarshalPKCS8PrivateKey(rsaKey)
	require.NoError(t, err)

	tests := [][]byte{
		pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: rsaData}),
		pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: privateData}),
	}
	for _, data := range tests {
		path := filepath.Join(t.TempDir(), "keys")
		require.NoError(t, os.WriteFile(path, data, 0600))
		_, err = LoadPublicKeys(path)
		require.Error(t, err)
	}
}
