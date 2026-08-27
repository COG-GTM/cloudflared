package management

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/x509"
	stdjson "encoding/json"
	"encoding/pem"
	"fmt"
	"os"

	"github.com/go-jose/go-jose/v4"
)

// LoadPublicKeys loads trusted ECDSA P-256 public keys from a JWKS or PEM file.
func LoadPublicKeys(path string) (jose.JSONWebKeySet, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return jose.JSONWebKeySet{}, fmt.Errorf("read management token public keys: %w", err)
	}

	var document struct {
		Keys stdjson.RawMessage `json:"keys"`
	}
	if err := stdjson.Unmarshal(data, &document); err == nil && document.Keys != nil {
		var keys jose.JSONWebKeySet
		if err := stdjson.Unmarshal(data, &keys); err != nil {
			return jose.JSONWebKeySet{}, fmt.Errorf("parse management token JWKS: %w", err)
		}
		if len(keys.Keys) == 0 {
			return jose.JSONWebKeySet{}, fmt.Errorf("management token key file contains no usable keys")
		}
		for _, key := range keys.Keys {
			if !isUsableVerificationKey(key) {
				return jose.JSONWebKeySet{}, fmt.Errorf("management token JWKS contains a non-ES256 P-256 public key")
			}
		}
		return keys, nil
	}

	keys, err := parsePEMPublicKeys(data)
	if err != nil {
		return jose.JSONWebKeySet{}, err
	}
	return keys, nil
}

func parsePEMPublicKeys(data []byte) (jose.JSONWebKeySet, error) {
	var keys []jose.JSONWebKey
	for len(bytes.TrimSpace(data)) > 0 {
		block, rest := pem.Decode(data)
		if block == nil {
			return jose.JSONWebKeySet{}, fmt.Errorf("management token key file contains invalid PEM data")
		}
		data = rest

		publicKey, err := x509.ParsePKIXPublicKey(block.Bytes)
		if err != nil {
			return jose.JSONWebKeySet{}, fmt.Errorf("parse management token PEM public key: %w", err)
		}
		ecdsaKey, ok := publicKey.(*ecdsa.PublicKey)
		if !ok || ecdsaKey.Curve != elliptic.P256() || !ecdsaKey.Curve.IsOnCurve(ecdsaKey.X, ecdsaKey.Y) {
			return jose.JSONWebKeySet{}, fmt.Errorf("management token PEM contains a non-EC P-256 public key")
		}
		keys = append(keys, jose.JSONWebKey{
			Key:       ecdsaKey,
			Algorithm: string(jose.ES256),
			Use:       "sig",
		})
	}
	if len(keys) == 0 {
		return jose.JSONWebKeySet{}, fmt.Errorf("management token key file contains no usable keys")
	}
	return jose.JSONWebKeySet{Keys: keys}, nil
}
