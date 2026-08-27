package management

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	stdjson "encoding/json"
	"errors"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"
	"github.com/google/uuid"
	"github.com/stretchr/testify/require"
)

const (
	accountTag = "cd391e9c0626a8f76cb1f670f6591b05"
	tunnelID   = "7b098149-51fe-4ee5-a687-3e374466efc7"
	actorID    = "45d2751e-6b59-45a9-814d-f630786bd0cd"
)

type invalidManagementTokenClaims struct {
	Invalid string `json:"invalid"`
}

func TestTokenValidatorParseToken(t *testing.T) {
	t.Parallel()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	foreignKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	validator := testTokenValidator(t, key)

	tests := []struct {
		name       string
		claims     any
		signingKey *ecdsa.PrivateKey
		err        error
	}{
		{
			name:   "valid",
			claims: validManagementClaims(),
		},
		{
			name:       "different signing key",
			claims:     validManagementClaims(),
			signingKey: foreignKey,
			err:        errors.New("invalid management token signature"),
		},
		{
			name: "expired",
			claims: managementClaimsWithTimes(
				time.Now().Add(-2*time.Hour),
				time.Now().Add(-time.Hour),
			),
			err: errors.New("invalid management token: go-jose/go-jose/jwt: validation failed, token is expired (exp)"),
		},
		{
			name: "missing expiry",
			claims: managementTokenClaims{
				Tunnel: validManagementClaims().Tunnel,
				Actor:  validManagementClaims().Actor,
				Claims: jwt.Claims{
					Issuer:   tunnelstoreIssuer,
					IssuedAt: jwt.NewNumericDate(time.Now().Add(-time.Minute)),
				},
			},
			err: errors.New("management token is missing an expiry"),
		},
		{
			name: "not valid yet",
			claims: managementTokenClaims{
				Tunnel: validManagementClaims().Tunnel,
				Actor:  validManagementClaims().Actor,
				Claims: jwt.Claims{
					Issuer:    tunnelstoreIssuer,
					IssuedAt:  jwt.NewNumericDate(time.Now()),
					Expiry:    jwt.NewNumericDate(time.Now().Add(2 * time.Hour)),
					NotBefore: jwt.NewNumericDate(time.Now().Add(time.Hour)),
				},
			},
			err: errors.New("invalid management token: go-jose/go-jose/jwt: validation failed, token not valid yet (nbf)"),
		},
		{
			name: "wrong issuer",
			claims: func() managementTokenClaims {
				claims := validManagementClaims()
				claims.Issuer = "other"
				return claims
			}(),
			err: errors.New("invalid management token issuer: other"),
		},
		{
			name: "wrong tunnel",
			claims: func() managementTokenClaims {
				claims := validManagementClaims()
				claims.Tunnel.ID = uuid.NewString()
				return claims
			}(),
			err: errors.New("management token is not valid for this tunnel"),
		},
		{
			name: "wrong account",
			claims: func() managementTokenClaims {
				claims := validManagementClaims()
				claims.Tunnel.AccountTag = "other"
				return claims
			}(),
			err: errors.New("management token is not valid for this account"),
		},
		{
			name:   "invalid claims",
			claims: invalidManagementTokenClaims{Invalid: "invalid"},
			err:    errors.New("invalid management token format provided"),
		},
		{
			name: "missing tunnel",
			claims: managementTokenClaims{
				Actor:  validManagementClaims().Actor,
				Claims: validClaims(),
			},
			err: errors.New("invalid management token format provided"),
		},
		{
			name: "missing tunnel ID",
			claims: managementTokenClaims{
				Tunnel: tunnel{AccountTag: accountTag},
				Actor:  validManagementClaims().Actor,
				Claims: validClaims(),
			},
			err: errors.New("invalid management token format provided"),
		},
		{
			name: "missing account tag",
			claims: managementTokenClaims{
				Tunnel: tunnel{ID: tunnelID},
				Actor:  validManagementClaims().Actor,
				Claims: validClaims(),
			},
			err: errors.New("invalid management token format provided"),
		},
		{
			name: "missing actor",
			claims: managementTokenClaims{
				Tunnel: validManagementClaims().Tunnel,
				Claims: validClaims(),
			},
			err: errors.New("invalid management token format provided"),
		},
		{
			name: "missing actor ID",
			claims: managementTokenClaims{
				Tunnel: validManagementClaims().Tunnel,
				Actor:  actor{},
				Claims: validClaims(),
			},
			err: errors.New("invalid management token format provided"),
		},
	}

	for _, test := range tests {
		test := test
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()
			signingKey := test.signingKey
			if signingKey == nil {
				signingKey = key
			}
			token := signToken(t, test.claims, signingKey)
			claims, err := validator.ParseToken(token)
			if test.err != nil {
				require.EqualError(t, err, test.err.Error())
				return
			}
			require.NoError(t, err)
			require.Equal(t, test.claims, *claims)
		})
	}
}

func TestNewTokenValidator(t *testing.T) {
	t.Parallel()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	keys := jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{Key: &key.PublicKey, KeyID: "1", Algorithm: string(jose.ES256)}}}

	_, err = NewTokenValidator(jose.JSONWebKeySet{}, uuid.MustParse(tunnelID), accountTag)
	require.EqualError(t, err, "management token verification key set is empty")
	_, err = NewTokenValidator(keys, uuid.MustParse(tunnelID), "")
	require.EqualError(t, err, "management token account tag is empty")
	_, err = NewTokenValidator(keys, uuid.Nil, accountTag)
	require.EqualError(t, err, "management token tunnel ID is empty")
}

func testTokenValidator(t *testing.T, key *ecdsa.PrivateKey) *TokenValidator {
	t.Helper()
	keys := jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{
		Key:       &key.PublicKey,
		KeyID:     "1",
		Algorithm: string(jose.ES256),
		Use:       "sig",
	}}}
	validator, err := NewTokenValidator(keys, uuid.MustParse(tunnelID), accountTag)
	require.NoError(t, err)
	return validator
}

func validManagementClaims() managementTokenClaims {
	return managementTokenClaims{
		Tunnel: tunnel{ID: tunnelID, AccountTag: accountTag},
		Actor:  actor{ID: actorID},
		Claims: validClaims(),
	}
}

func validClaims() jwt.Claims {
	return managementClaimsWithTimes(time.Now().Add(-time.Minute), time.Now().Add(time.Hour)).Claims
}

func managementClaimsWithTimes(issuedAt, expiry time.Time) managementTokenClaims {
	return managementTokenClaims{
		Tunnel: tunnel{ID: tunnelID, AccountTag: accountTag},
		Actor:  actor{ID: actorID},
		Claims: jwt.Claims{
			Issuer:   tunnelstoreIssuer,
			IssuedAt: jwt.NewNumericDate(issuedAt),
			Expiry:   jwt.NewNumericDate(expiry),
		},
	}
}

func signToken(t *testing.T, token any, key *ecdsa.PrivateKey) string {
	t.Helper()
	opts := (&jose.SignerOptions{}).WithType("JWT").WithHeader("kid", "1")
	signer, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.ES256, Key: key}, opts)
	require.NoError(t, err)
	payload, err := stdjson.Marshal(token)
	require.NoError(t, err)
	jws, err := signer.Sign(payload)
	require.NoError(t, err)
	tokenString, err := jws.CompactSerialize()
	require.NoError(t, err)
	return tokenString
}
