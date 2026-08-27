package management

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"
	"github.com/google/uuid"
)

const (
	tunnelstoreIssuer    = "tunnelstore"
	tunnelstoreFEDIssuer = "fed-tunnelstore"
	tokenClockSkewLeeway = time.Minute
)

type managementTokenClaims struct {
	Tunnel tunnel `json:"tun"`
	Actor  actor  `json:"actor"`
	jwt.Claims
}

// VerifyTunnel compares the tun claim isn't empty
func (c *managementTokenClaims) verify() bool {
	return c.Tunnel.verify() && c.Actor.verify()
}

type tunnel struct {
	ID         string `json:"id"`
	AccountTag string `json:"account_tag"`
}

// verify compares the tun claim isn't empty
func (t *tunnel) verify() bool {
	return t.AccountTag != "" && t.ID != ""
}

type actor struct {
	ID      string `json:"id"`
	Support bool   `json:"support"`
}

// verify checks the ID claim isn't empty
func (t *actor) verify() bool {
	return t.ID != ""
}

// ParseUnverifiedToken parses a token without signature or expiry verification.
// It must only be used client-side by cloudflared tail to read the issuer and
// tunnel of a token this process itself obtained, never for authorization.
func ParseUnverifiedToken(token string) (*managementTokenClaims, error) {
	jws, err := jwt.ParseSigned(token, []jose.SignatureAlgorithm{jose.ES256})
	if err != nil {
		return nil, fmt.Errorf("malformed jwt: %v", err)
	}

	var claims managementTokenClaims
	err = jws.UnsafeClaimsWithoutVerification(&claims)
	if err != nil {
		return nil, fmt.Errorf("malformed jwt: %v", err)
	}
	if !claims.verify() {
		return nil, fmt.Errorf("invalid management token format provided")
	}
	return &claims, nil
}

// TokenValidator verifies management access tokens for one tunnel and account.
type TokenValidator struct {
	keys       jose.JSONWebKeySet
	tunnelID   string
	accountTag string
}

// NewTokenValidator creates a validator using trusted public keys and tunnel
// credentials to bind management access tokens to this tunnel.
func NewTokenValidator(keys jose.JSONWebKeySet, tunnelID uuid.UUID, accountTag string) (*TokenValidator, error) {
	if len(keys.Keys) == 0 {
		return nil, errors.New("management token verification key set is empty")
	}
	if accountTag == "" {
		return nil, errors.New("management token account tag is empty")
	}
	if tunnelID == uuid.Nil {
		return nil, errors.New("management token tunnel ID is empty")
	}
	return &TokenValidator{
		keys:       keys,
		tunnelID:   tunnelID.String(),
		accountTag: accountTag,
	}, nil
}

func (v *TokenValidator) ParseToken(token string) (*managementTokenClaims, error) {
	jws, err := jwt.ParseSigned(token, []jose.SignatureAlgorithm{jose.ES256})
	if err != nil {
		return nil, fmt.Errorf("malformed jwt: %v", err)
	}

	candidates := v.keys.Keys
	if len(jws.Headers) > 0 && jws.Headers[0].KeyID != "" {
		candidates = v.keys.Key(jws.Headers[0].KeyID)
	}

	var claims managementTokenClaims
	verified := false
	for _, key := range candidates {
		if !isUsableVerificationKey(key) {
			continue
		}
		if err := jws.Claims(key.Key, &claims); err == nil {
			verified = true
			break
		}
	}
	if !verified {
		return nil, errors.New("invalid management token signature")
	}

	if !claims.verify() {
		return nil, fmt.Errorf("invalid management token format provided")
	}
	if claims.Expiry == nil {
		return nil, errors.New("management token is missing an expiry")
	}
	if claims.IssuedAt == nil {
		return nil, errors.New("management token is missing an issued-at")
	}
	if err := claims.ValidateWithLeeway(jwt.Expected{Time: time.Now()}, tokenClockSkewLeeway); err != nil {
		return nil, fmt.Errorf("invalid management token: %w", err)
	}
	if claims.Issuer != tunnelstoreIssuer && claims.Issuer != tunnelstoreFEDIssuer {
		return nil, fmt.Errorf("invalid management token issuer: %s", claims.Issuer)
	}
	if !strings.EqualFold(claims.Tunnel.ID, v.tunnelID) {
		return nil, errors.New("management token is not valid for this tunnel")
	}
	if claims.Tunnel.AccountTag != v.accountTag {
		return nil, errors.New("management token is not valid for this account")
	}
	return &claims, nil
}

func isUsableVerificationKey(key jose.JSONWebKey) bool {
	publicKey, ok := key.Key.(*ecdsa.PublicKey)
	if !ok || publicKey == nil || publicKey.Curve != elliptic.P256() || publicKey.X == nil || publicKey.Y == nil || !publicKey.Curve.IsOnCurve(publicKey.X, publicKey.Y) {
		return false
	}
	return (key.Algorithm == "" || key.Algorithm == string(jose.ES256)) && (key.Use == "" || key.Use == "sig")
}

func (m *managementTokenClaims) IsFed() bool {
	return m.Issuer == tunnelstoreFEDIssuer
}
