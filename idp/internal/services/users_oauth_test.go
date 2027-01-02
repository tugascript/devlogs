// Copyright (c) 2026 Afonso Barracha
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

package services

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"io"
	"log/slog"
	"strings"
	"testing"
	"time"

	"github.com/go-playground/validator/v10"
	"github.com/golang-jwt/jwt/v5"

	"github.com/tugascript/devlogs/idp/internal/exceptions"
	"github.com/tugascript/devlogs/idp/internal/providers/cache"
	"github.com/tugascript/devlogs/idp/internal/providers/tokens"
	"github.com/tugascript/devlogs/idp/internal/utils"
)

type serviceTestKV struct {
	values map[string][]byte
}

func (s *serviceTestKV) GetWithContext(_ context.Context, key string) ([]byte, error) {
	return s.values[key], nil
}

func (s *serviceTestKV) SetWithContext(_ context.Context, key string, val []byte, _ time.Duration) error {
	s.values[key] = val
	return nil
}

func (s *serviceTestKV) DeleteWithContext(_ context.Context, key string) error {
	delete(s.values, key)
	return nil
}

func TestUserOAuthURLSkipsDBForLongCIMDClientID(t *testing.T) {
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	kv := &serviceTestKV{values: map[string][]byte{}}
	c := cache.NewCacheWithKV(logger, kv, 60, 30)
	clientID := "https://client.example/oauth/client.json"
	if err := c.SetCIMDMetadata(context.Background(), clientID, CIMDClientMetadata{
		ClientID:                clientID,
		ClientName:              "Cached CIMD",
		RedirectURIs:            []string{"https://client.example/cb"},
		GrantTypes:              []string{"authorization_code"},
		ResponseTypes:           []string{"code"},
		TokenEndpointAuthMethod: "none",
	}, time.Minute); err != nil {
		t.Fatal(err)
	}

	// nil database guarantees any DB lookup would panic.
	svc := NewServices(logger, nil, c, nil, nil, nil, nil, validator.New(), 0, 0, 0, 0, 0, 0, 0, "", 0)
	_, err := svc.resolveUserOAuthAuthClient(context.Background(), logger, UserOAuthURLOptions{
		RequestID:   "req-1",
		AccountID:   1,
		ClientID:    clientID,
		RedirectURI: "https://client.example/cb",
	}, "google")
	if err != nil {
		t.Fatalf("expected long CIMD client to resolve from cache without DB access, got %+v", err)
	}
}

func TestOAuthLoginUserRejectsReplayedJTIAndInvalidPKCE(t *testing.T) {
	ctx := context.Background()
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	kv := &serviceTestKV{values: map[string][]byte{}}
	c := cache.NewCacheWithKV(logger, kv, 60, 30)
	clientID := "https://client.example/oauth/client.json"
	backendDomain := "id.example.com"
	tokenURL := "https://acme." + backendDomain + "/v1/auth/oauth2/token"

	esPriv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	jwksJSON, err := json.Marshal(map[string]any{
		"keys": []any{
			utils.ES256JWK{
				Kty:    "EC",
				Crv:    "P-256",
				X:      base64.RawURLEncoding.EncodeToString(esPriv.X.FillBytes(make([]byte, 32))),
				Y:      base64.RawURLEncoding.EncodeToString(esPriv.Y.FillBytes(make([]byte, 32))),
				Use:    "sig",
				Alg:    "ES256",
				Kid:    "es-1",
				KeyOps: []string{"verify"},
			},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := c.SetCIMDMetadata(ctx, clientID, CIMDClientMetadata{
		ClientID:                clientID,
		ClientName:              "Confidential CIMD",
		RedirectURIs:            []string{"https://client.example/cb"},
		GrantTypes:              []string{"authorization_code"},
		ResponseTypes:           []string{"code"},
		TokenEndpointAuthMethod: "private_key_jwt",
		JWKS:                    jwksJSON,
	}, time.Minute); err != nil {
		t.Fatal(err)
	}

	now := time.Now()
	makeAssertion := func(jti string) string {
		tok := jwt.NewWithClaims(jwt.SigningMethodES256, jwt.RegisteredClaims{
			ID:        jti,
			Issuer:    clientID,
			Subject:   clientID,
			Audience:  jwt.ClaimStrings{tokenURL},
			IssuedAt:  jwt.NewNumericDate(now),
			ExpiresAt: jwt.NewNumericDate(now.Add(2 * time.Minute)),
		})
		tok.Header["kid"] = "es-1"
		signed, err := tok.SignedString(esPriv)
		if err != nil {
			t.Fatal(err)
		}
		return signed
	}

	svc := NewServices(logger, nil, c, nil, nil, nil, nil, validator.New(), 0, 0, 0, 0, 0, 0, 0, "", 0)

	// Valid verifier challenge stored with code.
	goodVerifier := strings.Repeat("a", 43)
	sum := sha256.Sum256([]byte(goodVerifier))
	challenge := base64.RawURLEncoding.EncodeToString(sum[:])

	code, err := c.GenerateOAuthCode(ctx, cache.GenerateOAuthCodeOptions{
		RequestID:       "req-1",
		Email:           "user@example.com",
		Provider:        AuthProviderGoogle,
		Challenge:       challenge,
		AccountID:       1,
		AccountUsername: "acme",
		AppClientID:     clientID,
		RedirectURI:     "https://client.example/cb",
		IsCIMD:          true,
	})
	if err != nil {
		t.Fatal(err)
	}

	// First use with jti-1 passes client auth and fails on wrong PKCE verifier -> invalid_grant.
	assertion1 := makeAssertion("jti-1")
	_, svcErr := svc.OAuthLoginUser(ctx, OAuthLoginUserOptions{
		RequestID:           "req-1",
		Code:                code,
		ChallengeVerifier:   strings.Repeat("b", 43),
		AccountID:           1,
		AccountUsername:     "acme",
		AppClientID:         clientID,
		RedirectURI:         "https://client.example/cb",
		ClientAssertionType: clientAssertionTypeJWTBearer,
		ClientAssertion:     assertion1,
		BackendDomain:       backendDomain,
	})
	if svcErr == nil || svcErr.Code != exceptions.OAuthErrorInvalidGrant {
		t.Fatalf("expected invalid_grant for wrong PKCE verifier, got %+v", svcErr)
	}

	// Replaying jti-1 is rejected before consuming any code -> invalid_client.
	_, svcErr = svc.OAuthLoginUser(ctx, OAuthLoginUserOptions{
		RequestID:           "req-2",
		Code:                "other-code",
		ChallengeVerifier:   goodVerifier,
		AccountID:           1,
		AccountUsername:     "acme",
		AppClientID:         clientID,
		RedirectURI:         "https://client.example/cb",
		ClientAssertionType: clientAssertionTypeJWTBearer,
		ClientAssertion:     assertion1,
		BackendDomain:       backendDomain,
	})
	if svcErr == nil || svcErr.Code != exceptions.OAuthErrorInvalidClient {
		t.Fatalf("expected invalid_client for replayed jti, got %+v", svcErr)
	}
}

func TestOAuthRefreshUserCIMDAuthAndGrantValidation(t *testing.T) {
	ctx := context.Background()
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	kv := &serviceTestKV{values: map[string][]byte{}}
	c := cache.NewCacheWithKV(logger, kv, 60, 30)
	backendDomain := "id.example.com"
	jwtSvc := tokens.NewTokens(logger, backendDomain, 900, 900, 900, 3600, 900, 900, 300, 300)
	svc := NewServices(logger, nil, c, nil, jwtSvc, nil, nil, validator.New(), 0, 0, 0, 0, 0, 0, 0, "", 0)

	t.Run("non-CIMD client without app claims rejected", func(t *testing.T) {
		_, svcErr := svc.OAuthRefreshUser(ctx, OAuthRefreshUserOptions{
			RequestID:       "req-1",
			AccountID:       1,
			AccountUsername: "acme",
			AppClientID:     "registered-client-id",
			Token:           "not-a-valid-jwt",
			BackendDomain:   backendDomain,
		})
		if svcErr == nil || svcErr.Code != exceptions.CodeUnauthorized {
			t.Fatalf("expected unauthorized, got %+v", svcErr)
		}
	})

	t.Run("CIMD client without refresh_token grant rejected", func(t *testing.T) {
		clientID := "https://no-refresh.example/oauth/client.json"
		if err := c.SetCIMDMetadata(ctx, clientID, CIMDClientMetadata{
			ClientID:                clientID,
			ClientName:              "Auth Code Only",
			RedirectURIs:            []string{"https://no-refresh.example/cb"},
			GrantTypes:              []string{"authorization_code"},
			TokenEndpointAuthMethod: "none",
		}, time.Minute); err != nil {
			t.Fatal(err)
		}
		_, svcErr := svc.OAuthRefreshUser(ctx, OAuthRefreshUserOptions{
			RequestID:       "req-2",
			AccountID:       1,
			AccountUsername: "acme",
			AppClientID:     clientID,
			Token:           "not-a-valid-jwt",
			BackendDomain:   backendDomain,
		})
		if svcErr == nil || svcErr.Code != exceptions.CodeForbidden {
			t.Fatalf("expected forbidden, got %+v", svcErr)
		}
	})

	t.Run("CIMD none client passes client auth and rejects invalid refresh token with invalid_grant", func(t *testing.T) {
		clientID := "https://none-refresh.example/oauth/client.json"
		if err := c.SetCIMDMetadata(ctx, clientID, CIMDClientMetadata{
			ClientID:                clientID,
			ClientName:              "Public Refresh",
			RedirectURIs:            []string{"https://none-refresh.example/cb"},
			GrantTypes:              []string{"authorization_code", "refresh_token"},
			TokenEndpointAuthMethod: "none",
		}, time.Minute); err != nil {
			t.Fatal(err)
		}
		_, svcErr := svc.OAuthRefreshUser(ctx, OAuthRefreshUserOptions{
			RequestID:       "req-3",
			AccountID:       1,
			AccountUsername: "acme",
			AppClientID:     clientID,
			Token:           "not-a-valid-jwt",
			BackendDomain:   backendDomain,
		})
		if svcErr == nil || svcErr.Code != exceptions.OAuthErrorInvalidGrant {
			t.Fatalf("expected invalid_grant, got %+v", svcErr)
		}
	})

	t.Run("CIMD private_key_jwt client authenticates, consumes jti, and rejects replay", func(t *testing.T) {
		clientID := "https://jwt-refresh.example/oauth/client.json"
		tokenURL := "https://acme." + backendDomain + "/v1/auth/oauth2/token"
		esPriv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		jwksJSON, err := json.Marshal(map[string]any{
			"keys": []any{
				utils.ES256JWK{
					Kty:    "EC",
					Crv:    "P-256",
					X:      base64.RawURLEncoding.EncodeToString(esPriv.X.FillBytes(make([]byte, 32))),
					Y:      base64.RawURLEncoding.EncodeToString(esPriv.Y.FillBytes(make([]byte, 32))),
					Use:    "sig",
					Alg:    "ES256",
					Kid:    "es-refresh-1",
					KeyOps: []string{"verify"},
				},
			},
		})
		if err != nil {
			t.Fatal(err)
		}
		if err := c.SetCIMDMetadata(ctx, clientID, CIMDClientMetadata{
			ClientID:                clientID,
			ClientName:              "Confidential Refresh",
			RedirectURIs:            []string{"https://jwt-refresh.example/cb"},
			GrantTypes:              []string{"authorization_code", "refresh_token"},
			TokenEndpointAuthMethod: "private_key_jwt",
			JWKS:                    jwksJSON,
		}, time.Minute); err != nil {
			t.Fatal(err)
		}

		now := time.Now()
		tok := jwt.NewWithClaims(jwt.SigningMethodES256, jwt.RegisteredClaims{
			ID:        "jti-refresh-1",
			Issuer:    clientID,
			Subject:   clientID,
			Audience:  jwt.ClaimStrings{tokenURL},
			IssuedAt:  jwt.NewNumericDate(now),
			ExpiresAt: jwt.NewNumericDate(now.Add(2 * time.Minute)),
		})
		tok.Header["kid"] = "es-refresh-1"
		assertion, err := tok.SignedString(esPriv)
		if err != nil {
			t.Fatal(err)
		}

		_, svcErr := svc.OAuthRefreshUser(ctx, OAuthRefreshUserOptions{
			RequestID:           "req-4",
			AccountID:           1,
			AccountUsername:     "acme",
			AppClientID:         clientID,
			Token:               "not-a-valid-jwt",
			ClientAssertionType: clientAssertionTypeJWTBearer,
			ClientAssertion:     assertion,
			BackendDomain:       backendDomain,
		})
		if svcErr == nil || svcErr.Code != exceptions.OAuthErrorInvalidGrant {
			t.Fatalf("expected invalid_grant after passing private_key_jwt auth, got %+v", svcErr)
		}

		_, svcErr = svc.OAuthRefreshUser(ctx, OAuthRefreshUserOptions{
			RequestID:           "req-5",
			AccountID:           1,
			AccountUsername:     "acme",
			AppClientID:         clientID,
			Token:               "not-a-valid-jwt",
			ClientAssertionType: clientAssertionTypeJWTBearer,
			ClientAssertion:     assertion,
			BackendDomain:       backendDomain,
		})
		if svcErr == nil || svcErr.Code != exceptions.OAuthErrorInvalidClient {
			t.Fatalf("expected invalid_client for replayed refresh jti, got %+v", svcErr)
		}
	})
}
