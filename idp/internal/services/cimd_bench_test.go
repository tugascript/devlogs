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
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"

	"github.com/tugascript/devlogs/idp/internal/utils"
)

func BenchmarkIsPublicCIMDAddress(b *testing.B) {
	addrs := []netip.Addr{
		netip.MustParseAddr("8.8.8.8"),
		netip.MustParseAddr("192.0.2.1"),
		netip.MustParseAddr("2001:4860:4860::8888"),
		netip.MustParseAddr("2001:db8::1"),
	}
	b.ResetTimer()
	for b.Loop() {
		for _, ip := range addrs {
			_ = isPublicCIMDAddress(ip)
		}
	}
}

func BenchmarkVerifyCIMDTokenAuthValidES256(b *testing.B) {
	clientID := "https://client.example/oauth/client.json"
	issuer := "https://acme.id.example.com"
	tokenURL := issuer + "/v1/auth/oauth2/token"
	now := time.Date(2026, 12, 31, 12, 0, 0, 0, time.UTC)

	esPriv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		b.Fatal(err)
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
		b.Fatal(err)
	}
	tok := jwt.NewWithClaims(jwt.SigningMethodES256, jwt.RegisteredClaims{
		ID:        "jti-bench-1",
		Issuer:    clientID,
		Subject:   clientID,
		Audience:  jwt.ClaimStrings{tokenURL},
		IssuedAt:  jwt.NewNumericDate(now),
		ExpiresAt: jwt.NewNumericDate(now.Add(2 * time.Minute)),
	})
	tok.Header["kid"] = "es-1"
	signed, err := tok.SignedString(esPriv)
	if err != nil {
		b.Fatal(err)
	}
	meta := CIMDClientMetadata{
		ClientID:                clientID,
		TokenEndpointAuthMethod: "private_key_jwt",
		JWKS:                    jwksJSON,
	}
	opts := verifyCIMDTokenAuthOptions{
		ClientAssertionType: clientAssertionTypeJWTBearer,
		ClientAssertion:     signed,
		TokenEndpointURL:    tokenURL,
		IssuerURL:           issuer,
		Now:                 now,
	}
	b.ResetTimer()
	for b.Loop() {
		if _, _, err := verifyCIMDTokenAuth(meta, opts); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkVerifyCIMDTokenAuthInvalidNoKid16Keys(b *testing.B) {
	clientID := "https://client.example/oauth/client.json"
	issuer := "https://acme.id.example.com"
	tokenURL := issuer + "/v1/auth/oauth2/token"
	now := time.Date(2026, 12, 31, 12, 0, 0, 0, time.UTC)

	keys := make([]any, cimdMaxJWKSKeys)
	for i := range cimdMaxJWKSKeys {
		priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			b.Fatal(err)
		}
		keys[i] = utils.ES256JWK{
			Kty:    "EC",
			Crv:    "P-256",
			X:      base64.RawURLEncoding.EncodeToString(priv.X.FillBytes(make([]byte, 32))),
			Y:      base64.RawURLEncoding.EncodeToString(priv.Y.FillBytes(make([]byte, 32))),
			Use:    "sig",
			Alg:    "ES256",
			Kid:    fmt.Sprintf("es-%d", i),
			KeyOps: []string{"verify"},
		}
	}
	jwksJSON, err := json.Marshal(map[string]any{"keys": keys})
	if err != nil {
		b.Fatal(err)
	}
	wrongPriv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		b.Fatal(err)
	}
	tok := jwt.NewWithClaims(jwt.SigningMethodES256, jwt.RegisteredClaims{
		ID:        "jti-bench-2",
		Issuer:    clientID,
		Subject:   clientID,
		Audience:  jwt.ClaimStrings{tokenURL},
		IssuedAt:  jwt.NewNumericDate(now),
		ExpiresAt: jwt.NewNumericDate(now.Add(2 * time.Minute)),
	})
	signed, err := tok.SignedString(wrongPriv)
	if err != nil {
		b.Fatal(err)
	}
	meta := CIMDClientMetadata{
		ClientID:                clientID,
		TokenEndpointAuthMethod: "private_key_jwt",
		JWKS:                    jwksJSON,
	}
	opts := verifyCIMDTokenAuthOptions{
		ClientAssertionType: clientAssertionTypeJWTBearer,
		ClientAssertion:     signed,
		TokenEndpointURL:    tokenURL,
		IssuerURL:           issuer,
		Now:                 now,
	}
	b.ResetTimer()
	for b.Loop() {
		_, _, _ = verifyCIMDTokenAuth(meta, opts)
	}
}

func BenchmarkFetchCIMDClientMetadata(b *testing.B) {
	var clientID string
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Cache-Control", "public, max-age=120")
		_, _ = w.Write([]byte(validCIMDJSON(clientID)))
	}))
	defer server.Close()
	clientID = server.URL + "/oauth/client.json"
	client := server.Client()
	ctx := context.Background()

	b.ResetTimer()
	for b.Loop() {
		if _, err := fetchCIMDClientMetadata(ctx, clientID, client); err != nil {
			b.Fatal(err)
		}
	}
}
