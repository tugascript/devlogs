// Copyright (c) 2026 Afonso Barracha
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

package services

import (
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"

	"github.com/tugascript/devlogs/idp/internal/exceptions"
	"github.com/tugascript/devlogs/idp/internal/utils"
)

type cimdRoundTripper func(*http.Request) (*http.Response, error)

func (f cimdRoundTripper) RoundTrip(req *http.Request) (*http.Response, error) { return f(req) }

func cimdTestHTTPClient(status int, contentType, cacheControl, body string) *http.Client {
	return &http.Client{Transport: cimdRoundTripper(func(*http.Request) (*http.Response, error) {
		return &http.Response{
			StatusCode: status,
			Header: http.Header{
				"Content-Type":  []string{contentType},
				"Cache-Control": []string{cacheControl},
			},
			Body: io.NopCloser(strings.NewReader(body)),
		}, nil
	})}
}

func validCIMDJSON(clientID string) string {
	return `{"client_id":"` + clientID + `","client_name":"Example MCP Client","redirect_uris":["http://127.0.0.1:3000/callback"],"grant_types":["authorization_code"],"response_types":["code"],"token_endpoint_auth_method":"none"}`
}

func TestFetchCIMDClientMetadata(t *testing.T) {
	clientID := "https://client.example/oauth/client.json"
	got, err := fetchCIMDClientMetadata(context.Background(), clientID, cimdTestHTTPClient(
		http.StatusOK, "application/json", "public, max-age=120", validCIMDJSON(clientID),
	))
	if err != nil {
		t.Fatal(err)
	}
	if got.Metadata.ClientName != "Example MCP Client" || got.CacheTTL != 120*time.Second {
		t.Fatalf("unexpected fetch result: %#v", got)
	}
}

func TestFetchCIMDRejectsBadResponses(t *testing.T) {
	clientID := "https://client.example/oauth/client.json"
	tests := []struct {
		name        string
		status      int
		contentType string
		body        string
	}{
		{"redirect", http.StatusFound, "application/json", validCIMDJSON(clientID)},
		{"non-json content type", http.StatusOK, "text/plain", validCIMDJSON(clientID)},
		{"malformed json", http.StatusOK, "application/json", "{"},
		{"oversized", http.StatusOK, "application/json", strings.Repeat("x", cimdMaxDocumentBytes+1)},
		{"trailing json", http.StatusOK, "application/json", validCIMDJSON(clientID) + `{}`},
		{"id mismatch", http.StatusOK, "application/json", strings.Replace(validCIMDJSON(clientID), clientID, "https://other.example/client.json", 1)},
		{"missing redirect", http.StatusOK, "application/json", `{"client_id":"` + clientID + `","client_name":"Client","grant_types":["authorization_code"],"token_endpoint_auth_method":"none"}`},
		{"bad redirect", http.StatusOK, "application/json", strings.Replace(validCIMDJSON(clientID), "http://127.0.0.1:3000/callback", "/relative", 1)},
		{"secret auth method", http.StatusOK, "application/json", strings.Replace(validCIMDJSON(clientID), `"none"`, `"client_secret_basic"`, 1)},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := fetchCIMDClientMetadata(context.Background(), clientID, cimdTestHTTPClient(tt.status, tt.contentType, "", tt.body))
			if err == nil || !errors.Is(err, errInvalidCIMD) {
				t.Fatalf("expected invalid CIMD error, got %v", err)
			}
		})
	}
}

func TestResolveCIMDClient_InvalidClientID(t *testing.T) {
	s := &Services{
		logger: slog.Default(),
	}
	tests := []struct {
		name     string
		clientID string
	}{
		{"empty", ""},
		{"not a url", "not-a-url"},
		{"relative path", "/path/to/client.json"},
		{"missing scheme", "client.example/client.json"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := s.ResolveCIMDClient(context.Background(), ResolveCIMDClientOptions{
				ClientID: tt.clientID,
			})
			if err == nil {
				t.Fatal("expected error for invalid client ID")
			}
			if err.Code != exceptions.CodeNotFound {
				t.Fatalf("expected CodeNotFound, got %s", err.Code)
			}
			if err.Message != "Client ID is not a remote identifier" {
				t.Fatalf("expected 'Client ID is not a remote identifier', got %q", err.Message)
			}
		})
	}
}

func TestParseCIMDURLRequiresHTTPSAndPath(t *testing.T) {
	for _, clientID := range []string{
		"http://client.example/client.json",
		"https://client.example",
		"https://user@client.example/client.json",
		"https://client.example/client.json#fragment",
	} {
		if _, err := parseCIMDURL(clientID); err == nil {
			t.Errorf("expected %q to be rejected", clientID)
		}
	}
}

func TestValidateCIMDAllowsNativeRedirectURI(t *testing.T) {
	clientID := "https://client.example/oauth/client.json"
	metadata := CIMDClientMetadata{
		ClientID: clientID, ClientName: "Native client", RedirectURIs: []string{"com.example.app:/oauth/callback"},
		GrantTypes: []string{"authorization_code"}, TokenEndpointAuthMethod: "none",
	}
	if err := validateCIMDMetadata(clientID, metadata); err != nil {
		t.Fatalf("custom-scheme redirect URI should be accepted: %v", err)
	}
}

func TestCIMDCacheTTL(t *testing.T) {
	tests := []struct {
		control string
		want    time.Duration
	}{
		{"public, max-age=20", 20 * time.Second},
		{"max-age=999999", cimdMaxCacheTTL},
		{"no-store", 0},
		{"no-cache", 0},
		{"", cimdDefaultCacheTTL},
	}
	for _, tt := range tests {
		if got := cimdCacheTTL(http.Header{"Cache-Control": []string{tt.control}}); got != tt.want {
			t.Errorf("cimdCacheTTL(%q) = %s, want %s", tt.control, got, tt.want)
		}
	}
}

func TestIsPublicCIMDAddress(t *testing.T) {
	tests := []struct {
		ip   string
		want bool
	}{
		{"8.8.8.8", true},
		{"10.0.0.1", false},
		{"100.64.0.1", false},
		{"192.0.2.1", false},
		{"192.31.196.1", false},
		{"127.0.0.1", false},
		{"2001:4860:4860::8888", true},
		{"2001:db8::1", false},
		{"::1", false},
	}
	for _, tt := range tests {
		ip, err := netip.ParseAddr(tt.ip)
		if err != nil {
			t.Fatal(err)
		}
		if got := isPublicCIMDAddress(ip); got != tt.want {
			t.Errorf("isPublicCIMDAddress(%s) = %t, want %t", tt.ip, got, tt.want)
		}
	}
}

func TestCIMDSafeDialRejectsPrivateAddressBeforeConnecting(t *testing.T) {
	if _, err := cimdSafeDialContext(context.Background(), "tcp", "127.0.0.1:443"); err == nil {
		t.Fatal("expected loopback address to be rejected before dialing")
	}
}

func TestValidateCIMDMetadataPrivateJWKS(t *testing.T) {
	clientID := "https://client.example/oauth/client.json"
	metadata := CIMDClientMetadata{
		ClientID: clientID, ClientName: "Confidential client", TokenEndpointAuthMethod: "private_key_jwt",
		JWKS: []byte(`{"keys":[{"kty":"EC","crv":"P-256","x":"x","y":"y","d":"private"}]}`),
	}
	if err := validateCIMDMetadata(clientID, metadata); err == nil {
		t.Fatal("expected private key material to be rejected")
	}
}

func TestValidateCIMDAuthorizationRequest(t *testing.T) {
	base := CIMDClientMetadata{
		ClientID:                "https://client.example/oauth/client.json",
		ClientName:              "Example",
		RedirectURIs:            []string{"http://127.0.0.1:3000/callback"},
		GrantTypes:              []string{"authorization_code"},
		ResponseTypes:           []string{"code"},
		TokenEndpointAuthMethod: "none",
	}

	if err := validateCIMDAuthorizationRequest(base, "http://127.0.0.1:3000/callback"); err != nil {
		t.Fatalf("expected valid authorization request, got %+v", err)
	}
	if err := validateCIMDAuthorizationRequest(base, "https://evil.example/callback"); err == nil || err.Code != exceptions.OAuthErrorInvalidRedirectURI {
		t.Fatalf("expected invalid_redirect_uri, got %+v", err)
	}
	noGrant := base
	noGrant.GrantTypes = []string{"client_credentials"}
	if err := validateCIMDAuthorizationRequest(noGrant, base.RedirectURIs[0]); err == nil || err.Code != exceptions.CodeForbidden {
		t.Fatalf("expected forbidden for missing authorization_code grant, got %+v", err)
	}
	noResp := base
	noResp.ResponseTypes = []string{"id_token"}
	if err := validateCIMDAuthorizationRequest(noResp, base.RedirectURIs[0]); err == nil || err.Code != exceptions.CodeForbidden {
		t.Fatalf("expected forbidden for missing code response_type, got %+v", err)
	}
}

func TestVerifyCIMDTokenAuth(t *testing.T) {
	clientID := "https://client.example/oauth/client.json"
	issuer := "https://acme.id.example.com"
	tokenURL := issuer + "/v1/auth/oauth2/token"
	now := time.Date(2026, 12, 31, 12, 0, 0, 0, time.UTC)

	esPriv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	esOther, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	edPub, edPriv, err := ed25519.GenerateKey(rand.Reader)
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
			utils.Ed25519JWK{
				Kty:    "OKP",
				Crv:    "Ed25519",
				X:      base64.RawURLEncoding.EncodeToString(edPub),
				Use:    "sig",
				Alg:    "EdDSA",
				Kid:    "ed-1",
				KeyOps: []string{"verify"},
			},
		},
	})
	if err != nil {
		t.Fatal(err)
	}

	sign := func(method jwt.SigningMethod, key any, kid string, claims jwt.RegisteredClaims) string {
		t.Helper()
		tok := jwt.NewWithClaims(method, claims)
		if kid != "" {
			tok.Header["kid"] = kid
		}
		signed, err := tok.SignedString(key)
		if err != nil {
			t.Fatal(err)
		}
		return signed
	}

	validClaims := func(aud string) jwt.RegisteredClaims {
		return jwt.RegisteredClaims{
			Issuer:    clientID,
			Subject:   clientID,
			Audience:  jwt.ClaimStrings{aud},
			IssuedAt:  jwt.NewNumericDate(now),
			ExpiresAt: jwt.NewNumericDate(now.Add(2 * time.Minute)),
		}
	}

	noneMeta := CIMDClientMetadata{ClientID: clientID, TokenEndpointAuthMethod: "none"}
	if err := verifyCIMDTokenAuth(noneMeta, verifyCIMDTokenAuthOptions{Now: now}); err != nil {
		t.Fatalf("expected auth method none to pass, got %+v", err)
	}

	badMethod := CIMDClientMetadata{ClientID: clientID, TokenEndpointAuthMethod: "client_secret_basic"}
	if err := verifyCIMDTokenAuth(badMethod, verifyCIMDTokenAuthOptions{Now: now}); err == nil || err.Code != exceptions.CodeForbidden {
		t.Fatalf("expected forbidden for unsupported auth method, got %+v", err)
	}

	meta := CIMDClientMetadata{
		ClientID:                clientID,
		TokenEndpointAuthMethod: "private_key_jwt",
		JWKS:                    jwksJSON,
	}

	cases := []struct {
		name      string
		assertTyp string
		assertion string
		wantOK    bool
	}{
		{"valid ES256 token aud", clientAssertionTypeJWTBearer, sign(jwt.SigningMethodES256, esPriv, "es-1", validClaims(tokenURL)), true},
		{"valid EdDSA issuer aud", clientAssertionTypeJWTBearer, sign(jwt.SigningMethodEdDSA, edPriv, "ed-1", validClaims(issuer)), true},
		{"valid ES256 without kid", clientAssertionTypeJWTBearer, sign(jwt.SigningMethodES256, esPriv, "", validClaims(tokenURL)), true},
		{"wrong assertion type", "wrong", sign(jwt.SigningMethodES256, esPriv, "es-1", validClaims(tokenURL)), false},
		{"missing assertion", clientAssertionTypeJWTBearer, "", false},
		{"wrong key", clientAssertionTypeJWTBearer, sign(jwt.SigningMethodES256, esOther, "es-1", validClaims(tokenURL)), false},
		{"symmetric HS256 rejected", clientAssertionTypeJWTBearer, sign(jwt.SigningMethodHS256, []byte("secret-key"), "es-1", validClaims(tokenURL)), false},
		{"wrong iss", clientAssertionTypeJWTBearer, sign(jwt.SigningMethodES256, esPriv, "es-1", func() jwt.RegisteredClaims {
			c := validClaims(tokenURL)
			c.Issuer = "https://other.example/client.json"
			return c
		}()), false},
		{"wrong sub", clientAssertionTypeJWTBearer, sign(jwt.SigningMethodES256, esPriv, "es-1", func() jwt.RegisteredClaims {
			c := validClaims(tokenURL)
			c.Subject = "https://other.example/client.json"
			return c
		}()), false},
		{"wrong aud", clientAssertionTypeJWTBearer, sign(jwt.SigningMethodES256, esPriv, "es-1", validClaims("https://other.example/token")), false},
		{"expired", clientAssertionTypeJWTBearer, sign(jwt.SigningMethodES256, esPriv, "es-1", func() jwt.RegisteredClaims {
			c := validClaims(tokenURL)
			c.ExpiresAt = jwt.NewNumericDate(now.Add(-time.Second))
			return c
		}()), false},
		{"lifetime too long", clientAssertionTypeJWTBearer, sign(jwt.SigningMethodES256, esPriv, "es-1", func() jwt.RegisteredClaims {
			c := validClaims(tokenURL)
			c.ExpiresAt = jwt.NewNumericDate(now.Add(10 * time.Minute))
			return c
		}()), false},
		{"iat too far in future", clientAssertionTypeJWTBearer, sign(jwt.SigningMethodES256, esPriv, "es-1", func() jwt.RegisteredClaims {
			c := validClaims(tokenURL)
			c.IssuedAt = jwt.NewNumericDate(now.Add(5 * time.Minute))
			c.ExpiresAt = jwt.NewNumericDate(now.Add(6 * time.Minute))
			return c
		}()), false},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := verifyCIMDTokenAuth(meta, verifyCIMDTokenAuthOptions{
				ClientAssertionType: tc.assertTyp,
				ClientAssertion:     tc.assertion,
				TokenEndpointURL:    tokenURL,
				IssuerURL:           issuer,
				Now:                 now,
			})
			if tc.wantOK && err != nil {
				t.Fatalf("expected success, got %+v", err)
			}
			if !tc.wantOK && (err == nil || err.Code != exceptions.CodeUnauthorized) {
				t.Fatalf("expected unauthorized, got %+v", err)
			}
		})
	}
}
