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
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math/big"
	"net/http"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"

	"github.com/tugascript/devlogs/idp/internal/exceptions"
	"github.com/tugascript/devlogs/idp/internal/providers/cache"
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

func TestFetchCIMDClientMetadataClearsJWKSURIAfterMaterializing(t *testing.T) {
	clientID := "https://client.example/oauth/client.json"
	jwksURI := "https://client.example/oauth/jwks.json"
	esPriv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	jwksBody, err := json.Marshal(map[string]any{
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
	metaBody := `{"client_id":"` + clientID + `","client_name":"JWKS Client","redirect_uris":["https://client.example/cb"],"grant_types":["authorization_code"],"token_endpoint_auth_method":"private_key_jwt","jwks_uri":"` + jwksURI + `"}`
	client := &http.Client{Transport: cimdRoundTripper(func(req *http.Request) (*http.Response, error) {
		switch req.URL.String() {
		case clientID:
			return &http.Response{
				StatusCode: http.StatusOK,
				Header:     http.Header{"Content-Type": []string{"application/json"}, "Cache-Control": []string{"max-age=300"}},
				Body:       io.NopCloser(strings.NewReader(metaBody)),
			}, nil
		case jwksURI:
			return &http.Response{
				StatusCode: http.StatusOK,
				Header:     http.Header{"Content-Type": []string{"application/json"}, "Cache-Control": []string{"max-age=60"}},
				Body:       io.NopCloser(strings.NewReader(string(jwksBody))),
			}, nil
		default:
			return nil, fmt.Errorf("unexpected URL: %s", req.URL.String())
		}
	})}

	got, err := fetchCIMDClientMetadata(context.Background(), clientID, client)
	if err != nil {
		t.Fatalf("fetchCIMDClientMetadata failed: %v", err)
	}
	if got.Metadata.JWKSURI != "" {
		t.Fatalf("expected jwks_uri to be cleared after materializing jwks, got %q", got.Metadata.JWKSURI)
	}
	if len(got.Metadata.JWKS) == 0 || got.CacheTTL != 60*time.Second {
		t.Fatalf("unexpected materialized metadata: %#v", got)
	}
	if err := validateCIMDMetadata(clientID, got.Metadata); err != nil {
		t.Fatalf("cached metadata failed re-validation: %v", err)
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
		{"http scheme", "http://client.example/client.json"},
		{"too long", "https://client.example/" + strings.Repeat("a", cimdMaxClientIDLen)},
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

func TestParseCIMDURLRules(t *testing.T) {
	longValid := "https://client.example/" + strings.Repeat("a", 280) + "/client.json"
	if _, err := parseCIMDURL(longValid); err != nil {
		t.Fatalf("expected >250 char HTTPS URL to be accepted: %v", err)
	}

	for _, clientID := range []string{
		"http://client.example/client.json",
		"https://client.example",
		"https://user@client.example/client.json",
		"https://client.example/client.json#fragment",
		"https://client.example/../client.json",
		"https://client.example/a/./b/client.json",
		"https://client.example/%2e%2e/client.json",
		"https://client.example/" + strings.Repeat("a", cimdMaxClientIDLen),
	} {
		if _, err := parseCIMDURL(clientID); err == nil {
			t.Errorf("expected %q to be rejected", clientID)
		}
	}
}

func TestValidateCIMDRedirectURIs(t *testing.T) {
	clientID := "https://client.example/oauth/client.json"
	for _, allowed := range []string{
		"https://app.example/cb",
		"http://localhost:3000/cb",
		"http://127.0.0.1:8080/cb",
		"http://[::1]:8080/cb",
		"com.example.app:/oauth/callback",
	} {
		meta := CIMDClientMetadata{
			ClientID: clientID, ClientName: "Client", RedirectURIs: []string{allowed},
			GrantTypes: []string{"authorization_code"}, TokenEndpointAuthMethod: "none",
		}
		if err := validateCIMDMetadata(clientID, meta); err != nil {
			t.Errorf("expected redirect_uri %q to be accepted, got %v", allowed, err)
		}
	}

	for _, rejected := range []string{
		"javascript:alert(1)",
		"data:text/html,hi",
		"file:///etc/passwd",
		"vbscript:msgbox(1)",
		"http://evil.example/cb",
		"https:///nohost",
		"custom://cb",
	} {
		meta := CIMDClientMetadata{
			ClientID: clientID, ClientName: "Client", RedirectURIs: []string{rejected},
			GrantTypes: []string{"authorization_code"}, TokenEndpointAuthMethod: "none",
		}
		if err := validateCIMDMetadata(clientID, meta); err == nil {
			t.Errorf("expected redirect_uri %q to be rejected", rejected)
		}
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

func TestValidateCIMDMetadataJWKSValidation(t *testing.T) {
	clientID := "https://client.example/oauth/client.json"
	tooManyKeys := make([]map[string]any, cimdMaxJWKSKeys+1)
	for i := range tooManyKeys {
		tooManyKeys[i] = map[string]any{"kty": "EC", "crv": "P-256", "x": "x", "y": "y", "alg": "ES256", "use": "sig", "kid": fmt.Sprintf("k-%d", i)}
	}
	oversizedJWKS, err := json.Marshal(map[string]any{"keys": tooManyKeys})
	if err != nil {
		t.Fatal(err)
	}

	tests := []struct {
		name string
		jwks string
	}{
		{"ec private field d", `{"keys":[{"kty":"EC","crv":"P-256","x":"x","y":"y","d":"private"}]}`},
		{"symmetric field k", `{"keys":[{"kty":"EC","crv":"P-256","x":"x","y":"y","alg":"ES256","use":"sig","kid":"1","k":"secret"}]}`},
		{"uppercase private field D", `{"keys":[{"kty":"EC","crv":"P-256","x":"x","y":"y","alg":"ES256","use":"sig","kid":"1","D":"private"}]}`},
		{"exceeds max keys", string(oversizedJWKS)},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			meta := CIMDClientMetadata{
				ClientID: clientID, ClientName: "Confidential client", TokenEndpointAuthMethod: "private_key_jwt",
				JWKS: []byte(tt.jwks),
			}
			if err := validateCIMDMetadata(clientID, meta); err == nil {
				t.Fatalf("expected %s to be rejected", tt.name)
			}
		})
	}
}

func TestCIMDFlightGroupCoalescesConcurrentCalls(t *testing.T) {
	var fg cimdFlightGroup
	var calls atomic.Int32
	started := make(chan struct{})
	release := make(chan struct{})

	const waiters = 5
	var wg sync.WaitGroup
	results := make([]CIMDClientMetadata, waiters)
	errs := make([]*exceptions.ServiceError, waiters)

	for i := range waiters {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			results[idx], errs[idx] = fg.do(context.Background(), "https://client.example/c.json", func(context.Context) (CIMDClientMetadata, *exceptions.ServiceError) {
				if calls.Add(1) == 1 {
					close(started)
				}
				<-release
				return CIMDClientMetadata{ClientName: "Coalesced"}, nil
			})
		}(i)
	}

	<-started
	time.Sleep(15 * time.Millisecond)
	close(release)
	wg.Wait()

	if got := calls.Load(); got != 1 {
		t.Fatalf("expected 1 upstream call, got %d", got)
	}
	for i := range waiters {
		if errs[i] != nil || results[i].ClientName != "Coalesced" {
			t.Fatalf("waiter %d got unexpected result: meta=%+v err=%+v", i, results[i], errs[i])
		}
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

	// RFC 8252 §7.3 loopback IP port variance.
	if err := validateCIMDAuthorizationRequest(base, "http://127.0.0.1:49152/callback"); err != nil {
		t.Fatalf("expected IPv4 loopback port variance to match, got %+v", err)
	}
	if err := validateCIMDAuthorizationRequest(base, "http://127.0.0.1:49152/other"); err == nil || err.Code != exceptions.OAuthErrorInvalidRedirectURI {
		t.Fatalf("expected different loopback path to fail, got %+v", err)
	}
	if err := validateCIMDAuthorizationRequest(base, "http://[::1]:49152/callback"); err == nil || err.Code != exceptions.OAuthErrorInvalidRedirectURI {
		t.Fatalf("expected mismatched IPv4/IPv6 loopback family to fail, got %+v", err)
	}
	v6Base := base
	v6Base.RedirectURIs = []string{"http://[::1]/callback"}
	if err := validateCIMDAuthorizationRequest(v6Base, "http://[::1]:54321/callback"); err != nil {
		t.Fatalf("expected IPv6 loopback port variance to match, got %+v", err)
	}
	httpsBase := base
	httpsBase.RedirectURIs = []string{"https://app.example:8443/callback"}
	if err := validateCIMDAuthorizationRequest(httpsBase, "https://app.example:9443/callback"); err == nil || err.Code != exceptions.OAuthErrorInvalidRedirectURI {
		t.Fatalf("expected non-loopback https port variance to fail, got %+v", err)
	}
}

type failingSetKV struct {
	serviceTestKV
	setErr error
}

func (f *failingSetKV) SetWithContext(ctx context.Context, key string, val []byte, exp time.Duration) error {
	if f.setErr != nil {
		return f.setErr
	}
	return f.serviceTestKV.SetWithContext(ctx, key, val, exp)
}

func TestResolveCIMDClientNegativeCacheAndCacheWriteFailure(t *testing.T) {
	ctx := context.Background()
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))

	t.Run("negative cache skips outbound fetch", func(t *testing.T) {
		kv := &serviceTestKV{values: map[string][]byte{}}
		c := cache.NewCacheWithKV(logger, kv, 60, 30)
		clientID := "https://neg.example/oauth/client.json"
		if err := c.SetCIMDMetadataNegativeCache(ctx, clientID, 30*time.Second); err != nil {
			t.Fatal(err)
		}
		var calls atomic.Int32
		prev := defaultCIMDHTTPClient
		defaultCIMDHTTPClient = &http.Client{Transport: cimdRoundTripper(func(*http.Request) (*http.Response, error) {
			calls.Add(1)
			return nil, errors.New("should not fetch")
		})}
		t.Cleanup(func() { defaultCIMDHTTPClient = prev })

		svc := &Services{logger: logger, cache: c}
		_, svcErr := svc.ResolveCIMDClient(ctx, ResolveCIMDClientOptions{ClientID: clientID})
		if svcErr == nil || svcErr.Code != exceptions.CodeValidation {
			t.Fatalf("expected validation error from negative cache, got %+v", svcErr)
		}
		if calls.Load() != 0 {
			t.Fatalf("expected 0 outbound calls, got %d", calls.Load())
		}
	})

	t.Run("cache write failure still returns fetched metadata", func(t *testing.T) {
		kv := &failingSetKV{serviceTestKV: serviceTestKV{values: map[string][]byte{}}, setErr: errors.New("redis down")}
		c := cache.NewCacheWithKV(logger, kv, 60, 30)
		clientID := "https://write-fail.example/oauth/client.json"
		prev := defaultCIMDHTTPClient
		defaultCIMDHTTPClient = cimdTestHTTPClient(http.StatusOK, "application/json", "max-age=60", validCIMDJSON(clientID))
		t.Cleanup(func() { defaultCIMDHTTPClient = prev })

		svc := &Services{logger: logger, cache: c}
		got, svcErr := svc.ResolveCIMDClient(ctx, ResolveCIMDClientOptions{ClientID: clientID})
		if svcErr != nil {
			t.Fatalf("expected fetched metadata despite cache write error, got %+v", svcErr)
		}
		if got.ClientID != clientID {
			t.Fatalf("unexpected metadata: %+v", got)
		}
	})
}

func TestRS256JWKValidate(t *testing.T) {
	rsaPriv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	valid := utils.RS256JWK{
		Kty:    "RSA",
		Alg:    "RS256",
		Use:    "sig",
		Kid:    "rs-1",
		KeyOps: []string{"verify"},
		N:      base64.RawURLEncoding.EncodeToString(rsaPriv.N.Bytes()),
		E:      base64.RawURLEncoding.EncodeToString(big.NewInt(int64(rsaPriv.E)).Bytes()),
	}
	if err := valid.Validate(); err != nil {
		t.Fatalf("expected valid RS256 JWK, got %v", err)
	}
	invalid := valid
	invalid.Kty = "EC"
	if err := invalid.Validate(); err == nil {
		t.Fatal("expected RS256 JWK with kty=EC to fail validation")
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
	rsaPriv, err := rsa.GenerateKey(rand.Reader, 2048)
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
			utils.RS256JWK{
				Kty:    "RSA",
				N:      base64.RawURLEncoding.EncodeToString(rsaPriv.N.Bytes()),
				E:      base64.RawURLEncoding.EncodeToString(big.NewInt(int64(rsaPriv.E)).Bytes()),
				Use:    "sig",
				Alg:    "RS256",
				Kid:    "rs-1",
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
			ID:        "jti-test-1",
			Issuer:    clientID,
			Subject:   clientID,
			Audience:  jwt.ClaimStrings{aud},
			IssuedAt:  jwt.NewNumericDate(now),
			ExpiresAt: jwt.NewNumericDate(now.Add(2 * time.Minute)),
		}
	}

	noneMeta := CIMDClientMetadata{ClientID: clientID, TokenEndpointAuthMethod: "none"}
	if jti, ttl, err := verifyCIMDTokenAuth(noneMeta, verifyCIMDTokenAuthOptions{Now: now}); err != nil || jti != "" || ttl != 0 {
		t.Fatalf("expected auth method none to pass, got jti=%q ttl=%s err=%+v", jti, ttl, err)
	}

	badMethod := CIMDClientMetadata{ClientID: clientID, TokenEndpointAuthMethod: "client_secret_basic"}
	if _, _, err := verifyCIMDTokenAuth(badMethod, verifyCIMDTokenAuthOptions{Now: now}); err == nil || err.Code != exceptions.CodeForbidden {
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
		{"valid RS256 token aud", clientAssertionTypeJWTBearer, sign(jwt.SigningMethodRS256, rsaPriv, "rs-1", validClaims(tokenURL)), true},
		{"valid ES256 without kid", clientAssertionTypeJWTBearer, sign(jwt.SigningMethodES256, esPriv, "", validClaims(tokenURL)), true},
		{"missing jti", clientAssertionTypeJWTBearer, sign(jwt.SigningMethodES256, esPriv, "es-1", func() jwt.RegisteredClaims {
			c := validClaims(tokenURL)
			c.ID = ""
			return c
		}()), false},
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
			jti, ttl, err := verifyCIMDTokenAuth(meta, verifyCIMDTokenAuthOptions{
				ClientAssertionType: tc.assertTyp,
				ClientAssertion:     tc.assertion,
				TokenEndpointURL:    tokenURL,
				IssuerURL:           issuer,
				Now:                 now,
			})
			if tc.wantOK {
				if err != nil || jti != "jti-test-1" || ttl != 2*time.Minute {
					t.Fatalf("expected success with jti and ttl, got jti=%q ttl=%s err=%+v", jti, ttl, err)
				}
				return
			}
			if err == nil || err.Code != exceptions.CodeUnauthorized {
				t.Fatalf("expected unauthorized, got %+v", err)
			}
		})
	}
}
