// Copyright (c) 2026 Afonso Barracha
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

package controllers

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/go-playground/validator/v10"
	"github.com/gofiber/fiber/v3"

	"github.com/tugascript/devlogs/idp/internal/controllers/paths"
	"github.com/tugascript/devlogs/idp/internal/exceptions"
	"github.com/tugascript/devlogs/idp/internal/providers/cache"
	"github.com/tugascript/devlogs/idp/internal/providers/tokens"
	"github.com/tugascript/devlogs/idp/internal/services"
	"github.com/tugascript/devlogs/idp/internal/services/dtos"
	"github.com/tugascript/devlogs/idp/internal/utils"
)

type controllerTestKV struct {
	values map[string][]byte
}

func (s *controllerTestKV) GetWithContext(_ context.Context, key string) ([]byte, error) {
	return s.values[key], nil
}

func (s *controllerTestKV) SetWithContext(_ context.Context, key string, val []byte, _ time.Duration) error {
	s.values[key] = val
	return nil
}

func (s *controllerTestKV) DeleteWithContext(_ context.Context, key string) error {
	delete(s.values, key)
	return nil
}

func testPKCEPair() (verifier, challenge string) {
	verifier = strings.Repeat("a", 43)
	sum := sha256.Sum256([]byte(verifier))
	challenge = base64.RawURLEncoding.EncodeToString(sum[:])
	return verifier, challenge
}

func newTestUsersOAuthApp(ctrl *Controllers, setHost bool, appClaims *tokens.AppClaims) *fiber.App {
	app := fiber.New()
	app.Use(func(ctx fiber.Ctx) error {
		if setHost {
			ctx.Locals("accountID", int64(1))
			ctx.Locals("accountUsername", "acme")
		}
		if appClaims != nil {
			ctx.Locals("app", *appClaims)
		}
		return ctx.Next()
	})
	app.Get("/v1/auth/oauth2/auth", ctrl.UsersOAuthAuth)
	app.Post("/v1/auth/oauth2/token", ctrl.AppAccessClaimsOptionalMiddleware, ctrl.UsersOAuthToken)
	app.Get("/v1/auth/oauth2/:provider/callback", ctrl.AccountOAuthCallback)
	app.Get(paths.WellKnownBase+paths.WellKnownOAuthAuthorizationServer, ctrl.WellKnownOAuthAuthorizationServer)
	return app
}

func assertOAuthErrorResponse(t *testing.T, resp *http.Response, wantStatus int, wantErr string) {
	t.Helper()
	defer resp.Body.Close()
	if resp.StatusCode != wantStatus {
		body, _ := io.ReadAll(resp.Body)
		t.Fatalf("status=%d want=%d body=%s", resp.StatusCode, wantStatus, body)
	}
	var payload exceptions.OAuthErrorResponse
	if err := json.NewDecoder(resp.Body).Decode(&payload); err != nil {
		t.Fatalf("failed to decode OAuth error: %v", err)
	}
	if payload.Error != wantErr {
		t.Fatalf("error=%q want=%q", payload.Error, wantErr)
	}
}

func TestUsersOAuthAuthValidation(t *testing.T) {
	ctrl := NewControllers(slog.New(slog.NewTextHandler(io.Discard, nil)), nil, validator.New(), "app.example.com", "id.example.com", "session")
	app := newTestUsersOAuthApp(ctrl, true, nil)
	_, validChallenge := testPKCEPair()

	tests := []struct {
		name       string
		query      string
		wantStatus int
		wantErr    string
	}{
		{"unsupported response_type", "response_type=token", fiber.StatusBadRequest, exceptions.OAuthErrorUnsupportedResponseType},
		{"missing params for code", "response_type=code&redirect_uri=https://evil.example/cb", fiber.StatusBadRequest, exceptions.OAuthErrorInvalidRequest},
		{"invalid provider for code", "response_type=code&client_id=c1&provider=unknown&redirect_uri=https://app.example/cb&code_challenge=" + validChallenge + "&code_challenge_method=S256&state=s1", fiber.StatusBadRequest, exceptions.OAuthErrorInvalidRequest},
		{"invalid redirect_uri for code", "response_type=code&client_id=c1&provider=google&redirect_uri=not-a-uri&code_challenge=" + validChallenge + "&code_challenge_method=S256&state=s1", fiber.StatusBadRequest, exceptions.OAuthErrorInvalidRequest},
		{"missing code_challenge_method", "response_type=code&client_id=c1&provider=google&redirect_uri=https://app.example/cb&code_challenge=" + validChallenge + "&state=s1", fiber.StatusBadRequest, exceptions.OAuthErrorInvalidRequest},
		{"plain code_challenge_method rejected", "response_type=code&client_id=c1&provider=google&redirect_uri=https://app.example/cb&code_challenge=" + validChallenge + "&code_challenge_method=plain&state=s1", fiber.StatusBadRequest, exceptions.OAuthErrorInvalidRequest},
		{"short code_challenge rejected", "response_type=code&client_id=c1&provider=google&redirect_uri=https://app.example/cb&code_challenge=abc&code_challenge_method=S256&state=s1", fiber.StatusBadRequest, exceptions.OAuthErrorInvalidRequest},
		{"invalid base64url code_challenge rejected", "response_type=code&client_id=c1&provider=google&redirect_uri=https://app.example/cb&code_challenge=" + strings.Repeat("!", 43) + "&code_challenge_method=S256&state=s1", fiber.StatusBadRequest, exceptions.OAuthErrorInvalidRequest},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodGet, "/v1/auth/oauth2/auth?"+tc.query, nil)
			resp, err := app.Test(req)
			if err != nil {
				t.Fatal(err)
			}
			if loc := resp.Header.Get("Location"); loc != "" {
				resp.Body.Close()
				t.Fatalf("expected JSON error without redirect, got Location=%q", loc)
			}
			assertOAuthErrorResponse(t, resp, tc.wantStatus, tc.wantErr)
		})
	}
}

func TestUsersOAuthTokenValidationAndOptionalAuth(t *testing.T) {
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	svc := services.NewServices(logger, nil, nil, nil, nil, nil, nil, validator.New(), 0, 0, 0, 0, 0, 0, 0, "", 0)
	ctrl := NewControllers(logger, svc, validator.New(), "app.example.com", "id.example.com", "session")
	validVerifier, _ := testPKCEPair()

	t.Run("non-form content type", func(t *testing.T) {
		app := newTestUsersOAuthApp(ctrl, true, nil)
		req := httptest.NewRequest(http.MethodPost, "/v1/auth/oauth2/token", strings.NewReader(`{}`))
		req.Header.Set(fiber.HeaderContentType, "application/json")
		resp, err := app.Test(req)
		if err != nil {
			t.Fatal(err)
		}
		assertOAuthErrorResponse(t, resp, fiber.StatusBadRequest, exceptions.OAuthErrorInvalidRequest)
	})

	t.Run("form content type with charset is accepted", func(t *testing.T) {
		app := newTestUsersOAuthApp(ctrl, true, nil)
		form := url.Values{"grant_type": {"device_code"}}.Encode()
		req := httptest.NewRequest(http.MethodPost, "/v1/auth/oauth2/token", strings.NewReader(form))
		req.Header.Set(fiber.HeaderContentType, "application/x-www-form-urlencoded; charset=utf-8")
		resp, err := app.Test(req)
		if err != nil {
			t.Fatal(err)
		}
		assertOAuthErrorResponse(t, resp, fiber.StatusBadRequest, exceptions.OAuthErrorUnsupportedGrantType)
	})

	t.Run("unsupported grant_type", func(t *testing.T) {
		app := newTestUsersOAuthApp(ctrl, true, nil)
		form := url.Values{"grant_type": {"device_code"}}.Encode()
		req := httptest.NewRequest(http.MethodPost, "/v1/auth/oauth2/token", strings.NewReader(form))
		req.Header.Set(fiber.HeaderContentType, "application/x-www-form-urlencoded")
		resp, err := app.Test(req)
		if err != nil {
			t.Fatal(err)
		}
		assertOAuthErrorResponse(t, resp, fiber.StatusBadRequest, exceptions.OAuthErrorUnsupportedGrantType)
	})

	for _, grant := range []string{"password", "refresh_token"} {
		t.Run(grant+" requires app claims", func(t *testing.T) {
			app := newTestUsersOAuthApp(ctrl, true, nil)
			form := url.Values{"grant_type": {grant}}.Encode()
			req := httptest.NewRequest(http.MethodPost, "/v1/auth/oauth2/token", strings.NewReader(form))
			req.Header.Set(fiber.HeaderContentType, "application/x-www-form-urlencoded")
			resp, err := app.Test(req)
			if err != nil {
				t.Fatal(err)
			}
			assertOAuthErrorResponse(t, resp, fiber.StatusUnauthorized, exceptions.OAuthErrorInvalidToken)
		})
	}

	t.Run("refresh_token with app claims and mismatched client_id returns invalid_client", func(t *testing.T) {
		app := newTestUsersOAuthApp(ctrl, true, &tokens.AppClaims{ClientID: "registered-app", Version: 1})
		form := url.Values{
			"grant_type":    {"refresh_token"},
			"client_id":     {"different-app"},
			"refresh_token": {"header.payload.signature"},
		}.Encode()
		req := httptest.NewRequest(http.MethodPost, "/v1/auth/oauth2/token", strings.NewReader(form))
		req.Header.Set(fiber.HeaderContentType, "application/x-www-form-urlencoded")
		resp, err := app.Test(req)
		if err != nil {
			t.Fatal(err)
		}
		assertOAuthErrorResponse(t, resp, fiber.StatusUnauthorized, exceptions.OAuthErrorInvalidClient)
	})

	t.Run("refresh_token with CIMD client_id bypasses app-claims gate", func(t *testing.T) {
		kv := &controllerTestKV{values: map[string][]byte{}}
		c := cache.NewCacheWithKV(logger, kv, 60, 30)
		cimdClientID := "https://refresh-client.example/oauth/client.json"
		if err := c.SetCIMDMetadata(context.Background(), cimdClientID, dtos.CIMDClientMetadata{
			ClientID:                cimdClientID,
			ClientName:              "Auth Code Only",
			RedirectURIs:            []string{"https://refresh-client.example/cb"},
			GrantTypes:              []string{"authorization_code"},
			TokenEndpointAuthMethod: "none",
		}, time.Minute); err != nil {
			t.Fatal(err)
		}
		cimdSvc := services.NewServices(logger, nil, c, nil, nil, nil, nil, validator.New(), 0, 0, 0, 0, 0, 0, 0, "", 0)
		cimdCtrl := NewControllers(logger, cimdSvc, validator.New(), "app.example.com", "id.example.com", "session")
		app := newTestUsersOAuthApp(cimdCtrl, true, nil)

		// Missing refresh_token -> 400 invalid_request (not 401 invalid_token).
		missingForm := url.Values{
			"grant_type": {"refresh_token"},
			"client_id":  {cimdClientID},
		}.Encode()
		reqMissing := httptest.NewRequest(http.MethodPost, "/v1/auth/oauth2/token", strings.NewReader(missingForm))
		reqMissing.Header.Set(fiber.HeaderContentType, "application/x-www-form-urlencoded")
		respMissing, err := app.Test(reqMissing)
		if err != nil {
			t.Fatal(err)
		}
		assertOAuthErrorResponse(t, respMissing, fiber.StatusBadRequest, exceptions.OAuthErrorInvalidRequest)

		// Cached CIMD client without refresh_token grant -> 401 unauthorized_client.
		noGrantForm := url.Values{
			"grant_type":    {"refresh_token"},
			"client_id":     {cimdClientID},
			"refresh_token": {"eyJhbGciOiJub25lIn0.eyJzdWIiOiIxIn0.sig"},
		}.Encode()
		reqNoGrant := httptest.NewRequest(http.MethodPost, "/v1/auth/oauth2/token", strings.NewReader(noGrantForm))
		reqNoGrant.Header.Set(fiber.HeaderContentType, "application/x-www-form-urlencoded")
		respNoGrant, err := app.Test(reqNoGrant)
		if err != nil {
			t.Fatal(err)
		}
		assertOAuthErrorResponse(t, respNoGrant, fiber.StatusUnauthorized, exceptions.OAuthErrorUnauthorizedClient)
	})

	t.Run("authorization_code invalid body without auth header passes optional middleware", func(t *testing.T) {
		app := newTestUsersOAuthApp(ctrl, true, nil)
		form := url.Values{"grant_type": {"authorization_code"}}.Encode()
		req := httptest.NewRequest(http.MethodPost, "/v1/auth/oauth2/token", strings.NewReader(form))
		req.Header.Set(fiber.HeaderContentType, "application/x-www-form-urlencoded")
		resp, err := app.Test(req)
		if err != nil {
			t.Fatal(err)
		}
		assertOAuthErrorResponse(t, resp, fiber.StatusBadRequest, exceptions.OAuthErrorInvalidRequest)
	})

	t.Run("authorization_code missing redirect_uri rejected", func(t *testing.T) {
		app := newTestUsersOAuthApp(ctrl, true, nil)
		form := url.Values{
			"grant_type":    {"authorization_code"},
			"client_id":     {"c1"},
			"code":          {"some-code"},
			"code_verifier": {validVerifier},
		}.Encode()
		req := httptest.NewRequest(http.MethodPost, "/v1/auth/oauth2/token", strings.NewReader(form))
		req.Header.Set(fiber.HeaderContentType, "application/x-www-form-urlencoded")
		resp, err := app.Test(req)
		if err != nil {
			t.Fatal(err)
		}
		assertOAuthErrorResponse(t, resp, fiber.StatusBadRequest, exceptions.OAuthErrorInvalidRequest)
	})

	t.Run("authorization_code invalid code_verifier rejected", func(t *testing.T) {
		app := newTestUsersOAuthApp(ctrl, true, nil)
		for _, verifier := range []string{"short", strings.Repeat("!", 43), strings.Repeat("a", 129)} {
			form := url.Values{
				"grant_type":    {"authorization_code"},
				"client_id":     {"c1"},
				"code":          {"some-code"},
				"code_verifier": {verifier},
				"redirect_uri":  {"https://app.example/cb"},
			}.Encode()
			req := httptest.NewRequest(http.MethodPost, "/v1/auth/oauth2/token", strings.NewReader(form))
			req.Header.Set(fiber.HeaderContentType, "application/x-www-form-urlencoded")
			resp, err := app.Test(req)
			if err != nil {
				t.Fatal(err)
			}
			assertOAuthErrorResponse(t, resp, fiber.StatusBadRequest, exceptions.OAuthErrorInvalidRequest)
		}
	})

	t.Run("authorization_code mismatched client_id returns invalid_client", func(t *testing.T) {
		app := newTestUsersOAuthApp(ctrl, true, &tokens.AppClaims{ClientID: "registered-app", Version: 1})
		form := url.Values{
			"grant_type":    {"authorization_code"},
			"client_id":     {"different-app"},
			"code":          {"some-code"},
			"code_verifier": {validVerifier},
			"redirect_uri":  {"https://app.example/cb"},
		}.Encode()
		req := httptest.NewRequest(http.MethodPost, "/v1/auth/oauth2/token", strings.NewReader(form))
		req.Header.Set(fiber.HeaderContentType, "application/x-www-form-urlencoded")
		resp, err := app.Test(req)
		if err != nil {
			t.Fatal(err)
		}
		assertOAuthErrorResponse(t, resp, fiber.StatusUnauthorized, exceptions.OAuthErrorInvalidClient)
	})

	t.Run("optional middleware rejects malformed Authorization header", func(t *testing.T) {
		app := newTestUsersOAuthApp(ctrl, true, nil)
		form := url.Values{"grant_type": {"authorization_code"}}.Encode()
		req := httptest.NewRequest(http.MethodPost, "/v1/auth/oauth2/token", strings.NewReader(form))
		req.Header.Set(fiber.HeaderContentType, "application/x-www-form-urlencoded")
		req.Header.Set("Authorization", "Basic not-bearer")
		resp, err := app.Test(req)
		if err != nil {
			t.Fatal(err)
		}
		assertOAuthErrorResponse(t, resp, fiber.StatusUnauthorized, exceptions.OAuthErrorInvalidToken)
	})
}

func TestUserAndAccountRefreshCookies(t *testing.T) {
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	ctrl := NewControllers(logger, nil, validator.New(), "app.example.com", "id.example.com", "session")

	t.Run("user refresh cookie hashes CIMD client_id and is host-only", func(t *testing.T) {
		app := fiber.New()
		cimdClientID := "https://client.example/oauth;evil=1/client.json"
		app.Get("/set", func(ctx fiber.Ctx) error {
			ctrl.saveUserOAuthRefreshCookie(ctx, saveUserOAuthRefreshCookieOptions{
				clientID:            cimdClientID,
				refreshToken:        "rt-value",
				refreshTokenIdleTtl: 3600,
			})
			return ctx.SendStatus(fiber.StatusOK)
		})
		resp, err := app.Test(httptest.NewRequest(http.MethodGet, "/set", nil))
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()

		setCookie := resp.Header.Get(fiber.HeaderSetCookie)
		wantName := "session_" + utils.Sha256HashHex(cimdClientID)[:16] + "_rt="
		if !strings.HasPrefix(setCookie, wantName) {
			t.Fatalf("expected cookie prefix %q, got %q", wantName, setCookie)
		}
		if strings.Contains(setCookie, "__rt") {
			t.Fatalf("unexpected double underscore before rt: %q", setCookie)
		}
		if strings.Contains(strings.ToLower(setCookie), "domain=") {
			t.Fatalf("expected host-only user refresh cookie without Domain, got %q", setCookie)
		}
	})

	t.Run("clearAccountRefreshCookie matches saveAccountRefreshCookie Path and Domain", func(t *testing.T) {
		app := fiber.New()
		app.Get("/clear", func(ctx fiber.Ctx) error {
			ctrl.clearAccountRefreshCookie(ctx)
			return ctx.SendStatus(fiber.StatusOK)
		})
		resp, err := app.Test(httptest.NewRequest(http.MethodGet, "/clear", nil))
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()

		setCookie := resp.Header.Get(fiber.HeaderSetCookie)
		if !strings.Contains(setCookie, "path=/v1") {
			t.Fatalf("expected path=/v1, got %q", setCookie)
		}
		if !strings.Contains(setCookie, "domain=id.example.com") {
			t.Fatalf("expected domain=id.example.com, got %q", setCookie)
		}
	})
}

func TestUserOAuthErrorMappings(t *testing.T) {
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))

	authCases := []struct {
		err        *exceptions.ServiceError
		wantStatus int
		wantErr    string
	}{
		{exceptions.NewError(exceptions.OAuthErrorInvalidRedirectURI, "bad"), fiber.StatusBadRequest, exceptions.OAuthErrorInvalidRedirectURI},
		{exceptions.NewValidationError("bad"), fiber.StatusBadRequest, exceptions.OAuthErrorInvalidRequest},
		{exceptions.NewUnauthorizedError(), fiber.StatusUnauthorized, exceptions.OAuthErrorInvalidClient},
		{exceptions.NewForbiddenError(), fiber.StatusUnauthorized, exceptions.OAuthErrorUnauthorizedClient},
	}
	for _, tc := range authCases {
		app := fiber.New()
		app.Get("/", func(ctx fiber.Ctx) error {
			return userOAuthAuthErrorResponse(logger, ctx, tc.err)
		})
		resp, err := app.Test(httptest.NewRequest(http.MethodGet, "/", nil))
		if err != nil {
			t.Fatal(err)
		}
		assertOAuthErrorResponse(t, resp, tc.wantStatus, tc.wantErr)
	}

	tokenCases := []struct {
		err        *exceptions.ServiceError
		wantStatus int
		wantErr    string
	}{
		{exceptions.NewError(exceptions.OAuthErrorInvalidGrant, "bad"), fiber.StatusBadRequest, exceptions.OAuthErrorInvalidGrant},
		{exceptions.NewValidationError("bad"), fiber.StatusBadRequest, exceptions.OAuthErrorInvalidGrant},
		{exceptions.NewUnauthorizedError(), fiber.StatusUnauthorized, exceptions.OAuthErrorInvalidClient},
		{exceptions.NewError(exceptions.OAuthErrorInvalidClient, "replay"), fiber.StatusUnauthorized, exceptions.OAuthErrorInvalidClient},
		{exceptions.NewForbiddenError(), fiber.StatusUnauthorized, exceptions.OAuthErrorUnauthorizedClient},
	}
	for _, tc := range tokenCases {
		app := fiber.New()
		app.Get("/", func(ctx fiber.Ctx) error {
			return userOAuthTokenErrorResponse(logger, ctx, tc.err)
		})
		resp, err := app.Test(httptest.NewRequest(http.MethodGet, "/", nil))
		if err != nil {
			t.Fatal(err)
		}
		assertOAuthErrorResponse(t, resp, tc.wantStatus, tc.wantErr)
	}
}

func TestAccountOAuthCallbackErrorRoutesToTenantRedirectURI(t *testing.T) {
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	kv := &controllerTestKV{values: map[string][]byte{}}
	c := cache.NewCacheWithKV(logger, kv, 60, 30)
	if err := c.SaveOAuthStateData(context.Background(), cache.SaveOAuthStateDataOptions{
		RequestID:       "req-1",
		State:           "ext-state-1",
		Provider:        services.AuthProviderGoogle,
		RequestState:    "client-state-1",
		Challenge:       "chal",
		AccountID:       1,
		AccountUsername: "acme",
		AppClientID:     "https://client.example/oauth/client.json",
		RedirectURI:     "https://client.example/cb",
		IsCIMD:          true,
	}); err != nil {
		t.Fatal(err)
	}
	svc := services.NewServices(logger, nil, c, nil, nil, nil, nil, validator.New(), 0, 0, 0, 0, 0, 0, 0, "", 0)
	ctrl := NewControllers(logger, svc, validator.New(), "app.example.com", "id.example.com", "session")
	app := newTestUsersOAuthApp(ctrl, true, nil)

	req := httptest.NewRequest(http.MethodGet, "/v1/auth/oauth2/google/callback?error=access_denied&state=ext-state-1", nil)
	resp, err := app.Test(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()

	if resp.StatusCode != fiber.StatusFound {
		t.Fatalf("status=%d want=%d", resp.StatusCode, fiber.StatusFound)
	}
	loc, err := url.Parse(resp.Header.Get("Location"))
	if err != nil {
		t.Fatal(err)
	}
	if loc.Host != "client.example" || loc.Path != "/cb" {
		t.Fatalf("unexpected redirect target: %s", loc.String())
	}
	q := loc.Query()
	if q.Get("error") != "access_denied" || q.Get("state") != "client-state-1" || q.Get("iss") != "https://acme.id.example.com" {
		t.Fatalf("unexpected callback error query: %s", q.Encode())
	}

	// Unrecognized provider error strings are sanitized to access_denied and query keys are not duplicated.
	if err := c.SaveOAuthStateData(context.Background(), cache.SaveOAuthStateDataOptions{
		RequestID:       "req-2",
		State:           "ext-state-2",
		Provider:        services.AuthProviderGoogle,
		RequestState:    "client-state-2",
		Challenge:       "chal",
		AccountID:       1,
		AccountUsername: "acme",
		AppClientID:     "https://client.example/oauth/client.json",
		RedirectURI:     "https://client.example/cb?error=stale&state=stale",
		IsCIMD:          true,
	}); err != nil {
		t.Fatal(err)
	}
	req2 := httptest.NewRequest(http.MethodGet, "/v1/auth/oauth2/google/callback?error=evil_custom&state=ext-state-2", nil)
	resp2, err := app.Test(req2)
	if err != nil {
		t.Fatal(err)
	}
	resp2.Body.Close()
	loc2, err := url.Parse(resp2.Header.Get("Location"))
	if err != nil {
		t.Fatal(err)
	}
	q2 := loc2.Query()
	if len(q2["error"]) != 1 || q2.Get("error") != "access_denied" || len(q2["state"]) != 1 || q2.Get("state") != "client-state-2" {
		t.Fatalf("expected sanitized single-value error/state query params, got %s", q2.Encode())
	}
}

func TestWellKnownOAuthAuthorizationServerCachingAndETag(t *testing.T) {
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	kv := &controllerTestKV{values: map[string][]byte{}}
	c := cache.NewCacheWithKV(logger, kv, 60, 30)
	oidcDTO := dtos.MapOIDCConfigDTOToWellKnownOIDCConfigurationDTO(&dtos.OIDCConfigDTO{}, "id.example.com", "acme")
	if _, err := c.AddWellKnownOIDCConfig(context.Background(), cache.AddWellKnownOIDCConfigOptions{
		RequestID:       "req-1",
		AccountUsername: "acme",
		OIDCConfig:      &oidcDTO,
	}); err != nil {
		t.Fatal(err)
	}
	svc := services.NewServices(logger, nil, c, nil, nil, nil, nil, validator.New(), 0, 0, 0, 0, 0, 0, 0, "", 0)
	ctrl := NewControllers(logger, svc, validator.New(), "app.example.com", "id.example.com", "session")
	app := newTestUsersOAuthApp(ctrl, true, nil)

	resp, err := app.Test(httptest.NewRequest(http.MethodGet, paths.WellKnownBase+paths.WellKnownOAuthAuthorizationServer, nil))
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != fiber.StatusOK {
		t.Fatalf("status=%d body=%s", resp.StatusCode, body)
	}
	etag := resp.Header.Get(fiber.HeaderETag)
	if etag == "" {
		t.Fatal("expected ETag header")
	}

	req304 := httptest.NewRequest(http.MethodGet, paths.WellKnownBase+paths.WellKnownOAuthAuthorizationServer, nil)
	req304.Header.Set(fiber.HeaderIfNoneMatch, etag)
	resp304, err := app.Test(req304)
	if err != nil {
		t.Fatal(err)
	}
	resp304.Body.Close()
	if resp304.StatusCode != fiber.StatusNotModified {
		t.Fatalf("expected 304 Not Modified, got %d", resp304.StatusCode)
	}
}
