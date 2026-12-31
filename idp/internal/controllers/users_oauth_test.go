// Copyright (c) 2026 Afonso Barracha
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

package controllers

import (
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/go-playground/validator/v10"
	"github.com/gofiber/fiber/v3"

	"github.com/tugascript/devlogs/idp/internal/exceptions"
	"github.com/tugascript/devlogs/idp/internal/providers/tokens"
	"github.com/tugascript/devlogs/idp/internal/services"
)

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

	tests := []struct {
		name       string
		query      string
		wantStatus int
		wantErr    string
	}{
		{"unsupported response_type", "response_type=token", fiber.StatusBadRequest, exceptions.OAuthErrorUnsupportedResponseType},
		{"missing params for code", "response_type=code&redirect_uri=https://evil.example/cb", fiber.StatusBadRequest, exceptions.OAuthErrorInvalidRequest},
		{"invalid provider for code", "response_type=code&client_id=c1&provider=unknown&redirect_uri=https://app.example/cb&code_challenge=abc&state=s1", fiber.StatusBadRequest, exceptions.OAuthErrorInvalidRequest},
		{"invalid redirect_uri for code", "response_type=code&client_id=c1&provider=google&redirect_uri=not-a-uri&code_challenge=abc&state=s1", fiber.StatusBadRequest, exceptions.OAuthErrorInvalidRequest},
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

	t.Run("authorization_code mismatched client_id returns invalid_client", func(t *testing.T) {
		app := newTestUsersOAuthApp(ctrl, true, &tokens.AppClaims{ClientID: "registered-app", Version: 1})
		form := url.Values{
			"grant_type":    {"authorization_code"},
			"client_id":     {"different-app"},
			"code":          {"some-code"},
			"code_verifier": {"some-verifier"},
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
