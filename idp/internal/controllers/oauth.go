// Copyright (c) 2025 Afonso Barracha
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

package controllers

import (
	"encoding/json"
	"fmt"
	"log/slog"
	"net/url"

	"github.com/gofiber/fiber/v3"

	"github.com/tugascript/devlogs/idp/internal/controllers/bodies"
	"github.com/tugascript/devlogs/idp/internal/controllers/params"
	"github.com/tugascript/devlogs/idp/internal/exceptions"
	"github.com/tugascript/devlogs/idp/internal/services"
	"github.com/tugascript/devlogs/idp/internal/utils"
)

const (
	oauthLocation string = "oauth"

	publicJWKsCacheControl string = "public, max-age=300, must-revalidate"
)

func formatAccountRedirectURL(backendDomain, provider string) string {
	return fmt.Sprintf("https://%s/v1/auth/oauth2/%s/callback", backendDomain, provider)
}

func (c *Controllers) errorCallback(logger *slog.Logger, ctx fiber.Ctx, state string, errStr string) error {
	qPrams := make(url.Values)
	qPrams.Add("error", errStr)
	if state != "" {
		qPrams.Add("state", state)
	}

	qPrams.Add("iss", fmt.Sprintf("https://%s", c.backendDomain))
	ctx.Set(fiber.HeaderCacheControl, cacheControlNoStore)
	logResponse(logger, ctx, fiber.StatusFound)
	return ctx.Redirect().Status(fiber.StatusFound).To(
		fmt.Sprintf("https://%s/auth/callback?error=%s", c.frontendDomain, qPrams.Encode()),
	)
}

func (c *Controllers) serviceErrorCallback(
	logger *slog.Logger,
	ctx fiber.Ctx,
	state string,
	serviceErr *exceptions.ServiceError,
) error {
	switch serviceErr.Code {
	case exceptions.CodeUnauthorized, exceptions.CodeForbidden:
		return c.errorCallback(logger, ctx, state, exceptions.OAuthErrorAccessDenied)
	case exceptions.CodeNotFound, exceptions.CodeValidation:
		return c.errorCallback(logger, ctx, state, exceptions.OAuthErrorInvalidRequest)
	default:
		return c.errorCallback(logger, ctx, state, exceptions.OAuthErrorServerError)
	}
}

func (c *Controllers) AccountOAuthURL(ctx fiber.Ctx) error {
	requestID := getRequestID(ctx)
	logger := c.buildLogger(requestID, oauthLocation, "AccountOAuthURL")
	logRequest(logger, ctx)

	qPrms := params.OAuthQueryParams{
		ClientID:        ctx.Query("client_id"),
		ResponseType:    ctx.Query("response_type"),
		Challenge:       ctx.Query("code_challenge"),
		ChallengeMethod: ctx.Query("code_challenge_method"),
		State:           ctx.Query("state"),
	}
	if err := c.validate.StructCtx(ctx.Context(), qPrms); err != nil {
		return c.errorCallback(logger, ctx, qPrms.State, exceptions.OAuthErrorInvalidRequest)
	}

	oAuthURL, serviceErr := c.services.AccountOAuthURL(ctx.Context(), services.AccountOAuthURLOptions{
		RequestID:       requestID,
		Provider:        qPrms.ClientID,
		RedirectURL:     formatAccountRedirectURL(c.backendDomain, qPrms.ClientID),
		Challenge:       qPrms.Challenge,
		ChallengeMethod: qPrms.ChallengeMethod,
		State:           qPrms.State,
	})
	if serviceErr != nil {
		return c.serviceErrorCallback(logger, ctx, qPrms.State, serviceErr)
	}

	logResponse(logger, ctx, fiber.StatusFound)
	return ctx.Redirect().Status(fiber.StatusFound).To(oAuthURL)
}

func sanitizeOAuthCallbackError(raw string) string {
	switch raw {
	case "":
		return exceptions.OAuthErrorInvalidRequest
	case exceptions.OAuthErrorInvalidRequest,
		exceptions.OAuthErrorUnauthorizedClient,
		exceptions.OAuthErrorAccessDenied,
		exceptions.OAuthErrorUnsupportedResponseType,
		exceptions.OAuthErrorInvalidScope,
		exceptions.OAuthErrorServerError,
		"temporarily_unavailable":
		return raw
	default:
		return exceptions.OAuthErrorAccessDenied
	}
}

func (c *Controllers) redirectOAuthCallback(logger *slog.Logger, ctx fiber.Ctx, result services.OAuthCallbackResult) error {
	target := fmt.Sprintf("https://%s/auth/callback?%s", c.frontendDomain, result.QueryParams)
	if result.RedirectURI != "" {
		callback, err := url.Parse(result.RedirectURI)
		if err != nil {
			return oauthErrorResponse(logger, ctx, exceptions.OAuthErrorInvalidRedirectURI)
		}
		existing := callback.Query()
		if parsedParams, err := url.ParseQuery(result.QueryParams); err == nil {
			for k, values := range parsedParams {
				if len(values) > 0 {
					existing.Set(k, values[0])
				}
			}
		}
		callback.RawQuery = existing.Encode()
		target = callback.String()
	}

	ctx.Set(fiber.HeaderCacheControl, cacheControlNoStore)
	logResponse(logger, ctx, fiber.StatusFound)
	return ctx.Redirect().Status(fiber.StatusFound).To(target)
}

func (c *Controllers) redirectUserOAuthError(logger *slog.Logger, ctx fiber.Ctx, result services.OAuthCallbackResult, errStr string) error {
	qParams := make(url.Values)
	qParams.Add("error", errStr)
	if result.RequestState != "" {
		qParams.Add("state", result.RequestState)
	}
	qParams.Add("iss", fmt.Sprintf("https://%s.%s", result.AccountUsername, utils.ProcessURL(c.backendDomain)))
	return c.redirectOAuthCallback(logger, ctx, services.OAuthCallbackResult{
		RedirectURI: result.RedirectURI,
		QueryParams: qParams.Encode(),
	})
}

func (c *Controllers) oauthCallbackServiceError(
	logger *slog.Logger,
	ctx fiber.Ctx,
	result services.OAuthCallbackResult,
	fallbackState string,
	serviceErr *exceptions.ServiceError,
) error {
	if result.RedirectURI == "" {
		return c.serviceErrorCallback(logger, ctx, fallbackState, serviceErr)
	}
	switch serviceErr.Code {
	case exceptions.CodeUnauthorized, exceptions.CodeForbidden:
		return c.redirectUserOAuthError(logger, ctx, result, exceptions.OAuthErrorAccessDenied)
	case exceptions.CodeNotFound, exceptions.CodeValidation:
		return c.redirectUserOAuthError(logger, ctx, result, exceptions.OAuthErrorInvalidRequest)
	default:
		return c.redirectUserOAuthError(logger, ctx, result, exceptions.OAuthErrorServerError)
	}
}

func (c *Controllers) AccountOAuthCallback(ctx fiber.Ctx) error {
	requestID := getRequestID(ctx)
	logger := c.buildLogger(requestID, oauthLocation, "AccountOAuthCallback")
	logRequest(logger, ctx)

	urlParams := params.OAuthURLParams{Provider: ctx.Params("provider")}
	if err := c.validate.StructCtx(ctx.Context(), urlParams); err != nil {
		return validateURLParamsErrorResponse(logger, ctx, err)
	}

	qPrms := params.OAuthCallbackQueryParams{
		Code:  ctx.Query("code"),
		State: ctx.Query("state"),
	}
	if err := c.validate.StructCtx(ctx.Context(), &qPrms); err != nil {
		errQuery := sanitizeOAuthCallbackError(ctx.Query("error"))
		if qPrms.State != "" {
			if result := c.services.ResolveOAuthErrorCallback(ctx.Context(), services.ResolveOAuthErrorCallbackOptions{
				RequestID: requestID,
				Provider:  urlParams.Provider,
				State:     qPrms.State,
			}); result.RedirectURI != "" {
				return c.redirectUserOAuthError(logger, ctx, result, errQuery)
			}
		}
		return c.errorCallback(logger, ctx, qPrms.State, errQuery)
	}

	result, serviceErr := c.services.ExtLoginAccount(ctx.Context(), services.ExtLoginAccountOptions{
		RequestID:     requestID,
		Provider:      urlParams.Provider,
		Code:          qPrms.Code,
		State:         qPrms.State,
		RedirectURL:   formatAccountRedirectURL(c.backendDomain, urlParams.Provider),
		BackendDomain: c.backendDomain,
	})
	if serviceErr != nil {
		return c.oauthCallbackServiceError(logger, ctx, result, qPrms.State, serviceErr)
	}

	return c.redirectOAuthCallback(logger, ctx, result)
}

func (c *Controllers) AccountAppleCallback(ctx fiber.Ctx) error {
	requestID := getRequestID(ctx)
	logger := c.buildLogger(requestID, oauthLocation, "AccountAppleCallback")
	logRequest(logger, ctx)

	if !isFormURLEncodedContentType(ctx.Get(fiber.HeaderContentType)) {
		return c.errorCallback(logger, ctx, "", exceptions.OAuthErrorInvalidRequest)
	}

	body := new(bodies.AppleLoginBody)
	if err := ctx.Bind().Body(body); err != nil {
		return c.errorCallback(logger, ctx, body.State, exceptions.OAuthErrorInvalidRequest)
	}
	if err := c.validate.StructCtx(ctx.Context(), body); err != nil {
		errQuery := sanitizeOAuthCallbackError(ctx.FormValue("error"))
		if body.State != "" {
			if result := c.services.ResolveOAuthErrorCallback(ctx.Context(), services.ResolveOAuthErrorCallbackOptions{
				RequestID: requestID,
				Provider:  services.AuthProviderApple,
				State:     body.State,
			}); result.RedirectURI != "" {
				return c.redirectUserOAuthError(logger, ctx, result, errQuery)
			}
		}
		return c.errorCallback(logger, ctx, body.State, errQuery)
	}

	user := new(bodies.AppleUser)
	if err := json.Unmarshal([]byte(body.User), user); err != nil {
		return c.errorCallback(logger, ctx, body.State, exceptions.OAuthErrorInvalidScope)
	}
	if err := c.validate.StructCtx(ctx.Context(), user); err != nil {
		logger.WarnContext(ctx.Context(), "Failed to parse apple user data")
		return c.errorCallback(logger, ctx, body.State, exceptions.OAuthErrorInvalidScope)
	}

	result, serviceErr := c.services.AppleLoginAccount(ctx.Context(), services.AppleLoginAccountOptions{
		RequestID:     requestID,
		FirstName:     user.Name.FirstName,
		LastName:      user.Name.LastName,
		Email:         user.Email,
		Code:          body.Code,
		State:         body.State,
		BackendDomain: c.backendDomain,
	})
	if serviceErr != nil {
		return c.oauthCallbackServiceError(logger, ctx, result, body.State, serviceErr)
	}

	return c.redirectOAuthCallback(logger, ctx, result)
}

func oauthErrorResponseMapper(logger *slog.Logger, ctx fiber.Ctx, serviceErr *exceptions.ServiceError) error {
	switch serviceErr.Code {
	case exceptions.CodeUnauthorized:
		return oauthErrorResponse(logger, ctx, exceptions.OAuthErrorAccessDenied)
	case exceptions.CodeValidation:
		return oauthErrorResponse(logger, ctx, exceptions.OAuthErrorInvalidGrant)
	case exceptions.CodeForbidden:
		return oauthErrorResponse(logger, ctx, exceptions.OAuthErrorUnauthorizedClient)
	default:
		return oauthErrorResponse(logger, ctx, exceptions.OAuthErrorServerError)
	}
}

func oauthClientCredentialsErrorResponse(logger *slog.Logger, ctx fiber.Ctx, serviceErr *exceptions.ServiceError) error {
	switch serviceErr.Code {
	case exceptions.CodeUnauthorized:
		return oauthErrorResponse(logger, ctx, exceptions.OAuthErrorAccessDenied)
	case exceptions.CodeValidation:
		return oauthErrorResponse(logger, ctx, exceptions.OAuthErrorInvalidRequest)
	case exceptions.CodeForbidden:
		return oauthErrorResponse(logger, ctx, exceptions.OAuthErrorUnauthorizedClient)
	default:
		return oauthErrorResponse(logger, ctx, exceptions.OAuthErrorServerError)
	}
}

func (c *Controllers) accountAuthorizationCodeToken(ctx fiber.Ctx, requestID string) error {
	logger := c.buildLogger(requestID, oauthLocation, "accountAuthorizationCodeToken")

	body := bodies.OAuthCodeLoginBody{
		ClientID:     ctx.FormValue("client_id"),
		GrantType:    ctx.FormValue("grant_type"),
		Code:         ctx.FormValue("code"),
		CodeVerifier: ctx.FormValue("code_verifier"),
	}
	if err := c.validate.StructCtx(ctx.Context(), &body); err != nil {
		return oauthErrorResponse(logger, ctx, exceptions.OAuthErrorInvalidRequest)
	}

	authDTO, serviceErr := c.services.OAuthLoginAccount(ctx.Context(), services.OAuthLoginAccountOptions{
		RequestID:         requestID,
		Code:              body.Code,
		ChallengeVerifier: body.CodeVerifier,
		Provider:          body.ClientID,
		IPAddress:         ctx.IP(),
		UserAgent:         ctx.Get(fiber.HeaderUserAgent),
	})
	if serviceErr != nil {
		return oauthErrorResponseMapper(logger, ctx, serviceErr)
	}

	if authDTO.RefreshToken != "" {
		c.saveAccountRefreshCookie(ctx, authDTO.RefreshToken)
	}

	ctx.Set(fiber.HeaderCacheControl, cacheControlNoStore)
	logResponse(logger, ctx, fiber.StatusOK)
	return ctx.Status(fiber.StatusOK).JSON(&authDTO)
}

func (c *Controllers) accountRefreshToken(ctx fiber.Ctx, requestID string) error {
	logger := c.buildLogger(requestID, oauthLocation, "accountRefreshToken")

	body := bodies.GrantRefreshTokenBody{
		GrantType:    ctx.FormValue("grant_type"),
		RefreshToken: ctx.FormValue("refresh_token"),
	}
	if err := c.validate.StructCtx(ctx.Context(), &body); err != nil {
		return oauthErrorResponse(logger, ctx, exceptions.OAuthErrorInvalidRequest)
	}

	authDTO, serviceErr := c.services.RefreshTokenAccount(ctx.Context(), services.RefreshTokenAccountOptions{
		RequestID:    requestID,
		RefreshToken: body.RefreshToken,
		IPAddress:    ctx.IP(),
		UserAgent:    ctx.Get(fiber.HeaderUserAgent),
	})
	if serviceErr != nil {
		return oauthErrorResponseMapper(logger, ctx, serviceErr)
	}

	c.saveAccountRefreshCookie(ctx, authDTO.RefreshToken)
	ctx.Set(fiber.HeaderCacheControl, cacheControlNoStore)
	logResponse(logger, ctx, fiber.StatusOK)
	return ctx.Status(fiber.StatusOK).JSON(&authDTO)
}

func (c *Controllers) accountJWTBearer(ctx fiber.Ctx, requestID string) error {
	logger := c.buildLogger(requestID, oauthLocation, "accountJWTBearer")

	body := bodies.JWTGrantBody{
		GrantType: ctx.FormValue("grant_type"),
		Scope:     ctx.FormValue("scope"),
		Assertion: ctx.FormValue("assertion"),
	}
	if err := c.validate.StructCtx(ctx.Context(), &body); err != nil {
		return oauthErrorResponse(logger, ctx, exceptions.OAuthErrorInvalidRequest)
	}

	scopes, serviceErr := c.services.ProcessAccountCredentialsScope(
		ctx.Context(),
		services.ProcessAccountCredentialsScopeOptions{
			RequestID: requestID,
			Scope:     body.Scope,
		},
	)
	if serviceErr != nil {
		return oauthErrorResponse(logger, ctx, exceptions.OAuthErrorInvalidScope)
	}

	authDTO, serviceErr := c.services.JWTBearerAccountLogin(ctx.Context(), services.JWTBearerAccountLoginOptions{
		RequestID:     requestID,
		Token:         body.Assertion,
		Scopes:        scopes,
		BackendDomain: c.backendDomain,
	})
	if serviceErr != nil {
		return oauthClientCredentialsErrorResponse(logger, ctx, serviceErr)
	}

	ctx.Set(fiber.HeaderCacheControl, cacheControlNoStore)
	logResponse(logger, ctx, fiber.StatusOK)
	return ctx.Status(fiber.StatusOK).JSON(&authDTO)
}

func (c *Controllers) accountClientCredentials(ctx fiber.Ctx, requestID string) error {
	logger := c.buildLogger(requestID, oauthLocation, "accountClientCredentials")

	baseBody := bodies.ClientCredentialsBaseBody{
		GrantType: ctx.FormValue("grant_type"),
		Scope:     ctx.FormValue("scope"),
	}
	if err := c.validate.StructCtx(ctx.Context(), &baseBody); err != nil {
		return oauthErrorResponse(logger, ctx, exceptions.OAuthErrorInvalidRequest)
	}

	scopes, serviceErr := c.services.ProcessAccountCredentialsScope(
		ctx.Context(),
		services.ProcessAccountCredentialsScopeOptions{
			RequestID: requestID,
			Scope:     baseBody.Scope,
		},
	)
	if serviceErr != nil {
		return oauthErrorResponse(logger, ctx, exceptions.OAuthErrorInvalidScope)
	}

	clientAssertionType := ctx.FormValue("client_assertion_type")
	if clientAssertionType != "" {
		body := bodies.ClientCredentialsJWTBody{
			ClientAssertion:     ctx.FormValue("client_assertion"),
			ClientAssertionType: clientAssertionType,
		}

		if err := c.validate.StructCtx(ctx.Context(), &body); err != nil {
			return oauthErrorResponse(logger, ctx, exceptions.OAuthErrorInvalidRequest)
		}

		authDTO, serviceErr := c.services.JWTBearerAccountLogin(ctx.Context(), services.JWTBearerAccountLoginOptions{
			RequestID:     requestID,
			Token:         body.ClientAssertion,
			Scopes:        scopes,
			BackendDomain: c.backendDomain,
		})
		if serviceErr != nil {
			return oauthClientCredentialsErrorResponse(logger, ctx, serviceErr)
		}

		ctx.Set(fiber.HeaderCacheControl, cacheControlNoStore)
		logResponse(logger, ctx, fiber.StatusOK)
		return ctx.Status(fiber.StatusOK).JSON(&authDTO)
	}

	body := bodies.ClientCredentialsBody{
		Audience:     ctx.FormValue("audience"),
		ClientID:     ctx.FormValue("client_id"),
		ClientSecret: ctx.FormValue("client_secret"),
	}
	if err := c.validate.StructCtx(ctx.Context(), &body); err != nil {
		return oauthErrorResponse(logger, ctx, exceptions.OAuthErrorInvalidRequest)
	}
	if body.Audience != "" &&
		utils.IsValidURL(body.Audience) &&
		utils.ProcessURL(body.Audience) != fmt.Sprintf("https://%s", c.backendDomain) {
		return oauthErrorResponse(logger, ctx, exceptions.OAuthErrorAccessDenied)
	}

	clientID, clientSecret, authMethod, serviceErr := c.services.ProcessClientCredentialsLoginData(
		ctx.Context(),
		services.ProcessClientCredentialsLoginDataOptions{
			RequestID:    requestID,
			ClientID:     body.ClientID,
			ClientSecret: body.ClientSecret,
			AuthHeader:   ctx.Get("Authorization"),
		},
	)
	if serviceErr != nil {
		return oauthClientCredentialsErrorResponse(logger, ctx, serviceErr)
	}

	authDTO, serviceErr := c.services.ClientCredentialsAccountLogin(
		ctx.Context(),
		services.ClientCredentialsAccountLoginOptions{
			RequestID:    requestID,
			ClientID:     clientID,
			ClientSecret: clientSecret,
			Scopes:       scopes,
			AuthMethod:   authMethod,
		},
	)
	if serviceErr != nil {
		return oauthClientCredentialsErrorResponse(logger, ctx, serviceErr)
	}

	ctx.Set(fiber.HeaderCacheControl, cacheControlNoStore)
	logResponse(logger, ctx, fiber.StatusOK)
	return ctx.Status(fiber.StatusOK).JSON(&authDTO)
}

func (c *Controllers) AccountOAuthToken(ctx fiber.Ctx) error {
	requestID := getRequestID(ctx)
	logger := c.buildLogger(requestID, oauthLocation, "AccountOAuthToken")
	logRequest(logger, ctx)

	if ctx.Get(fiber.HeaderContentType) != "application/x-www-form-urlencoded" {
		return oauthErrorResponse(logger, ctx, exceptions.OAuthErrorInvalidRequest)
	}

	grantType := ctx.FormValue("grant_type")
	switch grantType {
	case grantTypeRefresh:
		return c.accountRefreshToken(ctx, requestID)
	case grantTypeAuthorization:
		return c.accountAuthorizationCodeToken(ctx, requestID)
	case grantTypeJwtBearer:
		return c.accountJWTBearer(ctx, requestID)
	case grantTypeClientCredentials:
		return c.accountClientCredentials(ctx, requestID)
	default:
		logger.WarnContext(ctx.Context(), "Unsupported grant_type", "grantType", grantType)
		return oauthErrorResponse(logger, ctx, exceptions.OAuthErrorUnsupportedGrantType)
	}
}

func (c *Controllers) GlobalOAuthPublicJWKs(ctx fiber.Ctx) error {
	requestID := getRequestID(ctx)
	logger := c.buildLogger(requestID, oauthLocation, "GlobalOAuthPublicJWKs")
	logRequest(logger, ctx)

	etag, jwksDTO, serviceErr := c.services.GetGlobalPublicJWKs(ctx.Context(), requestID)
	if serviceErr != nil {
		return serviceErrorResponse(logger, ctx, serviceErr)
	}

	if match := ctx.Get(fiber.HeaderIfNoneMatch); match == etag {
		logResponse(logger, ctx, fiber.StatusNotModified)
		return ctx.SendStatus(fiber.StatusNotModified)
	}

	ctx.Set(fiber.HeaderCacheControl, publicJWKsCacheControl)
	ctx.Set(fiber.HeaderETag, etag)
	logResponse(logger, ctx, fiber.StatusOK)
	return ctx.Status(fiber.StatusOK).JSON(&jwksDTO)
}
