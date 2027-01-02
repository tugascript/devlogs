// Copyright (c) 2025 Afonso Barracha
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

package controllers

import (
	"encoding/base64"
	"fmt"
	"log/slog"
	"mime"
	"net/url"
	"slices"
	"strings"

	"github.com/gofiber/fiber/v3"

	"github.com/tugascript/devlogs/idp/internal/controllers/bodies"
	"github.com/tugascript/devlogs/idp/internal/controllers/params"
	"github.com/tugascript/devlogs/idp/internal/controllers/paths"
	"github.com/tugascript/devlogs/idp/internal/exceptions"
	"github.com/tugascript/devlogs/idp/internal/providers/tokens"
	"github.com/tugascript/devlogs/idp/internal/services"
	"github.com/tugascript/devlogs/idp/internal/services/dtos"
	"github.com/tugascript/devlogs/idp/internal/utils"
)

const usersOAuthLocation string = "users_oauth"

func isFormURLEncodedContentType(contentType string) bool {
	mediaType, _, err := mime.ParseMediaType(contentType)
	return err == nil && mediaType == "application/x-www-form-urlencoded"
}

func isValidPKCES256Challenge(challenge string) bool {
	if len(challenge) != 43 {
		return false
	}
	decoded, err := base64.RawURLEncoding.DecodeString(challenge)
	return err == nil && len(decoded) == 32
}

func isValidPKCECodeVerifier(verifier string) bool {
	if len(verifier) < 43 || len(verifier) > 128 {
		return false
	}
	for i := range len(verifier) {
		ch := verifier[i]
		isUnreserved := (ch >= 'A' && ch <= 'Z') ||
			(ch >= 'a' && ch <= 'z') ||
			(ch >= '0' && ch <= '9') ||
			ch == '-' || ch == '.' || ch == '_' || ch == '~'
		if !isUnreserved {
			return false
		}
	}
	return true
}

func userOAuthAuthErrorResponse(logger *slog.Logger, ctx fiber.Ctx, serviceErr *exceptions.ServiceError) error {
	switch serviceErr.Code {
	case exceptions.OAuthErrorInvalidRedirectURI:
		return oauthErrorResponse(logger, ctx, exceptions.OAuthErrorInvalidRedirectURI, serviceErr.Message)
	case exceptions.CodeValidation:
		return oauthErrorResponse(logger, ctx, exceptions.OAuthErrorInvalidRequest)
	case exceptions.CodeUnauthorized, exceptions.OAuthErrorInvalidClient:
		return oauthErrorResponse(logger, ctx, exceptions.OAuthErrorInvalidClient)
	case exceptions.CodeForbidden:
		return oauthErrorResponse(logger, ctx, exceptions.OAuthErrorUnauthorizedClient)
	default:
		return oauthErrorResponse(logger, ctx, exceptions.OAuthErrorServerError)
	}
}

func userOAuthTokenErrorResponse(logger *slog.Logger, ctx fiber.Ctx, serviceErr *exceptions.ServiceError) error {
	switch serviceErr.Code {
	case exceptions.OAuthErrorInvalidGrant, exceptions.CodeValidation:
		return oauthErrorResponse(logger, ctx, exceptions.OAuthErrorInvalidGrant)
	case exceptions.OAuthErrorInvalidClient, exceptions.CodeUnauthorized:
		return oauthErrorResponse(logger, ctx, exceptions.OAuthErrorInvalidClient)
	case exceptions.CodeForbidden:
		return oauthErrorResponse(logger, ctx, exceptions.OAuthErrorUnauthorizedClient)
	default:
		return oauthErrorResponse(logger, ctx, exceptions.OAuthErrorServerError)
	}
}

type saveUserOAuthRefreshCookieOptions struct {
	clientID            string
	refreshToken        string
	refreshTokenIdleTtl int32
}

func (c *Controllers) saveUserOAuthRefreshCookie(ctx fiber.Ctx, opts saveUserOAuthRefreshCookieOptions) {
	// Hash client_id so CIMD URLs produce RFC 6265-safe cookie names, and omit
	// Domain so tenant user cookies stay host-only on the tenant subdomain.
	ctx.Cookie(&fiber.Cookie{
		Name:     fmt.Sprintf("%s_%s%s", c.cookieName, utils.Sha256HashHex(opts.clientID)[:16], refreshCookieSuffix),
		Value:    opts.refreshToken,
		Path:     paths.V1,
		Secure:   true,
		HTTPOnly: true,
		SameSite: fiber.CookieSameSiteNoneMode,
		MaxAge:   int(opts.refreshTokenIdleTtl),
	})
}

func (c *Controllers) AccountDistributedOAuthPublicJWKs(ctx fiber.Ctx) error {
	requestID := getRequestID(ctx)
	logger := c.buildLogger(requestID, usersOAuthLocation, "AccountDistributedOAuthPublicJWKs")
	logRequest(logger, ctx)

	_, accountID, serviceErr := getHostAccount(ctx)
	if serviceErr != nil {
		return serviceErrorResponse(logger, ctx, serviceErr)
	}

	etag, jwksDTO, serviceErr := c.services.GetAndCacheAccountDistributedJWK(
		ctx.Context(),
		services.GetAndCacheAccountDistributedJWKOptions{
			RequestID: requestID,
			AccountID: accountID,
		},
	)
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

type implicitAuthorizationQuery struct {
	ClientID     string `validate:"required,min=1"`
	ResponseType string `validate:"required,eq=id_token"`
	RedirectURI  string `validate:"required,uri"`
	Scope        string `validate:"required,min=1"`
	State        string `validate:"omitempty,min=1"`
	Nonce        string `validate:"required,min=1"`
}

func (c *Controllers) appOAuthImplicitAuthorization(ctx fiber.Ctx, requestID string) error {
	logger := c.buildLogger(requestID, usersOAuthLocation, "appOAuthImplicitAuthorization")

	accountUsername, accountID, serviceErr := getHostAccount(ctx)
	if serviceErr != nil {
		return oauthErrorResponse(logger, ctx, exceptions.OAuthErrorInvalidRequest)
	}

	query := implicitAuthorizationQuery{
		ClientID:     ctx.Query("client_id"),
		ResponseType: ctx.Query("response_type"),
		RedirectURI:  ctx.Query("redirect_uri"),
		Scope:        ctx.Query("scope"),
		State:        ctx.Query("state"),
		Nonce:        ctx.Query("nonce"),
	}
	if err := c.validate.StructCtx(ctx.Context(), query); err != nil {
		return oauthErrorResponse(logger, ctx, exceptions.OAuthErrorInvalidRequest)
	}
	if !slices.Contains(strings.Fields(query.Scope), "openid") {
		return oauthErrorResponse(logger, ctx, exceptions.OAuthErrorInvalidScope)
	}

	userClaims, appClaims, _, serviceErr := c.services.ProcessUserAuthHeader(ctx.Context(), services.ProcessUserAuthHeaderOptions{
		RequestID:  requestID,
		AuthHeader: ctx.Get("Authorization"),
		AccountID:  accountID,
		TokenType:  tokens.AuthTokenTypeAccess,
	})
	if serviceErr != nil {
		return oauthErrorResponse(logger, ctx, exceptions.OAuthErrorInvalidToken)
	}

	idToken, serviceErr := c.services.ImplicitOAuthAuthorization(ctx.Context(), services.ImplicitOAuthAuthorizationOptions{
		RequestID:       requestID,
		AccountID:       accountID,
		AccountUsername: accountUsername,
		BackendDomain:   c.backendDomain,
		ClientID:        query.ClientID,
		RedirectURI:     query.RedirectURI,
		Nonce:           query.Nonce,
		UserClaims:      userClaims,
		AppClaims:       appClaims,
	})
	if serviceErr != nil {
		switch serviceErr.Code {
		case exceptions.CodeUnauthorized:
			return oauthErrorResponse(logger, ctx, exceptions.OAuthErrorInvalidToken)
		case exceptions.CodeForbidden:
			return oauthErrorResponse(logger, ctx, exceptions.OAuthErrorUnauthorizedClient)
		default:
			return oauthErrorResponse(logger, ctx, exceptions.OAuthErrorServerError)
		}
	}

	callback, err := url.Parse(query.RedirectURI)
	if err != nil {
		return oauthErrorResponse(logger, ctx, exceptions.OAuthErrorInvalidRedirectURI)
	}
	fragment := url.Values{"id_token": {idToken}}
	if query.State != "" {
		fragment.Set("state", query.State)
	}
	callback.Fragment = fragment.Encode()

	ctx.Set(fiber.HeaderCacheControl, "no-store")
	ctx.Set(fiber.HeaderPragma, "no-cache")
	logResponse(logger, ctx, fiber.StatusFound)
	return ctx.Redirect().Status(fiber.StatusFound).To(callback.String())
}

func (c *Controllers) userPasswordToken(ctx fiber.Ctx, requestID string) error {
	logger := c.buildLogger(requestID, usersOAuthLocation, "userPasswordToken")

	accountUsername, accountID, serviceErr := getHostAccount(ctx)
	if serviceErr != nil {
		return oauthErrorResponse(logger, ctx, exceptions.OAuthErrorInvalidRequest)
	}

	appClaims, serviceErr := getAppClaims(ctx)
	if serviceErr != nil {
		return oauthErrorResponse(logger, ctx, exceptions.OAuthErrorInvalidToken)
	}

	body := bodies.UserOAuthPasswordBody{
		GrantType:       ctx.FormValue("grant_type"),
		UsernameOrEmail: ctx.FormValue("username_or_email"),
		Password:        ctx.FormValue("password"),
	}
	if err := c.validate.StructCtx(ctx.Context(), &body); err != nil {
		return oauthErrorResponse(logger, ctx, exceptions.OAuthErrorInvalidRequest)
	}

	authDTO, serviceErr := c.services.LoginUser(ctx.Context(), services.LoginUserOptions{
		RequestID:       requestID,
		AccountID:       accountID,
		AccountUsername: accountUsername,
		AppClientID:     appClaims.ClientID,
		AppVersion:      appClaims.Version,
		UsernameOrEmail: body.UsernameOrEmail,
		Password:        body.Password,
	})
	if serviceErr != nil {
		return oauthErrorResponseMapper(logger, ctx, serviceErr)
	}

	ctx.Set(fiber.HeaderCacheControl, cacheControlNoStore)
	logResponse(logger, ctx, fiber.StatusOK)
	return ctx.Status(fiber.StatusOK).JSON(&authDTO)
}

func (c *Controllers) resolveUserTokenClient(
	ctx fiber.Ctx,
	logger *slog.Logger,
	formClientID string,
	requireClientID bool,
) (clientID string, appVersion int32, hasAppClaims bool, ok bool) {
	appClaims, appErr := getAppClaims(ctx)
	hasAppClaims = appErr == nil
	if requireClientID && !hasAppClaims && formClientID == "" {
		_ = oauthErrorResponse(logger, ctx, exceptions.OAuthErrorInvalidToken)
		return "", 0, false, false
	}
	if hasAppClaims && (!requireClientID || formClientID != "") && formClientID != appClaims.ClientID {
		_ = oauthErrorResponse(logger, ctx, exceptions.OAuthErrorInvalidClient)
		return "", 0, false, false
	}
	clientID = formClientID
	if hasAppClaims {
		clientID = appClaims.ClientID
	}
	return clientID, appClaims.Version, hasAppClaims, true
}

func (c *Controllers) writeUserTokenResponse(
	logger *slog.Logger,
	ctx fiber.Ctx,
	clientID string,
	authDTO *dtos.AuthDTO,
) error {
	if authDTO.RefreshToken != "" {
		c.saveUserOAuthRefreshCookie(ctx, saveUserOAuthRefreshCookieOptions{
			clientID:            clientID,
			refreshToken:        authDTO.RefreshToken,
			refreshTokenIdleTtl: int32(c.services.GetRefreshTTL()),
		})
	}
	ctx.Set(fiber.HeaderCacheControl, cacheControlNoStore)
	logResponse(logger, ctx, fiber.StatusOK)
	return ctx.Status(fiber.StatusOK).JSON(authDTO)
}

func (c *Controllers) userRefreshToken(ctx fiber.Ctx, requestID string) error {
	logger := c.buildLogger(requestID, usersOAuthLocation, "userRefreshToken")

	accountUsername, accountID, serviceErr := getHostAccount(ctx)
	if serviceErr != nil {
		return oauthErrorResponse(logger, ctx, exceptions.OAuthErrorInvalidRequest)
	}

	body := bodies.UserOAuthRefreshBody{
		ClientID:            ctx.FormValue("client_id"),
		GrantType:           ctx.FormValue("grant_type"),
		RefreshToken:        ctx.FormValue("refresh_token"),
		ClientAssertionType: ctx.FormValue("client_assertion_type"),
		ClientAssertion:     ctx.FormValue("client_assertion"),
	}

	clientID, appVersion, hasAppClaims, ok := c.resolveUserTokenClient(ctx, logger, body.ClientID, true)
	if !ok {
		return nil
	}

	if err := c.validate.StructCtx(ctx.Context(), &body); err != nil {
		return oauthErrorResponse(logger, ctx, exceptions.OAuthErrorInvalidRequest)
	}

	authDTO, serviceErr := c.services.OAuthRefreshUser(ctx.Context(), services.OAuthRefreshUserOptions{
		RequestID:           requestID,
		AccountID:           accountID,
		AccountUsername:     accountUsername,
		AppClientID:         clientID,
		AppVersion:          appVersion,
		HasAppClaims:        hasAppClaims,
		Token:               body.RefreshToken,
		ClientAssertionType: body.ClientAssertionType,
		ClientAssertion:     body.ClientAssertion,
		BackendDomain:       c.backendDomain,
	})
	if serviceErr != nil {
		return userOAuthTokenErrorResponse(logger, ctx, serviceErr)
	}

	return c.writeUserTokenResponse(logger, ctx, clientID, &authDTO)
}

func (c *Controllers) UsersOAuthAuth(ctx fiber.Ctx) error {
	requestID := getRequestID(ctx)
	logger := c.buildLogger(requestID, usersOAuthLocation, "UsersOAuthAuth")
	logRequest(logger, ctx)

	switch ctx.Query("response_type") {
	case "id_token":
		return c.appOAuthImplicitAuthorization(ctx, requestID)
	case "code":
		return c.userOAuthAuthorizationCodeURL(ctx, requestID)
	default:
		return oauthErrorResponse(logger, ctx, exceptions.OAuthErrorUnsupportedResponseType)
	}
}

func (c *Controllers) userOAuthAuthorizationCodeURL(ctx fiber.Ctx, requestID string) error {
	logger := c.buildLogger(requestID, usersOAuthLocation, "userOAuthAuthorizationCodeURL")

	accountUsername, accountID, serviceErr := getHostAccount(ctx)
	if serviceErr != nil {
		return oauthErrorResponse(logger, ctx, exceptions.OAuthErrorInvalidRequest)
	}

	qPrms := params.UserOAuthQueryParams{
		ClientID:        ctx.Query("client_id"),
		Provider:        ctx.Query("provider"),
		ResponseType:    ctx.Query("response_type"),
		RedirectURI:     ctx.Query("redirect_uri"),
		Challenge:       ctx.Query("code_challenge"),
		ChallengeMethod: ctx.Query("code_challenge_method"),
		State:           ctx.Query("state"),
	}
	// Never redirect on invalid params since redirect_uri is not yet validated.
	if err := c.validate.StructCtx(ctx.Context(), qPrms); err != nil || !isValidPKCES256Challenge(qPrms.Challenge) {
		return oauthErrorResponse(logger, ctx, exceptions.OAuthErrorInvalidRequest)
	}

	oauthURL, serviceErr := c.services.UserOAuthURL(ctx.Context(), services.UserOAuthURLOptions{
		RequestID:           requestID,
		AccountID:           accountID,
		AccountUsername:     accountUsername,
		ClientID:            qPrms.ClientID,
		Provider:            qPrms.Provider,
		RedirectURI:         qPrms.RedirectURI,
		ProviderRedirectURL: formatAccountRedirectURL(c.backendDomain, qPrms.Provider),
		Challenge:           qPrms.Challenge,
		ChallengeMethod:     qPrms.ChallengeMethod,
		State:               qPrms.State,
	})
	if serviceErr != nil {
		return userOAuthAuthErrorResponse(logger, ctx, serviceErr)
	}

	ctx.Set(fiber.HeaderCacheControl, cacheControlNoStore)
	logResponse(logger, ctx, fiber.StatusFound)
	return ctx.Redirect().Status(fiber.StatusFound).To(oauthURL)
}

func (c *Controllers) userAuthorizationCodeToken(ctx fiber.Ctx, requestID string) error {
	logger := c.buildLogger(requestID, usersOAuthLocation, "userAuthorizationCodeToken")

	body := bodies.UserOAuthCodeLoginBody{
		ClientID:            ctx.FormValue("client_id"),
		GrantType:           ctx.FormValue("grant_type"),
		Code:                ctx.FormValue("code"),
		CodeVerifier:        ctx.FormValue("code_verifier"),
		RedirectURI:         ctx.FormValue("redirect_uri"),
		ClientAssertionType: ctx.FormValue("client_assertion_type"),
		ClientAssertion:     ctx.FormValue("client_assertion"),
	}
	if err := c.validate.StructCtx(ctx.Context(), &body); err != nil || !isValidPKCECodeVerifier(body.CodeVerifier) {
		return oauthErrorResponse(logger, ctx, exceptions.OAuthErrorInvalidRequest)
	}

	accountUsername, accountID, serviceErr := getHostAccount(ctx)
	if serviceErr != nil {
		return oauthErrorResponse(logger, ctx, exceptions.OAuthErrorInvalidRequest)
	}

	clientID, appVersion, hasAppClaims, ok := c.resolveUserTokenClient(ctx, logger, body.ClientID, false)
	if !ok {
		return nil
	}

	authDTO, servicesErr := c.services.OAuthLoginUser(
		ctx.Context(),
		services.OAuthLoginUserOptions{
			RequestID:           requestID,
			Code:                body.Code,
			ChallengeVerifier:   body.CodeVerifier,
			AccountID:           accountID,
			AccountUsername:     accountUsername,
			AppClientID:         clientID,
			AppVersion:          appVersion,
			HasAppClaims:        hasAppClaims,
			RedirectURI:         body.RedirectURI,
			ClientAssertionType: body.ClientAssertionType,
			ClientAssertion:     body.ClientAssertion,
			BackendDomain:       c.backendDomain,
		},
	)
	if servicesErr != nil {
		return userOAuthTokenErrorResponse(logger, ctx, servicesErr)
	}

	return c.writeUserTokenResponse(logger, ctx, clientID, &authDTO)
}

func (c *Controllers) UsersOAuthToken(ctx fiber.Ctx) error {
	requestID := getRequestID(ctx)
	logger := c.buildLogger(requestID, usersOAuthLocation, "UsersOAuthToken")
	logRequest(logger, ctx)

	if !isFormURLEncodedContentType(ctx.Get(fiber.HeaderContentType)) {
		return oauthErrorResponse(logger, ctx, exceptions.OAuthErrorInvalidRequest)
	}

	grantType := ctx.FormValue("grant_type")
	switch grantType {
	case grantTypePassword:
		return c.userPasswordToken(ctx, requestID)
	case grantTypeRefresh:
		return c.userRefreshToken(ctx, requestID)
	case grantTypeAuthorization:
		return c.userAuthorizationCodeToken(ctx, requestID)
	default:
		logger.WarnContext(ctx.Context(), "Unsupported grant_type", "grantType", grantType)
		return oauthErrorResponse(logger, ctx, exceptions.OAuthErrorUnsupportedGrantType)
	}
}
