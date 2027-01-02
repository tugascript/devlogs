// Copyright (c) 2025 Afonso Barracha
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

package controllers

import (
	"errors"
	"fmt"
	"strings"

	"github.com/gofiber/fiber/v3"
	"github.com/google/uuid"

	"github.com/tugascript/devlogs/idp/internal/exceptions"
	"github.com/tugascript/devlogs/idp/internal/providers/database"
	"github.com/tugascript/devlogs/idp/internal/providers/tokens"
	"github.com/tugascript/devlogs/idp/internal/services"
	"github.com/tugascript/devlogs/idp/internal/utils"
)

const middlewareLocation string = "middleware"

func (c *Controllers) UserAccessClaimsMiddleware(ctx fiber.Ctx) error {
	requestID := getRequestID(ctx)
	logger := c.buildLogger(requestID, middlewareLocation, "UserAccessClaimsMiddleware")

	authHeader := ctx.Get("Authorization")
	if authHeader == "" {
		return serviceErrorResponse(logger, ctx, exceptions.NewUnauthorizedError())
	}

	_, accountID, serviceErr := getHostAccount(ctx)
	if serviceErr != nil {
		return serviceErrorResponse(logger, ctx, serviceErr)
	}

	userClaims, appClaims, userScopes, serviceErr := c.services.ProcessUserAuthHeader(
		ctx.Context(),
		services.ProcessUserAuthHeaderOptions{
			RequestID:  requestID,
			AuthHeader: authHeader,
			AccountID:  accountID,
			TokenType:  tokens.AuthTokenTypeAccess,
		},
	)
	if serviceErr != nil {
		return serviceErrorResponse(logger, ctx, serviceErr)
	}

	ctx.Locals("user", userClaims)
	ctx.Locals("app", appClaims)
	ctx.Locals("userScopes", userScopes)
	return ctx.Next()
}

func (c *Controllers) User2FAClaimsMiddleware(ctx fiber.Ctx) error {
	requestID := getRequestID(ctx)
	logger := c.buildLogger(requestID, middlewareLocation, "User2FAClaimsMiddleware")

	authHeader := ctx.Get("Authorization")
	if authHeader == "" {
		return serviceErrorResponse(logger, ctx, exceptions.NewUnauthorizedError())
	}

	_, accountID, serviceErr := getHostAccount(ctx)
	if serviceErr != nil {
		return serviceErrorResponse(logger, ctx, serviceErr)
	}

	userClaims, appClaims, serviceErr := c.services.ProcessUserPurposeHeader(
		ctx.Context(),
		services.ProcessUserPurposeHeaderOptions{
			RequestID:  requestID,
			AuthHeader: authHeader,
			AccountID:  accountID,
			TokenType:  tokens.PurposeTokenTypeTwoFA,
		},
	)
	if serviceErr != nil {
		return serviceErrorResponse(logger, ctx, serviceErr)
	}

	ctx.Locals("user", userClaims)
	ctx.Locals("app", appClaims)
	return ctx.Next()
}

func (c *Controllers) AccountAccessClaimsMiddleware(ctx fiber.Ctx) error {
	logger := c.buildLogger(getRequestID(ctx), middlewareLocation, "AccountAccessClaimsMiddleware")
	authHeader := ctx.Get("Authorization")
	if authHeader == "" {
		return serviceErrorResponse(logger, ctx, exceptions.NewUnauthorizedError())
	}

	accountClaims, scopes, serviceErr := c.services.ProcessAccountAuthHeader(
		ctx.Context(),
		services.ProcessAuthHeaderOptions{
			RequestID:  getRequestID(ctx),
			AuthHeader: authHeader,
		},
	)
	if serviceErr != nil {
		return serviceErrorResponse(logger, ctx, serviceErr)
	}

	ctx.Locals("account", accountClaims)
	ctx.Locals("scopes", scopes)
	return ctx.Next()
}

func (c *Controllers) TwoFAAccessClaimsMiddleware(ctx fiber.Ctx) error {
	requestID := getRequestID(ctx)
	logger := c.buildLogger(getRequestID(ctx), middlewareLocation, "TwoFAAccessClaimsMiddleware")
	authHeader := ctx.Get("Authorization")
	if authHeader == "" {
		return serviceErrorResponse(logger, ctx, exceptions.NewUnauthorizedError())
	}

	accountClaims, twoFAType, serviceErr := c.services.Process2FAAuthHeader(
		ctx.Context(),
		services.ProcessAuthHeaderOptions{
			RequestID:  requestID,
			AuthHeader: authHeader,
		},
	)
	if serviceErr != nil {
		return serviceErrorResponse(logger, ctx, serviceErr)
	}

	ctx.Locals("account", accountClaims)
	ctx.Locals("twoFAType", twoFAType)
	return ctx.Next()
}

func (c *Controllers) AppAccessClaimsMiddleware(ctx fiber.Ctx) error {
	requestID := getRequestID(ctx)
	logger := c.buildLogger(requestID, middlewareLocation, "AppAccessClaimsMiddleware")

	authHeader := ctx.Get("Authorization")
	if authHeader == "" {
		return serviceErrorResponse(logger, ctx, exceptions.NewUnauthorizedError())
	}

	_, accountID, serviceErr := getHostAccount(ctx)
	if serviceErr != nil {
		return serviceErrorResponse(logger, ctx, serviceErr)
	}

	appClaims, serviceErr := c.services.ProcessAppAuthHeader(
		ctx.Context(),
		services.ProcessAppAuthHeaderOptions{
			RequestID:  requestID,
			AuthHeader: authHeader,
			AccountID:  accountID,
		},
	)
	if serviceErr != nil {
		return serviceErrorResponse(logger, ctx, serviceErr)
	}

	ctx.Locals("app", appClaims)
	return ctx.Next()
}

func (c *Controllers) AppAccessClaimsOptionalMiddleware(ctx fiber.Ctx) error {
	requestID := getRequestID(ctx)
	logger := c.buildLogger(requestID, middlewareLocation, "AppAccessClaimsOptionalMiddleware")

	authHeader := ctx.Get("Authorization")
	if authHeader == "" {
		return ctx.Next()
	}

	_, accountID, serviceErr := getHostAccount(ctx)
	if serviceErr != nil {
		return oauthErrorResponse(logger, ctx, exceptions.OAuthErrorInvalidRequest)
	}

	appClaims, serviceErr := c.services.ProcessAppAuthHeader(
		ctx.Context(),
		services.ProcessAppAuthHeaderOptions{
			RequestID:  requestID,
			AuthHeader: authHeader,
			AccountID:  accountID,
		},
	)
	if serviceErr != nil {
		return oauthErrorResponse(logger, ctx, exceptions.OAuthErrorInvalidToken)
	}

	ctx.Locals("app", appClaims)
	return ctx.Next()
}

func (c *Controllers) DynamicRegistrationIATMiddleware(ctx fiber.Ctx) error {
	requestID := getRequestID(ctx)
	logger := c.buildLogger(requestID, middlewareLocation, "DynamicRegistrationIATMiddleware")
	authHeader := ctx.Get("Authorization")

	if authHeader == "" {
		logger.InfoContext(ctx.Context(), "No Authorization header found")
		return bearerAuthenticationRequired(logger, ctx)
	}

	domain, accountClaims, serviceErr := c.services.ProcessAccountCredentialsRegistrationIATAuth(
		ctx.Context(),
		services.ProcessAccountCredentialsRegistrationIATAuthOptions{
			RequestID:    requestID,
			AuthHeader:   authHeader,
			IssuerDomain: c.backendDomain,
		},
	)

	if serviceErr != nil {
		logger.InfoContext(ctx.Context(), "Failed to process account credentials registration IAT auth", "serviceError", serviceErr)
		return oauthErrorResponse(logger, ctx, exceptions.OAuthErrorInvalidToken)
	}

	ctx.Locals("account", accountClaims)
	ctx.Locals("domain", domain)
	return ctx.Next()
}

func (c *Controllers) AppDynamicRegistrationIATMiddleware(ctx fiber.Ctx) error {
	requestID := getRequestID(ctx)
	logger := c.buildLogger(requestID, middlewareLocation, "AppDynamicRegistrationIATMiddleware")
	username, accountID, serviceErr := getHostAccount(ctx)
	if serviceErr != nil {
		logger.InfoContext(ctx.Context(), "Failed to get host account", "serviceError", serviceErr)
		return oauthErrorResponse(logger, ctx, exceptions.OAuthErrorServerError)
	}

	ctx.Locals("isAuthenticated", false)
	authHeader := ctx.Get("Authorization")
	if authHeader == "" {
		logger.InfoContext(ctx.Context(), "No Authorization header found, skipping app dynamic registration IAT middleware")
		return ctx.Next()
	}

	domain, accountClaims, serviceErr := c.services.ProcessAppDynamicRegistrationIATAuth(
		ctx.Context(),
		services.ProcessAppDynamicRegistrationIATAuthOptions{
			RequestID:    requestID,
			AuthHeader:   authHeader,
			AccountID:    accountID,
			IssuerDomain: fmt.Sprintf("%s.%s", username, c.backendDomain),
		},
	)
	if serviceErr != nil {
		logger.InfoContext(ctx.Context(), "Failed to process app dynamic registration IAT auth", "serviceError", serviceErr)
		return oauthErrorResponse(logger, ctx, exceptions.OAuthErrorInvalidToken)
	}

	logger.DebugContext(ctx.Context(), "Processed app dynamic registration IAT auth successfully", "domain", domain, "account", accountClaims)
	ctx.Locals("account", accountClaims)
	ctx.Locals("domain", domain)
	ctx.Locals("isAuthenticated", true)
	return ctx.Next()
}

func (c *Controllers) DynamicRegistrationAccessTokenMiddleware(ctx fiber.Ctx) error {
	requestID := getRequestID(ctx)
	logger := c.buildLogger(requestID, middlewareLocation, "DynamicRegistrationAccessTokenMiddleware")
	authHeader := ctx.Get("Authorization")
	if authHeader == "" {
		return oauthErrorResponse(logger, ctx, exceptions.OAuthErrorInvalidToken)
	}

	clientID, accountClaims, serviceErr := c.services.ProcessAccountCredentialsRegistrationAccessToken(
		ctx.Context(),
		services.ProcessAccountCredentialsRegistrationAccessTokenOptions{
			RequestID:    requestID,
			AuthHeader:   authHeader,
			IssuerDomain: c.backendDomain,
		},
	)
	if serviceErr != nil {
		return dynamicRegistrationServiceError(logger, ctx, serviceErr)
	}

	ctx.Locals("account", accountClaims)
	ctx.Locals("registrationClientID", clientID)
	return ctx.Next()
}

func (c *Controllers) AppDynamicRegistrationAccessTokenMiddleware(ctx fiber.Ctx) error {
	requestID := getRequestID(ctx)
	logger := c.buildLogger(requestID, middlewareLocation, "AppDynamicRegistrationAccessTokenMiddleware")
	username, accountID, serviceErr := getHostAccount(ctx)
	if serviceErr != nil {
		return dynamicRegistrationServiceError(logger, ctx, serviceErr)
	}

	authHeader := ctx.Get("Authorization")
	if authHeader == "" {
		return oauthErrorResponse(logger, ctx, exceptions.OAuthErrorInvalidToken)
	}

	clientID, accountClaims, serviceErr := c.services.ProcessAppDynamicRegistrationAccessToken(
		ctx.Context(),
		services.ProcessAppDynamicRegistrationAccessTokenOptions{
			RequestID:    requestID,
			AuthHeader:   authHeader,
			AccountID:    accountID,
			IssuerDomain: fmt.Sprintf("%s.%s", username, c.backendDomain),
		},
	)
	if serviceErr != nil {
		return dynamicRegistrationServiceError(logger, ctx, serviceErr)
	}

	ctx.Locals("account", accountClaims)
	ctx.Locals("registrationClientID", clientID)
	return ctx.Next()
}

func (c *Controllers) ScopeMiddleware(scope tokens.AccountScope) func(fiber.Ctx) error {
	return func(ctx fiber.Ctx) error {
		logger := c.buildLogger(getRequestID(ctx), middlewareLocation, "ScopeMiddleware")

		scopes, serviceErr := getScopes(ctx)
		if serviceErr != nil {
			return serviceErrorResponse(logger, ctx, serviceErr)
		}

		scopesHashset := utils.SliceToHashSet(scopes)
		if scopesHashset.Contains(scope) || scopesHashset.Contains(tokens.AccountScopeAdmin) {
			return ctx.Next()
		}

		return serviceErrorResponse(logger, ctx, exceptions.NewForbiddenError())
	}
}

func (c *Controllers) AdminScopeMiddleware(ctx fiber.Ctx) error {
	logger := c.buildLogger(getRequestID(ctx), middlewareLocation, "AdminScopeMiddleware")

	scopes, serviceErr := getScopes(ctx)
	if serviceErr != nil {
		return serviceErrorResponse(logger, ctx, serviceErr)
	}

	scopesHashset := utils.SliceToHashSet(scopes)
	if !scopesHashset.Contains(tokens.AccountScopeAdmin) {
		return serviceErrorResponse(logger, ctx, exceptions.NewForbiddenError())
	}

	return ctx.Next()
}

func processHost(backendDomain string, host string) (string, error) {
	if !strings.HasSuffix(host, "."+backendDomain) {
		return "", errors.New("invalid host")
	}

	hostArr := strings.Split(host, ".")
	if len(hostArr) < 3 {
		return "", errors.New("host must contain at least three parts")
	}

	username := hostArr[0]
	if !utils.IsValidSubdomain(username) {
		return "", errors.New("invalid subdomain")
	}

	return username, nil
}

func (c *Controllers) HostMiddleware(ctx fiber.Ctx) error {
	requestID := getRequestID(ctx)
	logger := c.buildLogger(requestID, middlewareLocation, "HostMiddleware")
	host := ctx.Hostname()
	if host == "" || host == c.backendDomain {
		logger.InfoContext(ctx.Context(), "Base url found")
		ctx.Locals("hasAccountHost", false)
		return ctx.Next()
	}

	username, err := processHost(c.backendDomain, host)
	if err != nil {
		logger.DebugContext(ctx.Context(), "invalid host", "error", err)
		return serviceErrorResponse(logger, ctx, exceptions.NewNotFoundError())
	}

	accountID, serviceErr := c.services.GetAndCacheAccountIDByUsername(
		ctx.Context(),
		services.GetAccountIDByUsernameOptions{
			RequestID: requestID,
			Username:  username,
		},
	)
	if serviceErr != nil {
		logger.DebugContext(ctx.Context(), "failed to get account by username",
			"username", username,
			"error", serviceErr,
		)
		return serviceErrorResponse(logger, ctx, serviceErr)
	}

	ctx.Locals("hasAccountHost", true)
	ctx.Locals("accountUsername", username)
	ctx.Locals("accountID", accountID)
	return ctx.Next()
}

func (c *Controllers) NoHostMiddleware(ctx fiber.Ctx) error {
	logger := c.buildLogger(getRequestID(ctx), middlewareLocation, "NoHostMiddleware")
	host := ctx.Hostname()
	if host == "" || host == c.backendDomain {
		return ctx.Next()
	}

	return serviceErrorResponse(logger, ctx, exceptions.NewNotFoundError())
}

func getAccountClaims(ctx fiber.Ctx) (tokens.AccountClaims, *exceptions.ServiceError) {
	account, ok := ctx.Locals("account").(tokens.AccountClaims)
	if !ok || account.AccountID == uuid.Nil {
		return tokens.AccountClaims{}, exceptions.NewUnauthorizedError()
	}

	return account, nil
}

func getAccounts2FAClaims(ctx fiber.Ctx) (tokens.AccountClaims, tokens.TwoFAType, *exceptions.ServiceError) {
	account, ok := ctx.Locals("account").(tokens.AccountClaims)
	if !ok || account.AccountID == uuid.Nil {
		return tokens.AccountClaims{}, "", exceptions.NewUnauthorizedError()
	}

	twoFAType, ok := ctx.Locals("twoFAType").(tokens.TwoFAType)
	if !ok || twoFAType == "" {
		return tokens.AccountClaims{}, "", exceptions.NewUnauthorizedError()
	}

	return account, twoFAType, nil
}

func getScopes(ctx fiber.Ctx) ([]tokens.AccountScope, *exceptions.ServiceError) {
	scopes, ok := ctx.Locals("scopes").([]tokens.AccountScope)
	if !ok || scopes == nil {
		return nil, exceptions.NewForbiddenError()
	}

	return scopes, nil
}

func getAppClaims(ctx fiber.Ctx) (tokens.AppClaims, *exceptions.ServiceError) {
	app, ok := ctx.Locals("app").(tokens.AppClaims)
	if !ok || app.ClientID == "" {
		return tokens.AppClaims{}, exceptions.NewUnauthorizedError()
	}

	return app, nil
}

func getUserAccessClaims(ctx fiber.Ctx) (tokens.UserAuthClaims, tokens.AppClaims, []database.Scopes, *exceptions.ServiceError) {
	user, ok := ctx.Locals("user").(tokens.UserAuthClaims)
	if !ok || user.UserID == uuid.Nil {
		return tokens.UserAuthClaims{}, tokens.AppClaims{}, nil, exceptions.NewUnauthorizedError()
	}

	app, ok := ctx.Locals("app").(tokens.AppClaims)
	if !ok || app.ClientID == "" {
		return tokens.UserAuthClaims{}, tokens.AppClaims{}, nil, exceptions.NewUnauthorizedError()
	}

	scopes, ok := ctx.Locals("user_scopes").([]database.Scopes)
	if !ok || scopes == nil {
		return tokens.UserAuthClaims{}, tokens.AppClaims{}, nil, exceptions.NewForbiddenError()
	}

	return user, app, scopes, nil
}

func getHostAccount(ctx fiber.Ctx) (string, int64, *exceptions.ServiceError) {
	accountUsername, ok := ctx.Locals("accountUsername").(string)
	if !ok || accountUsername == "" {
		return "", 0, exceptions.NewNotFoundError()
	}

	accountID, ok := ctx.Locals("accountID").(int64)
	if !ok || accountID == 0 {
		return "", 0, exceptions.NewNotFoundError()
	}

	return accountUsername, accountID, nil
}
