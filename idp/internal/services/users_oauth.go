// Copyright (c) 2026 Afonso Barracha
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

package services

import (
	"context"
	"fmt"
	"log/slog"
	"reflect"
	"slices"

	"github.com/tugascript/devlogs/idp/internal/controllers/paths"
	"github.com/tugascript/devlogs/idp/internal/exceptions"
	"github.com/tugascript/devlogs/idp/internal/providers/cache"
	"github.com/tugascript/devlogs/idp/internal/providers/database"
	"github.com/tugascript/devlogs/idp/internal/providers/oauth"
	"github.com/tugascript/devlogs/idp/internal/services/dtos"
	"github.com/tugascript/devlogs/idp/internal/utils"
)

const (
	usersOAuthLocation          string = "users_oauth"
	maxRegisteredAppClientIDLen int    = 22
)

var defaultCIMDScopes = []string{"openid", "profile", "email"}

type UserOAuthURLOptions struct {
	RequestID           string
	AccountID           int64
	AccountUsername     string
	ClientID            string
	Provider            string
	RedirectURI         string
	ProviderRedirectURL string
	Challenge           string
	ChallengeMethod     string
	State               string
}

type resolvedUserOAuthClient struct {
	appDTO dtos.AppDTO
	scopes []string
	isCIMD bool
}

func (s *Services) lookupRegisteredApp(
	ctx context.Context,
	logger *slog.Logger,
	requestID string,
	accountID int64,
	clientID string,
) (dtos.AppDTO, bool, *exceptions.ServiceError) {
	if len(clientID) > maxRegisteredAppClientIDLen {
		return dtos.AppDTO{}, false, nil
	}
	appDTO, appErr := s.GetAppByClientIDAndAccountID(ctx, GetAppByClientIDAndAccountIDOptions{
		RequestID: requestID,
		ClientID:  clientID,
		AccountID: accountID,
	})
	if appErr == nil {
		return appDTO, true, nil
	}
	if appErr.Code == exceptions.CodeNotFound {
		return dtos.AppDTO{}, false, nil
	}
	logger.ErrorContext(ctx, "Failed to get app by client ID", "serviceError", appErr)
	return dtos.AppDTO{}, false, appErr
}

func (s *Services) resolveUserOAuthAuthClient(
	ctx context.Context,
	logger *slog.Logger,
	opts UserOAuthURLOptions,
	authProvider database.AuthProvider,
) (resolvedUserOAuthClient, *exceptions.ServiceError) {
	// Registered apps (varchar(22)) always take precedence; CIMD is the fallback when client_id is an HTTPS URL.
	appDTO, found, appErr := s.lookupRegisteredApp(ctx, logger, opts.RequestID, opts.AccountID, opts.ClientID)
	if appErr != nil {
		return resolvedUserOAuthClient{}, appErr
	}
	if found {
		if !slices.Contains(appDTO.GrantTypes, database.GrantTypeAuthorizationCode) ||
			!slices.Contains(appDTO.ResponseTypes, database.ResponseTypeCode) {
			logger.WarnContext(ctx, "App does not support authorization_code flow")
			return resolvedUserOAuthClient{}, exceptions.NewForbiddenError()
		}
		if !slices.Contains(appDTO.RedirectURIs, opts.RedirectURI) {
			logger.WarnContext(ctx, "Redirect URI is not registered for app")
			return resolvedUserOAuthClient{}, exceptions.NewError(exceptions.OAuthErrorInvalidRedirectURI, "Invalid redirect_uri")
		}
		if !slices.Contains(appDTO.AuthProviders, authProvider) {
			logger.WarnContext(ctx, "Provider is not enabled for app", "provider", authProvider)
			return resolvedUserOAuthClient{}, exceptions.NewForbiddenError()
		}
		return resolvedUserOAuthClient{appDTO: appDTO}, nil
	}

	if !isCIMDClientIDCandidate(opts.ClientID) {
		logger.WarnContext(ctx, "App not found")
		return resolvedUserOAuthClient{}, exceptions.NewUnauthorizedError()
	}

	cimd, cimdErr := s.ResolveCIMDClient(ctx, ResolveCIMDClientOptions{
		RequestID: opts.RequestID,
		ClientID:  opts.ClientID,
	})
	if cimdErr != nil {
		logger.WarnContext(ctx, "Failed to resolve CIMD client", "serviceError", cimdErr)
		return resolvedUserOAuthClient{}, cimdErr
	}
	if valErr := validateCIMDAuthorizationRequest(cimd, opts.RedirectURI); valErr != nil {
		logger.WarnContext(ctx, "Invalid CIMD authorization request", "serviceError", valErr)
		return resolvedUserOAuthClient{}, valErr
	}
	return resolvedUserOAuthClient{
		appDTO: dtos.AppDTO{ClientID: cimd.ClientID},
		isCIMD: true,
	}, nil
}

func (s *Services) UserOAuthURL(ctx context.Context, opts UserOAuthURLOptions) (string, *exceptions.ServiceError) {
	logger := s.buildLogger(opts.RequestID, usersOAuthLocation, "UserOAuthURL").With(
		"accountId", opts.AccountID,
		"clientId", opts.ClientID,
		"provider", opts.Provider,
	)
	logger.InfoContext(ctx, "Getting user OAuth authorization url...")

	authProvider, serviceErr := mapAuthProvider(opts.Provider)
	if serviceErr != nil {
		logger.WarnContext(ctx, "Invalid auth provider", "serviceError", serviceErr)
		return "", serviceErr
	}

	client, serviceErr := s.resolveUserOAuthAuthClient(ctx, logger, opts, authProvider)
	if serviceErr != nil {
		return "", serviceErr
	}

	challenge, serviceErr := hashChallenge(opts.Challenge, opts.ChallengeMethod)
	if serviceErr != nil {
		logger.ErrorContext(ctx, "Failed to map challenge method", "serviceErr", serviceErr)
		return "", serviceErr
	}

	oauthURL, state, serviceErr := s.getExternalOAuthAuthorizationURL(ctx, logger, opts.Provider, oauth.AuthorizationURLOptions{
		RequestID:   opts.RequestID,
		Scopes:      oauthScopes,
		RedirectURL: opts.ProviderRedirectURL,
	})
	if serviceErr != nil {
		logger.ErrorContext(ctx, "Failed to get authorization url or State", "error", serviceErr)
		return "", serviceErr
	}

	if err := s.cache.SaveOAuthStateData(ctx, cache.SaveOAuthStateDataOptions{
		RequestID:       opts.RequestID,
		State:           state,
		Provider:        opts.Provider,
		RequestState:    opts.State,
		Challenge:       challenge,
		AccountID:       opts.AccountID,
		AccountUsername: opts.AccountUsername,
		AppClientID:     client.appDTO.ClientID,
		AppVersion:      client.appDTO.Version(),
		RedirectURI:     opts.RedirectURI,
		IsCIMD:          client.isCIMD,
	}); err != nil {
		logger.ErrorContext(ctx, "Failed to cache State", "error", err)
		return "", exceptions.NewInternalServerError()
	}

	logger.InfoContext(ctx, "Got user authorization url successfully")
	return oauthURL, nil
}

type OAuthLoginUserOptions struct {
	RequestID           string
	Code                string
	ChallengeVerifier   string
	AccountID           int64
	AccountUsername     string
	AppClientID         string
	AppVersion          int32
	HasAppClaims        bool
	RedirectURI         string
	ClientAssertionType string
	ClientAssertion     string
	BackendDomain       string
}

type resolveCIMDTokenClientOptions struct {
	requestID           string
	accountID           int64
	accountUsername     string
	clientID            string
	clientAssertionType string
	clientAssertion     string
	backendDomain       string
	requiredGrant       string
}

func (opts OAuthLoginUserOptions) cimdClientAuth(requiredGrant string) resolveCIMDTokenClientOptions {
	return resolveCIMDTokenClientOptions{
		requestID:           opts.RequestID,
		accountID:           opts.AccountID,
		accountUsername:     opts.AccountUsername,
		clientID:            opts.AppClientID,
		clientAssertionType: opts.ClientAssertionType,
		clientAssertion:     opts.ClientAssertion,
		backendDomain:       opts.BackendDomain,
		requiredGrant:       requiredGrant,
	}
}

func (opts OAuthRefreshUserOptions) cimdClientAuth(requiredGrant string) resolveCIMDTokenClientOptions {
	return resolveCIMDTokenClientOptions{
		requestID:           opts.RequestID,
		accountID:           opts.AccountID,
		accountUsername:     opts.AccountUsername,
		clientID:            opts.AppClientID,
		clientAssertionType: opts.ClientAssertionType,
		clientAssertion:     opts.ClientAssertion,
		backendDomain:       opts.BackendDomain,
		requiredGrant:       requiredGrant,
	}
}

func (s *Services) resolveCIMDTokenClient(
	ctx context.Context,
	logger *slog.Logger,
	opts resolveCIMDTokenClientOptions,
) (resolvedUserOAuthClient, *exceptions.ServiceError) {
	if !isCIMDClientIDCandidate(opts.clientID) {
		logger.WarnContext(ctx, "App claims required for non-CIMD client")
		return resolvedUserOAuthClient{}, exceptions.NewUnauthorizedError()
	}

	// Registered apps (varchar(22)) keep precedence even when client_id is a short HTTPS URL.
	_, found, appErr := s.lookupRegisteredApp(ctx, logger, opts.requestID, opts.accountID, opts.clientID)
	if appErr != nil {
		return resolvedUserOAuthClient{}, appErr
	}
	if found {
		logger.WarnContext(ctx, "App claims required for registered client")
		return resolvedUserOAuthClient{}, exceptions.NewUnauthorizedError()
	}

	cimd, cimdErr := s.ResolveCIMDClient(ctx, ResolveCIMDClientOptions{
		RequestID: opts.requestID,
		ClientID:  opts.clientID,
	})
	if cimdErr != nil {
		logger.WarnContext(ctx, "Failed to resolve CIMD client", "serviceError", cimdErr)
		return resolvedUserOAuthClient{}, cimdErr
	}
	if len(cimd.GrantTypes) > 0 && !slices.Contains(cimd.GrantTypes, opts.requiredGrant) {
		logger.WarnContext(ctx, "CIMD client does not support requested grant", "grant", opts.requiredGrant)
		return resolvedUserOAuthClient{}, exceptions.NewForbiddenError()
	}

	issuerURL := fmt.Sprintf("https://%s.%s", opts.accountUsername, utils.ProcessURL(opts.backendDomain))
	tokenEndpointURL := issuerURL + paths.V1 + paths.AuthBase + paths.OAuthBase + paths.OAuthToken
	jti, jtiTTL, authErr := verifyCIMDTokenAuth(cimd, verifyCIMDTokenAuthOptions{
		ClientAssertionType: opts.clientAssertionType,
		ClientAssertion:     opts.clientAssertion,
		TokenEndpointURL:    tokenEndpointURL,
		IssuerURL:           issuerURL,
	})
	if authErr != nil {
		logger.WarnContext(ctx, "CIMD token authentication failed", "serviceError", authErr)
		return resolvedUserOAuthClient{}, authErr
	}
	if jti != "" {
		ok, err := s.cache.ConsumeCIMDAssertionJTI(ctx, cimd.ClientID, jti, jtiTTL)
		if err != nil {
			logger.ErrorContext(ctx, "Failed to consume CIMD assertion jti", "error", err)
			return resolvedUserOAuthClient{}, exceptions.NewInternalServerError()
		}
		if !ok {
			logger.WarnContext(ctx, "Replayed CIMD client assertion jti")
			return resolvedUserOAuthClient{}, exceptions.NewError(exceptions.OAuthErrorInvalidClient, "Client assertion already used")
		}
	}

	return resolvedUserOAuthClient{
		appDTO: dtos.AppDTO{ClientID: cimd.ClientID},
		scopes: defaultCIMDScopes,
		isCIMD: true,
	}, nil
}

func (s *Services) resolveUserOAuthTokenClient(
	ctx context.Context,
	logger *slog.Logger,
	opts OAuthLoginUserOptions,
) (resolvedUserOAuthClient, *exceptions.ServiceError) {
	if opts.HasAppClaims {
		appDTO, serviceErr := s.GetAppByClientIDVersionAndAccountID(ctx, GetAppByClientIDVersionAndAccountIDOptions{
			RequestID: opts.RequestID,
			ClientID:  opts.AppClientID,
			Version:   opts.AppVersion,
			AccountID: opts.AccountID,
		})
		if serviceErr != nil {
			if serviceErr.Code == exceptions.CodeNotFound {
				logger.WarnContext(ctx, "App not found")
				return resolvedUserOAuthClient{}, exceptions.NewUnauthorizedError()
			}
			logger.ErrorContext(ctx, "Failed to get app by ID", "error", serviceErr)
			return resolvedUserOAuthClient{}, serviceErr
		}
		if !slices.Contains(appDTO.GrantTypes, database.GrantTypeAuthorizationCode) {
			logger.WarnContext(ctx, "App does not support authorization_code grant")
			return resolvedUserOAuthClient{}, exceptions.NewForbiddenError()
		}
		return resolvedUserOAuthClient{appDTO: appDTO, scopes: appDTO.DefaultScopes}, nil
	}

	return s.resolveCIMDTokenClient(ctx, logger, opts.cimdClientAuth(GrantTypeAuthorizationCode))
}

type OAuthRefreshUserOptions struct {
	RequestID           string
	AccountID           int64
	AccountUsername     string
	AppClientID         string
	AppVersion          int32
	HasAppClaims        bool
	Token               string
	ClientAssertionType string
	ClientAssertion     string
	BackendDomain       string
}

func (s *Services) OAuthRefreshUser(
	ctx context.Context,
	opts OAuthRefreshUserOptions,
) (dtos.AuthDTO, *exceptions.ServiceError) {
	if opts.HasAppClaims {
		return s.RefreshUserAccess(ctx, RefreshUserAccessOptions{
			RequestID:       opts.RequestID,
			AccountID:       opts.AccountID,
			AccountUsername: opts.AccountUsername,
			AppClientID:     opts.AppClientID,
			AppVersion:      opts.AppVersion,
			Token:           opts.Token,
		})
	}

	logger := s.buildLogger(opts.RequestID, usersOAuthLocation, "OAuthRefreshUser").With(
		"accountId", opts.AccountID,
		"appClientId", opts.AppClientID,
	)
	logger.InfoContext(ctx, "OAuth CIMD user refreshing token...")

	client, serviceErr := s.resolveCIMDTokenClient(ctx, logger, opts.cimdClientAuth(GrantTypeRefreshToken))
	if serviceErr != nil {
		return dtos.AuthDTO{}, serviceErr
	}

	authDTO, serviceErr := s.RefreshUserAccess(ctx, RefreshUserAccessOptions{
		RequestID:       opts.RequestID,
		AccountID:       opts.AccountID,
		AccountUsername: opts.AccountUsername,
		AppClientID:     client.appDTO.ClientID,
		AppVersion:      0,
		Token:           opts.Token,
		IsCIMD:          true,
	})
	if serviceErr != nil && serviceErr.Code == exceptions.CodeUnauthorized {
		return dtos.AuthDTO{}, exceptions.NewError(exceptions.OAuthErrorInvalidGrant, "Invalid refresh token")
	}
	return authDTO, serviceErr
}

func (s *Services) OAuthLoginUser(
	ctx context.Context,
	opts OAuthLoginUserOptions,
) (dtos.AuthDTO, *exceptions.ServiceError) {
	logger := s.buildLogger(opts.RequestID, usersOAuthLocation, "OAuthLoginUser").With(
		"accountId", opts.AccountID,
		"appClientId", opts.AppClientID,
	)
	logger.InfoContext(ctx, "OAuth user logging in...")

	// Authenticate and resolve the client before consuming the one-time OAuth code.
	client, serviceErr := s.resolveUserOAuthTokenClient(ctx, logger, opts)
	if serviceErr != nil {
		return dtos.AuthDTO{}, serviceErr
	}

	oauthData, ok, err := s.cache.VerifyOAuthCode(ctx, cache.VerifyOAuthCodeOptions{
		RequestID:       opts.RequestID,
		Code:            opts.Code,
		AccountID:       opts.AccountID,
		AccountUsername: opts.AccountUsername,
		AppClientID:     client.appDTO.ClientID,
		AppVersion:      client.appDTO.Version(),
		RedirectURI:     opts.RedirectURI,
		IsCIMD:          client.isCIMD,
	})
	if err != nil {
		logger.ErrorContext(ctx, "Failed to verify OAuth Code", "error", err)
		return dtos.AuthDTO{}, exceptions.NewInternalServerError()
	}
	if !ok {
		logger.WarnContext(ctx, "OAuth Code verification failed")
		return dtos.AuthDTO{}, exceptions.NewError(exceptions.OAuthErrorInvalidGrant, "Invalid authorization code")
	}

	ok, err = utils.CompareShaBase64(opts.ChallengeVerifier, oauthData.Challenge)
	if err != nil {
		logger.WarnContext(ctx, "Failed to compare challenge", "error", err)
		return dtos.AuthDTO{}, exceptions.NewError(exceptions.OAuthErrorInvalidGrant, "Invalid code_verifier")
	}
	if !ok {
		logger.WarnContext(ctx, "OAuth Code challenge verification failed")
		return dtos.AuthDTO{}, exceptions.NewError(exceptions.OAuthErrorInvalidGrant, "Invalid code_verifier")
	}

	authProvider, serviceErr := mapAuthProvider(oauthData.Provider)
	if serviceErr != nil {
		logger.ErrorContext(ctx, "Failed to map auth provider", "serviceError", serviceErr)
		return dtos.AuthDTO{}, serviceErr
	}
	if !client.isCIMD && !slices.Contains(client.appDTO.AuthProviders, authProvider) {
		logger.WarnContext(ctx, "Provider is not enabled for app", "provider", authProvider)
		return dtos.AuthDTO{}, exceptions.NewForbiddenError()
	}

	userDTO, serviceErr := s.saveExtUser(ctx, logger, saveExtUser{
		requestID: opts.RequestID,
		provider:  oauthData.Provider,
		email:     oauthData.Email,
		accountID: opts.AccountID,
		appID:     client.appDTO.ID(),
	})
	if serviceErr != nil {
		logger.ErrorContext(ctx, "Failed to save external user", "serviceError", serviceErr)
		return dtos.AuthDTO{}, serviceErr
	}
	if !userDTO.IsActive() {
		logger.WarnContext(ctx, "User account is not active")
		return dtos.AuthDTO{}, exceptions.NewForbiddenError()
	}

	return s.generateFullUserAuthDTO(
		ctx,
		logger,
		opts.RequestID,
		opts.AccountID,
		&userDTO,
		&client.appDTO,
		client.scopes,
		opts.AccountUsername,
		"User logged in successfully",
	)
}

type saveExtUser struct {
	requestID string
	provider  string
	email     string
	accountID int64
	appID     int64
}

func (s *Services) saveExtUser(
	ctx context.Context,
	logger *slog.Logger,
	opts saveExtUser,
) (dtos.UserDTO, *exceptions.ServiceError) {
	userDTO, serviceErr := s.GetUserByEmail(ctx, GetUserByEmailOptions{
		RequestID: opts.requestID,
		AccountID: opts.accountID,
		Email:     opts.email,
	})
	if serviceErr == nil {
		authProvider, mapErr := mapAuthProvider(opts.provider)
		if mapErr != nil {
			return dtos.UserDTO{}, mapErr
		}
		if _, err := s.database.FindUserAuthProviderByUserIDAndProvider(ctx, database.FindUserAuthProviderByUserIDAndProviderParams{
			UserID:   userDTO.ID(),
			Provider: authProvider,
		}); err != nil {
			dbErr := exceptions.FromDBError(err)
			if dbErr.Code != exceptions.CodeNotFound {
				logger.ErrorContext(ctx, "Failed to find user auth provider", "error", err)
				return dtos.UserDTO{}, dbErr
			}
			if err := s.database.CreateUserAuthProvider(ctx, database.CreateUserAuthProviderParams{
				AccountID: opts.accountID,
				UserID:    userDTO.ID(),
				Provider:  authProvider,
			}); err != nil {
				if dbErr := exceptions.FromDBError(err); dbErr.Code != exceptions.CodeConflict {
					logger.ErrorContext(ctx, "Failed to create user auth provider", "error", err)
					return dtos.UserDTO{}, dbErr
				}
			}
		}
		if opts.appID > 0 {
			if _, err := s.database.FindAppProfileByAppIDAndUserID(ctx, database.FindAppProfileByAppIDAndUserIDParams{
				AppID:  opts.appID,
				UserID: userDTO.ID(),
			}); err != nil {
				dbErr := exceptions.FromDBError(err)
				if dbErr.Code != exceptions.CodeNotFound {
					logger.ErrorContext(ctx, "Failed to find app profile", "error", err)
					return dtos.UserDTO{}, dbErr
				}
				if err := s.database.CreateAppProfile(ctx, database.CreateAppProfileParams{
					AccountID: opts.accountID,
					UserID:    userDTO.ID(),
					AppID:     opts.appID,
				}); err != nil {
					if dbErr := exceptions.FromDBError(err); dbErr.Code != exceptions.CodeConflict {
						logger.ErrorContext(ctx, "Failed to create app profile", "error", err)
						return dtos.UserDTO{}, dbErr
					}
				}
			}
		}
		logger.InfoContext(ctx, "Found existing user by email")
		return userDTO, nil
	}
	if serviceErr.Code != exceptions.CodeNotFound {
		logger.ErrorContext(ctx, "Failed to get user by email", "error", serviceErr)
		return dtos.UserDTO{}, exceptions.NewInternalServerError()
	}

	userDTO, serviceErr = s.createUserWithProvider(ctx, logger, CreateAppUserOptions{
		RequestID: opts.requestID,
		AccountID: opts.accountID,
		AppID:     opts.appID,
		Email:     opts.email,
		Provider:  opts.provider,
		UserData:  reflect.ValueOf(map[string]string{}),
	}, opts.appID > 0)
	if serviceErr != nil {
		logger.ErrorContext(ctx, "Failed to create external user", "serviceError", serviceErr)
		return dtos.UserDTO{}, serviceErr
	}

	logger.InfoContext(ctx, "Created external user successfully")
	return userDTO, nil
}
