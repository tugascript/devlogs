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

	"github.com/google/uuid"

	"github.com/tugascript/devlogs/idp/internal/exceptions"
	"github.com/tugascript/devlogs/idp/internal/providers/cache"
	"github.com/tugascript/devlogs/idp/internal/providers/database"
	"github.com/tugascript/devlogs/idp/internal/providers/oauth"
	"github.com/tugascript/devlogs/idp/internal/services/dtos"
	"github.com/tugascript/devlogs/idp/internal/utils"
)

const (
	usersOAuthLocation string = "users_oauth"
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

	var (
		resolvedClientID string
		resolvedVersion  int32
		isCIMD           bool
	)

	// Registered apps always take precedence; CIMD is the fallback when client_id is an HTTPS URL.
	appDTO, appErr := s.GetAppByClientIDAndAccountID(ctx, GetAppByClientIDAndAccountIDOptions{
		RequestID: opts.RequestID,
		ClientID:  opts.ClientID,
		AccountID: opts.AccountID,
	})
	if appErr == nil {
		if !slices.Contains(appDTO.GrantTypes, database.GrantTypeAuthorizationCode) {
			logger.WarnContext(ctx, "App does not support authorization_code grant")
			return "", exceptions.NewForbiddenError()
		}
		if !slices.Contains(appDTO.RedirectURIs, opts.RedirectURI) {
			logger.WarnContext(ctx, "Redirect URI is not registered for app")
			return "", exceptions.NewError(exceptions.OAuthErrorInvalidRedirectURI, "Invalid redirect_uri")
		}
		if !slices.Contains(appDTO.AuthProviders, authProvider) {
			logger.WarnContext(ctx, "Provider is not enabled for app", "provider", authProvider)
			return "", exceptions.NewForbiddenError()
		}
		resolvedClientID = appDTO.ClientID
		resolvedVersion = appDTO.Version()
	} else if appErr.Code == exceptions.CodeNotFound && utils.IsValidURL(opts.ClientID) {
		cimd, cimdErr := s.ResolveCIMDClient(ctx, ResolveCIMDClientOptions{
			RequestID: opts.RequestID,
			ClientID:  opts.ClientID,
		})
		if cimdErr != nil {
			logger.WarnContext(ctx, "Failed to resolve CIMD client", "serviceError", cimdErr)
			return "", cimdErr
		}
		if valErr := validateCIMDAuthorizationRequest(cimd, opts.RedirectURI); valErr != nil {
			logger.WarnContext(ctx, "Invalid CIMD authorization request", "serviceError", valErr)
			return "", valErr
		}
		resolvedClientID = cimd.ClientID
		isCIMD = true
	} else if appErr.Code == exceptions.CodeNotFound {
		logger.WarnContext(ctx, "App not found")
		return "", exceptions.NewUnauthorizedError()
	} else {
		logger.ErrorContext(ctx, "Failed to get app by client ID", "serviceError", appErr)
		return "", appErr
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
		AppClientID:     resolvedClientID,
		AppVersion:      resolvedVersion,
		RedirectURI:     opts.RedirectURI,
		IsCIMD:          isCIMD,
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
	IPAddress           string
	UserAgent           string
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

	var (
		appDTO dtos.AppDTO
		scopes []string
		isCIMD bool
	)

	// Authenticate and resolve the client before consuming the one-time OAuth code.
	if opts.HasAppClaims {
		var serviceErr *exceptions.ServiceError
		appDTO, serviceErr = s.GetAppByClientIDVersionAndAccountID(ctx, GetAppByClientIDVersionAndAccountIDOptions{
			RequestID: opts.RequestID,
			ClientID:  opts.AppClientID,
			Version:   opts.AppVersion,
			AccountID: opts.AccountID,
		})
		if serviceErr != nil {
			if serviceErr.Code == exceptions.CodeNotFound {
				logger.WarnContext(ctx, "App not found")
				return dtos.AuthDTO{}, exceptions.NewUnauthorizedError()
			}
			logger.ErrorContext(ctx, "Failed to get app by ID", "error", serviceErr)
			return dtos.AuthDTO{}, serviceErr
		}
		if !slices.Contains(appDTO.GrantTypes, database.GrantTypeAuthorizationCode) {
			logger.WarnContext(ctx, "App does not support authorization_code grant")
			return dtos.AuthDTO{}, exceptions.NewForbiddenError()
		}
		scopes = appDTO.DefaultScopes
	} else {
		if !utils.IsValidURL(opts.AppClientID) {
			logger.WarnContext(ctx, "App claims required for non-CIMD client")
			return dtos.AuthDTO{}, exceptions.NewUnauthorizedError()
		}

		// Registered apps keep precedence even when the client_id is an HTTPS URL.
		_, appErr := s.GetAppByClientIDAndAccountID(ctx, GetAppByClientIDAndAccountIDOptions{
			RequestID: opts.RequestID,
			ClientID:  opts.AppClientID,
			AccountID: opts.AccountID,
		})
		if appErr == nil {
			logger.WarnContext(ctx, "App claims required for registered client")
			return dtos.AuthDTO{}, exceptions.NewUnauthorizedError()
		}
		if appErr.Code != exceptions.CodeNotFound {
			logger.ErrorContext(ctx, "Failed to check registered app precedence", "serviceError", appErr)
			return dtos.AuthDTO{}, appErr
		}

		cimd, cimdErr := s.ResolveCIMDClient(ctx, ResolveCIMDClientOptions{
			RequestID: opts.RequestID,
			ClientID:  opts.AppClientID,
		})
		if cimdErr != nil {
			logger.WarnContext(ctx, "Failed to resolve CIMD client", "serviceError", cimdErr)
			return dtos.AuthDTO{}, cimdErr
		}
		if len(cimd.GrantTypes) > 0 && !hasCIMDGrant(cimd.GrantTypes, "authorization_code") {
			logger.WarnContext(ctx, "CIMD client does not support authorization_code grant")
			return dtos.AuthDTO{}, exceptions.NewForbiddenError()
		}

		issuerURL := fmt.Sprintf("https://%s.%s", opts.AccountUsername, opts.BackendDomain)
		tokenEndpointURL := issuerURL + "/v1/auth/oauth2/token"
		if authErr := verifyCIMDTokenAuth(cimd, verifyCIMDTokenAuthOptions{
			ClientAssertionType: opts.ClientAssertionType,
			ClientAssertion:     opts.ClientAssertion,
			TokenEndpointURL:    tokenEndpointURL,
			IssuerURL:           issuerURL,
		}); authErr != nil {
			logger.WarnContext(ctx, "CIMD token authentication failed", "serviceError", authErr)
			return dtos.AuthDTO{}, authErr
		}

		appDTO = dtos.AppDTO{ClientID: cimd.ClientID}
		scopes = defaultCIMDScopes
		isCIMD = true
	}

	oauthData, ok, err := s.cache.VerifyOAuthCode(ctx, cache.VerifyOAuthCodeOptions{
		RequestID:       opts.RequestID,
		Code:            opts.Code,
		AccountID:       opts.AccountID,
		AccountUsername: opts.AccountUsername,
		AppClientID:     appDTO.ClientID,
		AppVersion:      appDTO.Version(),
		RedirectURI:     opts.RedirectURI,
		IsCIMD:          isCIMD,
	})
	if err != nil {
		logger.ErrorContext(ctx, "Failed to verify OAuth Code", "error", err)
		return dtos.AuthDTO{}, exceptions.NewInternalServerError()
	}
	if !ok {
		logger.WarnContext(ctx, "OAuth Code verification failed")
		return dtos.AuthDTO{}, exceptions.NewUnauthorizedError()
	}

	ok, err = utils.CompareShaBase64(opts.ChallengeVerifier, oauthData.Challenge)
	if err != nil {
		logger.ErrorContext(ctx, "Failed to compare challenge", "error", err)
		return dtos.AuthDTO{}, exceptions.NewInternalServerError()
	}
	if !ok {
		logger.WarnContext(ctx, "OAuth Code challenge verification failed")
		return dtos.AuthDTO{}, exceptions.NewUnauthorizedError()
	}

	authProvider, serviceErr := mapAuthProvider(oauthData.Provider)
	if serviceErr != nil {
		logger.ErrorContext(ctx, "Failed to map auth provider", "serviceError", serviceErr)
		return dtos.AuthDTO{}, serviceErr
	}
	if !isCIMD && !slices.Contains(appDTO.AuthProviders, authProvider) {
		logger.WarnContext(ctx, "Provider is not enabled for app", "provider", authProvider)
		return dtos.AuthDTO{}, exceptions.NewForbiddenError()
	}

	userDTO, serviceErr := s.saveExtUser(ctx, logger, saveExtUser{
		requestID:  opts.RequestID,
		provider:   oauthData.Provider,
		email:      oauthData.Email,
		givenName:  oauthData.GivenName,
		familyName: oauthData.FamilyName,
		accountID:  opts.AccountID,
		appID:      appDTO.ID(),
	})
	if serviceErr != nil {
		logger.ErrorContext(ctx, "Failed to save external user", "serviceError", serviceErr)
		return dtos.AuthDTO{}, serviceErr
	}

	return s.generateFullUserAuthDTO(
		ctx,
		logger,
		opts.RequestID,
		opts.AccountID,
		&userDTO,
		&appDTO,
		scopes,
		opts.AccountUsername,
		"User logged in successfully",
	)
}

type saveExtUser struct {
	requestID  string
	provider   string
	email      string
	givenName  string
	familyName string
	accountID  int64
	appID      int64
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
		logger.InfoContext(ctx, "Found existing user by email")
		return userDTO, nil
	}
	if serviceErr.Code != exceptions.CodeNotFound {
		logger.ErrorContext(ctx, "Failed to get user by email", "error", serviceErr)
		return dtos.UserDTO{}, exceptions.NewInternalServerError()
	}

	// CIMD clients do not have a persisted app row, so skip creating an app_profile.
	if opts.appID == 0 {
		authProvider, mapErr := mapAuthProvider(opts.provider)
		if mapErr != nil {
			return dtos.UserDTO{}, mapErr
		}
		username, userErr := s.setUserUsername(ctx, logger, opts.accountID, "")
		if userErr != nil {
			return dtos.UserDTO{}, userErr
		}

		qrs, txn, err := s.database.BeginTx(ctx)
		if err != nil {
			logger.ErrorContext(ctx, "Failed to start transaction", "error", err)
			return dtos.UserDTO{}, exceptions.FromDBError(err)
		}
		defer func() {
			logger.DebugContext(ctx, "Finalizing transaction")
			s.database.FinalizeTx(ctx, txn, err, serviceErr)
		}()

		var user database.User
		user, err = qrs.CreateUserWithoutPassword(ctx, database.CreateUserWithoutPasswordParams{
			PublicID:  uuid.New(),
			AccountID: opts.accountID,
			Email:     utils.Lowered(opts.email),
			Username:  username,
			UserData:  []byte("{}"),
		})
		if err != nil {
			logger.ErrorContext(ctx, "Failed to create external user", "error", err)
			serviceErr = exceptions.FromDBError(err)
			return dtos.UserDTO{}, serviceErr
		}

		if err = qrs.CreateUserAuthProvider(ctx, database.CreateUserAuthProviderParams{
			AccountID: opts.accountID,
			UserID:    user.ID,
			Provider:  authProvider,
		}); err != nil {
			logger.ErrorContext(ctx, "Failed to create user auth provider", "error", err)
			serviceErr = exceptions.FromDBError(err)
			return dtos.UserDTO{}, serviceErr
		}

		userDTO, serviceErr = dtos.MapUserToDTO(&user)
		if serviceErr != nil {
			logger.ErrorContext(ctx, "Failed to map user to DTO", "error", serviceErr)
			return dtos.UserDTO{}, serviceErr
		}

		logger.InfoContext(ctx, "Created external user for CIMD client successfully")
		return userDTO, nil
	}

	userDTO, serviceErr = s.CreateAppUser(ctx, CreateAppUserOptions{
		RequestID: opts.requestID,
		AccountID: opts.accountID,
		AppID:     opts.appID,
		Email:     opts.email,
		Username:  "",
		Password:  "",
		Provider:  opts.provider,
		UserData:  reflect.ValueOf(map[string]string{}),
	})
	if serviceErr != nil {
		logger.ErrorContext(ctx, "Failed to create external user", "serviceError", serviceErr)
		return dtos.UserDTO{}, serviceErr
	}

	logger.InfoContext(ctx, "Created external user successfully")
	return userDTO, nil
}
