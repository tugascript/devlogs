// Copyright (c) 2025 Afonso Barracha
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
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgtype"

	"github.com/tugascript/devlogs/idp/internal/controllers/paths"
	"github.com/tugascript/devlogs/idp/internal/exceptions"
	"github.com/tugascript/devlogs/idp/internal/providers/cache"
	"github.com/tugascript/devlogs/idp/internal/providers/crypto"
	"github.com/tugascript/devlogs/idp/internal/providers/database"
	"github.com/tugascript/devlogs/idp/internal/providers/mailer"
	"github.com/tugascript/devlogs/idp/internal/providers/tokens"
	"github.com/tugascript/devlogs/idp/internal/services/dtos"
	"github.com/tugascript/devlogs/idp/internal/utils"
)

const (
	usersAuthLocation string = "users_auth"

	forgotUserMessage string = "Reset password email sent if user exists"
	resetUserMessage  string = "Password reset successfully"
)

func mapAuthTokenTypeToKeyType(tokenType tokens.AuthTokenType) (database.TokenKeyType, error) {
	switch tokenType {
	case tokens.AuthTokenTypeAccess:
		return database.TokenKeyTypeAccess, nil
	case tokens.AuthTokenTypeRefresh:
		return database.TokenKeyTypeRefresh, nil
	case tokens.AuthTokenTypeClientCredentials:
		return database.TokenKeyTypeClientCredentials, nil
	default:
		return "", fmt.Errorf("unsupported token type: %s", tokenType)
	}
}

func mapPurposeTokenTypeToKeyType(tokenType tokens.PurposeTokenType) (database.TokenKeyType, error) {
	switch tokenType {
	case tokens.PurposeTokenTypeConfirmation:
		return database.TokenKeyTypeEmailVerification, nil
	case tokens.PurposeTokenTypeReset:
		return database.TokenKeyTypePasswordReset, nil
	case tokens.PurposeTokenTypeTwoFA:
		return database.TokenKeyType2faAuthentication, nil
	default:
		return "", fmt.Errorf("unsupported purpose token type: %s", tokenType)
	}
}

type ProcessUserAuthHeaderOptions struct {
	RequestID  string
	AuthHeader string
	AccountID  int64
	TokenType  tokens.AuthTokenType
}

func (s *Services) ProcessUserAuthHeader(
	ctx context.Context,
	opts ProcessUserAuthHeaderOptions,
) (tokens.UserAuthClaims, tokens.AppClaims, []string, *exceptions.ServiceError) {
	logger := s.buildLogger(opts.RequestID, usersAuthLocation, "ProcessUserAuthHeader").With(
		"tokenType", opts.TokenType,
		"accountId", opts.AccountID,
	)
	logger.InfoContext(ctx, "Processing user auth header...")

	token, serviceErr := extractAuthHeaderToken(opts.AuthHeader)
	if serviceErr != nil {
		return tokens.UserAuthClaims{}, tokens.AppClaims{}, nil, serviceErr
	}

	keyType, err := mapAuthTokenTypeToKeyType(opts.TokenType)
	if err != nil {
		logger.ErrorContext(ctx, "Unsupported token type", "error", err)
		return tokens.UserAuthClaims{}, tokens.AppClaims{}, nil, exceptions.NewInternalServerError()
	}

	userClaims, appClaims, scopes, _, _, err := s.jwt.VerifyUserAuthToken(
		token,
		utils.SupportedCryptoSuiteES256,
		s.BuildGetAccountPublicKeyFn(ctx, BuildGetAccountPublicKeyFnOptions{
			RequestID: opts.RequestID,
			AccountID: opts.AccountID,
			KeyType:   keyType,
		}),
	)
	if err != nil {
		return tokens.UserAuthClaims{}, tokens.AppClaims{}, nil, exceptions.NewUnauthorizedError()
	}

	if _, serviceErr := s.GetAppByClientIDVersionAndAccountID(ctx, GetAppByClientIDVersionAndAccountIDOptions{RequestID: opts.RequestID, ClientID: appClaims.ClientID, Version: appClaims.Version, AccountID: opts.AccountID}); serviceErr != nil {
		return tokens.UserAuthClaims{}, tokens.AppClaims{}, nil, serviceErr
	}
	return userClaims, appClaims, scopes, nil
}

type ProcessUserPurposeHeaderOptions struct {
	RequestID  string
	AuthHeader string
	AccountID  int64
	TokenType  tokens.PurposeTokenType
}

func (s *Services) ProcessUserPurposeHeader(
	ctx context.Context,
	opts ProcessUserPurposeHeaderOptions,
) (tokens.UserPurposeClaims, tokens.AppClaims, *exceptions.ServiceError) {
	logger := s.buildLogger(opts.RequestID, usersAuthLocation, "ProcessUserPurposeHeader").With(
		"tokenType", opts.TokenType,
		"accountId", opts.AccountID,
	)
	logger.InfoContext(ctx, "Processing user purpose header...")
	token, serviceErr := extractAuthHeaderToken(opts.AuthHeader)
	if serviceErr != nil {
		return tokens.UserPurposeClaims{}, tokens.AppClaims{}, serviceErr
	}

	keyType, err := mapPurposeTokenTypeToKeyType(opts.TokenType)
	if err != nil {
		logger.ErrorContext(ctx, "Unsupported token type", "error", err)
		return tokens.UserPurposeClaims{}, tokens.AppClaims{}, exceptions.NewInternalServerError()
	}

	userClaims, appClaims, purpose, err := s.jwt.VerifyUserPurposeToken(
		token,
		s.BuildGetAccountPublicKeyFn(ctx, BuildGetAccountPublicKeyFnOptions{
			RequestID: opts.RequestID,
			AccountID: opts.AccountID,
			KeyType:   keyType,
		}),
	)
	if err != nil {
		return tokens.UserPurposeClaims{}, tokens.AppClaims{}, exceptions.NewUnauthorizedError()
	}
	if purpose != opts.TokenType {
		return tokens.UserPurposeClaims{}, tokens.AppClaims{}, exceptions.NewUnauthorizedError()
	}

	return userClaims, appClaims, nil
}

type sendUserConfirmationEmailOptions struct {
	requestID          string
	accountID          int64
	accountUsername    string
	appVersion         int32
	appClientID        string
	appName            string
	appConfirmationURI string
}

func (s *Services) sendUserConfirmationEmail(
	ctx context.Context,
	userDTO *dtos.UserDTO,
	opts sendUserConfirmationEmailOptions,
) *exceptions.ServiceError {
	logger := s.buildLogger(opts.requestID, usersAuthLocation, "sendUserConfirmationEmail").With(
		"accountId", opts.accountID,
		"appClientId", opts.appClientID,
		"userPublicID", userDTO.PublicID,
	)
	logger.InfoContext(ctx, "Sending user confirmation email...")

	token, err := s.jwt.CreateUserPurposeToken(tokens.UserPurposeTokenOptions{
		TokenType:       tokens.PurposeTokenTypeConfirmation,
		AccountUsername: opts.accountUsername,
		UserPublicID:    userDTO.PublicID,
		UserVersion:     userDTO.Version(),
		AppClientID:     opts.appClientID,
		AppVersion:      opts.appVersion,
		Path:            paths.AppsBase + paths.UsersBase + paths.AuthConfirmEmail,
	})
	if err != nil {
		logger.ErrorContext(ctx, "Failed to create user token", "error", err)
		return exceptions.NewInternalServerError()
	}

	signedToken, serviceErr := s.crypto.SignToken(ctx, crypto.SignTokenOptions{
		RequestID: opts.requestID,
		Token:     token,
		GetJWKfn: s.BuildGetEncryptedAccountJWKFn(ctx, BuildGetEncryptedAccountJWKFnOptions{
			RequestID: opts.requestID,
			KeyType:   database.TokenKeyTypeEmailVerification,
			AccountID: opts.accountID,
		}),
		GetDecryptDEKfn: s.BuildGetDecAccountDEKFn(ctx, BuildGetDecAccountDEKFnOptions{
			RequestID: opts.requestID,
			AccountID: opts.accountID,
		}),
		GetEncryptDEKfn: s.BuildGetEncAccountDEKfn(ctx, BuildGetEncAccountDEKOptions{
			RequestID: opts.requestID,
			AccountID: opts.accountID,
		}),
		StoreFN: s.BuildUpdateJWKDEKFn(ctx, BuildUpdateJWKDEKFnOptions{
			RequestID: opts.requestID,
		}),
	})
	if serviceErr != nil {
		logger.ErrorContext(ctx, "Failed to sign user token", "serviceError", serviceErr)
		return serviceErr
	}

	if err := s.mail.PublishUserConfirmationEmail(ctx, mailer.UserConfirmationEmailOptions{
		RequestID:         opts.requestID,
		AppName:           opts.appName,
		Email:             userDTO.Email,
		ConfirmationURI:   opts.appConfirmationURI,
		ConfirmationToken: signedToken,
	}); err != nil {
		logger.ErrorContext(ctx, "Failed to publish confirmation email", "error", err)
		return exceptions.NewInternalServerError()
	}

	return nil
}

type RegisterUserOptions struct {
	RequestID       string
	AccountID       int64
	AccountUsername string
	AppClientID     string
	AppVersion      int32
	Email           string
	Username        string
	Password        string
	UserData        reflect.Value
}

func (s *Services) RegisterUser(
	ctx context.Context,
	opts RegisterUserOptions,
) (dtos.MessageDTO, *exceptions.ServiceError) {
	logger := s.buildLogger(opts.RequestID, usersAuthLocation, "RegisterUser").With(
		"accountId", opts.AccountID,
		"appClientId", opts.AppClientID,
	)
	logger.InfoContext(ctx, "Registering user...")

	appDTO, serviceErr := s.GetAppByClientIDVersionAndAccountID(ctx, GetAppByClientIDVersionAndAccountIDOptions{
		RequestID: opts.RequestID,
		ClientID:  opts.AppClientID,
		Version:   opts.AppVersion,
		AccountID: opts.AccountID,
	})
	if serviceErr != nil {
		logger.ErrorContext(ctx, "Failed to get app by ID", "error", serviceErr)
		return dtos.MessageDTO{}, serviceErr
	}

	if !slices.Contains(appDTO.AuthProviders, database.AuthProviderLocal) {
		logger.WarnContext(ctx, "Invalid Provider")
		return dtos.MessageDTO{}, exceptions.NewForbiddenError()
	}

	userDTO, serviceErr := s.CreateAppUser(ctx, CreateAppUserOptions{
		RequestID: opts.RequestID,
		AccountID: opts.AccountID,
		AppID:     appDTO.ID(),
		Email:     opts.Email,
		Username:  opts.Username,
		Password:  opts.Password,
		Provider:  AuthProviderLocal,
		UserData:  opts.UserData,
	})
	if serviceErr != nil {
		logger.ErrorContext(ctx, "Failed to register user", "error", serviceErr)
		return dtos.MessageDTO{}, serviceErr
	}

	if serviceErr := s.sendUserConfirmationEmail(ctx, &userDTO, sendUserConfirmationEmailOptions{
		requestID:       opts.RequestID,
		accountID:       opts.AccountID,
		accountUsername: opts.AccountUsername,
		appVersion:      appDTO.Version(),
		appClientID:     appDTO.ClientID,
		appName:         appDTO.ClientName,
		// TODO: add from app type appConfirmationURI: appDTO.ConfirmationURI,
	}); serviceErr != nil {
		return dtos.MessageDTO{}, serviceErr
	}

	logger.InfoContext(ctx, "Registered user successfully")
	return dtos.NewMessageDTO("User registered successfully. Confirmation email hasd been sent"), nil
}

func (s *Services) generateFullUserAuthDTO(
	ctx context.Context,
	logger *slog.Logger,
	requestID string,
	accountID int64,
	userDTO *dtos.UserDTO,
	appDTO *dtos.AppDTO,
	scopes []string,
	accountUsername,
	logSuccessMessage string,
) (dtos.AuthDTO, *exceptions.ServiceError) {
	accessToken, err := s.jwt.CreateUserAuthToken(tokens.UserAuthTokenOptions{
		CryptoSuite:     utils.SupportedCryptoSuiteES256,
		TokenType:       tokens.AuthTokenTypeAccess,
		AccountUsername: accountUsername,
		UserPublicID:    userDTO.PublicID,
		UserVersion:     userDTO.Version(),
		Scopes:          scopes,
		TokenSubject:    userDTO.PublicID.String(),
		AppClientID:     appDTO.ClientID,
		AppVersion:      appDTO.Version(),
	})
	if err != nil {
		logger.ErrorContext(ctx, "Failed to create access token", "error", err)
		return dtos.AuthDTO{}, exceptions.NewInternalServerError()
	}

	signedAccessToken, serviceErr := s.crypto.SignToken(ctx, crypto.SignTokenOptions{
		RequestID: requestID,
		Token:     accessToken,
		GetJWKfn: s.BuildGetEncryptedAccountJWKFn(ctx, BuildGetEncryptedAccountJWKFnOptions{
			RequestID: requestID,
			KeyType:   database.TokenKeyTypeAccess,
			AccountID: accountID,
		}),
		GetDecryptDEKfn: s.BuildGetDecAccountDEKFn(ctx, BuildGetDecAccountDEKFnOptions{
			RequestID: requestID,
			AccountID: accountID,
		}),
		GetEncryptDEKfn: s.BuildGetEncAccountDEKfn(ctx, BuildGetEncAccountDEKOptions{
			RequestID: requestID,
			AccountID: accountID,
		}),
		StoreFN: s.BuildUpdateJWKDEKFn(ctx, BuildUpdateJWKDEKFnOptions{
			RequestID: requestID,
		}),
	})
	if serviceErr != nil {
		logger.ErrorContext(ctx, "Failed to sign access token", "serviceError", serviceErr)
		return dtos.AuthDTO{}, serviceErr
	}

	refreshToken, err := s.jwt.CreateUserAuthToken(tokens.UserAuthTokenOptions{
		CryptoSuite:     utils.SupportedCryptoSuiteEd25519,
		TokenType:       tokens.AuthTokenTypeRefresh,
		AccountUsername: accountUsername,
		UserPublicID:    userDTO.PublicID,
		UserVersion:     userDTO.Version(),
		Scopes:          scopes,
		TokenSubject:    userDTO.PublicID.String(),
		AppClientID:     appDTO.ClientID,
		AppVersion:      appDTO.Version(),
	})
	if err != nil {
		logger.ErrorContext(ctx, "Failed to create refresh token", "error", err)
		return dtos.AuthDTO{}, exceptions.NewInternalServerError()
	}

	signedRefreshToken, serviceErr := s.crypto.SignToken(ctx, crypto.SignTokenOptions{
		RequestID: requestID,
		Token:     refreshToken,
		GetJWKfn: s.BuildGetEncryptedAccountJWKFn(ctx, BuildGetEncryptedAccountJWKFnOptions{
			RequestID: requestID,
			KeyType:   database.TokenKeyTypeRefresh,
			AccountID: accountID,
		}),
		GetDecryptDEKfn: s.BuildGetDecAccountDEKFn(ctx, BuildGetDecAccountDEKFnOptions{
			RequestID: requestID,
			AccountID: accountID,
		}),
		GetEncryptDEKfn: s.BuildGetEncAccountDEKfn(ctx, BuildGetEncAccountDEKOptions{
			RequestID: requestID,
			AccountID: accountID,
		}),
		StoreFN: s.BuildUpdateJWKDEKFn(ctx, BuildUpdateJWKDEKFnOptions{
			RequestID: requestID,
		}),
	})
	if serviceErr != nil {
		logger.ErrorContext(ctx, "Failed to sign access token", "serviceError", serviceErr)
		return dtos.AuthDTO{}, serviceErr
	}

	logger.InfoContext(ctx, logSuccessMessage)
	return dtos.NewFullAuthDTO(signedAccessToken, signedRefreshToken, s.jwt.GetAccessTTL()), nil
}

type ConfirmAuthUserOptions struct {
	RequestID         string
	AccountID         int64
	AccountUsername   string
	AppClientID       string
	AppVersion        int32
	ConfirmationToken string
}

func (s *Services) ConfirmAuthUser(
	ctx context.Context,
	opts ConfirmAuthUserOptions,
) (dtos.AuthDTO, *exceptions.ServiceError) {
	logger := s.buildLogger(opts.RequestID, usersAuthLocation, "ConfirmAuthUser").With(
		"accountId", opts.AccountID,
		"appClientId", opts.AppClientID,
	)
	logger.InfoContext(ctx, "Confirming user...")

	appDTO, serviceErr := s.GetAppByClientIDVersionAndAccountID(ctx, GetAppByClientIDVersionAndAccountIDOptions{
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

	if !slices.Contains(appDTO.AuthProviders, database.AuthProviderLocal) {
		logger.WarnContext(ctx, "Invalid Provider", "Provider", AuthProviderLocal)
		return dtos.AuthDTO{}, exceptions.NewForbiddenError()
	}

	userClaims, appClaims, _, err := s.jwt.VerifyUserPurposeToken(
		opts.ConfirmationToken,
		s.BuildGetAccountPublicKeyFn(ctx, BuildGetAccountPublicKeyFnOptions{
			RequestID: opts.RequestID,
			AccountID: opts.AccountID,
			KeyType:   database.TokenKeyTypeEmailVerification,
		}),
	)
	if err != nil {
		logger.ErrorContext(ctx, "Failed to verify user token", "error", err)
		return dtos.AuthDTO{}, exceptions.NewUnauthorizedError()
	}
	if appClaims.ClientID != opts.AppClientID {
		logger.WarnContext(ctx, "Invalid app client ID", "tokenAppClientId", appClaims.ClientID, "appClientId", opts.AppClientID)
		return dtos.AuthDTO{}, exceptions.NewUnauthorizedError()
	}

	userDTO, serviceErr := s.ConfirmAppUser(ctx, ConfirmAppUserOptions{
		RequestID:    opts.RequestID,
		AccountID:    opts.AccountID,
		UserPublicID: userClaims.UserID,
		UserVersion:  userClaims.UserVersion,
	})
	if serviceErr != nil {
		if serviceErr.Code == exceptions.CodeNotFound {
			logger.WarnContext(ctx, "User not found")
			return dtos.AuthDTO{}, exceptions.NewUnauthorizedError()
		}

		logger.ErrorContext(ctx, "Failed to confirm user", "error", serviceErr)
		return dtos.AuthDTO{}, serviceErr
	}

	return s.generateFullUserAuthDTO(
		ctx,
		logger,
		opts.RequestID,
		opts.AccountID,
		&userDTO,
		&appDTO,
		appDTO.DefaultScopes,
		opts.AccountUsername,
		"User confirmed successfully",
	)
}

type GetUserByUsernameOrEmailOptions struct {
	RequestID       string
	AccountID       int64
	UsernameColumn  database.AppUsernameColumn
	UsernameOrEmail string
}

func (s *Services) GetUserByUsernameOrEmail(
	ctx context.Context,
	opts GetUserByUsernameOrEmailOptions,
) (dtos.UserDTO, *exceptions.ServiceError) {
	logger := s.buildLogger(opts.RequestID, usersAuthLocation, "GetUserByUsernameOrEmail").With(
		"accountId", opts.AccountID,
	)
	logger.InfoContext(ctx, "Getting user by username or email...")

	switch opts.UsernameColumn {
	case database.AppUsernameColumnBoth:
		if utils.IsValidEmail(opts.UsernameOrEmail) {
			return s.GetUserByEmail(ctx, GetUserByEmailOptions{
				RequestID: opts.RequestID,
				AccountID: opts.AccountID,
				Email:     opts.UsernameOrEmail,
			})
		}
		if utils.IsValidSlug(opts.UsernameOrEmail) {
			return s.GetUserByUsername(ctx, GetUserByUsernameOptions{
				RequestID: opts.RequestID,
				AccountID: opts.AccountID,
				Username:  opts.UsernameOrEmail,
			})
		}
		logger.WarnContext(ctx, "Invalid username or email", "usernameOrEmail", opts.UsernameOrEmail)
		return dtos.UserDTO{}, exceptions.NewUnauthorizedError()
	case database.AppUsernameColumnEmail:
		if !utils.IsValidEmail(opts.UsernameOrEmail) {
			logger.WarnContext(ctx, "Invalid email", "email", opts.UsernameOrEmail)
			return dtos.UserDTO{}, exceptions.NewValidationError("Invalid email")
		}
		return s.GetUserByEmail(ctx, GetUserByEmailOptions{
			RequestID: opts.RequestID,
			AccountID: opts.AccountID,
			Email:     opts.UsernameOrEmail,
		})
	case database.AppUsernameColumnUsername:
		if !utils.IsValidSlug(opts.UsernameOrEmail) {
			logger.WarnContext(ctx, "Invalid username", "username", opts.UsernameOrEmail)
			return dtos.UserDTO{}, exceptions.NewValidationError("Invalid username")
		}
		return s.GetUserByUsername(ctx, GetUserByUsernameOptions{
			RequestID: opts.RequestID,
			AccountID: opts.AccountID,
			Username:  opts.UsernameOrEmail,
		})
	default:
		logger.WarnContext(ctx, "Invalid username column", "usernameColumn", opts.UsernameColumn)
		return dtos.UserDTO{}, exceptions.NewUnauthorizedError()
	}
}

type LoginUserOptions struct {
	RequestID       string
	AccountID       int64
	AccountUsername string
	AppClientID     string
	AppVersion      int32
	UsernameOrEmail string
	Password        string
}

func (s *Services) LoginUser(
	ctx context.Context,
	opts LoginUserOptions,
) (dtos.AuthDTO, *exceptions.ServiceError) {
	logger := s.buildLogger(opts.RequestID, usersAuthLocation, "LoginUser").With(
		"accountId", opts.AccountID,
		"appClientId", opts.AppClientID,
	)
	logger.InfoContext(ctx, "Logging in user...")

	appDTO, serviceErr := s.GetAppByClientIDVersionAndAccountID(ctx, GetAppByClientIDVersionAndAccountIDOptions{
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

	if !slices.Contains(appDTO.AuthProviders, database.AuthProviderLocal) {
		logger.WarnContext(ctx, "Invalid Provider", "Provider", AuthProviderLocal)
		return dtos.AuthDTO{}, exceptions.NewUnauthorizedError()
	}

	userDTO, serviceErr := s.GetUserByUsernameOrEmail(ctx, GetUserByUsernameOrEmailOptions{
		RequestID:       opts.RequestID,
		AccountID:       opts.AccountID,
		UsernameColumn:  appDTO.UsernameColumn,
		UsernameOrEmail: opts.UsernameOrEmail,
	})
	if serviceErr != nil {
		if serviceErr.Code == exceptions.CodeNotFound {
			logger.WarnContext(ctx, "User not found")
			return dtos.AuthDTO{}, exceptions.NewUnauthorizedError()
		}

		logger.ErrorContext(ctx, "Failed to get user by username or email", "error", serviceErr)
		return dtos.AuthDTO{}, serviceErr
	}

	if _, err := s.database.FindAppProfileByAppIDAndUserID(ctx, database.FindAppProfileByAppIDAndUserIDParams{
		AppID:  appDTO.ID(),
		UserID: userDTO.ID(),
	}); err != nil {
		serviceErr := exceptions.FromDBError(err)
		if serviceErr.Code != exceptions.CodeNotFound {
			logger.ErrorContext(ctx, "Failed to find app profile by app ID and user ID", "error", err)
			return dtos.AuthDTO{}, serviceErr
		}

		if err := s.database.CreateAppProfile(ctx, database.CreateAppProfileParams{
			AccountID: opts.AccountID,
			UserID:    userDTO.ID(),
			AppID:     appDTO.ID(),
		}); err != nil {
			logger.ErrorContext(ctx, "Failed to create app profile", "error", err)
			return dtos.AuthDTO{}, exceptions.NewInternalServerError()
		}
	}

	passwordVerified, err := utils.Argon2CompareHash(opts.Password, userDTO.Password())
	if err != nil {
		logger.ErrorContext(ctx, "Failed to verify password", "error", err)
		return dtos.AuthDTO{}, exceptions.NewInternalServerError()
	}
	if !passwordVerified {
		logger.WarnContext(ctx, "Passwords do not match")
		return dtos.AuthDTO{}, exceptions.NewUnauthorizedError()
	}

	if !userDTO.EmailVerified() {
		logger.InfoContext(ctx, "User is not confirmed, sending new confirmation email")

		if serviceErr := s.sendUserConfirmationEmail(ctx, &userDTO, sendUserConfirmationEmailOptions{
			requestID:       opts.RequestID,
			accountID:       opts.AccountID,
			accountUsername: opts.AccountUsername,
			appVersion:      appDTO.Version(),
			appClientID:     appDTO.ClientID,
			appName:         appDTO.ClientName,
			// TODO: add from app type appConfirmationURI: appDTO.ConfirmationURI,
		}); serviceErr != nil {
			return dtos.AuthDTO{}, serviceErr
		}
	}

	// TODO: add two factor login

	return s.generateFullUserAuthDTO(
		ctx,
		logger,
		opts.RequestID,
		opts.AccountID,
		&userDTO,
		&appDTO,
		appDTO.DefaultScopes,
		opts.AccountUsername,
		"User logged in successfully",
	)
}

type VerifyUserTOTPOptions struct {
	requestID string
	userID    int64
	code      string
}

func (s *Services) VerifyUserTOTP(
	ctx context.Context,
	opts VerifyUserTOTPOptions,
) (bool, *exceptions.ServiceError) {
	logger := s.buildLogger(opts.requestID, usersAuthLocation, "VerifyUserTOTP").With(
		"userId", opts.userID,
	)
	logger.InfoContext(ctx, "Verifying user TOTP...")

	verified, err := s.crypto.VerifyTotpCode(ctx, crypto.VerifyTotpCodeOptions{
		RequestID: opts.requestID,
		Code:      opts.code,
		OwnerID:   opts.userID,
		GetSecret: func(ownerID int64) (crypto.DEKCiphertext, *exceptions.ServiceError) {
			userTOTP, err := s.database.FindUserTotpByUserID(ctx, opts.userID)
			if err != nil {
				serviceErr := exceptions.FromDBError(err)
				if serviceErr.Code == exceptions.CodeNotFound {
					logger.WarnContext(ctx, "User TOTP not found", "error", err)
					return "", exceptions.NewForbiddenError()
				}

				logger.ErrorContext(ctx, "Failed to get user TOTP", "error", err)
				return "", serviceErr
			}

			return userTOTP.Secret, nil
		},
	})
	if err != nil {
		logger.ErrorContext(ctx, "Failed to verify TOTP Code", "error", err)
		return false, exceptions.NewInternalServerError()
	}

	if !verified {
		logger.WarnContext(ctx, "Invalid TOTP Code")
		return false, exceptions.NewUnauthorizedError()
	}

	logger.InfoContext(ctx, "User TOTP verified successfully")
	return true, nil
}

type VerifyUserEmailCodeOptions struct {
	requestID string
	accountID int64
	userID    int64
	code      string
}

func (s *Services) VerifyUserEmailCode(
	ctx context.Context,
	opts VerifyUserEmailCodeOptions,
) (bool, *exceptions.ServiceError) {
	logger := s.buildLogger(opts.requestID, usersAuthLocation, "VerifyUserEmailCode").With(
		"accountId", opts.accountID,
		"userId", opts.userID,
	)
	logger.InfoContext(ctx, "Verifying user email Code...")

	ok, err := s.cache.VerifyTwoFactorCode(ctx, cache.VerifyTwoFactorCodeOptions{
		RequestID: opts.requestID,
		AccountID: opts.accountID,
		UserID:    opts.userID,
		Code:      opts.code,
	})
	if err != nil {
		logger.ErrorContext(ctx, "Failed to verify two factor Code", "error", err)
		return false, exceptions.NewInternalServerError()
	}

	if !ok {
		logger.WarnContext(ctx, "Invalid two factor Code")
		return false, exceptions.NewUnauthorizedError()
	}

	logger.InfoContext(ctx, "User two factor Code verified successfully")
	return true, nil
}

type LogoutUserOptions struct {
	RequestID    string
	AccountID    int64
	AppClientID  string
	AppVersion   int32
	UserPublicID uuid.UUID
	UserVersion  int32
	Token        string
}

func (s *Services) LogoutUser(
	ctx context.Context,
	opts LogoutUserOptions,
) *exceptions.ServiceError {
	logger := s.buildLogger(opts.RequestID, usersAuthLocation, "LogoutUser").With(
		"accountId", opts.AccountID,
		"appClientId", opts.AppClientID,
		"userPublicId", opts.UserPublicID,
		"userVersion", opts.UserVersion,
	)
	logger.InfoContext(ctx, "Logging out user...")

	userClaims, appClaims, _, tokenID, _, err := s.jwt.VerifyUserAuthToken(
		opts.Token,
		utils.SupportedCryptoSuiteEd25519,
		s.BuildGetAccountPublicKeyFn(ctx, BuildGetAccountPublicKeyFnOptions{
			RequestID: opts.RequestID,
			AccountID: opts.AccountID,
			KeyType:   database.TokenKeyTypeRefresh,
		}),
	)
	if err != nil {
		logger.ErrorContext(ctx, "Failed to verify user token", "error", err)
		return exceptions.NewUnauthorizedError()
	}
	if userClaims.UserID != opts.UserPublicID {
		logger.WarnContext(ctx, "Invalid user ID", "tokenUserId", userClaims.UserID, "userPublicId", opts.UserPublicID)
		return exceptions.NewUnauthorizedError()
	}

	appDTO, serviceErr := s.GetAppByClientIDVersionAndAccountID(ctx, GetAppByClientIDVersionAndAccountIDOptions{
		RequestID: opts.RequestID,
		ClientID:  opts.AppClientID,
		Version:   opts.AppVersion,
		AccountID: opts.AccountID,
	})
	if serviceErr != nil {
		logger.ErrorContext(ctx, "Failed to get app by ID", "error", serviceErr)
		return serviceErr
	}
	if appClaims.ClientID != appDTO.ClientID {
		logger.WarnContext(ctx, "Invalid app client ID", "tokenAppClientId", appClaims.ClientID, "appClientId", opts.AppClientID)
		return exceptions.NewUnauthorizedError()
	}

	userDTO, serviceErr := s.GetUserByPublicIDAndVersion(ctx, GetUserByPublicIDAndVersionOptions{
		RequestID: opts.RequestID,
		AccountID: opts.AccountID,
		PublicID:  opts.UserPublicID,
		Version:   opts.UserVersion,
	})
	if serviceErr != nil {
		logger.ErrorContext(ctx, "Failed to get user by ID", "error", serviceErr)
		return serviceErr
	}

	if _, serviceErr := s.GetUserByPublicIDAndVersion(ctx, GetUserByPublicIDAndVersionOptions{
		RequestID: opts.RequestID,
		AccountID: opts.AccountID,
		PublicID:  opts.UserPublicID,
		Version:   opts.UserVersion,
	}); serviceErr != nil {
		logger.ErrorContext(ctx, "Failed to get user by ID", "error", serviceErr)
		return serviceErr
	}

	stn, err := s.database.FindSessionTokenByTokenID(ctx, tokenID)
	if err != nil {
		serviceErr := exceptions.FromDBError(err)
		if serviceErr.Code != exceptions.CodeNotFound {
			logger.ErrorContext(ctx, "Failed to find session token by token ID", "error", err)
			return serviceErr
		}

		logger.WarnContext(ctx, "Session token not found", "tokenID", tokenID)
		return exceptions.NewUnauthorizedError()
	}
	if stn.ExpiresAt.Before(time.Now()) {
		logger.WarnContext(ctx, "Session token expired", "expiresAt", stn.ExpiresAt)
		return exceptions.NewUnauthorizedError()
	}

	userSession, err := s.database.FindUserSessionByUserIDAndSessionUUID(ctx, database.FindUserSessionByUserIDAndSessionUUIDParams{
		UserID:      userDTO.ID(),
		SessionUuid: stn.SessionUuid,
	})
	if err != nil {
		serviceErr := exceptions.FromDBError(err)
		if serviceErr.Code != exceptions.CodeNotFound {
			logger.ErrorContext(ctx, "Failed to find user session by user ID and session UUID", "error", err)
			return serviceErr
		}

		logger.WarnContext(ctx, "User session not found", "userID", opts.UserPublicID, "sessionUUID", tokenID)
		return exceptions.NewUnauthorizedError()
	}
	if err := s.database.DeleteSessionByID(ctx, userSession.SessionID); err != nil {
		logger.ErrorContext(ctx, "Failed to delete session", "error", err)
		return exceptions.FromDBError(err)
	}

	logger.InfoContext(ctx, "User logged out successfully")
	return nil
}

type RefreshUserAccessOptions struct {
	RequestID       string
	AccountID       int64
	AppClientID     string
	AppVersion      int32
	AccountUsername string
	Token           string
	IsCIMD          bool
}

func (s *Services) RefreshUserAccess(
	ctx context.Context,
	opts RefreshUserAccessOptions,
) (dtos.AuthDTO, *exceptions.ServiceError) {
	logger := s.buildLogger(opts.RequestID, usersAuthLocation, "RefreshUserAccess").With(
		"accountId", opts.AccountID,
	)
	logger.InfoContext(ctx, "Refreshing user access token...")

	userClaims, appClaims, scopes, tokenID, _, err := s.jwt.VerifyUserAuthToken(
		opts.Token,
		utils.SupportedCryptoSuiteEd25519,
		s.BuildGetAccountPublicKeyFn(ctx, BuildGetAccountPublicKeyFnOptions{
			RequestID: opts.RequestID,
			AccountID: opts.AccountID,
			KeyType:   database.TokenKeyTypeRefresh,
		}),
	)
	if err != nil {
		logger.ErrorContext(ctx, "Failed to verify refresh token", "error", err)
		return dtos.AuthDTO{}, exceptions.NewUnauthorizedError()
	}
	if appClaims.ClientID != opts.AppClientID {
		logger.WarnContext(ctx, "Invalid app client ID", "tokenAppClientId", appClaims.ClientID, "appClientId", opts.AppClientID)
		return dtos.AuthDTO{}, exceptions.NewUnauthorizedError()
	}
	if opts.IsCIMD && appClaims.Version != 0 {
		logger.WarnContext(ctx, "Invalid app version for CIMD client", "tokenAppVersion", appClaims.Version)
		return dtos.AuthDTO{}, exceptions.NewUnauthorizedError()
	}

	// Check if token is blacklisted
	sessionToken, err := s.database.FindSessionTokenByTokenID(ctx, tokenID)
	if err != nil {
		serviceErr := exceptions.FromDBError(err)
		if serviceErr.Code != exceptions.CodeNotFound {
			logger.ErrorContext(ctx, "Failed to fetch session token", "error", err)
			return dtos.AuthDTO{}, exceptions.NewInternalServerError()
		}

		logger.WarnContext(ctx, "Token was not found in the DB, it is probably revoked")
		return dtos.AuthDTO{}, exceptions.NewUnauthorizedError()
	}
	if sessionToken.ExpiresAt.Before(time.Now()) {
		if err := s.database.DeleteSessionToken(ctx, tokenID); err != nil {
			logger.ErrorContext(ctx, "Failed to delete session token", "error", err)
			return dtos.AuthDTO{}, exceptions.NewInternalServerError()
		}

		logger.WarnContext(ctx, "Session token is expired")
		return dtos.AuthDTO{}, exceptions.NewUnauthorizedError()
	}

	userDTO, serviceErr := s.GetUserByPublicIDAndVersion(ctx, GetUserByPublicIDAndVersionOptions{
		RequestID: opts.RequestID,
		AccountID: opts.AccountID,
		PublicID:  userClaims.UserID,
		Version:   userClaims.UserVersion,
	})
	if serviceErr != nil {
		logger.ErrorContext(ctx, "Failed to get user by ID", "error", serviceErr)
		return dtos.AuthDTO{}, serviceErr
	}

	userVersion := userDTO.Version()
	if userVersion != userClaims.UserVersion {
		logger.WarnContext(ctx, "User version mismatch", "claimsVersion", userClaims.UserVersion, "userVersion", userVersion)
		return dtos.AuthDTO{}, exceptions.NewUnauthorizedError()
	}
	if !userDTO.IsActive() {
		logger.WarnContext(ctx, "User account is not active")
		return dtos.AuthDTO{}, exceptions.NewUnauthorizedError()
	}

	var appDTO dtos.AppDTO
	if opts.IsCIMD {
		appDTO = dtos.AppDTO{ClientID: opts.AppClientID}
	} else {
		var appErr *exceptions.ServiceError
		appDTO, appErr = s.GetAppByClientIDVersionAndAccountID(ctx, GetAppByClientIDVersionAndAccountIDOptions{
			RequestID: opts.RequestID,
			AccountID: opts.AccountID,
			ClientID:  appClaims.ClientID,
			Version:   appClaims.Version,
		})
		if appErr != nil {
			if appErr.Code == exceptions.CodeNotFound {
				logger.WarnContext(ctx, "App not found")
				return dtos.AuthDTO{}, exceptions.NewUnauthorizedError()
			}

			logger.ErrorContext(ctx, "Failed to get app by ID", "error", appErr)
			return dtos.AuthDTO{}, appErr
		}

		if _, err := s.database.FindAppProfileByAppIDAndUserID(ctx, database.FindAppProfileByAppIDAndUserIDParams{
			AppID:  appDTO.ID(),
			UserID: userDTO.ID(),
		}); err != nil {
			serviceErr := exceptions.FromDBError(err)
			if serviceErr.Code == exceptions.CodeNotFound {
				logger.WarnContext(ctx, "App profile not found")
				return dtos.AuthDTO{}, exceptions.NewUnauthorizedError()
			}

			logger.ErrorContext(ctx, "Failed to get app profile", "error", serviceErr)
			return dtos.AuthDTO{}, serviceErr
		}
	}

	// TODO: fix all user login logic
	return s.generateFullUserAuthDTO(
		ctx,
		logger,
		opts.RequestID,
		opts.AccountID,
		&userDTO,
		&appDTO,
		scopes,
		opts.AccountUsername,
		"User access token refreshed successfully",
	)
}

type ForgotUserPasswordOptions struct {
	RequestID       string
	AccountID       int64
	AccountUsername string
	AppClientID     string
	AppVersion      int32
	Email           string
}

func (s *Services) ForgotUserPassword(
	ctx context.Context,
	opts ForgotUserPasswordOptions,
) (dtos.MessageDTO, *exceptions.ServiceError) {
	logger := s.buildLogger(opts.RequestID, usersAuthLocation, "ForgotUserPassword").With(
		"accountId", opts.AccountID,
		"appClientId", opts.AppClientID,
	)
	logger.InfoContext(ctx, "Forgout user password...")

	appDTO, serviceErr := s.GetAppByClientIDVersionAndAccountID(ctx, GetAppByClientIDVersionAndAccountIDOptions{
		RequestID: opts.RequestID,
		AccountID: opts.AccountID,
		ClientID:  opts.AppClientID,
		Version:   opts.AppVersion,
	})
	if serviceErr != nil {
		if serviceErr.Code != exceptions.CodeNotFound {
			logger.WarnContext(ctx, "App not found")
			return dtos.MessageDTO{}, exceptions.NewUnauthorizedError()
		}

		logger.ErrorContext(ctx, "Failed to get app by ID", "serviceError", serviceErr)
		return dtos.MessageDTO{}, serviceErr
	}

	if !slices.Contains(appDTO.AuthProviders, database.AuthProviderLocal) {
		logger.WarnContext(ctx, "Username and password provider missing", "appProviders", appDTO.AuthProviders)
		return dtos.MessageDTO{}, exceptions.NewForbiddenError()
	}

	email := utils.Lowered(opts.Email)
	userDTO, serviceErr := s.GetUserByEmail(ctx, GetUserByEmailOptions{
		RequestID: opts.RequestID,
		AccountID: opts.AccountID,
		Email:     email,
	})
	if serviceErr != nil {
		if serviceErr.Code != exceptions.CodeNotFound {
			logger.WarnContext(ctx, "User not found")
			return dtos.NewMessageDTO(forgotUserMessage), nil
		}

		logger.ErrorContext(ctx, "Failed to get user by email", "serviceError", serviceErr)
		return dtos.MessageDTO{}, serviceErr
	}

	if _, err := s.database.FindAppProfileByAppIDAndUserID(ctx, database.FindAppProfileByAppIDAndUserIDParams{
		AppID:  appDTO.ID(),
		UserID: userDTO.ID(),
	}); err != nil {
		serviceErr := exceptions.FromDBError(err)
		if serviceErr.Code != exceptions.CodeNotFound {
			logger.WarnContext(ctx, "App profile not found")
			return dtos.NewMessageDTO(forgotMessage), nil
		}

		logger.ErrorContext(ctx, "Failed to get app profile", "serviceError", serviceErr)
		return dtos.MessageDTO{}, serviceErr
	}

	resetToken, err := s.jwt.CreateUserPurposeToken(tokens.UserPurposeTokenOptions{
		TokenType:       tokens.PurposeTokenTypeReset,
		AccountUsername: opts.AccountUsername,
		UserPublicID:    userDTO.PublicID,
		UserVersion:     userDTO.Version(),
		AppClientID:     appDTO.ClientID,
		AppVersion:      appDTO.Version(),
		Path:            paths.AppsBase + paths.UsersBase + paths.AuthResetPassword,
	})
	if err != nil {
		logger.ErrorContext(ctx, "Failed to create reset token", "error", err)
		return dtos.MessageDTO{}, exceptions.NewInternalServerError()
	}

	signedResetToken, serviceErr := s.crypto.SignToken(ctx, crypto.SignTokenOptions{
		RequestID: opts.RequestID,
		Token:     resetToken,
		GetJWKfn: s.BuildGetEncryptedAccountJWKFn(ctx, BuildGetEncryptedAccountJWKFnOptions{
			RequestID: opts.RequestID,
			KeyType:   database.TokenKeyTypePasswordReset,
			AccountID: opts.AccountID,
		}),
		GetDecryptDEKfn: s.BuildGetDecAccountDEKFn(ctx, BuildGetDecAccountDEKFnOptions{
			RequestID: opts.RequestID,
			AccountID: opts.AccountID,
		}),
		GetEncryptDEKfn: s.BuildGetEncAccountDEKfn(ctx, BuildGetEncAccountDEKOptions{
			RequestID: opts.RequestID,
			AccountID: opts.AccountID,
		}),
		StoreFN: s.BuildUpdateJWKDEKFn(ctx, BuildUpdateJWKDEKFnOptions{
			RequestID: opts.RequestID,
		}),
	})
	if serviceErr != nil {
		logger.ErrorContext(ctx, "Failed to sign reset token", "serviceError", serviceErr)
		return dtos.MessageDTO{}, serviceErr
	}

	if err := s.mail.PublishUserResetEmail(ctx, mailer.UserResetEmailOptions{
		RequestID:  opts.RequestID,
		AppName:    appDTO.ClientName,
		Email:      userDTO.Email,
		ResetToken: signedResetToken,
		// TODO: add from app type ResetURI: appDTO.ResetURI,
	}); err != nil {
		logger.ErrorContext(ctx, "Failed to publish reset email", "error", err)
		return dtos.MessageDTO{}, exceptions.NewInternalServerError()
	}

	return dtos.NewMessageDTO(forgotUserMessage), nil
}

type ResetUserPasswordOptions struct {
	RequestID   string
	AccountID   int64
	AppClientID string
	AppVersion  int32
	Password    string
	ResetToken  string
}

func (s *Services) ResetUserPassword(
	ctx context.Context,
	opts ResetUserPasswordOptions,
) (dtos.MessageDTO, *exceptions.ServiceError) {
	logger := s.buildLogger(opts.RequestID, usersAuthLocation, "ResetUserPassword").With(
		"accountId", opts.AccountID,
		"appClientId", opts.AppClientID,
	)
	logger.InfoContext(ctx, "Forgout user password...")

	userClaims, appClaims, _, err := s.jwt.VerifyUserPurposeToken(
		opts.ResetToken,
		s.BuildGetAccountPublicKeyFn(ctx, BuildGetAccountPublicKeyFnOptions{
			RequestID: opts.RequestID,
			AccountID: opts.AccountID,
			KeyType:   database.TokenKeyTypePasswordReset,
		}),
	)
	if err != nil {
		logger.ErrorContext(ctx, "Failed to verify refresh token", "error", err)
		return dtos.MessageDTO{}, exceptions.NewUnauthorizedError()
	}
	if appClaims.ClientID != opts.AppClientID {
		logger.WarnContext(ctx, "Invalid app client ID", "tokenAppClientId", appClaims.ClientID, "appClientId", opts.AppClientID)
		return dtos.MessageDTO{}, exceptions.NewUnauthorizedError()
	}

	appDTO, serviceErr := s.GetAppByClientIDVersionAndAccountID(ctx, GetAppByClientIDVersionAndAccountIDOptions{
		RequestID: opts.RequestID,
		AccountID: opts.AccountID,
		ClientID:  opts.AppClientID,
		Version:   opts.AppVersion,
	})
	if serviceErr != nil {
		if serviceErr.Code != exceptions.CodeNotFound {
			logger.WarnContext(ctx, "App not found")
			return dtos.MessageDTO{}, exceptions.NewUnauthorizedError()
		}

		logger.ErrorContext(ctx, "Failed to get app by ID", "serviceError", serviceErr)
		return dtos.MessageDTO{}, serviceErr
	}

	if !slices.Contains(appDTO.AuthProviders, database.AuthProviderLocal) {
		logger.WarnContext(ctx, "Username and password provider missing", "appProviders", appDTO.AuthProviders)
		return dtos.MessageDTO{}, exceptions.NewForbiddenError()
	}

	userDTO, serviceErr := s.GetUserByPublicIDAndVersion(ctx, GetUserByPublicIDAndVersionOptions{
		RequestID: opts.RequestID,
		AccountID: opts.AccountID,
		PublicID:  userClaims.UserID,
		Version:   userClaims.UserVersion,
	})
	if serviceErr != nil {
		if serviceErr.Code != exceptions.CodeNotFound {
			logger.WarnContext(ctx, "User not found")
			return dtos.MessageDTO{}, exceptions.NewUnauthorizedError()
		}

		logger.ErrorContext(ctx, "Failed to get user by ID", "serviceError", serviceErr)
		return dtos.MessageDTO{}, serviceErr
	}

	userVersion := userDTO.Version()
	if userVersion != userClaims.UserVersion {
		logger.WarnContext(ctx, "User and claims versions do not match",
			"userVersion", userVersion,
			"claimsVersion", userClaims.UserVersion,
		)
		return dtos.MessageDTO{}, exceptions.NewUnauthorizedError()
	}

	if _, err := s.database.FindAppProfileByAppIDAndUserID(ctx, database.FindAppProfileByAppIDAndUserIDParams{
		AppID:  appDTO.ID(),
		UserID: userDTO.ID(),
	}); err != nil {
		serviceErr := exceptions.FromDBError(err)
		if serviceErr.Code != exceptions.CodeNotFound {
			logger.WarnContext(ctx, "App profile not found", "serviceError", serviceErr)
			return dtos.MessageDTO{}, exceptions.NewUnauthorizedError()
		}

		logger.ErrorContext(ctx, "Failed to get app profile", "serviceError", serviceErr)
		return dtos.MessageDTO{}, serviceErr
	}

	var password pgtype.Text
	hashedPassword, err := utils.Argon2HashString(opts.Password)
	if err != nil {
		logger.ErrorContext(ctx, "Failed to hash password", "error", err)
		return dtos.MessageDTO{}, exceptions.NewInternalServerError()
	}

	if err := password.Scan(hashedPassword); err != nil {
		logger.ErrorContext(ctx, "Failed pass password to text", "error", err)
		return dtos.MessageDTO{}, exceptions.NewInternalServerError()
	}

	_, err = s.database.FindUserAuthProviderByUserIDAndProvider(ctx, database.FindUserAuthProviderByUserIDAndProviderParams{
		UserID:   userDTO.ID(),
		Provider: database.AuthProviderLocal,
	})
	if err == nil {
		if _, err := s.database.UpdateUserPassword(ctx, database.UpdateUserPasswordParams{
			ID:       userDTO.ID(),
			Password: password,
		}); err != nil {
			logger.ErrorContext(ctx, "Failed to update user password", "error", err)
			return dtos.MessageDTO{}, exceptions.FromDBError(err)
		}

		logger.InfoContext(ctx, "User password reset successfully")
		return dtos.NewMessageDTO(resetUserMessage), nil
	}
	if exceptions.FromDBError(err).Code != exceptions.CodeNotFound {
		logger.ErrorContext(ctx, "Failed to find user auth provider", "error", err)
		return dtos.MessageDTO{}, exceptions.NewInternalServerError()
	}

	qrs, txn, err := s.database.BeginTx(ctx)
	if err != nil {
		logger.ErrorContext(ctx, "Failed to start transaction", "error", err)
		return dtos.MessageDTO{}, exceptions.FromDBError(err)
	}
	defer func() {
		logger.DebugContext(ctx, "Finalizing transaction")
		s.database.FinalizeTx(ctx, txn, err, serviceErr)
	}()

	if _, err = qrs.UpdateUserPassword(ctx, database.UpdateUserPasswordParams{
		ID:       userDTO.ID(),
		Password: password,
	}); err != nil {
		logger.ErrorContext(ctx, "Failed to update user password", "error", err)
		serviceErr = exceptions.FromDBError(err)
		return dtos.MessageDTO{}, serviceErr
	}

	if err = qrs.CreateUserAuthProvider(ctx, database.CreateUserAuthProviderParams{
		AccountID: opts.AccountID,
		UserID:    userDTO.ID(),
		Provider:  database.AuthProviderLocal,
	}); err != nil {
		logger.ErrorContext(ctx, "Failed to create username and password user auth provider", "error", err)
		serviceErr = exceptions.FromDBError(err)
		return dtos.MessageDTO{}, serviceErr
	}

	logger.InfoContext(ctx, "User password reset successfully")
	return dtos.NewMessageDTO(resetUserMessage), nil
}

type ImplicitOAuthAuthorizationOptions struct {
	RequestID       string
	AccountID       int64
	AccountUsername string
	BackendDomain   string
	ClientID        string
	RedirectURI     string
	Nonce           string
	UserClaims      tokens.UserAuthClaims
	AppClaims       tokens.AppClaims
}

func (s *Services) ImplicitOAuthAuthorization(
	ctx context.Context,
	opts ImplicitOAuthAuthorizationOptions,
) (string, *exceptions.ServiceError) {
	logger := s.buildLogger(opts.RequestID, usersAuthLocation, "ImplicitOAuthAuthorization").With(
		"clientId", opts.ClientID,
		"accountId", opts.AccountID,
	)
	if opts.ClientID == "" || opts.ClientID != opts.AppClaims.ClientID || opts.Nonce == "" {
		return "", exceptions.NewUnauthorizedError()
	}

	appDTO, serviceErr := s.GetAppByClientIDVersionAndAccountID(ctx, GetAppByClientIDVersionAndAccountIDOptions{
		RequestID: opts.RequestID,
		ClientID:  opts.ClientID,
		Version:   opts.AppClaims.Version,
		AccountID: opts.AccountID,
	})
	if serviceErr != nil {
		return "", serviceErr
	}
	if !slices.Contains(appDTO.GrantTypes, database.GrantTypeImplicit) ||
		!slices.Contains(appDTO.ResponseTypes, database.ResponseTypeIDToken) {
		return "", exceptions.NewForbiddenError()
	}
	if !slices.Contains(appDTO.RedirectURIs, opts.RedirectURI) {
		return "", exceptions.NewForbiddenError()
	}

	if _, serviceErr := s.GetUserByPublicIDAndVersion(ctx, GetUserByPublicIDAndVersionOptions{
		RequestID: opts.RequestID,
		PublicID:  opts.UserClaims.UserID,
		Version:   opts.UserClaims.UserVersion,
		AccountID: opts.AccountID,
	}); serviceErr != nil {
		return "", serviceErr
	}

	ttl := int64(appDTO.IDTokenTTL)
	if ttl <= 0 {
		ttl = s.jwt.GetAccessTTL()
	}
	token, err := tokens.CreateUserIDToken(tokens.UserIDTokenOptions{
		Issuer:       fmt.Sprintf("https://%s.%s", opts.AccountUsername, utils.ProcessURL(opts.BackendDomain)),
		ClientID:     appDTO.ClientID,
		UserPublicID: opts.UserClaims.UserID,
		Nonce:        opts.Nonce,
		TTL:          time.Second * time.Duration(ttl),
	})
	if err != nil {
		logger.ErrorContext(ctx, "Failed to create user ID token", "error", err)
		return "", exceptions.NewInternalServerError()
	}

	signedToken, serviceErr := s.crypto.SignToken(ctx, crypto.SignTokenOptions{
		RequestID: opts.RequestID,
		Token:     token,
		GetJWKfn: s.BuildGetEncryptedAccountJWKFn(ctx, BuildGetEncryptedAccountJWKFnOptions{
			RequestID: opts.RequestID,
			KeyType:   database.TokenKeyTypeIDToken,
			AccountID: opts.AccountID,
		}),
		GetDecryptDEKfn: s.BuildGetDecAccountDEKFn(ctx, BuildGetDecAccountDEKFnOptions{
			RequestID: opts.RequestID,
			AccountID: opts.AccountID,
		}),
		GetEncryptDEKfn: s.BuildGetEncAccountDEKfn(ctx, BuildGetEncAccountDEKOptions{
			RequestID: opts.RequestID,
			AccountID: opts.AccountID,
		}),
		StoreFN: s.BuildUpdateJWKDEKFn(ctx, BuildUpdateJWKDEKFnOptions{RequestID: opts.RequestID}),
	})
	if serviceErr != nil {
		return "", serviceErr
	}
	return signedToken, nil
}
