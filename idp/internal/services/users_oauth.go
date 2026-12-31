// Copyright (c) 2026 Afonso Barracha
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

package services

import (
	"context"
	"log/slog"
	"reflect"
	"slices"

	"github.com/tugascript/devlogs/idp/internal/exceptions"
	"github.com/tugascript/devlogs/idp/internal/providers/cache"
	"github.com/tugascript/devlogs/idp/internal/services/dtos"
	"github.com/tugascript/devlogs/idp/internal/utils"
)

const (
	usersOAuthLocation string = "users_oauth"
)

type OAuthLoginUserOptions struct {
	RequestID         string
	Code              string
	ChallengeVerifier string
	AccountID         int64
	AccountUsername   string
	AppClientID       string
	AppVersion        int32
	IPAddress         string
	UserAgent         string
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

	oauthData, ok, err := s.cache.VerifyOAuthCode(ctx, cache.VerifyOAuthCodeOptions{
		RequestID:       opts.RequestID,
		Code:            opts.Code,
		AccountID:       opts.AccountID,
		AccountUsername: opts.AccountUsername,
		AppClientID:     opts.AppClientID,
		AppVersion:      opts.AppVersion,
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

	authProvider, serviceErr := mapAuthProvider(oauthData.Provider)
	if serviceErr != nil {
		logger.ErrorContext(ctx, "Failed to map auth provider", "serviceError", serviceErr)
		return dtos.AuthDTO{}, serviceErr
	}
	if !slices.Contains(appDTO.AuthProviders, authProvider) {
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
		appDTO.DefaultScopes,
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
