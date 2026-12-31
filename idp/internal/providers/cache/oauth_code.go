// Copyright (c) 2025 Afonso Barracha
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

package cache

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"

	"github.com/tugascript/devlogs/idp/internal/utils"
)

const (
	oauthCodePrefix   string = "oauth_code"
	oauthCodeLocation string = "oauth_code"

	codeByteLen int = 16
)

func buildOAuthCodeKey(codeID string) string {
	return fmt.Sprintf("%s:%s", oauthCodePrefix, utils.Sha256HashHex(codeID))
}

type OAuthCodeData struct {
	Email           string `json:"email"`
	GivenName       string `json:"given_name"`
	FamilyName      string `json:"family_name"`
	Provider        string `json:"provider"`
	Challenge       string `json:"challenge"`
	AccountID       int64  `json:"account_id"`
	AccountUsername string `json:"account_username"`
	AppClientID     string `json:"app_client_id"`
	AppVersion      int32  `json:"app_version"`
	RedirectURI     string `json:"redirect_uri,omitempty"`
	IsCIMD          bool   `json:"is_cimd,omitempty"`
	Code            string `json:"code"`
}

type GenerateOAuthCodeOptions struct {
	RequestID       string
	Email           string
	GivenName       string
	FamilyName      string
	Provider        string
	Challenge       string
	AccountID       int64
	AccountUsername string
	AppClientID     string
	AppVersion      int32
	RedirectURI     string
	IsCIMD          bool
}

func (c *Cache) GenerateOAuthCode(ctx context.Context, opts GenerateOAuthCodeOptions) (string, error) {
	logger := utils.BuildLogger(c.logger, utils.LoggerOptions{
		Location:  oauthCodeLocation,
		Method:    "GenerateOAuthCode",
		RequestID: opts.RequestID,
	})
	logger.DebugContext(ctx, "Generating OAuth code...")

	codeID := utils.Base62UUID()
	code, err := utils.GenerateBase62Secret(codeByteLen)
	if err != nil {
		logger.ErrorContext(ctx, "Error generating OAuth code", "error", err)
		return "", err
	}
	key := buildOAuthCodeKey(codeID)

	data := OAuthCodeData{
		Email:           opts.Email,
		GivenName:       opts.GivenName,
		FamilyName:      opts.FamilyName,
		Provider:        opts.Provider,
		Challenge:       opts.Challenge,
		AccountID:       opts.AccountID,
		AccountUsername: opts.AccountUsername,
		AppClientID:     opts.AppClientID,
		AppVersion:      opts.AppVersion,
		RedirectURI:     opts.RedirectURI,
		IsCIMD:          opts.IsCIMD,
		Code:            utils.Sha256HashHex(code),
	}
	val, err := json.Marshal(data)
	if err != nil {
		logger.ErrorContext(ctx, "Error marshalling OAuth code data", "error", err)
		return "", err
	}

	if err := c.kv().SetWithContext(ctx, key, val, c.oauthCodeTTL); err != nil {
		logger.ErrorContext(ctx, "Error caching OAuth code", "error", err)
		return "", err
	}

	return fmt.Sprintf("%s-%s", codeID, code), nil
}

type VerifyOAuthCodeOptions struct {
	RequestID       string
	Code            string
	AccountID       int64
	AccountUsername string
	AppClientID     string
	AppVersion      int32
	RedirectURI     string
	IsCIMD          bool
}

func (c *Cache) VerifyOAuthCode(ctx context.Context, opts VerifyOAuthCodeOptions) (OAuthCodeData, bool, error) {
	logger := utils.BuildLogger(c.logger, utils.LoggerOptions{
		Location:  oauthCodeLocation,
		Method:    "VerifyOAuthCode",
		RequestID: opts.RequestID,
	})
	logger.DebugContext(ctx, "Verifying OAuth code...")

	parts := strings.Split(opts.Code, "-")
	if len(parts) != 2 || parts[0] == "" || parts[1] == "" {
		logger.DebugContext(ctx, "Invalid OAuth code")
		return OAuthCodeData{}, false, nil
	}

	key := buildOAuthCodeKey(parts[0])
	valByte, err := c.kv().GetWithContext(ctx, key)
	if err != nil {
		logger.ErrorContext(ctx, "Error getting OAuth code", "error", err)
		return OAuthCodeData{}, false, err
	}
	if valByte == nil {
		logger.DebugContext(ctx, "OAuth code not found")
		return OAuthCodeData{}, false, nil
	}

	var data OAuthCodeData
	if err := json.Unmarshal(valByte, &data); err != nil {
		logger.ErrorContext(ctx, "Error unmarshalling OAuth code data", "error", err)
		return OAuthCodeData{}, false, err
	}
	if data.AccountID != opts.AccountID ||
		data.AccountUsername != opts.AccountUsername ||
		data.AppClientID != opts.AppClientID ||
		data.AppVersion != opts.AppVersion ||
		data.IsCIMD != opts.IsCIMD ||
		data.RedirectURI != opts.RedirectURI {
		logger.WarnContext(ctx, "OAuth code context does not match",
			"accountID", data.AccountID,
			"expectedAccountID", opts.AccountID,
			"appClientID", data.AppClientID,
			"expectedAppClientID", opts.AppClientID,
			"isCIMD", data.IsCIMD,
			"expectedIsCIMD", opts.IsCIMD,
		)
		return OAuthCodeData{}, false, nil
	}

	ok, err := utils.CompareShaHex(parts[1], data.Code)
	if err != nil {
		logger.ErrorContext(ctx, "Error comparing OAuth code", "error", err)
		return OAuthCodeData{}, false, err
	}
	if !ok {
		logger.DebugContext(ctx, "Invalid OAuth code")
		return OAuthCodeData{}, false, nil
	}
	if err := c.kv().DeleteWithContext(ctx, key); err != nil {
		logger.ErrorContext(ctx, "Error delete OAuth code", "error", err)
		return OAuthCodeData{}, false, err
	}

	return data, true, nil
}
