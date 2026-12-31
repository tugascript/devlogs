// Copyright (c) 2025 Afonso Barracha
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

package cache

import (
	"context"
	"encoding/json"

	"github.com/tugascript/devlogs/idp/internal/utils"
)

const (
	oauthStatePrefix   string = "oauth_state"
	oauthStateLocation string = "oauth_state"
)

func buildOAuthStateKey(state string) string {
	return oauthStatePrefix + ":" + utils.Sha256HashHex(state)
}

type SaveOAuthStateDataOptions struct {
	RequestID       string
	State           string
	Provider        string
	RequestState    string
	Challenge       string
	AccountID       int64
	AccountUsername string
	AppClientID     string
	AppVersion      int32
	RedirectURI     string
	IsCIMD          bool
}

type OAuthStateData struct {
	Provider        string `json:"provider"`
	RequestState    string `json:"request_state"`
	Challenge       string `json:"challenge"`
	AccountID       int64  `json:"account_id,omitempty"`
	AccountUsername string `json:"account_username,omitempty"`
	AppClientID     string `json:"app_client_id,omitempty"`
	AppVersion      int32  `json:"app_version,omitempty"`
	RedirectURI     string `json:"redirect_uri,omitempty"`
	IsCIMD          bool   `json:"is_cimd,omitempty"`
}

func (c *Cache) SaveOAuthStateData(ctx context.Context, opts SaveOAuthStateDataOptions) error {
	logger := utils.BuildLogger(c.logger, utils.LoggerOptions{
		Location:  oauthStateLocation,
		Method:    "SaveOAuthStateData",
		RequestID: opts.RequestID,
	})
	logger.DebugContext(ctx, "Adding OAuth state...")

	data := OAuthStateData{
		Provider:        opts.Provider,
		RequestState:    opts.RequestState,
		Challenge:       opts.Challenge,
		AccountID:       opts.AccountID,
		AccountUsername: opts.AccountUsername,
		AppClientID:     opts.AppClientID,
		AppVersion:      opts.AppVersion,
		RedirectURI:     opts.RedirectURI,
		IsCIMD:          opts.IsCIMD,
	}
	dataBytes, err := json.Marshal(data)
	if err != nil {
		logger.ErrorContext(ctx, "Error marshalling OAuth state data", "error", err)
		return err
	}

	return c.kv().SetWithContext(
		ctx,
		buildOAuthStateKey(opts.State),
		dataBytes,
		c.oauthStateTTL,
	)
}

type GetOAuthStateOptions struct {
	RequestID string
	State     string
}

func (c *Cache) GetOAuthState(
	ctx context.Context,
	opts GetOAuthStateOptions,
) (OAuthStateData, bool, error) {
	logger := utils.BuildLogger(c.logger, utils.LoggerOptions{
		Location:  oauthStateLocation,
		Method:    "GetOAuthState",
		RequestID: opts.RequestID,
	})
	logger.DebugContext(ctx, "Getting OAuth state...")
	key := buildOAuthStateKey(opts.State)
	valByte, err := c.kv().GetWithContext(ctx, key)

	if err != nil {
		logger.ErrorContext(ctx, "Error verifying OAuth state", "error", err)
		return OAuthStateData{}, false, err
	}
	if valByte == nil {
		logger.DebugContext(ctx, "OAuth state not found")
		return OAuthStateData{}, false, nil
	}

	var data OAuthStateData
	if err := json.Unmarshal(valByte, &data); err != nil {
		logger.ErrorContext(ctx, "Error unmarshalling OAuth state data", "error", err)
		return OAuthStateData{}, false, err
	}
	if err := c.kv().DeleteWithContext(ctx, key); err != nil {
		logger.ErrorContext(ctx, "Error deleting OAuth state", "error", err)
		return OAuthStateData{}, false, err
	}

	return data, true, nil
}
