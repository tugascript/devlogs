// Copyright (c) 2025 Afonso Barracha
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

package params

type OAuthQueryParams struct {
	ClientID        string `validate:"required,oneof=apple facebook github google microsoft"`
	ResponseType    string `validate:"required,oneof=code"`
	Challenge       string `validate:"required,min=1"`
	ChallengeMethod string `validate:"omitempty,oneof=plain s256 S256"`
	State           string `validate:"required,min=1"`
}

type UserOAuthQueryParams struct {
	ClientID        string `validate:"required,min=1,max=2048"`
	Provider        string `validate:"required,oneof=apple facebook github google microsoft"`
	ResponseType    string `validate:"required,eq=code"`
	RedirectURI     string `validate:"required,uri"`
	Challenge       string `validate:"required,min=1"`
	ChallengeMethod string `validate:"omitempty,oneof=plain s256 S256"`
	State           string `validate:"required,min=1"`
}
