// Copyright (c) 2025 Afonso Barracha
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

package dtos

import (
	"encoding/json"

	"github.com/google/uuid"

	"github.com/tugascript/devlogs/idp/internal/exceptions"
	"github.com/tugascript/devlogs/idp/internal/providers/database"
)

type UserDTO struct {
	PublicID uuid.UUID `json:"id"`
	Email    string    `json:"email"`
	Username string    `json:"username"`
	DataDTO

	id             int64
	version        int32
	emailVerified  bool
	activityStatus database.ActivityStatus
	password       string
}

func (u *UserDTO) ID() int64 {
	return u.id
}

func (u *UserDTO) Version() int32 {
	return u.version
}

func (u *UserDTO) Password() string {
	return u.password
}

func (u *UserDTO) EmailVerified() bool {
	return u.emailVerified
}

func (u *UserDTO) IsActive() bool {
	return u.activityStatus == database.ActivityStatusActive
}

func MapUserToDTO(user *database.User) (UserDTO, *exceptions.ServiceError) {
	data := make(DataDTO)
	if err := json.Unmarshal(user.UserData, &data); err != nil {
		return UserDTO{}, exceptions.NewInternalServerError()
	}

	return UserDTO{
		id:             user.ID,
		PublicID:       user.PublicID,
		Email:          user.Email,
		Username:       user.Username,
		DataDTO:        data,
		version:        user.Version,
		emailVerified:  user.EmailVerified,
		activityStatus: user.ActivityStatus,
		password:       user.Password.String,
	}, nil
}
