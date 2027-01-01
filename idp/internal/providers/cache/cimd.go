// Copyright (c) 2026 Afonso Barracha
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

package cache

import (
	"context"
	"encoding/json"
	"fmt"
	"time"

	"github.com/tugascript/devlogs/idp/internal/services/dtos"
	"github.com/tugascript/devlogs/idp/internal/utils"
)

const (
	cimdMetadataPrefix     = "oauth_cimd_metadata"
	cimdAssertionJTIPrefix = "oauth_cimd_jti"
)

func cimdMetadataCacheKey(clientID string) string {
	return fmt.Sprintf("%s:%s", cimdMetadataPrefix, utils.Sha256HashHex(clientID))
}

func cimdAssertionJTICacheKey(clientID, jti string) string {
	return fmt.Sprintf("%s:%s", cimdAssertionJTIPrefix, utils.Sha256HashHex(clientID+"\x00"+jti))
}

// ConsumeCIMDAssertionJTI marks a private_key_jwt jti as used for the given
// client ID for ttl. Returns true on first use, false on replay or non-positive ttl.
func (c *Cache) ConsumeCIMDAssertionJTI(ctx context.Context, clientID, jti string, ttl time.Duration) (bool, error) {
	if ttl <= 0 {
		return false, nil
	}
	key := cimdAssertionJTICacheKey(clientID, jti)
	existing, err := c.kv().GetWithContext(ctx, key)
	if err != nil {
		return false, err
	}
	if existing != nil {
		return false, nil
	}
	if err := c.kv().SetWithContext(ctx, key, []byte("1"), ttl); err != nil {
		return false, err
	}
	return true, nil
}

func (c *Cache) GetCIMDMetadata(ctx context.Context, clientID string) (*dtos.CIMDClientMetadata, error) {
	data, err := c.kv().GetWithContext(ctx, cimdMetadataCacheKey(clientID))
	if err != nil || data == nil {
		return nil, err
	}
	var metadata dtos.CIMDClientMetadata
	if err := json.Unmarshal(data, &metadata); err != nil {
		return nil, err
	}
	return &metadata, nil
}

func (c *Cache) SetCIMDMetadata(ctx context.Context, clientID string, metadata dtos.CIMDClientMetadata, ttl time.Duration) error {
	if ttl <= 0 {
		return nil
	}
	data, err := json.Marshal(metadata)
	if err != nil {
		return err
	}
	return c.kv().SetWithContext(ctx, cimdMetadataCacheKey(clientID), data, ttl)
}
