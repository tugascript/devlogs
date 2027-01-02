// Copyright (c) 2025 Afonso Barracha
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

package cache

import (
	"context"
	"log/slog"
	"sync"
	"time"

	fiberRedis "github.com/gofiber/storage/redis/v3"
	"github.com/redis/go-redis/v9"

	"github.com/tugascript/devlogs/idp/internal/utils"
)

const (
	logLayer string = utils.ProvidersLogLayer + "/cache"

	csrfTokenByteLen  int = 16
	sessionKeyByteLen int = 32
)

type KVStorage interface {
	GetWithContext(ctx context.Context, key string) ([]byte, error)
	SetWithContext(ctx context.Context, key string, val []byte, exp time.Duration) error
	DeleteWithContext(ctx context.Context, key string) error
}

type Cache struct {
	logger             *slog.Logger
	storage            *fiberRedis.Storage
	testStorage        KVStorage
	testNXMu           sync.Mutex
	kekTTL             time.Duration
	dekDecTTL          time.Duration
	dekEncTTL          time.Duration
	publicJWKTTL       time.Duration
	privateJWKTTL      time.Duration
	publicJWKsTTL      time.Duration
	accountUsernameTTL time.Duration
	wellKnownTTL       time.Duration
	oauthStateTTL      time.Duration
	oauthCodeTTL       time.Duration
	oauthCodeSec       int64
}

func NewCache(
	logger *slog.Logger,
	storage *fiberRedis.Storage,
	kekTTL int64,
	dekDecTTL int64,
	dekEncTTL int64,
	publicJWKTTL int64,
	privateJWKTTL int64,
	publicJWKsTTL int64,
	accountUsernameTTL int64,
	wellKnownTTL int64,
	oauthStateTTL int64,
	oauthCodeTTL int64,
) *Cache {
	return &Cache{
		logger:             logger.With(utils.BaseLayer, logLayer),
		storage:            storage,
		kekTTL:             time.Duration(kekTTL) * time.Second,
		dekDecTTL:          time.Duration(dekDecTTL) * time.Second,
		dekEncTTL:          time.Duration(dekEncTTL) * time.Second,
		publicJWKTTL:       time.Duration(publicJWKTTL) * time.Second,
		privateJWKTTL:      time.Duration(privateJWKTTL) * time.Second,
		publicJWKsTTL:      time.Duration(publicJWKsTTL) * time.Second,
		accountUsernameTTL: time.Duration(accountUsernameTTL) * time.Second,
		wellKnownTTL:       time.Duration(wellKnownTTL) * time.Second,
		oauthStateTTL:      time.Duration(oauthStateTTL) * time.Second,
		oauthCodeTTL:       time.Duration(oauthCodeTTL) * time.Second,
		oauthCodeSec:       oauthCodeTTL,
	}
}

func NewCacheWithKV(
	logger *slog.Logger,
	storage KVStorage,
	oauthStateTTL int64,
	oauthCodeTTL int64,
) *Cache {
	return &Cache{
		logger:        logger.With(utils.BaseLayer, logLayer),
		testStorage:   storage,
		oauthStateTTL: time.Duration(oauthStateTTL) * time.Second,
		oauthCodeTTL:  time.Duration(oauthCodeTTL) * time.Second,
		oauthCodeSec:  oauthCodeTTL,
	}
}

func (c *Cache) kv() KVStorage {
	if c.testStorage != nil {
		return c.testStorage
	}
	return c.storage
}

func (c *Cache) setNX(ctx context.Context, key string, val []byte, exp time.Duration) (bool, error) {
	if c.testStorage != nil {
		if nx, ok := c.testStorage.(interface {
			SetNXWithContext(ctx context.Context, key string, val []byte, exp time.Duration) (bool, error)
		}); ok {
			return nx.SetNXWithContext(ctx, key, val, exp)
		}
		c.testNXMu.Lock()
		defer c.testNXMu.Unlock()
		existing, err := c.testStorage.GetWithContext(ctx, key)
		if err != nil {
			return false, err
		}
		if existing != nil {
			return false, nil
		}
		if err := c.testStorage.SetWithContext(ctx, key, val, exp); err != nil {
			return false, err
		}
		return true, nil
	}
	return c.storage.Conn().SetNX(ctx, key, val, exp).Result()
}

func (c *Cache) getDel(ctx context.Context, key string) ([]byte, error) {
	if c.testStorage != nil {
		if gd, ok := c.testStorage.(interface {
			GetDelWithContext(ctx context.Context, key string) ([]byte, error)
		}); ok {
			return gd.GetDelWithContext(ctx, key)
		}
		c.testNXMu.Lock()
		defer c.testNXMu.Unlock()
		val, err := c.testStorage.GetWithContext(ctx, key)
		if err != nil || val == nil {
			return nil, err
		}
		if err := c.testStorage.DeleteWithContext(ctx, key); err != nil {
			return nil, err
		}
		return val, nil
	}
	val, err := c.storage.Conn().GetDel(ctx, key).Bytes()
	if err == redis.Nil {
		return nil, nil
	}
	return val, err
}

func (c *Cache) OAuthCodeTTL() int64 {
	return c.oauthCodeSec
}

func (c *Cache) ResetCache() error {
	return c.storage.Reset()
}

func (c *Cache) Client() redis.UniversalClient {
	return c.storage.Conn()
}

func (c *Cache) Ping(ctx context.Context) error {
	return c.Client().Ping(ctx).Err()
}
