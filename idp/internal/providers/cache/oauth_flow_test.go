// Copyright (c) 2026 Afonso Barracha
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

package cache

import (
	"context"
	"io"
	"log/slog"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/tugascript/devlogs/idp/internal/services/dtos"
)

func newTestCache() (*Cache, *registrationTestStorage) {
	storage := &registrationTestStorage{values: map[string][]byte{}, ttls: map[string]time.Duration{}}
	c := &Cache{
		logger:        slog.New(slog.NewTextHandler(io.Discard, nil)),
		testStorage:   storage,
		oauthStateTTL: time.Minute,
		oauthCodeTTL:  30 * time.Second,
	}
	return c, storage
}

func TestOAuthStateRoundTripAndOneTimeUse(t *testing.T) {
	ctx := context.Background()
	c, _ := newTestCache()

	tests := []struct {
		name string
		opts SaveOAuthStateDataOptions
	}{
		{
			name: "base account flow",
			opts: SaveOAuthStateDataOptions{
				RequestID:    "req-1",
				State:        "state-account",
				Provider:     "google",
				RequestState: "client-state-1",
				Challenge:    "challenge-1",
			},
		},
		{
			name: "tenant registered app flow",
			opts: SaveOAuthStateDataOptions{
				RequestID:       "req-2",
				State:           "state-app",
				Provider:        "github",
				RequestState:    "client-state-2",
				Challenge:       "challenge-2",
				AccountID:       42,
				AccountUsername: "acme",
				AppClientID:     "app-123",
				AppVersion:      2,
				RedirectURI:     "https://app.example/callback",
				IsCIMD:          false,
			},
		},
		{
			name: "tenant CIMD flow",
			opts: SaveOAuthStateDataOptions{
				RequestID:       "req-3",
				State:           "state-cimd",
				Provider:        "microsoft",
				RequestState:    "client-state-3",
				Challenge:       "challenge-3",
				AccountID:       42,
				AccountUsername: "acme",
				AppClientID:     "https://client.example/oauth/client.json",
				AppVersion:      0,
				RedirectURI:     "http://127.0.0.1:3000/callback",
				IsCIMD:          true,
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if err := c.SaveOAuthStateData(ctx, tt.opts); err != nil {
				t.Fatalf("SaveOAuthStateData failed: %v", err)
			}
			got, ok, err := c.GetOAuthState(ctx, GetOAuthStateOptions{RequestID: tt.opts.RequestID, State: tt.opts.State})
			if err != nil || !ok {
				t.Fatalf("GetOAuthState failed: ok=%v err=%v", ok, err)
			}
			if got.Provider != tt.opts.Provider ||
				got.RequestState != tt.opts.RequestState ||
				got.Challenge != tt.opts.Challenge ||
				got.AccountID != tt.opts.AccountID ||
				got.AccountUsername != tt.opts.AccountUsername ||
				got.AppClientID != tt.opts.AppClientID ||
				got.AppVersion != tt.opts.AppVersion ||
				got.RedirectURI != tt.opts.RedirectURI ||
				got.IsCIMD != tt.opts.IsCIMD {
				t.Fatalf("state mismatch: got=%+v want=%+v", got, tt.opts)
			}
			if _, ok, err := c.GetOAuthState(ctx, GetOAuthStateOptions{RequestID: tt.opts.RequestID, State: tt.opts.State}); ok || err != nil {
				t.Fatalf("expected replayed state to fail: ok=%v err=%v", ok, err)
			}
		})
	}
}

func TestOAuthCodeBidirectionalIsolation(t *testing.T) {
	ctx := context.Background()
	c, _ := newTestCache()

	generate := func(t *testing.T, opts GenerateOAuthCodeOptions) string {
		t.Helper()
		code, err := c.GenerateOAuthCode(ctx, opts)
		if err != nil {
			t.Fatalf("GenerateOAuthCode failed: %v", err)
		}
		return code
	}

	// Each mismatched context attempt is rejected and atomically consumes the code (RFC 6749 §4.1.2).
	newUserCode := func() string {
		return generate(t, GenerateOAuthCodeOptions{
			RequestID:       "req-u",
			Email:           "user@example.com",
			Provider:        "google",
			Challenge:       "chal-u",
			AccountID:       10,
			AccountUsername: "acme",
			AppClientID:     "app-1",
			AppVersion:      3,
			RedirectURI:     "https://app.example/cb",
			IsCIMD:          false,
		})
	}

	mismatches := []struct {
		name string
		opts func(code string) VerifyOAuthCodeOptions
	}{
		{"account endpoint", func(code string) VerifyOAuthCodeOptions { return VerifyOAuthCodeOptions{Code: code} }},
		{"wrong account id", func(code string) VerifyOAuthCodeOptions {
			return VerifyOAuthCodeOptions{Code: code, AccountID: 99, AccountUsername: "acme", AppClientID: "app-1", AppVersion: 3, RedirectURI: "https://app.example/cb"}
		}},
		{"wrong username", func(code string) VerifyOAuthCodeOptions {
			return VerifyOAuthCodeOptions{Code: code, AccountID: 10, AccountUsername: "other", AppClientID: "app-1", AppVersion: 3, RedirectURI: "https://app.example/cb"}
		}},
		{"wrong client id", func(code string) VerifyOAuthCodeOptions {
			return VerifyOAuthCodeOptions{Code: code, AccountID: 10, AccountUsername: "acme", AppClientID: "app-2", AppVersion: 3, RedirectURI: "https://app.example/cb"}
		}},
		{"wrong version", func(code string) VerifyOAuthCodeOptions {
			return VerifyOAuthCodeOptions{Code: code, AccountID: 10, AccountUsername: "acme", AppClientID: "app-1", AppVersion: 4, RedirectURI: "https://app.example/cb"}
		}},
		{"wrong redirect uri", func(code string) VerifyOAuthCodeOptions {
			return VerifyOAuthCodeOptions{Code: code, AccountID: 10, AccountUsername: "acme", AppClientID: "app-1", AppVersion: 3, RedirectURI: "https://evil.example/cb"}
		}},
		{"wrong isCIMD flag", func(code string) VerifyOAuthCodeOptions {
			return VerifyOAuthCodeOptions{Code: code, AccountID: 10, AccountUsername: "acme", AppClientID: "app-1", AppVersion: 3, RedirectURI: "https://app.example/cb", IsCIMD: true}
		}},
	}
	for _, mm := range mismatches {
		code := newUserCode()
		if _, ok, err := c.VerifyOAuthCode(ctx, mm.opts(code)); ok || err != nil {
			t.Fatalf("%s: expected mismatch rejection, got ok=%v err=%v", mm.name, ok, err)
		}
		if _, ok, err := c.VerifyOAuthCode(ctx, VerifyOAuthCodeOptions{
			Code:            code,
			AccountID:       10,
			AccountUsername: "acme",
			AppClientID:     "app-1",
			AppVersion:      3,
			RedirectURI:     "https://app.example/cb",
			IsCIMD:          false,
		}); ok || err != nil {
			t.Fatalf("%s: expected mismatched code to be atomically consumed, got ok=%v err=%v", mm.name, ok, err)
		}
	}

	// Exact match succeeds once and deletes the code.
	exactUser := VerifyOAuthCodeOptions{
		Code:            newUserCode(),
		AccountID:       10,
		AccountUsername: "acme",
		AppClientID:     "app-1",
		AppVersion:      3,
		RedirectURI:     "https://app.example/cb",
		IsCIMD:          false,
	}
	if got, ok, err := c.VerifyOAuthCode(ctx, exactUser); err != nil || !ok || got.Email != "user@example.com" {
		t.Fatalf("exact match failed: got=%+v ok=%v err=%v", got, ok, err)
	}
	if _, ok, err := c.VerifyOAuthCode(ctx, exactUser); ok || err != nil {
		t.Fatalf("expected replayed user code to fail: ok=%v err=%v", ok, err)
	}

	// Account code must not verify on user or CIMD endpoints (each mismatch burns the code).
	newAccountCode := func() string {
		return generate(t, GenerateOAuthCodeOptions{
			RequestID: "req-a",
			Email:     "owner@example.com",
			Provider:  "github",
			Challenge: "chal-a",
		})
	}
	if _, ok, err := c.VerifyOAuthCode(ctx, VerifyOAuthCodeOptions{
		Code:            newAccountCode(),
		AccountID:       10,
		AccountUsername: "acme",
		AppClientID:     "app-1",
		AppVersion:      3,
	}); ok || err != nil {
		t.Fatalf("account code accepted on user endpoint: ok=%v err=%v", ok, err)
	}
	if _, ok, err := c.VerifyOAuthCode(ctx, VerifyOAuthCodeOptions{
		Code:            newAccountCode(),
		AccountID:       10,
		AccountUsername: "acme",
		AppClientID:     "https://client.example/oauth/client.json",
		RedirectURI:     "http://127.0.0.1:3000/callback",
		IsCIMD:          true,
	}); ok || err != nil {
		t.Fatalf("account code accepted on CIMD endpoint: ok=%v err=%v", ok, err)
	}
	if got, ok, err := c.VerifyOAuthCode(ctx, VerifyOAuthCodeOptions{Code: newAccountCode()}); err != nil || !ok || got.Email != "owner@example.com" {
		t.Fatalf("exact account match failed: got=%+v ok=%v err=%v", got, ok, err)
	}

	// CIMD round trip.
	cimdCode := generate(t, GenerateOAuthCodeOptions{
		RequestID:       "req-c",
		Email:           "cimd@example.com",
		Provider:        "google",
		Challenge:       "chal-c",
		AccountID:       10,
		AccountUsername: "acme",
		AppClientID:     "https://client.example/oauth/client.json",
		RedirectURI:     "http://127.0.0.1:3000/callback",
		IsCIMD:          true,
	})
	exactCIMD := VerifyOAuthCodeOptions{
		Code:            cimdCode,
		AccountID:       10,
		AccountUsername: "acme",
		AppClientID:     "https://client.example/oauth/client.json",
		RedirectURI:     "http://127.0.0.1:3000/callback",
		IsCIMD:          true,
	}
	if _, ok, err := c.VerifyOAuthCode(ctx, exactCIMD); err != nil || !ok {
		t.Fatalf("exact CIMD match failed: ok=%v err=%v", ok, err)
	}
}

func TestCIMDMetadataCache(t *testing.T) {
	ctx := context.Background()
	c, storage := newTestCache()
	clientID := "https://client.example/oauth/client.json"
	meta := dtos.CIMDClientMetadata{
		ClientID:                clientID,
		ClientName:              "Test Client",
		RedirectURIs:            []string{"http://127.0.0.1:3000/callback"},
		TokenEndpointAuthMethod: "none",
	}

	if got, err := c.GetCIMDMetadata(ctx, clientID); err != nil || got != nil {
		t.Fatalf("expected cache miss: got=%+v err=%v", got, err)
	}
	if err := c.SetCIMDMetadata(ctx, clientID, meta, 0); err != nil {
		t.Fatalf("SetCIMDMetadata(0) failed: %v", err)
	}
	if len(storage.values) != 0 {
		t.Fatalf("expected ttl<=0 not to cache, got %d entries", len(storage.values))
	}
	if err := c.SetCIMDMetadata(ctx, clientID, meta, 2*time.Minute); err != nil {
		t.Fatalf("SetCIMDMetadata failed: %v", err)
	}
	got, err := c.GetCIMDMetadata(ctx, clientID)
	if err != nil || got == nil || got.ClientName != meta.ClientName {
		t.Fatalf("expected cache hit: got=%+v err=%v", got, err)
	}

	negClientID := "https://bad.example/oauth/client.json"
	if neg, err := c.IsCIMDMetadataNegativelyCached(ctx, negClientID); err != nil || neg {
		t.Fatalf("expected negative cache miss: neg=%v err=%v", neg, err)
	}
	if err := c.SetCIMDMetadataNegativeCache(ctx, negClientID, 0); err != nil {
		t.Fatalf("SetCIMDMetadataNegativeCache(0) failed: %v", err)
	}
	if neg, err := c.IsCIMDMetadataNegativelyCached(ctx, negClientID); err != nil || neg {
		t.Fatalf("expected ttl<=0 not to negatively cache: neg=%v err=%v", neg, err)
	}
	if err := c.SetCIMDMetadataNegativeCache(ctx, negClientID, 30*time.Second); err != nil {
		t.Fatalf("SetCIMDMetadataNegativeCache failed: %v", err)
	}
	if neg, err := c.IsCIMDMetadataNegativelyCached(ctx, negClientID); err != nil || !neg {
		t.Fatalf("expected negative cache hit: neg=%v err=%v", neg, err)
	}
}

func TestGetOAuthStateConcurrent(t *testing.T) {
	ctx := context.Background()
	c, _ := newTestCache()
	if err := c.SaveOAuthStateData(ctx, SaveOAuthStateDataOptions{
		RequestID:    "req-race",
		State:        "state-race",
		Provider:     "google",
		RequestState: "client-state",
		Challenge:    "chal",
	}); err != nil {
		t.Fatal(err)
	}

	const workers = 16
	start := make(chan struct{})
	var wg sync.WaitGroup
	var won, lost atomic.Int32

	for range workers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			_, ok, err := c.GetOAuthState(ctx, GetOAuthStateOptions{RequestID: "req-race", State: "state-race"})
			if err != nil {
				t.Errorf("unexpected error: %v", err)
				return
			}
			if ok {
				won.Add(1)
			} else {
				lost.Add(1)
			}
		}()
	}

	close(start)
	wg.Wait()

	if won.Load() != 1 || lost.Load() != workers-1 {
		t.Fatalf("expected 1 winner and %d losers, got won=%d lost=%d", workers-1, won.Load(), lost.Load())
	}
}

func TestVerifyOAuthCodeConcurrent(t *testing.T) {
	ctx := context.Background()
	c, _ := newTestCache()
	code, err := c.GenerateOAuthCode(ctx, GenerateOAuthCodeOptions{
		RequestID:       "req-race",
		Email:           "race@example.com",
		Provider:        "google",
		Challenge:       "chal",
		AccountID:       1,
		AccountUsername: "acme",
		AppClientID:     "https://client.example/oauth/client.json",
		RedirectURI:     "https://client.example/cb",
		IsCIMD:          true,
	})
	if err != nil {
		t.Fatal(err)
	}

	const workers = 16
	start := make(chan struct{})
	var wg sync.WaitGroup
	var won, lost atomic.Int32

	for range workers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			_, ok, err := c.VerifyOAuthCode(ctx, VerifyOAuthCodeOptions{
				RequestID:       "req-race",
				Code:            code,
				AccountID:       1,
				AccountUsername: "acme",
				AppClientID:     "https://client.example/oauth/client.json",
				RedirectURI:     "https://client.example/cb",
				IsCIMD:          true,
			})
			if err != nil {
				t.Errorf("unexpected error: %v", err)
				return
			}
			if ok {
				won.Add(1)
			} else {
				lost.Add(1)
			}
		}()
	}

	close(start)
	wg.Wait()

	if won.Load() != 1 || lost.Load() != workers-1 {
		t.Fatalf("expected 1 winner and %d losers, got won=%d lost=%d", workers-1, won.Load(), lost.Load())
	}
}

func TestConsumeCIMDAssertionJTI(t *testing.T) {
	ctx := context.Background()
	c, _ := newTestCache()
	clientID := "https://client.example/oauth/client.json"
	otherClientID := "https://other.example/oauth/client.json"

	if ok, err := c.ConsumeCIMDAssertionJTI(ctx, clientID, "jti-0", 0); err != nil || ok {
		t.Fatalf("expected non-positive ttl to reject: ok=%v err=%v", ok, err)
	}
	if ok, err := c.ConsumeCIMDAssertionJTI(ctx, clientID, "jti-1", time.Minute); err != nil || !ok {
		t.Fatalf("expected first jti use to succeed: ok=%v err=%v", ok, err)
	}
	if ok, err := c.ConsumeCIMDAssertionJTI(ctx, clientID, "jti-1", time.Minute); err != nil || ok {
		t.Fatalf("expected replayed jti to be rejected: ok=%v err=%v", ok, err)
	}
	if ok, err := c.ConsumeCIMDAssertionJTI(ctx, clientID, "jti-2", time.Minute); err != nil || !ok {
		t.Fatalf("expected distinct jti to succeed: ok=%v err=%v", ok, err)
	}
	if ok, err := c.ConsumeCIMDAssertionJTI(ctx, otherClientID, "jti-1", time.Minute); err != nil || !ok {
		t.Fatalf("expected same jti for distinct client to succeed: ok=%v err=%v", ok, err)
	}
}

func TestConsumeCIMDAssertionJTIConcurrent(t *testing.T) {
	ctx := context.Background()
	c, _ := newTestCache()
	clientID := "https://client.example/oauth/client.json"

	const workers = 16
	start := make(chan struct{})
	var wg sync.WaitGroup
	var won atomic.Int32
	var lost atomic.Int32

	for range workers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			ok, err := c.ConsumeCIMDAssertionJTI(ctx, clientID, "jti-race", time.Minute)
			if err != nil {
				t.Errorf("unexpected error: %v", err)
				return
			}
			if ok {
				won.Add(1)
			} else {
				lost.Add(1)
			}
		}()
	}

	close(start)
	wg.Wait()

	if won.Load() != 1 || lost.Load() != workers-1 {
		t.Fatalf("expected exactly 1 winner and %d losers, got won=%d lost=%d", workers-1, won.Load(), lost.Load())
	}
}
