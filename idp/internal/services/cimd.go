// Copyright (c) 2026 Afonso Barracha
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

package services

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/golang-jwt/jwt/v5"

	"github.com/tugascript/devlogs/idp/internal/exceptions"
	"github.com/tugascript/devlogs/idp/internal/services/dtos"
	"github.com/tugascript/devlogs/idp/internal/utils"
)

const (
	cimdLocation string = "cimd"

	cimdMaxClientIDLen        = 2048
	cimdMaxDocumentBytes      = 5 * 1024
	cimdMaxJWKSKeys           = 16
	cimdMaxUnindexedVerifyKey = 4
	cimdMaxDialAttempts       = 4
	cimdMaxConcurrentFetches  = 16
	cimdFetchTimeout          = 5 * time.Second
	cimdDialAttemptTimeout    = 1500 * time.Millisecond
	cimdDefaultCacheTTL       = 5 * time.Minute
	cimdMaxCacheTTL           = 15 * time.Minute
	cimdNegativeCacheTTL      = 30 * time.Second

	clientAssertionTypeJWTBearer = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer"
)

var (
	errInvalidCIMD = errors.New("invalid client ID metadata document")

	cimdValidAssertionMethods = []string{
		jwt.SigningMethodES256.Alg(),
		jwt.SigningMethodEdDSA.Alg(),
		jwt.SigningMethodRS256.Alg(),
	}

	cimdBlockedIPv4Prefixes = []netip.Prefix{
		netip.MustParsePrefix("0.0.0.0/8"),
		netip.MustParsePrefix("100.64.0.0/10"),
		netip.MustParsePrefix("192.0.0.0/24"),
		netip.MustParsePrefix("192.0.2.0/24"),
		netip.MustParsePrefix("192.31.196.0/24"),
		netip.MustParsePrefix("192.52.193.0/24"),
		netip.MustParsePrefix("192.88.99.0/24"),
		netip.MustParsePrefix("192.175.48.0/24"),
		netip.MustParsePrefix("198.18.0.0/15"),
		netip.MustParsePrefix("198.51.100.0/24"),
		netip.MustParsePrefix("203.0.113.0/24"),
		netip.MustParsePrefix("224.0.0.0/4"),
		netip.MustParsePrefix("240.0.0.0/4"),
	}
	cimdGlobalUnicastIPv6Prefix = netip.MustParsePrefix("2000::/3")
	cimdBlockedIPv6Prefixes     = []netip.Prefix{
		netip.MustParsePrefix("64:ff9b::/96"),
		netip.MustParsePrefix("64:ff9b:1::/48"),
		netip.MustParsePrefix("100::/64"),
		netip.MustParsePrefix("2001::/23"),
		netip.MustParsePrefix("2001:db8::/32"),
		netip.MustParsePrefix("2002::/16"),
		netip.MustParsePrefix("3fff::/20"),
	}

	cimdPrivateJWKFields = map[string]struct{}{
		"d": {}, "p": {}, "q": {}, "dp": {}, "dq": {}, "qi": {}, "oth": {}, "k": {},
	}

	defaultCIMDFetchSem = make(chan struct{}, cimdMaxConcurrentFetches)

	defaultCIMDHTTPClient = &http.Client{
		Transport: &http.Transport{
			Proxy:                  nil,
			DisableCompression:     true,
			ForceAttemptHTTP2:      true,
			MaxResponseHeaderBytes: 16 * 1024,
			DialContext:            cimdSafeDialContext,
			MaxIdleConns:           100,
			MaxIdleConnsPerHost:    10,
			MaxConnsPerHost:        20,
			IdleConnTimeout:        30 * time.Second,
			TLSHandshakeTimeout:    3 * time.Second,
		},
		Timeout: cimdFetchTimeout,
		CheckRedirect: func(_ *http.Request, _ []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
)

type CIMDClientMetadata = dtos.CIMDClientMetadata

type ResolveCIMDClientOptions struct {
	RequestID string
	ClientID  string
}

type cimdFlightCall struct {
	done chan struct{}
	val  CIMDClientMetadata
	err  *exceptions.ServiceError
}

type cimdFlightGroup struct {
	mu    sync.Mutex
	calls map[string]*cimdFlightCall
}

func (g *cimdFlightGroup) do(
	ctx context.Context,
	key string,
	fn func(context.Context) (CIMDClientMetadata, *exceptions.ServiceError),
) (CIMDClientMetadata, *exceptions.ServiceError) {
	g.mu.Lock()
	if call, ok := g.calls[key]; ok {
		g.mu.Unlock()
		select {
		case <-call.done:
			return call.val, call.err
		case <-ctx.Done():
			if errors.Is(ctx.Err(), context.DeadlineExceeded) {
				return CIMDClientMetadata{}, exceptions.NewError(exceptions.CodeInternalServerError, "Timed out resolving client metadata")
			}
			return CIMDClientMetadata{}, exceptions.NewValidationError("Client metadata request canceled")
		}
	}
	if g.calls == nil {
		g.calls = make(map[string]*cimdFlightCall)
	}
	call := &cimdFlightCall{done: make(chan struct{})}
	g.calls[key] = call
	g.mu.Unlock()

	fetchCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), cimdFetchTimeout)
	defer func() {
		cancel()
		g.mu.Lock()
		delete(g.calls, key)
		close(call.done)
		g.mu.Unlock()
	}()

	call.val, call.err = fn(fetchCtx)
	return call.val, call.err
}

func isCIMDClientIDCandidate(clientID string) bool {
	return len(clientID) > len("https://") &&
		len(clientID) <= cimdMaxClientIDLen &&
		strings.HasPrefix(clientID, "https://")
}

// ResolveCIMDClient resolves a CIMD client ID, using the shared cache for
// successful documents and short negative caching for failures. Callers must
// first give registered client IDs precedence, since CIMD is the fallback.
func (s *Services) ResolveCIMDClient(ctx context.Context, opts ResolveCIMDClientOptions) (CIMDClientMetadata, *exceptions.ServiceError) {
	logger := s.buildLogger(opts.RequestID, cimdLocation, "ResolveCIMDClient")
	if !isCIMDClientIDCandidate(opts.ClientID) {
		return CIMDClientMetadata{}, exceptions.NewError(exceptions.CodeNotFound, "Client ID is not a remote identifier")
	}
	if _, err := parseCIMDURL(opts.ClientID); err != nil {
		logger.WarnContext(ctx, "Failed to parse CIMD URL", "error", err)
		return CIMDClientMetadata{}, exceptions.NewValidationError("Invalid CIMD client_id")
	}
	clientIDHash := utils.Sha256HashHex(opts.ClientID)[:16]
	metadata, err := s.cache.GetCIMDMetadata(ctx, opts.ClientID)
	if err != nil {
		logger.ErrorContext(ctx, "failed to get CIMD metadata from cache", "clientIDHash", clientIDHash, "error", err)
		return CIMDClientMetadata{}, exceptions.NewInternalServerError()
	}
	if metadata != nil {
		if err := validateCIMDMetadata(opts.ClientID, *metadata); err != nil {
			return CIMDClientMetadata{}, exceptions.NewValidationError("Invalid client metadata")
		}
		return *metadata, nil
	}
	if neg, negErr := s.cache.IsCIMDMetadataNegativelyCached(ctx, opts.ClientID); negErr != nil {
		logger.WarnContext(ctx, "failed to check CIMD negative cache", "clientIDHash", clientIDHash, "error", negErr)
	} else if neg {
		return CIMDClientMetadata{}, exceptions.NewValidationError("Unable to resolve client metadata")
	}

	return s.cimdFlights.do(ctx, opts.ClientID, func(fetchCtx context.Context) (CIMDClientMetadata, *exceptions.ServiceError) {
		select {
		case defaultCIMDFetchSem <- struct{}{}:
			defer func() { <-defaultCIMDFetchSem }()
		case <-fetchCtx.Done():
			return CIMDClientMetadata{}, exceptions.NewError(exceptions.CodeInternalServerError, "Timed out waiting to resolve client metadata")
		}

		result, fetchErr := fetchCIMDClientMetadata(fetchCtx, opts.ClientID, defaultCIMDHTTPClient)
		if fetchErr != nil {
			logger.ErrorContext(fetchCtx, "failed to fetch CIMD client metadata", "clientIDHash", clientIDHash, "error", fetchErr)
			if negErr := s.cache.SetCIMDMetadataNegativeCache(fetchCtx, opts.ClientID, cimdNegativeCacheTTL); negErr != nil {
				logger.WarnContext(fetchCtx, "failed to set CIMD negative cache", "clientIDHash", clientIDHash, "error", negErr)
			}
			return CIMDClientMetadata{}, exceptions.NewValidationError("Unable to resolve client metadata")
		}
		if setErr := s.cache.SetCIMDMetadata(fetchCtx, opts.ClientID, result.Metadata, result.CacheTTL); setErr != nil {
			logger.WarnContext(fetchCtx, "failed to cache CIMD metadata; returning fetched document", "clientIDHash", clientIDHash, "error", setErr)
		}
		return result.Metadata, nil
	})
}

type cimdFetchResult struct {
	Metadata CIMDClientMetadata
	CacheTTL time.Duration
}

func fetchCIMDJSON(ctx context.Context, targetURL string, client *http.Client) ([]byte, http.Header, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, targetURL, nil)
	if err != nil {
		return nil, nil, fmt.Errorf("%w: create request", errInvalidCIMD)
	}
	req.Header.Set("Accept", "application/json, application/*+json")
	resp, err := client.Do(req)
	if err != nil {
		return nil, nil, fmt.Errorf("%w: fetch failed", errInvalidCIMD)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, nil, fmt.Errorf("%w: endpoint returned %d", errInvalidCIMD, resp.StatusCode)
	}
	mediaType, _, err := mime.ParseMediaType(resp.Header.Get("Content-Type"))
	if err != nil || (mediaType != "application/json" && !(strings.HasPrefix(mediaType, "application/") && strings.HasSuffix(mediaType, "+json"))) {
		return nil, nil, fmt.Errorf("%w: response is not JSON", errInvalidCIMD)
	}

	body, err := io.ReadAll(io.LimitReader(resp.Body, cimdMaxDocumentBytes+1))
	if err != nil || len(body) > cimdMaxDocumentBytes {
		return nil, nil, fmt.Errorf("%w: document exceeds size limit or could not be read", errInvalidCIMD)
	}
	return body, resp.Header, nil
}

func fetchCIMDClientMetadata(ctx context.Context, clientID string, client *http.Client) (cimdFetchResult, error) {
	u, err := parseCIMDURL(clientID)
	if err != nil {
		return cimdFetchResult{}, err
	}

	requestCtx, cancel := context.WithTimeout(ctx, cimdFetchTimeout)
	defer cancel()

	body, header, err := fetchCIMDJSON(requestCtx, u.String(), client)
	if err != nil {
		return cimdFetchResult{}, err
	}

	var metadata CIMDClientMetadata
	decoder := json.NewDecoder(bytes.NewReader(body))
	if err := decoder.Decode(&metadata); err != nil {
		return cimdFetchResult{}, fmt.Errorf("%w: malformed JSON", errInvalidCIMD)
	}
	var extra any
	if err := decoder.Decode(&extra); err != io.EOF {
		return cimdFetchResult{}, fmt.Errorf("%w: expected one JSON object", errInvalidCIMD)
	}
	if err := validateCIMDMetadata(clientID, metadata); err != nil {
		return cimdFetchResult{}, err
	}
	cacheTTL := cimdCacheTTL(header)
	if metadata.JWKSURI != "" {
		jwks, jwksTTL, err := fetchCIMDJWKS(requestCtx, metadata.JWKSURI, client)
		if err != nil {
			return cimdFetchResult{}, err
		}
		metadata.JWKS = jwks
		// Clear jwks_uri after materializing jwks so cached entries remain valid
		// against validateCIMDMetadata's mutual-exclusion check.
		metadata.JWKSURI = ""
		if jwksTTL < cacheTTL {
			cacheTTL = jwksTTL
		}
	}
	return cimdFetchResult{Metadata: metadata, CacheTTL: cacheTTL}, nil
}

func fetchCIMDJWKS(ctx context.Context, jwksURI string, client *http.Client) (json.RawMessage, time.Duration, error) {
	u, err := parseCIMDURL(jwksURI)
	if err != nil {
		return nil, 0, fmt.Errorf("%w: invalid jwks_uri", errInvalidCIMD)
	}
	body, header, err := fetchCIMDJSON(ctx, u.String(), client)
	if err != nil {
		return nil, 0, err
	}
	if !validPublicJWKS(body) {
		return nil, 0, fmt.Errorf("%w: invalid or oversized public JWKS", errInvalidCIMD)
	}
	return json.RawMessage(body), cimdCacheTTL(header), nil
}

func hasDotSegment(p string) bool {
	for seg := range strings.SplitSeq(p, "/") {
		if seg == "." || seg == ".." {
			return true
		}
	}
	return false
}

func parseCIMDURL(clientID string) (*url.URL, error) {
	if !isCIMDClientIDCandidate(clientID) {
		return nil, fmt.Errorf("%w: client_id must be an HTTPS URL within length limits", errInvalidCIMD)
	}
	u, err := url.Parse(clientID)
	if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil || u.Fragment != "" || u.Opaque != "" || u.Path == "" {
		return nil, fmt.Errorf("%w: client_id must be an HTTPS URL with a host and path", errInvalidCIMD)
	}
	host := u.Hostname()
	if strings.TrimSpace(host) == "" || strings.ContainsAny(host, " \t\r\n") {
		return nil, fmt.Errorf("%w: invalid host", errInvalidCIMD)
	}
	if hasDotSegment(u.Path) || (u.RawPath != "" && hasDotSegment(u.RawPath)) {
		return nil, fmt.Errorf("%w: client_id path must not contain dot segments", errInvalidCIMD)
	}
	return u, nil
}

func isValidCIMDRedirectURI(redirectURI string) bool {
	parsed, err := url.Parse(redirectURI)
	if err != nil || !parsed.IsAbs() || parsed.User != nil || parsed.Fragment != "" {
		return false
	}
	scheme := strings.ToLower(parsed.Scheme)
	switch scheme {
	case "https":
		return parsed.Hostname() != ""
	case "http":
		host := parsed.Hostname()
		if strings.EqualFold(host, "localhost") {
			return true
		}
		ip, err := netip.ParseAddr(host)
		return err == nil && ip.Unmap().IsLoopback()
	default:
		// isValidReverseDomainScheme requires at least two dot-separated labels,
		// which also rejects single-word schemes like javascript/data/file/vbscript.
		return isValidReverseDomainScheme(scheme)
	}
}

func cimdRedirectURIMatches(registeredURIs []string, requested string) bool {
	if slices.Contains(registeredURIs, requested) {
		return true
	}
	reqURL, err := url.Parse(requested)
	if err != nil || !strings.EqualFold(reqURL.Scheme, "http") || reqURL.User != nil || reqURL.Fragment != "" {
		return false
	}
	reqIP, err := netip.ParseAddr(reqURL.Hostname())
	if err != nil || !reqIP.Unmap().IsLoopback() {
		return false
	}
	reqIP = reqIP.Unmap()
	for _, registered := range registeredURIs {
		regURL, err := url.Parse(registered)
		if err != nil || !strings.EqualFold(regURL.Scheme, "http") || regURL.User != nil || regURL.Fragment != "" {
			continue
		}
		regIP, err := netip.ParseAddr(regURL.Hostname())
		if err != nil || !regIP.Unmap().IsLoopback() || regIP.Unmap() != reqIP {
			continue
		}
		// RFC 8252 §7.3: loopback IP redirect URIs match regardless of port.
		if regURL.Path == reqURL.Path && regURL.RawQuery == reqURL.RawQuery {
			return true
		}
	}
	return false
}

func validateCIMDMetadata(clientID string, metadata CIMDClientMetadata) error {
	if metadata.ClientID != clientID || metadata.ClientName == "" {
		return fmt.Errorf("%w: client_id must match exactly and client_name is required", errInvalidCIMD)
	}
	if len(metadata.ClientName) > 255 {
		return fmt.Errorf("%w: client_name is too long", errInvalidCIMD)
	}
	for _, redirectURI := range metadata.RedirectURIs {
		if !isValidCIMDRedirectURI(redirectURI) {
			return fmt.Errorf("%w: invalid redirect_uri", errInvalidCIMD)
		}
	}
	if slices.Contains(metadata.GrantTypes, "authorization_code") && len(metadata.RedirectURIs) == 0 {
		return fmt.Errorf("%w: redirect_uris required for authorization_code", errInvalidCIMD)
	}
	switch metadata.TokenEndpointAuthMethod {
	case "none":
	case "private_key_jwt":
		if (len(metadata.JWKS) == 0) == (metadata.JWKSURI == "") {
			return fmt.Errorf("%w: private_key_jwt requires exactly one of jwks or jwks_uri", errInvalidCIMD)
		}
		if metadata.JWKSURI != "" {
			if _, err := parseCIMDURL(metadata.JWKSURI); err != nil {
				return fmt.Errorf("%w: jwks_uri must be a safe HTTPS URL", errInvalidCIMD)
			}
		}
	default:
		return fmt.Errorf("%w: shared-secret or unsupported token endpoint authentication method", errInvalidCIMD)
	}
	if len(metadata.JWKS) != 0 && !validPublicJWKS(metadata.JWKS) {
		return fmt.Errorf("%w: jwks contains invalid or private key material", errInvalidCIMD)
	}
	if metadata.ClientURI != "" && !validHTTPSURL(metadata.ClientURI) {
		return fmt.Errorf("%w: client_uri must be HTTPS", errInvalidCIMD)
	}
	if metadata.LogoURI != "" && !validHTTPSURL(metadata.LogoURI) {
		return fmt.Errorf("%w: logo_uri must be HTTPS", errInvalidCIMD)
	}
	return nil
}

func parseCIMDJWKS(raw json.RawMessage) (utils.JWKSet, bool) {
	var set utils.JWKSet
	if json.Unmarshal(raw, &set) != nil || len(set.Keys) == 0 || len(set.Keys) > cimdMaxJWKSKeys || set.Validate() != nil {
		return utils.JWKSet{}, false
	}
	return set, true
}

func validPublicJWKS(raw json.RawMessage) bool {
	var rawSet struct {
		Keys []map[string]json.RawMessage `json:"keys"`
	}
	if json.Unmarshal(raw, &rawSet) != nil || len(rawSet.Keys) == 0 || len(rawSet.Keys) > cimdMaxJWKSKeys {
		return false
	}
	for _, rawKey := range rawSet.Keys {
		for field := range rawKey {
			if _, forbidden := cimdPrivateJWKFields[strings.ToLower(field)]; forbidden {
				return false
			}
		}
	}

	set, ok := parseCIMDJWKS(raw)
	if !ok {
		return false
	}
	for _, key := range set.Keys {
		if _, err := key.ToPrivateKey(); err == nil {
			return false
		}
	}
	return true
}

func validateCIMDAuthorizationRequest(metadata CIMDClientMetadata, redirectURI string) *exceptions.ServiceError {
	if len(metadata.GrantTypes) > 0 && !slices.Contains(metadata.GrantTypes, "authorization_code") {
		return exceptions.NewForbiddenError()
	}
	if len(metadata.ResponseTypes) > 0 && !slices.Contains(metadata.ResponseTypes, "code") {
		return exceptions.NewForbiddenError()
	}
	if redirectURI == "" || !cimdRedirectURIMatches(metadata.RedirectURIs, redirectURI) {
		return exceptions.NewError(exceptions.OAuthErrorInvalidRedirectURI, "Invalid redirect_uri")
	}
	return nil
}

type verifyCIMDTokenAuthOptions struct {
	ClientAssertionType string
	ClientAssertion     string
	TokenEndpointURL    string
	IssuerURL           string
	Now                 time.Time
}

func validateCIMDAssertionClaims(
	claims jwt.RegisteredClaims,
	clientID string,
	tokenEndpointURL string,
	issuerURL string,
	now time.Time,
) bool {
	if claims.ID == "" {
		return false
	}
	if claims.Issuer != clientID || claims.Subject != clientID {
		return false
	}
	if !cimdAudienceMatches(claims.Audience, tokenEndpointURL, issuerURL) {
		return false
	}
	if claims.ExpiresAt == nil || !claims.ExpiresAt.Time.After(now) {
		return false
	}
	if claims.NotBefore != nil && claims.NotBefore.Time.After(now) {
		return false
	}
	maxLifetime := time.Duration(bearerJWTMaxValiditySecs) * time.Second
	if claims.IssuedAt != nil {
		if claims.IssuedAt.Time.After(now.Add(bearerJWTMaxIssuanceTolerance)) {
			return false
		}
		if claims.ExpiresAt.Time.Sub(claims.IssuedAt.Time) > maxLifetime {
			return false
		}
	} else if claims.ExpiresAt.Time.Sub(now) > maxLifetime {
		return false
	}
	return true
}

func verifyCIMDTokenAuth(metadata CIMDClientMetadata, opts verifyCIMDTokenAuthOptions) (string, time.Duration, *exceptions.ServiceError) {
	now := opts.Now
	if now.IsZero() {
		now = time.Now()
	}

	switch metadata.TokenEndpointAuthMethod {
	case "none":
		return "", 0, nil
	case "private_key_jwt":
		if opts.ClientAssertionType != clientAssertionTypeJWTBearer || opts.ClientAssertion == "" {
			return "", 0, exceptions.NewUnauthorizedError()
		}

		parser := jwt.NewParser(
			jwt.WithValidMethods(cimdValidAssertionMethods),
			jwt.WithExpirationRequired(),
			jwt.WithTimeFunc(func() time.Time { return now }),
		)

		// Peek header and unverified claims to fail fast before JWKS decoding or crypto.
		var unverifiedClaims jwt.RegisteredClaims
		unverified, _, err := parser.ParseUnverified(opts.ClientAssertion, &unverifiedClaims)
		if err != nil {
			return "", 0, exceptions.NewUnauthorizedError()
		}
		alg, _ := unverified.Header["alg"].(string)
		if !slices.Contains(cimdValidAssertionMethods, alg) {
			return "", 0, exceptions.NewUnauthorizedError()
		}
		if !validateCIMDAssertionClaims(unverifiedClaims, metadata.ClientID, opts.TokenEndpointURL, opts.IssuerURL, now) {
			return "", 0, exceptions.NewUnauthorizedError()
		}
		kid, _ := unverified.Header["kid"].(string)

		set, ok := parseCIMDJWKS(metadata.JWKS)
		if !ok {
			return "", 0, exceptions.NewUnauthorizedError()
		}

		claims, ok := verifyCIMDClientAssertionSignature(parser, opts.ClientAssertion, set, alg, kid)
		if !ok {
			return "", 0, exceptions.NewUnauthorizedError()
		}
		if !validateCIMDAssertionClaims(claims, metadata.ClientID, opts.TokenEndpointURL, opts.IssuerURL, now) {
			return "", 0, exceptions.NewUnauthorizedError()
		}
		ttl := claims.ExpiresAt.Time.Sub(now)
		if ttl < time.Second {
			ttl = time.Second
		}
		return claims.ID, ttl, nil
	default:
		return "", 0, exceptions.NewForbiddenError()
	}
}

func verifyCIMDClientAssertionSignature(
	parser *jwt.Parser,
	assertion string,
	set utils.JWKSet,
	alg string,
	kid string,
) (jwt.RegisteredClaims, bool) {
	attempts := 0
	for _, jwk := range set.Keys {
		if !cimdJWKMatchesAlg(jwk, alg) {
			continue
		}
		if kid != "" && jwk.GetKeyID() != kid {
			continue
		}
		if kid == "" {
			if attempts >= cimdMaxUnindexedVerifyKey {
				break
			}
			attempts++
		}
		pub, err := jwk.ToUsableKey()
		if err != nil {
			continue
		}
		var verified jwt.RegisteredClaims
		parsed, err := parser.ParseWithClaims(assertion, &verified, func(_ *jwt.Token) (any, error) {
			return pub, nil
		})
		if err == nil && parsed.Valid {
			return verified, true
		}
	}
	return jwt.RegisteredClaims{}, false
}

func cimdJWKMatchesAlg(jwk utils.JWK, alg string) bool {
	switch jwk.(type) {
	case *utils.ES256JWK:
		return alg == jwt.SigningMethodES256.Alg()
	case *utils.Ed25519JWK:
		return alg == jwt.SigningMethodEdDSA.Alg()
	case *utils.RS256JWK:
		return alg == jwt.SigningMethodRS256.Alg()
	default:
		return false
	}
}

func cimdAudienceMatches(audience jwt.ClaimStrings, tokenEndpointURL, issuerURL string) bool {
	for _, aud := range audience {
		if (tokenEndpointURL != "" && aud == tokenEndpointURL) || (issuerURL != "" && aud == issuerURL) {
			return true
		}
	}
	return false
}

func validHTTPSURL(value string) bool {
	u, err := url.Parse(value)
	return err == nil && u.Scheme == "https" && u.Host != "" && u.User == nil && u.Fragment == ""
}

func cimdCacheTTL(header http.Header) time.Duration {
	maxAge := -1
	for _, directive := range strings.Split(header.Get("Cache-Control"), ",") {
		key, value, found := strings.Cut(strings.TrimSpace(directive), "=")
		if strings.EqualFold(key, "no-store") || strings.EqualFold(key, "no-cache") {
			return 0
		}
		if strings.EqualFold(key, "max-age") && found {
			if parsed, err := strconv.Atoi(strings.Trim(value, " \"")); err == nil && parsed >= 0 {
				maxAge = parsed
			}
		}
	}
	if maxAge < 0 {
		return cimdDefaultCacheTTL
	}
	if maxAge > int(cimdMaxCacheTTL/time.Second) {
		return cimdMaxCacheTTL
	}
	return time.Duration(maxAge) * time.Second
}

func cimdSafeDialContext(ctx context.Context, network, address string) (net.Conn, error) {
	host, port, err := net.SplitHostPort(address)
	if err != nil {
		return nil, err
	}
	var candidates []netip.Addr
	if ip, parseErr := netip.ParseAddr(host); parseErr == nil {
		candidates = []netip.Addr{ip.Unmap()}
	} else {
		answers, lookupErr := net.DefaultResolver.LookupNetIP(ctx, "ip", host)
		if lookupErr != nil || len(answers) == 0 {
			return nil, fmt.Errorf("CIMD host lookup failed")
		}
		candidates = make([]netip.Addr, len(answers))
		for i, answer := range answers {
			candidates[i] = answer.Unmap()
		}
	}
	for _, ip := range candidates {
		if !isPublicCIMDAddress(ip) {
			return nil, fmt.Errorf("CIMD host resolves to a non-public address")
		}
	}
	if len(candidates) > cimdMaxDialAttempts {
		candidates = candidates[:cimdMaxDialAttempts]
	}
	var lastErr error
	dialer := &net.Dialer{Timeout: cimdDialAttemptTimeout, KeepAlive: 30 * time.Second}
	for _, ip := range candidates {
		conn, dialErr := dialer.DialContext(ctx, network, net.JoinHostPort(ip.String(), port))
		if dialErr == nil {
			return conn, nil
		}
		lastErr = dialErr
	}
	return nil, lastErr
}

func isPublicCIMDAddress(ip netip.Addr) bool {
	ip = ip.Unmap()
	if !ip.IsValid() || ip.Zone() != "" || !ip.IsGlobalUnicast() || ip.IsPrivate() || ip.IsLoopback() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsMulticast() || ip.IsUnspecified() {
		return false
	}
	blocked := cimdBlockedIPv4Prefixes
	if !ip.Is4() {
		if !cimdGlobalUnicastIPv6Prefix.Contains(ip) {
			return false
		}
		blocked = cimdBlockedIPv6Prefixes
	}
	for _, prefix := range blocked {
		if prefix.Contains(ip) {
			return false
		}
	}
	return true
}
