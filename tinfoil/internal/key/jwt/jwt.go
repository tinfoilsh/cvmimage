// Package jwt verifies OAuth 2.0 JWT access tokens (RFC 9068) locally inside
// the enclave. It fetches the control plane's JWKS once at boot, refreshes it
// periodically to follow signing-key rotation, and validates token signatures
// and claims without a per-request call to the control plane.
package jwt

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"strings"
	"sync"
	"time"

	jose "github.com/go-jose/go-jose/v4"
	josejwt "github.com/go-jose/go-jose/v4/jwt"

	"tinfoil/internal/key"
)

const (
	// AccessTokenAudience is the resource indicator (RFC 8707) for the Tinfoil
	// inference API in the aud claim. Every inference endpoint shares it because
	// the control plane mints a token without knowing which endpoint will serve
	// it. Must match the control plane's OAuthAccessTokenAudience.
	AccessTokenAudience = "https://inference.tinfoil.sh"

	// RequiredScope is the OAuth scope a token must carry to call the inference
	// API. It is intentionally broad: it authorizes every inference endpoint
	// rather than a single route, so access can be narrowed later by minting
	// more specific scopes without re-issuing existing tokens.
	RequiredScope = "inference:api"

	// accessTokenType is the RFC 9068 "typ" header that distinguishes an OAuth
	// access token from other JWTs signed by the same key.
	accessTokenType = "at+jwt"

	// refreshInterval is how often the cached JWKS is refreshed to follow
	// signing-key rotation.
	refreshInterval = 15 * time.Minute

	// minRefreshInterval throttles on-demand refreshes triggered by an unknown
	// key id so malformed tokens cannot force unbounded JWKS fetches.
	minRefreshInterval = time.Minute

	// fetchTimeout bounds a single JWKS fetch.
	fetchTimeout = 10 * time.Second
)

// signatureAlgorithms are the algorithms an access token may be signed with:
// Ed25519, and the post-quantum ML-DSA-44 (FIPS 204, RFC 9964). A published
// key verifies under one algorithm only, so the key a token names decides
// which of them the token must carry.
var signatureAlgorithms = []jose.SignatureAlgorithm{jose.EdDSA, jose.MLDSA44}

// invalidToken refuses a token that is malformed, unsigned by a current key,
// or expired, or that names the wrong issuer or audience.
func invalidToken() *key.ValidationError {
	return &key.ValidationError{
		StatusCode: http.StatusUnauthorized,
		Type:       key.ErrTypeInvalidRequest,
		Code:       "invalid_api_key",
		Message:    "Incorrect API key provided.",
	}
}

// missingScope refuses a valid token that does not grant inference access.
func missingScope() *key.ValidationError {
	return &key.ValidationError{
		StatusCode: http.StatusForbidden,
		Type:       key.ErrTypeInvalidRequest,
		Code:       "insufficient_permissions",
		Message:    "Your API key does not have permission to access this resource.",
	}
}

// signingKeys caches a JWKS and refreshes it from the issuer.
type signingKeys struct {
	url    string
	client *http.Client

	mu          sync.RWMutex
	set         jose.JSONWebKeySet
	lastAttempt time.Time
}

// newSigningKeys builds a JWKS cache and makes a best-effort initial load so
// the first request need not pay for an inline fetch. Failure is not fatal: the
// cache starts empty and the on-demand and background refresh paths populate it
// once the control plane is reachable, so a control-plane blip at boot never
// disables local verification.
func newSigningKeys(jwksURL string) *signingKeys {
	s := &signingKeys{url: jwksURL, client: &http.Client{Timeout: fetchTimeout}}
	if err := s.refresh(context.Background()); err != nil {
		log.Printf("Warning: initial JWKS fetch failed; local verification will recover once the control plane is reachable: %v", err)
	}
	return s
}

func (s *signingKeys) refresh(ctx context.Context) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, s.url, nil)
	if err != nil {
		return fmt.Errorf("building jwks request: %w", err)
	}
	resp, err := s.client.Do(req)
	if err != nil {
		return fmt.Errorf("fetching jwks: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("fetching jwks: unexpected status %d", resp.StatusCode)
	}
	var set jose.JSONWebKeySet
	if err := json.NewDecoder(resp.Body).Decode(&set); err != nil {
		return fmt.Errorf("decoding jwks: %w", err)
	}
	if len(set.Keys) == 0 {
		return fmt.Errorf("jwks contains no keys")
	}
	s.mu.Lock()
	s.set = set
	s.mu.Unlock()
	return nil
}

// lookup returns the verification key for kid, if present.
func (s *signingKeys) lookup(kid string) (jose.JSONWebKey, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	matches := s.set.Key(kid)
	if len(matches) == 0 {
		return jose.JSONWebKey{}, false
	}
	return matches[0], true
}

// refreshIfAllowed triggers an on-demand JWKS refresh when a token carries an
// unknown key id, so a rotated key can be picked up without a restart. It is
// throttled on the last attempt time rather than the last success, so that a
// JWKS outage combined with unknown-kid traffic cannot fan out into unbounded
// fetch attempts.
func (s *signingKeys) refreshIfAllowed() {
	s.mu.Lock()
	if time.Since(s.lastAttempt) < minRefreshInterval {
		s.mu.Unlock()
		return
	}
	s.lastAttempt = time.Now()
	s.mu.Unlock()

	if err := s.refresh(context.Background()); err != nil {
		log.Printf("Warning: on-demand JWKS refresh failed: %v", err)
	}
}

func (s *signingKeys) startBackgroundRefresh() {
	go func() {
		ticker := time.NewTicker(refreshInterval)
		defer ticker.Stop()
		for range ticker.C {
			if err := s.refresh(context.Background()); err != nil {
				log.Printf("Warning: periodic JWKS refresh failed: %v", err)
			}
		}
	}()
}

// Validator verifies RFC 9068 JWT access tokens against a cached JWKS. Opaque
// (non-JWT) credentials yield key.ErrUnsupportedToken so a Chain falls back to
// the control-plane validator.
type Validator struct {
	keys     *signingKeys
	issuer   string
	audience string
	scope    string
}

type accessTokenClaims struct {
	Scope    string `json:"scope"`
	ClientID string `json:"client_id"`
}

// NewValidator builds a Validator over a best-effort JWKS cache and starts
// periodic refresh. It does not fail when the control plane is briefly
// unreachable at boot: local verification recovers automatically once the
// JWKS can be fetched (see newSigningKeys).
func NewValidator(jwksURL, issuer, audience, requiredScope string) *Validator {
	keys := newSigningKeys(jwksURL)
	keys.startBackgroundRefresh()
	return &Validator{
		keys:     keys,
		issuer:   strings.TrimRight(issuer, "/"),
		audience: audience,
		scope:    requiredScope,
	}
}

func (v *Validator) Validate(req key.Request) error {
	if !isAccessTokenJWT(req.APIKey) {
		return key.ErrUnsupportedToken
	}

	token, err := josejwt.ParseSigned(req.APIKey, signatureAlgorithms)
	if err != nil || len(token.Headers) == 0 {
		return invalidToken()
	}

	// RFC 9068 registers the access-token type as "at+jwt"; RFC 7515 also
	// permits the equivalent media type carrying an "application/" prefix, so
	// accept both forms case-insensitively.
	typ, _ := token.Headers[0].ExtraHeaders[jose.HeaderType].(string)
	if normalizeType(typ) != accessTokenType {
		return invalidToken()
	}

	signingKey, ok := v.keys.lookup(token.Headers[0].KeyID)
	if !ok {
		v.keys.refreshIfAllowed()
		signingKey, ok = v.keys.lookup(token.Headers[0].KeyID)
		if !ok {
			return invalidToken()
		}
	}

	var claims josejwt.Claims
	var ext accessTokenClaims
	if err := token.Claims(signingKey, &claims, &ext); err != nil {
		return invalidToken()
	}
	if claims.Subject == "" || claims.Expiry == nil || claims.IssuedAt == nil || claims.ID == "" || ext.ClientID == "" {
		return invalidToken()
	}

	if err := claims.Validate(josejwt.Expected{
		Issuer:      v.issuer,
		AnyAudience: josejwt.Audience{v.audience},
		Time:        time.Now(),
	}); err != nil {
		return invalidToken()
	}

	if !scopeContains(ext.Scope, v.scope) {
		return missingScope()
	}

	return nil
}

// isAccessTokenJWT reports whether s is explicitly typed as an access-token
// JWT. Opaque credentials that happen to contain dots stay on the online path.
func isAccessTokenJWT(s string) bool {
	parts := strings.Split(s, ".")
	if len(parts) != 3 {
		return false
	}
	for _, p := range parts {
		if p == "" {
			return false
		}
	}
	raw, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		return false
	}
	var header struct {
		Type string `json:"typ"`
	}
	if err := json.Unmarshal(raw, &header); err != nil {
		return false
	}
	return normalizeType(header.Type) == accessTokenType
}

func normalizeType(typ string) string {
	return strings.TrimPrefix(strings.ToLower(typ), "application/")
}

// scopeContains reports whether the space-delimited scope string includes want.
func scopeContains(scope, want string) bool {
	for _, s := range strings.Fields(scope) {
		if s == want {
			return true
		}
	}
	return false
}
