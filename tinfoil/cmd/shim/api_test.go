package main

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	jose "github.com/go-jose/go-jose/v4"
	josejwt "github.com/go-jose/go-jose/v4/jwt"
	"github.com/tinfoilsh/encrypted-http-body-protocol/identity"
	wire "github.com/tinfoilsh/tinfoil-go/collaterals"
	envelope "github.com/tinfoilsh/tinfoil-go/verify/document"
	"golang.org/x/time/rate"

	tinfoilattestation "tinfoil/internal/attestation"
	"tinfoil/internal/config"
	"tinfoil/internal/key"
	localjwt "tinfoil/internal/key/jwt"
)

type staticCollateralSource wire.Response

func (s staticCollateralSource) Current(context.Context) (wire.Response, error) {
	return wire.Response(s), nil
}

type errorCollateralSource struct{}

func (errorCollateralSource) Current(context.Context) (wire.Response, error) {
	return wire.Response{}, errors.New("expired")
}

type fakeValidator struct {
	err   error
	calls []key.Request
}

func (f *fakeValidator) Validate(req key.Request) error {
	f.calls = append(f.calls, req)
	return f.err
}

func testAuthServer(t *testing.T, validator key.Validator, authenticatedEndpoints []string) http.Handler {
	t.Helper()

	id, err := identity.NewIdentity()
	if err != nil {
		t.Fatalf("creating identity: %v", err)
	}

	cfg := &config.Config{
		UpstreamPort:           9999,
		AuthenticatedEndpoints: &authenticatedEndpoints,
	}
	extCfg := &config.ExternalConfig{}
	return NewShimServer(validator, nil, tinfoilattestation.Identity{}, 0, id, nil, nil, cfg, extCfg, loopback(t, "127.0.0.1:9999"), nil)
}

func testServer(t *testing.T, paths []string, upstreamPort int) http.Handler {
	t.Helper()
	return testFullServer(t, paths, upstreamPort)
}

func testFullServer(t *testing.T, paths []string, upstreamPort int) http.Handler {
	t.Helper()

	id, err := identity.NewIdentity()
	if err != nil {
		t.Fatalf("creating identity: %v", err)
	}

	cfg := &config.Config{
		UpstreamPort: upstreamPort,
		Paths:        paths,
	}
	extCfg := &config.ExternalConfig{}
	upstreamAddr := fmt.Sprintf("127.0.0.1:%d", upstreamPort)
	return NewShimServer(nil, nil, tinfoilattestation.Identity{}, 0, id, nil, staticCollateralSource{}, cfg, extCfg, loopback(t, upstreamAddr), nil)
}

func testObservabilityServer(t *testing.T, paths []string) http.Handler {
	t.Helper()

	id, err := identity.NewIdentity()
	if err != nil {
		t.Fatalf("creating identity: %v", err)
	}

	cfg := &config.Config{Paths: paths}
	extCfg := &config.ExternalConfig{}
	return NewObservabilityServer(tinfoilattestation.Identity{}, 0, id, nil, staticCollateralSource{}, cfg, extCfg)
}

func TestV3AttestationReturns503WhenCollateralExpired(t *testing.T) {
	id, err := identity.NewIdentity()
	if err != nil {
		t.Fatalf("creating identity: %v", err)
	}
	handler := NewObservabilityServer(
		tinfoilattestation.Identity{},
		0,
		id,
		nil,
		errorCollateralSource{},
		&config.Config{},
		&config.ExternalConfig{},
	)
	for _, path := range []string{attestationPath, attestationV3Path, attestationV3Path + "/"} {
		t.Run(path, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodGet, path+"?nonce="+strings.Repeat("00", envelope.NonceSize), nil)
			rec := httptest.NewRecorder()
			handler.ServeHTTP(rec, req)
			if rec.Code != http.StatusServiceUnavailable {
				t.Fatalf("status = %d, want %d: %s", rec.Code, http.StatusServiceUnavailable, rec.Body.String())
			}
		})
	}
}

func TestAttestationRequiresNonce(t *testing.T) {
	for name, handler := range map[string]http.Handler{
		"shim":          testFullServer(t, nil, 9999),
		"observability": testObservabilityServer(t, nil),
	} {
		t.Run(name, func(t *testing.T) {
			for _, path := range []string{attestationPath, attestationV3Path, attestationV3Path + "/"} {
				for _, query := range []string{"", "?nonce=", "?cache=1", "?nonce=ab", "?nonce=" + strings.Repeat("00", envelope.NonceSize+1), "?nonce=" + strings.Repeat("zz", envelope.NonceSize), "?nonce=" + strings.Repeat("00", envelope.NonceSize) + "&nonce=ab", "?nonce=ab&%zz=value", "?nonce=" + strings.Repeat("00", envelope.NonceSize) + "&cache=1"} {
					rec := httptest.NewRecorder()
					handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, path+query, nil))
					if rec.Code != http.StatusBadRequest {
						t.Errorf("%s%s: status = %d, want %d: %s", path, query, rec.Code, http.StatusBadRequest, rec.Body.String())
					}
					if got := rec.Header().Get(attestationFormatHeader); got != envelope.AttestationV3Format {
						t.Errorf("%s%s: attestation format = %q, want %q", path, query, got, envelope.AttestationV3Format)
					}
				}
			}
			for _, path := range []string{attestationPath + "/v4", attestationV3Path + "/extra"} {
				rec := httptest.NewRecorder()
				handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, path, nil))
				if rec.Code != http.StatusNotFound {
					t.Errorf("%s: status = %d, want %d", path, rec.Code, http.StatusNotFound)
				}
			}
		})
	}
}

func TestPathNotAllowed_Returns404(t *testing.T) {
	handler := testServer(t, []string{"/v1/chat/completions", "/v1/models"}, 9999)

	req := httptest.NewRequest(http.MethodGet, "/booo", nil)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)

	if rec.Code != http.StatusNotFound {
		t.Fatalf("expected 404, got %d: %s", rec.Code, rec.Body.String())
	}

	var body map[string]map[string]string
	if err := json.NewDecoder(rec.Body).Decode(&body); err != nil {
		t.Fatalf("decoding response: %v", err)
	}
	if msg := body["error"]["message"]; msg != "Not found." {
		t.Errorf("expected error message %q, got %q", "Not found.", msg)
	}
	if typ := body["error"]["type"]; typ != "invalid_request_error" {
		t.Errorf("expected error type %q, got %q", "invalid_request_error", typ)
	}
}

func TestPathAllowed_ProxiesToUpstream(t *testing.T) {
	// Start a real upstream that returns 200.
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		json.NewEncoder(w).Encode(map[string]string{"ok": "true"})
	}))
	defer upstream.Close()

	// Parse the port from the test server's listener.
	port := upstream.Listener.Addr().(*net.TCPAddr).Port

	handler := testServer(t, []string{"/v1/chat/completions"}, port)

	req := httptest.NewRequest(http.MethodGet, "/v1/chat/completions", nil)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)

	// EHBP middleware will reject the request (no encapsulated key), but the
	// important thing is we did NOT get a 404 — the path check let it through.
	if rec.Code == http.StatusNotFound {
		t.Fatalf("allowed path should not return 404, got: %s", rec.Body.String())
	}
}

func TestRequiresAuth(t *testing.T) {
	ptr := func(s []string) *[]string { return &s }

	tests := []struct {
		name                   string
		authenticatedEndpoints *[]string
		path                   string
		want                   bool
	}{
		// Nil (absent from config): default behaviour — only /v1/chat/completions
		{"default nil, chat completions", nil, "/v1/chat/completions", true},
		{"default nil, other path", nil, "/v1/models", false},
		{"default nil, root", nil, "/", false},

		// Empty list: no endpoints require auth
		{"empty list, chat completions", ptr([]string{}), "/v1/chat/completions", false},
		{"empty list, other path", ptr([]string{}), "/v1/models", false},

		// Custom list: only listed patterns require auth
		{"custom list, exact match", ptr([]string{"/v1/chat/completions", "/v1/embeddings"}), "/v1/chat/completions", true},
		{"custom list, second entry", ptr([]string{"/v1/chat/completions", "/v1/embeddings"}), "/v1/embeddings", true},
		{"custom list, unlisted path", ptr([]string{"/v1/chat/completions", "/v1/embeddings"}), "/v1/models", false},
		{"custom list, wildcard", ptr([]string{"/v1/*"}), "/v1/anything", true},
		{"custom list, wildcard no match", ptr([]string{"/v1/*"}), "/v2/chat", false},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := requiresAuth(tt.authenticatedEndpoints, tt.path)
			if got != tt.want {
				t.Errorf("requiresAuth(%v, %q) = %v, want %v", tt.authenticatedEndpoints, tt.path, got, tt.want)
			}
		})
	}
}

func TestMetricsValidation_JWTGoesOnline(t *testing.T) {
	// The local JWT leg accepts any inference-scoped token; /metrics must not
	// be satisfiable by it, so the online validator's verdict is final.
	jwt := &fakeValidator{err: nil}
	online := &fakeValidator{err: &key.ValidationError{StatusCode: http.StatusForbidden}}
	validator := &metricsValidator{online: online, chain: key.NewChain(jwt, online)}

	handler := testAuthServer(t, validator, []string{"/metrics", "/v1/chat/completions"})

	req := httptest.NewRequest(http.MethodGet, "/metrics", nil)
	req.Header.Set("Authorization", "Bearer eyJhbGciOiJFZERTQSJ9.e30.sig")
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)

	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 from online validator, got %d: %s", rec.Code, rec.Body.String())
	}
	if len(jwt.calls) != 0 {
		t.Fatalf("local JWT validator must not be consulted for /metrics, calls=%d", len(jwt.calls))
	}
	if len(online.calls) != 1 || online.calls[0].Path != "/metrics" {
		t.Fatalf("online validator calls = %+v, want one call with path /metrics", online.calls)
	}
}

func TestMetricsValidation_OpaqueKeyGoesOnline(t *testing.T) {
	jwt := &fakeValidator{err: key.ErrUnsupportedToken}
	online := &fakeValidator{err: nil}
	validator := &metricsValidator{online: online, chain: key.NewChain(jwt, online)}

	handler := testAuthServer(t, validator, []string{"/metrics"})

	req := httptest.NewRequest(http.MethodGet, "/metrics", nil)
	req.Header.Set("Authorization", "Bearer tk-admin-key")
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)

	if rec.Code == http.StatusUnauthorized || rec.Code == http.StatusForbidden {
		t.Fatalf("online-accepted key should pass validation, got %d: %s", rec.Code, rec.Body.String())
	}
	if len(online.calls) != 1 {
		t.Fatalf("online validator calls = %d, want 1", len(online.calls))
	}
	if got := online.calls[0]; got.APIKey != "tk-admin-key" || got.Path != "/metrics" {
		t.Fatalf("online validation request = %+v", got)
	}
}

func TestMetricsValidation_OtherPathsKeepChain(t *testing.T) {
	jwt := &fakeValidator{err: nil}
	online := &fakeValidator{err: &key.ValidationError{StatusCode: http.StatusForbidden}}
	validator := &metricsValidator{online: online, chain: key.NewChain(jwt, online)}

	handler := testAuthServer(t, validator, []string{"/metrics", "/v1/chat/completions"})

	req := httptest.NewRequest(http.MethodGet, "/v1/chat/completions", nil)
	req.Header.Set("Authorization", "Bearer eyJhbGciOiJFZERTQSJ9.e30.sig")
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)

	if rec.Code == http.StatusUnauthorized || rec.Code == http.StatusForbidden {
		t.Fatalf("locally-validated JWT should pass on inference paths, got %d: %s", rec.Code, rec.Body.String())
	}
	if len(jwt.calls) != 1 {
		t.Fatalf("jwt validator calls = %d, want 1", len(jwt.calls))
	}
	if len(online.calls) != 0 {
		t.Fatalf("online validator must not be consulted when JWT leg succeeds, calls=%d", len(online.calls))
	}
}

// With scoped auth the control plane decides every credential, so its refusal
// stands for an access token the enclave could have verified itself.
func TestScopedAuthLeavesEveryCredentialToTheControlPlane(t *testing.T) {
	const keyID, opaqueKey = "test-key", "tk-opaque-key"
	public, private, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	control := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		json.NewEncoder(w).Encode(jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{Key: public, KeyID: keyID, Algorithm: string(jose.EdDSA), Use: "sig"}}})
	}))
	defer control.Close()
	controlURL, err := url.Parse(control.URL)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.EdDSA, Key: jose.JSONWebKey{Key: private, KeyID: keyID}}, (&jose.SignerOptions{}).WithType("at+jwt"))
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	accessToken, err := josejwt.Signed(signer).Claims(josejwt.Claims{
		Issuer: control.URL, Subject: "user", Audience: josejwt.Audience{localjwt.AccessTokenAudience}, ID: "token",
		IssuedAt: josejwt.NewNumericDate(now), Expiry: josejwt.NewNumericDate(now.Add(time.Hour)),
	}).Claims(map[string]any{"scope": localjwt.RequiredScope, "client_id": "client"}).Serialize()
	if err != nil {
		t.Fatal(err)
	}
	upstream := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	defer upstream.Close()
	id, err := identity.NewIdentity()
	if err != nil {
		t.Fatal(err)
	}

	for _, scoped := range []bool{false, true} {
		t.Run(fmt.Sprintf("scoped=%t", scoped), func(t *testing.T) {
			online := &fakeValidator{err: &key.ValidationError{StatusCode: http.StatusForbidden}}
			cfg := &config.Config{ControlPlane: control.URL, Authenticated: true, ScopedAuth: scoped}
			validator := newKeyValidator(cfg, controlURL, online)
			handler := NewShimServer(validator, nil, tinfoilattestation.Identity{}, 0, id, nil, nil, cfg, &config.ExternalConfig{}, loopback(t, upstream.Listener.Addr().String()), nil)
			send := func(credential string) int {
				req := httptest.NewRequest(http.MethodPost, "/v1/chat/completions", strings.NewReader("{}"))
				req.Header.Set("Authorization", "Bearer "+credential)
				rec := httptest.NewRecorder()
				handler.ServeHTTP(rec, req)
				return rec.Code
			}
			tokenStatus, keyStatus := send(accessToken), send(opaqueKey)

			wantTokenStatus, asked := http.StatusOK, []string{opaqueKey}
			if scoped {
				wantTokenStatus, asked = http.StatusForbidden, []string{accessToken, opaqueKey}
				if _, cached := validator.(*metricsValidator).chain.(*key.Cache); !cached {
					t.Fatalf("chain = %T, want the cached online validator alone", validator.(*metricsValidator).chain)
				}
			}
			if tokenStatus != wantTokenStatus || keyStatus != http.StatusForbidden {
				t.Fatalf("access token/opaque key status = %d/%d, want %d/%d", tokenStatus, keyStatus, wantTokenStatus, http.StatusForbidden)
			}
			if len(online.calls) != len(asked) {
				t.Fatalf("control plane was asked about %d credentials, want %d", len(online.calls), len(asked))
			}
			for index, call := range online.calls {
				if call.APIKey != asked[index] || call.ScopeRequired != scoped {
					t.Fatalf("validation request %d = %+v, want credential %q with scope required = %t", index, call, asked[index], scoped)
				}
			}
		})
	}
}

func TestExtractBearerToken(t *testing.T) {
	tests := []struct {
		header string
		want   string
	}{
		{"Bearer sk-test", "sk-test"},
		{"bearer sk-test", "sk-test"},
		{"BEARER   sk-test  ", "sk-test"},
		{"Token sk-test", ""},
		{"Bearer", ""},
		{"", ""},
	}

	for _, tt := range tests {
		if got := extractBearerToken(tt.header); got != tt.want {
			t.Errorf("extractBearerToken(%q) = %q, want %q", tt.header, got, tt.want)
		}
	}
}

func TestRequestedHost(t *testing.T) {
	req := httptest.NewRequest(http.MethodGet, "https://realtime-model.model.example.com/v1/realtime", nil)
	req.Host = "Realtime-Model.Model.Example.Com:443"
	if got := requestedHost(req); got != "realtime-model.model.example.com" {
		t.Fatalf("requestedHost() = %q", got)
	}
}

func TestWriteValidationFailureDoesNotLeakInternalError(t *testing.T) {
	err := errors.New("control-plane details")
	rec := httptest.NewRecorder()

	writeValidationFailure(rec, err)

	if rec.Code != http.StatusInternalServerError {
		t.Fatalf("status = %d, want %d: %s", rec.Code, http.StatusInternalServerError, rec.Body.String())
	}
	if strings.Contains(rec.Body.String(), err.Error()) {
		t.Fatalf("validation error leaked raw error: %q", rec.Body.String())
	}
	if !strings.Contains(rec.Body.String(), errMsgServerError) {
		t.Fatalf("expected generic server error, got: %q", rec.Body.String())
	}
}

func TestNoPathsConfigured_AllPathsAllowed(t *testing.T) {
	handler := testServer(t, nil, 9999)

	req := httptest.NewRequest(http.MethodGet, "/anything/goes", nil)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)

	// With no paths configured, the request should pass through the path check.
	// It will hit the EHBP middleware, which is fine — just verify it's not 404.
	if rec.Code == http.StatusNotFound {
		t.Fatalf("with no paths configured, should not return 404, got: %s", rec.Body.String())
	}
}

func TestObservabilityServer_WorkloadReturns503BeforeReady(t *testing.T) {
	handler := testObservabilityServer(t, nil)

	req := httptest.NewRequest(http.MethodGet, "/v1/chat/completions", nil)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)

	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("expected 503 before proxy ready, got %d: %s", rec.Code, rec.Body.String())
	}
	var envelope errorEnvelope
	if err := json.Unmarshal(rec.Body.Bytes(), &envelope); err != nil {
		t.Fatalf("body is not an error envelope: %s", rec.Body.String())
	}
	if envelope.Error.Type != errTypeServiceUnavailable || envelope.Error.Code == nil || *envelope.Error.Code != errCodeServiceStarting {
		t.Fatalf("expected service_starting error, got: %s", rec.Body.String())
	}
	if rec.Header().Get("Retry-After") == "" {
		t.Fatal("pending boot must send Retry-After")
	}
}

func TestObservabilityServer_WellKnownEndpointsBypassProxyReadiness(t *testing.T) {
	handler := testObservabilityServer(t, nil)

	req := httptest.NewRequest(http.MethodGet, "/.well-known/tinfoil-certificate", nil)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)

	if rec.Code == http.StatusServiceUnavailable && strings.Contains(rec.Body.String(), errCodeServiceStarting) {
		t.Fatalf("well-known endpoint should bypass proxy readiness gate: %s", rec.Body.String())
	}
}

func TestFullServer_WorkloadReachesProxyPath(t *testing.T) {
	handler := testFullServer(t, nil, 9999)

	req := httptest.NewRequest(http.MethodGet, "/v1/chat/completions", nil)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)

	if rec.Code == http.StatusServiceUnavailable && strings.Contains(rec.Body.String(), errCodeServiceStarting) {
		t.Fatalf("ready proxy gate should not block workload path: %s", rec.Body.String())
	}
}

func decodeErrorEnvelope(t *testing.T, rec *httptest.ResponseRecorder) errorBody {
	t.Helper()
	var envelope errorEnvelope
	if err := json.Unmarshal(rec.Body.Bytes(), &envelope); err != nil {
		t.Fatalf("body is not an error envelope: %s", rec.Body.String())
	}
	if ct := rec.Header().Get("Content-Type"); ct != "application/json" {
		t.Fatalf("Content-Type = %q", ct)
	}
	return envelope.Error
}

func TestWriteAPIErrorEmitsFourFieldEnvelope(t *testing.T) {
	rec := httptest.NewRecorder()
	writeAPIError(rec, errServer)

	var raw map[string]map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &raw); err != nil {
		t.Fatal(err)
	}
	inner := raw["error"]
	for _, key := range []string{"message", "type", "param", "code"} {
		if _, ok := inner[key]; !ok {
			t.Errorf("missing %q in %v", key, inner)
		}
	}
	if len(inner) != 4 {
		t.Fatalf("envelope has %d fields, want 4: %v", len(inner), inner)
	}
	if inner["code"] != nil || inner["param"] != nil {
		t.Fatalf("unset code/param must be null: %v", inner)
	}
}

// TestValidationFailureWritesTheRefusal pins that the client receives the
// error the validator wrote, so it learns why its credential was refused,
// and that a status outside the error range never reaches the client.
func TestValidationFailureWritesTheRefusal(t *testing.T) {
	refusal := &key.ValidationError{
		StatusCode: http.StatusPaymentRequired,
		RetryAfter: "30",
		Type:       "insufficient_quota",
		Code:       "insufficient_quota",
		Message:    "API access is paused because the account is out of credits.",
	}
	rec := httptest.NewRecorder()
	writeValidationFailure(rec, refusal)
	body := decodeErrorEnvelope(t, rec)
	if rec.Code != refusal.StatusCode || rec.Header().Get("Retry-After") != refusal.RetryAfter {
		t.Fatalf("status/retry = %d/%q", rec.Code, rec.Header().Get("Retry-After"))
	}
	if body.Type != refusal.Type || body.Code == nil || *body.Code != refusal.Code || body.Message != refusal.Message {
		t.Fatalf("unexpected error body: %+v", body)
	}

	for _, status := range []int{http.StatusOK, http.StatusFound, 600} {
		rec := httptest.NewRecorder()
		writeValidationFailure(rec, &key.ValidationError{StatusCode: status, Type: "insufficient_quota", Message: "relayed"})
		if rec.Code != http.StatusInternalServerError || decodeErrorEnvelope(t, rec).Message != errMsgServerError {
			t.Fatalf("status %d reached the client as %d: %s", status, rec.Code, rec.Body.String())
		}
	}
}

func TestValidationFailurePreservesStatusThroughEHBP(t *testing.T) {
	for _, tc := range []struct {
		name string
		err  apiError
	}{
		{"payment", apiError{status: http.StatusPaymentRequired, errType: "insufficient_quota", code: "insufficient_quota", message: "API access is paused because the account is out of credits."}},
		{"rate limit", apiError{status: http.StatusTooManyRequests, errType: errTypeRateLimit, code: errCodeRateLimitExceeded, message: errMsgRateLimited}},
	} {
		for _, encrypted := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/encrypted=%t", tc.name, encrypted), func(t *testing.T) {
				id, err := identity.NewIdentity()
				if err != nil {
					t.Fatal(err)
				}
				validator := &fakeValidator{err: &key.ValidationError{StatusCode: tc.err.status, Type: tc.err.errType, Code: tc.err.code, Message: tc.err.message}}
				handler := NewShimServer(validator, nil, tinfoilattestation.Identity{}, 0, id, nil, nil, &config.Config{}, &config.ExternalConfig{}, portal{}, nil)
				req := httptest.NewRequest(http.MethodPost, "/v1/chat/completions", strings.NewReader("{}"))
				req.Header.Set("Authorization", "Bearer test-key")
				var requestContext *identity.RequestContext
				if encrypted {
					requestContext, err = id.EncryptRequestWithContext(req)
					if err != nil {
						t.Fatal(err)
					}
				}
				rec := httptest.NewRecorder()
				handler.ServeHTTP(rec, req)
				resp := rec.Result()
				defer resp.Body.Close()
				if resp.StatusCode != tc.err.status {
					t.Fatalf("status = %d, want %d", resp.StatusCode, tc.err.status)
				}
				if encrypted {
					if json.Valid(rec.Body.Bytes()) || strings.Contains(rec.Body.String(), tc.err.message) {
						t.Fatal("EHBP error body is not encrypted")
					}
					if err := requestContext.DecryptResponse(resp); err != nil {
						t.Fatalf("decrypting error response: %v", err)
					}
				}
				var body errorEnvelope
				if err := json.NewDecoder(resp.Body).Decode(&body); err != nil {
					t.Fatal(err)
				}
				if body.Error.Type != tc.err.errType || body.Error.Code == nil || *body.Error.Code != tc.err.code || body.Error.Message != tc.err.message {
					t.Fatalf("unexpected error body: %+v", body.Error)
				}
			})
		}
	}
}

func TestMissingAPIKeyReportsOpenAICode(t *testing.T) {
	handler := testAuthServer(t, &fakeValidator{}, []string{"/v1/chat/completions"})
	req := httptest.NewRequest(http.MethodPost, "/v1/chat/completions", strings.NewReader("{}"))
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)

	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("status = %d, want 401: %s", rec.Code, rec.Body.String())
	}
	body := decodeErrorEnvelope(t, rec)
	if body.Code == nil || *body.Code != errCodeMissingAPIKey {
		t.Fatalf("code = %v, want %s", body.Code, errCodeMissingAPIKey)
	}
}

// TestLocalRateLimitSendsRetryAfter pins that the shim's own token bucket
// rejects with rate_limit_error and a Retry-After the client can honor.
func TestLocalRateLimitSendsRetryAfter(t *testing.T) {
	id, err := identity.NewIdentity()
	if err != nil {
		t.Fatal(err)
	}
	cfg := &config.Config{UpstreamPort: 9999}
	// One token per minute with a burst of one: the second request is over budget.
	limiter := NewRateLimiter(1.0/60, 1)
	handler := NewShimServer(nil, limiter, tinfoilattestation.Identity{}, 0, id, nil, nil, cfg, &config.ExternalConfig{}, loopback(t, "127.0.0.1:9999"), nil)

	send := func() *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodPost, "/v1/chat/completions", strings.NewReader("{}"))
		req.Header.Set("Authorization", "Bearer key-1")
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		return rec
	}
	if first := send(); first.Code == http.StatusTooManyRequests {
		t.Fatalf("first request should be admitted, got 429: %s", first.Body.String())
	}
	second := send()
	if second.Code != http.StatusTooManyRequests {
		t.Fatalf("second request status = %d, want 429: %s", second.Code, second.Body.String())
	}
	body := decodeErrorEnvelope(t, second)
	if body.Type != errTypeRateLimit || body.Code == nil || *body.Code != errCodeRateLimitExceeded {
		t.Fatalf("envelope = %+v", body)
	}
	if second.Header().Get("Retry-After") == "" {
		t.Fatal("rate limited response must carry Retry-After")
	}
}

// TestShimAloneSetsCORSOriginAndCredentials pins that only the shim says who
// may read a response and whether credentials are allowed: browsers refuse
// either header when a workload's own copy repeats it. A workload may still
// expose response headers of its own.
func TestShimAloneSetsCORSOriginAndCredentials(t *testing.T) {
	const origin = "https://app.example"
	const workloadExposed = "X-Upstream"
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Access-Control-Allow-Origin", "*")
		w.Header().Set("Access-Control-Allow-Credentials", "true")
		w.Header().Set("Access-Control-Expose-Headers", workloadExposed)
	}))
	defer upstream.Close()
	handler := testServer(t, nil, upstream.Listener.Addr().(*net.TCPAddr).Port)

	get := func(requestOrigin string) http.Header {
		req := httptest.NewRequest(http.MethodGet, "/v1/models", nil)
		if requestOrigin != "" {
			req.Header.Set("Origin", requestOrigin)
		}
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("status = %d, want %d: %s", rec.Code, http.StatusOK, rec.Body.String())
		}
		return rec.Result().Header
	}
	withOrigin, withoutOrigin := get(origin), get("")

	for name, want := range map[string]string{
		"Access-Control-Allow-Origin":      origin,
		"Access-Control-Allow-Credentials": "true",
	} {
		if got := withOrigin.Values(name); len(got) != 1 || got[0] != want {
			t.Errorf("with Origin: %s = %q, want only %q", name, got, want)
		}
		if got := withoutOrigin.Values(name); len(got) != 0 {
			t.Errorf("without Origin: %s = %q, want none", name, got)
		}
	}
	exposed := strings.Join(withOrigin.Values("Access-Control-Expose-Headers"), ", ")
	for _, name := range []string{attestationFormatHeader, workloadExposed} {
		if !strings.Contains(exposed, name) {
			t.Errorf("with Origin: Access-Control-Expose-Headers = %q, want it to name %s", exposed, name)
		}
	}
}

// TestPreflightAnswerIsReusable pins that a browser may keep an allowed
// origin's preflight answer, and that a refused origin's is never cacheable.
func TestPreflightAnswerIsReusable(t *testing.T) {
	const allowed = "https://app.example"
	id, err := identity.NewIdentity()
	if err != nil {
		t.Fatal(err)
	}
	cfg := &config.Config{UpstreamPort: 9999, OriginDomains: []string{allowed}}
	handler := NewShimServer(nil, nil, tinfoilattestation.Identity{}, 0, id, nil, nil, cfg, &config.ExternalConfig{}, loopback(t, "127.0.0.1:9999"), nil)

	cases := []struct {
		origin string
		status int
		maxAge string
	}{
		{allowed, http.StatusNoContent, fmt.Sprint(corsPreflightMaxAgeSeconds)},
		{"https://other.example", http.StatusForbidden, ""},
	}
	for _, tc := range cases {
		req := httptest.NewRequest(http.MethodOptions, "/v1/chat/completions", nil)
		req.Header.Set("Origin", tc.origin)
		req.Header.Set("Access-Control-Request-Method", http.MethodPost)
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)

		if rec.Code != tc.status {
			t.Errorf("%s: status = %d, want %d", tc.origin, rec.Code, tc.status)
		}
		if got := rec.Header().Get("Access-Control-Max-Age"); got != tc.maxAge {
			t.Errorf("%s: Access-Control-Max-Age = %q, want %q", tc.origin, got, tc.maxAge)
		}
	}
}

func TestRetryAfterSecondsRoundsUp(t *testing.T) {
	cases := map[time.Duration]int{
		0:                       1,
		300 * time.Millisecond:  1,
		1 * time.Second:         1,
		1500 * time.Millisecond: 2,
		59 * time.Second:        59,
		rate.InfDuration:        int(rate.InfDuration/time.Second) + 1,
	}
	for delay, want := range cases {
		if got := retryAfterSeconds(delay); got != want {
			t.Errorf("retryAfterSeconds(%s) = %d, want %d", delay, got, want)
		}
	}
}
