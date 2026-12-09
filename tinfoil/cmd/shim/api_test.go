package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/tinfoilsh/encrypted-http-body-protocol/identity"
	wire "github.com/tinfoilsh/tinfoil-go/collaterals"
	envelope "github.com/tinfoilsh/tinfoil-go/verify/document"

	tinfoilattestation "tinfoil/internal/attestation"
	"tinfoil/internal/config"
)

type staticCollateralSource wire.Response

func (s staticCollateralSource) Current(context.Context) (wire.Response, error) {
	return wire.Response(s), nil
}

type errorCollateralSource struct{}

func (errorCollateralSource) Current(context.Context) (wire.Response, error) {
	return wire.Response{}, errors.New("expired")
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
	return NewShimServer(tinfoilattestation.Identity{}, 0, id, nil, staticCollateralSource{}, cfg, extCfg, upstreamAddr, nil)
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

func TestWriteAPIErrorEmitsFourFieldEnvelope(t *testing.T) {
	rec := httptest.NewRecorder()
	writeAPIError(rec, errNotFound)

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
	if inner["param"] != nil {
		t.Fatalf("unset param must be null: %v", inner)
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
	handler := NewShimServer(tinfoilattestation.Identity{}, 0, id, nil, nil, cfg, &config.ExternalConfig{}, "127.0.0.1:9999", nil)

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
