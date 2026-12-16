package main

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestShutdownHandler(t *testing.T) {
	tests := []struct {
		name      string
		token     string
		method    string
		auth      string
		signalErr error
		want      int
		signalled bool
	}{
		{"accepts the host token", "secret", http.MethodPost, "Bearer secret", nil, http.StatusAccepted, true},
		{"rejects a wrong token", "secret", http.MethodPost, "Bearer guess", nil, http.StatusUnauthorized, false},
		{"rejects a missing token", "secret", http.MethodPost, "", nil, http.StatusUnauthorized, false},
		{"rejects GET", "secret", http.MethodGet, "Bearer secret", nil, http.StatusMethodNotAllowed, false},
		{"disabled without a configured token", "", http.MethodPost, "Bearer ", nil, http.StatusNotFound, false},
		{"reports a failed signal", "secret", http.MethodPost, "Bearer secret", errors.New("denied"), http.StatusInternalServerError, true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			signalled := false
			handler := shutdownHandler(tt.token, func() error {
				signalled = true
				return tt.signalErr
			})
			req := httptest.NewRequest(tt.method, shutdownPath, nil)
			if tt.auth != "" {
				req.Header.Set("Authorization", tt.auth)
			}
			rec := httptest.NewRecorder()
			handler(rec, req)
			if rec.Code != tt.want {
				t.Fatalf("status = %d, want %d", rec.Code, tt.want)
			}
			if signalled != tt.signalled {
				t.Fatalf("signalled = %v, want %v", signalled, tt.signalled)
			}
		})
	}
}

func TestPendingShutdownHandler(t *testing.T) {
	unavailable := errors.New("external config not written yet")
	tests := []struct {
		name      string
		token     string
		loadErr   error
		auth      string
		want      int
		signalled bool
	}{
		{"accepts the host token", "secret", nil, "Bearer secret", http.StatusAccepted, true},
		{"rejects a wrong token", "secret", nil, "Bearer guess", http.StatusUnauthorized, false},
		{"disabled without a configured token", "", nil, "Bearer ", http.StatusNotFound, false},
		{"refuses before the token is known", "", unavailable, "Bearer secret", http.StatusServiceUnavailable, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			signalled := false
			handler := pendingShutdownHandler(func() (string, error) { return tt.token, tt.loadErr }, func() error {
				signalled = true
				return nil
			})
			req := httptest.NewRequest(http.MethodPost, shutdownPath, nil)
			req.Header.Set("Authorization", tt.auth)
			rec := httptest.NewRecorder()
			handler(rec, req)
			if rec.Code != tt.want || signalled != tt.signalled {
				t.Fatalf("status = %d, signalled = %v; want %d, %v", rec.Code, signalled, tt.want, tt.signalled)
			}
		})
	}
}

func TestBootStagesHandlerServesShutdown(t *testing.T) {
	saved := *externalConfigFile
	t.Cleanup(func() { *externalConfigFile = saved })
	*externalConfigFile = filepath.Join(t.TempDir(), "external-config.json")

	signalled := false
	handler := bootStagesHandler(func() error {
		signalled = true
		return nil
	})
	request := func(auth string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodPost, shutdownPath, nil)
		req.Header.Set("Authorization", auth)
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		return rec
	}
	if rec := request("Bearer secret"); rec.Code != http.StatusServiceUnavailable || !strings.Contains(rec.Body.String(), "shutdown") {
		t.Fatalf("before the external config: %d %s", rec.Code, rec.Body.String())
	}
	if err := os.WriteFile(*externalConfigFile, []byte(`{"shutdown_token":"secret"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if rec := request("Bearer guess"); rec.Code != http.StatusUnauthorized || signalled {
		t.Fatalf("with a wrong token: %d %s", rec.Code, rec.Body.String())
	}
	if rec := request("Bearer secret"); rec.Code != http.StatusAccepted || !signalled {
		t.Fatalf("with the host token: %d %s", rec.Code, rec.Body.String())
	}
}

func refuseSignal() error { return errors.New("tests never signal pid 1") }
