package main

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/tinfoilsh/encrypted-http-body-protocol/identity"
	envelope "github.com/tinfoilsh/tinfoil-go/verify/document"

	tinfoilattestation "tinfoil/internal/attestation"
	"tinfoil/internal/boot"
	"tinfoil/internal/config"
)

func TestTimestampedAttestationIsBuiltOncePerRefresh(t *testing.T) {
	clock := time.Date(2026, 12, 12, 1, 2, 3, 500, time.UTC)
	var built []time.Time
	var failure *apiError
	attempts := 0
	attestation := &timestampedAttestation{now: func() time.Time { return clock }, build: func(ctx context.Context, issuedAt time.Time) (json.RawMessage, *apiError) {
		attempts++
		if ctx.Err() != nil {
			t.Error("a build runs under no caller's context")
		}
		if failure != nil {
			return nil, failure
		}
		built = append(built, issuedAt)
		document, err := json.Marshal(issuedAt.Unix())
		if err != nil {
			t.Fatal(err)
		}
		return document, nil
	}}
	current := func() string {
		t.Helper()
		document, failed := attestation.current(context.Background())
		if failed != nil {
			t.Fatalf("no document: %+v", *failed)
		}
		return string(document)
	}

	first := current()
	if len(built) != 1 || !built[0].Equal(clock.Truncate(time.Second)) {
		t.Fatalf("built %v, want one document issued at the clock's second", built)
	}
	clock = clock.Add(timestampedRefresh - time.Second)
	if again := current(); again != first || len(built) != 1 {
		t.Fatalf("a document younger than the refresh interval was built again: %v", built)
	}
	clock = clock.Add(time.Second)
	if next := current(); next == first || len(built) != 2 {
		t.Fatalf("a document as old as the refresh interval was served again: %v", built)
	}

	clock = clock.Add(timestampedRefresh)
	gone, leave := context.WithCancel(context.Background())
	leave()
	if _, failed := attestation.current(gone); failed == nil || attempts != 2 {
		t.Fatalf("a caller that has gone must start no build: %d attempts, %+v", attempts, failed)
	}
	failure = &errGPUEvidenceUnavailable
	if _, failed := attestation.current(context.Background()); failed != failure || attempts != 3 {
		t.Fatalf("a failed build must be reported, got %+v after %d attempts", failed, attempts)
	}
	failure = nil
	clock = clock.Add(timestampedRetry - time.Second)
	if _, failed := attestation.current(context.Background()); failed != &errGPUEvidenceUnavailable || attempts != 3 {
		t.Fatalf("within the retry interval the failure must be reported without another build, got %+v after %d attempts", failed, attempts)
	}
	clock = clock.Add(time.Second)
	if current(); len(built) != 3 || attempts != 4 {
		t.Fatalf("a failed build must not be kept past the retry interval: %v", built)
	}

	clock = clock.Add(-time.Hour)
	if current(); len(built) != 4 {
		t.Fatalf("a document issued after the clock's time must be replaced: %v", built)
	}
}

func TestTimestampedAttestationRoute(t *testing.T) {
	id, err := identity.NewIdentity()
	if err != nil {
		t.Fatalf("creating identity: %v", err)
	}
	handler := NewObservabilityServer(tinfoilattestation.Identity{}, 0, id, nil, errorCollateralSource{}, &config.Config{}, &config.ExternalConfig{})
	for request, want := range map[*http.Request]int{
		httptest.NewRequest(http.MethodGet, attestationTimestampedPath, nil):          http.StatusServiceUnavailable,
		httptest.NewRequest(http.MethodPost, attestationTimestampedPath, nil):         http.StatusNotFound,
		httptest.NewRequest(http.MethodGet, attestationTimestampedPath+"/extra", nil): http.StatusNotFound,
	} {
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, request)
		if rec.Code != want {
			t.Errorf("%s %s: status = %d, want %d: %s", request.Method, request.URL.Path, rec.Code, want, rec.Body.String())
		}
	}
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, attestationTimestampedPath, nil))
	if got := rec.Header().Get(attestationFormatHeader); got != envelope.AttestationV3Format {
		t.Errorf("attestation format = %q, want %q", got, envelope.AttestationV3Format)
	}
	if _, err := boot.ClockConfirmedAt(); err != nil && !strings.Contains(rec.Body.String(), errMsgClockUnconfirmed) {
		t.Errorf("an unconfirmed clock is not refused: %s", rec.Body.String())
	}
}

func TestClockConfirmedWithinMaxAge(t *testing.T) {
	now := time.Date(2026, 12, 13, 1, 2, 3, 0, time.UTC)
	for name, test := range map[string]struct {
		at   time.Time
		err  error
		want bool
	}{
		"just confirmed":           {at: now, want: true},
		"confirmed at the maximum": {at: now.Add(-clockMaxAge), want: true},
		"confirmed too long ago":   {at: now.Add(-clockMaxAge - time.Nanosecond)},
		"never confirmed":          {at: now, err: os.ErrNotExist},
	} {
		got := clockConfirmed(func() (time.Time, error) { return test.at, test.err }, now)
		if got != test.want {
			t.Errorf("%s: confirmed = %t, want %t", name, got, test.want)
		}
	}
}
