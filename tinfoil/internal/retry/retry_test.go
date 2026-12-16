package retry

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"net/http"
	"strings"
	"testing"
	"time"
)

var fastPolicy = Policy{
	Name:            "test fetch",
	InitialInterval: time.Millisecond,
	MaxInterval:     5 * time.Millisecond,
	Deadline:        5 * time.Second,
}

func TestDoRetriesTransientErrorsUntilSuccess(t *testing.T) {
	attempts := 0
	value, err := Do(t.Context(), fastPolicy, func(context.Context) (string, error) {
		attempts++
		if attempts < 3 {
			return "", Transient(errors.New("503"), 0)
		}
		return "ok", nil
	})
	if err != nil || value != "ok" || attempts != 3 {
		t.Fatalf("value=%q attempts=%d err=%v", value, attempts, err)
	}
}

func TestDoStopsAtFinalError(t *testing.T) {
	final := errors.New("403 forbidden")
	attempts := 0
	_, err := Do(t.Context(), fastPolicy, func(context.Context) (int, error) {
		attempts++
		return 0, final
	})
	if attempts != 1 || err != final {
		t.Fatalf("attempts=%d err=%v", attempts, err)
	}
}

func TestDoGivesUpAtDeadlineWithLastError(t *testing.T) {
	policy := fastPolicy
	policy.Deadline = 50 * time.Millisecond
	start := time.Now()
	attempts := 0
	_, err := Do(t.Context(), policy, func(context.Context) (int, error) {
		attempts++
		return 0, Transient(errors.New("upstream unavailable"), 0)
	})
	if elapsed := time.Since(start); elapsed > time.Second {
		t.Fatalf("retries ran %s past a %s deadline", elapsed, policy.Deadline)
	}
	if attempts < 2 || err == nil || !strings.Contains(err.Error(), "upstream unavailable") || !strings.Contains(err.Error(), "gave up after") {
		t.Fatalf("attempts=%d err=%v", attempts, err)
	}
}

func TestDoReportsTheFailureBeforeADeadlineCutoff(t *testing.T) {
	policy := fastPolicy
	policy.Deadline = 100 * time.Millisecond
	attempts := 0
	_, err := Do(t.Context(), policy, func(ctx context.Context) (int, error) {
		attempts++
		if attempts == 1 {
			return 0, Transient(errors.New("503 upstream rate limited"), 0)
		}
		<-ctx.Done()
		return 0, Transient(ctx.Err(), 0)
	})
	if err == nil || !strings.Contains(err.Error(), "503 upstream rate limited") {
		t.Fatalf("attempts=%d err=%v", attempts, err)
	}
}

func TestDoBoundsAnAttemptInFlight(t *testing.T) {
	policy := fastPolicy
	policy.Deadline = 50 * time.Millisecond
	start := time.Now()
	_, err := Do(t.Context(), policy, func(ctx context.Context) (int, error) {
		<-ctx.Done()
		return 0, Transient(ctx.Err(), 0)
	})
	if elapsed := time.Since(start); elapsed > time.Second || !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("elapsed=%s err=%v", elapsed, err)
	}
}

func TestDoHonorsRetryAfter(t *testing.T) {
	const wait = 200 * time.Millisecond
	var times []time.Time
	_, err := Do(t.Context(), fastPolicy, func(context.Context) (int, error) {
		times = append(times, time.Now())
		if len(times) == 1 {
			return 0, Transient(errors.New("429"), wait)
		}
		return 1, nil
	})
	if err != nil || len(times) != 2 {
		t.Fatalf("attempts=%d err=%v", len(times), err)
	}
	if gap := times[1].Sub(times[0]); gap < wait {
		t.Fatalf("retried after %s, Retry-After asked for %s", gap, wait)
	}
}

func TestDoEndsWhenRetryAfterExceedsDeadline(t *testing.T) {
	policy := fastPolicy
	policy.Deadline = 100 * time.Millisecond
	attempts := 0
	start := time.Now()
	_, err := Do(t.Context(), policy, func(context.Context) (int, error) {
		attempts++
		return 0, Transient(errors.New("429"), time.Hour)
	})
	if attempts != 1 || err == nil || time.Since(start) > time.Second {
		t.Fatalf("attempts=%d err=%v", attempts, err)
	}
}

func TestDoStopsWhenCanceled(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	policy := fastPolicy
	policy.InitialInterval = time.Hour
	policy.MaxInterval = time.Hour
	attempts := 0
	_, err := Do(ctx, policy, func(context.Context) (int, error) {
		attempts++
		cancel()
		return 0, Transient(errors.New("reset"), 0)
	})
	if attempts != 1 || err == nil {
		t.Fatalf("attempts=%d err=%v", attempts, err)
	}
}

func TestStatusClassification(t *testing.T) {
	cause := errors.New("response")
	for code, transient := range map[int]bool{
		http.StatusTooManyRequests:     true,
		http.StatusBadGateway:          true,
		http.StatusServiceUnavailable:  true,
		http.StatusGatewayTimeout:      true,
		http.StatusBadRequest:          false,
		http.StatusUnauthorized:        false,
		http.StatusForbidden:           false,
		http.StatusNotFound:            false,
		http.StatusInternalServerError: false,
	} {
		if got := IsTransient(Status(code, http.Header{}, cause)); got != transient {
			t.Errorf("status %d transient=%t, want %t", code, got, transient)
		}
	}
}

func TestTransportClassification(t *testing.T) {
	if !IsTransient(Transport(errors.New("connection reset by peer"))) {
		t.Fatal("network error is not transient")
	}
	for name, err := range map[string]error{
		"certificate verification": &tls.CertificateVerificationError{Err: x509.UnknownAuthorityError{}},
		"peer alert":               &net.OpError{Op: "remote error", Err: errors.New("tls: certificate required")},
		"not TLS":                  tls.RecordHeaderError{Msg: "first record does not look like a TLS handshake"},
	} {
		if IsTransient(Transport(fmt.Errorf("POST: %w", err))) {
			t.Errorf("%s failure is transient", name)
		}
	}
}

func TestRetryAfter(t *testing.T) {
	now := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	for value, want := range map[string]time.Duration{
		"":                              0,
		"7":                             7 * time.Second,
		" 30 ":                          30 * time.Second,
		"-1":                            0,
		"soon":                          0,
		"Fri, 02 Jan 2026 03:04:15 GMT": 10 * time.Second,
		"Fri, 02 Jan 2026 03:00:00 GMT": 0,
	} {
		header := http.Header{}
		if value != "" {
			header.Set("Retry-After", value)
		}
		if got := RetryAfter(header, now); got != want {
			t.Errorf("Retry-After %q = %s, want %s", value, got, want)
		}
	}
}
