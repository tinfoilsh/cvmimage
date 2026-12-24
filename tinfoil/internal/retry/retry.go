// Package retry bounds the retries of network fetches that boot depends on.
// An error is final unless the attempt marks it transient, so a fetch that
// fails for a reason retrying cannot fix still fails at once.
package retry

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"log"
	"net"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/cenkalti/backoff/v5"
)

const (
	backoffMultiplier = 2
	backoffJitter     = 0.5
	maxLoggedError    = 1024
	// crypto/tls reports an alert received from the peer as a net.OpError
	// with this Op.
	remoteAlertOp = "remote error"
)

// Policy bounds the attempts at one fetch. Name labels its retry logs.
// Deadline covers every attempt, including one in flight, and the waits
// between them.
type Policy struct {
	Name            string
	InitialInterval time.Duration
	MaxInterval     time.Duration
	Deadline        time.Duration
}

type transientError struct {
	err        error
	retryAfter time.Duration
}

func (e *transientError) Error() string { return e.err.Error() }

func (e *transientError) Unwrap() []error {
	if e.retryAfter > 0 {
		return []error{e.err, &backoff.RetryAfterError{Duration: e.retryAfter}}
	}
	return []error{e.err}
}

// Transient marks err as worth another attempt. A positive retryAfter
// replaces the backoff for the wait before that attempt.
func Transient(err error, retryAfter time.Duration) error {
	if err == nil {
		return nil
	}
	return &transientError{err: err, retryAfter: retryAfter}
}

// IsTransient reports whether err was marked transient.
func IsTransient(err error) bool {
	var transient *transientError
	return errors.As(err, &transient)
}

// Transport classifies an error from sending a request. A failed TLS
// handshake is final: a certificate that fails verification, an alert from
// the peer, or a peer that does not speak TLS. DNS failures, refused or reset
// connections, and timeouts are transient.
func Transport(err error) error {
	var verification *tls.CertificateVerificationError
	var record tls.RecordHeaderError
	var operation *net.OpError
	if errors.As(err, &verification) || errors.As(err, &record) ||
		errors.As(err, &operation) && operation.Op == remoteAlertOp {
		return err
	}
	return Transient(err, 0)
}

// Status classifies err, which reports a response with this status code and
// header. 429, 502, 503 and 504 are transient and honor Retry-After; every
// other status is final.
func Status(code int, header http.Header, err error) error {
	switch code {
	case http.StatusTooManyRequests, http.StatusBadGateway, http.StatusServiceUnavailable, http.StatusGatewayTimeout:
		return Transient(err, RetryAfter(header, time.Now()))
	}
	return err
}

// RetryAfter reads a Retry-After header in either form, delay seconds or an
// HTTP date. It returns zero when the header is absent or malformed.
func RetryAfter(header http.Header, now time.Time) time.Duration {
	value := strings.TrimSpace(header.Get("Retry-After"))
	if value == "" {
		return 0
	}
	if seconds, err := strconv.ParseUint(value, 10, 32); err == nil {
		return time.Duration(seconds) * time.Second
	}
	if when, err := http.ParseTime(value); err == nil && when.After(now) {
		return when.Sub(now)
	}
	return 0
}

// Do runs attempt until it succeeds, fails with an error not marked
// transient, or policy's deadline would pass before the next attempt. Each
// retry is logged. A wait that Retry-After asks for and the deadline cannot
// fit ends the retries at once.
func Do[T any](ctx context.Context, policy Policy, attempt func(context.Context) (T, error)) (T, error) {
	ctx, cancel := context.WithTimeout(ctx, policy.Deadline)
	defer cancel()
	deadline, _ := ctx.Deadline()

	attempts := 0
	var last error
	result, err := backoff.Retry(ctx, func() (T, error) {
		attempts++
		value, err := attempt(ctx)
		if err != nil {
			// An attempt cut off by the deadline says less than the failure
			// before it, so keep that one to report.
			if last == nil || ctx.Err() == nil {
				last = err
			}
			if !IsTransient(err) || ctx.Err() != nil {
				return value, backoff.Permanent(err)
			}
		}
		return value, err
	},
		backoff.WithBackOff(&backoff.ExponentialBackOff{
			InitialInterval:     policy.InitialInterval,
			RandomizationFactor: backoffJitter,
			Multiplier:          backoffMultiplier,
			MaxInterval:         policy.MaxInterval,
		}),
		backoff.WithMaxElapsedTime(time.Until(deadline)),
		backoff.WithNotify(func(err error, wait time.Duration) {
			log.Printf("%s: attempt %d failed, retrying in %s: %.*v", policy.Name, attempts, wait.Round(time.Millisecond), maxLoggedError, err)
		}),
	)
	if err == nil || attempts <= 1 {
		return result, err
	}
	if last != nil && !errors.Is(err, last) {
		err = fmt.Errorf("%w; previous failure: %w", err, last)
	}
	return result, fmt.Errorf("gave up after %d attempts: %w", attempts, err)
}
