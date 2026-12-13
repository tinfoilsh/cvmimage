package main

import (
	"context"
	"encoding/json"
	"sync"
	"time"
)

const (
	// timestampedRefresh is how long one timestamped document is served
	// before the next is built.
	timestampedRefresh = time.Minute
	// timestampedRetry is how long a failed build is reported before the
	// next attempt.
	timestampedRetry = 5 * time.Second
	// timestampedBuildLimit bounds one build, which runs for every caller
	// and so under no single caller's context.
	timestampedBuildLimit = 30 * time.Second
	// clockMaxAge is how long ago an authenticated timestamp may have last
	// confirmed the clock. tinfoil-time asks for one every 3 to 9 hours.
	clockMaxAge = 24 * time.Hour
)

// timestampedAttestation holds the timestamped attestation document. The
// document answers no caller's nonce, so one serves every caller until the
// next is due.
type timestampedAttestation struct {
	build func(ctx context.Context, issuedAt time.Time) (json.RawMessage, *apiError)
	now   func() time.Time

	mu       sync.Mutex
	document json.RawMessage
	issuedAt time.Time
	// failure is what the last build reported, and failedAt when, while no
	// build has succeeded since.
	failure  *apiError
	failedAt time.Time
}

// current returns the document in use and builds one when none is younger
// than timestampedRefresh. A caller that arrives during a build waits for
// it. A failed build is reported to every caller for timestampedRetry, and
// a caller that has gone starts none.
func (t *timestampedAttestation) current(ctx context.Context) (json.RawMessage, *apiError) {
	t.mu.Lock()
	defer t.mu.Unlock()
	now := t.now()
	issuedAt := now.Truncate(time.Second)
	if age := issuedAt.Sub(t.issuedAt); t.document != nil && age >= 0 && age < timestampedRefresh {
		return t.document, nil
	}
	if since := now.Sub(t.failedAt); t.failure != nil && since >= 0 && since < timestampedRetry {
		return nil, t.failure
	}
	if ctx.Err() != nil {
		return nil, &errAttestationBuildFailed
	}
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), timestampedBuildLimit)
	defer cancel()
	document, failure := t.build(ctx, issuedAt)
	if failure != nil {
		t.failure, t.failedAt = failure, now
		return nil, failure
	}
	t.document, t.issuedAt, t.failure = document, issuedAt, nil
	return document, nil
}

// clockConfirmed reports whether an authenticated timestamp confirmed the
// clock within clockMaxAge of now.
func clockConfirmed(confirmedAt func() (time.Time, error), now time.Time) bool {
	at, err := confirmedAt()
	return err == nil && now.Sub(at) <= clockMaxAge
}
