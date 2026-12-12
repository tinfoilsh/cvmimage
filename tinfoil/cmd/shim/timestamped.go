package main

import (
	"context"
	"encoding/json"
	"sync"
	"time"
)

// timestampedRefresh is how long one timestamped document is served before
// the next is built.
const timestampedRefresh = time.Minute

// timestampedAttestation holds the timestamped attestation document. The
// document answers no caller's nonce, so one serves every caller until the
// next is due.
type timestampedAttestation struct {
	build func(ctx context.Context, issuedAt time.Time) (json.RawMessage, *apiError)
	now   func() time.Time

	mu       sync.Mutex
	document json.RawMessage
	issuedAt time.Time
}

// current returns the document in use and builds one when none is younger
// than timestampedRefresh. A caller that arrives during a build waits for it;
// a build that fails is not kept.
func (t *timestampedAttestation) current(ctx context.Context) (json.RawMessage, *apiError) {
	t.mu.Lock()
	defer t.mu.Unlock()
	now := t.now().Truncate(time.Second)
	if age := now.Sub(t.issuedAt); t.document != nil && age >= 0 && age < timestampedRefresh {
		return t.document, nil
	}
	document, failure := t.build(ctx, now)
	if failure != nil {
		return nil, failure
	}
	t.document, t.issuedAt = document, now
	return document, nil
}
