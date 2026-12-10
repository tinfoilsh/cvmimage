package main

import (
	"context"
	"errors"
	"testing"
	"time"

	"tinfoil/internal/timeanchor"
)

type scriptedClockSource struct {
	failures int
	ahead    time.Duration
	calls    int
}

func (source *scriptedClockSource) Acquire(context.Context) (timeanchor.Anchor, error) {
	source.calls++
	if source.calls <= source.failures {
		return timeanchor.Anchor{}, errors.New("timestamp authorities disagree")
	}
	now := time.Now()
	return timeanchor.Anchor{UTC: now.UTC().Add(source.ahead), Observed: now}, nil
}

const (
	slewDeadline  = 5 * time.Second
	slewTolerance = 100 * time.Millisecond
)

func TestClockIsSlewedByItsDistanceFromAuthenticatedTime(t *testing.T) {
	const ahead = 7 * time.Second
	ctx, cancel := context.WithTimeout(context.Background(), slewDeadline)
	defer cancel()
	source := &scriptedClockSource{failures: 2, ahead: ahead}
	var slewed []time.Duration
	keepClock(ctx, source, func(offset time.Duration) error {
		slewed = append(slewed, offset)
		cancel()
		return nil
	}, time.Millisecond)
	if source.calls != 3 || len(slewed) != 1 {
		t.Fatalf("acquired %d times and slewed the clock %d times", source.calls, len(slewed))
	}
	if miss := (slewed[0] - ahead).Abs(); miss > slewTolerance {
		t.Fatalf("slewed by %s for a clock %s behind", slewed[0], ahead)
	}
}
