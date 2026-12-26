package attestationmaterial

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	wire "github.com/tinfoilsh/tinfoil-go/collaterals"
	"github.com/tinfoilsh/tinfoil-go/verify/document/collateral"
)

func TestMaintenanceRefreshesWithoutAttestationTraffic(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		var calls atomic.Int32
		cache := NewCache(Request{}, fetchFunc(func(context.Context, Request) (wire.Response, error) {
			if calls.Add(1) == 2 {
				return wire.Response{}, errors.New("temporary outage")
			}
			return response(time.Now().Add(time.Hour), "entry"), nil
		}))
		go cache.Maintain(ctx)
		synctest.Wait()
		if calls.Load() != 1 {
			t.Fatal("private maintenance did not fetch initial evidence")
		}
		time.Sleep(time.Hour / 2)
		synctest.Wait()
		if calls.Load() != 2 {
			t.Fatal("idle deployment did not refresh before expiry")
		}
		time.Sleep(firstRetryAfter)
		synctest.Wait()
		if calls.Load() != 3 {
			t.Fatal("idle deployment did not retry the failed refresh")
		}
		cancel()
		synctest.Wait()
	})
}

type fetchFunc func(context.Context, Request) (wire.Response, error)

func (f fetchFunc) Fetch(ctx context.Context, request Request) (wire.Response, error) {
	return f(ctx, request)
}

func TestCacheFetchesLazily(t *testing.T) {
	now := time.Now()
	calls := 0
	cache := NewCache(Request{Profile: wire.FormatV3, Repo: "repo"}, fetchFunc(func(_ context.Context, _ Request) (wire.Response, error) {
		calls++
		result := response(now.Add(48*time.Hour), "first")
		result.Format = wire.FormatV3
		return result, nil
	}))
	cache.now = func() time.Time { return now }

	got, err := cache.Current(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if calls != 1 || got.Format != wire.FormatV3 || len(got.Collateral) != 1 || got.Collateral[0].ID != "first" {
		t.Fatalf("calls=%d collateral=%v", calls, got)
	}
	got.Collateral[0].Data[0] = 'X'
	got.Collateral[0].Subjects[0] = "changed"
	got, err = cache.Current(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if calls != 1 || string(got.Collateral[0].Data) != `{"value":true}` || got.Collateral[0].Subjects[0] != "subject" {
		t.Fatalf("cache was not reused safely: calls=%d collateral=%s", calls, got.Collateral[0].Data)
	}
}

func TestCacheRefreshesOnceWhenDue(t *testing.T) {
	now := time.Now()
	started := make(chan struct{})
	release := make(chan struct{})
	completed := make(chan struct{})
	var mu sync.Mutex
	calls := 0
	cache := NewCache(Request{Repo: "repo"}, fetchFunc(func(_ context.Context, _ Request) (wire.Response, error) {
		mu.Lock()
		calls++
		call := calls
		mu.Unlock()
		if call == 2 {
			close(started)
			<-release
			close(completed)
		}
		return response(now.Add(48*time.Hour), "entry"), nil
	}))
	cache.now = func() time.Time { return now }
	if _, err := cache.Current(context.Background()); err != nil {
		t.Fatal(err)
	}

	now = now.Add(24 * time.Hour)
	for range 5 {
		if _, err := cache.Current(context.Background()); err != nil {
			t.Fatal(err)
		}
	}
	waitForSignal(t, started)
	mu.Lock()
	if calls != 2 {
		t.Fatalf("fetch calls = %d, want 2", calls)
	}
	mu.Unlock()
	close(release)
	waitForSignal(t, completed)
}

func TestCacheFailsClosedAfterExpiry(t *testing.T) {
	now := time.Now()
	calls := 0
	cache := NewCache(Request{Repo: "repo"}, fetchFunc(func(_ context.Context, _ Request) (wire.Response, error) {
		calls++
		if calls > 1 {
			return wire.Response{}, errors.New("ATC unavailable")
		}
		return response(now.Add(time.Hour), "entry"), nil
	}))
	cache.now = func() time.Time { return now }
	if _, err := cache.Current(context.Background()); err != nil {
		t.Fatal(err)
	}

	now = now.Add(2 * time.Hour)
	if _, err := cache.Current(context.Background()); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("Current() error = %v, want ErrUnavailable", err)
	}
	if _, err := cache.Current(context.Background()); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("Current() cooldown error = %v, want ErrUnavailable", err)
	}
	if calls != 2 {
		t.Fatalf("fetch calls = %d, want 2", calls)
	}
}

func TestCacheBacksOffAfterFailures(t *testing.T) {
	now := time.Now()
	calls := 0
	fail := true
	cache := NewCache(Request{Repo: "repo"}, fetchFunc(func(_ context.Context, _ Request) (wire.Response, error) {
		calls++
		if fail {
			return wire.Response{}, errors.New("ATC unavailable")
		}
		return response(now.Add(time.Minute), "entry"), nil
	}))
	cache.now = func() time.Time { return now }

	fetches := func() bool {
		before := calls
		_, _ = cache.Current(context.Background())
		return calls > before
	}
	expectDelays := func(delays ...time.Duration) {
		t.Helper()
		for _, delay := range delays {
			now = now.Add(delay - time.Nanosecond)
			if fetches() {
				t.Fatalf("fetched again before %s", delay)
			}
			now = now.Add(time.Nanosecond)
			if !fetches() {
				t.Fatalf("did not fetch again after %s", delay)
			}
		}
	}

	if !fetches() {
		t.Fatal("did not fetch")
	}
	expectDelays(10*time.Second, 20*time.Second, 40*time.Second, time.Minute, time.Minute)

	fail = false
	expectDelays(time.Minute)
	fail = true
	now = now.Add(time.Minute)
	if !fetches() {
		t.Fatal("did not fetch after expiry")
	}
	expectDelays(10 * time.Second)
}

func response(expiresAt time.Time, id string) wire.Response {
	return wire.Response{
		Format:    wire.FormatV3,
		ExpiresAt: expiresAt,
		Collateral: []collateral.Entry{{
			ID:       id,
			Subjects: []string{"subject"},
			Data:     []byte(`{"value":true}`),
		}},
	}
}

func waitForSignal(t *testing.T, signal <-chan struct{}) {
	t.Helper()
	select {
	case <-signal:
	case <-time.After(time.Second):
		t.Fatal("timed out waiting for cache refresh")
	}
}
