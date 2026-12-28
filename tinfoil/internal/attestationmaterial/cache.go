package attestationmaterial

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log"
	"sync"
	"time"

	wire "github.com/tinfoilsh/tinfoil-go/collaterals"
	"github.com/tinfoilsh/tinfoil-go/verify/document/collateral"
)

const (
	refreshBefore   = 24 * time.Hour
	firstRetryAfter = 10 * time.Second
	maxRetryAfter   = time.Minute
	refreshTimeout  = 35 * time.Second
)

var ErrUnavailable = errors.New("attestation collateral unavailable")

type Fetcher interface {
	Fetch(context.Context, Request) (wire.Response, error)
}

type Cache struct {
	mu           sync.Mutex
	response     *wire.Response
	refreshing   chan struct{}
	nextAttempt  time.Time
	request      Request
	fetcher      Fetcher
	now          func() time.Time
	refreshAfter time.Duration
	retryAfter   time.Duration // doubles after each failure, up to maxRetryAfter
}

func NewCache(request Request, fetcher Fetcher) *Cache {
	request.Document = bytes.Clone(request.Document)
	request.Config = bytes.Clone(request.Config)
	return &Cache{
		request:      request,
		fetcher:      fetcher,
		now:          time.Now,
		refreshAfter: refreshBefore,
		retryAfter:   firstRetryAfter,
	}
}

// Maintain refreshes idle private deployments before their collateral expires.
func (c *Cache) Maintain(ctx context.Context) {
	for ctx.Err() == nil {
		if _, err := c.Current(ctx); err != nil && ctx.Err() == nil {
			log.Printf("Private registry evidence refresh unavailable: %v", err)
		}
		c.mu.Lock()
		refreshing := c.refreshing
		delay := c.nextAttempt.Sub(c.now())
		c.mu.Unlock()
		if refreshing != nil {
			select {
			case <-ctx.Done():
				return
			case <-refreshing:
			}
			continue
		}
		timer := time.NewTimer(delay)
		select {
		case <-ctx.Done():
			timer.Stop()
			return
		case <-timer.C:
		}
	}
}

func (c *Cache) Current(ctx context.Context) (wire.Response, error) {
	for {
		c.mu.Lock()
		now := c.now()
		if c.response != nil && now.Before(c.response.ExpiresAt) {
			response := *c.response
			response.Collateral = cloneCollateral(response.Collateral)
			if c.refreshing == nil && !now.Before(c.nextAttempt) {
				c.startRefresh()
			}
			c.mu.Unlock()
			return response, nil
		}
		if c.refreshing != nil {
			done := c.refreshing
			c.mu.Unlock()
			select {
			case <-ctx.Done():
				return wire.Response{}, ctx.Err()
			case <-done:
				continue
			}
		}
		if now.Before(c.nextAttempt) {
			nextAttempt := c.nextAttempt
			c.mu.Unlock()
			return wire.Response{}, fmt.Errorf("%w: refresh retry available at %s", ErrUnavailable, nextAttempt.Format(time.RFC3339))
		}
		done := c.startRefresh()
		c.mu.Unlock()
		select {
		case <-ctx.Done():
			return wire.Response{}, ctx.Err()
		case <-done:
		}
	}
}

func (c *Cache) startRefresh() chan struct{} {
	done := make(chan struct{})
	c.refreshing = done
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), refreshTimeout)
		defer cancel()
		if err := c.refresh(ctx, done); err != nil {
			log.Printf("Attestation collateral refresh failed: %v", err)
		}
	}()
	return done
}

func (c *Cache) refresh(ctx context.Context, done chan struct{}) error {
	response, err := c.fetcher.Fetch(ctx, c.request)
	now := c.now()
	if err == nil && !now.Before(response.ExpiresAt) {
		err = fmt.Errorf("received expired collateral (expires_at %s)", response.ExpiresAt.Format(time.RFC3339))
	}

	c.mu.Lock()
	defer c.mu.Unlock()
	if err != nil {
		c.nextAttempt = now.Add(c.retryAfter)
		c.retryAfter = min(2*c.retryAfter, maxRetryAfter)
	} else {
		c.response = &response
		c.retryAfter = firstRetryAfter
		remaining := response.ExpiresAt.Sub(now)
		c.nextAttempt = response.ExpiresAt.Add(-min(c.refreshAfter, remaining/2))
	}
	c.refreshing = nil
	close(done)
	return err
}

func cloneCollateral(entries []collateral.Entry) []collateral.Entry {
	cloned := make([]collateral.Entry, len(entries))
	for index, entry := range entries {
		cloned[index] = entry
		cloned[index].Data = bytes.Clone(entry.Data)
		cloned[index].Subjects = append([]string(nil), entry.Subjects...)
	}
	return cloned
}
