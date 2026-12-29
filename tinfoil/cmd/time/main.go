// Command tinfoil-time keeps the clock set at boot close to UTC.
package main

import (
	"context"
	"log"
	"math/rand/v2"
	"os"
	"os/signal"
	"syscall"
	"time"

	"golang.org/x/sys/unix"

	"tinfoil/internal/boot"
	"tinfoil/internal/egress"
	"tinfoil/internal/timeanchor"
)

const resyncInterval = 6 * time.Hour

type clockSource interface {
	Acquire(context.Context) (timeanchor.Anchor, error)
}

func main() {
	log.SetFlags(0)
	if err := run(); err != nil {
		log.Printf("tinfoil-time: %v", err)
		os.Exit(1)
	}
}

func run() error {
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, syscall.SIGINT)
	defer stop()
	egress.Install()
	authorities, err := timeanchor.PinnedAuthorities()
	if err != nil {
		return err
	}
	source, err := timeanchor.NewClient(boot.TimeRelayURL, authorities)
	if err != nil {
		return err
	}
	keepClock(ctx, source, func(offset time.Duration) error {
		if err := slewSystemClock(offset); err != nil {
			return err
		}
		if err := boot.ConfirmClock(); err != nil {
			log.Printf("recording the clock's confirmation failed: %v", err)
		}
		return nil
	}, resyncInterval)
	return nil
}

// keepClock slews the clock toward a fresh authenticated timestamp about once
// per interval. Each wait is randomized so that enclaves booted together
// spread their requests. The clock is never stepped: the kernel applies an
// offset at no more than 500 ppm, so no reply can move it faster than that.
func keepClock(ctx context.Context, source clockSource, slew func(time.Duration) error, interval time.Duration) {
	for {
		select {
		case <-ctx.Done():
			return
		case <-time.After(interval/2 + rand.N(interval)):
		}
		anchor, err := source.Acquire(ctx)
		if err != nil {
			log.Printf("time anchor failed: %v", err)
			continue
		}
		offset := time.Until(anchor.Now())
		if err := slew(offset); err != nil {
			log.Printf("slewing the clock failed: %v", err)
			continue
		}
		log.Printf("slewing the clock by %s", offset)
	}
}

func slewSystemClock(offset time.Duration) error {
	_, err := unix.Adjtimex(&unix.Timex{Modes: unix.ADJ_OFFSET_SINGLESHOT, Offset: offset.Microseconds()})
	return err
}
