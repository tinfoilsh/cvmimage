package main

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"tinfoil/internal/pid1/hardening"
	"tinfoil/internal/pid1/supervisor"
)

func TestShutdownGuestResetsAFailedGuestOnceShutdownIsRequested(t *testing.T) {
	shutdown, requestShutdown := context.WithCancel(context.Background())
	defer requestShutdown()
	resets := make(chan struct{}, 1)
	returned := make(chan error, 1)
	go func() {
		returned <- shutdownGuest(shutdown, errors.New("boot failed"), func() error {
			resets <- struct{}{}
			return nil
		})
	}()
	select {
	case <-resets:
		t.Fatal("failed guest reset before a shutdown request")
	case <-time.After(50 * time.Millisecond):
	}
	requestShutdown()
	receiveTest(t, resets)
	if err := receiveTest(t, returned); err != nil {
		t.Fatal(err)
	}
}

func TestFailedBootResetsOnceShutdownIsRequested(t *testing.T) {
	harness := newLifecycleHarness()
	failure := errors.New("keyserver secret fetch failed")
	harness.deps.oneShot = func(_ context.Context, command supervisor.Command) error {
		if command.Name == string(hardening.ServiceBoot) {
			return failure
		}
		return nil
	}
	reporter := newFakeServices()
	reporter.observe = harness.readiness.Update
	harness.deps.reportFailure = func(ctx context.Context, _ error) error {
		return serveBootFailure(ctx, reporter, nil, nil, 0, 0)
	}
	shutdown, requestShutdown := context.WithCancel(context.Background())
	defer requestShutdown()
	resetErr := errors.New("reset reached")
	result := make(chan error, 1)
	go func() {
		result <- shutdownGuest(shutdown, runLifecycle(shutdown, harness.deps, harness.readiness), func() error { return resetErr })
	}()
	receiveTest(t, reporter.startedCh)
	select {
	case err := <-result:
		t.Fatalf("failed guest stopped serving its status: %v", err)
	case <-time.After(50 * time.Millisecond):
	}
	requestShutdown()
	if err := receiveTest(t, result); !errors.Is(err, resetErr) {
		t.Fatalf("shutdown after a failed boot returned %v, want a reset", err)
	}
}

func TestShutdownDuringBootAbortsBootWithoutReportingFailure(t *testing.T) {
	harness := newLifecycleHarness()
	booting := make(chan struct{})
	harness.deps.oneShot = func(ctx context.Context, command supervisor.Command) error {
		if command.Name != string(hardening.ServiceBoot) {
			return nil
		}
		close(booting)
		<-ctx.Done()
		return fmt.Errorf("%s interrupted: %w", command.Name, ctx.Err())
	}
	harness.deps.reportFailure = func(context.Context, error) error {
		t.Error("a requested shutdown was reported as a boot failure")
		return nil
	}
	shutdown, requestShutdown := context.WithCancel(context.Background())
	result := make(chan error, 1)
	go func() { result <- runLifecycle(shutdown, harness.deps, harness.readiness) }()
	receiveTest(t, booting)
	requestShutdown()
	if err := receiveTest(t, result); err != nil {
		t.Fatalf("shutdown during boot returned %v, want a clean shutdown", err)
	}
	if groups := receiveTest(t, harness.services.drained); fmt.Sprint(groups) != fmt.Sprint(shutdownGroups()) {
		t.Fatalf("drain groups = %v", groups)
	}
}

func TestPowerOffUnmountsVolumesThenResets(t *testing.T) {
	var steps []string
	err := powerOff(powerOffOps{
		sync:    func() { steps = append(steps, "sync") },
		mounts:  func() ([]string, error) { return []string{"/v/data/cache", "/v/data"}, nil },
		unmount: func(target string) error { steps = append(steps, "unmount "+target); return nil },
		reset:   func() error { steps = append(steps, "reset"); return nil },
		limit:   time.Second,
	})
	want := "sync,unmount /v/data/cache,unmount /v/data,reset"
	if got := strings.Join(steps, ","); err != nil || got != want {
		t.Fatalf("steps = %s, err = %v; want %s", got, err, want)
	}
}

func TestPowerOffResetsWhenFlushingHangs(t *testing.T) {
	hung := make(chan struct{})
	defer close(hung)
	resetErr := errors.New("reset refused")
	start := time.Now()
	err := powerOff(powerOffOps{
		sync:    func() {},
		mounts:  func() ([]string, error) { return []string{"/v/data"}, nil },
		unmount: func(string) error { <-hung; return nil },
		reset:   func() error { return resetErr },
		limit:   20 * time.Millisecond,
	})
	if !errors.Is(err, resetErr) || time.Since(start) > time.Second {
		t.Fatalf("err = %v after %s", err, time.Since(start))
	}
}

func TestParseVolumeMountsListsInnermostFirst(t *testing.T) {
	mountInfo := strings.Join([]string{
		"22 1 0:21 / /run rw,nosuid shared:5 - tmpfs tmpfs rw",
		"40 22 253:3 / /run/tinfoil/volumedata/db rw,nodev - ext4 /dev/mapper/tinfoil-volume-db rw",
		"41 40 0:44 / /run/tinfoil/volumedata/db/model\\040cache rw - overlay overlay rw",
		"42 22 253:4 / /run/tinfoil/volumedata-other rw - ext4 /dev/dm-4 rw",
		"43 22 253:5 / /run/tinfoil/volumedata/logs rw - ext4 /dev/dm-5 rw",
	}, "\n")
	targets, err := parseVolumeMounts(strings.NewReader(mountInfo), "/run/tinfoil/volumedata")
	if err != nil {
		t.Fatal(err)
	}
	want := "/run/tinfoil/volumedata/logs|/run/tinfoil/volumedata/db/model cache|/run/tinfoil/volumedata/db"
	if got := strings.Join(targets, "|"); got != want {
		t.Fatalf("targets = %s, want %s", got, want)
	}
	if _, err := parseVolumeMounts(strings.NewReader("1 2 3"), "/run"); err == nil {
		t.Fatal("malformed mountinfo accepted")
	}
}
