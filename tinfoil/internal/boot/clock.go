package boot

import (
	"os"
	"time"
)

// ConfirmClock records that an authenticated timestamp has just set or
// corrected the clock. Only tinfoil-boot and tinfoil-time call it.
func ConfirmClock() error { return confirmClock(ClockConfirmedPath) }

// ClockConfirmedAt returns when the clock was last confirmed.
func ClockConfirmedAt() (time.Time, error) { return clockConfirmedAt(ClockConfirmedPath) }

// The record is an empty file: its modification time is the confirmation.
func confirmClock(path string) error { return writeStateAtomic(path, nil) }

func clockConfirmedAt(path string) (time.Time, error) {
	info, err := os.Stat(path)
	if err != nil {
		return time.Time{}, err
	}
	return info.ModTime(), nil
}
