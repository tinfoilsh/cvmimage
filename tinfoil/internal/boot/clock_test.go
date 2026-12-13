package boot

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestConfirmClockRecordsTheTimeOfTheCall(t *testing.T) {
	path := filepath.Join(t.TempDir(), "private", "clock-confirmed")
	if at, err := clockConfirmedAt(path); err == nil {
		t.Fatalf("a clock that was never confirmed reports %s", at)
	}
	before := time.Now()
	if err := confirmClock(path); err != nil {
		t.Fatal(err)
	}
	at, err := clockConfirmedAt(path)
	if err != nil {
		t.Fatal(err)
	}
	// A file system may keep a coarser time than the clock gives.
	if at.Before(before.Add(-time.Second)) || at.After(time.Now()) {
		t.Fatalf("confirmed at %s, want between %s and now", at, before)
	}
	old := at.Add(-time.Hour)
	if err := os.Chtimes(path, old, old); err != nil {
		t.Fatal(err)
	}
	if err := confirmClock(path); err != nil {
		t.Fatal(err)
	}
	if again, err := clockConfirmedAt(path); err != nil || again.Before(at) {
		t.Fatalf("a second confirmation left %s, %v, want no earlier than %s", again, err, at)
	}
}
