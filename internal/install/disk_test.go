package install

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/1337-llama/tool-intake/internal/sinkhole"
)

type fakeSizer struct {
	mu    sync.Mutex
	sizes []int64
	err   error
}

func (f *fakeSizer) SizeRw(context.Context, string) (int64, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.err != nil {
		return 0, f.err
	}
	s := f.sizes[0]
	if len(f.sizes) > 1 {
		f.sizes = f.sizes[1:]
	}
	return s, nil
}

// Verifies: spec 013 AC-1, AC-2 (the watchdog stops the install over the limit)
func TestDiskWatchdog(t *testing.T) {
	killed := make(chan struct{}, 1)
	w := watchDisk(context.Background(), &fakeSizer{sizes: []int64{10, 50, 200, 300}}, "c1", 100, time.Millisecond, func() { killed <- struct{}{} })
	select {
	case <-killed:
	case <-time.After(5 * time.Second):
		t.Fatal("not killed")
	}
	hit, peak, errs := w.stop()
	if !hit || peak < 200 || errs != "" {
		t.Fatalf("hit %v peak %d errs %q", hit, peak, errs)
	}

	w = watchDisk(context.Background(), &fakeSizer{sizes: []int64{10, 20}}, "c1", 100, time.Millisecond, func() { t.Error("killed under the limit") })
	time.Sleep(20 * time.Millisecond)
	if hit, peak, _ := w.stop(); hit || peak != 20 {
		t.Fatalf("under limit: hit %v peak %d", hit, peak)
	}

	w = watchDisk(context.Background(), &fakeSizer{err: errors.New("no size")}, "c1", 100, time.Millisecond, func() {})
	time.Sleep(10 * time.Millisecond)
	if hit, _, errs := w.stop(); hit || errs == "" {
		t.Fatalf("errors not reported: %v %q", hit, errs)
	}
}

// Verifies: spec 013 AC-3 (the finding)
func TestDiskLimitFinding(t *testing.T) {
	res := &Result{ExitCode: 137, DiskLimit: 2 << 30, DiskLimitHit: true, DiskPeak: 3 << 30}
	fs := Findings(res, []sinkhole.Event{})
	if len(fs) != 1 || fs[0].Check != "install.limit" || fs[0].Severity != "medium" {
		t.Fatalf("%+v", fs)
	}
}
