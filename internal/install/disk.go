package install

import (
	"context"
	"sync"
	"time"
)

// Disk-usage watchdog (spec 013, T-16). Docker accepts `--storage-opt size`
// on drivers that don't enforce it (it was accepted and ignored with the
// containerd overlayfs snapshotter, DESIGN.md §7.3), so C3's writable layer
// is measured from the host instead and the container is killed above the
// limit. C4 and C5 have read-only root file systems and size-limited tmpfs.

// sizer reports a container's writable-layer size (the engine's SizeRw).
type sizer interface {
	SizeRw(ctx context.Context, id string) (int64, error)
}

// DefaultMaxDisk is C3's writable-layer limit.
const DefaultMaxDisk = 2 << 30

// DefaultDiskInterval is how often the layer is measured; measuring walks
// the layer, so it is slower than process polling.
const DefaultDiskInterval = time.Second

type diskWatch struct {
	cancel context.CancelFunc
	done   chan struct{}
	mu     sync.Mutex
	hit    bool
	peak   int64
	errs   string
}

// watchDisk measures the container until stop and calls kill once when the
// layer exceeds limit.
func watchDisk(ctx context.Context, s sizer, id string, limit int64, interval time.Duration, kill func()) *diskWatch {
	ctx, cancel := context.WithCancel(ctx)
	w := &diskWatch{cancel: cancel, done: make(chan struct{})}
	go func() {
		defer close(w.done)
		t := time.NewTicker(interval)
		defer t.Stop()
		for {
			n, err := s.SizeRw(ctx, id)
			w.mu.Lock()
			switch {
			case err != nil:
				if ctx.Err() == nil && w.errs == "" {
					w.errs = err.Error()
				}
			case n > w.peak:
				w.peak = n
			}
			over := err == nil && n > limit && !w.hit
			if over {
				w.hit = true
			}
			w.mu.Unlock()
			if over {
				kill()
				return
			}
			select {
			case <-ctx.Done():
				return
			case <-t.C:
			}
		}
	}()
	return w
}

// stop ends the watch and reports whether the limit was hit, the largest
// size seen, and the first measurement error.
func (w *diskWatch) stop() (bool, int64, string) {
	w.cancel()
	<-w.done
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.hit, w.peak, w.errs
}
