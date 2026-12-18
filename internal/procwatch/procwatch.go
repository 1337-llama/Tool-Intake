// Package procwatch records the processes in a container from the host by
// polling its cgroup (DESIGN.md §5.8, decision 17, spec 005). Polling can
// miss processes shorter than the interval; reports state the interval, and
// spec 005 measures the miss rate.
package procwatch

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

// DefaultInterval is the polling interval (§5.8).
const DefaultInterval = 20 * time.Millisecond

// MaxProcs caps how many processes one phase records.
const MaxProcs = 10000

// Roots are variables so tests can point them at fixtures.
var (
	CgroupRoot = "/sys/fs/cgroup"
	ProcRoot   = "/proc"
)

// Proc is one recorded process.
type Proc struct {
	PID       int       `json:"pid"`
	PPID      int       `json:"ppid"`
	Comm      string    `json:"comm"`
	Cmdline   string    `json:"cmdline"`
	FirstSeen time.Time `json:"first_seen"`
	start     uint64
}

// CgroupDir finds the cgroup directory of a container by its full ID. It
// covers cgroup v2 with the systemd or cgroupfs driver and cgroup v1.
func CgroupDir(id string) (string, error) {
	if len(id) != 64 || strings.Trim(id, "0123456789abcdef") != "" {
		return "", errors.New("procwatch: need the full 64-character container ID")
	}
	for _, rel := range []string{
		"system.slice/docker-" + id + ".scope", // v2, systemd driver
		"docker/" + id,                         // v2, cgroupfs driver
		"pids/system.slice/docker-" + id + ".scope",
		"pids/docker/" + id, // v1
		"memory/docker/" + id,
	} {
		d := filepath.Join(CgroupRoot, rel)
		if _, err := os.Stat(filepath.Join(d, "cgroup.procs")); err == nil {
			return d, nil
		}
	}
	return "", errors.New("procwatch: container cgroup not found (is Intake running in another PID namespace?)")
}

// Watcher polls one cgroup.
type Watcher struct {
	dir      string
	interval time.Duration
	mu       sync.Mutex
	seen     map[[2]uint64]int // index into procs
	procs    []Proc
	capped   bool
	done     chan struct{}
	cancel   context.CancelFunc
}

// Watch starts polling dir every interval until Stop.
func Watch(dir string, interval time.Duration) *Watcher {
	ctx, cancel := context.WithCancel(context.Background())
	w := &Watcher{dir: dir, interval: interval, seen: map[[2]uint64]int{}, done: make(chan struct{}), cancel: cancel}
	go w.loop(ctx)
	return w
}

func (w *Watcher) loop(ctx context.Context) {
	defer close(w.done)
	t := time.NewTicker(w.interval)
	defer t.Stop()
	for {
		w.poll()
		select {
		case <-ctx.Done():
			w.poll()
			return
		case <-t.C:
		}
	}
}

// Stop ends polling and returns the processes seen, in order of first
// sighting, and whether the cap was reached.
func (w *Watcher) Stop() ([]Proc, bool) {
	w.cancel()
	<-w.done
	w.mu.Lock()
	defer w.mu.Unlock()
	out := append([]Proc(nil), w.procs...)
	sort.SliceStable(out, func(i, j int) bool { return out[i].FirstSeen.Before(out[j].FirstSeen) })
	return out, w.capped
}

func (w *Watcher) poll() {
	b, err := os.ReadFile(filepath.Join(w.dir, "cgroup.procs"))
	if err != nil {
		return // the cgroup goes away when the container exits
	}
	now := time.Now()
	for _, f := range strings.Fields(string(b)) {
		pid, err := strconv.Atoi(f)
		if err != nil {
			continue
		}
		p, ok := readProc(pid)
		if !ok {
			continue
		}
		key := [2]uint64{uint64(pid), p.start}
		w.mu.Lock()
		if i, ok := w.seen[key]; ok {
			// A process caught between fork and exec has an empty command
			// line (or its parent's); keep the latest non-empty one.
			if i >= 0 && p.Cmdline != "" {
				w.procs[i].Comm, w.procs[i].Cmdline = p.Comm, p.Cmdline
			}
		} else if len(w.procs) < MaxProcs {
			p.FirstSeen = now
			w.seen[key] = len(w.procs)
			w.procs = append(w.procs, p)
		} else {
			w.seen[key] = -1
			w.capped = true
		}
		w.mu.Unlock()
	}
}

// readProc reads comm, ppid, and start time from /proc/<pid>/stat and the
// command line. Both are readable for other users' processes; the
// executable link usually is not, so it isn't recorded.
func readProc(pid int) (Proc, bool) {
	base := filepath.Join(ProcRoot, strconv.Itoa(pid))
	st, err := os.ReadFile(filepath.Join(base, "stat"))
	if err != nil {
		return Proc{}, false
	}
	// comm is in parentheses and may itself contain ") ".
	l, r := bytes.IndexByte(st, '('), bytes.LastIndexByte(st, ')')
	if l < 0 || r < l {
		return Proc{}, false
	}
	fields := strings.Fields(string(st[r+1:]))
	if len(fields) < 20 {
		return Proc{}, false
	}
	ppid, _ := strconv.Atoi(fields[1])
	start, _ := strconv.ParseUint(fields[19], 10, 64)
	p := Proc{PID: pid, PPID: ppid, Comm: string(st[l+1 : r]), start: start}
	if cl, err := os.ReadFile(filepath.Join(base, "cmdline")); err == nil {
		if len(cl) > 4096 {
			cl = cl[:4096]
		}
		p.Cmdline = strings.TrimSpace(string(bytes.ReplaceAll(cl, []byte{0}, []byte{' '})))
	}
	return p, true
}
