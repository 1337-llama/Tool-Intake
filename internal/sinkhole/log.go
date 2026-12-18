// Package sinkhole is the network sinkhole that runs in container C2
// (DESIGN.md §5.6, spec 004): it answers DNS, accepts TCP and UDP, records
// every attempt with its original destination, and forwards nothing. The host
// reads its log with ParseLog.
package sinkhole

import (
	"bufio"
	"bytes"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"sync"
	"time"
)

// Event kinds.
const (
	ProtoReady = "ready"
	ProtoDNS   = "dns"
	ProtoTCP   = "tcp"
	ProtoUDP   = "udp"
	ProtoLimit = "limit"
	ProtoError = "error"
)

// MaxLogBytes caps what the host reads from the sinkhole.
const MaxLogBytes = 8 << 20

// Event is one JSON Lines record. The host adds the phase from timestamps.
type Event struct {
	TS         string `json:"ts"`
	Proto      string `json:"proto"`
	Name       string `json:"name,omitempty"`
	QType      string `json:"qtype,omitempty"`
	OrigDst    string `json:"orig_dst,omitempty"`
	OrigPort   int    `json:"orig_port,omitempty"`
	BytesIn    int    `json:"bytes_in"`
	PayloadHex string `json:"payload_hex,omitempty"`
	Detail     string `json:"detail,omitempty"`
}

// Limits bound what one run can make the sinkhole record (AC-11).
type Limits struct {
	DNS, TCP, UDP int           // records per kind
	ConnBytes     int           // bytes read per TCP connection
	Payload       int           // payload bytes stored per record
	ConnTimeout   time.Duration // how long a TCP connection is read
	Names         int           // distinct DNS names given an address
}

// DefaultLimits are the v0.1 defaults.
var DefaultLimits = Limits{DNS: 4096, TCP: 1024, UDP: 4096, ConnBytes: 64 << 10, Payload: 256, ConnTimeout: 2 * time.Second, Names: 4096}

// recorder writes events, enforcing the per-kind caps.
type recorder struct {
	mu      sync.Mutex
	w       io.Writer
	lim     Limits
	count   map[string]int
	stopped map[string]bool
	now     func() time.Time
}

func newRecorder(w io.Writer, lim Limits) *recorder {
	return &recorder{w: w, lim: lim, count: map[string]int{}, stopped: map[string]bool{}, now: time.Now}
}

func (r *recorder) cap(proto string) int {
	switch proto {
	case ProtoDNS:
		return r.lim.DNS
	case ProtoTCP:
		return r.lim.TCP
	case ProtoUDP:
		return r.lim.UDP
	}
	return -1
}

// allow reports whether one more event of this kind may be recorded; the
// first refusal writes a single limit event.
func (r *recorder) allow(proto string) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	c := r.cap(proto)
	if c < 0 {
		return true
	}
	if r.count[proto] < c {
		r.count[proto]++
		return true
	}
	if !r.stopped[proto] {
		r.stopped[proto] = true
		r.writeLocked(Event{Proto: ProtoLimit, Detail: fmt.Sprintf("%s record cap %d reached; later %s attempts are not recorded", proto, c, proto)})
	}
	return false
}

func (r *recorder) payload(b []byte) string {
	if len(b) > r.lim.Payload {
		b = b[:r.lim.Payload]
	}
	return hex.EncodeToString(b)
}

func (r *recorder) write(e Event) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.writeLocked(e)
}

func (r *recorder) writeLocked(e Event) {
	e.TS = r.now().UTC().Format(time.RFC3339Nano)
	b, _ := json.Marshal(e)
	r.w.Write(append(b, '\n'))
}

var validProto = map[string]bool{ProtoReady: true, ProtoDNS: true, ProtoTCP: true, ProtoUDP: true, ProtoLimit: true, ProtoError: true}

// ParseLog reads the sinkhole's JSON Lines on the host (AC-12). The log is
// written by trusted code but sits next to hostile traffic, so it is parsed
// strictly: size cap, unknown fields refused, known kinds only.
func ParseLog(b []byte) ([]Event, error) {
	if len(b) > MaxLogBytes {
		return nil, fmt.Errorf("sinkhole log larger than %d bytes", MaxLogBytes)
	}
	var out []Event
	sc := bufio.NewScanner(bytes.NewReader(b))
	sc.Buffer(make([]byte, 0, 64<<10), 64<<10)
	for n := 1; sc.Scan(); n++ {
		line := sc.Bytes()
		if len(bytes.TrimSpace(line)) == 0 {
			continue
		}
		var e Event
		dec := json.NewDecoder(bytes.NewReader(line))
		dec.DisallowUnknownFields()
		if err := dec.Decode(&e); err != nil {
			return nil, fmt.Errorf("sinkhole log line %d: %w", n, err)
		}
		if !validProto[e.Proto] {
			return nil, fmt.Errorf("sinkhole log line %d: unknown kind %q", n, e.Proto)
		}
		if _, err := time.Parse(time.RFC3339Nano, e.TS); err != nil {
			return nil, fmt.Errorf("sinkhole log line %d: bad timestamp", n)
		}
		out = append(out, e)
	}
	if err := sc.Err(); err != nil {
		return nil, fmt.Errorf("sinkhole log: %w", err)
	}
	if len(out) == 0 || out[0].Proto != ProtoReady {
		return nil, errors.New("sinkhole log: no ready record; the sinkhole did not start")
	}
	return out, nil
}

// InWindow returns the traffic events (DNS, TCP, UDP, limit) recorded
// between from and to; the host uses phase start and end times to split
// the log into install and run phases (FR-006).
func InWindow(events []Event, from, to time.Time) []Event {
	var out []Event
	for _, e := range events {
		if e.Proto == ProtoReady || e.Proto == ProtoError {
			continue
		}
		ts, err := time.Parse(time.RFC3339Nano, e.TS)
		if err != nil || ts.Before(from) || ts.After(to) {
			continue
		}
		out = append(out, e)
	}
	return out
}
