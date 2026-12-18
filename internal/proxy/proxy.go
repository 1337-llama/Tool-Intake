// Package proxy is the allowlisting HTTPS forward proxy that the prefetch
// container (C0) uses to reach package registries (DESIGN.md §5.4, decision
// 16, T-22). It runs in the Intake process, listens only on the gateway
// address of the run's internal Docker network, allows CONNECT to the
// official registry hosts on port 443, and logs every request.
package proxy

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// DefaultAllowed are the registry endpoints npm and pip need.
var DefaultAllowed = []string{"registry.npmjs.org:443", "pypi.org:443", "files.pythonhosted.org:443"}

// Request is one log record.
type Request struct {
	TS        string `json:"ts"`
	Method    string `json:"method"`
	Target    string `json:"target"`
	Allowed   bool   `json:"allowed"`
	BytesUp   int64  `json:"bytes_up"`
	BytesDown int64  `json:"bytes_down"`
	Detail    string `json:"detail,omitempty"`
}

// Config sets the allowlist and caps.
type Config struct {
	Allowed  []string      // host:port, lower case
	MaxConns int           // CONNECT tunnels per run
	MaxBytes int64         // bytes down, all tunnels together
	Idle     time.Duration // a tunnel with no traffic this long is closed
	// Dial reaches an allowed target. Defaults to DialUpstream, which honors
	// the host's HTTPS_PROXY (for hosts that must use a corporate proxy).
	Dial func(ctx context.Context, target string) (net.Conn, error)
}

// Defaults for one prefetch.
func Defaults() Config {
	return Config{Allowed: DefaultAllowed, MaxConns: 512, MaxBytes: 1 << 30, Idle: 30 * time.Second, Dial: DialUpstream}
}

// Proxy serves one run.
type Proxy struct {
	cfg     Config
	allowed map[string]bool
	mu      sync.Mutex
	log     []Request
	conns   atomic.Int64
	down    atomic.Int64
	wg      sync.WaitGroup
}

// New returns a proxy with cfg.
func New(cfg Config) *Proxy {
	p := &Proxy{cfg: cfg, allowed: map[string]bool{}}
	for _, a := range cfg.Allowed {
		p.allowed[strings.ToLower(a)] = true
	}
	if p.cfg.Dial == nil {
		p.cfg.Dial = DialUpstream
	}
	return p
}

// Log returns a copy of the request log.
func (p *Proxy) Log() []Request {
	p.mu.Lock()
	defer p.mu.Unlock()
	return append([]Request(nil), p.log...)
}

func (p *Proxy) record(r Request) {
	r.TS = time.Now().UTC().Format(time.RFC3339Nano)
	p.mu.Lock()
	defer p.mu.Unlock()
	if len(p.log) < 100000 {
		p.log = append(p.log, r)
	}
}

// Serve accepts connections until ctx is done, then closes ln and waits
// for open tunnels to finish.
func (p *Proxy) Serve(ctx context.Context, ln net.Listener) {
	go func() { <-ctx.Done(); ln.Close() }()
	for {
		c, err := ln.Accept()
		if err != nil {
			break
		}
		p.wg.Add(1)
		go func() {
			defer p.wg.Done()
			p.handle(ctx, c)
		}()
	}
	p.wg.Wait()
}

func reply(c net.Conn, status int) {
	fmt.Fprintf(c, "HTTP/1.1 %d %s\r\nContent-Length: 0\r\nConnection: close\r\n\r\n", status, http.StatusText(status))
}

func (p *Proxy) handle(ctx context.Context, c net.Conn) {
	defer c.Close()
	c.SetReadDeadline(time.Now().Add(10 * time.Second))
	br := bufio.NewReaderSize(io.LimitReader(c, 16<<10), 4096)
	req, err := http.ReadRequest(br)
	if err != nil {
		p.record(Request{Method: "?", Detail: "unreadable request"})
		reply(c, http.StatusBadRequest)
		return
	}
	target := strings.ToLower(req.Host)
	if req.Method != http.MethodConnect {
		// Plain HTTP would let a crafted manifest fetch without TLS; refuse it.
		p.record(Request{Method: req.Method, Target: req.URL.String(), Detail: "only CONNECT is allowed"})
		reply(c, http.StatusForbidden)
		return
	}
	if !p.allowed[target] {
		p.record(Request{Method: req.Method, Target: target, Detail: "host not on the registry allowlist"})
		reply(c, http.StatusForbidden)
		return
	}
	if p.conns.Add(1) > int64(p.cfg.MaxConns) {
		p.record(Request{Method: req.Method, Target: target, Detail: "connection cap reached"})
		reply(c, http.StatusTooManyRequests)
		return
	}
	dctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	up, err := p.cfg.Dial(dctx, target)
	cancel()
	if err != nil {
		p.record(Request{Method: req.Method, Target: target, Allowed: true, Detail: "upstream: " + err.Error()})
		reply(c, http.StatusBadGateway)
		return
	}
	defer up.Close()
	c.SetReadDeadline(time.Time{})
	io.WriteString(c, "HTTP/1.1 200 Connection Established\r\n\r\n")
	// Bytes the client sent after the CONNECT header are still buffered.
	if n := br.Buffered(); n > 0 {
		b, _ := br.Peek(n)
		up.Write(b)
	}
	r := Request{Method: req.Method, Target: target, Allowed: true}
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		r.BytesUp = p.pipe(up, c, false)
		if tc, ok := up.(interface{ CloseWrite() error }); ok {
			tc.CloseWrite()
		}
	}()
	go func() {
		defer wg.Done()
		r.BytesDown = p.pipe(c, up, true)
		if tc, ok := c.(interface{ CloseWrite() error }); ok {
			tc.CloseWrite()
		}
	}()
	wg.Wait()
	if p.down.Load() > p.cfg.MaxBytes {
		r.Detail = "byte cap reached; tunnel closed"
	}
	p.record(r)
}

// pipe copies src to dst with an idle timeout; down counts toward MaxBytes.
func (p *Proxy) pipe(dst, src net.Conn, down bool) int64 {
	buf := make([]byte, 32<<10)
	var n int64
	for {
		src.SetReadDeadline(time.Now().Add(p.cfg.Idle))
		k, err := src.Read(buf)
		if k > 0 {
			if down && p.down.Add(int64(k)) > p.cfg.MaxBytes {
				dst.Close()
				src.Close()
				return n
			}
			if _, werr := dst.Write(buf[:k]); werr != nil {
				return n + int64(k)
			}
			n += int64(k)
		}
		if err != nil {
			return n
		}
	}
}

// DialUpstream connects to target directly, or through the host's
// HTTPS_PROXY when one is set for that host (a CONNECT through it).
func DialUpstream(ctx context.Context, target string) (net.Conn, error) {
	host, _, err := net.SplitHostPort(target)
	if err != nil {
		return nil, err
	}
	pu, err := http.ProxyFromEnvironment(&http.Request{URL: &url.URL{Scheme: "https", Host: host}})
	if err != nil {
		return nil, err
	}
	var d net.Dialer
	if pu == nil {
		return d.DialContext(ctx, "tcp", target)
	}
	if pu.Scheme != "http" {
		return nil, fmt.Errorf("upstream proxy scheme %q is not supported", pu.Scheme)
	}
	c, err := d.DialContext(ctx, "tcp", pu.Host)
	if err != nil {
		return nil, err
	}
	if dl, ok := ctx.Deadline(); ok {
		c.SetDeadline(dl)
	}
	fmt.Fprintf(c, "CONNECT %s HTTP/1.1\r\nHost: %s\r\n\r\n", target, target)
	br := bufio.NewReader(c)
	resp, err := http.ReadResponse(br, &http.Request{Method: http.MethodConnect})
	if err != nil {
		c.Close()
		return nil, err
	}
	if resp.StatusCode != http.StatusOK {
		c.Close()
		return nil, fmt.Errorf("upstream proxy refused CONNECT %s: %s", target, resp.Status)
	}
	if br.Buffered() > 0 {
		c.Close()
		return nil, errors.New("upstream proxy sent data before the tunnel opened")
	}
	c.SetDeadline(time.Time{})
	return c, nil
}
