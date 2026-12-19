package proxy

import (
	"bufio"
	"context"
	"crypto/tls"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"
)

func startProxy(t *testing.T, cfg Config) (*Proxy, string) {
	t.Helper()
	p := New(cfg)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { p.Serve(ctx, ln); close(done) }()
	t.Cleanup(func() { cancel(); <-done })
	return p, ln.Addr().String()
}

// Verifies: spec 005 AC-2 (allowed CONNECT is tunneled and logged)
func TestConnectAllowed(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, "tarball") }))
	defer srv.Close()
	u, _ := url.Parse(srv.URL)
	cfg := Defaults()
	cfg.Allowed = []string{"registry.example.com:443"}
	cfg.Dial = func(ctx context.Context, target string) (net.Conn, error) {
		var d net.Dialer
		return d.DialContext(ctx, "tcp", u.Host) // stand-in for the registry
	}
	p, addr := startProxy(t, cfg)
	tr := &http.Transport{
		Proxy:           http.ProxyURL(&url.URL{Scheme: "http", Host: addr}),
		TLSClientConfig: &tls.Config{InsecureSkipVerify: true}, // test server's own certificate
	}
	resp, err := (&http.Client{Transport: tr}).Get("https://registry.example.com/pkg/-/pkg-1.0.0.tgz")
	if err != nil {
		t.Fatal(err)
	}
	b, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	tr.CloseIdleConnections()
	if string(b) != "tarball" {
		t.Fatalf("body %q", b)
	}
	deadline := time.Now().Add(2 * time.Second)
	for len(p.Log()) == 0 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	l := p.Log()
	if len(l) != 1 || !l[0].Allowed || l[0].Target != "registry.example.com:443" || l[0].BytesDown == 0 {
		t.Fatalf("log %+v", l)
	}
}

func rawRequest(t *testing.T, addr, req string) string {
	c, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	io.WriteString(c, req)
	line, _ := bufio.NewReader(c).ReadString('\n')
	return line
}

// Verifies: spec 005 AC-2, T-22 (everything else is refused and logged)
func TestRefusals(t *testing.T) {
	cfg := Defaults()
	cfg.Dial = func(context.Context, string) (net.Conn, error) {
		t.Error("dialed a refused target")
		return nil, io.EOF
	}
	p, addr := startProxy(t, cfg)
	cases := map[string]string{
		"other host":   "CONNECT github.com:443 HTTP/1.1\r\nHost: github.com:443\r\n\r\n",
		"other port":   "CONNECT registry.npmjs.org:22 HTTP/1.1\r\nHost: registry.npmjs.org:22\r\n\r\n",
		"plain http":   "GET http://registry.npmjs.org/x HTTP/1.1\r\nHost: registry.npmjs.org\r\n\r\n",
		"ip literal":   "CONNECT 203.0.113.7:443 HTTP/1.1\r\nHost: 203.0.113.7:443\r\n\r\n",
		"suffix trick": "CONNECT registry.npmjs.org.example.com:443 HTTP/1.1\r\nHost: registry.npmjs.org.example.com:443\r\n\r\n",
		"garbage":      "\x16\x03\x01 not http\r\n\r\n",
	}
	for name, req := range cases {
		if line := rawRequest(t, addr, req); !strings.Contains(line, " 403 ") && !strings.Contains(line, " 400 ") {
			t.Errorf("%s: %q", name, line)
		}
	}
	time.Sleep(50 * time.Millisecond)
	l := p.Log()
	if len(l) != len(cases) {
		t.Fatalf("%d log records for %d requests: %+v", len(l), len(cases), l)
	}
	for _, r := range l {
		if r.Allowed {
			t.Errorf("logged as allowed: %+v", r)
		}
	}
}

// Verifies: spec 005 AC-2 (connection cap)
func TestConnCap(t *testing.T) {
	cfg := Defaults()
	cfg.MaxConns = 0
	_, addr := startProxy(t, cfg)
	if line := rawRequest(t, addr, "CONNECT pypi.org:443 HTTP/1.1\r\nHost: pypi.org:443\r\n\r\n"); !strings.Contains(line, " 429 ") {
		t.Fatalf("%q", line)
	}
}
