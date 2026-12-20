package engine

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func frame(stream byte, s string) []byte {
	h := make([]byte, 8)
	h[0] = stream
	binary.BigEndian.PutUint32(h[4:], uint32(len(s)))
	return append(h, s...)
}

// Verifies: spec 004 AC-5 (bounded reads)
func TestDemux(t *testing.T) {
	var b bytes.Buffer
	b.Write(frame(1, "hello "))
	b.Write(frame(2, "warn"))
	b.Write(frame(1, "world"))
	o, err := Demux(&b, 1<<10)
	if err != nil || string(o.Stdout) != "hello world" || string(o.Stderr) != "warn" || o.Truncated {
		t.Fatalf("%q %q %v %v", o.Stdout, o.Stderr, o.Truncated, err)
	}
	b.Reset()
	b.Write(frame(1, strings.Repeat("x", 100)))
	b.Write(frame(2, "e"))
	o, _ = Demux(&b, 10)
	if len(o.Stdout) != 10 || !o.Truncated || string(o.Stderr) != "e" {
		t.Fatalf("cap: %d %v %q", len(o.Stdout), o.Truncated, o.Stderr)
	}
	if _, err := Demux(bytes.NewReader(frame(1, "abc")[:9]), 10); err == nil {
		t.Fatal("short frame accepted")
	}
}

func fakeEngine(t *testing.T, h http.Handler) *Client {
	t.Helper()
	sock := filepath.Join(t.TempDir(), "d.sock")
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	srv := &http.Server{Handler: h}
	go srv.Serve(ln)
	t.Cleanup(func() { srv.Close() })
	return New(sock)
}

// Verifies: spec 004 AC-1 (pinned API version, Unix socket)
func TestClientCalls(t *testing.T) {
	var created Config
	mux := http.NewServeMux()
	mux.HandleFunc("POST /v1.44/containers/create", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("name") != "intake-c1" {
			t.Errorf("name %q", r.URL.Query().Get("name"))
		}
		json.NewDecoder(r.Body).Decode(&created)
		w.WriteHeader(201)
		w.Write([]byte(`{"Id":"abc123","Warnings":[]}`))
	})
	mux.HandleFunc("POST /v1.44/containers/abc123/wait", func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(`{"StatusCode":3}`))
	})
	mux.HandleFunc("GET /v1.44/containers/json", func(w http.ResponseWriter, r *http.Request) {
		if f := r.URL.Query().Get("filters"); f != `{"label":["intake.run=run_x"]}` {
			t.Errorf("filters %s", f)
		}
		w.Write([]byte(`[{"Id":"abc123","Labels":{"intake.run":"run_x"}}]`))
	})
	mux.HandleFunc("DELETE /v1.44/containers/gone", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(404)
		w.Write([]byte(`{"message":"No such container: gone"}`))
	})
	mux.HandleFunc("POST /v1.44/containers/bad/start", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(500)
		w.Write([]byte(`{"message":"boom"}`))
	})
	c := fakeEngine(t, mux)
	ctx := context.Background()
	pids := int64(256)
	id, err := c.Create(ctx, "intake-c1", Config{Image: "img", Env: []string{}, HostConfig: HostConfig{CapDrop: []string{"ALL"}, PidsLimit: &pids, NanoCPUs: 2e9}})
	if err != nil || id != "abc123" || created.HostConfig.NanoCPUs != 2e9 || *created.HostConfig.PidsLimit != 256 {
		t.Fatalf("create: %v %v %+v", id, err, created.HostConfig)
	}
	if code, err := c.Wait(ctx, id); err != nil || code != 3 {
		t.Fatalf("wait: %d %v", code, err)
	}
	if l, err := c.Containers(ctx, "intake.run=run_x"); err != nil || len(l) != 1 || l[0].Labels["intake.run"] != "run_x" {
		t.Fatalf("list: %v %v", l, err)
	}
	if err := c.Remove(ctx, "gone"); err != nil {
		t.Fatalf("remove of a missing container should succeed: %v", err)
	}
	err = c.Start(ctx, "bad")
	var ae *APIError
	if !errors.As(err, &ae) || ae.Status != 500 || ae.Message != "boom" {
		t.Fatalf("start error: %v", err)
	}
}

func TestSocketFromEnv(t *testing.T) {
	t.Setenv("DOCKER_HOST", "")
	if p, _ := SocketFromEnv(); p != DefaultSocket {
		t.Fatal(p)
	}
	t.Setenv("DOCKER_HOST", "unix:///run/user/1000/docker.sock")
	if p, _ := SocketFromEnv(); p != "/run/user/1000/docker.sock" {
		t.Fatal(p)
	}
	t.Setenv("DOCKER_HOST", "tcp://192.0.2.10:2375")
	if _, err := SocketFromEnv(); err == nil {
		t.Fatal("remote engine accepted")
	}
}

func TestPull(t *testing.T) {
	var got string
	mux := http.NewServeMux()
	mux.HandleFunc("POST /v1.44/images/create", func(w http.ResponseWriter, r *http.Request) {
		got = r.URL.Query().Get("fromImage") + " " + r.URL.Query().Get("tag")
		if strings.Contains(got, "missing") {
			w.Write([]byte(`{"status":"Pulling"}` + "\n" + `{"errorDetail":{"message":"not found"},"error":"manifest unknown"}`))
			return
		}
		w.Write([]byte(`{"status":"Pulling"}` + "\n" + `{"status":"Done"}`))
	})
	mux.HandleFunc("GET /v1.44/images/{ref...}", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(404)
		w.Write([]byte(`{"message":"No such image"}`))
	})
	c := fakeEngine(t, mux)
	ctx := context.Background()
	if ok, err := c.ImageExists(ctx, "alpine:3.21"); ok || err != nil {
		t.Fatalf("%v %v", ok, err)
	}
	if err := c.Pull(ctx, "alpine:3.21@sha256:abc"); err != nil || got != "alpine:3.21 sha256:abc" {
		t.Fatalf("%v %q", err, got)
	}
	if err := c.Pull(ctx, "registry.example.com:5000/x"); err != nil || got != "registry.example.com:5000/x " {
		t.Fatalf("%v %q", err, got)
	}
	if err := c.Pull(ctx, "missing:1"); err == nil || !strings.Contains(err.Error(), "manifest unknown") {
		t.Fatalf("%v", err)
	}
}

// Verifies: registry rate limits are retried, other pull errors are not.
func TestPullRetriesRateLimit(t *testing.T) {
	old := pullBackoff
	pullBackoff = []time.Duration{time.Millisecond, time.Millisecond}
	defer func() { pullBackoff = old }()
	calls := map[string]int{}
	mux := http.NewServeMux()
	mux.HandleFunc("POST /v1.44/images/create", func(w http.ResponseWriter, r *http.Request) {
		img := r.URL.Query().Get("fromImage")
		calls[img]++
		switch {
		case img == "limited" && calls[img] < 3:
			w.WriteHeader(500)
			w.Write([]byte(`{"message":"toomanyrequests: You have reached your unauthenticated pull rate limit."}`))
		case img == "always":
			w.WriteHeader(500)
			w.Write([]byte(`{"message":"toomanyrequests: rate limit"}`))
		case img == "denied":
			w.WriteHeader(500)
			w.Write([]byte(`{"message":"pull access denied"}`))
		default:
			w.Write([]byte(`{"status":"Done"}`))
		}
	})
	c := fakeEngine(t, mux)
	ctx := context.Background()
	if err := c.Pull(ctx, "limited:1"); err != nil || calls["limited"] != 3 {
		t.Fatalf("%v %d", err, calls["limited"])
	}
	if err := c.Pull(ctx, "always:1"); err == nil || calls["always"] != 3 {
		t.Fatalf("%v %d", err, calls["always"])
	}
	if err := c.Pull(ctx, "denied:1"); err == nil || calls["denied"] != 1 {
		t.Fatalf("%v %d", err, calls["denied"])
	}
}
