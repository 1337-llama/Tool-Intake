package engine

import (
	"bufio"
	"context"
	"os"
	"strings"
	"testing"
	"time"
)

// Verifies: spec 006 AC-1 (attach and exec against a real engine)
func TestDockerAttachExec(t *testing.T) {
	if os.Getenv("INTAKE_DOCKER_TESTS") != "1" {
		t.Skip("set INTAKE_DOCKER_TESTS=1 (make docker-test) to run Docker integration tests")
	}
	sock, _ := SocketFromEnv()
	c := New(sock)
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	const img = "alpine:3.21@sha256:bc21487101ae47172509130ee1092cc273a831968d64b617776d1f69c81e42ab"
	if ok, _ := c.ImageExists(ctx, img); !ok {
		if err := c.Pull(ctx, img); err != nil {
			t.Fatal(err)
		}
	}
	id, err := c.Create(ctx, "", Config{
		Image: img, Cmd: []string{"sh", "-c", "while read l; do echo \"got $l\"; echo err >&2; done"},
		Env: []string{}, Labels: map[string]string{"intake.run": "engine-test"},
		OpenStdin: true, StdinOnce: true, AttachStdin: true, AttachStdout: true, AttachStderr: true,
		HostConfig: HostConfig{NetworkMode: "none", CapDrop: []string{"ALL"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Remove(context.Background(), id)
	a, err := c.Attach(ctx, id, 1<<10)
	if err != nil {
		t.Fatal(err)
	}
	defer a.Close()
	if err := c.Start(ctx, id); err != nil {
		t.Fatal(err)
	}
	a.Write([]byte("hello\n"))
	line, err := bufio.NewReader(a.Stdout).ReadString('\n')
	if err != nil || line != "got hello\n" {
		t.Fatalf("%q %v", line, err)
	}
	o, code, err := c.Exec(ctx, id, "65534", []string{"sh", "-c", "id -u; exit 3"}, 1<<10)
	if err != nil || code != 3 || strings.TrimSpace(string(o.Stdout)) != "65534" {
		t.Fatalf("exec: %q %d %v", o.Stdout, code, err)
	}
	a.CloseStdin()
	if code, err := c.Wait(ctx, id); err != nil || code != 0 {
		t.Fatalf("wait %d %v", code, err)
	}
	if e, _ := a.Stderr(); !strings.Contains(string(e), "err") {
		t.Fatalf("stderr %q", e)
	}
}
