package engine

import (
	"context"
	"net/http"
	"net/url"
	"os"
	"testing"
	"time"
)

// TestDockerStorageOptProbe records whether this engine enforces
// `--storage-opt size` (DESIGN.md T-16, spec 013). It asserts nothing about
// the answer: the disk watchdog does not depend on it. It checks only that
// SizeRw measures a container that wrote 16 MiB.
func TestDockerStorageOptProbe(t *testing.T) {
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
	write := "dd if=/dev/zero of=/fill bs=1M count=16 2>/dev/null; echo $?"
	run := func(storageOpt map[string]string) (string, int64, error) {
		body := map[string]any{
			"Image": img, "Cmd": []string{"sh", "-c", write}, "Labels": map[string]string{"intake.run": "engine-test"},
			"HostConfig": map[string]any{"NetworkMode": "none", "StorageOpt": storageOpt},
		}
		var out struct{ Id string }
		if err := c.do(ctx, http.MethodPost, "/containers/create", url.Values{}, body, &out); err != nil {
			return "", 0, err
		}
		defer c.Remove(context.Background(), out.Id)
		if err := c.Start(ctx, out.Id); err != nil {
			return "", 0, err
		}
		if _, err := c.Wait(ctx, out.Id); err != nil {
			return "", 0, err
		}
		o, err := c.Logs(ctx, out.Id, 1<<10)
		if err != nil {
			return "", 0, err
		}
		n, err := c.SizeRw(ctx, out.Id)
		return string(o.Stdout), n, err
	}
	_, n, err := run(nil)
	if err != nil || n < 16<<20 {
		t.Fatalf("SizeRw after writing 16 MiB: %d, %v", n, err)
	}
	status, n, err := run(map[string]string{"size": "8m"})
	switch {
	case err != nil:
		t.Logf("--storage-opt size=8m refused at create or start: %v", err)
	case n >= 16<<20:
		t.Logf("--storage-opt size=8m accepted but NOT enforced: wrote %d MiB (dd status %q)", n>>20, status)
	default:
		t.Logf("--storage-opt size=8m enforced: layer %d MiB (dd status %q)", n>>20, status)
	}
}
