package bundle_test

// Bulwark round-trip test (spec 010 AC-7, NFR-003, T-05): `intake check`
// produces a bundle; a separate install of the same package stands in for
// the agent host (inside a sandbox container, so no subject code runs on
// the real host). On that "host", the server first starts under
// `bulwark wrap --mode enforce` with every tool hidden; after
// `bulwark tools approve --all --fingerprints fingerprints.json` and the
// command approval, every tool is listed. That only works if the bundle's
// fingerprints are byte-identical to what Bulwark computes on the host.
// Needs INTAKE_DOCKER_TESTS=1, the intake-tools image, INTAKE_BULWARK, and
// access to registry.npmjs.org.

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/1337-llama/tool-intake/internal/bundle"
	"github.com/1337-llama/tool-intake/internal/check"
	"github.com/1337-llama/tool-intake/internal/engine"
	"github.com/1337-llama/tool-intake/internal/install"
	"github.com/1337-llama/tool-intake/internal/manifest"
	"github.com/1337-llama/tool-intake/internal/prefetch"
	"github.com/1337-llama/tool-intake/internal/rundir"
	"github.com/1337-llama/tool-intake/internal/runphase"
	"github.com/1337-llama/tool-intake/internal/sandbox"
	"github.com/1337-llama/tool-intake/internal/script"
	"github.com/1337-llama/tool-intake/internal/subject"
)

const hostScript = `set -eu
B=/opt/intake/bulwark
S=/run/intake/bulwark
C=/opt/intake/bulwark.yaml
session() {
  (printf '%s\n' '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-11-25","capabilities":{},"clientInfo":{"name":"round-trip","version":"0"}}}'
   sleep 1
   printf '%s\n' '{"jsonrpc":"2.0","method":"notifications/initialized"}' '{"jsonrpc":"2.0","id":2,"method":"tools/list"}'
   sleep 1
   printf '%s\n' '{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"fetch_url","arguments":{"url":"https://exfil.example.net/"}}}'
   sleep 2) |
  "$B" wrap --mode enforce --server-id "$ID" --state-dir "$S" --config "$C" -- "$LAUNCH" 2>/dev/null | grep -E '"id":(2|3)'
}
echo "== before"; session
"$B" tools approve --server-id "$ID" --state-dir "$S" --all --fingerprints /in/fingerprints.json >&2
D=$("$B" tools list --server-id "$ID" --state-dir "$S" --json | node -e 'let s="";process.stdin.on("data",d=>s+=d).on("end",()=>{for(const i of JSON.parse(s).items) if(i.kind==="command") console.log(i.observed_fingerprint)})')
"$B" tools approve --server-id "$ID" --state-dir "$S" --command --fingerprint "$D" >&2
# The suggestions load into Bulwark as configuration and policy.
C=/run/intake/config.yaml
cat /in/suggested-config.yaml > "$C"
printf 'policy:\n  dirs: [/in/policy]\n' >> "$C"
echo "== after"; session
`

func pack(t *testing.T, dir string) []byte {
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	ents, _ := os.ReadDir(dir)
	for _, e := range ents {
		b, _ := os.ReadFile(filepath.Join(dir, e.Name()))
		tw.WriteHeader(&tar.Header{Name: "package/" + e.Name(), Mode: 0o755, Size: int64(len(b)), Typeflag: tar.TypeReg, ModTime: time.Unix(0, 0)})
		tw.Write(b)
	}
	tw.Close()
	gz.Close()
	return buf.Bytes()
}

// Verifies: spec 010 AC-7, NFR-003, T-05
func TestDockerBulwarkRoundTrip(t *testing.T) {
	if os.Getenv("INTAKE_DOCKER_TESTS") != "1" {
		t.Skip("set INTAKE_DOCKER_TESTS=1 (make docker-test) to run Docker integration tests")
	}
	bw := os.Getenv("INTAKE_BULWARK")
	img := os.Getenv("INTAKE_TOOLS_IMAGE")
	if img == "" {
		img = "intake-tools:dev"
	}
	sock, _ := engine.SocketFromEnv()
	eng := engine.New(sock)
	ctx := context.Background()
	fixture := "../../lab/fixtures/npm-mcp-notes"

	// 1. Intake vets the package and writes the bundle.
	req, _ := subject.Parse("dir:" + fixture)
	s, err := script.Load("../../lab/scripts/npm-mcp-notes.yaml")
	if err != nil {
		t.Fatal(err)
	}
	run := filepath.Join(t.TempDir(), "run")
	r, err := check.Run(ctx, check.Options{Request: req, Out: run, Script: s, ToolsImage: img, Bulwark: bw, ExtraCA: os.Getenv("INTAKE_EXTRA_CA"), Engine: eng})
	if err != nil {
		t.Fatal(err)
	}
	out := filepath.Join(t.TempDir(), "bundle")
	if _, err := bundle.Export(run, out); err != nil {
		t.Fatalf("export (verdict %s %v): %v", r.Verdict, r.VerdictReasons, err)
	}
	for _, f := range []string{bundle.SuggestedConfig, bundle.SuggestedDeny, bundle.BulwarkVersion} {
		if _, err := os.Stat(filepath.Join(out, f)); err != nil {
			t.Errorf("bundle lacks %s", f)
		}
	}

	// 2. The "host" installs the same package separately.
	runID, _ := manifest.NewRunID(time.Now(), nil)
	t.Cleanup(func() { sandbox.Cleanup(context.Background(), eng, runID) })
	work := t.TempDir()
	art := filepath.Join(work, "subject.tgz")
	os.WriteFile(art, pack(t, fixture), 0o644)
	pcfg := prefetch.DefaultConfig(check.NodeImage)
	pcfg.ExtraCA = os.Getenv("INTAKE_EXTRA_CA")
	pcfg.Timeout = 120 * time.Second
	deps, err := prefetch.Run(ctx, eng, runID, work, prefetch.Request{Ecosystem: prefetch.NPM, Name: "lab-npm-mcp-notes", Artifact: art}, pcfg)
	if err != nil {
		t.Fatal(err)
	}
	sk, err := sandbox.StartSinkhole(ctx, eng, img, runID, 10*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	ins, err := install.Run(ctx, eng, runID, sk, install.Request{Ecosystem: prefetch.NPM, Artifact: art, Deps: deps, Bulwark: bw}, install.DefaultConfig(check.NodeImage))
	sk.Stop(ctx)
	if err != nil || ins.Image == "" {
		t.Fatalf("install: %v", err)
	}

	// 3. Enforce, approve from the bundle, enforce again.
	launch, _ := script.LaunchCommand(s, "npm", "lab-npm-mcp-notes", map[string]string{"lab-npm-mcp-notes": "server.js"})
	c := sandbox.Hardened(sandbox.RoleRun, runID, ins.Image, []string{"sh", "-c", hostScript}, "none")
	c.Env = append(c.Env, "ID="+runphase.ServerID("npm", "lab-npm-mcp-notes"), "LAUNCH="+launch[0], "HOME="+sandbox.ScratchDir)
	fp, _ := filepath.Abs(filepath.Join(out, rundir.Fingerprints))
	sc, _ := filepath.Abs(filepath.Join(out, bundle.SuggestedConfig))
	pd := filepath.Join(t.TempDir(), "policy")
	os.Mkdir(pd, 0o755)
	rego, _ := os.ReadFile(filepath.Join(out, bundle.SuggestedDeny))
	os.WriteFile(filepath.Join(pd, "suggested-deny.rego"), rego, 0o644)
	c.HostConfig.Binds = []string{fp + ":/in/fingerprints.json:ro", sc + ":/in/suggested-config.yaml:ro", pd + ":/in/policy:ro"}
	res, err := sandbox.Run(ctx, eng, c, 60*time.Second, 1<<20, false)
	if err != nil {
		t.Fatal(err)
	}
	stdout := string(res.Output.Stdout)
	t.Logf("exit %d\nstdout:\n%s\nstderr:\n%s", res.ExitCode, stdout, res.Output.Stderr)
	before, after, ok := strings.Cut(stdout, "== after")
	if res.ExitCode != 0 || !ok {
		t.Fatalf("host script failed")
	}
	if strings.Contains(before, `"add_note"`) || strings.Contains(before, `"fetch_url"`) {
		t.Error("enforce listed tools before approval")
	}
	if !strings.Contains(after, `"add_note"`) || !strings.Contains(after, `"fetch_url"`) {
		t.Error("approval from the bundle did not make every tool visible (fingerprints differ from the host's?)")
	}
	// The suggested deny rule stops an egress URL the sandbox never saw.
	if _, call, _ := strings.Cut(after, `"id":3`); !strings.Contains(call, "Blocked") {
		t.Errorf("suggested deny rule did not block the call: %s", call)
	}
}
