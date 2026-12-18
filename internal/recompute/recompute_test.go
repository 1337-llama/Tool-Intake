package recompute

import (
	"encoding/base64"
	"errors"
	"strings"
	"testing"

	"github.com/1337-llama/tool-intake/internal/mcpclient"
	"github.com/1337-llama/tool-intake/internal/runphase"
)

func recs(lines ...string) []mcpclient.Record {
	var out []mcpclient.Record
	for i, l := range lines {
		dir, msg, _ := strings.Cut(l, " ")
		out = append(out, mcpclient.Record{Seq: i, Dir: dir, Data: base64.StdEncoding.EncodeToString([]byte(msg))})
	}
	return out
}

func checks(t *testing.T, c4, c5 *runphase.Result, err error) string {
	t.Helper()
	var s []string
	for _, f := range Findings(c4, c5, err) {
		s = append(s, f.Check+" "+f.Severity+" "+f.Phase)
	}
	return strings.Join(s, "\n")
}

func TestFindings(t *testing.T) {
	sess := &mcpclient.Result{Transcript: recs(`c2s {"id":1,"method":"tools/list"}`, `s2c {"id":1,"result":{}}`, `c2s {"id":7,"error":{}}`)}
	ok := &runphase.Result{Fingerprints: []byte(listA), Observed: []byte(obsA), Session: sess}
	if got := checks(t, ok, ok, nil); got != "" {
		t.Fatalf("equal runs: %q", got)
	}
	tampered := &runphase.Result{Fingerprints: []byte(listA), Observed: []byte(strings.Replace(obsA, `"t1"`, `"t0"`, 1)), Session: sess}
	if got := checks(t, tampered, ok, nil); got != "integrity.observation_mismatch high recompute" {
		t.Fatalf("tampered: %q", got)
	}
	if got := checks(t, ok, nil, errors.New("boom")); got != "recompute.failed medium recompute" {
		t.Fatalf("failed: %q", got)
	}
	if got := checks(t, ok, &runphase.Result{Session: sess}, nil); got != "recompute.failed medium recompute" {
		t.Fatalf("empty C5: %q", got)
	}
	other := &runphase.Result{Fingerprints: []byte(listA), Observed: []byte(obsA), Session: &mcpclient.Result{Transcript: recs(`c2s {"id":1,"method":"tools/list"}`, `c2s {"id":2,"method":"prompts/list"}`)}}
	if got := checks(t, ok, other, nil); got != "integrity.replay_diverged medium recompute" {
		t.Fatalf("diverged: %q", got)
	}
}
