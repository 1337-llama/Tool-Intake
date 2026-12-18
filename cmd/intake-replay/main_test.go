package main

import (
	"bytes"
	"encoding/base64"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestRun(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "t.jsonl")
	enc := func(s string) string { return base64.StdEncoding.EncodeToString([]byte(s)) }
	os.WriteFile(p, []byte(`{"seq":0,"dir":"c2s","b64":"`+enc(`{"jsonrpc":"2.0","id":1,"method":"tools/list"}`)+`"}`+"\n"+
		`{"seq":1,"dir":"s2c","b64":"`+enc(`{"jsonrpc":"2.0","id":1,"result":{"tools":[]}}`)+`"}`+"\n"), 0o600)
	var out, errb bytes.Buffer
	if code := run([]string{p}, strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"tools/list"}`+"\n"), &out, &errb); code != 0 {
		t.Fatalf("exit %d: %s", code, errb.String())
	}
	if out.String() != `{"jsonrpc":"2.0","id":1,"result":{"tools":[]}}`+"\n" {
		t.Fatalf("out %q", out.String())
	}
	if code := run(nil, nil, &out, &errb); code != 2 {
		t.Fatalf("usage exit %d", code)
	}
	if code := run([]string{filepath.Join(dir, "missing")}, nil, &out, &errb); code != 1 {
		t.Fatalf("missing exit %d", code)
	}
}
