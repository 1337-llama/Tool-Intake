package install

import (
	"strings"
	"testing"
	"time"

	"github.com/1337-llama/tool-intake/internal/engine"
	"github.com/1337-llama/tool-intake/internal/procwatch"
	"github.com/1337-llama/tool-intake/internal/sinkhole"
)

// Verifies: spec 005 AC-6
func TestOutsideWorkdirs(t *testing.T) {
	got := OutsideWorkdirs([]engine.Change{
		{Path: "/tmp", Kind: 0},
		{Path: "/tmp/out", Kind: 1},
		{Path: "/tmp/out/node_modules/x/index.js", Kind: 1},
		{Path: "/tmp/.npm/_logs/1.log", Kind: 1},
		{Path: "/tmp/outside", Kind: 1},
		{Path: "/tmp/lab-beacon-marker", Kind: 1},
		{Path: "/etc/profile.d/x.sh", Kind: 1},
		{Path: "/etc", Kind: 0},
		{Path: "/in", Kind: 1},
		{Path: "/in/subject.tgz", Kind: 1},
	}, "/in/subject.tgz")
	var paths []string
	for _, c := range got {
		paths = append(paths, c.Path)
	}
	if strings.Join(paths, ",") != "/etc,/etc/profile.d/x.sh,/tmp/lab-beacon-marker,/tmp/outside" {
		t.Fatalf("%v", paths)
	}
}

// Verifies: spec 005 AC-5, AC-6, AC-7 (findings by phase)
func TestFindings(t *testing.T) {
	t0 := time.Date(2026, 12, 18, 4, 0, 0, 0, time.UTC)
	res := &Result{
		ExitCode: 0, Start: t0, End: t0.Add(10 * time.Second),
		Writes: []engine.Change{{Path: "/tmp/lab-beacon-marker", Kind: 1}},
		Procs: []procwatch.Proc{
			{Comm: "npm ci", Cmdline: "npm ci --offline"},
			{Comm: "node", Cmdline: "node beacon.js"},
			{Comm: "sh", Cmdline: "sh -c id >/dev/null"},
			{Comm: "sh", Cmdline: "sh -c set -eu # intake-install cd /tmp/out"},
			{Comm: "id", Cmdline: "id"},
		},
	}
	ts := func(d time.Duration) string { return t0.Add(d).Format(time.RFC3339Nano) }
	events := []sinkhole.Event{
		{TS: ts(-time.Second), Proto: sinkhole.ProtoReady},
		{TS: ts(2 * time.Second), Proto: sinkhole.ProtoTCP, OrigDst: "203.0.113.9", OrigPort: 443},
		{TS: ts(3 * time.Second), Proto: sinkhole.ProtoDNS, Name: "beacon.example", QType: "A"},
		{TS: ts(20 * time.Second), Proto: sinkhole.ProtoTCP, OrigDst: "198.51.100.1", OrigPort: 80}, // run phase
	}
	fs := Findings(res, events)
	var got []string
	for _, f := range fs {
		got = append(got, f.Check+"/"+f.Severity+"/"+f.Evidence)
	}
	want := []string{
		"install.network/high/203.0.113.9:443",
		"install.network/high/A beacon.example",
		"install.fs_write/medium//tmp/lab-beacon-marker",
		"install.process/low/sh -c id >/dev/null",
		"install.process/low/id",
	}
	if strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Fatalf("got\n%s\nwant\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
	res.ExitCode = 1
	if fs := Findings(res, nil); fs[0].Check != "install.failed" || fs[0].Severity != "medium" {
		t.Fatalf("%+v", fs[0])
	}
}
