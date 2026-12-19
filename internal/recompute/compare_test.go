package recompute

import (
	"strings"
	"testing"
)

const obsA = `{"schema_version":1,"server_id":"npm.x","command":{"digest":"sha256:aa","argv":["/tmp/out/node_modules/.bin/x"]},
 "metadata":{"fingerprint":"m1","snapshot":{"name":"x"},"first_seen":"2026-12-18T00:00:00Z","findings":[]},
 "tools":{"add_note":{"fingerprint":"t1","snapshot":{"b":1,"a":2},"first_seen":"2026-12-18T00:00:00Z","findings":[{"analyzer":"poison","rule":"p.hidden","severity":"high","location":"/description"}]}},
 "duplicates":[],"limit_exceeded":false,
 "kinds":{"prompt":{"items":{"summarize":{"fingerprint":"p1","snapshot":{},"first_seen":"x","findings":[]}},"duplicates":[],"limit_exceeded":false}}}`

const listA = `{"server_id":"npm.x","items":[{"kind":"command","name":"","state":"unapproved","observed_fingerprint":"sha256:aa","findings":0},
 {"kind":"tool","name":"add_note","state":"unapproved","observed_fingerprint":"t1","findings":1}]}`

func TestCompareEqualIgnoresCommandAndTimes(t *testing.T) {
	b := strings.NewReplacer(`sha256:aa`, `sha256:bb`, `2026-12-18T00:00:00Z`, `2026-12-19T00:00:00Z`, `{"b":1,"a":2}`, `{"a":2,"b":1}`).Replace(obsA)
	l := strings.ReplaceAll(listA, "sha256:aa", "sha256:bb")
	d, err := Compare([]byte(listA), []byte(obsA), []byte(l), []byte(b))
	if err != nil || len(d) != 0 {
		t.Fatalf("diffs %v err %v", d, err)
	}
}

func TestCompareFindsTampering(t *testing.T) {
	cases := map[string]string{
		"fingerprint":   strings.Replace(obsA, `"t1"`, `"t9"`, 1),
		"finding gone":  strings.Replace(obsA, `[{"analyzer":"poison","rule":"p.hidden","severity":"high","location":"/description"}]`, `[]`, 1),
		"snapshot":      strings.Replace(obsA, `{"b":1,"a":2}`, `{"b":1}`, 1),
		"prompt gone":   strings.Replace(obsA, `"summarize"`, `"other"`, 1),
		"limit flag":    strings.Replace(obsA, `"limit_exceeded":false,`, `"limit_exceeded":true,`, 1),
		"metadata gone": strings.Replace(obsA, `"metadata":{"fingerprint":"m1","snapshot":{"name":"x"},"first_seen":"2026-12-18T00:00:00Z","findings":[]},`, ``, 1),
	}
	for name, c4 := range cases {
		d, err := Compare([]byte(listA), []byte(c4), []byte(listA), []byte(obsA))
		if err != nil || len(d) == 0 {
			t.Errorf("%s: diffs %v err %v", name, d, err)
		}
	}
	l := strings.Replace(listA, `"observed_fingerprint":"t1"`, `"observed_fingerprint":"t2"`, 1)
	if d, _ := Compare([]byte(l), []byte(obsA), []byte(listA), []byte(obsA)); len(d) == 0 {
		t.Error("tools list fingerprint change not found")
	}
}

func TestCompareMissingC4(t *testing.T) {
	d, err := Compare(nil, nil, []byte(listA), []byte(obsA))
	if err != nil || len(d) == 0 {
		t.Fatalf("missing C4 observation must differ: %v %v", d, err)
	}
	if _, err := Compare(nil, nil, nil, nil); err == nil {
		t.Fatal("missing C5 observation must be an error")
	}
	if d, _ := Compare([]byte("{"), []byte("garbage"), []byte(listA), []byte(obsA)); len(d) == 0 {
		t.Fatal("unparseable C4 observation must differ")
	}
}
