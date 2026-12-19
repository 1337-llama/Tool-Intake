package recompute

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"
)

// The parts of Bulwark's observation file (`pins/<id>.observed.json`,
// Bulwark internal/registry/observed.go) and `tools list --json` output
// that the comparison reads. Intake decodes them itself rather than
// importing Bulwark: Bulwark is a dependency through its CLI and files.
type observed struct {
	Metadata      *obsItem            `json:"metadata"`
	Tools         map[string]*obsItem `json:"tools"`
	Duplicates    []string            `json:"duplicates"`
	LimitExceeded bool                `json:"limit_exceeded"`
	Kinds         map[string]*obsKind `json:"kinds"`
}

type obsKind struct {
	Items         map[string]*obsItem `json:"items"`
	Duplicates    []string            `json:"duplicates"`
	LimitExceeded bool                `json:"limit_exceeded"`
}

type obsItem struct {
	Fingerprint string          `json:"fingerprint"`
	Snapshot    json.RawMessage `json:"snapshot"`
	Findings    []struct {
		Analyzer, Rule, Severity, Location string
	} `json:"findings"`
}

type listing struct {
	Items []struct {
		Kind     string `json:"kind"`
		Name     string `json:"name"`
		Observed string `json:"observed_fingerprint"`
	} `json:"items"`
}

// view flattens an observation to comparable strings, keyed by what they
// describe. The command (its digest names intake-replay in C5) and the
// first-seen times are left out.
func view(list, obs []byte) (map[string]string, error) {
	v := map[string]string{}
	var o observed
	if err := json.Unmarshal(obs, &o); err != nil {
		return nil, fmt.Errorf("observation: %w", err)
	}
	var l listing
	if err := json.Unmarshal(list, &l); err != nil {
		return nil, fmt.Errorf("tools list: %w", err)
	}
	item := func(key string, it *obsItem) {
		if it == nil {
			return
		}
		v[key+" fingerprint"] = it.Fingerprint
		v[key+" snapshot"] = canonical(it.Snapshot)
		fs := make([]string, 0, len(it.Findings))
		for _, f := range it.Findings {
			fs = append(fs, strings.Join([]string{f.Analyzer, f.Rule, f.Severity, f.Location}, "|"))
		}
		sort.Strings(fs)
		v[key+" findings"] = strings.Join(fs, ", ")
	}
	set := func(key string, names []string, limit bool) {
		s := append([]string(nil), names...)
		sort.Strings(s)
		v[key+" duplicates"] = strings.Join(s, ", ")
		v[key+" limit_exceeded"] = fmt.Sprint(limit)
	}
	item("metadata", o.Metadata)
	for n, it := range o.Tools {
		item("tool "+quote(n), it)
	}
	set("tool", o.Duplicates, o.LimitExceeded)
	for k, kind := range o.Kinds {
		if kind == nil {
			continue
		}
		for n, it := range kind.Items {
			item(k+" "+quote(n), it)
		}
		set(k, kind.Duplicates, kind.LimitExceeded)
	}
	for _, it := range l.Items {
		if it.Kind == "command" {
			continue
		}
		v["listed "+it.Kind+" "+quote(it.Name)] = it.Observed
	}
	return v, nil
}

func quote(s string) string { return fmt.Sprintf("%q", s) }

func canonical(b json.RawMessage) string {
	d := json.NewDecoder(bytes.NewReader(b))
	d.UseNumber()
	var v any
	if d.Decode(&v) != nil {
		return string(b)
	}
	out, _ := json.Marshal(v)
	return string(out)
}

// ErrNoRecompute means C5 produced no usable observation, so nothing can
// be compared; the caller reports it and the verdict cannot be `allow`.
var ErrNoRecompute = errors.New("no recomputed observation")

// Compare returns every difference between C4's observation (untrusted;
// missing or unparseable counts as different) and C5's recomputation.
func Compare(c4List, c4Obs, c5List, c5Obs []byte) ([]string, error) {
	want, err := view(c5List, c5Obs)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrNoRecompute, err)
	}
	got, err := view(c4List, c4Obs)
	if err != nil {
		return []string{"C4 observation missing or unreadable: " + err.Error()}, nil
	}
	var d []string
	for k, w := range want {
		g, ok := got[k]
		switch {
		case !ok:
			d = append(d, k+": only in the recomputation")
		case g != w:
			d = append(d, k+": differs")
		}
	}
	for k := range got {
		if _, ok := want[k]; !ok {
			d = append(d, k+": only in C4")
		}
	}
	sort.Strings(d)
	return d, nil
}
