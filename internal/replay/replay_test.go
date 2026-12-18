package replay

import (
	"bufio"
	"bytes"
	"encoding/base64"
	"encoding/json"
	"io"
	"strings"
	"testing"
	"time"
)

type rec struct {
	Seq  int    `json:"seq"`
	Dir  string `json:"dir"`
	TS   string `json:"ts"`
	Data string `json:"b64"`
}

func transcript(lines ...string) []byte {
	var b bytes.Buffer
	enc := json.NewEncoder(&b)
	for i, l := range lines {
		dir, msg, _ := strings.Cut(l, " ")
		enc.Encode(rec{Seq: i, Dir: dir, TS: "2026-12-18T00:00:00Z", Data: base64.StdEncoding.EncodeToString([]byte(msg))})
	}
	return b.Bytes()
}

// session feeds client lines to Serve and returns, for each, the lines
// written in reply before the next client line.
func session(t *testing.T, tr *Transcript, client ...string) []string {
	t.Helper()
	inR, inW := io.Pipe()
	outR, outW := io.Pipe()
	done := make(chan error, 1)
	go func() { done <- Serve(tr, inR, outW); outW.Close() }()
	lines := make(chan string, 100)
	go func() {
		sc := bufio.NewScanner(outR)
		sc.Buffer(nil, 1<<20)
		for sc.Scan() {
			lines <- sc.Text()
		}
		close(lines)
	}()
	var got []string
	collect := func() {
		for {
			select {
			case l, ok := <-lines:
				if !ok {
					return
				}
				got = append(got, l)
			case <-time.After(100 * time.Millisecond):
				return
			}
		}
	}
	collect()
	for _, c := range client {
		io.WriteString(inW, c+"\n")
		collect()
	}
	inW.Close()
	if err := <-done; err != nil {
		t.Fatalf("Serve: %v", err)
	}
	collect()
	return got
}

func mustParse(t *testing.T, b []byte) *Transcript {
	t.Helper()
	tr, err := Parse(bytes.NewReader(b), 1<<20)
	if err != nil {
		t.Fatal(err)
	}
	return tr
}

func TestReplayAnswersInOrder(t *testing.T) {
	tr := mustParse(t, transcript(
		`s2c {"jsonrpc":"2.0","method":"notifications/message","params":{"level":"info"}}`,
		`c2s {"jsonrpc":"2.0","id":1,"method":"server/discover","params":{"_meta":{"a":1}}}`,
		`s2c {"jsonrpc":"2.0","id":1,"result":{"v":"d"}}`,
		`c2s {"jsonrpc":"2.0","id":2,"method":"tools/list","params":{"_meta":{"a":1}}}`,
		`s2c {"jsonrpc":"2.0","method":"notifications/progress"}`,
		`s2c {"jsonrpc":"2.0","id":2,"result":{"tools":[],"nextCursor":"c1"}}`,
		`c2s {"jsonrpc":"2.0","id":3,"method":"tools/list","params":{"cursor":"c1"}}`,
		`s2c {"jsonrpc":"2.0","id":3,"result":{"tools":[{"name":"x"}]}}`,
	))
	got := session(t, tr,
		`{"jsonrpc":"2.0","id":1,"method":"server/discover","params":{"_meta":{"a":1}}}`,
		`{"jsonrpc":"2.0","id":2,"method":"tools/list","params":{"_meta":{"a":1}}}`,
		`{"jsonrpc":"2.0","id":3,"method":"tools/list","params":{"cursor":"c1"}}`,
	)
	want := []string{
		`{"jsonrpc":"2.0","method":"notifications/message","params":{"level":"info"}}`,
		`{"jsonrpc":"2.0","id":1,"result":{"v":"d"}}`,
		`{"jsonrpc":"2.0","method":"notifications/progress"}`,
		`{"jsonrpc":"2.0","id":2,"result":{"tools":[],"nextCursor":"c1"}}`,
		`{"jsonrpc":"2.0","id":3,"result":{"tools":[{"name":"x"}]}}`,
	}
	if strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Fatalf("got\n%s\nwant\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
}

func TestReplayUnansweredStaysSilentAndLateResponseFollows(t *testing.T) {
	// discover timed out in C4; the late answer arrived after initialize.
	tr := mustParse(t, transcript(
		`c2s {"jsonrpc":"2.0","id":1,"method":"server/discover","params":{}}`,
		`c2s {"jsonrpc":"2.0","id":2,"method":"initialize","params":{}}`,
		`s2c {"jsonrpc":"2.0","id":2,"result":{"i":1}}`,
		`s2c {"jsonrpc":"2.0","id":1,"error":{"code":-32601,"message":"no"}}`,
	))
	got := session(t, tr,
		`{"jsonrpc":"2.0","id":1,"method":"server/discover","params":{}}`,
		`{"jsonrpc":"2.0","id":2,"method":"initialize","params":{}}`,
	)
	want := `{"jsonrpc":"2.0","id":2,"result":{"i":1}}` + "\n" + `{"jsonrpc":"2.0","id":1,"error":{"code":-32601,"message":"no"}}`
	if strings.Join(got, "\n") != want {
		t.Fatalf("got %q", got)
	}
}

func TestReplayRewritesIDAndFallsBack(t *testing.T) {
	tr := mustParse(t, transcript(
		`c2s {"jsonrpc":"2.0","id":1,"method":"tools/list","params":{"_meta":{"x":1}}}`,
		`s2c {"jsonrpc":"2.0","id":1,"result":{"tools":[]}}`,
	))
	got := session(t, tr,
		`{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{}}`,
		// A gateway-originated re-check gets the same listing under its own id.
		`{"jsonrpc":"2.0","id":"bulwark-1","method":"tools/list","params":{"_meta":{"y":2}}}`,
		`{"jsonrpc":"2.0","id":9,"method":"prompts/list"}`,
		`{"jsonrpc":"2.0","method":"notifications/initialized"}`,
		`{"jsonrpc":"2.0","id":5,"error":{"code":-32601,"message":"Method not found"}}`,
	)
	if len(got) != 3 {
		t.Fatalf("got %q", got)
	}
	if got[0] != `{"jsonrpc":"2.0","id":1,"result":{"tools":[]}}` {
		t.Fatalf("first %q", got[0])
	}
	var m map[string]json.RawMessage
	json.Unmarshal([]byte(got[1]), &m)
	if string(m["id"]) != `"bulwark-1"` || string(m["result"]) != `{"tools":[]}` {
		t.Fatalf("re-check %q", got[1])
	}
	json.Unmarshal([]byte(got[2]), &m)
	if string(m["id"]) != "9" || !strings.Contains(string(m["error"]), "-32601") {
		t.Fatalf("unknown %q", got[2])
	}
}

func TestParseRejects(t *testing.T) {
	for name, b := range map[string][]byte{
		"not json":  []byte("nope\n"),
		"bad dir":   transcript(`up {"jsonrpc":"2.0"}`),
		"bad b64":   []byte(`{"seq":0,"dir":"c2s","b64":"!!"}` + "\n"),
		"too large": transcript(`c2s ` + strings.Repeat("x", 2<<20)),
	} {
		if _, err := Parse(bytes.NewReader(b), 1<<20); err == nil {
			t.Errorf("%s: no error", name)
		}
	}
}

func FuzzParseServe(f *testing.F) {
	f.Add(transcript(`c2s {"jsonrpc":"2.0","id":1,"method":"a"}`, `s2c {"jsonrpc":"2.0","id":1,"result":{}}`), []byte(`{"jsonrpc":"2.0","id":1,"method":"a"}`+"\n"))
	f.Fuzz(func(t *testing.T, tb, in []byte) {
		tr, err := Parse(bytes.NewReader(tb), 1<<16)
		if err != nil {
			return
		}
		Serve(tr, bytes.NewReader(in), io.Discard)
	})
}
