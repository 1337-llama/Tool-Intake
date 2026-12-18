package mcpclient

import (
	"bufio"
	"context"
	"encoding/json"
	"io"
	"strings"
	"testing"
	"time"
)

// fakeServer answers with handler until stdin closes.
func fakeServer(t *testing.T, handler func(m map[string]any) []string) (io.Reader, io.WriteCloser, chan []string) {
	t.Helper()
	cr, cw := io.Pipe() // client -> server
	sr, sw := io.Pipe() // server -> client
	seen := make(chan []string, 1)
	go func() {
		var methods []string
		sc := bufio.NewScanner(cr)
		for sc.Scan() {
			var m map[string]any
			if json.Unmarshal(sc.Bytes(), &m) != nil {
				continue
			}
			if meth, _ := m["method"].(string); meth != "" {
				methods = append(methods, meth)
			}
			for _, out := range handler(m) {
				sw.Write([]byte(out + "\n"))
			}
		}
		sw.Close()
		seen <- methods
	}()
	return sr, cw, seen
}

func reply(m map[string]any, result string) string {
	id, _ := json.Marshal(m["id"])
	return `{"jsonrpc":"2.0","id":` + string(id) + `,"result":` + result + `}`
}

func replyErr(m map[string]any, code int) string {
	id, _ := json.Marshal(m["id"])
	return `{"jsonrpc":"2.0","id":` + string(id) + `,"error":{"code":` + itoa(code) + `,"message":"x"}}`
}

func itoa(i int) string { b, _ := json.Marshal(i); return string(b) }

var fast = Options{DiscoverTimeout: time.Second, RequestTimeout: time.Second}

// Verifies: spec 006 AC-3 (initialize fallback, pagination, calls, transcript)
func TestLegacySession(t *testing.T) {
	r, w, seen := fakeServer(t, func(m map[string]any) []string {
		p, _ := m["params"].(map[string]any)
		switch m["method"] {
		case "server/discover":
			return []string{replyErr(m, -32601)}
		case "initialize":
			return []string{reply(m, `{"protocolVersion":"2025-11-25","capabilities":{"tools":{}},"serverInfo":{"name":"lab","version":"1"}}`)}
		case "tools/list":
			if p["cursor"] == "p2" {
				return []string{reply(m, `{"tools":[{"name":"c"}]}`)}
			}
			// A server-to-client request in the middle must not confuse the client.
			return []string{`{"jsonrpc":"2.0","id":"s1","method":"sampling/createMessage","params":{}}`, reply(m, `{"tools":[{"name":"a"},{"name":"b"}],"nextCursor":"p2"}`)}
		case "prompts/list":
			return []string{replyErr(m, -32601)}
		case "resources/templates/list":
			return []string{reply(m, `{"resourceTemplates":[{"uriTemplate":"notes://{id}","name":"n"}]}`)}
		case "tools/call":
			if p["name"] == "a" {
				return []string{reply(m, `{"content":[{"type":"text","text":"ok"}]}`)}
			}
			return []string{reply(m, `{"content":[],"isError":true}`)}
		}
		return nil
	})
	res := Run(context.Background(), r, w, []Call{{Tool: "a", Arguments: map[string]any{"title": "test"}}, {Tool: "b"}}, fast)
	w.Close()
	methods := <-seen
	if res.Revision != Legacy || res.Tools != 3 || res.Prompts != 0 || res.Templates != 1 || len(res.Findings) != 0 {
		t.Fatalf("%+v", res)
	}
	if len(res.Calls) != 2 || !res.Calls[0].OK || res.Calls[1].OK {
		t.Fatalf("calls %+v", res.Calls)
	}
	want := "server/discover initialize notifications/initialized tools/list tools/list prompts/list resources/templates/list tools/call tools/call"
	if strings.Join(methods, " ") != want {
		t.Fatalf("methods %v", methods)
	}
	// Every line is in the transcript, including the client's answer to the
	// server's request.
	var sawRefusal bool
	for _, rec := range res.Transcript {
		b, _ := rec.Bytes()
		if rec.Dir == "c2s" && strings.Contains(string(b), `"id":"s1"`) && strings.Contains(string(b), "-32601") {
			sawRefusal = true
		}
	}
	if !sawRefusal || len(res.Transcript) < 18 {
		t.Fatalf("transcript has %d records, refusal %v", len(res.Transcript), sawRefusal)
	}
}

// Verifies: spec 006 AC-3 (server/discover path carries _meta)
func TestModernSession(t *testing.T) {
	var metaOK bool
	r, w, _ := fakeServer(t, func(m map[string]any) []string {
		switch m["method"] {
		case "server/discover":
			return []string{reply(m, `{"serverInfo":{"name":"lab"}}`)}
		case "tools/list":
			p, _ := m["params"].(map[string]any)
			meta, _ := p["_meta"].(map[string]any)
			metaOK = meta["io.modelcontextprotocol/protocolVersion"] == Modern
			return []string{reply(m, `{"tools":[{"name":"a"}]}`)}
		default:
			return []string{replyErr(m, -32601)}
		}
	})
	res := Run(context.Background(), r, w, nil, fast)
	w.Close()
	if res.Revision != Modern || res.Tools != 1 || !metaOK {
		t.Fatalf("%+v meta %v", res, metaOK)
	}
}

// Verifies: spec 006 AC-4 (non-JSON-RPC output ends the session with a finding)
func TestProtocolViolation(t *testing.T) {
	r, w, _ := fakeServer(t, func(m map[string]any) []string {
		return []string{"Server started on stdio!"}
	})
	res := Run(context.Background(), r, w, nil, fast)
	w.Close()
	var got []string
	for _, f := range res.Findings {
		got = append(got, f.Check)
	}
	if strings.Join(got, ",") != "run.session_failed,run.protocol" {
		t.Fatalf("%v", res.Findings)
	}
}

// Verifies: spec 006 AC-4 (a silent server times out instead of hanging)
func TestSilentServer(t *testing.T) {
	r, w, _ := fakeServer(t, func(map[string]any) []string { return nil })
	start := time.Now()
	res := Run(context.Background(), r, w, nil, Options{DiscoverTimeout: 100 * time.Millisecond, RequestTimeout: 100 * time.Millisecond})
	w.Close()
	if time.Since(start) > 2*time.Second || len(res.Findings) != 1 || res.Findings[0].Check != "run.session_failed" {
		t.Fatalf("%v %+v", time.Since(start), res.Findings)
	}
}
