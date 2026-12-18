// Package replay answers MCP requests from a recorded transcript (DESIGN.md
// §5.1 "Recompute", decision 13, spec 007). intake-replay runs in C5 under
// the same Bulwark binary as C4, with no subject code and no network, so
// Bulwark recomputes its observation from the bytes the scripted client
// actually received.
//
// The transcript is untrusted (T-18): it was written by the scripted client
// from what C4 sent, so the subject chose its content. Parsing is bounded,
// and replay only frames and re-sends lines; the one change it makes is the
// JSON-RPC id of a response.
package replay

import (
	"bufio"
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
)

// MaxLine caps one line read from Bulwark (its message cap).
const MaxLine = 16 << 20

type record struct {
	Seq  int    `json:"seq"`
	Dir  string `json:"dir"`
	Data string `json:"b64"`
}

type message struct {
	ID     json.RawMessage `json:"id,omitempty"`
	Method string          `json:"method,omitempty"`
	Params json.RawMessage `json:"params,omitempty"`
}

// exchange is one client request or notification and the server lines that
// followed it until the client's next request: the response (if it came in
// time) and any notifications, server requests, or late responses.
type exchange struct {
	method   string
	params   string // canonical, without _meta
	id       json.RawMessage
	lines    [][]byte
	response int // index into lines, -1 if none
	used     bool
}

// Transcript is a parsed transcript ready to serve.
type Transcript struct {
	prelude [][]byte // server lines before the first client message
	ex      []*exchange
}

// Parse reads a JSON Lines transcript (mcpclient.Record), at most max
// bytes of decoded messages in total.
func Parse(r io.Reader, max int) (*Transcript, error) {
	t := &Transcript{}
	var cur *exchange
	total := 0
	br := bufio.NewReaderSize(r, 64<<10)
	for n := 1; ; n++ {
		line, err := readLine(br, max*2+1024) // base64 and the record around it
		if len(bytes.TrimSpace(line)) > 0 {
			var rec record
			if e := json.Unmarshal(line, &rec); e != nil {
				return nil, fmt.Errorf("transcript line %d: %v", n, e)
			}
			data, e := base64.StdEncoding.DecodeString(rec.Data)
			if e != nil {
				return nil, fmt.Errorf("transcript line %d: %v", n, e)
			}
			if total += len(data); total > max {
				return nil, fmt.Errorf("transcript larger than %d bytes", max)
			}
			switch rec.Dir {
			case "c2s":
				var m message
				if json.Unmarshal(data, &m) != nil || m.Method == "" {
					continue // the client's answer to a server request
				}
				cur = &exchange{method: m.Method, params: canonical(m.Params), id: m.ID, response: -1}
				t.ex = append(t.ex, cur)
			case "s2c":
				if cur == nil {
					t.prelude = append(t.prelude, data)
					continue
				}
				var m message
				if cur.response < 0 && len(cur.id) > 0 && json.Unmarshal(data, &m) == nil && m.Method == "" && bytes.Equal(m.ID, cur.id) {
					cur.response = len(cur.lines)
				}
				cur.lines = append(cur.lines, data)
			default:
				return nil, fmt.Errorf("transcript line %d: direction %q", n, rec.Dir)
			}
		}
		if err == io.EOF {
			return t, nil
		}
		if err != nil {
			return nil, err
		}
	}
}

// canonical returns params as compact JSON with sorted keys and without the
// top-level _meta, which Bulwark's own requests set differently.
func canonical(p json.RawMessage) string {
	if len(p) == 0 {
		return "{}"
	}
	d := json.NewDecoder(bytes.NewReader(p))
	d.UseNumber()
	var v any
	if d.Decode(&v) != nil {
		return string(p)
	}
	if o, ok := v.(map[string]any); ok {
		delete(o, "_meta")
	}
	b, _ := json.Marshal(v)
	return string(b)
}

// Serve answers the client lines on in from the transcript until in ends.
func Serve(t *Transcript, in io.Reader, out io.Writer) error {
	w := bufio.NewWriter(out)
	emit := func(b []byte) error {
		if _, err := w.Write(append(b, '\n')); err != nil {
			return err
		}
		return w.Flush()
	}
	for _, l := range t.prelude {
		if err := emit(l); err != nil {
			return err
		}
	}
	br := bufio.NewReaderSize(in, 64<<10)
	for {
		line, err := readLine(br, MaxLine)
		if len(bytes.TrimSpace(line)) > 0 {
			if e := t.answer(line, emit); e != nil {
				return e
			}
		}
		if err == io.EOF || errors.Is(err, errLineTooLong) {
			return nil
		}
		if err != nil {
			return err
		}
	}
}

func (t *Transcript) answer(line []byte, emit func([]byte) error) error {
	var m message
	if json.Unmarshal(line, &m) != nil || m.Method == "" {
		return nil // a response to a server request, or garbage: nothing to say
	}
	p := canonical(m.Params)
	// The next unused exchange with the same method and params; then the
	// same method only (Bulwark may have changed the params); then a reused
	// exchange (a gateway-originated re-check of an earlier listing).
	var ex *exchange
	for _, exact := range []bool{true, false} {
		for _, e := range t.ex {
			if !e.used && e.method == m.Method && (!exact || e.params == p) && (len(e.id) > 0) == (len(m.ID) > 0) {
				ex = e
				break
			}
		}
		if ex != nil {
			break
		}
	}
	if ex != nil {
		ex.used = true
		for i, l := range ex.lines {
			if i == ex.response {
				l = withID(l, m.ID)
			}
			if err := emit(l); err != nil {
				return err
			}
		}
		return nil
	}
	if len(m.ID) == 0 {
		return nil // an unrecorded notification
	}
	for _, e := range t.ex {
		if e.method == m.Method && e.params == p && e.response >= 0 {
			return emit(withID(e.lines[e.response], m.ID))
		}
	}
	b, _ := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": m.ID, "error": map[string]any{"code": -32601, "message": "Method not found"}})
	return emit(b)
}

// withID returns the response with its id replaced, unchanged if equal.
func withID(line []byte, id json.RawMessage) []byte {
	var m map[string]json.RawMessage
	if json.Unmarshal(line, &m) != nil || bytes.Equal(m["id"], id) {
		return line
	}
	m["id"] = id
	b, err := json.Marshal(m)
	if err != nil {
		return line
	}
	return b
}

var errLineTooLong = errors.New("line too long")

func readLine(br *bufio.Reader, max int) ([]byte, error) {
	var line []byte
	for {
		frag, err := br.ReadSlice('\n')
		line = append(line, frag...)
		if len(line) > max {
			return nil, errLineTooLong
		}
		if err == bufio.ErrBufferFull {
			continue
		}
		line = bytes.TrimRight(line, "\r\n")
		return line, err
	}
}
