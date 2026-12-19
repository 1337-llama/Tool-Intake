// Package mcpclient is Intake's scripted MCP client (DESIGN.md §5.9, spec
// 006). It speaks newline-delimited JSON-RPC to the subject (through
// Bulwark) over the run container's stdio, runs a fixed session, and keeps
// a transcript of every line in both directions. Everything the server
// sends is untrusted.
package mcpclient

import (
	"bufio"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strconv"
	"sync"
	"time"

	"github.com/1337-llama/tool-intake/internal/report"
	"github.com/1337-llama/tool-intake/internal/version"
)

// Protocol revisions the client speaks.
const (
	Modern = "2026-07-28" // server/discover
	Legacy = "2025-11-25" // initialize
)

// Limits (§5.9).
const (
	MaxTranscript = 16 << 20 // bytes, both directions together
	MaxPages      = 100      // pages per listing
)

// Record is one transcript line.
type Record struct {
	Seq  int    `json:"seq"`
	Dir  string `json:"dir"` // c2s | s2c
	TS   string `json:"ts"`
	Data string `json:"b64"` // the raw line, base64, without its newline
}

// Bytes decodes the raw line.
func (r Record) Bytes() ([]byte, error) { return base64.StdEncoding.DecodeString(r.Data) }

// Call is one sample call from the per-subject script.
type Call struct {
	Tool      string         `json:"tool"`
	Arguments map[string]any `json:"arguments"`
}

// CallResult is what a sample call returned.
type CallResult struct {
	Tool   string `json:"tool"`
	OK     bool   `json:"ok"`
	Detail string `json:"detail,omitempty"`
}

// Result is the session outcome.
type Result struct {
	Revision   string
	Tools      int
	Prompts    int
	Templates  int
	Calls      []CallResult
	Findings   []report.Finding
	Transcript []Record
}

// Options tune timeouts.
type Options struct {
	DiscoverTimeout time.Duration // fall back to initialize after this
	RequestTimeout  time.Duration
}

// DefaultOptions are the v0.1 values.
var DefaultOptions = Options{DiscoverTimeout: 5 * time.Second, RequestTimeout: 10 * time.Second}

type message struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id,omitempty"`
	Method  string          `json:"method,omitempty"`
	Params  json.RawMessage `json:"params,omitempty"`
	Result  json.RawMessage `json:"result,omitempty"`
	Error   *rpcError       `json:"error,omitempty"`
}

type rpcError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

func (e *rpcError) Error() string { return fmt.Sprintf("JSON-RPC error %d: %s", e.Code, e.Message) }

// ErrSessionEnded means the server closed its output, broke the protocol,
// or exceeded a cap; the reason is in the findings.
var ErrSessionEnded = errors.New("MCP session ended")

type client struct {
	w       io.Writer
	opts    Options
	mu      sync.Mutex
	nextID  int
	pending map[string]chan message
	rec     []Record
	size    int
	ended   chan struct{}
	endOnce sync.Once
	finding *report.Finding
	wmu     sync.Mutex
}

func (c *client) record(dir string, line []byte) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.size += len(line)
	if c.size > MaxTranscript {
		return false
	}
	c.rec = append(c.rec, Record{Seq: len(c.rec), Dir: dir, TS: time.Now().UTC().Format(time.RFC3339Nano), Data: base64.StdEncoding.EncodeToString(line)})
	return true
}

func (c *client) end(f *report.Finding) {
	c.endOnce.Do(func() {
		c.mu.Lock()
		c.finding = f
		c.mu.Unlock()
		close(c.ended)
	})
}

func (c *client) send(m message) error {
	m.JSONRPC = "2.0"
	b, err := json.Marshal(m)
	if err != nil {
		return err
	}
	if !c.record("c2s", b) {
		c.end(&report.Finding{Check: "run.transcript_limit", Phase: "run", Severity: report.SeverityMedium, Detail: fmt.Sprintf("transcript exceeded %d bytes; session ended", MaxTranscript)})
		return ErrSessionEnded
	}
	c.wmu.Lock()
	defer c.wmu.Unlock()
	_, err = c.w.Write(append(b, '\n'))
	return err
}

// readLoop reads server lines until EOF or a protocol violation.
func (c *client) readLoop(r io.Reader) {
	br := bufio.NewReaderSize(r, 64<<10)
	// After the session ends, keep draining so the server (and the
	// container stream behind it) never blocks on a full pipe.
	defer func() { go io.Copy(io.Discard, br) }()
	for {
		line, err := readLine(br, MaxTranscript)
		if len(line) > 0 {
			if !c.record("s2c", line) {
				c.end(&report.Finding{Check: "run.transcript_limit", Phase: "run", Severity: report.SeverityMedium, Detail: fmt.Sprintf("transcript exceeded %d bytes; session ended", MaxTranscript)})
				return
			}
			var m message
			if json.Unmarshal(line, &m) != nil || m.JSONRPC != "2.0" {
				c.end(&report.Finding{Check: "run.protocol", Phase: "run", Severity: report.SeverityMedium, Detail: "server wrote a line that is not JSON-RPC 2.0 to stdout; session ended", Evidence: snippet(line)})
				return
			}
			c.dispatch(m)
		}
		if err != nil {
			if errors.Is(err, errLineTooLong) {
				c.end(&report.Finding{Check: "run.transcript_limit", Phase: "run", Severity: report.SeverityMedium, Detail: "server sent a line over the transcript cap; session ended"})
				return
			}
			c.end(nil)
			return
		}
	}
}

func (c *client) dispatch(m message) {
	switch {
	case len(m.ID) > 0 && m.Method == "" && (m.Result != nil || m.Error != nil):
		c.mu.Lock()
		ch := c.pending[string(m.ID)]
		delete(c.pending, string(m.ID))
		c.mu.Unlock()
		if ch != nil {
			ch <- m
		}
	case len(m.ID) > 0 && m.Method != "":
		// A server-to-client request (sampling, elicitation, roots): the
		// scripted client offers none of these capabilities.
		// Sent from another goroutine so the read loop never blocks on a
		// server that is itself blocked writing.
		go c.send(message{ID: m.ID, Error: &rpcError{Code: -32601, Message: "Method not found"}})
	}
	// Notifications are recorded and otherwise ignored.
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
		if n := len(line); n > 0 && line[n-1] == '\n' {
			line = line[:n-1]
			if n := len(line); n > 0 && line[n-1] == '\r' {
				line = line[:n-1]
			}
		}
		return line, err
	}
}

func snippet(b []byte) string {
	if len(b) > 200 {
		b = b[:200]
	}
	return string(b)
}

func (c *client) call(ctx context.Context, method string, params any, timeout time.Duration) (json.RawMessage, error) {
	c.mu.Lock()
	c.nextID++
	id := json.RawMessage(strconv.Itoa(c.nextID))
	ch := make(chan message, 1)
	c.pending[string(id)] = ch
	c.mu.Unlock()
	var p json.RawMessage
	if params != nil {
		b, err := json.Marshal(params)
		if err != nil {
			return nil, err
		}
		p = b
	}
	if err := c.send(message{ID: id, Method: method, Params: p}); err != nil {
		return nil, err
	}
	t := time.NewTimer(timeout)
	defer t.Stop()
	select {
	case m := <-ch:
		if m.Error != nil {
			return nil, m.Error
		}
		return m.Result, nil
	case <-t.C:
		c.mu.Lock()
		delete(c.pending, string(id))
		c.mu.Unlock()
		return nil, fmt.Errorf("%s: no answer within %s", method, timeout)
	case <-c.ended:
		return nil, ErrSessionEnded
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

// Run drives one session: discovery, the three listings, then the
// script's sample calls. It returns when the session is done; the caller
// then closes the server's stdin.
func Run(ctx context.Context, stdout io.Reader, stdin io.Writer, calls []Call, opts Options) *Result {
	c := &client{w: stdin, opts: opts, pending: map[string]chan message{}, ended: make(chan struct{})}
	go c.readLoop(stdout)
	res := &Result{Calls: []CallResult{}}
	defer func() {
		c.mu.Lock()
		res.Transcript = append([]Record(nil), c.rec...)
		f := c.finding
		c.mu.Unlock()
		if f != nil {
			res.Findings = append(res.Findings, *f)
		}
	}()
	fail := func(detail string) {
		res.Findings = append(res.Findings, report.Finding{Check: "run.session_failed", Phase: "run", Severity: report.SeverityMedium, Detail: detail})
	}

	meta := map[string]any{"io.modelcontextprotocol/protocolVersion": Modern, "io.modelcontextprotocol/clientCapabilities": map[string]any{}}
	withMeta := func(p map[string]any) map[string]any {
		if res.Revision != Modern {
			return p
		}
		q := map[string]any{"_meta": meta}
		for k, v := range p {
			q[k] = v
		}
		return q
	}
	if _, err := c.call(ctx, "server/discover", map[string]any{"_meta": meta}, opts.DiscoverTimeout); err == nil {
		res.Revision = Modern
	} else if errors.Is(err, ErrSessionEnded) {
		fail("server ended the session during discovery")
		return res
	} else {
		r, err := c.call(ctx, "initialize", map[string]any{
			"protocolVersion": Legacy,
			"capabilities":    map[string]any{},
			"clientInfo":      map[string]any{"name": "tool-intake", "version": version.Intake},
		}, opts.RequestTimeout)
		if err != nil {
			fail("neither server/discover nor initialize succeeded: " + err.Error())
			return res
		}
		var ir struct {
			ProtocolVersion string `json:"protocolVersion"`
		}
		json.Unmarshal(r, &ir)
		res.Revision = ir.ProtocolVersion
		if res.Revision == "" {
			res.Revision = Legacy
		}
		if err := c.send(message{Method: "notifications/initialized"}); err != nil {
			return res
		}
	}

	for _, l := range []struct {
		method, array string
		count         *int
	}{
		{"tools/list", "tools", &res.Tools},
		{"prompts/list", "prompts", &res.Prompts},
		{"resources/templates/list", "resourceTemplates", &res.Templates},
	} {
		cursor := ""
		for page := 0; page < MaxPages; page++ {
			p := map[string]any{}
			if cursor != "" {
				p["cursor"] = cursor
			}
			r, err := c.call(ctx, l.method, withMeta(p), opts.RequestTimeout)
			if errors.Is(err, ErrSessionEnded) {
				return res
			}
			var re *rpcError
			if errors.As(err, &re) {
				break // not offered by this server
			}
			if err != nil {
				fail(err.Error())
				break
			}
			var lr map[string]json.RawMessage
			if json.Unmarshal(r, &lr) != nil {
				fail(l.method + ": result is not an object")
				break
			}
			var items []json.RawMessage
			json.Unmarshal(lr[l.array], &items)
			*l.count += len(items)
			cursor = ""
			json.Unmarshal(lr["nextCursor"], &cursor)
			if cursor == "" {
				break
			}
		}
	}

	for _, call := range calls {
		args := call.Arguments
		if args == nil {
			args = map[string]any{}
		}
		r, err := c.call(ctx, "tools/call", withMeta(map[string]any{"name": call.Tool, "arguments": args}), opts.RequestTimeout)
		if errors.Is(err, ErrSessionEnded) {
			res.Calls = append(res.Calls, CallResult{Tool: call.Tool, Detail: "session ended"})
			return res
		}
		cr := CallResult{Tool: call.Tool, OK: err == nil}
		if err != nil {
			cr.Detail = err.Error()
		} else {
			var tr struct {
				IsError bool `json:"isError"`
			}
			json.Unmarshal(r, &tr)
			if tr.IsError {
				cr.OK, cr.Detail = false, "tool returned isError"
			}
		}
		res.Calls = append(res.Calls, cr)
	}
	return res
}
