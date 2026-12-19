package engine

import (
	"bufio"
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
)

// hijack sends a request that the engine upgrades to a raw stream
// (attach, exec start) and returns the connection and its buffered reader.
func (c *Client) hijack(ctx context.Context, path string, q url.Values, body any) (net.Conn, *bufio.Reader, error) {
	conn, err := c.dial(ctx)
	if err != nil {
		return nil, nil, fmt.Errorf("docker engine: %w", err)
	}
	var b []byte
	if body != nil {
		if b, err = json.Marshal(body); err != nil {
			conn.Close()
			return nil, nil, err
		}
	}
	u := "/" + APIVersion + path
	if len(q) > 0 {
		u += "?" + q.Encode()
	}
	req, _ := http.NewRequest(http.MethodPost, "http://docker"+u, bytes.NewReader(b))
	req.Header.Set("Connection", "Upgrade")
	req.Header.Set("Upgrade", "tcp")
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if err := req.Write(conn); err != nil {
		conn.Close()
		return nil, nil, err
	}
	br := bufio.NewReader(conn)
	resp, err := http.ReadResponse(br, req)
	if err != nil {
		conn.Close()
		return nil, nil, fmt.Errorf("docker engine: %w", err)
	}
	if resp.StatusCode != http.StatusSwitchingProtocols && resp.StatusCode != http.StatusOK {
		msg, _ := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
		conn.Close()
		return nil, nil, &APIError{Status: resp.StatusCode, Message: strings.TrimSpace(string(msg))}
	}
	return conn, br, nil
}

// Attached is a container's stdin, stdout, and stderr, attached before start.
type Attached struct {
	conn   net.Conn
	Stdout io.Reader // demultiplexed; reading it drives the stream
	stderr *capBuf
	done   chan struct{}
}

// Attach attaches to a created container (OpenStdin, StdinOnce, no TTY).
// Stderr is kept up to maxErr bytes.
func (c *Client) Attach(ctx context.Context, id string, maxErr int) (*Attached, error) {
	q := url.Values{"stream": {"1"}, "stdin": {"1"}, "stdout": {"1"}, "stderr": {"1"}}
	conn, br, err := c.hijack(ctx, "/containers/"+url.PathEscape(id)+"/attach", q, nil)
	if err != nil {
		return nil, err
	}
	pr, pw := io.Pipe()
	a := &Attached{conn: conn, Stdout: pr, stderr: &capBuf{max: maxErr}, done: make(chan struct{})}
	go func() {
		defer close(a.done)
		pw.CloseWithError(demuxTo(br, pw, a.stderr))
	}()
	return a, nil
}

// Write sends bytes to the container's stdin.
func (a *Attached) Write(p []byte) (int, error) { return a.conn.Write(p) }

// CloseStdin closes the container's stdin; the process sees EOF.
func (a *Attached) CloseStdin() error {
	if cw, ok := a.conn.(interface{ CloseWrite() error }); ok {
		return cw.CloseWrite()
	}
	return errors.New("docker engine: connection can't half-close")
}

// Close ends the attachment.
func (a *Attached) Close() error { return a.conn.Close() }

// Stderr returns what the container wrote to stderr (capped) once the
// stream has ended, and whether it was truncated.
func (a *Attached) Stderr() ([]byte, bool) {
	<-a.done
	return a.stderr.bytes(), a.stderr.truncated
}

type capBuf struct {
	mu        sync.Mutex
	b         []byte
	max       int
	truncated bool
}

func (c *capBuf) Write(p []byte) (int, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	room := c.max - len(c.b)
	if room < len(p) {
		c.truncated = true
		p = p[:max(room, 0)]
	}
	c.b = append(c.b, p...)
	return len(p), nil
}

func (c *capBuf) bytes() []byte {
	c.mu.Lock()
	defer c.mu.Unlock()
	return append([]byte(nil), c.b...)
}

// demuxTo copies stdout frames to w (a write error stops the stream) and
// stderr frames to errw.
func demuxTo(r io.Reader, w, errw io.Writer) error {
	var hdr [8]byte
	for {
		if _, err := io.ReadFull(r, hdr[:]); err != nil {
			if errors.Is(err, io.EOF) || errors.Is(err, net.ErrClosed) {
				return nil
			}
			return err
		}
		size := int64(binary.BigEndian.Uint32(hdr[4:]))
		var dst io.Writer = io.Discard
		switch hdr[0] {
		case 1:
			dst = w
		case 2:
			dst = errw
		}
		if _, err := io.CopyN(dst, r, size); err != nil {
			return err
		}
	}
}

// Exec runs cmd in a running container as user and returns its output,
// each stream capped at max bytes, and its exit code.
func (c *Client) Exec(ctx context.Context, id, user string, cmd []string, max int) (Output, int, error) {
	var created struct{ Id string }
	in := map[string]any{"AttachStdout": true, "AttachStderr": true, "Cmd": cmd, "User": user, "Env": []string{}}
	if err := c.do(ctx, http.MethodPost, "/containers/"+url.PathEscape(id)+"/exec", nil, in, &created); err != nil {
		return Output{}, -1, err
	}
	conn, br, err := c.hijack(ctx, "/exec/"+url.PathEscape(created.Id)+"/start", nil, map[string]any{"Detach": false, "Tty": false})
	if err != nil {
		return Output{}, -1, err
	}
	stop := context.AfterFunc(ctx, func() { conn.Close() })
	o, err := Demux(br, max)
	stop()
	conn.Close()
	if err != nil {
		return o, -1, err
	}
	var st struct {
		Running  bool
		ExitCode int
	}
	if err := c.do(ctx, http.MethodGet, "/exec/"+url.PathEscape(created.Id)+"/json", nil, nil, &st); err != nil {
		return o, -1, err
	}
	if st.Running {
		return o, -1, errors.New("docker engine: exec still running after its output ended")
	}
	return o, st.ExitCode, nil
}
