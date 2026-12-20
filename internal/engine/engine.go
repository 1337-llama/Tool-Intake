// Package engine is a minimal Docker Engine API client over the local Unix
// socket (DESIGN.md decision 11, spec 004 AC-1). It covers only the calls
// the orchestrator needs and uses only the standard library.
package engine

import (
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
	"os"
	"strings"
	"time"
)

// APIVersion is the pinned Engine API version (Docker Engine 25 and later).
const APIVersion = "v1.44"

// DefaultSocket is used when DOCKER_HOST is unset.
const DefaultSocket = "/var/run/docker.sock"

// ErrNotFound is returned for a 404 from the engine.
var ErrNotFound = errors.New("not found")

// Client talks to one engine.
type Client struct {
	http *http.Client
	base string
	dial func(ctx context.Context) (net.Conn, error)
}

// New connects to the Unix socket at path.
func New(path string) *Client {
	dial := func(ctx context.Context) (net.Conn, error) {
		var d net.Dialer
		return d.DialContext(ctx, "unix", path)
	}
	tr := &http.Transport{
		DialContext:  func(ctx context.Context, _, _ string) (net.Conn, error) { return dial(ctx) },
		MaxIdleConns: 4,
	}
	return &Client{http: &http.Client{Transport: tr}, base: "http://docker/" + APIVersion, dial: dial}
}

// SocketFromEnv returns the socket path from DOCKER_HOST (unix:// only).
func SocketFromEnv() (string, error) {
	h := os.Getenv("DOCKER_HOST")
	if h == "" {
		return DefaultSocket, nil
	}
	if p, ok := strings.CutPrefix(h, "unix://"); ok && p != "" {
		return p, nil
	}
	return "", fmt.Errorf("DOCKER_HOST %q: only a local unix:// socket is supported", h)
}

// APIError is a non-2xx answer.
type APIError struct {
	Status  int
	Message string
}

func (e *APIError) Error() string { return fmt.Sprintf("docker engine: %d: %s", e.Status, e.Message) }

// Is makes errors.Is(err, ErrNotFound) work.
func (e *APIError) Is(target error) bool {
	return target == ErrNotFound && e.Status == http.StatusNotFound
}

const maxAnswer = 4 << 20

func (c *Client) do(ctx context.Context, method, path string, q url.Values, in, out any) error {
	resp, err := c.raw(ctx, method, path, q, in)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if out == nil {
		io.Copy(io.Discard, io.LimitReader(resp.Body, maxAnswer))
		return nil
	}
	return json.NewDecoder(io.LimitReader(resp.Body, maxAnswer)).Decode(out)
}

func (c *Client) raw(ctx context.Context, method, path string, q url.Values, in any) (*http.Response, error) {
	var body io.Reader
	if in != nil {
		b, err := json.Marshal(in)
		if err != nil {
			return nil, err
		}
		body = bytes.NewReader(b)
	}
	u := c.base + path
	if len(q) > 0 {
		u += "?" + q.Encode()
	}
	req, err := http.NewRequestWithContext(ctx, method, u, body)
	if err != nil {
		return nil, err
	}
	if in != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return nil, fmt.Errorf("docker engine: %w", err)
	}
	if resp.StatusCode/100 != 2 {
		defer resp.Body.Close()
		var m struct{ Message string }
		b, _ := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
		if json.Unmarshal(b, &m) != nil || m.Message == "" {
			m.Message = strings.TrimSpace(string(b))
		}
		return nil, &APIError{Status: resp.StatusCode, Message: m.Message}
	}
	return resp, nil
}

// Version is the subset of GET /version and GET /info the report needs.
type Version struct {
	Version         string `json:"Version"`
	APIVersion      string `json:"ApiVersion"`
	OS              string `json:"Os"`
	OperatingSystem string `json:"-"`
}

// Version returns the engine version and the host operating system name.
func (c *Client) Version(ctx context.Context) (Version, error) {
	var v Version
	if err := c.do(ctx, http.MethodGet, "/version", nil, nil, &v); err != nil {
		return v, err
	}
	var info struct{ OperatingSystem string }
	if err := c.do(ctx, http.MethodGet, "/info", nil, nil, &info); err != nil {
		return v, err
	}
	v.OperatingSystem = info.OperatingSystem
	return v, nil
}

// Config is the container configuration (POST /containers/create).
type Config struct {
	Image           string            `json:"Image"`
	Cmd             []string          `json:"Cmd,omitempty"`
	Entrypoint      []string          `json:"Entrypoint,omitempty"`
	User            string            `json:"User,omitempty"`
	Env             []string          `json:"Env"`
	Labels          map[string]string `json:"Labels"`
	WorkingDir      string            `json:"WorkingDir,omitempty"`
	NetworkDisabled bool              `json:"NetworkDisabled,omitempty"`
	OpenStdin       bool              `json:"OpenStdin,omitempty"`
	StdinOnce       bool              `json:"StdinOnce,omitempty"`
	AttachStdin     bool              `json:"AttachStdin,omitempty"`
	AttachStdout    bool              `json:"AttachStdout,omitempty"`
	AttachStderr    bool              `json:"AttachStderr,omitempty"`
	Tty             bool              `json:"Tty"`
	HostConfig      HostConfig        `json:"HostConfig"`
}

// HostConfig holds the isolation settings.
type HostConfig struct {
	Binds          []string          `json:"Binds,omitempty"`
	NetworkMode    string            `json:"NetworkMode"`
	CapAdd         []string          `json:"CapAdd,omitempty"`
	CapDrop        []string          `json:"CapDrop"`
	SecurityOpt    []string          `json:"SecurityOpt"`
	Privileged     bool              `json:"Privileged"`
	ReadonlyRootfs bool              `json:"ReadonlyRootfs"`
	Tmpfs          map[string]string `json:"Tmpfs,omitempty"`
	Sysctls        map[string]string `json:"Sysctls,omitempty"`
	Memory         int64             `json:"Memory"`
	MemorySwap     int64             `json:"MemorySwap"`
	NanoCPUs       int64             `json:"NanoCpus"`
	PidsLimit      *int64            `json:"PidsLimit"`
	PidMode        string            `json:"PidMode,omitempty"`
	IpcMode        string            `json:"IpcMode,omitempty"`
	UsernsMode     string            `json:"UsernsMode,omitempty"`
	Init           bool              `json:"Init,omitempty"`
}

// Create creates a container and returns its ID.
func (c *Client) Create(ctx context.Context, name string, cfg Config) (string, error) {
	q := url.Values{}
	if name != "" {
		q.Set("name", name)
	}
	var out struct{ Id string }
	if err := c.do(ctx, http.MethodPost, "/containers/create", q, cfg, &out); err != nil {
		return "", err
	}
	if out.Id == "" {
		return "", errors.New("docker engine: create returned no ID")
	}
	return out.Id, nil
}

// Start starts a created container.
func (c *Client) Start(ctx context.Context, id string) error {
	return c.do(ctx, http.MethodPost, "/containers/"+url.PathEscape(id)+"/start", nil, nil, nil)
}

// Wait blocks until the container stops and returns its exit code.
func (c *Client) Wait(ctx context.Context, id string) (int, error) {
	var out struct {
		StatusCode int
		Error      *struct{ Message string }
	}
	if err := c.do(ctx, http.MethodPost, "/containers/"+url.PathEscape(id)+"/wait", nil, nil, &out); err != nil {
		return -1, err
	}
	if out.Error != nil && out.Error.Message != "" {
		return out.StatusCode, errors.New("docker engine: wait: " + out.Error.Message)
	}
	return out.StatusCode, nil
}

// Kill sends SIGKILL.
func (c *Client) Kill(ctx context.Context, id string) error {
	return c.do(ctx, http.MethodPost, "/containers/"+url.PathEscape(id)+"/kill", nil, nil, nil)
}

// Stop sends SIGTERM, then SIGKILL after grace.
func (c *Client) Stop(ctx context.Context, id string, grace time.Duration) error {
	q := url.Values{"t": {fmt.Sprint(int(grace.Seconds()))}}
	err := c.do(ctx, http.MethodPost, "/containers/"+url.PathEscape(id)+"/stop", q, nil, nil)
	var ae *APIError
	if errors.As(err, &ae) && ae.Status == http.StatusNotModified {
		return nil // already stopped
	}
	return err
}

// Remove force-removes a container and its anonymous volumes.
func (c *Client) Remove(ctx context.Context, id string) error {
	q := url.Values{"force": {"1"}, "v": {"1"}}
	err := c.do(ctx, http.MethodDelete, "/containers/"+url.PathEscape(id), q, nil, nil)
	if errors.Is(err, ErrNotFound) {
		return nil
	}
	return err
}

// State is the part of GET /containers/{id}/json the orchestrator reads.
type State struct {
	Running   bool
	OOMKilled bool
	ExitCode  int
	Pid       int
}

// Inspect returns the container's state.
func (c *Client) Inspect(ctx context.Context, id string) (State, error) {
	var out struct{ State State }
	err := c.do(ctx, http.MethodGet, "/containers/"+url.PathEscape(id)+"/json", nil, nil, &out)
	return out.State, err
}

// SizeRw returns the size of the container's writable layer in bytes
// (spec 013). The engine walks the layer to compute it.
func (c *Client) SizeRw(ctx context.Context, id string) (int64, error) {
	var out struct {
		SizeRw *int64
	}
	if err := c.do(ctx, http.MethodGet, "/containers/"+url.PathEscape(id)+"/json", url.Values{"size": {"true"}}, nil, &out); err != nil {
		return 0, err
	}
	if out.SizeRw == nil {
		return 0, errors.New("engine reported no writable-layer size")
	}
	return *out.SizeRw, nil
}

// Output is a container's captured stdout and stderr.
type Output struct {
	Stdout, Stderr []byte
	Truncated      bool // a stream reached its cap
}

// Logs returns stdout and stderr, each capped at max bytes.
func (c *Client) Logs(ctx context.Context, id string, max int) (Output, error) {
	q := url.Values{"stdout": {"1"}, "stderr": {"1"}}
	resp, err := c.raw(ctx, http.MethodGet, "/containers/"+url.PathEscape(id)+"/logs", q, nil)
	if err != nil {
		return Output{}, err
	}
	defer resp.Body.Close()
	return Demux(resp.Body, max)
}

// Demux splits Docker's multiplexed stream (8-byte frame headers) into
// stdout and stderr, each capped at max bytes. Reading stops once both
// streams are full or the stream ends.
func Demux(r io.Reader, max int) (Output, error) {
	var o Output
	var hdr [8]byte
	for {
		if _, err := io.ReadFull(r, hdr[:]); err != nil {
			if errors.Is(err, io.EOF) {
				return o, nil
			}
			return o, fmt.Errorf("docker engine: log stream: %w", err)
		}
		size := int64(binary.BigEndian.Uint32(hdr[4:]))
		var dst *[]byte
		switch hdr[0] {
		case 1:
			dst = &o.Stdout
		case 2:
			dst = &o.Stderr
		default:
			if _, err := io.CopyN(io.Discard, r, size); err != nil {
				return o, err
			}
			continue
		}
		room := int64(max - len(*dst))
		take := min(room, size)
		if take > 0 {
			buf := make([]byte, take)
			if _, err := io.ReadFull(r, buf); err != nil {
				return o, fmt.Errorf("docker engine: log stream: %w", err)
			}
			*dst = append(*dst, buf...)
		}
		if size > take {
			o.Truncated = true
			if _, err := io.CopyN(io.Discard, r, size-take); err != nil {
				return o, err
			}
			if len(o.Stdout) >= max && len(o.Stderr) >= max {
				return o, nil
			}
		}
	}
}

// Summary is one entry of a container or image list.
type Summary struct {
	ID     string            `json:"Id"`
	Labels map[string]string `json:"Labels"`
}

func labelFilter(label string) url.Values {
	f, _ := json.Marshal(map[string][]string{"label": {label}})
	return url.Values{"all": {"1"}, "filters": {string(f)}}
}

// Containers lists containers (running or not) that carry label (key or key=value).
func (c *Client) Containers(ctx context.Context, label string) ([]Summary, error) {
	var out []Summary
	err := c.do(ctx, http.MethodGet, "/containers/json", labelFilter(label), nil, &out)
	return out, err
}

// Images lists images that carry label.
func (c *Client) Images(ctx context.Context, label string) ([]Summary, error) {
	var out []Summary
	err := c.do(ctx, http.MethodGet, "/images/json", labelFilter(label), nil, &out)
	return out, err
}

// RemoveImage force-removes an image.
func (c *Client) RemoveImage(ctx context.Context, id string) error {
	err := c.do(ctx, http.MethodDelete, "/images/"+url.PathEscape(id), url.Values{"force": {"1"}}, nil, nil)
	if errors.Is(err, ErrNotFound) {
		return nil
	}
	return err
}

// NetworkCreate creates a bridge network. An internal network has no route
// off the host; containers on it reach only each other and the gateway.
func (c *Client) NetworkCreate(ctx context.Context, name string, internal bool, labels map[string]string) (string, error) {
	in := map[string]any{"Name": name, "Driver": "bridge", "Internal": internal, "Labels": labels, "CheckDuplicate": true}
	var out struct{ Id string }
	if err := c.do(ctx, http.MethodPost, "/networks/create", nil, in, &out); err != nil {
		return "", err
	}
	return out.Id, nil
}

// NetworkGateway returns the IPv4 gateway of a network: the host's address
// on that bridge.
func (c *Client) NetworkGateway(ctx context.Context, id string) (string, error) {
	var out struct {
		IPAM struct{ Config []struct{ Gateway string } }
	}
	if err := c.do(ctx, http.MethodGet, "/networks/"+url.PathEscape(id), nil, nil, &out); err != nil {
		return "", err
	}
	for _, cfg := range out.IPAM.Config {
		if cfg.Gateway != "" && !strings.Contains(cfg.Gateway, ":") {
			return cfg.Gateway, nil
		}
	}
	return "", errors.New("docker engine: network has no IPv4 gateway")
}

// Networks lists networks that carry label.
func (c *Client) Networks(ctx context.Context, label string) ([]Summary, error) {
	f, _ := json.Marshal(map[string][]string{"label": {label}})
	var out []Summary
	err := c.do(ctx, http.MethodGet, "/networks", url.Values{"filters": {string(f)}}, nil, &out)
	return out, err
}

// NetworkRemove removes a network.
func (c *Client) NetworkRemove(ctx context.Context, id string) error {
	err := c.do(ctx, http.MethodDelete, "/networks/"+url.PathEscape(id), nil, nil, nil)
	if errors.Is(err, ErrNotFound) {
		return nil
	}
	return err
}

// CopyFrom writes a tar of path inside the container to w, refusing more
// than max bytes. The tar is never extracted on the host.
func (c *Client) CopyFrom(ctx context.Context, id, path string, w io.Writer, max int64) (int64, error) {
	resp, err := c.raw(ctx, http.MethodGet, "/containers/"+url.PathEscape(id)+"/archive", url.Values{"path": {path}}, nil)
	if err != nil {
		return 0, err
	}
	defer resp.Body.Close()
	n, err := io.Copy(w, io.LimitReader(resp.Body, max+1))
	if err != nil {
		return n, err
	}
	if n > max {
		return n, fmt.Errorf("docker engine: archive of %s larger than %d bytes", path, max)
	}
	return n, nil
}

// CopyTo extracts the tar stream r into dir inside the container. The
// engine extracts it inside the container's root filesystem.
func (c *Client) CopyTo(ctx context.Context, id, dir string, r io.Reader) error {
	u := c.base + "/containers/" + url.PathEscape(id) + "/archive?" + url.Values{"path": {dir}}.Encode()
	req, err := http.NewRequestWithContext(ctx, http.MethodPut, u, r)
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/x-tar")
	resp, err := c.http.Do(req)
	if err != nil {
		return fmt.Errorf("docker engine: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode/100 != 2 {
		b, _ := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
		return &APIError{Status: resp.StatusCode, Message: strings.TrimSpace(string(b))}
	}
	return nil
}

// Change is one entry of GET /containers/{id}/changes.
type Change struct {
	Path string `json:"Path"`
	Kind int    `json:"Kind"` // 0 modified, 1 added, 2 deleted
}

// Changes returns the container's filesystem changes against its image.
func (c *Client) Changes(ctx context.Context, id string) ([]Change, error) {
	var out []Change
	err := c.do(ctx, http.MethodGet, "/containers/"+url.PathEscape(id)+"/changes", nil, nil, &out)
	return out, err
}

// Commit turns a stopped container into an image carrying labels.
func (c *Client) Commit(ctx context.Context, id string, labels map[string]string) (string, error) {
	q := url.Values{"container": {id}, "pause": {"false"}}
	var out struct{ Id string }
	if err := c.do(ctx, http.MethodPost, "/commit", q, map[string]any{"Labels": labels}, &out); err != nil {
		return "", err
	}
	return out.Id, nil
}

// ImageExists reports whether ref is present locally.
func (c *Client) ImageExists(ctx context.Context, ref string) (bool, error) {
	err := c.do(ctx, http.MethodGet, "/images/"+ref+"/json", nil, nil, nil)
	if errors.Is(err, ErrNotFound) {
		return false, nil
	}
	return err == nil, err
}

// pullBackoff is the wait before each retry of a rate-limited pull. A var so
// tests can shorten it.
var pullBackoff = []time.Duration{5 * time.Second, 15 * time.Second, 45 * time.Second}

// rateLimited reports whether a pull error is a registry rate limit, such as
// Docker Hub's unauthenticated limit on shared CI runners.
func rateLimited(err error) bool {
	m := strings.ToLower(err.Error())
	return strings.Contains(m, "toomanyrequests") || strings.Contains(m, "rate limit")
}

// Pull pulls ref (name:tag or name@digest) and waits for it to finish. It
// retries rate-limit errors with backoff and fails fast on anything else.
func (c *Client) Pull(ctx context.Context, ref string) error {
	err := c.pullOnce(ctx, ref)
	for _, d := range pullBackoff {
		if err == nil || !rateLimited(err) {
			return err
		}
		select {
		case <-ctx.Done():
			return err
		case <-time.After(d):
		}
		err = c.pullOnce(ctx, ref)
	}
	return err
}

// pullOnce is one pull attempt. The engine streams JSON progress; an error
// message in it fails the pull.
func (c *Client) pullOnce(ctx context.Context, ref string) error {
	name, tag := ref, ""
	if i := strings.LastIndex(ref, "@"); i >= 0 {
		name, tag = ref[:i], ref[i+1:]
	} else if i := strings.LastIndex(ref, ":"); i > strings.LastIndex(ref, "/") {
		name, tag = ref[:i], ref[i+1:]
	}
	q := url.Values{"fromImage": {name}}
	if tag != "" {
		q.Set("tag", tag)
	}
	resp, err := c.raw(ctx, http.MethodPost, "/images/create", q, nil)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	dec := json.NewDecoder(io.LimitReader(resp.Body, 64<<20))
	for {
		var m struct {
			Error       string `json:"error"`
			ErrorDetail struct {
				Message string `json:"message"`
			} `json:"errorDetail"`
		}
		if err := dec.Decode(&m); err == io.EOF {
			return nil
		} else if err != nil {
			return fmt.Errorf("docker engine: pull %s: %w", ref, err)
		}
		if m.Error != "" {
			return fmt.Errorf("docker engine: pull %s: %s", ref, m.Error)
		}
	}
}

// ImageID returns the local image ID (sha256:…) of ref, for the report.
func (c *Client) ImageID(ctx context.Context, ref string) (string, error) {
	var out struct {
		ID string `json:"Id"`
	}
	err := c.do(ctx, http.MethodGet, "/images/"+ref+"/json", nil, nil, &out)
	return out.ID, err
}
