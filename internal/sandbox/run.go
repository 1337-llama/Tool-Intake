package sandbox

import (
	"context"
	"errors"
	"fmt"
	"io"
	"time"

	"github.com/1337-llama/tool-intake/internal/engine"
)

// Engine is the part of the Engine API client the orchestrator uses.
type Engine interface {
	Create(ctx context.Context, name string, cfg engine.Config) (string, error)
	Start(ctx context.Context, id string) error
	Wait(ctx context.Context, id string) (int, error)
	Kill(ctx context.Context, id string) error
	Stop(ctx context.Context, id string, grace time.Duration) error
	Remove(ctx context.Context, id string) error
	Inspect(ctx context.Context, id string) (engine.State, error)
	Logs(ctx context.Context, id string, max int) (engine.Output, error)
	Containers(ctx context.Context, label string) ([]engine.Summary, error)
	Images(ctx context.Context, label string) ([]engine.Summary, error)
	RemoveImage(ctx context.Context, id string) error
	NetworkCreate(ctx context.Context, name string, internal bool, labels map[string]string) (string, error)
	NetworkGateway(ctx context.Context, id string) (string, error)
	Networks(ctx context.Context, label string) ([]engine.Summary, error)
	NetworkRemove(ctx context.Context, id string) error
	CopyFrom(ctx context.Context, id, path string, w io.Writer, max int64) (int64, error)
	CopyTo(ctx context.Context, id, dir string, r io.Reader) error
	Changes(ctx context.Context, id string) ([]engine.Change, error)
	Commit(ctx context.Context, id string, labels map[string]string) (string, error)
	ImageExists(ctx context.Context, ref string) (bool, error)
	Pull(ctx context.Context, ref string) error
}

// Result is the outcome of one container run.
type Result struct {
	ID        string
	ExitCode  int
	TimedOut  bool
	OOMKilled bool
	Output    engine.Output
	Duration  time.Duration
}

// Name is the container name for a role in a run.
func Name(runID string, role Role) string { return "intake-" + runID + "-" + string(role) }

// Create validates cfg, pulls its image if it isn't present, and creates
// the container (AC-4). Creating through the API never pulls on its own.
func Create(ctx context.Context, eng Engine, cfg engine.Config) (string, error) {
	if err := Validate(cfg); err != nil {
		return "", err
	}
	ok, err := eng.ImageExists(ctx, cfg.Image)
	if err != nil {
		return "", err
	}
	if !ok {
		if err := eng.Pull(ctx, cfg.Image); err != nil {
			return "", err
		}
	}
	return eng.Create(ctx, Name(cfg.Labels[LabelRun], Role(cfg.Labels[LabelRole])), cfg)
}

// Run creates, starts, and waits for a container, killing it at the
// timeout (AC-5). Output is capped at maxOut bytes per stream. The
// container is removed afterwards unless keep is set.
func Run(ctx context.Context, eng Engine, cfg engine.Config, timeout time.Duration, maxOut int, keep bool) (Result, error) {
	id, err := Create(ctx, eng, cfg)
	if err != nil {
		return Result{}, err
	}
	if !keep {
		defer eng.Remove(context.WithoutCancel(ctx), id)
	}
	return Start(ctx, eng, id, timeout, maxOut)
}

// Start starts a created container and waits for it as Run does.
func Start(ctx context.Context, eng Engine, id string, timeout time.Duration, maxOut int) (Result, error) {
	return StartHook(ctx, eng, id, timeout, maxOut, nil)
}

// StartHook is Start with a function called right after the container
// starts (process polling begins there).
func StartHook(ctx context.Context, eng Engine, id string, timeout time.Duration, maxOut int, onStart func()) (Result, error) {
	r := Result{ID: id}
	start := time.Now()
	if err := eng.Start(ctx, id); err != nil {
		return r, err
	}
	if onStart != nil {
		onStart()
	}
	wctx, cancel := context.WithTimeout(ctx, timeout)
	code, werr := eng.Wait(wctx, id)
	cancel()
	r.Duration = time.Since(start)
	bg := context.WithoutCancel(ctx)
	var err error
	if werr != nil {
		if !errors.Is(wctx.Err(), context.DeadlineExceeded) {
			return r, werr
		}
		r.TimedOut = true
		eng.Kill(bg, id)
		if code, err = eng.Wait(bg, id); err != nil {
			return r, fmt.Errorf("container did not stop after kill: %w", err)
		}
	}
	r.ExitCode = code
	if st, err := eng.Inspect(bg, id); err == nil {
		r.OOMKilled = st.OOMKilled
	}
	if r.Output, err = eng.Logs(bg, id, maxOut); err != nil {
		return r, err
	}
	return r, nil
}

// Cleanup removes every container and image labeled with runID (AC-7).
func Cleanup(ctx context.Context, eng Engine, runID string) (int, error) {
	return removeLabeled(ctx, eng, LabelRun+"="+runID)
}

// GC removes the containers and images of every run (intake gc).
func GC(ctx context.Context, eng Engine) (int, error) {
	return removeLabeled(ctx, eng, LabelRun)
}

func removeLabeled(ctx context.Context, eng Engine, label string) (int, error) {
	n := 0
	var errs []error
	cs, err := eng.Containers(ctx, label)
	if err != nil {
		return 0, err
	}
	for _, c := range cs {
		if err := eng.Remove(ctx, c.ID); err != nil {
			errs = append(errs, err)
			continue
		}
		n++
	}
	is, err := eng.Images(ctx, label)
	if err != nil {
		return n, errors.Join(append(errs, err)...)
	}
	for _, i := range is {
		if err := eng.RemoveImage(ctx, i.ID); err != nil {
			errs = append(errs, err)
			continue
		}
		n++
	}
	ns, err := eng.Networks(ctx, label)
	if err != nil {
		return n, errors.Join(append(errs, err)...)
	}
	for _, nw := range ns {
		if err := eng.NetworkRemove(ctx, nw.ID); err != nil {
			errs = append(errs, err)
			continue
		}
		n++
	}
	return n, errors.Join(errs...)
}
