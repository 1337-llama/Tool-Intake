package sandbox

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/1337-llama/tool-intake/internal/sinkhole"
)

// Sinkhole is a running C2.
type Sinkhole struct {
	ID  string
	eng Engine
}

// StartSinkhole creates and starts C2 and waits for its ready record.
func StartSinkhole(ctx context.Context, eng Engine, image, runID string, readyTimeout time.Duration) (*Sinkhole, error) {
	cfg := Hardened(RoleSinkhole, runID, image, []string{"/usr/local/bin/intake-sinkhole"}, "none")
	id, err := Create(ctx, eng, cfg)
	if err != nil {
		return nil, err
	}
	fail := func(err error) (*Sinkhole, error) {
		eng.Remove(context.WithoutCancel(ctx), id)
		return nil, err
	}
	if err := eng.Start(ctx, id); err != nil {
		return fail(err)
	}
	deadline := time.Now().Add(readyTimeout)
	for {
		o, err := eng.Logs(ctx, id, 64<<10)
		if err != nil {
			return fail(err)
		}
		if line, _, ok := bytes.Cut(o.Stdout, []byte("\n")); ok {
			if bytes.Contains(line, []byte(`"proto":"ready"`)) {
				return &Sinkhole{ID: id, eng: eng}, nil
			}
			return fail(fmt.Errorf("sinkhole setup failed: %.300s", line))
		}
		if st, err := eng.Inspect(ctx, id); err == nil && !st.Running {
			return fail(fmt.Errorf("sinkhole exited with status %d: %.300s", st.ExitCode, o.Stderr))
		}
		if time.Now().After(deadline) {
			return fail(errors.New("sinkhole did not become ready in time"))
		}
		select {
		case <-ctx.Done():
			return fail(ctx.Err())
		case <-time.After(50 * time.Millisecond):
		}
	}
}

// NetworkMode is what C3 and C4 use to join the sinkhole's namespace.
func (s *Sinkhole) NetworkMode() string { return "container:" + s.ID }

// Stop ends the sinkhole, reads its log, and removes it (AC-12).
func (s *Sinkhole) Stop(ctx context.Context) ([]sinkhole.Event, error) {
	defer s.eng.Remove(context.WithoutCancel(ctx), s.ID)
	if err := s.eng.Stop(ctx, s.ID, 2*time.Second); err != nil {
		return nil, err
	}
	o, err := s.eng.Logs(ctx, s.ID, sinkhole.MaxLogBytes)
	if err != nil {
		return nil, err
	}
	if o.Truncated {
		return nil, fmt.Errorf("sinkhole log larger than %d bytes", sinkhole.MaxLogBytes)
	}
	return sinkhole.ParseLog(o.Stdout)
}
