package adapter

import (
	"context"
	"fmt"
	"os"
	"strconv"
	"sync"
	"time"

	"github.com/Fei-Craft/Agent-Bridge/go-v2/internal/acp"
	"github.com/Fei-Craft/Agent-Bridge/go-v2/internal/config"
	"github.com/Fei-Craft/Agent-Bridge/go-v2/internal/model"
	"github.com/Fei-Craft/Agent-Bridge/go-v2/internal/transcript"
	"github.com/Fei-Craft/Agent-Bridge/go-v2/internal/workertoken"
)

// Adapter is the unified worker adapter interface implemented by ACP, Agy, CLI, Cloud, and Fake.
type Adapter interface {
	Resident() bool
	CanRevive() bool
	SetWorkerTokens(wt *workertoken.Store)
	EnsureSession(ctx context.Context, session *model.Session) error
	RunTurn(ctx context.Context, session *model.Session, task *model.Task) (model.TurnResult, error)
	Cancel(ctx context.Context, session *model.Session) error
	Shutdown(ctx context.Context, session *model.Session) error
}

// SessionEnder is optionally implemented by adapters needing explicit remote archival (CloudAdapter).
type SessionEnder interface {
	EndSession(ctx context.Context, session *model.Session) error
}

// ProgressHook is optionally implemented by CloudAdapter to persist remote status changes mid-turn.
type ProgressHook interface {
	SetOnProgress(fn func())
}

// StateSyncHook is optionally implemented by adapters (ACP, Cloud) to push live
// session/task updates (PID, NativeSessionID, Model, Effort, Remote) back to
// Registry under Registry's mutex during an in-flight turn.
type StateSyncHook interface {
	SetOnStateSync(fn func(session *model.Session, task *model.Task))
}

// IsACP reports whether an adapter manages a resident ACP process that issues its own abw_ token at spawn.
func IsACP(a Adapter) bool {
	_, ok := a.(*acp.Adapter)
	return ok
}

// IsCloud reports whether an adapter is a CloudAdapter.
func IsCloud(a Adapter) bool {
	_, ok := a.(*CloudAdapter)
	return ok
}

// Build instantiates the appropriate adapter for cfg.
func Build(cfg *config.AgentConfig, home string, envCfg config.EnvConfig) (Adapter, error) {
	switch cfg.Protocol {
	case "acp":
		return acp.NewAdapter(cfg, home, envCfg), nil
	case "agy":
		return NewAgyAdapter(cfg, home, envCfg), nil
	case "cli":
		return NewCliAdapter(cfg, home, envCfg), nil
	case "cloud":
		return NewCloudAdapter(cfg, home, envCfg), nil
	case "fake":
		return NewFakeAdapter(cfg, home), nil
	default:
		return nil, fmt.Errorf("unsupported protocol %q for agent %s", cfg.Protocol, cfg.Name)
	}
}

// FakeAdapter is an in-process deterministic adapter enabled only via AGENT_BRIDGE_ENABLE_FAKE=1 or tests.
type FakeAdapter struct {
	agent *config.AgentConfig
	home  string

	mu     sync.Mutex
	alive  map[string]bool
	cancel map[string]chan struct{}
}

func NewFakeAdapter(agent *config.AgentConfig, home string) *FakeAdapter {
	return &FakeAdapter{
		agent:  agent,
		home:   home,
		alive:  map[string]bool{},
		cancel: map[string]chan struct{}{},
	}
}

func (f *FakeAdapter) Resident() bool                       { return true }
func (f *FakeAdapter) CanRevive() bool                      { return f.agent.Revivable }
func (f *FakeAdapter) SetWorkerTokens(_ *workertoken.Store) {}

func (f *FakeAdapter) EnsureSession(_ context.Context, session *model.Session) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.alive[session.SessionID] = true
	if session.NativeSessionID == nil || *session.NativeSessionID == "" {
		nid := "fake-" + session.SessionID
		session.NativeSessionID = &nid
	}
	if _, ok := f.cancel[session.SessionID]; !ok {
		f.cancel[session.SessionID] = make(chan struct{})
	}
	return nil
}

func (f *FakeAdapter) RunTurn(ctx context.Context, session *model.Session, task *model.Task) (model.TurnResult, error) {
	if err := f.EnsureSession(ctx, session); err != nil {
		return model.TurnResult{}, err
	}
	transcript.AppendEvent(session.SessionID, "prompt_sent", map[string]any{"text": task.Message}, f.home)
	f.mu.Lock()
	ch := make(chan struct{})
	f.cancel[session.SessionID] = ch
	f.mu.Unlock()

	delay := 50 * time.Millisecond
	if raw := os.Getenv("AGENT_BRIDGE_FAKE_DELAY"); raw != "" {
		if sec, err := strconv.ParseFloat(raw, 64); err == nil && sec >= 0 {
			delay = time.Duration(sec * float64(time.Second))
		}
	}
	timer := time.NewTimer(delay)
	defer timer.Stop()
	select {
	case <-ch:
		transcript.AppendEvent(session.SessionID, "turn_end", map[string]any{"stop_reason": "cancelled"}, f.home)
		return model.TurnResult{Text: "", StopReason: "cancelled", NativeSessionID: model.Deref(session.NativeSessionID)}, nil
	case <-ctx.Done():
		transcript.AppendEvent(session.SessionID, "turn_end", map[string]any{"stop_reason": "cancelled"}, f.home)
		return model.TurnResult{Text: "", StopReason: "cancelled", NativeSessionID: model.Deref(session.NativeSessionID)}, nil
	case <-timer.C:
	}
	text := fmt.Sprintf("[fake:%s] %s", f.agent.Name, task.Message)
	transcript.AppendEvent(session.SessionID, "message_chunk", map[string]any{"text": text}, f.home)
	transcript.AppendEvent(session.SessionID, "turn_end", map[string]any{"stop_reason": "end_turn"}, f.home)
	return model.TurnResult{
		Text:            text,
		FilesChanged:    []string{},
		StopReason:      "end_turn",
		NativeSessionID: model.Deref(session.NativeSessionID),
	}, nil
}

func (f *FakeAdapter) Cancel(_ context.Context, session *model.Session) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if ch, ok := f.cancel[session.SessionID]; ok {
		select {
		case <-ch:
		default:
			close(ch)
		}
	} else {
		ch := make(chan struct{})
		close(ch)
		f.cancel[session.SessionID] = ch
	}
	return nil
}

func (f *FakeAdapter) Shutdown(_ context.Context, session *model.Session) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	delete(f.alive, session.SessionID)
	delete(f.cancel, session.SessionID)
	return nil
}
