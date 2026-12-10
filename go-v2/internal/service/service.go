package service

import (
	"context"
	"errors"
	"fmt"
	"math"
	"strings"
	"time"

	"github.com/Fei-Craft/Agent-Bridge/go-v2/internal/model"
	"github.com/Fei-Craft/Agent-Bridge/go-v2/internal/registry"
	"github.com/Fei-Craft/Agent-Bridge/go-v2/internal/secrets"
	"github.com/Fei-Craft/Agent-Bridge/go-v2/internal/workenv"
)

// ProgressFunc receives elapsed seconds and taskID during WaitForResult / invoke_agent.
type ProgressFunc func(elapsedSec float64, taskID string)

// Service is the uniform API implemented by both Local (in-process Registry) and HubClient.
type Service interface {
	ListAgents(ctx context.Context) map[string]any
	SetPreferences(ctx context.Context, mode, instructions *string) map[string]any
	DispatchTask(ctx context.Context, args registry.DispatchArgs) map[string]any
	WaitTask(ctx context.Context, taskID string, timeoutSec float64) map[string]any
	CheckTask(ctx context.Context, taskID string) map[string]any
	GetResult(ctx context.Context, taskID string, cursor, maxChars int) map[string]any
	GetTranscript(ctx context.Context, sessionID string, offset, limit int, kinds *string) map[string]any
	CancelTask(ctx context.Context, taskID string) map[string]any
	ListSessions(ctx context.Context, activeOnly bool) map[string]any
	EndSession(ctx context.Context, sessionID string) map[string]any
}

// ErrorPayload formats any Go error into the exact v1 JSON contract:
// {"ok": false, "error": "<Type>: <msg>", "error_type": "<Type>"}.
func ErrorPayload(err error) map[string]any {
	errType := "RuntimeError"
	var te *registry.TypedError
	var ve *model.ValidationError
	if errors.As(err, &te) {
		errType = te.Type
	} else if errors.As(err, &ve) {
		errType = "ValueError"
	}
	msg := secrets.RedactString(err.Error())
	return map[string]any{
		"ok":         false,
		"error":      fmt.Sprintf("%s: %s", errType, msg),
		"error_type": errType,
	}
}

// ErrorTyped constructs a typed error payload directly.
func ErrorTyped(errType, msg string) map[string]any {
	safe := secrets.RedactString(msg)
	return map[string]any{
		"ok":         false,
		"error":      fmt.Sprintf("%s: %s", errType, safe),
		"error_type": errType,
	}
}

// WaitForResult polls WaitTask in <=15s chunks until terminal or timeoutSec elapses, emitting progress.
func WaitForResult(ctx context.Context, svc Service, taskID string, timeoutSec *float64, progress ProgressFunc) map[string]any {
	if timeoutSec != nil && (math.IsNaN(*timeoutSec) || math.IsInf(*timeoutSec, 0) || *timeoutSec < 0) {
		return ErrorTyped("ValueError", "timeout_sec must be finite and non-negative")
	}
	started := time.Now()
	for {
		var chunk float64 = 15.0
		remainingZero := false
		if timeoutSec != nil {
			rem := *timeoutSec - time.Since(started).Seconds()
			if rem <= 0 {
				rem = 0
				remainingZero = true
			}
			if rem < chunk {
				chunk = rem
			}
		}
		res := svc.WaitTask(ctx, taskID, chunk)
		if ok, _ := res["ok"].(bool); !ok {
			return res
		}
		status, _ := res["status"].(string)
		if status == "completed" || status == "failed" || status == "cancelled" || remainingZero {
			return svc.GetResult(ctx, taskID, 0, registry.ResultPageMaxChars)
		}
		if ctx.Err() != nil {
			return ErrorPayload(ctx.Err())
		}
		if progress != nil {
			progress(time.Since(started).Seconds(), taskID)
		}
	}
}

// Local wraps an in-process *registry.Registry and implements Service.
type Local struct {
	Registry *registry.Registry
	HubMode  bool
	HubURL   string
}

func NewLocal(reg *registry.Registry) *Local {
	return &Local{Registry: reg}
}

func withOK(m map[string]any) map[string]any {
	out := make(map[string]any, len(m)+1)
	for k, v := range m {
		out[k] = v
	}
	out["ok"] = true
	return out
}

func (l *Local) ListAgents(ctx context.Context) map[string]any {
	l.Registry.TouchActivity()
	agents := l.Registry.ListAgents(ctx)
	res := map[string]any{
		"ok":          true,
		"backend":     "local",
		"agents":      agents,
		"env":         l.Registry.EnvStatus(),
		"coordinator": l.Registry.CoordinatorStatus(),
	}
	if l.HubMode {
		res["backend"] = "hub"
		res["hub_url"] = l.HubURL
		for _, row := range agents {
			if name, ok := row["agent"].(string); ok {
				if cfg, err := l.Registry.Config.Get(name); err == nil {
					row["protocol"] = cfg.Protocol
				}
			}
		}
	}
	return res
}

func (l *Local) SetPreferences(_ context.Context, mode, instructions *string) map[string]any {
	l.Registry.TouchActivity()
	res, err := l.Registry.SetPreferences(mode, instructions)
	if err != nil {
		return ErrorPayload(err)
	}
	return withOK(res)
}

func (l *Local) DispatchTask(ctx context.Context, args registry.DispatchArgs) map[string]any {
	l.Registry.TouchActivity()
	if args.CallerSessionID == nil {
		if c := workenv.CallerSession(ctx); c != "" {
			args.CallerSessionID = &c
		}
	}
	res, err := l.Registry.DispatchTask(ctx, args)
	if err != nil {
		return ErrorPayload(err)
	}
	if d := workenv.CallDepth(ctx); d > 0 {
		if sid, ok := res["session_id"].(string); ok {
			l.Registry.RaiseSessionCallDepth(sid, d)
		}
	}
	return withOK(res)
}

func (l *Local) WaitTask(ctx context.Context, taskID string, timeoutSec float64) map[string]any {
	l.Registry.TouchActivity()
	res, err := l.Registry.WaitTask(ctx, taskID, timeoutSec)
	if err != nil {
		return ErrorPayload(err)
	}
	return withOK(res)
}

func (l *Local) CheckTask(ctx context.Context, taskID string) map[string]any {
	l.Registry.TouchActivity()
	res, err := l.Registry.CheckTask(ctx, taskID)
	if err != nil {
		return ErrorPayload(err)
	}
	return withOK(res)
}

func (l *Local) GetResult(ctx context.Context, taskID string, cursor, maxChars int) map[string]any {
	l.Registry.TouchActivity()
	res, err := l.Registry.GetResult(ctx, taskID, cursor, maxChars)
	if err != nil {
		return ErrorPayload(err)
	}
	return withOK(res)
}

func (l *Local) GetTranscript(_ context.Context, sessionID string, offset, limit int, kinds *string) map[string]any {
	l.Registry.TouchActivity()
	var kindList []string
	if kinds != nil && strings.TrimSpace(*kinds) != "" {
		for _, part := range strings.Split(*kinds, ",") {
			if trimmed := strings.TrimSpace(part); trimmed != "" {
				kindList = append(kindList, trimmed)
			}
		}
	}
	res, err := l.Registry.GetTranscript(sessionID, offset, limit, kindList)
	if err != nil {
		return ErrorPayload(err)
	}
	return withOK(res)
}

func (l *Local) CancelTask(ctx context.Context, taskID string) map[string]any {
	l.Registry.TouchActivity()
	res, err := l.Registry.CancelTask(ctx, taskID)
	if err != nil {
		return ErrorPayload(err)
	}
	return withOK(res)
}

func (l *Local) ListSessions(_ context.Context, activeOnly bool) map[string]any {
	l.Registry.TouchActivity()
	scope := l.Registry.SessionScope()
	scope["ok"] = true
	scope["sessions"] = l.Registry.ListSessions(activeOnly)
	return scope
}

func (l *Local) EndSession(ctx context.Context, sessionID string) map[string]any {
	l.Registry.TouchActivity()
	res, err := l.Registry.EndSession(ctx, sessionID)
	if err != nil {
		return ErrorPayload(err)
	}
	return withOK(res)
}
