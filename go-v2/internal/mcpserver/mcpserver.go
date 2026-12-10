package mcpserver

import (
	"context"
	"fmt"
	"math"
	"net/http"
	"time"

	"github.com/Fei-Craft/Agent-Bridge/go-v2/internal/model"
	"github.com/Fei-Craft/Agent-Bridge/go-v2/internal/registry"
	"github.com/Fei-Craft/Agent-Bridge/go-v2/internal/secrets"
	"github.com/Fei-Craft/Agent-Bridge/go-v2/internal/service"
	"github.com/Fei-Craft/Agent-Bridge/go-v2/internal/version"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

// Instructions is injected into coordinator context at MCP initialize handshake.
const Instructions = "Use invoke_agent for tool-like calls: it waits until done with progress. Some MCP hosts impose absolute " +
	"deadlines; use async dispatch_task with notify_caller (hub workers only), callback_url, or bounded polling then. " +
	"Worker ask --async defaults to notifying its caller session when idle; delivery status is on the task.\n" +
	"Cloud workers (protocol=cloud) use remote repositories: cwd is optional, repo/ref may override config. " +
	"Follow-ups keep their repo/ref. Read remote result metadata for URLs/PRs. Cancelling Devin cloud " +
	"terminates its session permanently; cloud workers cannot call a loopback hub.\n" +
	"Agent Bridge dispatches tasks to local worker CLIs (Grok, Kimi Code, " +
	"Antigravity, DeepSeek Harness, OpenCode, Claude Code, Codex CLI via codex-acp, Devin CLI, " +
	"Cursor, ZCode, MiniMax Code) and keeps their sessions resumable.\n" +
	"Hard rules: workers are reached only through these tools — never drive the " +
	"worker CLIs or GUIs directly. dispatch_task.cwd is this conversation's " +
	"project folder (absolute), not the Agent Bridge install path. A wait_task " +
	"timeout is not failure; call it again. Verify results with get_result plus " +
	"your own git diff — do not trust a worker's self-report. An empty Kimi " +
	"result with non-empty warnings is a failed turn, not a no-op.\n" +
	"Call list_agents first. Read coordinator.mode, coordinator.instructions, " +
	"coordinator.runtime_context, and coordinator.dispatch_enabled. User " +
	"preferences in instructions override default worker routing. Each " +
	"agents[] row carries quota: status ok/exhausted/unknown, rolling windows " +
	"with remaining_percent and resets_at, and optional provider-reported balance for " +
	"workers. If dispatch_enabled is false, this Bridge was inherited inside a worker " +
	"process — do not call dispatch_task, set_preferences, cancel_task, " +
	"or end_session. When dispatch_enabled is true and the user states a lasting preference, " +
	"persist it with set_preferences."

const defaultStreamableSessionTimeout = 30 * time.Minute

func boolPtr(b bool) *bool { return &b }

func readOnlyAnnotations() *mcp.ToolAnnotations {
	return &mcp.ToolAnnotations{
		ReadOnlyHint:    true,
		DestructiveHint: boolPtr(false),
		OpenWorldHint:   boolPtr(false),
		IdempotentHint:  true,
	}
}

func nullableProp(typ, desc string, extra map[string]any) map[string]any {
	p := map[string]any{
		"anyOf":       []any{map[string]any{"type": typ}, map[string]any{"type": "null"}},
		"description": desc,
	}
	for k, v := range extra {
		p[k] = v
	}
	return p
}

func plainProp(typ, desc string, extra map[string]any) map[string]any {
	p := map[string]any{
		"type":        typ,
		"description": desc,
	}
	for k, v := range extra {
		p[k] = v
	}
	return p
}

func redactOutput(res map[string]any) map[string]any {
	return secrets.RedactMap(res)
}

func validFiniteTimeout(v float64) bool {
	return !math.IsNaN(v) && !math.IsInf(v, 0) && v >= 0
}

// --- Typed tool input structs matching exact v1 11-tool schemas ---

type emptyInput struct{}

type setPreferencesInput struct {
	Mode         *string `json:"mode,omitempty"`
	Instructions *string `json:"instructions,omitempty"`
}

type dispatchTaskInput struct {
	Agent              string  `json:"agent"`
	Message            string  `json:"message"`
	Cwd                *string `json:"cwd,omitempty"`
	SessionID          *string `json:"session_id,omitempty"`
	Model              *string `json:"model,omitempty"`
	Effort             *string `json:"effort,omitempty"`
	Title              *string `json:"title,omitempty"`
	UserRequested      bool    `json:"user_requested,omitempty"`
	RequestID          *string `json:"request_id,omitempty"`
	Repo               *string `json:"repo,omitempty"`
	Ref                *string `json:"ref,omitempty"`
	NotifyCaller       bool    `json:"notify_caller,omitempty"`
	CallbackURL        *string `json:"callback_url,omitempty"`
	CallbackSecretName *string `json:"callback_secret_name,omitempty"`
	CallbackSecret     *string `json:"callback_secret,omitempty"`
}

type invokeAgentInput struct {
	Agent         string   `json:"agent"`
	Message       string   `json:"message"`
	Cwd           *string  `json:"cwd,omitempty"`
	SessionID     *string  `json:"session_id,omitempty"`
	Model         *string  `json:"model,omitempty"`
	Effort        *string  `json:"effort,omitempty"`
	Repo          *string  `json:"repo,omitempty"`
	Ref           *string  `json:"ref,omitempty"`
	UserRequested bool     `json:"user_requested,omitempty"`
	TimeoutSec    *float64 `json:"timeout_sec,omitempty"`
}

type waitTaskInput struct {
	TaskID     string   `json:"task_id"`
	TimeoutSec *float64 `json:"timeout_sec,omitempty"`
}

type taskIDInput struct {
	TaskID string `json:"task_id"`
}

type getResultInput struct {
	TaskID   string `json:"task_id"`
	Cursor   *int   `json:"cursor,omitempty"`
	MaxChars *int   `json:"max_chars,omitempty"`
}

type getTranscriptInput struct {
	SessionID string  `json:"session_id"`
	Offset    *int    `json:"offset,omitempty"`
	Limit     *int    `json:"limit,omitempty"`
	Kinds     *string `json:"kinds,omitempty"`
}

type listSessionsInput struct {
	ActiveOnly bool `json:"active_only,omitempty"`
}

type sessionIDInput struct {
	SessionID string `json:"session_id"`
}

// NewServer constructs an official MCP SDK Server exposing all 11 Agent Bridge tools.
func NewServer(svc service.Service) *mcp.Server {
	s := mcp.NewServer(
		&mcp.Implementation{Name: "agent-bridge", Version: version.Version},
		&mcp.ServerOptions{Instructions: Instructions},
	)

	mcp.AddTool(s, &mcp.Tool{
		Name:        "list_agents",
		Description: "List configured workers, the reconstructed host/proxy environment, and the coordinator policy (mode, instructions, runtime_context, dispatch_enabled). Call this first. Each agents[] row also carries quota status.",
		Annotations: readOnlyAnnotations(),
		InputSchema: map[string]any{
			"type":       "object",
			"properties": map[string]any{},
		},
	}, func(ctx context.Context, _ *mcp.CallToolRequest, _ emptyInput) (*mcp.CallToolResult, map[string]any, error) {
		return nil, redactOutput(svc.ListAgents(ctx)), nil
	})

	mcp.AddTool(s, &mcp.Tool{
		Name:        "set_preferences",
		Description: "Persist the coordinator policy when the user states a lasting preference. mode is manual/auto/eager; instructions is free routing-preference text that REPLACES the stored text. Rejected when coordinator.dispatch_enabled is false.",
		InputSchema: map[string]any{
			"type": "object",
			"properties": map[string]any{
				"mode":         nullableProp("string", "Coordinator mode: manual, auto, or eager (aliases: safe, yolo)", nil),
				"instructions": nullableProp("string", "Free routing-preference text that replaces stored instructions", nil),
			},
		},
	}, func(ctx context.Context, _ *mcp.CallToolRequest, in setPreferencesInput) (*mcp.CallToolResult, map[string]any, error) {
		return nil, redactOutput(svc.SetPreferences(ctx, in.Mode, in.Instructions)), nil
	})

	mcp.AddTool(s, &mcp.Tool{
		Name:        "dispatch_task",
		Description: "Start a worker turn. Local workers require an absolute existing cwd. Cloud workers ignore cwd and accept optional repo/ref overrides. Pass session_id to continue. Set user_requested=true in manual mode. Supply a UUID request_id for retry deduplication. Returns immediately.",
		InputSchema: map[string]any{
			"type":     "object",
			"required": []string{"agent", "message"},
			"properties": map[string]any{
				"agent":                plainProp("string", "Configured worker name", nil),
				"message":              plainProp("string", "Task prompt for the worker", nil),
				"cwd":                  nullableProp("string", "Absolute existing project directory (required for local workers)", nil),
				"session_id":           nullableProp("string", "Existing Bridge session_id to continue", nil),
				"model":                nullableProp("string", "Optional model identifier", nil),
				"effort":               nullableProp("string", "Optional reasoning effort: off, low, medium, high, max", nil),
				"title":                nullableProp("string", "Optional human-readable session title", nil),
				"user_requested":       plainProp("boolean", "Set true only when the user explicitly asked for a worker (required in manual mode)", map[string]any{"default": false}),
				"request_id":           nullableProp("string", "Optional UUID for retry deduplication", nil),
				"repo":                 nullableProp("string", "Optional cloud repository URL override", nil),
				"ref":                  nullableProp("string", "Optional cloud repository starting ref override", nil),
				"notify_caller":        plainProp("boolean", "Deliver terminal result back to caller session when idle (hub workers only)", map[string]any{"default": false}),
				"callback_url":         nullableProp("string", "Optional HTTPS webhook URL for terminal result delivery", nil),
				"callback_secret_name": nullableProp("string", "Optional keyring secret name for HMAC-SHA256 callback signing", nil),
				"callback_secret":      nullableProp("string", "Rejected: raw secrets are not accepted; use callback_secret_name", nil),
			},
		},
	}, func(ctx context.Context, _ *mcp.CallToolRequest, in dispatchTaskInput) (*mcp.CallToolResult, map[string]any, error) {
		if in.CallbackSecret != nil {
			return nil, redactOutput(service.ErrorTyped("ValueError", "raw callback_secret is not accepted; use callback_secret_name from the keyring")), nil
		}
		res := svc.DispatchTask(ctx, registry.DispatchArgs{
			Agent:              in.Agent,
			Message:            in.Message,
			Cwd:                in.Cwd,
			SessionID:          in.SessionID,
			Model:              in.Model,
			Effort:             in.Effort,
			Title:              in.Title,
			UserRequested:      in.UserRequested,
			RequestID:          in.RequestID,
			Repo:               in.Repo,
			Ref:                in.Ref,
			NotifyCaller:       in.NotifyCaller,
			CallbackURL:        in.CallbackURL,
			CallbackSecretName: in.CallbackSecretName,
		})
		return nil, redactOutput(res), nil
	})

	mcp.AddTool(s, &mcp.Tool{
		Name:        "invoke_agent",
		Description: "Call a worker and wait for its terminal result, with periodic MCP progress. No default wait cap. A timeout returns the running task ID; it does not cancel work.",
		InputSchema: map[string]any{
			"type":     "object",
			"required": []string{"agent", "message"},
			"properties": map[string]any{
				"agent":          plainProp("string", "Configured worker name", nil),
				"message":        plainProp("string", "Task prompt for the worker", nil),
				"cwd":            nullableProp("string", "Absolute existing project directory (required for local workers)", nil),
				"session_id":     nullableProp("string", "Existing Bridge session_id to continue", nil),
				"model":          nullableProp("string", "Optional model identifier", nil),
				"effort":         nullableProp("string", "Optional reasoning effort: off, low, medium, high, max", nil),
				"repo":           nullableProp("string", "Optional cloud repository URL override", nil),
				"ref":            nullableProp("string", "Optional cloud repository starting ref override", nil),
				"user_requested": plainProp("boolean", "Set true only when the user explicitly asked for a worker", map[string]any{"default": false}),
				"timeout_sec":    nullableProp("number", "Optional wait timeout in seconds; timeout does not cancel work", nil),
			},
		},
	}, func(ctx context.Context, req *mcp.CallToolRequest, in invokeAgentInput) (*mcp.CallToolResult, map[string]any, error) {
		if in.TimeoutSec != nil && !validFiniteTimeout(*in.TimeoutSec) {
			return nil, redactOutput(service.ErrorTyped("ValueError", "timeout_sec must be finite and non-negative")), nil
		}
		dispatched := svc.DispatchTask(ctx, registry.DispatchArgs{
			Agent:         in.Agent,
			Message:       in.Message,
			Cwd:           in.Cwd,
			SessionID:     in.SessionID,
			Model:         in.Model,
			Effort:        in.Effort,
			Repo:          in.Repo,
			Ref:           in.Ref,
			UserRequested: in.UserRequested,
		})
		if ok, _ := dispatched["ok"].(bool); !ok {
			return nil, redactOutput(dispatched), nil
		}
		taskID, _ := dispatched["task_id"].(string)
		reportProgress := func(elapsed float64, tid string) {
			if req == nil || req.Session == nil || req.Params == nil {
				return
			}
			pt := req.Params.GetProgressToken()
			if pt == nil {
				return
			}
			_ = req.Session.NotifyProgress(ctx, &mcp.ProgressNotificationParams{
				ProgressToken: pt,
				Progress:      elapsed,
				Message:       fmt.Sprintf("Waiting for %s", tid),
			})
		}
		reportProgress(0, taskID)
		return nil, redactOutput(service.WaitForResult(ctx, svc, taskID, in.TimeoutSec, reportProgress)), nil
	})

	mcp.AddTool(s, &mcp.Tool{
		Name:        "wait_task",
		Description: "Wait until a task finishes or timeout_sec elapses (default 180). Timeout is not failure; call wait_task again. Payloads carry silent_for_sec / stall_timeout_sec and files_changed_state (pending, collected, or unavailable).",
		Annotations: readOnlyAnnotations(),
		InputSchema: map[string]any{
			"type":     "object",
			"required": []string{"task_id"},
			"properties": map[string]any{
				"task_id":     plainProp("string", "Task identifier returned by dispatch_task", nil),
				"timeout_sec": nullableProp("number", "Seconds to wait before returning timed_out=true (default 180)", map[string]any{"default": model.DefaultWaitSec}),
			},
		},
	}, func(ctx context.Context, _ *mcp.CallToolRequest, in waitTaskInput) (*mcp.CallToolResult, map[string]any, error) {
		timeout := model.DefaultWaitSec
		if in.TimeoutSec != nil {
			if !validFiniteTimeout(*in.TimeoutSec) {
				return nil, redactOutput(service.ErrorTyped("ValueError", "timeout_sec must be finite and non-negative")), nil
			}
			timeout = *in.TimeoutSec
		}
		return nil, redactOutput(svc.WaitTask(ctx, in.TaskID, timeout)), nil
	})

	mcp.AddTool(s, &mcp.Tool{
		Name:        "check_task",
		Description: "Non-blocking status, elapsed time, and recent activity for a task. files_changed is capped at 200 paths; files_changed_total carries the real count.",
		Annotations: readOnlyAnnotations(),
		InputSchema: map[string]any{
			"type":     "object",
			"required": []string{"task_id"},
			"properties": map[string]any{
				"task_id": plainProp("string", "Task identifier", nil),
			},
		},
	}, func(ctx context.Context, _ *mcp.CallToolRequest, in taskIDInput) (*mcp.CallToolResult, map[string]any, error) {
		return nil, redactOutput(svc.CheckTask(ctx, in.TaskID)), nil
	})

	mcp.AddTool(s, &mcp.Tool{
		Name:        "get_result",
		Description: "Return a page of the complete worker result plus changed files, usage, and requested/observed model. Continue with next_cursor while has_more is true. max_chars is capped at 60000.",
		Annotations: readOnlyAnnotations(),
		InputSchema: map[string]any{
			"type":     "object",
			"required": []string{"task_id"},
			"properties": map[string]any{
				"task_id":   plainProp("string", "Task identifier", nil),
				"cursor":    nullableProp("integer", "Character offset to start reading from (default 0)", map[string]any{"default": 0}),
				"max_chars": nullableProp("integer", "Maximum characters to return (default and cap 60000)", map[string]any{"default": registry.ResultPageMaxChars}),
			},
		},
	}, func(ctx context.Context, _ *mcp.CallToolRequest, in getResultInput) (*mcp.CallToolResult, map[string]any, error) {
		cursor := 0
		if in.Cursor != nil {
			cursor = *in.Cursor
		}
		maxChars := registry.ResultPageMaxChars
		if in.MaxChars != nil {
			maxChars = *in.MaxChars
		}
		return nil, redactOutput(svc.GetResult(ctx, in.TaskID, cursor, maxChars)), nil
	})

	mcp.AddTool(s, &mcp.Tool{
		Name:        "get_transcript",
		Description: "Paged session transcript. kinds is an optional comma-separated event type list.",
		Annotations: readOnlyAnnotations(),
		InputSchema: map[string]any{
			"type":     "object",
			"required": []string{"session_id"},
			"properties": map[string]any{
				"session_id": plainProp("string", "Session identifier", nil),
				"offset":     nullableProp("integer", "Event offset (default 0)", map[string]any{"default": 0}),
				"limit":      nullableProp("integer", "Maximum events per page (default 50)", map[string]any{"default": 50}),
				"kinds":      nullableProp("string", "Optional comma-separated event type filter", nil),
			},
		},
	}, func(ctx context.Context, _ *mcp.CallToolRequest, in getTranscriptInput) (*mcp.CallToolResult, map[string]any, error) {
		offset := 0
		if in.Offset != nil {
			offset = *in.Offset
		}
		limit := 50
		if in.Limit != nil {
			limit = *in.Limit
		}
		return nil, redactOutput(svc.GetTranscript(ctx, in.SessionID, offset, limit, in.Kinds)), nil
	})

	mcp.AddTool(s, &mcp.Tool{
		Name:        "cancel_task",
		Description: "Cancel an in-flight worker turn. ACP sessions are cancelled; agy processes are killed. Rejected when coordinator.dispatch_enabled is false.",
		InputSchema: map[string]any{
			"type":     "object",
			"required": []string{"task_id"},
			"properties": map[string]any{
				"task_id": plainProp("string", "Task identifier", nil),
			},
		},
	}, func(ctx context.Context, _ *mcp.CallToolRequest, in taskIDInput) (*mcp.CallToolResult, map[string]any, error) {
		return nil, redactOutput(svc.CancelTask(ctx, in.TaskID)), nil
	})

	mcp.AddTool(s, &mcp.Tool{
		Name:        "list_sessions",
		Description: "List sessions owned by this Bridge instance and report live siblings.",
		Annotations: readOnlyAnnotations(),
		InputSchema: map[string]any{
			"type": "object",
			"properties": map[string]any{
				"active_only": plainProp("boolean", "When true, omit dead and idle_unloaded sessions", map[string]any{"default": false}),
			},
		},
	}, func(ctx context.Context, _ *mcp.CallToolRequest, in listSessionsInput) (*mcp.CallToolResult, map[string]any, error) {
		return nil, redactOutput(svc.ListSessions(ctx, in.ActiveOnly)), nil
	})

	mcp.AddTool(s, &mcp.Tool{
		Name:        "end_session",
		Description: "Shut down a worker session process and mark it dead. Rejected when coordinator.dispatch_enabled is false.",
		InputSchema: map[string]any{
			"type":     "object",
			"required": []string{"session_id"},
			"properties": map[string]any{
				"session_id": plainProp("string", "Session identifier", nil),
			},
		},
	}, func(ctx context.Context, _ *mcp.CallToolRequest, in sessionIDInput) (*mcp.CallToolResult, map[string]any, error) {
		return nil, redactOutput(svc.EndSession(ctx, in.SessionID)), nil
	})

	return s
}

// RunStdio serves the MCP server over os.Stdin / os.Stdout until EOF or ctx cancel.
func RunStdio(ctx context.Context, svc service.Service) error {
	srv := NewServer(svc)
	return srv.Run(ctx, &mcp.StdioTransport{})
}

// NewStreamableHTTPHandler builds the native Streamable HTTP MCP handler mounted at /mcp on the Hub.
// getService resolves the caller-scoped Service (admin vs abw_ worker token) from the HTTP request.
func NewStreamableHTTPHandler(getService func(*http.Request) service.Service) http.Handler {
	return NewStreamableHTTPHandlerWithTracker(getService, nil)
}

// NewStreamableHTTPHandlerWithTracker is like NewStreamableHTTPHandler and notifies onServer
// whenever a new MCP server instance is created for a stateful HTTP session so callers can
// close active sessions on revocation or shutdown.
func NewStreamableHTTPHandlerWithTracker(getService func(*http.Request) service.Service, onServer func(*http.Request, *mcp.Server)) http.Handler {
	return mcp.NewStreamableHTTPHandler(func(r *http.Request) *mcp.Server {
		svc := getService(r)
		if svc == nil {
			return nil
		}
		srv := NewServer(svc)
		if onServer != nil {
			onServer(r, srv)
		}
		return srv
	}, &mcp.StreamableHTTPOptions{
		Stateless:      false,
		SessionTimeout: defaultStreamableSessionTimeout,
	})
}

// ToolNames lists all 11 canonical MCP tool names.
var ToolNames = []string{
	"list_agents",
	"set_preferences",
	"dispatch_task",
	"invoke_agent",
	"wait_task",
	"check_task",
	"get_result",
	"get_transcript",
	"cancel_task",
	"list_sessions",
	"end_session",
}
