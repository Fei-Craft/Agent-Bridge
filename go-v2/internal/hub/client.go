package hub

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/Fei-Craft/Agent-Bridge/go-v2/internal/config"
	"github.com/Fei-Craft/Agent-Bridge/go-v2/internal/paths"
	"github.com/Fei-Craft/Agent-Bridge/go-v2/internal/proc"
	"github.com/Fei-Craft/Agent-Bridge/go-v2/internal/registry"
	"github.com/Fei-Craft/Agent-Bridge/go-v2/internal/secrets"
	"github.com/Fei-Craft/Agent-Bridge/go-v2/internal/service"
)

type routeSpec struct {
	Method  string
	Path    string
	PathKey string
}

var ClientRoutes = map[string]routeSpec{
	"create_ui_login":         {http.MethodPost, "/v1/ui/login-code", ""},
	"list_approvals":          {http.MethodGet, "/v1/approvals", ""},
	"approve_approval":        {http.MethodPost, "/v1/approvals/{approval_id}/approve", "approval_id"},
	"deny_approval":           {http.MethodPost, "/v1/approvals/{approval_id}/deny", "approval_id"},
	"set_remote_public_url":   {http.MethodPut, "/v1/remote/public-url", ""},
	"clear_remote_public_url": {http.MethodDelete, "/v1/remote/public-url", ""},
	"get_remote_status":       {http.MethodGet, "/v1/remote", ""},
	"list_agents":             {http.MethodGet, "/v1/agents", ""},
	"set_preferences":         {http.MethodPut, "/v1/preferences", ""},
	"dispatch_task":           {http.MethodPost, "/v1/tasks", ""},
	"check_task":              {http.MethodGet, "/v1/tasks/{task_id}", "task_id"},
	"wait_task":               {http.MethodGet, "/v1/tasks/{task_id}/wait", "task_id"},
	"get_result":              {http.MethodGet, "/v1/tasks/{task_id}/result", "task_id"},
	"cancel_task":             {http.MethodPost, "/v1/tasks/{task_id}/cancel", "task_id"},
	"list_sessions":           {http.MethodGet, "/v1/sessions", ""},
	"get_transcript":          {http.MethodGet, "/v1/sessions/{session_id}/transcript", "session_id"},
	"end_session":             {http.MethodDelete, "/v1/sessions/{session_id}", "session_id"},
	"invoke":                  {http.MethodPost, "/v1/agents/{agent}/invoke", "agent"},
}

const maxHubResponseBytes = 64 << 20

// Client talks to a running Central Hub and implements service.Service.
type Client struct {
	URL            string
	Token          string
	HostManualMode bool
	httpClient     *http.Client
}

func noRedirect(*http.Request, []*http.Request) error {
	return http.ErrUseLastResponse
}

func NewClient(baseURL, token string) *Client {
	if token != "" {
		secrets.Remember(token)
	}
	return &Client{
		URL:   strings.TrimRight(baseURL, "/"),
		Token: token,
		httpClient: &http.Client{
			Transport:     &http.Transport{Proxy: nil}, // trust_env=False
			CheckRedirect: noRedirect,                  // M14: never follow redirects with bearer token
		},
	}
}

// Call invokes any named Hub route (used by `agent-bridge call`, `ask`, `ui`, `approvals`, `tunnel`).
func (c *Client) Call(ctx context.Context, tool string, args map[string]any) map[string]any {
	if args == nil {
		args = map[string]any{}
	}
	if _, hasRaw := args["callback_secret"]; hasRaw {
		return service.ErrorTyped("ValueError", "raw callback_secret is not accepted; use callback_secret_name from the keyring")
	}
	if c.HostManualMode && (tool == "dispatch_task" || tool == "invoke" || tool == "invoke_agent") && !optBool(args["user_requested"]) {
		return service.ErrorTyped("RuntimeError", "coordinator mode is manual: retry with user_requested=true only when the user explicitly requested a worker")
	}
	if tool == "invoke" || tool == "invoke_agent" {
		cp := cloneArgs(args)
		tVal, err := optFloat(cp["timeout_sec"])
		if err != nil {
			return service.ErrorTyped("ValueError", err.Error())
		}
		if tVal != nil && *tVal < 0 {
			return service.ErrorTyped("ValueError", "timeout_sec must be non-negative")
		}
		delete(cp, "timeout_sec")
		dispatched := c.Call(ctx, "dispatch_task", cp)
		if ok, _ := dispatched["ok"].(bool); !ok {
			return dispatched
		}
		tid, _ := dispatched["task_id"].(string)
		return service.WaitForResult(ctx, c, tid, tVal, nil)
	}
	spec, ok := ClientRoutes[tool]
	if !ok {
		return service.ErrorTyped("KeyError", fmt.Sprintf("unknown hub tool %q", tool))
	}
	cp := cloneArgs(args)
	reqPath := spec.Path
	if spec.PathKey != "" {
		val, exists := cp[spec.PathKey]
		if !exists || val == nil {
			return service.ErrorTyped("ValueError", fmt.Sprintf("missing required parameter %s", spec.PathKey))
		}
		reqPath = strings.ReplaceAll(reqPath, "{"+spec.PathKey+"}", url.PathEscape(fmt.Sprint(val)))
		delete(cp, spec.PathKey)
	}
	fullURL := c.URL + reqPath
	var bodyReader io.Reader
	if spec.Method == http.MethodGet || spec.Method == http.MethodDelete {
		q := url.Values{}
		for k, v := range cp {
			if v == nil {
				continue
			}
			q.Set(k, fmt.Sprint(v))
		}
		if enc := q.Encode(); enc != "" {
			fullURL += "?" + enc
		}
	} else {
		raw, err := json.Marshal(cp)
		if err != nil {
			return service.ErrorPayload(err)
		}
		bodyReader = bytes.NewReader(raw)
	}
	req, err := http.NewRequestWithContext(ctx, spec.Method, fullURL, bodyReader)
	if err != nil {
		return service.ErrorPayload(err)
	}
	req.Header.Set("Authorization", "Bearer "+c.Token)
	if spec.Method != http.MethodGet && spec.Method != http.MethodDelete {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := c.httpClient.Do(req)
	if err != nil {
		return service.ErrorPayload(err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode >= 300 && resp.StatusCode < 400 {
		return service.ErrorTyped("RuntimeError", fmt.Sprintf("hub returned unexpected redirect HTTP %d", resp.StatusCode))
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxHubResponseBytes+1))
	if err != nil {
		return service.ErrorPayload(err)
	}
	if len(raw) > maxHubResponseBytes {
		return service.ErrorTyped("RuntimeError", "hub response exceeded maximum allowed size")
	}
	var result map[string]any
	if err := json.Unmarshal(bytes.TrimSpace(raw), &result); err != nil || result == nil {
		return service.ErrorTyped("RuntimeError", fmt.Sprintf("hub returned non-JSON object HTTP %d", resp.StatusCode))
	}
	if tool == "list_agents" {
		result["backend"] = "hub"
		result["hub_url"] = c.URL
	}
	if c.HostManualMode {
		if coord, ok := result["coordinator"].(map[string]any); ok {
			coord["hub_mode"] = coord["mode"]
			coord["mode"] = "manual"
		}
	}
	return result
}

func cloneArgs(in map[string]any) map[string]any {
	out := make(map[string]any, len(in))
	for k, v := range in {
		out[k] = v
	}
	return out
}

// --- service.Service implementation ---

func (c *Client) ListAgents(ctx context.Context) map[string]any {
	return c.Call(ctx, "list_agents", nil)
}

func (c *Client) SetPreferences(ctx context.Context, mode, instructions *string) map[string]any {
	m := map[string]any{}
	if mode != nil {
		m["mode"] = *mode
	}
	if instructions != nil {
		m["instructions"] = *instructions
	}
	return c.Call(ctx, "set_preferences", m)
}

func (c *Client) DispatchTask(ctx context.Context, a registry.DispatchArgs) map[string]any {
	m := map[string]any{
		"agent":          a.Agent,
		"message":        a.Message,
		"user_requested": a.UserRequested,
		"notify_caller":  a.NotifyCaller,
	}
	if a.Cwd != nil {
		m["cwd"] = *a.Cwd
	}
	if a.SessionID != nil {
		m["session_id"] = *a.SessionID
	}
	if a.Model != nil {
		m["model"] = *a.Model
	}
	if a.Effort != nil {
		m["effort"] = *a.Effort
	}
	if a.Title != nil {
		m["title"] = *a.Title
	}
	if a.RequestID != nil {
		m["request_id"] = *a.RequestID
	}
	if a.Repo != nil {
		m["repo"] = *a.Repo
	}
	if a.Ref != nil {
		m["ref"] = *a.Ref
	}
	if a.CallbackURL != nil {
		m["callback_url"] = *a.CallbackURL
	}
	if a.CallbackSecretName != nil {
		m["callback_secret_name"] = *a.CallbackSecretName
	}
	return c.Call(ctx, "dispatch_task", m)
}

func (c *Client) WaitTask(ctx context.Context, taskID string, timeoutSec float64) map[string]any {
	return c.Call(ctx, "wait_task", map[string]any{"task_id": taskID, "timeout_sec": timeoutSec})
}

func (c *Client) CheckTask(ctx context.Context, taskID string) map[string]any {
	return c.Call(ctx, "check_task", map[string]any{"task_id": taskID})
}

func (c *Client) GetResult(ctx context.Context, taskID string, cursor, maxChars int) map[string]any {
	return c.Call(ctx, "get_result", map[string]any{"task_id": taskID, "cursor": cursor, "max_chars": maxChars})
}

func (c *Client) GetTranscript(ctx context.Context, sessionID string, offset, limit int, kinds *string) map[string]any {
	m := map[string]any{"session_id": sessionID, "offset": offset, "limit": limit}
	if kinds != nil {
		m["kinds"] = *kinds
	}
	return c.Call(ctx, "get_transcript", m)
}

func (c *Client) CancelTask(ctx context.Context, taskID string) map[string]any {
	return c.Call(ctx, "cancel_task", map[string]any{"task_id": taskID})
}

func (c *Client) ListSessions(ctx context.Context, activeOnly bool) map[string]any {
	return c.Call(ctx, "list_sessions", map[string]any{"active_only": strconv.FormatBool(activeOnly)})
}

func (c *Client) EndSession(ctx context.Context, sessionID string) map[string]any {
	return c.Call(ctx, "end_session", map[string]any{"session_id": sessionID})
}

// Discover finds and verifies a running authenticated Hub using env vars or hub.json + keyring.
// Returns nil if AGENT_BRIDGE_HUB=off or no healthy authenticated Hub is reachable.
func Discover(ctx context.Context, home string) *Client {
	if strings.EqualFold(os.Getenv("AGENT_BRIDGE_HUB"), "off") {
		return nil
	}
	if home == "" {
		home = paths.BridgeHome()
	}
	hubURL := os.Getenv("AGENT_BRIDGE_HUB_URL")
	tok := os.Getenv("AGENT_BRIDGE_HUB_TOKEN")
	fromLocalFile := false
	if hubURL == "" {
		raw, err := os.ReadFile(paths.HubDiscoveryPath(home))
		if err != nil {
			return nil
		}
		var info map[string]any
		if json.Unmarshal(raw, &info) != nil || info == nil {
			return nil
		}
		pid := int(toFloat(info["pid"]))
		if pid <= 0 || !proc.PIDExists(pid) {
			return nil
		}
		u, ok := info["url"].(string)
		if !ok || u == "" {
			return nil
		}
		hubURL = u
		fromLocalFile = true
	}
	parsed, err := url.Parse(hubURL)
	if err != nil {
		return nil
	}
	host := parsed.Hostname()
	loopback := config.IsLoopbackHost(host)
	if host == "" || parsed.User != nil || parsed.RawQuery != "" || parsed.Fragment != "" ||
		(parsed.Scheme != "http" && parsed.Scheme != "https") ||
		(parsed.Scheme == "http" && !loopback) {
		return nil
	}
	if parsed.Port() != "" {
		if p, perr := strconv.Atoi(parsed.Port()); perr != nil || p < 1 || p > 65535 {
			return nil
		}
	}
	// M14: never send the local Hub keyring token to a non-loopback AGENT_BRIDGE_HUB_URL.
	if tok == "" && (fromLocalFile || loopback) {
		if val, ok := secrets.Get(secrets.HubKey(home), false); ok {
			tok = val
		}
	}
	hc := &http.Client{
		Timeout:       2 * time.Second,
		Transport:     &http.Transport{Proxy: nil},
		CheckRedirect: noRedirect,
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, strings.TrimRight(hubURL, "/")+"/v1/health", nil)
	if err != nil {
		return nil
	}
	req.Header.Set("Authorization", "Bearer "+tok)
	resp, err := hc.Do(req)
	if err != nil {
		return nil
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return nil
	}
	var payload map[string]any
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&payload); err != nil {
		return nil
	}
	if ok, _ := payload["ok"].(bool); !ok {
		return nil
	}
	return NewClient(hubURL, tok)
}

// ErrNoHub is returned by CLI commands that require a running Hub.
var ErrNoHub = errors.New("no running hub; start agent-bridge serve first")
