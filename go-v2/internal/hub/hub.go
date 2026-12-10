package hub

import (
	"bytes"
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math"
	"net"
	"net/http"
	"os"
	"os/signal"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/Fei-Craft/Agent-Bridge/go-v2/internal/config"
	"github.com/Fei-Craft/Agent-Bridge/go-v2/internal/dashboard"
	"github.com/Fei-Craft/Agent-Bridge/go-v2/internal/mcpserver"
	"github.com/Fei-Craft/Agent-Bridge/go-v2/internal/model"
	"github.com/Fei-Craft/Agent-Bridge/go-v2/internal/paths"
	"github.com/Fei-Craft/Agent-Bridge/go-v2/internal/persist"
	"github.com/Fei-Craft/Agent-Bridge/go-v2/internal/proc"
	"github.com/Fei-Craft/Agent-Bridge/go-v2/internal/registry"
	"github.com/Fei-Craft/Agent-Bridge/go-v2/internal/remote"
	"github.com/Fei-Craft/Agent-Bridge/go-v2/internal/secrets"
	"github.com/Fei-Craft/Agent-Bridge/go-v2/internal/service"
	"github.com/Fei-Craft/Agent-Bridge/go-v2/internal/workenv"
	"github.com/modelcontextprotocol/go-sdk/auth"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

const maxHubBodyBytes = 4 << 20

var (
	workerAllowedTools = map[string]bool{
		"health":         true,
		"list_agents":    true,
		"dispatch_task":  true,
		"invoke":         true,
		"check_task":     true,
		"wait_task":      true,
		"get_result":     true,
		"get_transcript": true,
		"cancel_task":    true,
	}

	approveRe    = regexp.MustCompile(`^/v1/approvals/([^/]+)/approve$`)
	denyRe       = regexp.MustCompile(`^/v1/approvals/([^/]+)/deny$`)
	taskCheckRe  = regexp.MustCompile(`^/v1/tasks/([^/]+)$`)
	taskWaitRe   = regexp.MustCompile(`^/v1/tasks/([^/]+)/wait$`)
	taskResultRe = regexp.MustCompile(`^/v1/tasks/([^/]+)/result$`)
	taskCancelRe = regexp.MustCompile(`^/v1/tasks/([^/]+)/cancel$`)
	sessTransRe  = regexp.MustCompile(`^/v1/sessions/([^/]+)/transcript$`)
	sessDelRe    = regexp.MustCompile(`^/v1/sessions/([^/]+)$`)
	agentInvRe   = regexp.MustCompile(`^/v1/agents/([^/]+)/invoke$`)
)

// ValidateHost ensures the management API binds only a loopback address.
func ValidateHost(host string) error {
	if !config.IsLoopbackHost(host) {
		return errors.New("management API must bind a loopback host; --allow-remote is no longer supported")
	}
	return nil
}

// App bundles the Central Hub HTTP handler, Registry, Dashboard, RemoteGateway, and MCP endpoint.
type App struct {
	Registry  *registry.Registry
	Gateway   *remote.Gateway
	Dashboard *dashboard.Dashboard
	Token     string
	URL       string
	Handler   http.Handler

	localSvc   *service.Local
	mcpHandler http.Handler
	mcpMu      sync.Mutex
	mcpServers map[string][]*mcp.Server // principal ("admin" or "worker:<sid>") -> spawned servers
	hubLock    *persist.FileLock
	record     map[string]any
}

// NewApp constructs a Hub App for reg at url with optional explicit bearer token.
func NewApp(reg *registry.Registry, originURL, token string) (*App, error) {
	if reg == nil {
		var err error
		reg, err = registry.Create(registry.Options{RuntimeContext: "coordinator"})
		if err != nil {
			return nil, err
		}
	}
	reg.SetCoordinatorModeEnabled()
	if originURL == "" {
		originURL = "http://127.0.0.1:8765"
	}
	originURL = strings.TrimRight(originURL, "/")
	if token == "" {
		var err error
		token, err = secrets.GenerateToken("abh_")
		if err != nil {
			return nil, err
		}
	}
	secrets.Remember(token)
	reg.SetWorkerURL(originURL)

	gw, err := remote.NewGateway(reg)
	if err != nil {
		return nil, err
	}
	reg.SetRemoteHook(gw)

	dash := dashboard.New(reg, gw, originURL)
	localSvc := &service.Local{
		Registry: reg,
		HubMode:  true,
		HubURL:   originURL,
	}

	app := &App{
		Registry:   reg,
		Gateway:    gw,
		Dashboard:  dash,
		Token:      token,
		URL:        originURL,
		localSvc:   localSvc,
		mcpServers: map[string][]*mcp.Server{},
	}

	rawMCP := mcpserver.NewStreamableHTTPHandlerWithTracker(func(r *http.Request) service.Service {
		_, caller, ok := app.authenticateRequest(r, "mcp")
		if !ok {
			return nil
		}
		if caller != "" {
			rawTok := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
			return &workerScopedService{app: app, caller: caller, rawToken: rawTok}
		}
		return &hubContextService{app: app}
	}, func(r *http.Request, srv *mcp.Server) {
		_, caller, ok := app.authenticateRequest(r, "mcp")
		if !ok {
			return
		}
		key := "admin"
		if caller != "" {
			key = "worker:" + caller
		}
		app.trackMCPServer(key, srv)
	})

	// C1: inject auth.TokenInfo with principal UserID so StreamableHTTPHandler strictly
	// binds every stateful Mcp-Session-Id to its creating principal (admin vs exact worker token)
	// and rejects cross-caller POST/GET/DELETE with 403 Forbidden.
	verifier := func(_ context.Context, rawTok string, _ *http.Request) (*auth.TokenInfo, error) {
		if subtle.ConstantTimeCompare([]byte(rawTok), []byte(app.Token)) == 1 {
			return &auth.TokenInfo{
				UserID:     "admin",
				Expiration: time.Now().Add(time.Hour),
			}, nil
		}
		if caller, valid := app.Registry.WorkerTokens.Authenticate(rawTok); valid {
			return &auth.TokenInfo{
				UserID:     "worker:" + caller + ":" + secrets.SHA256Hex(rawTok),
				Expiration: time.Now().Add(time.Hour),
			}, nil
		}
		return nil, auth.ErrInvalidToken
	}
	app.mcpHandler = auth.RequireBearerToken(verifier, nil)(rawMCP)
	reg.WorkerTokens.SetOnRevoke(app.closeWorkerMCPSessions)

	app.Handler = dashboard.ApplyHeaders(http.HandlerFunc(app.serveHTTP))
	return app, nil
}

func (a *App) trackMCPServer(key string, srv *mcp.Server) {
	a.mcpMu.Lock()
	defer a.mcpMu.Unlock()
	// Prune servers whose sessions have all closed so memory stays bounded.
	list := a.mcpServers[key]
	kept := list[:0]
	for _, existing := range list {
		hasOpen := false
		for range existing.Sessions() {
			hasOpen = true
			break
		}
		if hasOpen {
			kept = append(kept, existing)
		}
	}
	a.mcpServers[key] = append(kept, srv)
}

func closeServerSessions(srvs []*mcp.Server) {
	for _, srv := range srvs {
		for ss := range srv.Sessions() {
			_ = ss.Close()
		}
	}
}

func (a *App) closeWorkerMCPSessions(sessionID string) {
	key := "worker:" + sessionID
	a.mcpMu.Lock()
	srvs := a.mcpServers[key]
	delete(a.mcpServers, key)
	a.mcpMu.Unlock()
	closeServerSessions(srvs)
}

func (a *App) closeAllMCPSessions() {
	a.mcpMu.Lock()
	var all []*mcp.Server
	for k, srvs := range a.mcpServers {
		all = append(all, srvs...)
		delete(a.mcpServers, k)
	}
	a.mcpMu.Unlock()
	closeServerSessions(all)
}

// Start acquires hub.lock, verifies no live hub owns this home, starts Registry,
// stores the bearer token in the OS keyring (NEVER in hub.json!), and writes hub.json.
func (a *App) Start(ctx context.Context) error {
	lock, err := persist.AcquireLock(paths.HubLockPath(a.Registry.Home()), 0)
	if err != nil {
		return fmt.Errorf("a hub is already running for this bridge home: %w", err)
	}
	discPath := paths.HubDiscoveryPath(a.Registry.Home())
	if prev := persist.ReadJSONMap(discPath); prev != nil {
		if pf, ok := prev["pid"].(float64); ok && int(pf) > 0 && proc.PIDExists(int(pf)) {
			_ = lock.Release()
			return errors.New("a hub is already running for this bridge home")
		}
	}
	if err := a.Registry.Start(ctx); err != nil {
		_ = lock.Release()
		return err
	}
	rec := map[string]any{
		"url":        a.URL,
		"pid":        os.Getpid(),
		"started_at": model.ISO(),
	}
	secrets.Set(secrets.HubKey(a.Registry.Home()), a.Token)
	raw, _ := json.Marshal(rec)
	if err := persist.AtomicWriteBytesRaw(discPath, raw); err != nil {
		secrets.Delete(secrets.HubKey(a.Registry.Home()))
		_ = a.Registry.Stop(context.Background())
		_ = lock.Release()
		return err
	}
	a.hubLock = lock
	a.record = rec
	return nil
}

// Stop cleans up hub.json (only if still matching this instance's record), deletes
// the keyring entry, closes active MCP sessions, stops Registry, and releases hub.lock.
func (a *App) Stop(ctx context.Context) error {
	a.closeAllMCPSessions()
	discPath := paths.HubDiscoveryPath(a.Registry.Home())
	if a.record != nil {
		if cur := persist.ReadJSONMap(discPath); cur != nil {
			if cur["url"] == a.record["url"] &&
				fmt.Sprint(cur["started_at"]) == fmt.Sprint(a.record["started_at"]) &&
				fmt.Sprint(int(toFloat(cur["pid"]))) == fmt.Sprint(a.record["pid"]) {
				_ = os.Remove(discPath)
				secrets.Delete(secrets.HubKey(a.Registry.Home()))
			}
		}
	}
	err := a.Registry.Stop(ctx)
	if a.hubLock != nil {
		_ = a.hubLock.Release()
		a.hubLock = nil
	}
	return err
}

func (a *App) authenticateRequest(r *http.Request, tool string) (owner bool, caller string, ok bool) {
	authHdr := r.Header.Get("Authorization")
	expected := "Bearer " + a.Token
	if subtle.ConstantTimeCompare([]byte(authHdr), []byte(expected)) == 1 {
		return true, "", true
	}
	if tool != "mcp" && a.Dashboard.Authorized(r, tool) {
		return true, "", true
	}
	if strings.HasPrefix(authHdr, "Bearer ") {
		if sid, valid := a.Registry.WorkerTokens.Authenticate(strings.TrimPrefix(authHdr, "Bearer ")); valid {
			return false, sid, true
		}
	}
	return false, "", false
}

func writeJSON(w http.ResponseWriter, status int, payload any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	data, err := secrets.RedactJSON(payload, false)
	if err != nil {
		_, _ = w.Write([]byte(`{"ok":false,"error":"encoding error"}`))
		return
	}
	_, _ = w.Write(bytes.TrimSuffix(data, []byte("\n")))
}

func matchRoute(method, path string) (tool string, pathKey string, pathVal string) {
	switch {
	case method == http.MethodGet && path == "/v1/health":
		return "health", "", ""
	case method == http.MethodPost && path == "/v1/ui/login-code":
		return "create_ui_login", "", ""
	case method == http.MethodGet && path == "/v1/approvals":
		return "list_approvals", "", ""
	case method == http.MethodPost && approveRe.MatchString(path):
		return "approve_approval", "approval_id", approveRe.FindStringSubmatch(path)[1]
	case method == http.MethodPost && denyRe.MatchString(path):
		return "deny_approval", "approval_id", denyRe.FindStringSubmatch(path)[1]
	case method == http.MethodPut && path == "/v1/remote/public-url":
		return "set_remote_public_url", "", ""
	case method == http.MethodDelete && path == "/v1/remote/public-url":
		return "clear_remote_public_url", "", ""
	case method == http.MethodGet && path == "/v1/remote":
		return "get_remote_status", "", ""
	case method == http.MethodGet && path == "/v1/agents":
		return "list_agents", "", ""
	case method == http.MethodPut && path == "/v1/preferences":
		return "set_preferences", "", ""
	case method == http.MethodPost && path == "/v1/tasks":
		return "dispatch_task", "", ""
	case method == http.MethodGet && taskWaitRe.MatchString(path):
		return "wait_task", "task_id", taskWaitRe.FindStringSubmatch(path)[1]
	case method == http.MethodGet && taskResultRe.MatchString(path):
		return "get_result", "task_id", taskResultRe.FindStringSubmatch(path)[1]
	case method == http.MethodPost && taskCancelRe.MatchString(path):
		return "cancel_task", "task_id", taskCancelRe.FindStringSubmatch(path)[1]
	case method == http.MethodGet && taskCheckRe.MatchString(path):
		return "check_task", "task_id", taskCheckRe.FindStringSubmatch(path)[1]
	case method == http.MethodGet && path == "/v1/sessions":
		return "list_sessions", "", ""
	case method == http.MethodGet && sessTransRe.MatchString(path):
		return "get_transcript", "session_id", sessTransRe.FindStringSubmatch(path)[1]
	case method == http.MethodDelete && sessDelRe.MatchString(path):
		return "end_session", "session_id", sessDelRe.FindStringSubmatch(path)[1]
	case method == http.MethodPost && agentInvRe.MatchString(path):
		return "invoke", "agent", agentInvRe.FindStringSubmatch(path)[1]
	}
	return "", "", ""
}

func (a *App) serveHTTP(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path == "/mcp" {
		_, _, ok := a.authenticateRequest(r, "mcp")
		if !ok {
			writeJSON(w, http.StatusUnauthorized, service.ErrorTyped("PermissionError", "invalid bearer token"))
			return
		}
		// H5: cap MCP request body size at 4 MiB.
		r.Body = http.MaxBytesReader(w, r.Body, maxHubBodyBytes)
		a.mcpHandler.ServeHTTP(w, r)
		return
	}
	if r.URL.Path == "/ui" || strings.HasPrefix(r.URL.Path, "/ui/") {
		a.Dashboard.ServeHTTP(w, r)
		return
	}
	tool, pathKey, pathVal := matchRoute(r.Method, r.URL.Path)
	if tool == "" {
		http.NotFound(w, r)
		return
	}
	_, caller, ok := a.authenticateRequest(r, tool)
	if !ok {
		writeJSON(w, http.StatusUnauthorized, service.ErrorTyped("PermissionError", "invalid bearer token"))
		return
	}
	if caller != "" && !workerAllowedTools[tool] {
		writeJSON(w, http.StatusForbidden, service.ErrorTyped("PermissionError", "worker token cannot access this tool"))
		return
	}
	if tool == "health" {
		writeJSON(w, http.StatusOK, map[string]any{"ok": true})
		return
	}
	if tool == "create_ui_login" {
		res, err := a.Dashboard.Issue(r)
		if err != nil {
			writeJSON(w, http.StatusBadRequest, service.ErrorTyped("ValueError", err.Error()))
			return
		}
		// One-time abu_ code must reach the authenticated loopback admin caller unredacted
		// (only its SHA-256 digest is stored in memory, never written to disk or logs).
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		enc := json.NewEncoder(w)
		enc.SetEscapeHTML(false)
		_ = enc.Encode(res)
		return
	}

	args := map[string]any{}
	for k, vals := range r.URL.Query() {
		if len(vals) > 0 {
			args[k] = vals[0]
		}
	}
	if r.Method == http.MethodPost || r.Method == http.MethodPut {
		// H5: enforce 4 MiB body cap on Hub REST requests.
		r.Body = http.MaxBytesReader(w, r.Body, maxHubBodyBytes)
		raw, err := io.ReadAll(r.Body)
		if err != nil {
			var mbe *http.MaxBytesError
			if errors.As(err, &mbe) {
				writeJSON(w, http.StatusRequestEntityTooLarge, service.ErrorTyped("ValueError", "request body too large"))
				return
			}
			writeJSON(w, http.StatusBadRequest, service.ErrorTyped("ValueError", "failed to read request body"))
			return
		}
		if caller != "" {
			tok := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
			if curCaller, valid := a.Registry.WorkerTokens.Authenticate(tok); !valid || curCaller != caller {
				writeJSON(w, http.StatusUnauthorized, service.ErrorTyped("PermissionError", "invalid bearer token"))
				return
			}
		}
		if len(bytes.TrimSpace(raw)) > 0 {
			var parsed any
			dec := json.NewDecoder(bytes.NewReader(raw))
			dec.UseNumber()
			if err := dec.Decode(&parsed); err != nil {
				writeJSON(w, http.StatusBadRequest, service.ErrorTyped("ValueError", "invalid JSON body"))
				return
			}
			var trailing any
			if err := dec.Decode(&trailing); err != io.EOF {
				writeJSON(w, http.StatusBadRequest, service.ErrorTyped("ValueError", "invalid JSON body"))
				return
			}
			bodyMap, ok := parsed.(map[string]any)
			if !ok || bodyMap == nil {
				writeJSON(w, http.StatusBadRequest, service.ErrorTyped("ValueError", "JSON object body required"))
				return
			}
			for k, v := range bodyMap {
				args[k] = v
			}
		}
	}
	if pathKey != "" {
		args[pathKey] = pathVal
	}
	if _, hasRaw := args["callback_secret"]; hasRaw {
		writeJSON(w, http.StatusBadRequest, service.ErrorTyped("ValueError", "raw callback_secret is not accepted; use callback_secret_name from the keyring"))
		return
	}

	// Enforce worker-token scoping.
	if caller != "" {
		if v, exists := args["callback_secret_name"]; exists && v != nil {
			writeJSON(w, http.StatusForbidden, service.ErrorTyped("PermissionError", "callback_secret_name is admin-only"))
			return
		}
		if tool == "check_task" || tool == "wait_task" || tool == "get_result" || tool == "cancel_task" {
			tid, _ := args["task_id"].(string)
			t := a.Registry.GetTask(tid)
			if t == nil || model.Deref(t.CallerSessionID) != caller {
				writeJSON(w, http.StatusForbidden, service.ErrorTyped("PermissionError", "task is not owned by caller"))
				return
			}
		}
		if tool == "get_transcript" || ((tool == "dispatch_task" || tool == "invoke") && args["session_id"] != nil) {
			sidPtr, serr := optStringStrict(args["session_id"], "session_id")
			if serr != nil {
				writeJSON(w, http.StatusBadRequest, service.ErrorTyped("ValueError", serr.Error()))
				return
			}
			sid := model.Deref(sidPtr)
			s := a.Registry.GetSession(sid)
			if sid != caller && (s == nil || model.Deref(s.CallerSessionID) != caller) {
				writeJSON(w, http.StatusForbidden, service.ErrorTyped("PermissionError", "session is not owned by caller"))
				return
			}
			if tool == "get_transcript" && sid == caller {
				writeJSON(w, http.StatusForbidden, service.ErrorTyped("PermissionError", "session is not owned by caller"))
				return
			}
		}
	}

	depth := 0
	if caller != "" && (tool == "dispatch_task" || tool == "invoke") {
		cs := a.Registry.GetSession(caller)
		if cs == nil {
			writeJSON(w, http.StatusBadRequest, service.ErrorTyped("ValueError", "unknown caller session"))
			return
		}
		sidPtr, serr := optStringStrict(args["session_id"], "session_id")
		if serr != nil {
			writeJSON(w, http.StatusBadRequest, service.ErrorTyped("ValueError", serr.Error()))
			return
		}
		if sidPtr != nil && *sidPtr == caller {
			writeJSON(w, http.StatusBadRequest, service.ErrorTyped("ValueError", "cannot dispatch into caller session"))
			return
		}
		if ct := a.Registry.BusyTask(caller); ct != nil && ct.NotificationSourceTaskID != nil {
			args["notify_caller"] = false
			delete(args, "callback_url")
			delete(args, "callback_secret_name")
		}
		depth = cs.CallDepth + 1
		if depth > a.Registry.Config.Hub.MaxDepth {
			writeJSON(w, http.StatusBadRequest, service.ErrorTyped("ValueError", "hub max_depth exceeded"))
			return
		}
	}

	ctx := workenv.WithHubWorkerContext(r.Context(), map[string]string{"AGENT_BRIDGE_HUB_URL": a.URL})
	ctx = workenv.WithCallDepth(ctx, depth)
	if caller != "" {
		ctx = workenv.WithCallerSession(ctx, caller)
	}

	var result map[string]any
	switch tool {
	case "list_approvals":
		result = a.Gateway.ListApprovals()
	case "get_remote_status":
		result = a.Gateway.StatusSnapshot()
	case "set_remote_public_url":
		pu, perr := optStringStrict(args["public_url"], "public_url")
		if perr != nil || pu == nil {
			result = service.ErrorTyped("ValueError", "public_url must be a string")
		} else {
			res, err := a.Gateway.SetPublicURL(*pu)
			if err != nil {
				result = service.ErrorTyped("ValueError", err.Error())
			} else {
				result = res
			}
		}
	case "clear_remote_public_url":
		result = a.Gateway.ClearPublicURL()
	case "approve_approval", "deny_approval":
		aid, _ := args["approval_id"].(string)
		res, err := a.Gateway.Decide(aid, tool == "approve_approval")
		if err != nil {
			result = service.ErrorTyped("ValueError", err.Error())
		} else {
			result = res
		}
	case "list_agents":
		result = a.localSvc.ListAgents(ctx)
	case "set_preferences":
		mPtr, merr := optStringStrict(args["mode"], "mode")
		iPtr, ierr := optStringStrict(args["instructions"], "instructions")
		if merr != nil {
			result = service.ErrorTyped("ValueError", merr.Error())
		} else if ierr != nil {
			result = service.ErrorTyped("ValueError", ierr.Error())
		} else {
			result = a.localSvc.SetPreferences(ctx, mPtr, iPtr)
		}
	case "dispatch_task":
		dargs, err := parseDispatchArgs(args)
		if err != nil {
			result = service.ErrorTyped("ValueError", err.Error())
		} else {
			result = a.localSvc.DispatchTask(ctx, dargs)
		}
	case "invoke":
		timeout, err := optFloat(args["timeout_sec"])
		if err != nil {
			writeJSON(w, http.StatusBadRequest, service.ErrorTyped("ValueError", err.Error()))
			return
		}
		if timeout != nil && *timeout < 0 {
			writeJSON(w, http.StatusBadRequest, service.ErrorTyped("ValueError", "timeout_sec must be non-negative"))
			return
		}
		dargs, err := parseDispatchArgs(args)
		if err != nil {
			writeJSON(w, http.StatusBadRequest, service.ErrorTyped("ValueError", err.Error()))
			return
		}
		dispatched := a.localSvc.DispatchTask(ctx, dargs)
		if ok, _ := dispatched["ok"].(bool); !ok {
			writeJSON(w, http.StatusBadRequest, dispatched)
			return
		}
		tid, _ := dispatched["task_id"].(string)
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("X-Agent-Bridge-Task-Id", tid)
		w.WriteHeader(http.StatusOK)
		flusher, _ := w.(http.Flusher)
		resCh := make(chan map[string]any, 1)
		go func() {
			resCh <- service.WaitForResult(ctx, a.localSvc, tid, timeout, nil)
		}()
		ticker := time.NewTicker(15 * time.Second)
		defer ticker.Stop()
		for {
			select {
			case res := <-resCh:
				data, _ := secrets.RedactJSON(res, false)
				_, _ = w.Write(bytes.TrimSuffix(data, []byte("\n")))
				if flusher != nil {
					flusher.Flush()
				}
				return
			case <-ticker.C:
				_, _ = w.Write([]byte(" "))
				if flusher != nil {
					flusher.Flush()
				}
			case <-r.Context().Done():
				return
			}
		}
	case "check_task":
		tid, _ := args["task_id"].(string)
		result = a.localSvc.CheckTask(ctx, tid)
	case "wait_task":
		tid, _ := args["task_id"].(string)
		timeout := model.DefaultWaitSec
		if tf, err := optFloat(args["timeout_sec"]); err != nil {
			result = service.ErrorTyped("ValueError", err.Error())
		} else {
			if tf != nil {
				timeout = *tf
			}
			result = a.localSvc.WaitTask(ctx, tid, timeout)
		}
	case "get_result":
		tid, _ := args["task_id"].(string)
		cursor, cerr := optInt(args["cursor"], 0)
		maxChars, merr := optInt(args["max_chars"], registry.ResultPageMaxChars)
		if cerr != nil {
			result = service.ErrorTyped("ValueError", cerr.Error())
		} else if merr != nil {
			result = service.ErrorTyped("ValueError", merr.Error())
		} else {
			result = a.localSvc.GetResult(ctx, tid, cursor, maxChars)
		}
	case "cancel_task":
		tid, _ := args["task_id"].(string)
		result = a.localSvc.CancelTask(ctx, tid)
	case "list_sessions":
		activeOnly := false
		if v, exists := args["active_only"]; exists {
			switch x := v.(type) {
			case bool:
				activeOnly = x
			case string:
				if x != "true" && x != "false" {
					writeJSON(w, http.StatusBadRequest, service.ErrorTyped("ValueError", "active_only must be true or false"))
					return
				}
				activeOnly = x == "true"
			default:
				writeJSON(w, http.StatusBadRequest, service.ErrorTyped("ValueError", "active_only must be true or false"))
				return
			}
		}
		result = a.localSvc.ListSessions(ctx, activeOnly)
	case "get_transcript":
		sid, _ := args["session_id"].(string)
		offset, oerr := optInt(args["offset"], 0)
		limit, lerr := optInt(args["limit"], 50)
		kindsPtr, kerr := optStringStrict(args["kinds"], "kinds")
		if oerr != nil {
			result = service.ErrorTyped("ValueError", oerr.Error())
		} else if lerr != nil {
			result = service.ErrorTyped("ValueError", lerr.Error())
		} else if kerr != nil {
			result = service.ErrorTyped("ValueError", kerr.Error())
		} else {
			result = a.localSvc.GetTranscript(ctx, sid, offset, limit, kindsPtr)
		}
	case "end_session":
		sid, _ := args["session_id"].(string)
		result = a.localSvc.EndSession(ctx, sid)
	}

	status := http.StatusOK
	if ok, _ := result["ok"].(bool); !ok {
		status = http.StatusBadRequest
	}
	writeJSON(w, status, result)
}

// hubContextService injects AGENT_BRIDGE_HUB_URL for admin Streamable HTTP MCP calls.
type hubContextService struct {
	app *App
}

func (s *hubContextService) withCtx(ctx context.Context) context.Context {
	return workenv.WithHubWorkerContext(ctx, map[string]string{"AGENT_BRIDGE_HUB_URL": s.app.URL})
}
func (s *hubContextService) ListAgents(ctx context.Context) map[string]any {
	return s.app.localSvc.ListAgents(s.withCtx(ctx))
}
func (s *hubContextService) SetPreferences(ctx context.Context, m, i *string) map[string]any {
	return s.app.localSvc.SetPreferences(s.withCtx(ctx), m, i)
}
func (s *hubContextService) DispatchTask(ctx context.Context, a registry.DispatchArgs) map[string]any {
	return s.app.localSvc.DispatchTask(s.withCtx(ctx), a)
}
func (s *hubContextService) WaitTask(ctx context.Context, id string, t float64) map[string]any {
	return s.app.localSvc.WaitTask(s.withCtx(ctx), id, t)
}
func (s *hubContextService) CheckTask(ctx context.Context, id string) map[string]any {
	return s.app.localSvc.CheckTask(s.withCtx(ctx), id)
}
func (s *hubContextService) GetResult(ctx context.Context, id string, c, m int) map[string]any {
	return s.app.localSvc.GetResult(s.withCtx(ctx), id, c, m)
}
func (s *hubContextService) GetTranscript(ctx context.Context, sid string, o, l int, k *string) map[string]any {
	return s.app.localSvc.GetTranscript(s.withCtx(ctx), sid, o, l, k)
}
func (s *hubContextService) CancelTask(ctx context.Context, id string) map[string]any {
	return s.app.localSvc.CancelTask(s.withCtx(ctx), id)
}
func (s *hubContextService) ListSessions(ctx context.Context, a bool) map[string]any {
	return s.app.localSvc.ListSessions(s.withCtx(ctx), a)
}
func (s *hubContextService) EndSession(ctx context.Context, sid string) map[string]any {
	return s.app.localSvc.EndSession(s.withCtx(ctx), sid)
}

// workerScopedService enforces abw_ worker token isolation on Streamable HTTP /mcp calls
// and re-verifies token liveness before every tool execution (C1/H5).
type workerScopedService struct {
	app      *App
	caller   string
	rawToken string
}

func (w *workerScopedService) verifyActive() map[string]any {
	curCaller, valid := w.app.Registry.WorkerTokens.Authenticate(w.rawToken)
	if !valid || curCaller != w.caller {
		return service.ErrorTyped("PermissionError", "invalid bearer token")
	}
	return nil
}

func (w *workerScopedService) ownsTask(taskID string) bool {
	t := w.app.Registry.GetTask(taskID)
	return t != nil && model.Deref(t.CallerSessionID) == w.caller
}
func (w *workerScopedService) ListAgents(ctx context.Context) map[string]any {
	if errRes := w.verifyActive(); errRes != nil {
		return errRes
	}
	return w.app.localSvc.ListAgents(ctx)
}
func (w *workerScopedService) SetPreferences(_ context.Context, _, _ *string) map[string]any {
	return service.ErrorTyped("PermissionError", "worker token cannot access this tool")
}
func (w *workerScopedService) ListSessions(_ context.Context, _ bool) map[string]any {
	return service.ErrorTyped("PermissionError", "worker token cannot access this tool")
}
func (w *workerScopedService) EndSession(_ context.Context, _ string) map[string]any {
	return service.ErrorTyped("PermissionError", "worker token cannot access this tool")
}
func (w *workerScopedService) DispatchTask(ctx context.Context, args registry.DispatchArgs) map[string]any {
	if errRes := w.verifyActive(); errRes != nil {
		return errRes
	}
	if args.CallbackSecretName != nil {
		return service.ErrorTyped("PermissionError", "callback_secret_name is admin-only")
	}
	cs := w.app.Registry.GetSession(w.caller)
	if cs == nil {
		return service.ErrorTyped("ValueError", "unknown caller session")
	}
	if args.SessionID != nil {
		if *args.SessionID == w.caller {
			return service.ErrorTyped("ValueError", "cannot dispatch into caller session")
		}
		target := w.app.Registry.GetSession(*args.SessionID)
		if target == nil || model.Deref(target.CallerSessionID) != w.caller {
			return service.ErrorTyped("PermissionError", "session is not owned by caller")
		}
	}
	depth := cs.CallDepth + 1
	if depth > w.app.Registry.Config.Hub.MaxDepth {
		return service.ErrorTyped("ValueError", "hub max_depth exceeded")
	}
	if ct := w.app.Registry.BusyTask(w.caller); ct != nil && ct.NotificationSourceTaskID != nil {
		args.NotifyCaller = false
		args.CallbackURL = nil
		args.CallbackSecretName = nil
	}
	c := w.caller
	args.CallerSessionID = &c
	ctx = workenv.WithHubWorkerContext(ctx, map[string]string{"AGENT_BRIDGE_HUB_URL": w.app.URL})
	ctx = workenv.WithCallerSession(ctx, w.caller)
	ctx = workenv.WithCallDepth(ctx, depth)
	return w.app.localSvc.DispatchTask(ctx, args)
}
func (w *workerScopedService) WaitTask(ctx context.Context, id string, t float64) map[string]any {
	if errRes := w.verifyActive(); errRes != nil {
		return errRes
	}
	if !w.ownsTask(id) {
		return service.ErrorTyped("PermissionError", "task is not owned by caller")
	}
	return w.app.localSvc.WaitTask(ctx, id, t)
}
func (w *workerScopedService) CheckTask(ctx context.Context, id string) map[string]any {
	if errRes := w.verifyActive(); errRes != nil {
		return errRes
	}
	if !w.ownsTask(id) {
		return service.ErrorTyped("PermissionError", "task is not owned by caller")
	}
	return w.app.localSvc.CheckTask(ctx, id)
}
func (w *workerScopedService) GetResult(ctx context.Context, id string, c, m int) map[string]any {
	if errRes := w.verifyActive(); errRes != nil {
		return errRes
	}
	if !w.ownsTask(id) {
		return service.ErrorTyped("PermissionError", "task is not owned by caller")
	}
	return w.app.localSvc.GetResult(ctx, id, c, m)
}
func (w *workerScopedService) CancelTask(ctx context.Context, id string) map[string]any {
	if errRes := w.verifyActive(); errRes != nil {
		return errRes
	}
	if !w.ownsTask(id) {
		return service.ErrorTyped("PermissionError", "task is not owned by caller")
	}
	return w.app.localSvc.CancelTask(ctx, id)
}
func (w *workerScopedService) GetTranscript(ctx context.Context, sid string, o, l int, k *string) map[string]any {
	if errRes := w.verifyActive(); errRes != nil {
		return errRes
	}
	s := w.app.Registry.GetSession(sid)
	if sid == w.caller || s == nil || model.Deref(s.CallerSessionID) != w.caller {
		return service.ErrorTyped("PermissionError", "session is not owned by caller")
	}
	return w.app.localSvc.GetTranscript(ctx, sid, o, l, k)
}

func parseDispatchArgs(args map[string]any) (registry.DispatchArgs, error) {
	agentPtr, err := optStringStrict(args["agent"], "agent")
	if err != nil {
		return registry.DispatchArgs{}, err
	}
	if agentPtr == nil || *agentPtr == "" {
		return registry.DispatchArgs{}, errors.New("agent is required")
	}
	if _, hasMsg := args["message"]; !hasMsg {
		return registry.DispatchArgs{}, errors.New("message is required")
	}
	msgPtr, err := optStringStrict(args["message"], "message")
	if err != nil || msgPtr == nil {
		return registry.DispatchArgs{}, errors.New("message must be a string")
	}
	cwdPtr, err := optStringStrict(args["cwd"], "cwd")
	if err != nil {
		return registry.DispatchArgs{}, err
	}
	sidPtr, err := optStringStrict(args["session_id"], "session_id")
	if err != nil {
		return registry.DispatchArgs{}, err
	}
	modelPtr, err := optStringStrict(args["model"], "model")
	if err != nil {
		return registry.DispatchArgs{}, err
	}
	effortPtr, err := optStringStrict(args["effort"], "effort")
	if err != nil {
		return registry.DispatchArgs{}, err
	}
	titlePtr, err := optStringStrict(args["title"], "title")
	if err != nil {
		return registry.DispatchArgs{}, err
	}
	reqIDPtr, err := optStringStrict(args["request_id"], "request_id")
	if err != nil {
		return registry.DispatchArgs{}, err
	}
	repoPtr, err := optStringStrict(args["repo"], "repo")
	if err != nil {
		return registry.DispatchArgs{}, err
	}
	refPtr, err := optStringStrict(args["ref"], "ref")
	if err != nil {
		return registry.DispatchArgs{}, err
	}
	cbURLPtr, err := optStringStrict(args["callback_url"], "callback_url")
	if err != nil {
		return registry.DispatchArgs{}, err
	}
	cbSecretPtr, err := optStringStrict(args["callback_secret_name"], "callback_secret_name")
	if err != nil {
		return registry.DispatchArgs{}, err
	}
	userReq, err := optBoolStrict(args["user_requested"], "user_requested")
	if err != nil {
		return registry.DispatchArgs{}, err
	}
	notifyCaller, err := optBoolStrict(args["notify_caller"], "notify_caller")
	if err != nil {
		return registry.DispatchArgs{}, err
	}
	return registry.DispatchArgs{
		Agent:              *agentPtr,
		Message:            *msgPtr,
		Cwd:                cwdPtr,
		SessionID:          sidPtr,
		Model:              modelPtr,
		Effort:             effortPtr,
		Title:              titlePtr,
		UserRequested:      userReq,
		RequestID:          reqIDPtr,
		Repo:               repoPtr,
		Ref:                refPtr,
		NotifyCaller:       notifyCaller,
		CallbackURL:        cbURLPtr,
		CallbackSecretName: cbSecretPtr,
	}, nil
}

func optStringStrict(v any, field string) (*string, error) {
	if v == nil {
		return nil, nil
	}
	s, ok := v.(string)
	if !ok {
		return nil, fmt.Errorf("%s must be a string", field)
	}
	return &s, nil
}

func optBoolStrict(v any, field string) (bool, error) {
	if v == nil {
		return false, nil
	}
	switch x := v.(type) {
	case bool:
		return x, nil
	case string:
		if strings.EqualFold(x, "true") {
			return true, nil
		}
		if strings.EqualFold(x, "false") {
			return false, nil
		}
		return false, fmt.Errorf("%s must be a boolean", field)
	default:
		return false, fmt.Errorf("%s must be a boolean", field)
	}
}

func optBool(v any) bool {
	switch x := v.(type) {
	case bool:
		return x
	case string:
		return strings.EqualFold(x, "true")
	default:
		return false
	}
}

func optInt(v any, def int) (int, error) {
	if v == nil {
		return def, nil
	}
	switch x := v.(type) {
	case json.Number:
		if i, err := x.Int64(); err == nil {
			return int(i), nil
		}
		return 0, fmt.Errorf("invalid integer %q", x.String())
	case float64:
		if math.IsNaN(x) || math.IsInf(x, 0) || x != math.Trunc(x) {
			return 0, errors.New("invalid integer parameter")
		}
		return int(x), nil
	case int:
		return x, nil
	case int64:
		return int(x), nil
	case string:
		i, err := strconv.Atoi(x)
		if err != nil {
			return 0, fmt.Errorf("invalid integer %q", x)
		}
		return i, nil
	default:
		return 0, errors.New("invalid integer parameter")
	}
}

func optFloat(v any) (*float64, error) {
	if v == nil {
		return nil, nil
	}
	switch x := v.(type) {
	case json.Number:
		f, err := x.Float64()
		if err != nil || math.IsNaN(f) || math.IsInf(f, 0) {
			return nil, fmt.Errorf("invalid finite float %q", x.String())
		}
		return &f, nil
	case float64:
		if math.IsNaN(x) || math.IsInf(x, 0) {
			return nil, errors.New("float parameter must be finite")
		}
		cp := x
		return &cp, nil
	case int:
		f := float64(x)
		return &f, nil
	case int64:
		f := float64(x)
		return &f, nil
	case string:
		f, err := strconv.ParseFloat(x, 64)
		if err != nil || math.IsNaN(f) || math.IsInf(f, 0) {
			return nil, fmt.Errorf("invalid finite float %q", x)
		}
		return &f, nil
	default:
		return nil, errors.New("invalid float parameter")
	}
}

func toFloat(v any) float64 {
	switch x := v.(type) {
	case float64:
		return x
	case int:
		return float64(x)
	case json.Number:
		f, _ := x.Float64()
		return f
	}
	return 0
}

// Serve runs the Central Hub HTTP server (and optional separate-port Remote Gateway)
// until SIGINT/SIGTERM, then gracefully shuts both down.
func Serve(ctx context.Context, host string, port *int) error {
	reg, err := registry.Create(registry.Options{RuntimeContext: "coordinator"})
	if err != nil {
		return err
	}
	if host == "" {
		host = reg.Config.Hub.Host
	}
	p := reg.Config.Hub.Port
	if port != nil {
		p = *port
	}
	if err := ValidateHost(host); err != nil {
		return err
	}
	if reg.Config.Hub.Remote.Enabled && reg.Config.Hub.Remote.Port == p {
		return errors.New("remote gateway and admin must use separate ports")
	}
	reg.Config.Hub.Port = p
	urlHost := host
	if strings.Contains(host, ":") {
		urlHost = "[" + host + "]"
	}
	origin := fmt.Sprintf("http://%s:%d", urlHost, p)
	app, err := NewApp(reg, origin, "")
	if err != nil {
		return err
	}
	if err := app.Start(ctx); err != nil {
		return err
	}
	defer func() {
		shutCtx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		defer cancel()
		_ = app.Stop(shutCtx)
	}()

	adminLn, err := net.Listen("tcp", net.JoinHostPort(host, strconv.Itoa(p)))
	if err != nil {
		return err
	}
	adminSrv := &http.Server{
		Handler:           app.Handler,
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       60 * time.Second,
		MaxHeaderBytes:    1 << 20,
	}
	errCh := make(chan error, 2)
	go func() {
		slog.Info("Agent Bridge Hub listening", "url", origin, "mcp", origin+"/mcp", "ui", origin+"/ui")
		if serr := adminSrv.Serve(adminLn); serr != nil && !errors.Is(serr, http.ErrServerClosed) {
			errCh <- serr
		}
	}()

	var gwSrv *http.Server
	if reg.Config.Hub.Remote.Enabled {
		rc := reg.Config.Hub.Remote
		gwAddr := net.JoinHostPort(rc.Host, strconv.Itoa(rc.Port))
		gwLn, lerr := net.Listen("tcp", gwAddr)
		if lerr != nil {
			_ = adminSrv.Close()
			return lerr
		}
		gwSrv = &http.Server{
			Handler:           dashboard.ApplyHeaders(app.Gateway),
			ReadHeaderTimeout: 10 * time.Second,
			IdleTimeout:       60 * time.Second,
			MaxHeaderBytes:    1 << 20,
		}
		go func() {
			slog.Info("Agent Bridge Remote Gateway listening", "addr", gwAddr)
			if serr := gwSrv.Serve(gwLn); serr != nil && !errors.Is(serr, http.ErrServerClosed) {
				errCh <- serr
			}
		}()
	}

	sigCtx, stopSig := signal.NotifyContext(ctx, os.Interrupt, syscall.SIGTERM)
	defer stopSig()

	var runErr error
	select {
	case <-sigCtx.Done():
	case runErr = <-errCh:
	}

	app.Gateway.Close()
	shutCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	_ = adminSrv.Shutdown(shutCtx)
	if gwSrv != nil {
		_ = gwSrv.Shutdown(shutCtx)
	}
	return runErr
}
