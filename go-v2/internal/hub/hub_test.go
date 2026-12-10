package hub_test

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Fei-Craft/Agent-Bridge/go-v2/internal/adapter"
	"github.com/Fei-Craft/Agent-Bridge/go-v2/internal/config"
	"github.com/Fei-Craft/Agent-Bridge/go-v2/internal/hub"
	"github.com/Fei-Craft/Agent-Bridge/go-v2/internal/paths"
	"github.com/Fei-Craft/Agent-Bridge/go-v2/internal/registry"
	"github.com/Fei-Craft/Agent-Bridge/go-v2/internal/secrets"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

type bearerRoundTripper struct {
	token string
	base  http.RoundTripper
}

func (b *bearerRoundTripper) RoundTrip(r *http.Request) (*http.Response, error) {
	cp := r.Clone(r.Context())
	if b.token != "" {
		cp.Header.Set("Authorization", "Bearer "+b.token)
	}
	return b.base.RoundTrip(cp)
}

func startTestHub(t *testing.T, withRemote bool) (*hub.App, *httptest.Server, *httptest.Server, string, string) {
	t.Helper()
	t.Setenv("AGENT_BRIDGE_NO_REAL_AGY", "1")
	mem := secrets.NewMemoryBackend()
	secrets.SetBackend(mem)
	secrets.ClearMemoryForTest()
	t.Cleanup(func() {
		secrets.ClearMemoryForTest()
		secrets.SetBackend(nil)
	})

	home := t.TempDir()
	ws := t.TempDir()
	hubCfg := config.DefaultHubConfig()
	hubCfg.MaxDepth = 2
	if withRemote {
		hubCfg.Remote.Enabled = true
		hubCfg.Remote.Port = 18766
		hubCfg.Remote.RequireApproval = true
		hubCfg.Remote.RemoteCallableAgents = []string{"fake"}
		hubCfg.Remote.RemoteWorkspaces = map[string]string{"repo": ws}
		hubCfg.Remote.MaxCallsPerToken = 3
		hubCfg.Remote.MaxConcurrentPerToken = 2
		hubCfg.Remote.RateLimitPerMin = 60
	}
	cfg := &config.AppConfig{
		Hub: hubCfg,
		Env: config.DefaultEnvConfig(),
		Agents: map[string]*config.AgentConfig{
			"fake": {
				Name:                 "fake",
				Protocol:             "fake",
				Revivable:            true,
				RemoteAllowedModels:  []string{"allowed-model"},
				RemoteAllowedEfforts: []string{"low", "high"},
			},
			"cloud-caller": {
				Name:     "cloud-caller",
				Protocol: "cloud",
				Cloud:    &config.CloudConfig{Provider: "cursor", BaseURL: "https://api.cursor.com", PollIntervalSec: 1},
			},
		},
		Coordinator: config.CoordinatorConfig{Mode: "auto"},
	}
	reg, err := registry.Create(registry.Options{
		Home:           home,
		Config:         cfg,
		RuntimeContext: "coordinator",
		AdapterFactory: func(ac *config.AgentConfig, h string, _ config.EnvConfig) (adapter.Adapter, error) {
			return adapter.NewFakeAdapter(ac, h), nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}

	var handler http.Handler
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		handler.ServeHTTP(w, r)
	}))
	t.Cleanup(srv.Close)

	app, err := hub.NewApp(reg, srv.URL, "")
	if err != nil {
		t.Fatal(err)
	}
	handler = app.Handler
	if err := app.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = app.Stop(ctx)
	})

	var gwSrv *httptest.Server
	if withRemote {
		gwSrv = httptest.NewServer(app.Gateway)
		t.Cleanup(gwSrv.Close)
		if _, err := app.Gateway.SetPublicURL("https://demo.trycloudflare.com"); err != nil {
			t.Fatal(err)
		}
	}
	return app, srv, gwSrv, home, ws
}

func TestHubDiscoveryLockWorkerTokenScopingAndStreamableHTTPMCP(t *testing.T) {
	app, srv, _, home, ws := startTestHub(t, false)

	// hub.json MUST contain NO token!
	rawHub, err := os.ReadFile(paths.HubDiscoveryPath(home))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(rawHub), app.Token) || strings.Contains(string(rawHub), `"token"`) {
		t.Fatalf("hub.json leaked plaintext token: %s", rawHub)
	}

	// Discover() locates Hub via hub.json + keyring token.
	client := hub.Discover(context.Background(), home)
	if client == nil || client.URL != srv.URL {
		t.Fatalf("Discover failed: %#v", client)
	}

	// Duplicate Hub blocked by hub.lock.
	dupReg, _ := registry.Create(registry.Options{Home: home, Config: app.Registry.Config, RuntimeContext: "coordinator"})
	dupApp, _ := hub.NewApp(dupReg, srv.URL, "")
	if err := dupApp.Start(context.Background()); err == nil {
		t.Fatal("duplicate Hub must be blocked by hub.lock")
	}

	// Mint an admin task first so we can verify abw_ worker cannot read admin's tasks.
	adminDisp := client.Call(context.Background(), "dispatch_task", map[string]any{
		"agent": "fake", "message": "admin secret", "cwd": ws,
	})
	if ok, _ := adminDisp["ok"].(bool); !ok {
		t.Fatalf("admin dispatch failed: %#v", adminDisp)
	}
	adminTaskID := adminDisp["task_id"].(string)
	adminSessID := adminDisp["session_id"].(string)
	_ = client.WaitTask(context.Background(), adminTaskID, 5)

	// Issue scoped abw_ worker token for active adminSessID.
	workerTok, err := app.Registry.WorkerTokens.Issue(adminSessID)
	if err != nil || !strings.HasPrefix(workerTok, "abw_") {
		t.Fatalf("WorkerTokens.Issue: %q %v", workerTok, err)
	}
	app.Registry.WorkerTokens.SetActive(adminSessID, true)
	wClient := hub.NewClient(srv.URL, workerTok)

	// Forbidden admin tools rejected for abw_ worker token
	for _, forbidden := range []string{"set_preferences", "list_sessions", "end_session"} {
		args := map[string]any{}
		if forbidden == "end_session" {
			args["session_id"] = adminSessID
		}
		res := wClient.Call(context.Background(), forbidden, args)
		if ok, _ := res["ok"].(bool); ok {
			t.Errorf("worker token must be forbidden from %s: %#v", forbidden, res)
		}
	}
	// Ownership check: worker cannot check admin's task
	if chk := wClient.CheckTask(context.Background(), adminTaskID); chk["ok"] == true {
		t.Fatalf("worker accessed unowned admin task: %#v", chk)
	}
	// Self-session dispatch rejected
	if self := wClient.Call(context.Background(), "dispatch_task", map[string]any{
		"agent": "fake", "message": "self loop", "cwd": ws, "session_id": adminSessID,
	}); self["ok"] == true {
		t.Fatalf("worker allowed to dispatch into its own session: %#v", self)
	}
	// callback_secret_name is admin-only
	if cb := wClient.Call(context.Background(), "dispatch_task", map[string]any{
		"agent": "fake", "message": "x", "cwd": ws, "callback_secret_name": "prod",
	}); cb["ok"] == true {
		t.Fatalf("worker allowed to use callback_secret_name: %#v", cb)
	}
	// Allowed child dispatch succeeds and worker can read its own child task
	child := wClient.Call(context.Background(), "dispatch_task", map[string]any{
		"agent": "fake", "message": "child work", "cwd": ws,
	})
	if ok, _ := child["ok"].(bool); !ok {
		t.Fatalf("worker child dispatch failed: %#v", child)
	}
	childID := child["task_id"].(string)
	if w := wClient.WaitTask(context.Background(), childID, 5); w["status"] != "completed" {
		t.Fatalf("worker wait own child failed: %#v", w)
	}

	// Native Streamable HTTP MCP at /mcp:
	// 1) Unauthenticated request returns 401
	reqUnauth, _ := http.NewRequest(http.MethodPost, srv.URL+"/mcp", strings.NewReader(`{}`))
	respUnauth, err := http.DefaultClient.Do(reqUnauth)
	if err != nil {
		t.Fatal(err)
	}
	_ = respUnauth.Body.Close()
	if respUnauth.StatusCode != http.StatusUnauthorized {
		t.Fatalf("/mcp unauthenticated status = %d, want 401", respUnauth.StatusCode)
	}

	// 2) Authenticated Streamable HTTP MCP client (admin token)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	mcpClient := mcp.NewClient(&mcp.Implementation{Name: "http-test", Version: "1.0"}, nil)
	cs, err := mcpClient.Connect(ctx, &mcp.StreamableClientTransport{
		Endpoint: srv.URL + "/mcp",
		HTTPClient: &http.Client{
			Transport: &bearerRoundTripper{token: app.Token, base: http.DefaultTransport},
		},
	}, nil)
	if err != nil {
		t.Fatalf("StreamableClientTransport admin connect: %v", err)
	}
	defer func() { _ = cs.Close() }()
	tools, err := cs.ListTools(ctx, &mcp.ListToolsParams{})
	if err != nil || len(tools.Tools) != 11 {
		t.Fatalf("/mcp expected 11 tools, got %d err=%v", len(tools.Tools), err)
	}

	// 3) Revoked worker token rejected
	app.Registry.WorkerTokens.Revoke(adminSessID)
	if la := wClient.ListAgents(context.Background()); la["ok"] == true {
		t.Fatalf("revoked worker token still accepted: %#v", la)
	}
}

func TestDashboardUILoginCookieReplayLogoutAndCSP(t *testing.T) {
	app, srv, _, _, _ := startTestHub(t, false)
	admin := hub.NewClient(srv.URL, app.Token)

	// /ui serves embedded HTML with strict CSP header
	resp, err := http.Get(srv.URL + "/ui")
	if err != nil {
		t.Fatal(err)
	}
	htmlBytes, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(htmlBytes), "<html") {
		t.Fatalf("GET /ui unexpected: %d", resp.StatusCode)
	}
	if csp := resp.Header.Get("Content-Security-Policy"); csp == "" {
		t.Fatal("missing Content-Security-Policy header on /ui")
	}

	// Issue one-time abu_ login code
	issued := admin.Call(context.Background(), "create_ui_login", nil)
	if ok, _ := issued["ok"].(bool); !ok {
		t.Fatalf("create_ui_login failed: %#v", issued)
	}
	loginURL, _ := issued["url"].(string)
	_, code, hasCode := strings.Cut(loginURL, "#code=")
	if !hasCode || !strings.HasPrefix(code, "abu_") {
		t.Fatalf("expected unredacted abu_ login code in URL, got %q", loginURL)
	}

	// Exchange code -> abs_ HttpOnly SameSite=Strict cookie + per-session CSRF token
	loginBody, _ := json.Marshal(map[string]string{"code": code})
	req, _ := http.NewRequest(http.MethodPost, srv.URL+"/ui/login", bytes.NewReader(loginBody))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Agent-Bridge-UI", "1")
	req.Header.Set("Origin", srv.URL)
	lresp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	var loginPayload map[string]any
	if derr := json.NewDecoder(lresp.Body).Decode(&loginPayload); derr != nil {
		t.Fatalf("decode /ui/login response: %v", derr)
	}
	_ = lresp.Body.Close()
	if lresp.StatusCode != http.StatusOK {
		t.Fatalf("/ui/login status = %d, want 200", lresp.StatusCode)
	}
	csrfToken, _ := loginPayload["csrf_token"].(string)
	if csrfToken == "" || csrfToken == "1" {
		t.Fatalf("expected random per-session csrf_token, got %q", csrfToken)
	}
	var sessCookie *http.Cookie
	for _, c := range lresp.Cookies() {
		if strings.HasPrefix(c.Value, "abs_") {
			sessCookie = c
		}
	}
	if sessCookie == nil || !sessCookie.HttpOnly || sessCookie.SameSite != http.SameSiteStrictMode {
		t.Fatalf("unexpected UI session cookie: %#v", sessCookie)
	}

	// Replaying the one-time abu_ code MUST fail!
	reqReplay, _ := http.NewRequest(http.MethodPost, srv.URL+"/ui/login", bytes.NewReader(loginBody))
	reqReplay.Header.Set("Content-Type", "application/json")
	reqReplay.Header.Set("X-Agent-Bridge-UI", "1")
	reqReplay.Header.Set("Origin", srv.URL)
	rresp, _ := http.DefaultClient.Do(reqReplay)
	_ = rresp.Body.Close()
	if rresp.StatusCode == http.StatusOK {
		t.Fatal("replayed abu_ login code must be rejected")
	}

	// Static X-Agent-Bridge-UI: 1 MUST be rejected once logged in (M7 per-session CSRF binding).
	staticReq, _ := http.NewRequest(http.MethodGet, srv.URL+"/ui/data", nil)
	staticReq.AddCookie(sessCookie)
	staticReq.Header.Set("X-Agent-Bridge-UI", "1")
	sresp, _ := http.DefaultClient.Do(staticReq)
	_ = sresp.Body.Close()
	if sresp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("/ui/data with static header '1' status = %d, want 401", sresp.StatusCode)
	}

	// /ui/data succeeds with cookie + per-session CSRF token, rejected cross-origin
	dataReq, _ := http.NewRequest(http.MethodGet, srv.URL+"/ui/data", nil)
	dataReq.AddCookie(sessCookie)
	dataReq.Header.Set("X-Agent-Bridge-UI", csrfToken)
	dresp, _ := http.DefaultClient.Do(dataReq)
	_ = dresp.Body.Close()
	if dresp.StatusCode != http.StatusOK {
		t.Fatalf("/ui/data with valid cookie+csrf status = %d, want 200", dresp.StatusCode)
	}

	crossReq, _ := http.NewRequest(http.MethodGet, srv.URL+"/ui/data", nil)
	crossReq.AddCookie(sessCookie)
	crossReq.Header.Set("X-Agent-Bridge-UI", csrfToken)
	crossReq.Header.Set("Origin", "https://evil.example")
	cresp, _ := http.DefaultClient.Do(crossReq)
	_ = cresp.Body.Close()
	if cresp.StatusCode == http.StatusOK {
		t.Fatal("cross-origin /ui/data must be rejected")
	}

	// Logout invalidates session cookie
	outReq, _ := http.NewRequest(http.MethodPost, srv.URL+"/ui/logout", nil)
	outReq.AddCookie(sessCookie)
	outReq.Header.Set("X-Agent-Bridge-UI", csrfToken)
	outReq.Header.Set("Origin", srv.URL)
	oresp, _ := http.DefaultClient.Do(outReq)
	_ = oresp.Body.Close()

	afterReq, _ := http.NewRequest(http.MethodGet, srv.URL+"/ui/data", nil)
	afterReq.AddCookie(sessCookie)
	afterReq.Header.Set("X-Agent-Bridge-UI", csrfToken)
	aresp, _ := http.DefaultClient.Do(afterReq)
	_ = aresp.Body.Close()
	if aresp.StatusCode == http.StatusOK {
		t.Fatal("logged-out session cookie must be rejected")
	}
}

func TestRemoteGatewayApprovalDenyValidationRevocationAndAuditLog(t *testing.T) {
	app, srv, gwSrv, home, _ := startTestHub(t, true)
	admin := hub.NewClient(srv.URL, app.Token)

	// Wait for the fake cloud parent task to settle before manually issuing the
	// test abr_ token so automatic FinishTask revocation does not race the deny step.
	cloudDisp := admin.Call(context.Background(), "dispatch_task", map[string]any{
		"agent": "cloud-caller", "message": "cloud parent turn",
	})
	if ok, _ := cloudDisp["ok"].(bool); !ok {
		t.Fatalf("cloud-caller dispatch failed: %#v", cloudDisp)
	}
	cloudTaskID := cloudDisp["task_id"].(string)
	_ = admin.WaitTask(context.Background(), cloudTaskID, 5)
	cloudTask := app.Registry.GetTask(cloudTaskID)
	scope, abrTok, _, err := app.Gateway.Issue(cloudTask)
	if err != nil || !strings.HasPrefix(abrTok, "abr_") {
		t.Fatalf("Gateway.Issue: %q %v", abrTok, err)
	}

	postGW := func(body map[string]any) (*http.Response, map[string]any) {
		raw, _ := json.Marshal(body)
		req, _ := http.NewRequest(http.MethodPost, gwSrv.URL+"/v1/tasks", bytes.NewReader(raw))
		req.Header.Set("Authorization", "Bearer "+abrTok)
		req.Header.Set("Content-Type", "application/json")
		resp, rerr := http.DefaultClient.Do(req)
		if rerr != nil {
			t.Fatalf("postGW: %v", rerr)
		}
		defer func() { _ = resp.Body.Close() }()
		var out map[string]any
		_ = json.NewDecoder(resp.Body).Decode(&out)
		return resp, out
	}

	// Reject raw cwd, session_id, callback_url (400)
	for _, field := range []string{"cwd", "session_id", "callback_url"} {
		resp, _ := postGW(map[string]any{
			"agent": "fake", "workspace": "repo", "message": "hi", field: "forbidden",
		})
		if resp.StatusCode != http.StatusBadRequest {
			t.Errorf("expected 400 for forbidden field %q, got %d", field, resp.StatusCode)
		}
	}
	// Reject non-allowlisted model & effort (400)
	if resp, _ := postGW(map[string]any{"agent": "fake", "workspace": "repo", "message": "hi", "model": "evil-model"}); resp.StatusCode != http.StatusBadRequest {
		t.Errorf("expected 400 for non-allowlisted model, got %d", resp.StatusCode)
	}
	if resp, _ := postGW(map[string]any{"agent": "fake", "workspace": "repo", "message": "hi", "effort": "max"}); resp.StatusCode != http.StatusBadRequest {
		t.Errorf("expected 400 for non-allowlisted effort, got %d", resp.StatusCode)
	}
	// Reject self-call / non-callable agent (403)
	if resp, _ := postGW(map[string]any{"agent": "cloud-caller", "workspace": "repo", "message": "loop"}); resp.StatusCode != http.StatusForbidden {
		t.Errorf("expected 403 for self-call, got %d", resp.StatusCode)
	}

	// Human approval flow: APPROVE executes task
	type gwResult struct {
		status int
		body   map[string]any
	}
	approveCh := make(chan gwResult, 1)
	go func() {
		r, b := postGW(map[string]any{
			"agent": "fake", "workspace": "repo", "message": "approved call",
			"model": "allowed-model", "effort": "high", "notify_caller": false,
		})
		approveCh <- gwResult{r.StatusCode, b}
	}()
	var aprID string
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		listed := admin.Call(context.Background(), "list_approvals", nil)
		if items, ok := listed["approvals"].([]any); ok && len(items) > 0 {
			aprID = items[0].(map[string]any)["approval_id"].(string)
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if aprID == "" {
		t.Fatal("approval did not appear in Hub /v1/approvals")
	}
	admin.Call(context.Background(), "approve_approval", map[string]any{"approval_id": aprID})
	gotApprove := <-approveCh
	if gotApprove.status != http.StatusOK && gotApprove.status != http.StatusAccepted {
		t.Fatalf("approved remote call failed: status=%d body=%#v", gotApprove.status, gotApprove.body)
	}
	remoteTaskID, _ := gotApprove.body["task_id"].(string)
	if remoteTaskID == "" {
		t.Fatalf("missing task_id on approved remote response: %#v", gotApprove.body)
	}

	// Human approval flow: DENY returns 403
	denyCh := make(chan gwResult, 1)
	go func() {
		r, b := postGW(map[string]any{"agent": "fake", "workspace": "repo", "message": "denied call", "notify_caller": false})
		denyCh <- gwResult{r.StatusCode, b}
	}()
	var denyID string
	deadline = time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		listed := admin.Call(context.Background(), "list_approvals", nil)
		if items, ok := listed["approvals"].([]any); ok && len(items) > 0 {
			denyID = items[0].(map[string]any)["approval_id"].(string)
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if denyID == "" {
		t.Fatal("second approval did not appear")
	}
	admin.Call(context.Background(), "deny_approval", map[string]any{"approval_id": denyID})
	gotDeny := <-denyCh
	if gotDeny.status != http.StatusForbidden {
		t.Fatalf("denied remote call status = %d, want 403 (%#v)", gotDeny.status, gotDeny.body)
	}

	// Revoke with read-only result grace (simulating cloud turn completion):
	// new dispatch fails (401/403), reading existing task result still succeeds (200)!
	_ = admin.WaitTask(context.Background(), remoteTaskID, 5)
	app.Gateway.Revoke(scope, true)
	if resp, _ := postGW(map[string]any{"agent": "fake", "workspace": "repo", "message": "after revoke"}); resp.StatusCode != http.StatusUnauthorized && resp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected revoked abr_ token blocked on POST /v1/tasks, got %d", resp.StatusCode)
	}
	resReq, _ := http.NewRequest(http.MethodGet, gwSrv.URL+"/v1/tasks/"+remoteTaskID+"/result", nil)
	resReq.Header.Set("Authorization", "Bearer "+abrTok)
	resResp, err := http.DefaultClient.Do(resReq)
	if err != nil {
		t.Fatal(err)
	}
	_ = resResp.Body.Close()
	if resResp.StatusCode != http.StatusOK {
		t.Fatalf("expected read-only result fetch grace to return 200, got %d", resResp.StatusCode)
	}

	// remote-audit.jsonl exists, has 0600 mode on Unix, and contains zero raw abr_ token.
	auditPath := paths.RemoteAuditPath(home)
	st, err := os.Stat(auditPath)
	if err != nil {
		t.Fatalf("missing remote-audit.jsonl: %v", err)
	}
	if runtime.GOOS != "windows" && st.Mode().Perm() != 0o600 {
		t.Fatalf("remote-audit.jsonl mode = %o, want 0600", st.Mode().Perm())
	}
	auditRaw, _ := os.ReadFile(auditPath)
	if strings.Contains(string(auditRaw), abrTok) {
		t.Fatal("raw abr_ token leaked into remote-audit.jsonl")
	}
}

func TestC1H4H5H21H30M14Regressions(t *testing.T) {
	app, srv, gwSrv, _, ws := startTestHub(t, true)
	admin := hub.NewClient(srv.URL, app.Token)

	// --- C1: Streamable HTTP /mcp cross-caller session hijack & revocation ---
	mcpInit := func(token string) string {
		t.Helper()
		payload := `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-03-26","capabilities":{},"clientInfo":{"name":"t","version":"1"}}}`
		req, _ := http.NewRequest(http.MethodPost, srv.URL+"/mcp", strings.NewReader(payload))
		req.Header.Set("Authorization", "Bearer "+token)
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Accept", "application/json, text/event-stream")
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatalf("mcp initialize: %v", err)
		}
		_, _ = io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("mcp initialize status = %d, want 200", resp.StatusCode)
		}
		sid := resp.Header.Get("Mcp-Session-Id")
		if sid == "" {
			t.Fatal("expected non-empty Mcp-Session-Id header from /mcp initialize")
		}
		return sid
	}
	mcpCall := func(method, token, mcpSID, body string) int {
		t.Helper()
		var rdr io.Reader
		if body != "" {
			rdr = strings.NewReader(body)
		}
		req, _ := http.NewRequest(method, srv.URL+"/mcp", rdr)
		req.Header.Set("Authorization", "Bearer "+token)
		req.Header.Set("Mcp-Session-Id", mcpSID)
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Accept", "application/json, text/event-stream")
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatalf("mcp %s: %v", method, err)
		}
		_, _ = io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		return resp.StatusCode
	}

	// Issue two distinct worker tokens A and B.
	dA := admin.DispatchTask(context.Background(), registry.DispatchArgs{Agent: "fake", Message: "initA", Cwd: &ws})
	dB := admin.DispatchTask(context.Background(), registry.DispatchArgs{Agent: "fake", Message: "initB", Cwd: &ws})
	sessA := dA["session_id"].(string)
	sessB := dB["session_id"].(string)
	_ = admin.WaitTask(context.Background(), dA["task_id"].(string), 5)
	_ = admin.WaitTask(context.Background(), dB["task_id"].(string), 5)

	tokA, err := app.Registry.WorkerTokens.Issue(sessA)
	if err != nil {
		t.Fatal(err)
	}
	app.Registry.WorkerTokens.SetActive(sessA, true)
	tokB, err := app.Registry.WorkerTokens.Issue(sessB)
	if err != nil {
		t.Fatal(err)
	}
	app.Registry.WorkerTokens.SetActive(sessB, true)

	mcpAdminSID := mcpInit(app.Token)
	mcpWorkerASID := mcpInit(tokA)

	toolsListBody := `{"jsonrpc":"2.0","id":2,"method":"tools/list","params":{}}`
	// Worker B trying to hijack Worker A's MCP session -> 403 Forbidden.
	if st := mcpCall(http.MethodPost, tokB, mcpWorkerASID, toolsListBody); st != http.StatusForbidden {
		t.Fatalf("C1: Worker B POST with Worker A Mcp-Session-Id returned %d, want 403", st)
	}
	if st := mcpCall(http.MethodDelete, tokB, mcpWorkerASID, ""); st != http.StatusForbidden {
		t.Fatalf("C1: Worker B DELETE with Worker A Mcp-Session-Id returned %d, want 403", st)
	}
	// Worker B trying to hijack Admin's MCP session -> 403 Forbidden.
	if st := mcpCall(http.MethodPost, tokB, mcpAdminSID, toolsListBody); st != http.StatusForbidden {
		t.Fatalf("C1: Worker B POST with Admin Mcp-Session-Id returned %d, want 403", st)
	}
	// Revoking Worker A's token immediately invalidates Worker A's MCP requests (401).
	app.Registry.WorkerTokens.Revoke(sessA)
	if st := mcpCall(http.MethodPost, tokA, mcpWorkerASID, toolsListBody); st != http.StatusUnauthorized {
		t.Fatalf("C1: revoked Worker A /mcp POST returned %d, want 401", st)
	}

	// M5: Hub admin token uses abh_ prefix.
	if !strings.HasPrefix(app.Token, "abh_") {
		t.Fatalf("M5: expected Hub admin token to have abh_ prefix, got %q", app.Token)
	}

	// --- H5: Hub REST 4 MiB body cap + trailing JSON rejection ---
	bigPayload := `{"agent":"fake","message":"` + strings.Repeat("a", 4*1024*1024+128) + `"}`
	reqBig, _ := http.NewRequest(http.MethodPost, srv.URL+"/v1/tasks", strings.NewReader(bigPayload))
	reqBig.Header.Set("Authorization", "Bearer "+app.Token)
	reqBig.Header.Set("Content-Type", "application/json")
	respBig, err := http.DefaultClient.Do(reqBig)
	if err != nil {
		t.Fatal(err)
	}
	_ = respBig.Body.Close()
	if respBig.StatusCode != http.StatusRequestEntityTooLarge {
		t.Fatalf("H5: expected 413 for >4MiB Hub REST body, got %d", respBig.StatusCode)
	}

	// --- H21: Hub optFloat accepts json.Number and rejects non-string message: 123 ---
	invOK := admin.Call(context.Background(), "invoke_agent", map[string]any{
		"agent": "fake", "message": "num-timeout", "cwd": ws, "timeout_sec": 5,
	})
	if ok, _ := invOK["ok"].(bool); !ok {
		t.Fatalf("H21: invoke_agent with numeric timeout_sec failed: %#v", invOK)
	}
	reqDirectInv, _ := http.NewRequest(http.MethodPost, srv.URL+"/v1/agents/fake/invoke", strings.NewReader(`{"message":"direct-num","cwd":"`+strings.ReplaceAll(ws, `\`, `\\`)+`","timeout_sec":5}`))
	reqDirectInv.Header.Set("Authorization", "Bearer "+app.Token)
	reqDirectInv.Header.Set("Content-Type", "application/json")
	respDirectInv, err := http.DefaultClient.Do(reqDirectInv)
	if err != nil {
		t.Fatal(err)
	}
	directBody, _ := io.ReadAll(respDirectInv.Body)
	_ = respDirectInv.Body.Close()
	if respDirectInv.StatusCode != http.StatusOK || !strings.Contains(string(directBody), `"ok":true`) {
		t.Fatalf("H21: POST /v1/agents/fake/invoke with json.Number timeout_sec failed: status=%d body=%s", respDirectInv.StatusCode, directBody)
	}
	reqBadType, _ := http.NewRequest(http.MethodPost, srv.URL+"/v1/tasks", strings.NewReader(`{"agent":"fake","message":123,"cwd":"`+strings.ReplaceAll(ws, `\`, `\\`)+`"}`))
	reqBadType.Header.Set("Authorization", "Bearer "+app.Token)
	reqBadType.Header.Set("Content-Type", "application/json")
	respBadType, err := http.DefaultClient.Do(reqBadType)
	if err != nil {
		t.Fatal(err)
	}
	_ = respBadType.Body.Close()
	if respBadType.StatusCode != http.StatusBadRequest {
		t.Fatalf("H21: expected 400 for non-string message:123, got %d", respBadType.StatusCode)
	}

	// --- H30: Concurrent SetPublicURL + StatusSnapshot + GET /v1/remote under -race, and unsafe URL rejection ---
	if _, err := app.Gateway.SetPublicURL("https://evil.com'$(id)"); err == nil {
		t.Fatal("H30/M15: expected shell-metacharacter public_url rejected")
	}
	var wg sync.WaitGroup
	for i := 0; i < 6; i++ {
		wg.Add(1)
		go func(n int) {
			defer wg.Done()
			if n%2 == 0 {
				_, _ = app.Gateway.SetPublicURL("https://demo.trycloudflare.com")
			} else {
				_ = app.Gateway.StatusSnapshot()
				_ = admin.Call(context.Background(), "remote_status", nil)
			}
		}(i)
	}
	wg.Wait()

	// --- H4 + H5 (Remote Gateway): manual mode NOT bypassed when require_approval=false, trailing JSON rejected ---
	h4Home := t.TempDir()
	h4WS := t.TempDir()
	h4HubCfg := config.DefaultHubConfig()
	h4HubCfg.Remote.Enabled = true
	h4HubCfg.Remote.Port = 18767
	h4HubCfg.Remote.RequireApproval = false
	h4HubCfg.Remote.RemoteCallableAgents = []string{"fake"}
	h4HubCfg.Remote.RemoteWorkspaces = map[string]string{"repo": h4WS}
	h4HubCfg.Remote.MaxCallsPerToken = 5
	h4HubCfg.Remote.MaxConcurrentPerToken = 2
	h4HubCfg.Remote.RateLimitPerMin = 60
	h4Cfg := &config.AppConfig{
		Hub: h4HubCfg,
		Env: config.DefaultEnvConfig(),
		Agents: map[string]*config.AgentConfig{
			"fake":         {Name: "fake", Protocol: "fake", Revivable: true},
			"cloud-caller": {Name: "cloud-caller", Protocol: "cloud", Cloud: &config.CloudConfig{Provider: "cursor", BaseURL: "https://api.cursor.com", PollIntervalSec: 1}},
		},
		Coordinator: config.CoordinatorConfig{Mode: "manual"},
	}
	h4Reg, err := registry.Create(registry.Options{
		Home:           h4Home,
		Config:         h4Cfg,
		RuntimeContext: "coordinator",
		AdapterFactory: func(ac *config.AgentConfig, h string, _ config.EnvConfig) (adapter.Adapter, error) {
			return adapter.NewFakeAdapter(ac, h), nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	var h4Handler http.Handler
	h4Srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { h4Handler.ServeHTTP(w, r) }))
	defer h4Srv.Close()
	h4App, err := hub.NewApp(h4Reg, h4Srv.URL, "")
	if err != nil {
		t.Fatal(err)
	}
	h4Handler = h4App.Handler
	if err := h4App.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = h4App.Stop(context.Background()) }()
	h4GWSrv := httptest.NewServer(h4App.Gateway)
	defer h4GWSrv.Close()
	if _, err := h4App.Gateway.SetPublicURL("https://demo.trycloudflare.com"); err != nil {
		t.Fatal(err)
	}
	h4Admin := hub.NewClient(h4Srv.URL, h4App.Token)
	cloudDisp := h4Admin.DispatchTask(context.Background(), registry.DispatchArgs{Agent: "cloud-caller", Message: "cloud", UserRequested: true})
	_ = h4Admin.WaitTask(context.Background(), cloudDisp["task_id"].(string), 5)
	cloudTask := h4App.Registry.GetTask(cloudDisp["task_id"].(string))
	_, abrTok, _, err := h4App.Gateway.Issue(cloudTask)
	if err != nil {
		t.Fatal(err)
	}
	// H4: With require_approval=false + coordinator.mode="manual", remote dispatch must be blocked (400), NOT silently approved.
	gwReq, _ := http.NewRequest(http.MethodPost, h4GWSrv.URL+"/v1/tasks", strings.NewReader(`{"agent":"fake","workspace":"repo","message":"should-block"}`))
	gwReq.Header.Set("Authorization", "Bearer "+abrTok)
	gwReq.Header.Set("Content-Type", "application/json")
	gwResp, err := http.DefaultClient.Do(gwReq)
	if err != nil {
		t.Fatal(err)
	}
	gwBody, _ := io.ReadAll(gwResp.Body)
	_ = gwResp.Body.Close()
	if gwResp.StatusCode != http.StatusBadRequest {
		t.Fatalf("H4: remote call with require_approval=false bypassed manual mode: status=%d body=%s", gwResp.StatusCode, gwBody)
	}
	// H5: Trailing JSON token rejected with 400.
	gwTrailReq, _ := http.NewRequest(http.MethodPost, gwSrv.URL+"/v1/tasks", strings.NewReader(`{"agent":"fake","workspace":"repo","message":"hi"}{"extra":1}`))
	gwTrailReq.Header.Set("Authorization", "Bearer "+abrTok)
	gwTrailReq.Header.Set("Content-Type", "application/json")
	gwTrailResp, err := http.DefaultClient.Do(gwTrailReq)
	if err != nil {
		t.Fatal(err)
	}
	_ = gwTrailResp.Body.Close()
	if gwTrailResp.StatusCode != http.StatusBadRequest && gwTrailResp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("H5: expected 400 on trailing JSON in gateway, got %d", gwTrailResp.StatusCode)
	}
	gwTrailReq2, _ := http.NewRequest(http.MethodPost, h4GWSrv.URL+"/v1/tasks", strings.NewReader(`{"agent":"fake","workspace":"repo","message":"hi"}{"extra":1}`))
	gwTrailReq2.Header.Set("Authorization", "Bearer "+abrTok)
	gwTrailReq2.Header.Set("Content-Type", "application/json")
	gwTrailResp2, err := http.DefaultClient.Do(gwTrailReq2)
	if err != nil {
		t.Fatal(err)
	}
	_ = gwTrailResp2.Body.Close()
	if gwTrailResp2.StatusCode != http.StatusBadRequest {
		t.Fatalf("H5: expected 400 on trailing JSON in h4 gateway, got %d", gwTrailResp2.StatusCode)
	}

	// --- M14: hub.Client refuses 302 redirect (does not follow or forward bearer token) and handles JSON null safely ---
	var targetHit bool
	redirTarget := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		targetHit = true
		w.WriteHeader(http.StatusOK)
	}))
	defer redirTarget.Close()
	redirSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v1/agents" {
			http.Redirect(w, r, redirTarget.URL, http.StatusFound)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte("null"))
	}))
	defer redirSrv.Close()
	rc := hub.NewClient(redirSrv.URL, "abh_secret_token_must_not_be_forwarded_1234567890")
	r1 := rc.Call(context.Background(), "list_agents", nil)
	if ok, _ := r1["ok"].(bool); ok || targetHit {
		t.Fatalf("M14: hub.Client followed redirect or succeeded: targetHit=%v res=%#v", targetHit, r1)
	}
	r2 := rc.Call(context.Background(), "list_sessions", nil)
	if ok, _ := r2["ok"].(bool); ok {
		t.Fatalf("M14: expected structured error on JSON null response, got %#v", r2)
	}
}
