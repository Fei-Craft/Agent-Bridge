package mcpserver_test

import (
	"context"
	"encoding/json"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/Fei-Craft/Agent-Bridge/go-v2/internal/adapter"
	"github.com/Fei-Craft/Agent-Bridge/go-v2/internal/config"
	"github.com/Fei-Craft/Agent-Bridge/go-v2/internal/mcpserver"
	"github.com/Fei-Craft/Agent-Bridge/go-v2/internal/registry"
	"github.com/Fei-Craft/Agent-Bridge/go-v2/internal/secrets"
	"github.com/Fei-Craft/Agent-Bridge/go-v2/internal/service"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

func callJSONTool(t *testing.T, cs *mcp.ClientSession, name string, args map[string]any) map[string]any {
	t.Helper()
	res, err := cs.CallTool(context.Background(), &mcp.CallToolParams{
		Name:      name,
		Arguments: args,
	})
	if err != nil {
		t.Fatalf("CallTool(%s): %v", name, err)
	}
	if res.StructuredContent != nil {
		b, _ := json.Marshal(res.StructuredContent)
		var out map[string]any
		if json.Unmarshal(b, &out) == nil {
			return out
		}
	}
	if len(res.Content) > 0 {
		if tc, ok := res.Content[0].(*mcp.TextContent); ok {
			var out map[string]any
			if json.Unmarshal([]byte(tc.Text), &out) == nil {
				return out
			}
		}
	}
	t.Fatalf("CallTool(%s) returned unexpected content: %#v", name, res)
	return nil
}

func TestAll11MCPToolsOverInMemoryTransport(t *testing.T) {
	t.Setenv("AGENT_BRIDGE_NO_REAL_AGY", "1")
	mem := secrets.NewMemoryBackend()
	secrets.SetBackend(mem)
	secrets.ClearMemoryForTest()
	t.Cleanup(func() {
		secrets.ClearMemoryForTest()
		secrets.SetBackend(nil)
	})

	home := t.TempDir()
	cwd := t.TempDir()
	cfg := &config.AppConfig{
		Hub: config.DefaultHubConfig(),
		Env: config.DefaultEnvConfig(),
		Agents: map[string]*config.AgentConfig{
			"fake": {Name: "fake", Protocol: "fake", Revivable: true},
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
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	if err := reg.Start(ctx); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = reg.Stop(context.Background()) }()

	srv := mcpserver.NewServer(service.NewLocal(reg))
	st, ct := mcp.NewInMemoryTransports()
	ss, err := srv.Connect(ctx, st, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ss.Close() }()

	var progMu sync.Mutex
	var progressSeen int
	client := mcp.NewClient(&mcp.Implementation{Name: "test-client", Version: "1.0"}, &mcp.ClientOptions{
		ProgressNotificationHandler: func(_ context.Context, _ *mcp.ProgressNotificationClientRequest) {
			progMu.Lock()
			progressSeen++
			progMu.Unlock()
		},
	})
	cs, err := client.Connect(ctx, ct, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = cs.Close() }()

	// Verify exact 11 canonical tools registered.
	listed, err := cs.ListTools(ctx, &mcp.ListToolsParams{})
	if err != nil {
		t.Fatal(err)
	}
	var gotNames []string
	for _, tool := range listed.Tools {
		gotNames = append(gotNames, tool.Name)
	}
	slices.Sort(gotNames)
	wantNames := slices.Clone(mcpserver.ToolNames)
	slices.Sort(wantNames)
	if !slices.Equal(gotNames, wantNames) {
		t.Fatalf("MCP tools mismatch:\ngot:  %v\nwant: %v", gotNames, wantNames)
	}

	// 1. list_agents
	la := callJSONTool(t, cs, "list_agents", nil)
	if ok, _ := la["ok"].(bool); !ok {
		t.Fatalf("list_agents failed: %#v", la)
	}
	// 2. set_preferences
	sp := callJSONTool(t, cs, "set_preferences", map[string]any{"mode": "eager", "instructions": "prefer fake"})
	if ok, _ := sp["ok"].(bool); !ok {
		t.Fatalf("set_preferences failed: %#v", sp)
	}
	// 3. dispatch_task rejects raw callback_secret!
	bad := callJSONTool(t, cs, "dispatch_task", map[string]any{
		"agent": "fake", "message": "hi", "cwd": cwd, "callback_secret": "raw-secret-rejected",
	})
	if ok, _ := bad["ok"].(bool); ok {
		t.Fatalf("expected raw callback_secret rejected, got %#v", bad)
	}
	// 3b. dispatch_task succeeds
	dt := callJSONTool(t, cs, "dispatch_task", map[string]any{
		"agent": "fake", "message": "hello mcp", "cwd": cwd,
	})
	if ok, _ := dt["ok"].(bool); !ok {
		t.Fatalf("dispatch_task failed: %#v", dt)
	}
	tid := dt["task_id"].(string)
	sid := dt["session_id"].(string)

	// 4. wait_task
	wt := callJSONTool(t, cs, "wait_task", map[string]any{"task_id": tid, "timeout_sec": 5})
	if wt["status"] != "completed" {
		t.Fatalf("wait_task unexpected: %#v", wt)
	}
	// 5. check_task
	chk := callJSONTool(t, cs, "check_task", map[string]any{"task_id": tid})
	if chk["status"] != "completed" {
		t.Fatalf("check_task unexpected: %#v", chk)
	}
	// 6. get_result
	gr := callJSONTool(t, cs, "get_result", map[string]any{"task_id": tid, "cursor": 0, "max_chars": 1000})
	if ok, _ := gr["ok"].(bool); !ok || gr["result_text"] == "" {
		t.Fatalf("get_result unexpected: %#v", gr)
	}
	// 7. get_transcript
	gt := callJSONTool(t, cs, "get_transcript", map[string]any{"session_id": sid})
	if ok, _ := gt["ok"].(bool); !ok {
		t.Fatalf("get_transcript unexpected: %#v", gt)
	}
	// 8. invoke_agent (sync wrapper) WITH explicit MCP progressToken -> verify progress notifications fire!
	invParams := &mcp.CallToolParams{
		Meta:      mcp.Meta{"progressToken": "prog-1"},
		Name:      "invoke_agent",
		Arguments: map[string]any{"agent": "fake", "message": "sync call", "cwd": cwd, "timeout_sec": 5},
	}
	invRaw, err := cs.CallTool(ctx, invParams)
	if err != nil {
		t.Fatalf("CallTool(invoke_agent): %v", err)
	}
	var inv map[string]any
	if invRaw.StructuredContent != nil {
		b, _ := json.Marshal(invRaw.StructuredContent)
		_ = json.Unmarshal(b, &inv)
	} else if len(invRaw.Content) > 0 {
		if tc, ok := invRaw.Content[0].(*mcp.TextContent); ok {
			_ = json.Unmarshal([]byte(tc.Text), &inv)
		}
	}
	if ok, _ := inv["ok"].(bool); !ok || inv["status"] != "completed" {
		t.Fatalf("invoke_agent failed: %#v", inv)
	}
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		progMu.Lock()
		got := progressSeen
		progMu.Unlock()
		if got > 0 {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	progMu.Lock()
	gotProgress := progressSeen
	progMu.Unlock()
	if gotProgress == 0 {
		t.Fatalf("expected MCP progress notifications for invoke_agent with progressToken, got 0")
	}

	// H2: MCP tool responses must scrub remembered secrets and abh_/abw_ tokens.
	secrets.Remember("mcp-super-secret-value-9999")
	hubTok, err := secrets.GenerateToken("abh_")
	if err != nil {
		t.Fatal(err)
	}
	invSecret := callJSONTool(t, cs, "invoke_agent", map[string]any{
		"agent": "fake", "message": "echo mcp-super-secret-value-9999 " + hubTok, "cwd": cwd, "timeout_sec": 5,
	})
	rawInvSecret, _ := json.Marshal(invSecret)
	if bytesContains := string(rawInvSecret); len(bytesContains) > 0 {
		for _, leaked := range []string{"mcp-super-secret-value-9999", hubTok} {
			if containsSubstr(bytesContains, leaked) {
				t.Fatalf("MCP response leaked secret %q: %s", leaked, bytesContains)
			}
		}
	}

	// M2: Negative timeout_sec must return ValueError.
	badTimeout := callJSONTool(t, cs, "wait_task", map[string]any{"task_id": tid, "timeout_sec": -1})
	if ok, _ := badTimeout["ok"].(bool); ok || badTimeout["error_type"] != "ValueError" {
		t.Fatalf("expected ValueError for negative timeout_sec, got %#v", badTimeout)
	}

	// 9. cancel_task (on completed task returns structured payload cleanly)
	ctRes := callJSONTool(t, cs, "cancel_task", map[string]any{"task_id": tid})
	if _, hasOK := ctRes["ok"]; !hasOK {
		t.Fatalf("cancel_task missing ok key: %#v", ctRes)
	}
	// 10. list_sessions
	ls := callJSONTool(t, cs, "list_sessions", map[string]any{"active_only": false})
	if ok, _ := ls["ok"].(bool); !ok {
		t.Fatalf("list_sessions failed: %#v", ls)
	}
	// 11. end_session
	es := callJSONTool(t, cs, "end_session", map[string]any{"session_id": sid})
	if ok, _ := es["ok"].(bool); !ok {
		t.Fatalf("end_session failed: %#v", es)
	}
}

func containsSubstr(s, sub string) bool {
	if len(sub) == 0 {
		return true
	}
	for i := 0; i+len(sub) <= len(s); i++ {
		if s[i:i+len(sub)] == sub {
			return true
		}
	}
	return false
}
