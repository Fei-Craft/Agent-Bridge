package adapter_test

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Fei-Craft/Agent-Bridge/go-v2/internal/adapter"
	"github.com/Fei-Craft/Agent-Bridge/go-v2/internal/config"
	"github.com/Fei-Craft/Agent-Bridge/go-v2/internal/model"
	"github.com/Fei-Craft/Agent-Bridge/go-v2/internal/secrets"
)

// TestMain runs fake `agy` and fake `cli` subprocesses strictly via self-execution.
// Real `agy` is NEVER executed anywhere in this test suite.
func TestMain(m *testing.M) {
	switch os.Getenv("GO_WANT_ADAPTER_HELPER") {
	case "agy":
		runFakeAgy()
		os.Exit(0)
	case "cli":
		runFakeCLI()
		os.Exit(0)
	}
	os.Setenv("AGENT_BRIDGE_NO_REAL_AGY", "1")
	os.Exit(m.Run())
}

func runFakeAgy() {
	mode := os.Getenv("FAKE_AGY_MODE")
	if logPath := os.Getenv("FAKE_AGY_ARGV_LOG"); logPath != "" {
		b, _ := json.Marshal(os.Args[1:])
		_ = os.WriteFile(logPath, b, 0o600)
	}
	// Read stdin stream-json prompt
	br := bufio.NewReader(os.Stdin)
	line, _ := br.ReadString('\n')
	promptText := ""
	var req map[string]any
	if json.Unmarshal([]byte(line), &req) == nil {
		if msg, ok := req["message"].(map[string]any); ok {
			switch c := msg["content"].(type) {
			case string:
				promptText = c
			case []any:
				if len(c) > 0 {
					if blk, ok := c[0].(map[string]any); ok {
						promptText, _ = blk["text"].(string)
					}
				}
			}
		} else if t, ok := req["text"].(string); ok {
			promptText = t
		}
	}
	emit := func(v any) {
		b, _ := json.Marshal(v)
		_, _ = os.Stdout.Write(append(b, '\n'))
	}

	switch mode {
	case "echo":
		emit(map[string]any{
			"event":           "step_update",
			"conversation_id": "conv-agy-1",
			"step_update": map[string]any{
				"step_type":  "agent_response",
				"text_delta": "agy:",
			},
		})
		emit(map[string]any{
			"event":           "step_update",
			"conversation_id": "conv-agy-1",
			"step_update": map[string]any{
				"step_type":  "agent_response",
				"text_delta": promptText,
			},
		})
		emit(map[string]any{
			"event": "step_update",
			"step_update": map[string]any{
				"step_type": "tool",
				"tool_info": map[string]any{
					"name":       "write_to_file",
					"parameters": map[string]any{"TargetFile": "edited.go"},
				},
			},
		})
		emit(map[string]any{
			"event": "step_update",
			"step_update": map[string]any{
				"step_type": "tool",
				"tool_info": map[string]any{
					"name":       "view_file",
					"parameters": map[string]any{"AbsolutePath": "readonly.go"},
				},
			},
		})
		emit(map[string]any{
			"type":            "result",
			"conversation_id": "conv-agy-1",
			"result":          "agy:" + promptText,
		})

	case "recovered_tool_error":
		emit(map[string]any{
			"event":           "step_update",
			"conversation_id": "conv-agy-2",
			"step_update": map[string]any{
				"step_type":  "agent_response",
				"text_delta": "recovered answer",
			},
		})
		emit(map[string]any{
			"type":            "result",
			"conversation_id": "conv-agy-2",
			"is_error":        true,
			"error":           "invalid tool call error: codecontent is a required parameter",
		})

	case "sleep":
		emit(map[string]any{"event": "init", "conversation_id": "conv-sleep"})
		time.Sleep(30 * time.Second)

	case "flood_17mb":
		var wg sync.WaitGroup
		wg.Add(1)
		go func() {
			defer wg.Done()
			chunk := strings.Repeat("S", 64*1024)
			for w := 0; w < 17*1024*1024; w += len(chunk) {
				_, _ = os.Stderr.WriteString(chunk)
			}
			_, _ = os.Stderr.WriteString("AGY_STDERR_END")
		}()
		big := strings.Repeat("A", 17*1024*1024)
		emit(map[string]any{
			"type":            "result",
			"conversation_id": "conv-flood",
			"result":          big,
		})
		wg.Wait()
	}
}

func runFakeCLI() {
	mode := os.Getenv("FAKE_CLI_MODE")
	switch mode {
	case "text":
		fmt.Println("plain cli output:", strings.Join(os.Args[1:], " "))
	case "claude":
		fmt.Println(`{"type":"assistant","session_id":"cl-1","message":{"content":[{"type":"text","text":"claude reply"}]}}`)
		fmt.Println(`{"type":"result","session_id":"cl-1","result":"claude reply"}`)
	case "jsonl":
		fmt.Println(`{"session_id":"j-1","text":"jsonl reply"}`)
	}
}

func TestFakeAgyEchoResumeProjectReuseRecoveredErrorCancelAnd17MiBFlood(t *testing.T) {
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	cwd := t.TempDir()
	home := t.TempDir()
	argvLog := filepath.Join(t.TempDir(), "argv.json")

	cfg := &config.AgentConfig{
		Name:     "agy",
		Protocol: "antigravity",
		Command:  []string{exe},
		Env: map[string]string{
			"GO_WANT_ADAPTER_HELPER": "agy",
			"FAKE_AGY_MODE":          "echo",
			"FAKE_AGY_ARGV_LOG":      argvLog,
		},
	}
	ad := adapter.NewAgyAdapter(cfg, home, config.DefaultEnvConfig())
	sess := &model.Session{SessionID: "sa1", Agent: "agy", Cwd: cwd}
	res, err := ad.RunTurn(ctx, sess, &model.Task{TaskID: "ta1", SessionID: "sa1", Agent: "agy", Cwd: cwd, Message: "hi"})
	if err != nil {
		t.Fatalf("fake agy RunTurn: %v", err)
	}
	if res.Text != "agy:hi" {
		t.Fatalf("unexpected agy text: got %q, want %q", res.Text, "agy:hi")
	}
	if sess.NativeSessionID == nil || *sess.NativeSessionID != "conv-agy-1" {
		t.Fatalf("expected conversation_id conv-agy-1, got %v", sess.NativeSessionID)
	}
	// Mutating tool collected, read-only view_file ignored
	if !slices.Contains(res.FilesChanged, "edited.go") {
		t.Fatalf("expected edited.go in FilesChanged, got %v", res.FilesChanged)
	}
	if slices.Contains(res.FilesChanged, "readonly.go") {
		t.Fatalf("read-only view_file path leaked into FilesChanged: %v", res.FilesChanged)
	}

	// Resume passes --conversation conv-agy-1 and echoes follow-up stdin prompt
	res2, err := ad.RunTurn(ctx, sess, &model.Task{TaskID: "ta2", SessionID: "sa1", Agent: "agy", Cwd: cwd, Message: "follow"})
	if err != nil || res2.Text != "agy:follow" {
		t.Fatalf("fake agy resume failed: res=%#v err=%v", res2, err)
	}
	rawArgv, _ := os.ReadFile(argvLog)
	if !strings.Contains(string(rawArgv), "conv-agy-1") {
		t.Fatalf("expected --conversation conv-agy-1 on resume, got argv=%s", rawArgv)
	}

	// FindAgyProject reuses matching project metadata from projectsDir/*.json
	projDir := t.TempDir()
	folderURI := "file://" + filepath.ToSlash(cwd)
	if runtime.GOOS == "windows" && !strings.HasPrefix(filepath.ToSlash(cwd), "/") {
		folderURI = "file:///" + filepath.ToSlash(cwd)
	}
	meta, _ := json.Marshal(map[string]any{
		"id": "proj-abc",
		"projectResources": map[string]any{
			"resources": []any{
				map[string]any{"folderUri": folderURI},
			},
		},
	})
	if err := os.WriteFile(filepath.Join(projDir, "proj-abc.json"), meta, 0o600); err != nil {
		t.Fatal(err)
	}
	if gotProj := adapter.FindAgyProject(cwd, projDir); gotProj != "proj-abc" {
		t.Fatalf("FindAgyProject(%q, %q) = %q, want %q", cwd, projDir, gotProj, "proj-abc")
	}

	// Recovered tool-schema error on exit 0 with response
	cfgRec := &config.AgentConfig{
		Name:     "agy",
		Protocol: "antigravity",
		Command:  []string{exe},
		Env:      map[string]string{"GO_WANT_ADAPTER_HELPER": "agy", "FAKE_AGY_MODE": "recovered_tool_error"},
	}
	adRec := adapter.NewAgyAdapter(cfgRec, home, config.DefaultEnvConfig())
	resRec, err := adRec.RunTurn(ctx, &model.Session{SessionID: "sa-rec", Agent: "agy", Cwd: cwd}, &model.Task{
		TaskID: "ta-rec", SessionID: "sa-rec", Agent: "agy", Cwd: cwd, Message: "go",
	})
	if err != nil || resRec.Text != "recovered answer" || resRec.StopReason != "end_turn" || resRec.Error != "" || len(resRec.Warnings) == 0 {
		t.Fatalf("expected recovered tool-schema error to succeed with warning, got res=%#v err=%v", resRec, err)
	}

	// Cancel kills sleeping fake agy process quickly
	cfgSleep := &config.AgentConfig{
		Name:     "agy",
		Protocol: "antigravity",
		Command:  []string{exe},
		Env:      map[string]string{"GO_WANT_ADAPTER_HELPER": "agy", "FAKE_AGY_MODE": "sleep"},
	}
	adSleep := adapter.NewAgyAdapter(cfgSleep, home, config.DefaultEnvConfig())
	sleepSess := &model.Session{SessionID: "sa-slp", Agent: "agy", Cwd: cwd}
	done := make(chan struct{})
	go func() {
		defer close(done)
		_, _ = adSleep.RunTurn(ctx, sleepSess, &model.Task{
			TaskID: "ta-slp", SessionID: "sa-slp", Agent: "agy", Cwd: cwd, Message: "sleep",
		})
	}()
	time.Sleep(150 * time.Millisecond)
	_ = adSleep.Cancel(ctx, sleepSess)
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("Cancel did not terminate fake agy subprocess")
	}

	// 17 MiB single-line stderr flood + 17 MiB stdout JSON line
	cfgFlood := &config.AgentConfig{
		Name:     "agy",
		Protocol: "agy",
		Command:  []string{exe},
		Env:      map[string]string{"GO_WANT_ADAPTER_HELPER": "agy", "FAKE_AGY_MODE": "flood_17mb"},
	}
	adFlood := adapter.NewAgyAdapter(cfgFlood, home, config.DefaultEnvConfig())
	resFlood, err := adFlood.RunTurn(ctx, &model.Session{SessionID: "sa-fld", Agent: "agy", Cwd: cwd}, &model.Task{
		TaskID: "ta-fld", SessionID: "sa-fld", Agent: "agy", Cwd: cwd, Message: "flood",
	})
	if err != nil {
		t.Fatalf("fake agy 17MiB flood failed: %v", err)
	}
	if len(resFlood.Text) != 17*1024*1024 {
		t.Fatalf("fake agy 17MiB stdout truncated: %d", len(resFlood.Text))
	}
}

func TestFakeCLIAdapterAndInjectionGuard(t *testing.T) {
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	cwd := t.TempDir()
	home := t.TempDir()

	// Text parser with -- before {prompt}
	cliCfg := config.DefaultCliConfig()
	cliCfg.Parser = "text"
	cliCfg.PromptArgs = []string{"--", "{prompt}"}
	cfg := &config.AgentConfig{
		Name:     "mycli",
		Protocol: "cli",
		Command:  []string{exe},
		Cli:      cliCfg,
		Env:      map[string]string{"GO_WANT_ADAPTER_HELPER": "cli", "FAKE_CLI_MODE": "text"},
	}
	ad := adapter.NewCliAdapter(cfg, home, config.DefaultEnvConfig())
	res, err := ad.RunTurn(ctx, &model.Session{SessionID: "sc1", Agent: "mycli", Cwd: cwd}, &model.Task{
		TaskID: "tc1", SessionID: "sc1", Agent: "mycli", Cwd: cwd, Message: "--leading-dash-ok-after-double-dash",
	})
	if err != nil || !strings.Contains(res.Text, "plain cli output:") {
		t.Fatalf("CLI text adapter failed: res=%#v err=%v", res, err)
	}

	// Leading-dash prompt MUST be rejected when {prompt} is NOT preceded by `--`.
	unsafeCli := config.DefaultCliConfig()
	unsafeCli.Parser = "text"
	unsafeCli.PromptArgs = []string{"run", "{prompt}"}
	unsafeCfg := &config.AgentConfig{Name: "mycli", Protocol: "cli", Command: []string{exe}, Cli: unsafeCli}
	if _, err := adapter.BuildCliArgv(unsafeCfg, &model.Session{Cwd: cwd}, &model.Task{Message: "--inject-flag"}); err == nil {
		t.Fatal("expected leading-dash prompt without `--` separator to be rejected")
	}

	// Claude JSONL parser captures session_id and result
	claudeCli := config.DefaultCliConfig()
	claudeCli.Parser = "claude"
	claudeCli.PromptArgs = []string{"--", "{prompt}"}
	cCfg := &config.AgentConfig{
		Name:     "ccli",
		Protocol: "cli",
		Command:  []string{exe},
		Cli:      claudeCli,
		Env:      map[string]string{"GO_WANT_ADAPTER_HELPER": "cli", "FAKE_CLI_MODE": "claude"},
	}
	adC := adapter.NewCliAdapter(cCfg, home, config.DefaultEnvConfig())
	sessC := &model.Session{SessionID: "sc2", Agent: "ccli", Cwd: cwd}
	resC, err := adC.RunTurn(ctx, sessC, &model.Task{TaskID: "tc2", SessionID: "sc2", Agent: "ccli", Cwd: cwd, Message: "hi"})
	if err != nil || resC.Text != "claude reply" || sessC.NativeSessionID == nil || *sessC.NativeSessionID != "cl-1" {
		t.Fatalf("CLI claude parser failed: res=%#v nid=%v err=%v", resC, sessC.NativeSessionID, err)
	}
}

func TestCloudAdaptersCursorAndDevin(t *testing.T) {
	mem := secrets.NewMemoryBackend()
	secrets.SetBackend(mem)
	secrets.ClearMemoryForTest()
	t.Cleanup(func() {
		secrets.ClearMemoryForTest()
		secrets.SetBackend(nil)
	})
	secrets.Set("cloud:cursor", "cursor-secret-key-1234567890")
	secrets.Set("cloud:devin", "devin-secret-key-1234567890")

	// --- Cursor Cloud mock ---
	var cMu sync.Mutex
	pollCount := 0
	followAttempts := 0
	archived := false
	cursorSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		_ = body
		cMu.Lock()
		defer cMu.Unlock()
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/v1/agents":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"agent": map[string]any{"id": "ca-1", "url": "https://cursor.example/ca-1"},
				"run":   map[string]any{"id": "run-1", "status": "RUNNING"},
			})
		case r.Method == http.MethodGet && r.URL.Path == "/v1/agents/ca-1/runs/run-1":
			pollCount++
			if pollCount == 1 {
				_ = json.NewEncoder(w).Encode(map[string]any{"id": "run-1", "status": "RUNNING"})
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"id": "run-1", "status": "FINISHED",
				"result": "cursor done cursor-secret-key-1234567890",
				"git":    map[string]any{"branches": []any{map[string]any{"prUrl": "https://github.com/org/repo/pull/9"}}},
			})
		case r.Method == http.MethodGet && r.URL.Path == "/v1/agents/ca-1/usage":
			_ = json.NewEncoder(w).Encode(map[string]any{"totalUsage": map[string]any{"inputTokens": 100, "outputTokens": 50}})
		case r.Method == http.MethodPost && r.URL.Path == "/v1/agents/ca-1/runs":
			followAttempts++
			if followAttempts == 1 {
				w.WriteHeader(http.StatusConflict)
				_ = json.NewEncoder(w).Encode(map[string]any{"error": "busy"})
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"run": map[string]any{"id": "run-2", "status": "RUNNING"}})
		case r.Method == http.MethodGet && r.URL.Path == "/v1/agents/ca-1/runs/run-2":
			_ = json.NewEncoder(w).Encode(map[string]any{"id": "run-2", "status": "FINISHED", "result": "followup done"})
		case r.Method == http.MethodPost && r.URL.Path == "/v1/agents/ca-1/archive":
			archived = true
			_ = json.NewEncoder(w).Encode(map[string]any{"ok": true})
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer cursorSrv.Close()

	cCfg := &config.AgentConfig{
		Name:     "cursor-cloud",
		Protocol: "cloud",
		Cloud: &config.CloudConfig{
			Provider:        "cursor",
			BaseURL:         cursorSrv.URL,
			Repo:            model.Ptr("https://github.com/org/repo"),
			Ref:             model.Ptr("main"),
			PollIntervalSec: 0.01,
		},
	}
	cAd := adapter.NewCloudAdapter(cCfg, t.TempDir(), config.DefaultEnvConfig())
	cSess := &model.Session{SessionID: "cc-1", Agent: "cursor-cloud", Remote: map[string]any{}}
	cRes, err := cAd.RunTurn(context.Background(), cSess, &model.Task{TaskID: "ct-1", SessionID: "cc-1", Agent: "cursor-cloud", Message: "fix bug"})
	if err != nil {
		t.Fatalf("Cursor Cloud RunTurn: %v", err)
	}
	if strings.Contains(cRes.Text, "cursor-secret-key-1234567890") {
		t.Fatalf("Cursor Cloud leaked API key in result text: %q", cRes.Text)
	}
	if !strings.Contains(cRes.Text, "cursor done") {
		t.Fatalf("unexpected Cursor Cloud result: %q", cRes.Text)
	}
	// Follow-up retries 409 conflict cleanly
	cRes2, err := cAd.RunTurn(context.Background(), cSess, &model.Task{TaskID: "ct-2", SessionID: "cc-1", Agent: "cursor-cloud", Message: "follow"})
	if err != nil || cRes2.Text != "followup done" || followAttempts < 2 {
		t.Fatalf("Cursor Cloud follow-up failed: res=%#v attempts=%d err=%v", cRes2, followAttempts, err)
	}
	if err := cAd.EndSession(context.Background(), cSess); err != nil || !archived {
		t.Fatalf("Cursor Cloud archive failed: archived=%v err=%v", archived, err)
	}

	// --- Devin Cloud mock ---
	devinDeleted := false
	devinSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/v3/organizations/org-1/sessions":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"session_id": "devin-ds-1", "status": "running", "url": "https://app.devin.ai/sessions/devin-ds-1",
			})
		case r.Method == http.MethodGet && r.URL.Path == "/v3/organizations/org-1/sessions/devin-ds-1":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"session_id": "devin-ds-1", "status": "suspended", "status_detail": "waiting_for_approval",
			})
		case r.Method == http.MethodGet && r.URL.Path == "/v3/organizations/org-1/sessions/devin-ds-1/messages":
			cursor := r.URL.Query().Get("after")
			if cursor == "" {
				_ = json.NewEncoder(w).Encode(map[string]any{
					"items":         []any{map[string]any{"source": "devin", "message": "part1", "event_id": "e1"}},
					"has_next_page": true,
					"end_cursor":    "cur-1",
				})
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"items":         []any{map[string]any{"source": "devin", "message": "part2", "event_id": "e2"}},
				"has_next_page": false,
			})
		case r.Method == http.MethodDelete && r.URL.Path == "/v3/organizations/org-1/sessions/devin-ds-1":
			devinDeleted = true
			w.WriteHeader(http.StatusOK)
			_ = json.NewEncoder(w).Encode(map[string]any{"ok": true})
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer devinSrv.Close()

	dCfg := &config.AgentConfig{
		Name:     "devin-cloud",
		Protocol: "cloud",
		Cloud: &config.CloudConfig{
			Provider:        "devin",
			BaseURL:         devinSrv.URL,
			OrgID:           model.Ptr("org-1"),
			PollIntervalSec: 0.01,
		},
	}
	dAd := adapter.NewCloudAdapter(dCfg, t.TempDir(), config.DefaultEnvConfig())
	dSess := &model.Session{SessionID: "dc-1", Agent: "devin-cloud", Remote: map[string]any{}}
	dRes, err := dAd.RunTurn(context.Background(), dSess, &model.Task{
		TaskID: "dt-1", SessionID: "dc-1", Agent: "devin-cloud", Message: "investigate", Effort: model.Ptr("high"),
	})
	if err != nil {
		t.Fatalf("Devin Cloud RunTurn: %v", err)
	}
	if !strings.Contains(dRes.Text, "part2") {
		t.Fatalf("expected paginated Devin reply containing part2, got %q", dRes.Text)
	}
	if err := dAd.EndSession(context.Background(), dSess); err != nil || !devinDeleted {
		t.Fatalf("Devin EndSession DELETE failed: deleted=%v err=%v", devinDeleted, err)
	}
	if resumable, ok := dSess.Remote["resumable"].(bool); ok && resumable {
		t.Fatalf("Devin session should not be resumable after DELETE: %#v", dSess.Remote)
	}
}
