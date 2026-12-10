package cli_test

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Fei-Craft/Agent-Bridge/go-v2/internal/adapter"
	"github.com/Fei-Craft/Agent-Bridge/go-v2/internal/cli"
	"github.com/Fei-Craft/Agent-Bridge/go-v2/internal/config"
	"github.com/Fei-Craft/Agent-Bridge/go-v2/internal/hub"
	"github.com/Fei-Craft/Agent-Bridge/go-v2/internal/registry"
	"github.com/Fei-Craft/Agent-Bridge/go-v2/internal/secrets"
)

func runCLI(t *testing.T, args ...string) (int, string, string) {
	t.Helper()
	var out, errBuf bytes.Buffer
	code := cli.Run(context.Background(), args, &out, &errBuf)
	return code, out.String(), errBuf.String()
}

func TestCLIBasicSubcommandsSecretsAndInstallSkill(t *testing.T) {
	t.Setenv("AGENT_BRIDGE_NO_REAL_AGY", "1")
	mem := secrets.NewMemoryBackend()
	secrets.SetBackend(mem)
	secrets.ClearMemoryForTest()
	origPrompt := secrets.PromptFunc
	origHome := cli.UserHomeFunc
	t.Cleanup(func() {
		secrets.PromptFunc = origPrompt
		cli.UserHomeFunc = origHome
		secrets.ClearMemoryForTest()
		secrets.SetBackend(nil)
	})

	bridgeHome := t.TempDir()
	userHome := t.TempDir()
	t.Setenv("AGENT_BRIDGE_HOME", bridgeHome)
	cli.UserHomeFunc = func() (string, error) { return userHome, nil }

	// --version
	code, out, _ := runCLI(t, "--version")
	if code != 0 || !strings.HasPrefix(out, "agent-bridge ") {
		t.Fatalf("--version: code=%d out=%q", code, out)
	}
	// --help
	if code, out, _ = runCLI(t, "--help"); code != 0 || !strings.Contains(out, "migrate-v1") {
		t.Fatalf("--help: code=%d out=%q", code, out)
	}
	// --env
	if code, out, errOut := runCLI(t, "env", "--json"); code != 0 || !strings.Contains(out, "{") {
		t.Fatalf("env --json: code=%d out=%q err=%q", code, out, errOut)
	}
	// --quota (deferred unknown status hook)
	code, out, errOut := runCLI(t, "quota", "codex")
	if code != 0 || !strings.Contains(out, `"status": "unknown"`) || !strings.Contains(out, `"deferred": true`) {
		t.Fatalf("quota codex: code=%d out=%q err=%q", code, out, errOut)
	}
	// upgrade (zero Python/uv instructions)
	code, out, _ = runCLI(t, "upgrade")
	if code != 0 || strings.Contains(out, "uv tool") || !strings.Contains(out, "single standalone Go binary") {
		t.Fatalf("upgrade: code=%d out=%q", code, out)
	}
	// install-skill --all
	code, out, errOut = runCLI(t, "install-skill", "--all", "--home", userHome)
	if code != 0 || !strings.Contains(out, "installed ") {
		t.Fatalf("install-skill: code=%d out=%q err=%q", code, out, errOut)
	}
	if _, err := os.Stat(filepath.Join(userHome, ".claude", "skills", "agent-bridge", "SKILL.md")); err != nil {
		t.Fatalf("missing installed coordinator skill: %v", err)
	}
	if _, err := os.Stat(filepath.Join(userHome, ".codex", "skills", "add-worker", "SKILL.md")); err != nil {
		t.Fatalf("missing installed add-worker skill: %v", err)
	}

	// secrets set / list / delete
	secrets.PromptFunc = func(string) (string, error) { return "sk-cursor-test-1234567890", nil }
	if code, _, errOut := runCLI(t, "secrets", "set", "cursor"); code != 0 {
		t.Fatalf("secrets set: code=%d err=%q", code, errOut)
	}
	code, out, _ = runCLI(t, "secrets", "list")
	if code != 0 || !strings.Contains(out, `"cursor": true`) {
		t.Fatalf("secrets list: code=%d out=%q", code, out)
	}
	if code, _, _ = runCLI(t, "secrets", "delete", "cursor"); code != 0 {
		t.Fatalf("secrets delete: code=%d", code)
	}

	// callback-secret set / list / delete
	secrets.PromptFunc = func(string) (string, error) { return "callback-secret-at-least-32-characters-long!", nil }
	if code, _, errOut := runCLI(t, "callback-secret", "set", "ci-hook"); code != 0 {
		t.Fatalf("callback-secret set: code=%d err=%q", code, errOut)
	}
	code, out, _ = runCLI(t, "callback-secret", "list")
	if code != 0 || !strings.Contains(out, `"ci-hook"`) {
		t.Fatalf("callback-secret list: code=%d out=%q", code, out)
	}
	if code, _, _ = runCLI(t, "callback-secret", "delete", "ci-hook"); code != 0 {
		t.Fatalf("callback-secret delete: code=%d", code)
	}

	// migrate-v1 --json
	code, out, errOut = runCLI(t, "migrate-v1", "--home", bridgeHome, "--json")
	if code != 0 || !strings.Contains(out, `"config_findings"`) {
		t.Fatalf("migrate-v1: code=%d out=%q err=%q", code, out, errOut)
	}
}

func TestCLICallAskAndUIAgainstHub(t *testing.T) {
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
	t.Setenv("AGENT_BRIDGE_HOME", home)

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
	var handler http.Handler
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		handler.ServeHTTP(w, r)
	}))
	defer srv.Close()

	app, err := hub.NewApp(reg, srv.URL, "")
	if err != nil {
		t.Fatal(err)
	}
	handler = app.Handler
	if err := app.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = app.Stop(context.Background()) }()

	// call list_agents
	code, out, errOut := runCLI(t, "call", "list_agents")
	if code != 0 || !strings.Contains(out, `"backend": "hub"`) {
		t.Fatalf("call list_agents: code=%d out=%q err=%q", code, out, errOut)
	}

	// ask sync
	code, out, errOut = runCLI(t, "ask", "fake", "hello cli", "--cwd", ws, "--timeout", "5")
	if code != 0 || !strings.Contains(errOut, "task_id=") || out == "" {
		t.Fatalf("ask sync: code=%d out=%q err=%q", code, out, errOut)
	}

	// ask --async with abw_ worker token defaults notify_caller=true
	var disp map[string]any
	code, out, errOut = runCLI(t, "ask", "fake", "async test", "--cwd", ws, "--async")
	if code != 0 || json.Unmarshal([]byte(out), &disp) != nil || disp["ok"] != true {
		t.Fatalf("ask --async: code=%d out=%q err=%q", code, out, errOut)
	}

	// ui --no-open prints one-time abu_ URL
	code, out, errOut = runCLI(t, "ui", "--no-open")
	if code != 0 || !strings.Contains(out, "/ui#code=abu_") {
		t.Fatalf("ui --no-open: code=%d out=%q err=%q", code, out, errOut)
	}

	// H21: ask without --cwd defaults to current working directory, supports `--`, and `--user-requested=false`.
	code, out, errOut = runCLI(t, "ask", "fake", "--user-requested=true", "--timeout=5", "--", "--message-starting-with-dash")
	if code != 0 || !strings.Contains(out, "--message-starting-with-dash") {
		t.Fatalf("H21 ask with default cwd & -- failed: code=%d out=%q err=%q", code, out, errOut)
	}
	// M2: ask rejects NaN timeout.
	if code, _, _ = runCLI(t, "ask", "fake", "hi", "--cwd", ws, "--timeout", "NaN"); code == 0 {
		t.Fatal("M2: ask must reject NaN timeout")
	}

	// H21: call dispatch_task handles --message "--help" (not hijacked as help), --message 123 (stays string), --timeout-sec 5 (numeric).
	var invRes map[string]any
	code, out, errOut = runCLI(t, "call", "invoke_agent", "--agent", "fake", "--cwd", ws, "--message", "--help", "--timeout-sec", "5")
	if code != 0 || json.Unmarshal([]byte(out), &invRes) != nil || invRes["ok"] != true {
		t.Fatalf("H21 call with --message --help failed: code=%d out=%q err=%q", code, out, errOut)
	}
	code, out, errOut = runCLI(t, "call", "invoke_agent", "--agent", "fake", "--cwd", ws, "--message", "123", "--timeout-sec", "5")
	if code != 0 || json.Unmarshal([]byte(out), &invRes) != nil || invRes["ok"] != true {
		t.Fatalf("H21 call with numeric-looking string --message 123 failed: code=%d out=%q err=%q", code, out, errOut)
	}

	// L12: serve --help writes to stdout (exit 0) and env/quota reject unknown flags.
	if code, out, _ = runCLI(t, "serve", "--help"); code != 0 || !strings.Contains(out, "--port") {
		t.Fatalf("L12 serve --help should write to stdout: code=%d out=%q", code, out)
	}
	if code, _, _ = runCLI(t, "env", "--bogus-flag"); code == 0 {
		t.Fatal("L12 env must reject unknown flag")
	}
	if code, _, _ = runCLI(t, "quota", "--bogus-flag"); code == 0 {
		t.Fatal("L12 quota must reject unknown flag")
	}

	// H21/M14: AGENT_BRIDGE_MODE=safe maps to manual mode and blocks ask without --user-requested.
	t.Setenv("AGENT_BRIDGE_MODE", "safe")
	if code, _, _ = runCLI(t, "ask", "fake", "should fail", "--cwd", ws); code == 0 {
		t.Fatal("AGENT_BRIDGE_MODE=safe should require --user-requested")
	}
}
