package workenv_test

import (
	"path/filepath"
	"testing"

	"github.com/Fei-Craft/Agent-Bridge/go-v2/internal/config"
	"github.com/Fei-Craft/Agent-Bridge/go-v2/internal/paths"
	"github.com/Fei-Craft/Agent-Bridge/go-v2/internal/workenv"
)

func TestParseWinInetAndPowerShellProxies(t *testing.T) {
	win := workenv.ParseWinInetProxyServer("http=127.0.0.1:7890;https=http://127.0.0.1:7891")
	if win["HTTP_PROXY"] != "http://127.0.0.1:7890" || win["HTTPS_PROXY"] != "http://127.0.0.1:7891" {
		t.Fatalf("unexpected WinInet proxy parse: %#v", win)
	}
	single := workenv.ParseWinInetProxyServer("127.0.0.1:8080")
	if single["HTTP_PROXY"] != "http://127.0.0.1:8080" || single["HTTPS_PROXY"] != "http://127.0.0.1:8080" {
		t.Fatalf("unexpected single WinInet proxy parse: %#v", single)
	}

	ps := `
function grok {
    $env:HTTP_PROXY = "http://127.0.0.1:7890"
    $env:HTTPS_PROXY = 'http://127.0.0.1:7890'
    $env:NO_PROXY = "localhost,127.0.0.1"
    & grok.exe @args
}
`
	parsed := workenv.ParsePowerShellGrokProxy(ps)
	if parsed["HTTP_PROXY"] != "http://127.0.0.1:7890" || parsed["HTTPS_PROXY"] != "http://127.0.0.1:7890" {
		t.Fatalf("unexpected PowerShell grok proxy parse: %#v", parsed)
	}
	if parsed["NO_PROXY"] != "localhost,127.0.0.1" {
		t.Fatalf("unexpected NO_PROXY: %#v", parsed)
	}
}

func TestEnvDenyPreservesExplicitAndBridgeOwnedKeys(t *testing.T) {
	cfg := config.DefaultEnvConfig()
	cfg.Deny = []string{"AWS_*", "*_SECRET*", "AGENT_BRIDGE_*"}
	cfg.Set = map[string]string{"MY_SECRET_ALLOWED": "keep-explicit"}

	explicit := workenv.ExplicitKeys(cfg, map[string]string{"AGENT_SECRET_OVERRIDE": "keep-agent"})
	env := map[string]string{
		"AWS_SECRET_ACCESS_KEY": "drop-me",
		"RANDOM_SECRET":         "drop-me-too",
		"MY_SECRET_ALLOWED":     "keep-explicit",
		"AGENT_SECRET_OVERRIDE": "keep-agent",
		paths.WorkerContextEnv:  paths.WorkerContextValue,
		"AGENT_BRIDGE_HOME":     "/tmp/home/nested",
		"AGENT_BRIDGE_HUB_URL":  "http://127.0.0.1:8765",
		"SAFE_VAR":              "ok",
	}
	filtered := workenv.EnforceEnvDeny(env, cfg, explicit)
	if _, ok := filtered["AWS_SECRET_ACCESS_KEY"]; ok {
		t.Fatal("AWS_SECRET_ACCESS_KEY should have been denied")
	}
	if _, ok := filtered["RANDOM_SECRET"]; ok {
		t.Fatal("RANDOM_SECRET should have been denied")
	}
	for _, keep := range []string{"MY_SECRET_ALLOWED", "AGENT_SECRET_OVERRIDE", paths.WorkerContextEnv, "AGENT_BRIDGE_HOME", "AGENT_BRIDGE_HUB_URL", "SAFE_VAR"} {
		if _, ok := filtered[keep]; !ok {
			t.Fatalf("expected key %q to be preserved, got %#v", keep, filtered)
		}
	}
}

func TestBuildWorkerEnvInjectsNestedWorkerContext(t *testing.T) {
	home := t.TempDir()
	envCfg := config.DefaultEnvConfig()
	env := workenv.BuildWorkerEnv(workenv.BuildOptions{
		Config:        &envCfg,
		Home:          home,
		WorkerContext: true,
		Base:          map[string]string{"PATH": "/usr/bin", "HTTPS_PROXY": "http://127.0.0.1:7890"},
	})
	if env[paths.WorkerContextEnv] != paths.WorkerContextValue {
		t.Fatalf("missing nested worker context marker: %#v", env)
	}
	wantHome := filepath.Join(paths.ResolvePath(home), paths.NestedHomeName)
	if env["AGENT_BRIDGE_HOME"] != wantHome {
		t.Fatalf("AGENT_BRIDGE_HOME = %q, want %q", env["AGENT_BRIDGE_HOME"], wantHome)
	}
	if env["HTTP_PROXY"] != "http://127.0.0.1:7890" {
		t.Fatalf("expected mirrored HTTP_PROXY, got %q", env["HTTP_PROXY"])
	}
	if env["NO_PROXY"] != workenv.DefaultNoProxy {
		t.Fatalf("expected default NO_PROXY %q, got %q", workenv.DefaultNoProxy, env["NO_PROXY"])
	}
}

func TestRedactProxyURLHidesCredentials(t *testing.T) {
	got := workenv.RedactProxyURL("http://user:pass123@proxy.example:8080")
	if got == "http://user:pass123@proxy.example:8080" || got == "" {
		t.Fatalf("proxy credentials not redacted: %q", got)
	}
}

func TestC12CaseInsensitiveEnvDenyForWindows(t *testing.T) {
	cfg := config.DefaultEnvConfig()
	cfg.Deny = []string{"AWS_*", "*_SECRET*"}
	explicit := map[string]bool{"MY_EXPLICIT_SECRET": true}

	// Windows (caseInsensitive=true): lowercase aws_secret_access_key MUST match AWS_*
	if !workenv.DeniedByPolicyForOS("aws_secret_access_key", cfg, explicit, true) {
		t.Fatal("C12: Windows case-insensitive deny failed to match lowercase aws_secret_access_key against AWS_*")
	}
	// Explicit override matches case-insensitively on Windows too
	if workenv.DeniedByPolicyForOS("my_explicit_secret", cfg, explicit, true) {
		t.Fatal("C12: explicit allowlist should match case-insensitively on Windows")
	}
	// Bridge-owned keys remain protected even with lowercase/mixed case on Windows
	if workenv.DeniedByPolicyForOS("agent_bridge_home", config.EnvConfig{Deny: []string{"AGENT_BRIDGE_*"}}, nil, true) {
		t.Fatal("C12: bridge-owned AGENT_BRIDGE_HOME must remain exempt on Windows")
	}
	// Unix (caseInsensitive=false): lowercase aws_foo does not match uppercase AWS_*
	if workenv.DeniedByPolicyForOS("aws_foo", cfg, nil, false) {
		t.Fatal("Unix case-sensitive deny should not match aws_foo against AWS_*")
	}
}
