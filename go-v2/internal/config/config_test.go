package config_test

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/Fei-Craft/Agent-Bridge/go-v2/internal/config"
	"github.com/Fei-Craft/Agent-Bridge/go-v2/internal/model"
)

func TestBundledDefaultsCodexACPAndNativeDSH(t *testing.T) {
	home := t.TempDir()
	cfg, err := config.Load(home)
	if err != nil {
		t.Fatalf("config.Load: %v", err)
	}
	codex, err := cfg.Get("codex")
	if err != nil {
		t.Fatalf("missing codex agent: %v", err)
	}
	if codex.Protocol != "acp" || !slices.Equal(codex.Command, []string{"codex-acp"}) {
		t.Fatalf("codex should use acp/codex-acp, got protocol=%q cmd=%v", codex.Protocol, codex.Command)
	}
	dsh, err := cfg.Get("dsh")
	if err != nil {
		t.Fatalf("missing dsh agent: %v", err)
	}
	if dsh.Protocol != "acp" || !slices.Equal(dsh.Command, []string{"dsh", "--profile", "acp"}) {
		t.Fatalf("dsh should use native acp `dsh --profile acp`, got protocol=%q cmd=%v", dsh.Protocol, dsh.Command)
	}
	for _, want := range []string{"grok", "kimi", "antigravity", "claude", "opencode", "devin", "cursor", "zcode", "minimax"} {
		if _, err := cfg.Get(want); err != nil {
			t.Errorf("expected bundled agent %q: %v", want, err)
		}
	}
}

func TestV1OverlayCompatAndCorruptQuarantine(t *testing.T) {
	home := t.TempDir()
	overlay := `
[agents.codex]
protocol = "codex"
command = ["codex"]

[agents.dsh]
command = ["node", "dsh-acp-demo/index.js"]
`
	if err := os.WriteFile(filepath.Join(home, "agents.toml"), []byte(overlay), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := config.Load(home)
	if err != nil {
		t.Fatalf("expected v1 overlay compatibility, got err: %v", err)
	}
	if len(cfg.Warnings) == 0 {
		t.Fatal("expected compatibility warnings for legacy protocol=codex / dsh-acp-demo")
	}
	if cfg.Agents["codex"].Protocol != "acp" {
		t.Fatalf("legacy codex protocol should map to acp, got %q", cfg.Agents["codex"].Protocol)
	}

	if cfg.Agents["dsh"].Command[0] != "dsh" {
		t.Fatalf("legacy dsh-acp-demo wrapper should map to native dsh, got %v", cfg.Agents["dsh"].Command)
	}

	// Corrupt TOML fails closed on Load & LoadStrict, and quarantines only with QuarantineCorrupt=true.
	badHome := t.TempDir()
	badPath := filepath.Join(badHome, "agents.toml")
	if err := os.WriteFile(badPath, []byte("[agents.broken\nnot = valid = toml"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := config.Load(badHome); err == nil {
		t.Fatal("Load must fail closed on corrupt TOML")
	}
	if _, err := config.LoadStrict(badHome); err == nil {
		t.Fatal("LoadStrict should fail on corrupt TOML")
	}
	if _, err := os.Stat(badPath); err != nil {
		t.Fatal("Load/LoadStrict must not quarantine agents.toml")
	}
	cfg2, err := config.LoadWithOptions(badHome, config.LoadOptions{QuarantineCorrupt: true})
	if err != nil {
		t.Fatalf("LoadWithOptions(QuarantineCorrupt: true) should quarantine corrupt TOML and fall back to defaults: %v", err)
	}
	if len(cfg2.Warnings) == 0 {
		t.Fatal("expected warning after quarantining corrupt TOML")
	}
	matches, _ := filepath.Glob(filepath.Join(badHome, "agents.toml.corrupt-*"))
	if len(matches) != 1 {
		t.Fatalf("expected 1 quarantined file, got %v", matches)
	}
}

func TestWriteCoordinatorOverlayPreservesCommentsAndWindowsPaths(t *testing.T) {
	home := t.TempDir()
	initial := `# top user comment
[agents.custom]
protocol = "cli"
command = ["C:\\Tools\\worker.exe", "--flag"]

[coordinator]
mode = "auto" # old comment
instructions = "old"

[hub]
port = 8765
`
	cfgPath := filepath.Join(home, "agents.toml")
	if err := os.WriteFile(cfgPath, []byte(initial), 0o600); err != nil {
		t.Fatal(err)
	}
	mode := "eager"
	instr := "Use C:\\Users\\dev\\repo\nPrefer codex for Go refactors."
	if _, err := config.WriteCoordinatorOverlay(home, &mode, &instr); err != nil {
		t.Fatalf("WriteCoordinatorOverlay: %v", err)
	}
	raw, _ := os.ReadFile(cfgPath)
	text := string(raw)
	if !strings.Contains(text, "# top user comment") || !strings.Contains(text, `C:\\Tools\\worker.exe`) || !strings.Contains(text, "port = 8765") {
		t.Fatalf("WriteCoordinatorOverlay clobbered unrelated content:\n%s", text)
	}
	loaded, err := config.LoadStrict(home)
	if err != nil {
		t.Fatalf("rewritten overlay invalid TOML: %v\n%s", err, text)
	}
	if loaded.Coordinator.Mode != "eager" || loaded.Coordinator.Instructions != instr {
		t.Fatalf("unexpected reloaded coordinator: %#v", loaded.Coordinator)
	}
}

func TestRemoteSecurityValidations(t *testing.T) {
	// require_cf_access must be rejected
	home1 := t.TempDir()
	_ = os.WriteFile(filepath.Join(home1, "agents.toml"), []byte("[hub.remote]\nenabled = true\nrequire_cf_access = true\n"), 0o600)
	if _, err := config.LoadStrict(home1); err == nil {
		t.Fatal("expected require_cf_access to be rejected")
	}

	// Separate remote port required
	home2 := t.TempDir()
	_ = os.WriteFile(filepath.Join(home2, "agents.toml"), []byte("[hub]\nport = 8765\n[hub.remote]\nenabled = true\nport = 8765\n"), 0o600)
	if _, err := config.LoadStrict(home2); err == nil {
		t.Fatal("expected same admin and remote port to be rejected")
	}

	// Unsafe remote agent permissions rejected unless opted in
	home3 := t.TempDir()
	ws := t.TempDir()
	_ = os.WriteFile(filepath.Join(home3, "agents.toml"), []byte(
		"[agents.unsafe_cli]\nprotocol = \"cli\"\ncommand = [\"echo\", \"--dangerously-skip-permissions\"]\n"+
			"[hub.remote]\nenabled = true\nport = 8766\nremote_callable_agents = [\"unsafe_cli\"]\n"+
			"[hub.remote.workspaces]\nrepo = \""+filepath.ToSlash(ws)+"\"\n",
	), 0o600)
	if _, err := config.LoadStrict(home3); err == nil {
		t.Fatal("expected LoadStrict to reject --dangerously-skip-permissions without opt-in")
	}
	_ = os.WriteFile(filepath.Join(home3, "agents.toml"), []byte(
		"[agents.unsafe_cli]\nprotocol = \"cli\"\ncommand = [\"echo\", \"--dangerously-skip-permissions\"]\nremote_allow_unsafe_permissions = true\n"+
			"[hub.remote]\nenabled = true\nport = 8766\nremote_callable_agents = [\"unsafe_cli\"]\n"+
			"[hub.remote.workspaces]\nrepo = \""+filepath.ToSlash(ws)+"\"\n",
	), 0o600)
	if _, err := config.LoadStrict(home3); err != nil {
		t.Fatalf("expected opt-in unsafe remote agent to pass, got %v", err)
	}
}

func TestModelAndSelectionAntiInjectionPatterns(t *testing.T) {
	for _, good := range []string{"gpt-5", "claude-sonnet-4.5", "openai/gpt-5:high", `provider\model`, "m:p:m:v:h"} {
		if err := model.ValidateSelectionStr(good, "model"); err != nil {
			t.Errorf("valid model rejected: %q (%v)", good, err)
		}
	}
	for _, bad := range []string{"--evil", "gpt-5; rm -rf /", "model$(id)", "a b", "foo\nbar", ""} {
		if err := model.ValidateSelectionStr(bad, "model"); err == nil {
			t.Errorf("unsafe model accepted: %q", bad)
		}
	}
	for _, good := range []string{"off", "low", "medium", "high", "max"} {
		if err := model.ValidateSelectionStr(good, "effort"); err != nil {
			t.Errorf("valid selection rejected: %q (%v)", good, err)
		}
	}
	for _, bad := range []string{"-flag", "high;echo", "x y", ""} {
		if err := model.ValidateSelectionStr(bad, "effort"); err == nil {
			t.Errorf("unsafe selection accepted: %q", bad)
		}
	}
}

func TestH7M1M2OverlayCRLFSubtablesNaNAndYoloMode(t *testing.T) {
	// M1: CRLF line endings + [coordinator.extra] subtable preserved cleanly.
	home := t.TempDir()
	crlf := "[coordinator]\r\nmode = \"auto\"\r\ninstructions = \"old\"\r\n\r\n[coordinator.extra]\r\nkeep = true\r\n"
	cfgPath := filepath.Join(home, "agents.toml")
	if err := os.WriteFile(cfgPath, []byte(crlf), 0o600); err != nil {
		t.Fatal(err)
	}
	mode := "manual"
	instr := "updated"
	if _, err := config.WriteCoordinatorOverlay(home, &mode, &instr); err != nil {
		t.Fatalf("WriteCoordinatorOverlay CRLF: %v", err)
	}
	after, _ := os.ReadFile(cfgPath)
	if !strings.Contains(string(after), "[coordinator.extra]") || !strings.Contains(string(after), "keep = true") {
		t.Fatalf("M1: subtable [coordinator.extra] clobbered:\n%s", after)
	}
	loaded, err := config.LoadStrict(home)
	if err != nil || loaded.Coordinator.Mode != "manual" || loaded.Coordinator.Instructions != "updated" {
		t.Fatalf("M1: reload failed: cfg=%#v err=%v", loaded, err)
	}

	// M2: NaN poll_interval_sec rejected.
	nanHome := t.TempDir()
	_ = os.WriteFile(filepath.Join(nanHome, "agents.toml"), []byte(
		"[agents.badcloud]\nprotocol = \"cloud\"\n[agents.badcloud.cloud]\nprovider = \"cursor\"\npoll_interval_sec = nan\n",
	), 0o600)
	if _, err := config.LoadStrict(nanHome); err == nil {
		t.Fatal("M2: expected NaN poll_interval_sec rejected")
	}

	// H7: yoloMode=true in agent args flagged as unsafe for remote invocation without opt-in.
	yoloHome := t.TempDir()
	ws := t.TempDir()
	_ = os.WriteFile(filepath.Join(yoloHome, "agents.toml"), []byte(
		"[agents.yolo_agent]\nprotocol = \"cli\"\ncommand = [\"echo\", \"--config\", \"yoloMode=true\"]\n"+
			"[hub.remote]\nenabled = true\nport = 8766\nremote_callable_agents = [\"yolo_agent\"]\n"+
			"[hub.remote.workspaces]\nrepo = \""+filepath.ToSlash(ws)+"\"\n",
	), 0o600)
	if _, err := config.LoadStrict(yoloHome); err == nil {
		t.Fatal("H7: expected yoloMode=true remote agent rejected without remote_allow_unsafe_permissions")
	}
}
