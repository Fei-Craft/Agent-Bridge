package migrate_test

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Fei-Craft/Agent-Bridge/go-v2/internal/migrate"
	"github.com/Fei-Craft/Agent-Bridge/go-v2/internal/paths"
	"github.com/Fei-Craft/Agent-Bridge/go-v2/internal/secrets"
)

func TestMigrateV1FullFlow(t *testing.T) {
	mem := secrets.NewMemoryBackend()
	secrets.SetBackend(mem)
	secrets.ClearMemoryForTest()
	t.Cleanup(func() {
		secrets.ClearMemoryForTest()
		secrets.SetBackend(nil)
	})

	home := t.TempDir()
	cbDir := filepath.Join(home, "callback-secrets")
	if err := os.MkdirAll(cbDir, 0o700); err != nil {
		t.Fatal(err)
	}

	// 1. Legacy plaintext hub.json token
	legacyTok := "plaintext-v1-hub-token-abcdef0123456789"
	hubRaw, _ := json.Marshal(map[string]any{"url": "http://127.0.0.1:8765", "pid": 999999, "token": legacyTok})
	_ = os.WriteFile(filepath.Join(home, "hub.json"), hubRaw, 0o600)

	// 2. Legacy plaintext callback-secrets/<task_id>
	_ = os.WriteFile(filepath.Join(cbDir, "task-legacy"), []byte("signing-secret-at-least-32-characters-long!!"), 0o600)

	// 3. Legacy agents.toml with protocol="codex" and dsh-acp-demo
	tomlText := `# preserve my comment
[agents.codex]
protocol = "codex"
command = ["codex"]

[agents.dsh]
protocol = "acp"
command = ["node", "dsh-acp-demo/dist/index.js"]

[coordinator]
mode = "auto"
`
	cfgPath := filepath.Join(home, "agents.toml")
	_ = os.WriteFile(cfgPath, []byte(tomlText), 0o600)

	// 4. Corrupt state.json -> quarantined safely
	_ = os.WriteFile(paths.StatePath(home), []byte("{corrupt json"), 0o600)

	// 5. Legacy Windows WinVaultKeyring UTF-16LE entries
	mem.Legacy["cloud:cursor@"+secrets.Service] = secrets.EncodeUTF16LE("win-cursor-key-12345")
	namesJSON, _ := json.Marshal([]string{"prod-hook"})
	mem.Legacy["callback-secret-names@"+secrets.Service] = secrets.EncodeUTF16LE(string(namesJSON))
	mem.Legacy["callback-secret:prod-hook@"+secrets.Service] = secrets.EncodeUTF16LE("prod-hook-signing-secret-over-32-chars-ok")

	// Dry-run config (rewriteConfig=false) reports findings without modifying agents.toml
	rep1 := migrate.Run(home, false, false)
	if !rep1.Secrets.RemovedLegacyHubJSON {
		t.Fatal("expected legacy hub.json removed")
	}
	if len(rep1.Secrets.MigratedCallbackSecrets) != 1 {
		t.Fatalf("expected 1 callback-secrets file migrated, got %v", rep1.Secrets.MigratedCallbackSecrets)
	}
	if len(rep1.ConfigFindings) < 2 {
		t.Fatalf("expected >=2 config findings (codex & dsh), got %v", rep1.ConfigFindings)
	}
	if rep1.ConfigRewritten {
		t.Fatal("dry run must not rewrite agents.toml")
	}
	if len(rep1.QuarantinedFiles) != 1 || !strings.Contains(rep1.QuarantinedFiles[0], "state.json.corrupt-") {
		t.Fatalf("expected corrupt state.json quarantined, got %v", rep1.QuarantinedFiles)
	}
	if len(rep1.MigratedKeyring) < 3 {
		t.Fatalf("expected cloud:cursor, callback-secret-names, callback-secret:prod-hook migrated, got %v", rep1.MigratedKeyring)
	}
	// Legacy entries kept when cleanLegacy=false
	if _, ok := mem.Legacy["cloud:cursor@"+secrets.Service]; !ok {
		t.Fatal("expected legacy keyring entry preserved when cleanLegacy=false")
	}

	// Re-run with rewriteConfig=true creates backup & rewrites cleanly preserving comments
	rep2 := migrate.Run(home, true, false)
	if !rep2.ConfigRewritten || rep2.ConfigBackup == "" {
		t.Fatalf("expected config rewrite + backup, got %#v", rep2)
	}
	rewritten, _ := os.ReadFile(cfgPath)
	s := string(rewritten)
	if !strings.Contains(s, "# preserve my comment") {
		t.Fatalf("comment lost in rewrite:\n%s", s)
	}
	if !strings.Contains(s, `protocol = "acp"`) || !strings.Contains(s, `["codex-acp"]`) || !strings.Contains(s, `["dsh", "--profile", "acp"]`) {
		t.Fatalf("unexpected rewritten agents.toml:\n%s", s)
	}
	if formatted := migrate.FormatReport(rep2); !strings.Contains(formatted, "Rewrote agents.toml") {
		t.Fatalf("unexpected formatted report:\n%s", formatted)
	}

	// Clean-legacy removes old WinVaultKeyring blob on fresh migration
	delete(mem.Values, secrets.Service+"\x00cloud:cursor")
	rep3 := migrate.Run(home, false, true)
	if _, still := mem.Legacy["cloud:cursor@"+secrets.Service]; still {
		t.Fatalf("expected cloud:cursor legacy entry deleted with cleanLegacy=true, rep=%#v", rep3)
	}
}

func TestH20MigratePreservesMultilineStrings(t *testing.T) {
	mem := secrets.NewMemoryBackend()
	secrets.SetBackend(mem)
	secrets.ClearMemoryForTest()
	t.Cleanup(func() {
		secrets.ClearMemoryForTest()
		secrets.SetBackend(nil)
	})

	home := t.TempDir()
	// Contains legacy text INSIDE a multiline """...""" string (under [coordinator]) AND a real legacy [agents.codex].
	tomlText := `[coordinator]
mode = "auto"
instructions = """
Do not touch this note:
[agents.codex]
protocol = "codex_exec"
command = ["codex"]
"""

[agents.codex]
protocol = "codex"
command = ["codex"]
`
	cfgPath := filepath.Join(home, "agents.toml")
	if err := os.WriteFile(cfgPath, []byte(tomlText), 0o600); err != nil {
		t.Fatal(err)
	}
	rep := migrate.Run(home, true, false)
	if !rep.ConfigRewritten {
		t.Fatalf("expected real [agents.codex] to be rewritten, rep=%#v", rep)
	}
	afterBytes, err := os.ReadFile(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	after := string(afterBytes)
	if !strings.Contains(after, `protocol = "codex_exec"`) {
		t.Fatalf("H20: migrate corrupted multiline string content inside instructions:\n%s", after)
	}
	if !strings.Contains(after, `protocol = "acp"`) || !strings.Contains(after, `["codex-acp"]`) {
		t.Fatalf("H20: real [agents.codex] was not rewritten:\n%s", after)
	}
}
