package secrets_test

import (
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/Fei-Craft/Agent-Bridge/go-v2/internal/model"
	"github.com/Fei-Craft/Agent-Bridge/go-v2/internal/secrets"
)

func setupMemKeyring(t *testing.T) *secrets.MemoryBackend {
	t.Helper()
	mem := secrets.NewMemoryBackend()
	secrets.SetBackend(mem)
	secrets.ClearMemoryForTest()
	t.Cleanup(func() {
		secrets.ClearMemoryForTest()
		secrets.SetBackend(nil)
	})
	return mem
}

func TestGenerateTokenFormatAndRedaction(t *testing.T) {
	setupMemKeyring(t)
	for _, prefix := range []string{"abr_", "abu_", "abs_", "abw_", "abh_"} {
		tok, err := secrets.GenerateToken(prefix)
		if err != nil {
			t.Fatalf("GenerateToken(%q): %v", prefix, err)
		}
		if !strings.HasPrefix(tok, prefix) || len(tok) != len(prefix)+43 {
			t.Fatalf("unexpected token format for %q: %q (len=%d)", prefix, tok, len(tok))
		}
		// Even without Remember(), generated tokens with ab[ruwsh]_ prefix must be scrubbed.
		secrets.Forget(secrets.SHA256Hex(tok))
		got := secrets.RedactString("Authorization: Bearer " + tok + " done")
		if strings.Contains(got, tok) || got != "Authorization: Bearer [REDACTED] done" {
			t.Fatalf("token %q was not redacted: %q", tok, got)
		}
	}
}

func TestH2ReflectPointerAndStructRedaction(t *testing.T) {
	setupMemKeyring(t)
	sec := "struct-pointer-secret-0123456789"
	secrets.Remember(sec)

	type nested struct {
		Note *string
		List []*string
	}
	p1 := "leak " + sec
	p2 := "item " + sec
	in := map[string]any{
		"ptr":    &p1,
		"struct": nested{Note: &p1, List: []*string{&p2}},
	}
	out := secrets.Redact(in).(map[string]any)
	raw, err := json.Marshal(out)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(raw), sec) {
		t.Fatalf("H2: secrets.Redact failed to scrub *string / struct fields: %s", raw)
	}
}

func TestRecursiveRedactionLongShortJSONEscapedAndKeyCollisions(t *testing.T) {
	setupMemKeyring(t)

	longSecret := `super"secret\line` + "\n" + "密钥_987654"
	shortSecret := "s3cr3t" // 6 runes (<8): exact value match only
	secrets.Remember(longSecret)
	secrets.Remember(shortSecret)

	// Short secret exact vs substring
	if got := secrets.RedactString(shortSecret); got != "[REDACTED]" {
		t.Fatalf("short exact secret not redacted: %q", got)
	}
	if got := secrets.RedactString("not exact " + shortSecret + " ok"); !strings.Contains(got, shortSecret) {
		t.Fatalf("short substring should not be over-redacted: %q", got)
	}

	// JSON-escaped and ASCII \uXXXX forms of long secret
	if got := secrets.RedactString(`embedded: super\"secret\\line\n\u5bc6\u94a5_987654!`); strings.Contains(got, "987654") {
		t.Fatalf("ASCII-escaped secret leaked: %q", got)
	}
	if got := secrets.RedactString(`embedded: super\"secret\\line\n密钥_987654!`); strings.Contains(got, "987654") {
		t.Fatalf("JSON-escaped secret leaked: %q", got)
	}

	// Map key collision avoidance when "[REDACTED]" already exists
	tok1, _ := secrets.GenerateToken("abw_")
	tok2, _ := secrets.GenerateToken("abr_")
	input := map[string]any{
		"[REDACTED]": "keep-existing",
		tok1:         "val1",
		tok2:         []any{longSecret, shortSecret, "prefix " + shortSecret},
	}
	cleaned := secrets.Redact(input).(map[string]any)
	if cleaned["[REDACTED]"] != "keep-existing" {
		t.Fatalf("existing [REDACTED] key overwritten: %#v", cleaned)
	}
	if len(cleaned) != 3 {
		t.Fatalf("map key collision dropped entries: %#v", cleaned)
	}
	raw, err := secrets.RedactJSON(input, false)
	if err != nil {
		t.Fatalf("RedactJSON: %v", err)
	}
	s := string(raw)
	for _, forbidden := range []string{tok1, tok2, "987654"} {
		if strings.Contains(s, forbidden) {
			t.Fatalf("secret leaked in RedactJSON output: %s", s)
		}
	}

	// Forget removes remembered secret by SHA-256 digest
	secrets.Forget(secrets.SHA256Hex(longSecret))
	if got := secrets.RedactString(longSecret); got != longSecret {
		t.Fatalf("expected secret forgotten, got %q", got)
	}
}

func TestAuthoritativeAndUnavailableBackendMemoryOnly(t *testing.T) {
	mem := setupMemKeyring(t)

	if !secrets.Set("cloud:cursor", "cursor-secret-value-123456") {
		t.Fatal("expected Set to succeed with memory backend")
	}
	if v, ok := secrets.Get("cloud:cursor", true); !ok || v != "cursor-secret-value-123456" {
		t.Fatalf("unexpected Get: %q %v", v, ok)
	}

	// Remove directly from backend (simulating external revocation)
	delete(mem.Values, secrets.Service+"\x00cloud:cursor")
	if _, ok := secrets.Get("cloud:cursor", true); ok {
		t.Fatal("authoritative Get must fail when absent from backend")
	}

	// Unavailable backend keeps secret in memory only (returns persisted=false)
	mem.FailAll = true
	if persisted := secrets.Set("cloud:devin", "devin-secret-value-123456"); persisted {
		t.Fatal("expected Set to report persisted=false when backend fails")
	}
	if v, ok := secrets.Get("cloud:devin", false); !ok || v != "devin-secret-value-123456" {
		t.Fatalf("non-authoritative fallback should read memory cache: %q %v", v, ok)
	}
	if _, ok := secrets.Get("cloud:devin", true); ok {
		t.Fatal("authoritative Get must fail when backend is unavailable")
	}
}

func TestMigrateLegacyFilesAndSkipNonUTF8(t *testing.T) {
	setupMemKeyring(t)
	home := t.TempDir()
	for _, sub := range []string{"callback-secrets", "transcripts", "results", "logs"} {
		if err := os.MkdirAll(filepath.Join(home, sub), 0o700); err != nil {
			t.Fatal(err)
		}
	}

	legacyHubTok := "legacy-hub-plaintext-token-0123456789abcdef"
	hubJSON, _ := json.Marshal(map[string]any{"url": "http://127.0.0.1:8765", "pid": 12345, "token": legacyHubTok})
	if err := os.WriteFile(filepath.Join(home, "hub.json"), hubJSON, 0o600); err != nil {
		t.Fatal(err)
	}

	cbSecret := "webhook-signing-secret-at-least-32-chars-long"
	if err := os.WriteFile(filepath.Join(home, "callback-secrets", "task-1"), []byte(cbSecret), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(home, "callback-secrets", "bad-bin"), []byte{0xff, 0xfe, 0xfd}, 0o600); err != nil {
		t.Fatal(err)
	}

	abw, _ := secrets.GenerateToken("abw_")
	statePayload := map[string]any{"note": "leaked " + legacyHubTok + " and " + abw}
	stateRaw, _ := json.Marshal(statePayload)
	if err := os.WriteFile(filepath.Join(home, "state.json"), stateRaw, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(home, "results", "t1.txt"), []byte("result had "+abw), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(home, "logs", "binary.log"), []byte{0x80, 0x81, 0x82}, 0o600); err != nil {
		t.Fatal(err)
	}

	report := secrets.Migrate(home)
	if !report.RemovedLegacyHubJSON {
		t.Fatal("expected legacy hub.json with token to be removed")
	}
	if _, err := os.Stat(filepath.Join(home, "hub.json")); !os.IsNotExist(err) {
		t.Fatal("hub.json still exists after migrate")
	}
	if got, ok := secrets.Get(secrets.CallbackKey(home, "task-1"), true); !ok || got != cbSecret {
		t.Fatalf("callback secret not migrated to keyring: %q %v", got, ok)
	}
	if len(report.MigratedCallbackSecrets) != 1 || report.MigratedCallbackSecrets[0] != "task-1" {
		t.Fatalf("unexpected migrated callback secrets: %v", report.MigratedCallbackSecrets)
	}
	cleanedState, _ := os.ReadFile(filepath.Join(home, "state.json"))
	if strings.Contains(string(cleanedState), legacyHubTok) || strings.Contains(string(cleanedState), abw) {
		t.Fatalf("state.json was not scrubbed: %s", cleanedState)
	}
	cleanedResult, _ := os.ReadFile(filepath.Join(home, "results", "t1.txt"))
	if strings.Contains(string(cleanedResult), abw) {
		t.Fatalf("result file was not scrubbed: %s", cleanedResult)
	}
	if len(report.Warnings) == 0 {
		t.Fatal("expected warnings for non-UTF-8 files")
	}
}

func TestDecodeWinVaultBlobAndLegacyMigration(t *testing.T) {
	mem := setupMemKeyring(t)

	cases := []struct {
		name string
		in   string
		bom  bool
	}{
		{"ascii", "sk-cursor-1234567890abcdef", false},
		{"ascii_bom", "sk-devin-abcdef", true},
		{"cjk", "测试密钥值-秘密", false},
		{"surrogate_pair", "key-🔑-emoji-🚀", false},
	}
	for _, tc := range cases {
		blob := secrets.EncodeUTF16LE(tc.in)
		if tc.bom {
			blob = append([]byte{0xFF, 0xFE}, blob...)
		}
		got, err := secrets.DecodeWinVaultBlob(blob)
		if err != nil {
			t.Fatalf("%s: DecodeWinVaultBlob err: %v", tc.name, err)
		}
		if got != tc.in {
			t.Fatalf("%s: got %q, want %q", tc.name, got, tc.in)
		}
	}

	// Trailing UTF-16LE NUL stripped
	withNul := append(secrets.EncodeUTF16LE("abc"), 0x00, 0x00)
	if got, err := secrets.DecodeWinVaultBlob(withNul); err != nil || got != "abc" {
		t.Fatalf("trailing NUL decode failed: %q %v", got, err)
	}

	// Pure UTF-8 ASCII fallback (must NOT mojibake into CJK)
	if got, err := secrets.DecodeWinVaultBlob([]byte("plain-utf8-key")); err != nil || got != "plain-utf8-key" {
		t.Fatalf("UTF-8 fallback failed: %q %v", got, err)
	}

	// Unpaired UTF-16LE high surrogate rejected (with BOM so UTF-8 fallback doesn't apply)
	badSurrogate := []byte{0xFF, 0xFE, 0x00, 0xD8, 0x41, 0x00}
	if _, err := secrets.DecodeWinVaultBlob(badSurrogate); err == nil {
		t.Fatal("expected error for unpaired high surrogate")
	}

	// MemoryBackend transparent read + MigrateLegacy
	mem.Legacy["cloud:cursor@"+secrets.Service] = secrets.EncodeUTF16LE("win-cursor-secret-999")
	if v, ok := secrets.Get("cloud:cursor", true); !ok || v != "win-cursor-secret-999" {
		t.Fatalf("transparent legacy read failed: %q %v", v, ok)
	}
	migrated, skipped, err := mem.MigrateLegacy(secrets.Service, []string{"cloud:cursor"}, true)
	if err != nil || len(migrated) != 1 || migrated[0] != "cloud:cursor" || len(skipped) != 0 {
		t.Fatalf("MigrateLegacy unexpected result: migrated=%v skipped=%v err=%v", migrated, skipped, err)
	}
	if _, stillLegacy := mem.Legacy["cloud:cursor@"+secrets.Service]; stillLegacy {
		t.Fatal("expected legacy entry deleted when cleanLegacy=true")
	}
	if got := mem.Values[secrets.Service+"\x00cloud:cursor"]; got != "win-cursor-secret-999" {
		t.Fatalf("migrated value mismatch: %q", got)
	}
}

func TestSessionAndTaskContainNoCredentialFields(t *testing.T) {
	forbidden := []string{"secret", "token", "password", "apikey", "api_key", "credential"}
	for _, typ := range []reflect.Type{reflect.TypeOf(model.Session{}), reflect.TypeOf(model.Task{})} {
		for i := 0; i < typ.NumField(); i++ {
			f := typ.Field(i)
			name := strings.ToLower(f.Name)
			tag := strings.ToLower(f.Tag.Get("json"))
			// Allow boolean flag like CallbackSigned / CallbackSecretSHA256? Wait: verify no raw secret/token fields.
			for _, bad := range forbidden {
				if strings.Contains(name, bad) || strings.Contains(tag, bad) {
					// Permit digest/bool metadata only if strictly non-secret (e.g. CallbackSecretDigest doesn't exist, check exact)
					if name == "CallbackSigned" || strings.HasSuffix(name, "Digest") || strings.HasSuffix(name, "Count") || strings.HasSuffix(name, "Tokens") {
						continue
					}
					t.Errorf("struct %s has potential credential field %s (json:%q)", typ.Name(), f.Name, f.Tag.Get("json"))
				}
			}
		}
	}
}
