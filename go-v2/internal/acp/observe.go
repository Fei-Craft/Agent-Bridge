package acp

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"

	"github.com/Fei-Craft/Agent-Bridge/go-v2/internal/paths"
	"github.com/Fei-Craft/Agent-Bridge/go-v2/internal/proc"
	"github.com/Fei-Craft/Agent-Bridge/go-v2/internal/workenv"
)

const observeTailBytes = 1024 * 1024

// --- Grok on-disk sampler observer ---

func GrokHome(explicit string) string {
	if explicit != "" {
		return paths.ExpandUser(explicit)
	}
	if raw := os.Getenv("GROK_HOME"); raw != "" {
		return paths.ExpandUser(raw)
	}
	h, _ := os.UserHomeDir()
	return filepath.Join(h, ".grok")
}

func GrokSessionDir(cwd, nativeID, explicitHome string) string {
	// Python urllib.parse.quote(cwd, safe="") encodes everything except unreserved RFC 3986 chars.
	encoded := encodeURIComponentStrict(cwd)
	return filepath.Join(GrokHome(explicitHome), "sessions", encoded, nativeID)
}

func ObserveGrokSession(cwd, nativeID, explicitHome string) (modelID, effort string) {
	if cwd == "" || nativeID == "" {
		return "", ""
	}
	folder := GrokSessionDir(cwd, nativeID, explicitHome)
	modelID = lastGrokTurnModel(filepath.Join(folder, "events.jsonl"))
	summary := readJSONObject(filepath.Join(folder, "summary.json"))
	if summary != nil {
		if e, ok := summary["reasoning_effort"].(string); ok {
			effort = e
		}
		if modelID == "" {
			if m, ok := summary["current_model_id"].(string); ok {
				modelID = m
			}
		}
	}
	return modelID, effort
}

func readTailLines(p string, maxBytes int64) []string {
	st, err := os.Stat(p)
	if err != nil || st.IsDir() {
		return nil
	}
	f, err := os.Open(p)
	if err != nil {
		return nil
	}
	defer func() { _ = f.Close() }()
	truncated := st.Size() > maxBytes
	if truncated {
		if _, err := f.Seek(st.Size()-maxBytes, io.SeekStart); err != nil {
			return nil
		}
	}
	blob, err := io.ReadAll(f)
	if err != nil {
		return nil
	}
	lines := strings.Split(string(bytes.ToValidUTF8(blob, []byte("\uFFFD"))), "\n")
	if truncated && len(lines) > 0 {
		lines = lines[1:]
	}
	return lines
}

func lastGrokTurnModel(eventsPath string) string {
	lines := readTailLines(eventsPath, observeTailBytes)
	for i := len(lines) - 1; i >= 0; i-- {
		line := strings.TrimSpace(lines[i])
		if !strings.Contains(line, `"turn_started"`) {
			continue
		}
		var ev map[string]any
		if json.Unmarshal([]byte(line), &ev) != nil {
			continue
		}
		if ev["type"] != "turn_started" {
			continue
		}
		if m, ok := ev["model_id"].(string); ok && m != "" {
			return m
		}
	}
	return ""
}

func readJSONObject(p string) map[string]any {
	raw, err := os.ReadFile(p)
	if err != nil {
		return nil
	}
	var obj map[string]any
	if json.Unmarshal(raw, &obj) != nil {
		return nil
	}
	return obj
}

// --- Kimi on-disk wire.jsonl observer ---

func KimiHome(explicit string) string {
	if explicit != "" {
		return paths.ExpandUser(explicit)
	}
	if raw := os.Getenv("KIMI_CODE_HOME"); raw != "" {
		return paths.ExpandUser(raw)
	}
	h, _ := os.UserHomeDir()
	return filepath.Join(h, ".kimi-code")
}

func KimiWirePath(nativeID, explicitHome string) string {
	pattern := filepath.Join(KimiHome(explicitHome), "sessions", "*", nativeID, "agents", "main", "wire.jsonl")
	matches, err := filepath.Glob(pattern)
	if err != nil || len(matches) == 0 {
		return ""
	}
	sort.Strings(matches)
	return matches[0]
}

func ObserveKimiSession(nativeID, explicitHome string) (modelID, effort, failure string) {
	if nativeID == "" {
		return "", "", ""
	}
	p := KimiWirePath(nativeID, explicitHome)
	if p == "" {
		return "", "", ""
	}
	lines := readTailLines(p, observeTailBytes)
	var lastReason string
	var lastErr map[string]any
	for _, raw := range lines {
		line := strings.TrimSpace(raw)
		if line == "" {
			continue
		}
		var rec map[string]any
		if json.Unmarshal([]byte(line), &rec) != nil {
			continue
		}
		switch rec["type"] {
		case "llm.request":
			if alias, ok := rec["modelAlias"].(string); ok && alias != "" {
				modelID = alias
			} else if m, ok := rec["model"].(string); ok && m != "" {
				modelID = m
			}
			if e, ok := rec["thinkingEffort"].(string); ok && e != "" {
				effort = e
			}
		case "turn.ended":
			lastReason, _ = rec["reason"].(string)
			lastErr, _ = rec["error"].(map[string]any)
		}
	}
	if lastReason != "" && lastReason != "completed" && lastReason != "cancelled" {
		parts := []string{lastReason}
		for _, k := range []string{"code", "message"} {
			if s, ok := lastErr[k].(string); ok && s != "" {
				parts = append(parts, s)
			}
		}
		failure = strings.Join(parts, ": ")
	}
	return modelID, effort, failure
}

// DescribeKimiAuth describes Kimi login state without gating availability.
func DescribeKimiAuth(env map[string]string) string {
	khVal, _ := workenv.EnvGet(env, "KIMI_CODE_HOME")
	kh := KimiHome(khVal)
	if matches, err := filepath.Glob(filepath.Join(kh, "credentials", "*.json")); err == nil && len(matches) > 0 {
		return "oauth"
	}
	k1, _ := workenv.EnvGet(env, "KIMI_API_KEY")
	k2, _ := workenv.EnvGet(env, "MOONSHOT_API_KEY")
	if k1 != "" || k2 != "" {
		return "api-key"
	}
	return "missing (run `kimi login`)"
}

// --- Claude helpers ---

const OpenRouterAnthropicBase = "https://openrouter.ai/api"

func ClaudeConfigHome(env map[string]string) string {
	if raw, _ := workenv.EnvGet(env, "CLAUDE_CONFIG_DIR"); strings.TrimSpace(raw) != "" {
		return paths.ExpandUser(strings.TrimSpace(raw))
	}
	h, _ := os.UserHomeDir()
	return filepath.Join(h, ".claude")
}

func ApplyClaudeGatewayEnv(env map[string]string) map[string]string {
	out := make(map[string]string, len(env)+2)
	for k, v := range env {
		out[k] = v
	}
	token, _ := workenv.EnvGet(out, "ANTHROPIC_AUTH_TOKEN")
	token = strings.TrimSpace(token)
	apiKey, _ := workenv.EnvGet(out, "ANTHROPIC_API_KEY")
	apiKey = strings.TrimSpace(apiKey)
	baseURL, _ := workenv.EnvGet(out, "ANTHROPIC_BASE_URL")
	baseURL = strings.TrimSpace(baseURL)
	openrouter, _ := workenv.EnvGet(out, "OPENROUTER_API_KEY")
	openrouter = strings.TrimSpace(openrouter)
	if openrouter != "" && token == "" && (apiKey == "" || baseURL != "") {
		workenv.EnvSet(out, "ANTHROPIC_AUTH_TOKEN", openrouter)
		token = openrouter
		if baseURL == "" {
			workenv.EnvSet(out, "ANTHROPIC_BASE_URL", OpenRouterAnthropicBase)
			baseURL = OpenRouterAnthropicBase
		}
	}
	if token != "" && baseURL != "" {
		workenv.EnvSet(out, "ANTHROPIC_API_KEY", "")
	}
	return out
}

func isFile(p string) bool {
	st, err := os.Stat(p)
	return err == nil && !st.IsDir()
}

func jsonHasClaudeOAuth(p string) bool {
	obj := readJSONObject(p)
	if obj == nil {
		return false
	}
	for _, k := range []string{"oauthAccount", "claudeAiOauth"} {
		if m, ok := obj[k].(map[string]any); ok && len(m) > 0 {
			return true
		}
	}
	return false
}

func DescribeClaudeAuth(env map[string]string) string {
	resolved := ApplyClaudeGatewayEnv(env)
	resAuth, _ := workenv.EnvGet(resolved, "ANTHROPIC_AUTH_TOKEN")
	resBase, _ := workenv.EnvGet(resolved, "ANTHROPIC_BASE_URL")
	resKey, _ := workenv.EnvGet(resolved, "ANTHROPIC_API_KEY")
	origKey, _ := workenv.EnvGet(env, "ANTHROPIC_API_KEY")
	origAuth, _ := workenv.EnvGet(env, "ANTHROPIC_AUTH_TOKEN")
	if strings.TrimSpace(resAuth) != "" && strings.TrimSpace(resBase) != "" {
		var notes []string
		if strings.TrimSpace(origKey) != "" && strings.TrimSpace(resKey) == "" {
			notes = append(notes, "ANTHROPIC_API_KEY blanked for the worker")
		}
		if strings.TrimSpace(origAuth) == "" && strings.TrimSpace(resAuth) != "" {
			notes = append(notes, "token borrowed from OPENROUTER_API_KEY")
		}
		if len(notes) == 0 {
			return "gateway"
		}
		return "gateway (" + strings.Join(notes, "; ") + ")"
	}
	if strings.TrimSpace(resKey) != "" {
		return "api-key"
	}
	if strings.TrimSpace(resAuth) != "" {
		return "auth-token"
	}
	ch := ClaudeConfigHome(resolved)
	if isFile(filepath.Join(ch, ".credentials.json")) || isFile(filepath.Join(ch, "credentials.json")) || jsonHasClaudeOAuth(filepath.Join(ch, ".claude.json")) {
		return "oauth"
	}
	if cfgDir, _ := workenv.EnvGet(env, "CLAUDE_CONFIG_DIR"); strings.TrimSpace(cfgDir) == "" {
		h, _ := os.UserHomeDir()
		if jsonHasClaudeOAuth(filepath.Join(h, ".claude.json")) {
			return "oauth"
		}
	}
	return "missing (run `claude auth login`, or set ANTHROPIC_API_KEY / ANTHROPIC_AUTH_TOKEN)"
}

// --- Devin helpers ---

func ApplyDevinEnv(env map[string]string) map[string]string {
	out := make(map[string]string, len(env))
	for k, v := range env {
		out[k] = v
	}
	workenv.EnvDelete(out, "ACP_BACKEND")
	return out
}

// --- DSH helpers (native `dsh --profile acp` ONLY; legacy dsh-acp-demo / Cordis removed) ---

var (
	dshDefaultModelRe = regexp.MustCompile(`(?m)^agent-default-model:\s*\r?\n((?:[ \t]+.*\r?\n?)*)`)
	dshBlockFieldRe   = regexp.MustCompile(`(?m)^[ \t]+(provider|model):\s*(\S+)`)
	dshAPIKeyEnvRe    = regexp.MustCompile(`(?m)^[ \t]*apiKeyEnv:\s*(\S+)`)
	npmCmdShimRe      = regexp.MustCompile(`(?i)%dp0%\\([^"\r\n]+\.(?:js|mjs|cjs))`)
)

func DshHome(env map[string]string) string {
	if raw, _ := workenv.EnvGet(env, "DSH_HOME"); strings.TrimSpace(raw) != "" {
		return paths.ExpandUser(strings.TrimSpace(raw))
	}
	h, _ := os.UserHomeDir()
	return filepath.Join(h, ".dsh")
}

func DshSettingsText(env map[string]string) string {
	raw, err := os.ReadFile(filepath.Join(DshHome(env), "settings.yaml"))
	if err != nil {
		return ""
	}
	return string(raw)
}

func DefaultDshModel(text string) (provider, modelID string, ok bool) {
	m := dshDefaultModelRe.FindStringSubmatch(text)
	if len(m) < 2 {
		return "", "", false
	}
	for _, f := range dshBlockFieldRe.FindAllStringSubmatch(m[1], -1) {
		val := strings.Trim(strings.TrimSpace(f[2]), `"'`)
		if f[1] == "provider" {
			provider = val
		} else {
			modelID = val
		}
	}
	if provider != "" && modelID != "" {
		return provider, modelID, true
	}
	return "", "", false
}

func DshAPIKeyEnvNames(text string) []string {
	seen := map[string]bool{}
	var out []string
	for _, m := range dshAPIKeyEnvRe.FindAllStringSubmatch(text, -1) {
		name := strings.Trim(strings.TrimSpace(m[1]), `"'`)
		if name != "" && !seen[name] {
			seen[name] = true
			out = append(out, name)
		}
	}
	return out
}

// UnwrapNpmCmdShim converts a generic Windows npm `.cmd`/`.bat` shim into `[node, entry.js, ...]`.
// This avoids cmd.exe argument injection (BatBadBut) and interactive batch termination prompts.
func UnwrapNpmCmdShim(cmd []string) []string {
	if len(cmd) == 0 {
		return cmd
	}
	ext := strings.ToLower(filepath.Ext(cmd[0]))
	if ext != ".cmd" && ext != ".bat" {
		return cmd
	}
	node := proc.ResolveExecutable("node")
	if node == "" {
		return cmd
	}
	raw, err := os.ReadFile(cmd[0])
	if err != nil {
		return cmd
	}
	m := npmCmdShimRe.FindSubmatch(raw)
	if len(m) < 2 {
		return cmd
	}
	rel := strings.ReplaceAll(string(m[1]), `\`, string(filepath.Separator))
	target := filepath.Clean(filepath.Join(filepath.Dir(cmd[0]), rel))
	if isFile(target) {
		return append([]string{node, target}, cmd[1:]...)
	}
	return cmd
}

// UnwrapNativeDshNpmShim converts a Windows `dsh.cmd`/`dsh.bat` shim into `[node, bin.js, ...]`.
func UnwrapNativeDshNpmShim(cmd []string) []string {
	if len(cmd) == 0 {
		return cmd
	}
	base := strings.ToLower(filepath.Base(cmd[0]))
	if base != "dsh.cmd" && base != "dsh.bat" {
		return UnwrapNpmCmdShim(cmd)
	}
	node := proc.ResolveExecutable("node")
	if node == "" {
		return cmd
	}
	parent := filepath.Dir(cmd[0])
	for _, js := range []string{
		filepath.Join(parent, "node_modules", "@deepseek-ai", "dsh", "lib", "bin.js"),
		filepath.Join(filepath.Dir(parent), "@deepseek-ai", "dsh", "lib", "bin.js"),
	} {
		if isFile(js) {
			return append([]string{node, js}, cmd[1:]...)
		}
	}
	return UnwrapNpmCmdShim(cmd)
}

// InstalledDshPackageInfo inspects an unwrapped or shim DSH command for its package.json
// version and whether `@deepseek-ai/dsh-acp-app` is installed alongside it.
func InstalledDshPackageInfo(cmd []string) (pkgVersion string, hasACPApp bool) {
	if len(cmd) == 0 {
		return "", false
	}
	var roots []string
	// If unwrapped to `[node, .../node_modules/@deepseek-ai/dsh/lib/bin.js, ...]`, locate package dir.
	if len(cmd) >= 2 && strings.HasSuffix(strings.ToLower(cmd[1]), ".js") {
		dshDir := filepath.Dir(filepath.Dir(cmd[1]))
		roots = append(roots, dshDir)
	}
	parent := filepath.Dir(cmd[0])
	roots = append(roots,
		filepath.Join(parent, "node_modules", "@deepseek-ai", "dsh"),
		filepath.Join(filepath.Dir(parent), "lib", "node_modules", "@deepseek-ai", "dsh"),
		filepath.Join(filepath.Dir(parent), "@deepseek-ai", "dsh"),
	)
	for _, root := range roots {
		pkg := readJSONObject(filepath.Join(root, "package.json"))
		if pkg == nil {
			continue
		}
		if v, ok := pkg["version"].(string); ok && v != "" {
			pkgVersion = v
		}
		// Check nested or sibling @deepseek-ai/dsh-acp-app package.
		for _, appPkg := range []string{
			filepath.Join(root, "node_modules", "@deepseek-ai", "dsh-acp-app", "package.json"),
			filepath.Join(filepath.Dir(root), "dsh-acp-app", "package.json"),
		} {
			if isFile(appPkg) {
				hasACPApp = true
				break
			}
		}
		if pkgVersion != "" || hasACPApp {
			return pkgVersion, hasACPApp
		}
	}
	return "", false
}

// ResolveDshCommand resolves native `dsh --profile acp` (no legacy dsh-acp-demo / Cordis fallback).
func ResolveDshCommand(command []string, fallbacks [][]string) ([]string, error) {
	return ResolveDshCommandWithEnv(command, fallbacks, nil)
}

// ResolveDshCommandWithEnv resolves native `dsh --profile acp`, respecting env.deny when env is provided.
func ResolveDshCommandWithEnv(command []string, fallbacks [][]string, env map[string]string) ([]string, error) {
	var extra [][]string
	var explicit string
	if env != nil {
		explicit, _ = workenv.EnvGet(env, "DSH_BIN")
	} else {
		explicit = os.Getenv("DSH_BIN")
	}
	if explicit = strings.TrimSpace(explicit); explicit != "" {
		extra = append(extra, []string{explicit, "--profile", "acp"})
	}
	resolved, err := proc.ResolveCommand(command, fallbacks, extra, func(c []string) string {
		u := UnwrapNativeDshNpmShim(c)
		ext := strings.ToLower(filepath.Ext(u[0]))
		if ext == ".cmd" || ext == ".bat" {
			return fmt.Sprintf("Windows npm shim cannot be exec'd directly: %s", u[0])
		}
		return ""
	})
	if err != nil {
		return nil, fmt.Errorf("%w; install `dsh` with native `--profile acp` support", err)
	}
	return UnwrapNativeDshNpmShim(resolved), nil
}

func ApplyDshWorkerEnv(env map[string]string, sessionID, bridgeHome string) (map[string]string, string) {
	out := make(map[string]string, len(env)+4)
	for k, v := range env {
		out[k] = v
	}
	dh := DshHome(out)
	if v, _ := workenv.EnvGet(out, "DSH_HOME"); v == "" {
		workenv.EnvSet(out, "DSH_HOME", dh)
	}
	text := DshSettingsText(out)
	var defaultSlug string
	acpProv, _ := workenv.EnvGet(out, "DSH_ACP_PROVIDER")
	acpMod, _ := workenv.EnvGet(out, "DSH_ACP_MODEL")
	acpProv = strings.TrimSpace(acpProv)
	acpMod = strings.TrimSpace(acpMod)
	if acpProv != "" && acpMod != "" {
		defaultSlug = acpProv + "/" + acpMod
	} else if acpMod != "" {
		defaultSlug = acpMod
	} else if p, m, ok := DefaultDshModel(text); ok {
		defaultSlug = p + "/" + m
	}
	if extraKeys := DshAPIKeyEnvNames(text); len(extraKeys) > 0 {
		// Windows precedence: User environment BEFORE Machine environment.
		for _, incoming := range []map[string]string{workenv.ReadWindowsUserEnv(), workenv.ReadWindowsMachineEnv()} {
			for k, v := range workenv.PickEnvKeys(incoming, extraKeys) {
				if cur, _ := workenv.EnvGet(out, k); cur == "" {
					workenv.EnvSet(out, k, v)
				}
			}
		}
	}
	if sessionID != "" && bridgeHome != "" {
		sessionsDir := filepath.Join(bridgeHome, "dsh-sessions", sessionID)
		_ = os.MkdirAll(sessionsDir, 0o700)
		if cur, _ := workenv.EnvGet(out, "DSH_SNAPSHOT_SESSIONS_ROOT"); cur == "" {
			workenv.EnvSet(out, "DSH_SNAPSHOT_SESSIONS_ROOT", sessionsDir)
		}
	}
	return out, defaultSlug
}

// --- Codex ACP helper (`@agentclientprotocol/codex-acp` only; legacy codex_exec removed) ---

func ResolveCodexACPCommand(command []string, fallbacks [][]string, env map[string]string) ([]string, error) {
	var extra [][]string
	var bin string
	if env != nil {
		bin, _ = workenv.EnvGet(env, "CODEX_ACP_BIN")
	} else {
		bin = os.Getenv("CODEX_ACP_BIN")
	}
	if bin = strings.TrimSpace(bin); bin != "" {
		extra = append(extra, []string{bin})
	}
	resolved, err := proc.ResolveCommand(command, fallbacks, extra, nil)
	if err != nil {
		return nil, fmt.Errorf("%w; install @agentclientprotocol/codex-acp (`codex-acp`) or set CODEX_ACP_BIN", err)
	}
	return UnwrapNpmCmdShim(resolved), nil
}

// --- ZCode helpers ---

func ZCodeHome(env map[string]string) string {
	if raw := strings.TrimSpace(env["ZCODE_HOME"]); raw != "" {
		return paths.ExpandUser(raw)
	}
	h, _ := os.UserHomeDir()
	return filepath.Join(h, ".zcode")
}

func DescribeZCodeAuth(env map[string]string) string {
	zh := ZCodeHome(env)
	if isFile(filepath.Join(zh, "v2", "credentials.json")) || isFile(filepath.Join(zh, "v2", "config.json")) {
		return "login"
	}
	return "missing (sign in with the ZCode app; expects ~/.zcode/v2/config.json)"
}

func ZCodeModelCandidates(requested string, offered []string) []string {
	wanted := strings.TrimSpace(requested)
	if wanted == "" {
		return nil
	}
	for _, opt := range offered {
		if opt == wanted {
			return []string{wanted}
		}
	}
	var matches []string
	for _, opt := range offered {
		prov, mod, ok := strings.Cut(opt, `\`)
		if !ok {
			continue
		}
		if mod == wanted || prov+"/"+mod == wanted {
			matches = append(matches, opt)
		}
	}
	return matches
}

func ResolveZCodeModel(requested string, offered []string) string {
	matches := ZCodeModelCandidates(requested, offered)
	if len(matches) == 1 {
		return matches[0]
	}
	return ""
}

// --- MiniMax helpers ---

func MiniMaxDataDir(env map[string]string) string {
	for _, k := range []string{"MINIMAX_DATA_DIR", "MAVIS_DATA_DIR"} {
		if raw := strings.TrimSpace(env[k]); raw != "" {
			return paths.ExpandUser(raw)
		}
	}
	name := ".minimax"
	if p := strings.TrimSpace(env["MAVIS_PROFILE"]); p != "" {
		name = ".minimax-" + p
	}
	h, _ := os.UserHomeDir()
	return filepath.Join(h, name)
}

func DescribeMiniMaxAuth(env map[string]string) string {
	root := filepath.Join(MiniMaxDataDir(env), "auth")
	region := strings.TrimSpace(env["MAVIS_REGION"])
	if region == "" {
		region = "cn"
	}
	build := strings.TrimSpace(env["MAVIS_BUILD_ENV"])
	if build == "" {
		build = "prod"
	}
	for _, p := range []string{
		filepath.Join(root, build, region, "auth.json"),
		filepath.Join(root, "prod", "cn", "auth.json"),
		filepath.Join(root, "prod", "en", "auth.json"),
		filepath.Join(root, "credentials.enc"),
	} {
		if isFile(p) {
			return "oauth"
		}
	}
	return "missing (run `mcode login`)"
}

func encodeURIComponentJS(s string) string {
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') ||
			c == '-' || c == '_' || c == '.' || c == '!' || c == '~' || c == '*' || c == '\'' || c == '(' || c == ')' {
			b.WriteByte(c)
		} else {
			fmt.Fprintf(&b, "%%%02X", c)
		}
	}
	return b.String()
}

func encodeURIComponentStrict(s string) string {
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') ||
			c == '-' || c == '_' || c == '.' || c == '~' {
			b.WriteByte(c)
		} else {
			fmt.Fprintf(&b, "%%%02X", c)
		}
	}
	return b.String()
}

func EncodeMiniMaxModel(provider, modelID, variant string) string {
	p := encodeURIComponentJS(provider)
	m := encodeURIComponentJS(modelID)
	if variant == "" {
		return fmt.Sprintf("m:%s:%s:u", p, m)
	}
	return fmt.Sprintf("m:%s:%s:v:%s", p, m, encodeURIComponentJS(variant))
}

func ParseMiniMaxModelValue(value string) (provider, modelID, variant string, ok bool) {
	parts := strings.Split(value, ":")
	if len(parts) == 4 && parts[0] == "m" && parts[3] == "u" {
		p, e1 := url.PathUnescape(parts[1])
		m, e2 := url.PathUnescape(parts[2])
		if e1 == nil && e2 == nil && p != "" && m != "" {
			return p, m, "", true
		}
	}
	if len(parts) == 5 && parts[0] == "m" && parts[3] == "v" && parts[4] != "" {
		p, e1 := url.PathUnescape(parts[1])
		m, e2 := url.PathUnescape(parts[2])
		v, e3 := url.PathUnescape(parts[4])
		if e1 == nil && e2 == nil && e3 == nil && p != "" && m != "" {
			return p, m, v, true
		}
	}
	return "", "", "", false
}

func MiniMaxModelLabel(provider, modelID, variant string) string {
	if variant != "" {
		return provider + "/" + modelID + "#" + variant
	}
	return provider + "/" + modelID
}

func ParseMiniMaxModelSlug(value string) (provider, modelID, variant string, ok bool) {
	if p, m, v, ok := ParseMiniMaxModelValue(value); ok {
		return p, m, v, true
	}
	text := strings.TrimSpace(value)
	if !strings.Contains(text, "/") {
		return "", "", "", false
	}
	if idx := strings.LastIndex(text, "#"); idx >= 0 {
		variant = text[idx+1:]
		text = text[:idx]
		if text == "" || variant == "" {
			return "", "", "", false
		}
	}
	p, m, has := strings.Cut(text, "/")
	if !has || p == "" || m == "" {
		return "", "", "", false
	}
	return p, m, variant, true
}

func MiniMaxModelLabels(offered []string) []string {
	out := make([]string, 0, len(offered))
	for _, opt := range offered {
		if p, m, v, ok := ParseMiniMaxModelValue(opt); ok {
			out = append(out, MiniMaxModelLabel(p, m, v))
		} else {
			out = append(out, opt)
		}
	}
	return out
}

func ResolveMiniMaxModel(requested string, offered []string) string {
	wanted := strings.TrimSpace(requested)
	if wanted == "" {
		return ""
	}
	for _, opt := range offered {
		if opt == wanted {
			return wanted
		}
	}
	p, m, v, ok := ParseMiniMaxModelSlug(wanted)
	if !ok {
		return ""
	}
	encoded := EncodeMiniMaxModel(p, m, v)
	for _, opt := range offered {
		if opt == encoded {
			return encoded
		}
	}
	for _, opt := range offered {
		op, om, ov, ook := ParseMiniMaxModelValue(opt)
		if ook && op == p && om == m && ov == v {
			return opt
		}
	}
	return ""
}
