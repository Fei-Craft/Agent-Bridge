package workenv

import (
	"context"
	"fmt"
	"log/slog"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"runtime"
	"sort"
	"strings"

	"github.com/Fei-Craft/Agent-Bridge/go-v2/internal/config"
	"github.com/Fei-Craft/Agent-Bridge/go-v2/internal/paths"
)

const DefaultNoProxy = "localhost,127.0.0.1,::1"

var (
	ProxyKeys = []string{"HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "NO_PROXY", "GROK_WEB_FETCH_PROXY"}

	proxyKeyAliases = map[string]string{
		"http_proxy":           "HTTP_PROXY",
		"https_proxy":          "HTTPS_PROXY",
		"all_proxy":            "ALL_PROXY",
		"no_proxy":             "NO_PROXY",
		"grok_web_fetch_proxy": "GROK_WEB_FETCH_PROXY",
	}

	psProxyAssignRe = regexp.MustCompile(`(?i)\$env:(HTTPS?_PROXY|ALL_PROXY|NO_PROXY)\s*=\s*["']([^"']+)["']`)
	winExpandVarRe  = regexp.MustCompile(`%([^%\r\n]+)%`)

	secretMarkers = []string{"_API_KEY", "_TOKEN", "_SECRET", "_PASSWORD", "PASSWORD"}

	BridgeOwnedEnvKeys = map[string]bool{
		paths.WorkerContextEnv:        true,
		"AGENT_BRIDGE_HOME":           true,
		"AGENT_BRIDGE_HUB_URL":        true,
		"AGENT_BRIDGE_HUB_TOKEN":      true,
		"AGENT_BRIDGE_CALLER_SESSION": true,
	}

	envCaseInsensitive = runtime.GOOS == "windows"
)

type ctxKey int

const (
	hubWorkerCtxKey ctxKey = iota + 1
	callerSessionCtxKey
	callDepthCtxKey
)

// WithHubWorkerContext attaches Hub wiring env values for worker spawns.
func WithHubWorkerContext(ctx context.Context, m map[string]string) context.Context {
	cp := make(map[string]string, len(m))
	for k, v := range m {
		cp[k] = v
	}
	return context.WithValue(ctx, hubWorkerCtxKey, cp)
}

func HubWorkerContext(ctx context.Context) map[string]string {
	if ctx == nil {
		return nil
	}
	m, _ := ctx.Value(hubWorkerCtxKey).(map[string]string)
	return m
}

func WithCallerSession(ctx context.Context, sessionID string) context.Context {
	return context.WithValue(ctx, callerSessionCtxKey, sessionID)
}

func CallerSession(ctx context.Context) string {
	if ctx == nil {
		return ""
	}
	s, _ := ctx.Value(callerSessionCtxKey).(string)
	return s
}

func WithCallDepth(ctx context.Context, depth int) context.Context {
	return context.WithValue(ctx, callDepthCtxKey, depth)
}

func CallDepth(ctx context.Context) int {
	if ctx == nil {
		return 0
	}
	d, _ := ctx.Value(callDepthCtxKey).(int)
	return d
}

// IsWorkerContext returns true only when AGENT_BRIDGE_PARENT_CONTEXT == "worker".
func IsWorkerContext(env map[string]string) bool {
	return paths.ParentContextIsWorker(env)
}

func splitEnvEntry(kv string) (string, string, bool) {
	if kv == "" {
		return "", "", false
	}
	start := 0
	// Windows drive-current-directory entries look like "=C:=C:\path".
	if kv[0] == '=' {
		start = 1
	}
	idx := strings.IndexByte(kv[start:], '=')
	if idx < 0 {
		return "", "", false
	}
	idx += start
	if idx == 0 {
		return "", "", false
	}
	return kv[:idx], kv[idx+1:], true
}

func envGetCase(env map[string]string, key string, ci bool) (string, bool) {
	if env == nil {
		return "", false
	}
	if v, ok := env[key]; ok {
		return v, true
	}
	if !ci {
		return "", false
	}
	keys := make([]string, 0, len(env))
	for k := range env {
		if strings.EqualFold(k, key) {
			keys = append(keys, k)
		}
	}
	if len(keys) == 0 {
		return "", false
	}
	sort.Strings(keys)
	return env[keys[0]], true
}

func envSetCase(env map[string]string, key, value string, ci bool) {
	if ci {
		for k := range env {
			if k != key && strings.EqualFold(k, key) {
				delete(env, k)
			}
		}
	}
	env[key] = value
}

func envDeleteCase(env map[string]string, key string, ci bool) {
	if ci {
		for k := range env {
			if strings.EqualFold(k, key) {
				delete(env, k)
			}
		}
		return
	}
	delete(env, key)
}

// EnvGet looks up key in env (case-insensitively on Windows).
func EnvGet(env map[string]string, key string) (string, bool) {
	return envGetCase(env, key, envCaseInsensitive)
}

// EnvSet sets key in env, removing any case-variant duplicate on Windows.
func EnvSet(env map[string]string, key, value string) {
	envSetCase(env, key, value, envCaseInsensitive)
}

// EnvDelete removes key (and any case-variant on Windows) from env.
func EnvDelete(env map[string]string, key string) {
	envDeleteCase(env, key, envCaseInsensitive)
}

func EnvironMap() map[string]string {
	out := map[string]string{}
	for _, kv := range os.Environ() {
		if k, v, ok := splitEnvEntry(kv); ok {
			EnvSet(out, k, v)
		}
	}
	return out
}

func MapToSlice(env map[string]string) []string {
	return mapToSliceCase(env, envCaseInsensitive)
}

func mapToSliceCase(env map[string]string, ci bool) []string {
	keys := make([]string, 0, len(env))
	for k := range env {
		if k == "" {
			continue
		}
		keys = append(keys, k)
	}
	sort.Strings(keys)
	out := make([]string, 0, len(keys))
	var seen map[string]struct{}
	if ci {
		seen = make(map[string]struct{}, len(keys))
	}
	for _, k := range keys {
		if ci {
			lk := strings.ToLower(k)
			if _, dup := seen[lk]; dup {
				continue
			}
			seen[lk] = struct{}{}
		}
		out = append(out, k+"="+env[k])
	}
	return out
}

func RedactProxyURL(raw string) string {
	trimmed := strings.TrimSpace(raw)
	u, err := url.Parse(trimmed)
	if err != nil || u.Scheme == "" {
		return trimmed
	}
	host := u.Hostname()
	if port := u.Port(); port != "" {
		host = host + ":" + port
	}
	userinfo := ""
	if u.User != nil {
		userinfo = "***@"
	}
	return u.Scheme + "://" + userinfo + host
}

func present(env map[string]string, key string) bool {
	v, ok := EnvGet(env, key)
	return ok && strings.TrimSpace(v) != ""
}

func presentProxy(env map[string]string, canonicalKey string) (string, bool) {
	if v, ok := EnvGet(env, canonicalKey); ok && strings.TrimSpace(v) != "" {
		return strings.TrimSpace(v), true
	}
	lower := strings.ToLower(canonicalKey)
	if lower != canonicalKey {
		if v, ok := env[lower]; ok && strings.TrimSpace(v) != "" {
			return strings.TrimSpace(v), true
		}
	}
	return "", false
}

func isSecretKey(key string) bool {
	upper := strings.ToUpper(key)
	for _, marker := range secretMarkers {
		if strings.Contains(upper, marker) {
			return true
		}
	}
	return false
}

func NormalizeProxyMap(raw map[string]string) map[string]string {
	keys := make([]string, 0, len(raw))
	for k := range raw {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	out := map[string]string{}
	for _, k := range keys {
		canon, ok := proxyKeyAliases[strings.ToLower(k)]
		if !ok {
			continue
		}
		text := strings.TrimSpace(raw[k])
		if text == "" {
			continue
		}
		if _, exists := out[canon]; !exists {
			out[canon] = text
		}
	}
	return out
}

func PickEnvKeys(raw map[string]string, wanted []string) map[string]string {
	keys := make([]string, 0, len(raw))
	for k := range raw {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	idx := map[string]string{}
	for _, k := range keys {
		if trimmed := strings.TrimSpace(raw[k]); trimmed != "" {
			lk := strings.ToLower(k)
			if _, exists := idx[lk]; !exists {
				idx[lk] = trimmed
			}
		}
	}
	out := map[string]string{}
	for _, k := range wanted {
		if v := idx[strings.ToLower(k)]; v != "" {
			out[k] = v
		}
	}
	return out
}

func asProxyURL(server string) string {
	return asProxyURLWithScheme(server, "http")
}

func asProxyURLWithScheme(server, defaultScheme string) string {
	text := strings.TrimSpace(server)
	if strings.Contains(text, "://") {
		return text
	}
	return defaultScheme + "://" + text
}

func ParseWinInetProxyServer(server string) map[string]string {
	text := strings.TrimSpace(server)
	if text == "" {
		return map[string]string{}
	}
	if !strings.Contains(text, "=") {
		u := asProxyURL(text)
		return map[string]string{"HTTP_PROXY": u, "HTTPS_PROXY": u, "ALL_PROXY": u}
	}
	schemeMap := map[string]string{}
	for _, item := range strings.Split(text, ";") {
		piece := strings.TrimSpace(item)
		if name, val, ok := strings.Cut(piece, "="); ok {
			n := strings.ToLower(strings.TrimSpace(name))
			v := strings.TrimSpace(val)
			if n != "" && v != "" {
				schemeMap[n] = v
			}
		}
	}
	https := schemeMap["https"]
	if https == "" {
		https = schemeMap["http"]
	}
	httpVal := schemeMap["http"]
	if httpVal == "" {
		httpVal = schemeMap["https"]
	}
	socksVal := schemeMap["socks"]
	if socksVal == "" {
		socksVal = schemeMap["socks5"]
	}
	if httpVal == "" && https == "" && socksVal == "" {
		return map[string]string{}
	}
	out := map[string]string{}
	if httpVal != "" {
		out["HTTP_PROXY"] = asProxyURL(httpVal)
	}
	if https != "" {
		out["HTTPS_PROXY"] = asProxyURL(https)
	}
	chosen := ""
	if socksVal != "" {
		chosen = asProxyURLWithScheme(socksVal, "socks5")
	} else if out["HTTPS_PROXY"] != "" {
		chosen = out["HTTPS_PROXY"]
	} else if out["HTTP_PROXY"] != "" {
		chosen = out["HTTP_PROXY"]
	}
	if chosen != "" {
		out["ALL_PROXY"] = chosen
	}
	return out
}

// ParseWinInetProxyOverride converts a Windows Internet Settings ProxyOverride
// semicolon-separated list (including `<local>`) into a comma-separated NO_PROXY value.
func ParseWinInetProxyOverride(raw string) string {
	seen := map[string]struct{}{}
	var out []string
	add := func(item string) {
		item = strings.TrimSpace(item)
		if item == "" {
			return
		}
		key := strings.ToLower(item)
		if _, ok := seen[key]; ok {
			return
		}
		seen[key] = struct{}{}
		out = append(out, item)
	}
	for _, part := range strings.Split(raw, ";") {
		trimmed := strings.TrimSpace(part)
		if trimmed == "" {
			continue
		}
		if strings.EqualFold(trimmed, "<local>") {
			add("localhost")
			add("127.0.0.1")
			add("::1")
			continue
		}
		add(trimmed)
	}
	return strings.Join(out, ",")
}

func parseWinInetProxyOverride(raw string) string {
	return ParseWinInetProxyOverride(raw)
}

func ExtractPowerShellFunction(text, name string) string {
	re, err := regexp.Compile(`(?im)^[ \t]*function[ \t]+` + regexp.QuoteMeta(name) + `(?:[ \t\(]|$|\{)`)
	if err != nil {
		return ""
	}
	loc := re.FindStringIndex(text)
	if loc == nil {
		return ""
	}
	// Find opening '{' after the function declaration header, skipping comments/whitespace.
	start := -1
	for i := loc[1] - 1; i < len(text); i++ {
		if i < loc[0] {
			continue
		}
		c := text[i]
		if c == '#' {
			for i < len(text) && text[i] != '\n' {
				i++
			}
			continue
		}
		if c == '<' && i+1 < len(text) && text[i+1] == '#' {
			i += 2
			for i+1 < len(text) && !(text[i] == '#' && text[i+1] == '>') {
				i++
			}
			i++
			continue
		}
		if c == '{' {
			start = i
			break
		}
	}
	if start < 0 {
		return ""
	}
	depth := 0
	inSingle := false
	inDouble := false
	for i := start; i < len(text); i++ {
		c := text[i]
		if inSingle {
			if c == '\'' {
				if i+1 < len(text) && text[i+1] == '\'' {
					i++
					continue
				}
				inSingle = false
			}
			continue
		}
		if inDouble {
			if c == '`' && i+1 < len(text) {
				i++
				continue
			}
			if c == '"' {
				inDouble = false
			}
			continue
		}
		if c == '#' {
			for i < len(text) && text[i] != '\n' {
				i++
			}
			continue
		}
		if c == '<' && i+1 < len(text) && text[i+1] == '#' {
			i += 2
			for i+1 < len(text) && !(text[i] == '#' && text[i+1] == '>') {
				i++
			}
			i++
			continue
		}
		switch c {
		case '\'':
			inSingle = true
		case '"':
			inDouble = true
		case '{':
			depth++
		case '}':
			depth--
			if depth == 0 {
				return text[start+1 : i]
			}
		}
	}
	return ""
}

func proxyAssigns(text string) map[string]string {
	found := map[string]string{}
	for _, m := range psProxyAssignRe.FindAllStringSubmatch(text, -1) {
		canon := proxyKeyAliases[strings.ToLower(m[1])]
		if _, ok := found[canon]; !ok {
			found[canon] = strings.TrimSpace(m[2])
		}
	}
	return found
}

func ParsePowerShellGrokProxy(text string) map[string]string {
	for _, name := range []string{"grok", "opencode", "kimi", "agy", "claude", "codex"} {
		body := ExtractPowerShellFunction(text, name)
		if body == "" {
			continue
		}
		if found := proxyAssigns(body); len(found) > 0 {
			return NormalizeProxyMap(found)
		}
	}
	return NormalizeProxyMap(proxyAssigns(text))
}

func powershellProfilePaths() []string {
	home, err := os.UserHomeDir()
	if err != nil {
		return nil
	}
	dirs := []string{filepath.Join(home, "Documents")}
	if od := os.Getenv("OneDrive"); od != "" {
		dirs = append(dirs, filepath.Join(od, "Documents"))
	}
	names := []string{
		filepath.Join("PowerShell", "Microsoft.PowerShell_profile.ps1"),
		filepath.Join("WindowsPowerShell", "Microsoft.PowerShell_profile.ps1"),
	}
	seen := map[string]bool{}
	var out []string
	for _, d := range dirs {
		for _, n := range names {
			p := filepath.Join(d, n)
			if !seen[p] {
				seen[p] = true
				out = append(out, p)
			}
		}
	}
	return out
}

func readPowerShellGrokProxy() map[string]string {
	merged := map[string]string{}
	for _, p := range powershellProfilePaths() {
		raw, err := os.ReadFile(p)
		if err != nil {
			continue
		}
		text := strings.TrimPrefix(string(raw), "\xef\xbb\xbf")
		for k, v := range ParsePowerShellGrokProxy(text) {
			if _, ok := merged[k]; !ok {
				merged[k] = v
			}
		}
	}
	return merged
}

type ProxySource struct {
	Name string
	Raw  map[string]string
}

func CollectProxyFallbacks(sources []ProxySource) (map[string]string, map[string]string) {
	if sources == nil {
		sources = []ProxySource{
			{Name: "powershell-grok", Raw: readPowerShellGrokProxy()},
			{Name: "win-inet", Raw: ReadInternetSettingsProxy()},
		}
	}
	merged := map[string]string{}
	origin := map[string]string{}
	for _, src := range sources {
		for k, v := range NormalizeProxyMap(src.Raw) {
			if _, ok := merged[k]; !ok {
				merged[k] = v
				origin[k] = src.Name
			}
		}
	}
	return merged, origin
}

func proxyBundle(u string) map[string]string {
	return map[string]string{
		"HTTP_PROXY":           u,
		"HTTPS_PROXY":          u,
		"ALL_PROXY":            u,
		"GROK_WEB_FETCH_PROXY": u,
	}
}

func expandWinEnvVars(val string, sources ...map[string]string) string {
	if !strings.Contains(val, "%") {
		return val
	}
	return winExpandVarRe.ReplaceAllStringFunc(val, func(match string) string {
		name := match[1 : len(match)-1]
		for _, src := range sources {
			if v, ok := envGetCase(src, name, true); ok {
				return v
			}
		}
		return match
	})
}

func expandRegistryMap(m map[string]string, sources ...map[string]string) map[string]string {
	if len(m) == 0 {
		return m
	}
	out := make(map[string]string, len(m))
	for k, v := range m {
		out[k] = expandWinEnvVars(v, sources...)
	}
	return out
}

func fillMissing(env, origin, incoming map[string]string, source string) {
	keys := make([]string, 0, len(incoming))
	for k := range incoming {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		t := strings.TrimSpace(incoming[k])
		if t == "" {
			continue
		}
		if !present(env, k) {
			EnvSet(env, k, t)
			origin[k] = source
		}
	}
}

func assign(env, origin, incoming map[string]string, source string) {
	keys := make([]string, 0, len(incoming))
	for k := range incoming {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		t := strings.TrimSpace(incoming[k])
		if t == "" {
			continue
		}
		EnvSet(env, k, t)
		origin[k] = source
	}
}

func mirrorProxyKeys(env, origin map[string]string) {
	var chosen, chosenFrom string
	for _, k := range []string{"HTTPS_PROXY", "HTTP_PROXY", "ALL_PROXY"} {
		if val, ok := presentProxy(env, k); ok {
			chosen = val
			chosenFrom = origin[k]
			if chosenFrom == "" {
				chosenFrom = "mirror"
			}
			break
		}
	}
	if chosen != "" {
		for _, k := range []string{"HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "GROK_WEB_FETCH_PROXY"} {
			if !present(env, k) {
				EnvSet(env, k, chosen)
				origin[k] = "mirror:" + chosenFrom
			}
		}
	}
	if !present(env, "NO_PROXY") {
		if val, ok := presentProxy(env, "NO_PROXY"); ok {
			EnvSet(env, "NO_PROXY", val)
			if origin["NO_PROXY"] == "" {
				origin["NO_PROXY"] = "process"
			}
		}
	}
}

type ResolveOptions struct {
	Config         *config.EnvConfig
	Base           map[string]string
	AgentEnv       map[string]string
	Fallbacks      map[string]string
	FallbackOrigin map[string]string
	UserEnv        map[string]string
	MachineEnv     map[string]string
}

func ResolveEnv(opts ResolveOptions) (map[string]string, map[string]string) {
	cfg := config.DefaultEnvConfig()
	if opts.Config != nil {
		cfg = *opts.Config
	}
	inherit := cfg.Inherit
	if len(inherit) == 0 {
		inherit = config.DefaultInheritKeys
	}
	env := map[string]string{}
	if opts.Base != nil {
		keys := make([]string, 0, len(opts.Base))
		for k := range opts.Base {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			EnvSet(env, k, opts.Base[k])
		}
	} else {
		env = EnvironMap()
	}
	origin := map[string]string{}
	for _, k := range inherit {
		if present(env, k) {
			origin[k] = "process"
		}
	}
	for _, k := range ProxyKeys {
		if _, ok := presentProxy(env, k); ok {
			if _, exists := origin[k]; !exists {
				origin[k] = "process"
			}
		}
	}
	if cfg.DiscoverProxy {
		var discovered, dOrigin map[string]string
		if opts.Fallbacks == nil {
			discovered, dOrigin = CollectProxyFallbacks(nil)
		} else {
			discovered = NormalizeProxyMap(opts.Fallbacks)
			dOrigin = map[string]string{}
			for k := range discovered {
				if src := opts.FallbackOrigin[k]; src != "" {
					dOrigin[k] = src
				} else {
					dOrigin[k] = "fallback"
				}
			}
		}
		for k, v := range discovered {
			if _, ok := presentProxy(env, k); !ok {
				EnvSet(env, k, v)
				if s := dOrigin[k]; s != "" {
					origin[k] = s
				} else {
					origin[k] = "discover"
				}
			}
		}
	}
	user := opts.UserEnv
	if user == nil {
		user = ReadWindowsUserEnv()
	}
	machine := opts.MachineEnv
	if machine == nil {
		machine = ReadWindowsMachineEnv()
	}
	// Expand %VAR% placeholders against merged env -> user -> machine before filling,
	// and apply User environment BEFORE Machine environment (Windows precedence).
	if len(user) > 0 {
		expandedUser := expandRegistryMap(user, env, user, machine)
		fillMissing(env, origin, PickEnvKeys(expandedUser, inherit), "user-env")
	}
	if len(machine) > 0 {
		expandedMachine := expandRegistryMap(machine, env, user, machine)
		fillMissing(env, origin, PickEnvKeys(expandedMachine, inherit), "machine-env")
	}

	bridgeProxy, _ := EnvGet(env, "AGENT_BRIDGE_HTTPS_PROXY")
	bridgeProxy = strings.TrimSpace(bridgeProxy)
	if bridgeProxy == "" {
		bridgeProxy, _ = EnvGet(env, "AGENT_BRIDGE_HTTP_PROXY")
		bridgeProxy = strings.TrimSpace(bridgeProxy)
	}
	if bridgeProxy != "" {
		fillMissing(env, origin, proxyBundle(bridgeProxy), "AGENT_BRIDGE_HTTP_PROXY")
	}
	if bridgeNo, ok := EnvGet(env, "AGENT_BRIDGE_NO_PROXY"); ok && strings.TrimSpace(bridgeNo) != "" {
		fillMissing(env, origin, map[string]string{"NO_PROXY": strings.TrimSpace(bridgeNo)}, "AGENT_BRIDGE_NO_PROXY")
	}
	if cfg.ProxyURL != "" {
		assign(env, origin, proxyBundle(strings.TrimSpace(cfg.ProxyURL)), "config.proxy")
	}
	if cfg.NoProxy != "" {
		assign(env, origin, map[string]string{"NO_PROXY": strings.TrimSpace(cfg.NoProxy)}, "config.proxy")
	}
	if len(cfg.Set) > 0 {
		assign(env, origin, cfg.Set, "config.set")
	}
	if len(opts.AgentEnv) > 0 {
		assign(env, origin, opts.AgentEnv, "agent.env")
	}
	mirrorProxyKeys(env, origin)
	_, hasHTTPS := presentProxy(env, "HTTPS_PROXY")
	_, hasHTTP := presentProxy(env, "HTTP_PROXY")
	_, hasNoProxy := presentProxy(env, "NO_PROXY")
	if (hasHTTPS || hasHTTP) && !hasNoProxy {
		EnvSet(env, "NO_PROXY", DefaultNoProxy)
		origin["NO_PROXY"] = "default"
	}
	if _, ok := EnvGet(env, "PYTHONIOENCODING"); !ok {
		EnvSet(env, "PYTHONIOENCODING", "utf-8")
		origin["PYTHONIOENCODING"] = "default"
	}
	return env, origin
}

func DescribeEnv(cfg *config.EnvConfig, env, origin map[string]string) map[string]any {
	c := config.DefaultEnvConfig()
	if cfg != nil {
		c = *cfg
	}
	if env == nil || origin == nil {
		env, origin = ResolveEnv(ResolveOptions{Config: &c})
	}
	proxy, _ := presentProxy(env, "HTTPS_PROXY")
	if proxy == "" {
		proxy, _ = presentProxy(env, "HTTP_PROXY")
	}
	var proxyVal any
	var proxySource any
	if proxy != "" {
		proxyVal = RedactProxyURL(proxy)
		src := origin["HTTPS_PROXY"]
		if src == "" {
			src = origin["HTTP_PROXY"]
		}
		if src != "" {
			proxySource = src
		}
	}
	var noProxy any
	if np, ok := presentProxy(env, "NO_PROXY"); ok {
		noProxy = np
	}
	presentKeys := []string{}
	presentSet := map[string]bool{}
	missingKeys := []string{}
	proxySet := map[string]bool{}
	for _, k := range ProxyKeys {
		proxySet[k] = true
	}
	for _, k := range c.Inherit {
		if isSecretKey(k) || proxySet[k] {
			isPres := present(env, k)
			if !isPres && proxySet[k] {
				_, isPres = presentProxy(env, k)
			}
			if isPres {
				if !presentSet[k] {
					presentSet[k] = true
					presentKeys = append(presentKeys, k)
				}
			} else if !strings.HasPrefix(k, "AGENT_BRIDGE_") {
				missingKeys = append(missingKeys, k)
			}
		}
	}
	for _, k := range append([]string{"AGENT_BRIDGE_HTTP_PROXY", "AGENT_BRIDGE_HTTPS_PROXY", "AGENT_BRIDGE_NO_PROXY"}, ProxyKeys...) {
		isPres := present(env, k)
		if !isPres && proxySet[k] {
			_, isPres = presentProxy(env, k)
		}
		if isPres && !presentSet[k] {
			presentSet[k] = true
			presentKeys = append(presentKeys, k)
		}
	}
	return map[string]any{
		"proxy":          proxyVal,
		"proxy_source":   proxySource,
		"no_proxy":       noProxy,
		"discover_proxy": c.DiscoverProxy,
		"present":        presentKeys,
		"missing":        missingKeys,
		"warnings":       []string{},
	}
}

func FormatEnvStatus(status map[string]any) string {
	proxy := "none"
	if p, ok := status["proxy"].(string); ok && p != "" {
		proxy = p
	}
	text := fmt.Sprintf("proxy=%s", proxy)
	if src, ok := status["proxy_source"].(string); ok && src != "" {
		text += fmt.Sprintf(" (%s)", src)
	}
	if pres, ok := status["present"].([]string); ok && len(pres) > 0 {
		text += " present=" + strings.Join(pres, ",")
	}
	return text
}

// InstallHostEnv merges reconstructed environment values into os.Environ once at startup.
func InstallHostEnv(cfg config.EnvConfig) map[string]any {
	original := EnvironMap()
	env, origin := ResolveEnv(ResolveOptions{Config: &cfg, Base: original})
	keys := make([]string, 0, len(env))
	for k := range env {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		v := env[k]
		if orig, ok := EnvGet(original, k); !ok || orig != v {
			_ = os.Setenv(k, v)
		}
	}
	status := DescribeEnv(&cfg, env, origin)
	slog.Info("host environment", "status", FormatEnvStatus(status))
	return status
}

func hasKeyCase(m map[string]bool, key string, ci bool) bool {
	if len(m) == 0 {
		return false
	}
	if m[key] {
		return true
	}
	if !ci {
		return false
	}
	for k, v := range m {
		if v && strings.EqualFold(k, key) {
			return true
		}
	}
	return false
}

// DeniedByPolicyForOS reports whether key matches cfg.Deny, honoring caseInsensitive
// matching (Windows semantics) while preserving Bridge-owned and explicit keys.
func DeniedByPolicyForOS(key string, cfg config.EnvConfig, explicit map[string]bool, caseInsensitive bool) bool {
	if hasKeyCase(BridgeOwnedEnvKeys, key, caseInsensitive) || hasKeyCase(explicit, key, caseInsensitive) {
		return false
	}
	matchKey := key
	if caseInsensitive {
		matchKey = strings.ToLower(key)
	}
	for _, pat := range cfg.Deny {
		pat = strings.TrimSpace(pat)
		if pat == "" {
			continue
		}
		if caseInsensitive {
			pat = strings.ToLower(pat)
		}
		if matched, err := path.Match(pat, matchKey); err == nil && matched {
			return true
		}
	}
	return false
}

// DeniedByPolicy reports whether key matches the operator's env.deny globs.
// Bridge-owned keys and explicitly configured keys always survive.
func DeniedByPolicy(key string, cfg config.EnvConfig, explicit map[string]bool) bool {
	return DeniedByPolicyForOS(key, cfg, explicit, envCaseInsensitive)
}

// EnforceEnvDeny applies env.deny to a finalized worker spawn environment.
func EnforceEnvDeny(env map[string]string, cfg config.EnvConfig, explicit map[string]bool) map[string]string {
	out := make(map[string]string, len(env))
	for k, v := range env {
		if !DeniedByPolicy(k, cfg, explicit) {
			out[k] = v
		}
	}
	return out
}

func ExplicitKeys(cfg config.EnvConfig, agentEnv map[string]string) map[string]bool {
	out := make(map[string]bool, len(cfg.Set)+len(agentEnv))
	for k := range cfg.Set {
		out[k] = true
	}
	for k := range agentEnv {
		out[k] = true
	}
	return out
}

type BuildOptions struct {
	Context       context.Context
	Config        *config.EnvConfig
	Overrides     map[string]string
	Base          map[string]string
	WorkerContext bool
	Home          string
	LogFill       bool
}

// BuildWorkerEnv builds the sanitized spawn environment for a worker subprocess.
func BuildWorkerEnv(opts BuildOptions) map[string]string {
	c := config.DefaultEnvConfig()
	if opts.Config != nil {
		c = *opts.Config
	}
	env, origin := ResolveEnv(ResolveOptions{
		Config:   &c,
		Base:     opts.Base,
		AgentEnv: opts.Overrides,
	})
	explicit := ExplicitKeys(c, opts.Overrides)
	for k := range env {
		if DeniedByPolicy(k, c, explicit) {
			delete(env, k)
			origin[k] = "denied"
		}
	}
	if opts.WorkerContext {
		hubCtx := HubWorkerContext(opts.Context)
		baseSrc := opts.Base
		if baseSrc == nil {
			baseSrc = EnvironMap()
		}
		hubOffVal, _ := EnvGet(hubCtx, "AGENT_BRIDGE_HUB")
		hubOff := hubOffVal == "off"
		for _, k := range []string{"AGENT_BRIDGE_HUB_URL", "AGENT_BRIDGE_HUB_TOKEN", "AGENT_BRIDGE_CALLER_SESSION"} {
			if hubOff {
				EnvDelete(env, k)
				continue
			}
			var val string
			if len(hubCtx) > 0 {
				val, _ = EnvGet(hubCtx, k)
			} else {
				val, _ = EnvGet(baseSrc, k)
			}
			if val != "" {
				EnvSet(env, k, val)
			} else {
				EnvDelete(env, k)
			}
		}
		if hubOff {
			EnvSet(env, "AGENT_BRIDGE_HUB", "off")
		}
		EnvSet(env, paths.WorkerContextEnv, paths.WorkerContextValue)
		origin[paths.WorkerContextEnv] = "worker-context"
		baseHome := opts.Home
		if baseHome == "" {
			baseHome = paths.BridgeHome()
		}
		EnvSet(env, "AGENT_BRIDGE_HOME", paths.NestedBridgeHome(baseHome))
		origin["AGENT_BRIDGE_HOME"] = "worker-context"
	}
	if v, ok := EnvGet(env, "DSH_PERMISSION_MODE"); ok {
		EnvSet(env, "DSH_PERMISSION_MODE", config.NormalizeDshPermissionMode(v))
	}
	if opts.LogFill {
		slog.Info("worker environment", "status", FormatEnvStatus(DescribeEnv(&c, env, origin)))
	}
	return env
}
