package config

import (
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"math"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/BurntSushi/toml"
	embedassets "github.com/Fei-Craft/Agent-Bridge/go-v2/embed"
	"github.com/Fei-Craft/Agent-Bridge/go-v2/internal/model"
	"github.com/Fei-Craft/Agent-Bridge/go-v2/internal/paths"
	"github.com/Fei-Craft/Agent-Bridge/go-v2/internal/persist"
)

var DefaultInheritKeys = []string{
	"HTTP_PROXY",
	"HTTPS_PROXY",
	"ALL_PROXY",
	"NO_PROXY",
	"GROK_WEB_FETCH_PROXY",
	"AGENT_BRIDGE_HTTP_PROXY",
	"AGENT_BRIDGE_HTTPS_PROXY",
	"AGENT_BRIDGE_NO_PROXY",
	"DSH_HOME",
	"KIMI_CODE_HOME",
	"KIMI_SHELL_PATH",
	"KIMI_API_KEY",
	"KIMI_BASE_URL",
	"KIMI_CODE_BASE_URL",
	"KIMI_CODE_OAUTH_HOST",
	"KIMI_OAUTH_HOST",
	"KIMI_MODEL_BASE_URL",
	"KIMI_MODEL_NAME",
	"KIMI_MODEL_API_KEY",
	"KIMI_MODEL_PROVIDER_TYPE",
	"MOONSHOT_API_KEY",
	"DEEPSEEK_API_KEY",
	"OPENCODE_API_KEY",
	"XAI_API_KEY",
	"GROK_API_KEY",
	"GROK_HOME",
	"GROK_AUTH_PATH",
	"GROK_CLI_CHAT_PROXY_BASE_URL",
	"GROK_XAI_API_BASE_URL",
	"GROK_MODELS_BASE_URL",
	"GROK_MODELS_LIST_URL",
	"GROK_OIDC_ISSUER",
	"GROK_OIDC_CLIENT_ID",
	"GROK_OAUTH2_ISSUER",
	"GROK_OAUTH2_CLIENT_ID",
	"GROK_LOCAL_AUTH",
	"GROK_AUTH_PROVIDER_COMMAND",
	"GROK_MANAGED_CONFIG_URL",
	"GROK_CODE_XAI_API_KEY",
	"OPENAI_API_KEY",
	"OPENAI_BASE_URL",
	"CODEX_API_KEY",
	"CODEX_ACP_BIN",
	"CODEX_PATH",
	"CODEX_CLI_PATH",
	"CODEX_HOME",
	"ANTHROPIC_API_KEY",
	"ANTHROPIC_AUTH_TOKEN",
	"ANTHROPIC_BASE_URL",
	"CLAUDE_CODE_USE_BEDROCK",
	"CLAUDE_CODE_USE_VERTEX",
	"CLAUDE_CODE_USE_FOUNDRY",
	"ANTHROPIC_DEFAULT_SONNET_MODEL",
	"ANTHROPIC_DEFAULT_OPUS_MODEL",
	"ANTHROPIC_DEFAULT_HAIKU_MODEL",
	"CLAUDE_CONFIG_DIR",
	"CLAUDE_CODE_ENABLE_GATEWAY_MODEL_DISCOVERY",
	"OPENROUTER_API_KEY",
	"WINDSURF_API_KEY",
	"ZCODE_HOME",
	"ZCODE_BIN",
	"ZCODE_NODE",
	"ZCODE_MODEL",
	"ZCODE_PROVIDER",
	"ZCODE_BASE_URL",
	"ZCODE_ACP_MODE",
	"ZCODE_ACP_DEBUG",
	"MINIMAX_DATA_DIR",
	"MAVIS_DATA_DIR",
	"MAVIS_REGION",
	"MAVIS_BUILD_ENV",
	"MAVIS_PROFILE",
	"MCODE_CONFIG_DIR",
	"MCODE_API_BASE_URL",
	"MCODE_AUTH_BASE_URL",
	"MCODE_REGION",
	"MCODE_CLIENT_ID",
	"MCODE_SCOPE",
	"MCODE_AUTH_PROVIDER",
	"GOOGLE_API_KEY",
	"GEMINI_API_KEY",
	"CLOUDFLARE_API_TOKEN",
	"SSL_CERT_FILE",
	"SSL_CERT_DIR",
	"REQUESTS_CA_BUNDLE",
	"CURL_CA_BUNDLE",
	"NODE_EXTRA_CA_CERTS",
	"PYTHONUTF8",
	"PYTHONIOENCODING",
	"LANG",
	"LC_ALL",
}

var CoordinatorModes = []string{"manual", "auto", "eager"}

var CoordinatorModeHints = map[string]string{
	"manual": "dispatch only when the user explicitly asked for a worker; dispatch_task is blocked unless user_requested=true",
	"auto":   "dispatch at your own judgment; weigh dispatch overhead against doing it yourself",
	"eager":  "prefer dispatching workers over doing multi-step work yourself; you keep architecture decisions and acceptance",
}

var (
	workspaceNameRe   = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_-]{0,63}$`)
	coordinatorHeadRe = regexp.MustCompile(`(?m)^[ \t]*\[coordinator\][ \t]*(#[^\n]*)?\r?\n?`)
	nextTableRe       = regexp.MustCompile(`(?m)^[ \t]*\[`)
	unsafeFlags       = map[string]struct{}{
		"--dangerously-skip-permissions":             {},
		"--auto":                                     {},
		"--yolo":                                     {},
		"--yolo-mode":                                {},
		"--always-approve":                           {},
		"--full-auto":                                {},
		"--dangerously-bypass-approvals-and-sandbox": {},
		"--force":                                    {},
		"--allow-dangerously-skip-permissions":       {},
	}
	validCliParsers = map[string]bool{
		"text": true, "jsonl": true, "claude": true, "opencode": true, "cursor": true,
	}
)

func NormalizeDshPermissionMode(v string) string {
	return strings.ToLower(strings.TrimSpace(v))
}

func NormalizeCoordinatorMode(raw string, strict bool) (string, error) {
	text := strings.ToLower(strings.TrimSpace(raw))
	switch text {
	case "safe":
		text = "manual"
	case "yolo":
		text = "eager"
	}
	for _, m := range CoordinatorModes {
		if text == m {
			return text, nil
		}
	}
	if strict {
		return "", fmt.Errorf("unknown coordinator mode %q; use one of manual, auto, eager (aliases: safe, yolo)", raw)
	}
	return "auto", nil
}

type CliConfig struct {
	Command     []string `json:"command"`
	PromptArgs  []string `json:"prompt_args"`
	PromptStdin bool     `json:"prompt_stdin"`
	ResumeArgs  []string `json:"resume_args"`
	ModelArgs   []string `json:"model_args"`
	EffortArgs  []string `json:"effort_args"`
	ExtraArgs   []string `json:"extra_args"`
	Parser      string   `json:"parser"`
}

func DefaultCliConfig() CliConfig {
	return CliConfig{
		Command:    []string{},
		PromptArgs: []string{"--", "{prompt}"},
		ResumeArgs: []string{},
		ModelArgs:  []string{},
		EffortArgs: []string{},
		ExtraArgs:  []string{},
		Parser:     "text",
	}
}

type CloudConfig struct {
	Provider        string  `json:"provider"`
	APIKeyEnv       string  `json:"api_key_env"`
	BaseURL         string  `json:"base_url"`
	OrgID           *string `json:"org_id"`
	OrgIDEnv        string  `json:"org_id_env"`
	Repo            *string `json:"repo"`
	Ref             *string `json:"ref"`
	AutoCreatePR    bool    `json:"auto_create_pr"`
	Model           *string `json:"model"`
	DevinMode       *string `json:"devin_mode"`
	MaxACULimit     *int    `json:"max_acu_limit"`
	PollIntervalSec float64 `json:"poll_interval_sec"`
}

func (c *CloudConfig) ValidateAndDefaults() error {
	if c.Provider != "cursor" && c.Provider != "devin" {
		return fmt.Errorf("cloud provider must be cursor or devin (got %q)", c.Provider)
	}
	if c.APIKeyEnv == "" {
		c.APIKeyEnv = strings.ToUpper(c.Provider) + "_API_KEY"
	}
	if c.OrgIDEnv == "" {
		c.OrgIDEnv = "DEVIN_ORG_ID"
	}
	if c.BaseURL == "" {
		if c.Provider == "cursor" {
			c.BaseURL = "https://api.cursor.com"
		} else {
			c.BaseURL = "https://api.devin.ai"
		}
	}
	c.BaseURL = strings.TrimRight(c.BaseURL, "/")
	u, err := url.Parse(c.BaseURL)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Hostname() == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return errors.New("cloud base_url must be HTTP(S), without credentials, query or fragment")
	}
	if err := model.ValidateSelection(c.Model, "model"); err != nil {
		return err
	}
	if err := model.ValidateSelection(c.DevinMode, "model"); err != nil {
		return err
	}
	if c.MaxACULimit != nil && *c.MaxACULimit <= 0 {
		return errors.New("cloud max_acu_limit must be positive")
	}
	if math.IsNaN(c.PollIntervalSec) || math.IsInf(c.PollIntervalSec, 0) {
		return errors.New("cloud poll_interval_sec must be a finite positive number")
	}
	if c.PollIntervalSec <= 0 {
		c.PollIntervalSec = 5.0
	}
	return nil
}

type AgentConfig struct {
	Name                         string            `json:"name"`
	Protocol                     string            `json:"protocol"`
	Command                      []string          `json:"command"`
	Cloud                        *CloudConfig      `json:"cloud"`
	Cli                          CliConfig         `json:"cli"`
	FallbackCommands             [][]string        `json:"fallback_commands"`
	Cwd                          *string           `json:"cwd"`
	Env                          map[string]string `json:"env"`
	SessionMeta                  map[string]any    `json:"session_meta"`
	Revivable                    bool              `json:"revivable"`
	IdleUnloadSec                int               `json:"idle_unload_sec"`
	StallTimeoutSec              int               `json:"stall_timeout_sec"`
	TurnTimeoutSec               int               `json:"turn_timeout_sec"`
	PrintTimeout                 string            `json:"print_timeout"`
	PermissionPolicy             string            `json:"permission_policy"`
	ConfigOverrides              []string          `json:"config_overrides"`
	RemoteAllowUnsafePermissions bool              `json:"remote_allow_unsafe_permissions"`
	RemoteAllowedModels          []string          `json:"remote_allowed_models"`
	RemoteAllowedEfforts         []string          `json:"remote_allowed_efforts"`
}

func isTruthyMeta(v any) bool {
	switch x := v.(type) {
	case bool:
		return x
	case string:
		return strings.EqualFold(strings.TrimSpace(x), "true") || strings.TrimSpace(x) == "1"
	case int64:
		return x == 1
	case int:
		return x == 1
	case float64:
		return x == 1
	default:
		return false
	}
}

func (a *AgentConfig) UnsafeRemotePermissions() bool {
	if a.Protocol == "agy" {
		return true
	}
	for _, key := range []string{"yolo", "yoloMode"} {
		if y, ok := a.SessionMeta[key]; ok && isTruthyMeta(y) {
			return true
		}
	}
	if NormalizeDshPermissionMode(a.Env["DSH_PERMISSION_MODE"]) == "danger-full-access" {
		return true
	}
	var argv []string
	argv = append(argv, a.Command...)
	for _, fb := range a.FallbackCommands {
		argv = append(argv, fb...)
	}
	argv = append(argv, a.Cli.Command...)
	argv = append(argv, a.Cli.ExtraArgs...)
	argv = append(argv, a.Cli.ResumeArgs...)
	argv = append(argv, a.Cli.ModelArgs...)
	argv = append(argv, a.Cli.EffortArgs...)
	argv = append(argv, a.Cli.PromptArgs...)
	for _, arg := range argv {
		head := strings.SplitN(arg, "=", 2)[0]
		if _, bad := unsafeFlags[head]; bad {
			return true
		}
	}
	all := append(argv, a.ConfigOverrides...)
	for _, arg := range all {
		for _, part := range strings.Split(arg, "=") {
			trimmed := strings.Trim(part, `"'`)
			if trimmed == "bypassPermissions" || trimmed == "danger-full-access" || trimmed == "yoloMode" {
				return true
			}
		}
	}
	return false
}

type EnvConfig struct {
	Inherit       []string          `json:"inherit"`
	DiscoverProxy bool              `json:"discover_proxy"`
	Set           map[string]string `json:"set"`
	ProxyURL      string            `json:"proxy_url"`
	NoProxy       string            `json:"no_proxy"`
	Deny          []string          `json:"deny"`
}

func DefaultEnvConfig() EnvConfig {
	return EnvConfig{
		Inherit:       append([]string{}, DefaultInheritKeys...),
		DiscoverProxy: true,
		Set:           map[string]string{},
		Deny:          []string{},
	}
}

type ServerConfig struct {
	IdleExitSec int `json:"idle_exit_sec"`
}

type QuotaConfig struct {
	Enabled      bool    `json:"enabled"`
	TimeoutSec   float64 `json:"timeout_sec"`
	CacheSec     float64 `json:"cache_sec"`
	Experimental bool    `json:"experimental"`
}

func DefaultQuotaConfig() QuotaConfig {
	return QuotaConfig{
		Enabled:      true,
		TimeoutSec:   4.0,
		CacheSec:     300.0,
		Experimental: false,
	}
}

type CoordinatorConfig struct {
	Mode         string `json:"mode"`
	Instructions string `json:"instructions"`
}

type RemoteConfig struct {
	Enabled               bool              `json:"enabled"`
	Host                  string            `json:"host"`
	Port                  int               `json:"port"`
	RemoteCallableAgents  []string          `json:"remote_callable_agents"`
	RemoteWorkspaces      map[string]string `json:"remote_workspaces"`
	TokenTTLSec           float64           `json:"token_ttl_sec"`
	ResultFetchGraceSec   float64           `json:"result_fetch_grace_sec"`
	MaxCallsPerToken      int               `json:"max_calls_per_token"`
	MaxConcurrentPerToken int               `json:"max_concurrent_per_token"`
	RateLimitPerMin       int               `json:"rate_limit_per_min"`
	MaxBodyBytes          int               `json:"max_body_bytes"`
	RequireApproval       bool              `json:"require_approval"`
	PublicURL             string            `json:"public_url"`
	AccessNote            string            `json:"access_note"`
}

func DefaultRemoteConfig() RemoteConfig {
	return RemoteConfig{
		Enabled:               false,
		Host:                  "127.0.0.1",
		Port:                  8766,
		RemoteCallableAgents:  []string{},
		RemoteWorkspaces:      map[string]string{},
		TokenTTLSec:           3600,
		ResultFetchGraceSec:   30,
		MaxCallsPerToken:      16,
		MaxConcurrentPerToken: 2,
		RateLimitPerMin:       60,
		MaxBodyBytes:          65536,
		RequireApproval:       true,
	}
}

func IsLoopbackHost(host string) bool {
	if strings.EqualFold(host, "localhost") {
		return true
	}
	addr, err := netip.ParseAddr(host)
	return err == nil && addr.Unmap().IsLoopback()
}

func (r *RemoteConfig) Validate() error {
	if r.Host == "" || r.Host == "localhost" {
		r.Host = "127.0.0.1"
	}
	if !IsLoopbackHost(r.Host) {
		return errors.New("remote gateway must bind a loopback address")
	}
	if r.Port < 1 || r.Port > 65535 {
		return fmt.Errorf("remote port out of range: %d", r.Port)
	}
	if math.IsNaN(r.TokenTTLSec) || math.IsInf(r.TokenTTLSec, 0) || r.TokenTTLSec <= 0 {
		return errors.New("token_ttl_sec must be positive")
	}
	if math.IsNaN(r.ResultFetchGraceSec) || math.IsInf(r.ResultFetchGraceSec, 0) || r.ResultFetchGraceSec < 0 || r.ResultFetchGraceSec > 300 {
		return errors.New("result_fetch_grace_sec must be between 0 and 300")
	}
	if r.MaxCallsPerToken < 1 || r.MaxConcurrentPerToken < 1 || r.RateLimitPerMin < 1 || r.MaxBodyBytes < 1 {
		return errors.New("remote limits must be >= 1")
	}
	for name, p := range r.RemoteWorkspaces {
		if !workspaceNameRe.MatchString(name) {
			return errors.New("remote workspace names must be simple names, never paths")
		}
		expanded := paths.ExpandUser(p)
		if !filepath.IsAbs(expanded) {
			return errors.New("remote workspace paths must be absolute")
		}
	}
	return nil
}

type HubConfig struct {
	Host                   string       `json:"host"`
	Port                   int          `json:"port"`
	MaxDepth               int          `json:"max_depth"`
	AllowInsecureCallbacks bool         `json:"allow_insecure_callbacks"`
	Remote                 RemoteConfig `json:"remote"`
}

func DefaultHubConfig() HubConfig {
	return HubConfig{
		Host:     "127.0.0.1",
		Port:     8765,
		MaxDepth: 3,
		Remote:   DefaultRemoteConfig(),
	}
}

func (h *HubConfig) Validate() error {
	if h.Host == "" {
		h.Host = "127.0.0.1"
	}
	if h.Port < 1 || h.Port > 65535 {
		return fmt.Errorf("hub port out of range: %d", h.Port)
	}
	if h.MaxDepth < 0 {
		return errors.New("hub max_depth must be non-negative")
	}
	if err := h.Remote.Validate(); err != nil {
		return err
	}
	if h.Remote.Enabled && h.Remote.Port == h.Port {
		return errors.New("remote gateway and admin must use separate ports")
	}
	return nil
}

type AppConfig struct {
	Hub         HubConfig               `json:"hub"`
	Agents      map[string]*AgentConfig `json:"agents"`
	Env         EnvConfig               `json:"env"`
	Server      ServerConfig            `json:"server"`
	Coordinator CoordinatorConfig       `json:"coordinator"`
	Quota       QuotaConfig             `json:"quota"`
	Warnings    []string                `json:"warnings"`
}

func (c *AppConfig) Get(name string) (*AgentConfig, error) {
	if a, ok := c.Agents[name]; ok {
		return a, nil
	}
	known := make([]string, 0, len(c.Agents))
	for k := range c.Agents {
		known = append(known, k)
	}
	sort.Strings(known)
	label := "(none)"
	if len(known) > 0 {
		label = strings.Join(known, ", ")
	}
	return nil, fmt.Errorf("unknown agent %q; known: %s", name, label)
}

func (c *AppConfig) ValidateRemoteAgents() error {
	if !c.Hub.Remote.Enabled {
		return nil
	}
	for _, name := range c.Hub.Remote.RemoteCallableAgents {
		agent, err := c.Get(name)
		if err != nil {
			return err
		}
		if agent.RemoteAllowUnsafePermissions {
			slog.Warn("remote agent explicitly allows unsafe permissions", "agent", name)
		} else if agent.UnsafeRemotePermissions() {
			return fmt.Errorf("remote agent %s skips permissions; set remote_allow_unsafe_permissions=true to explicitly opt in", name)
		}
	}
	return nil
}

// LoadOptions configures LoadWithOptions.
type LoadOptions struct {
	// QuarantineCorrupt moves an unparsable or incompatible user agents.toml to
	// agents.toml.corrupt-* instead of aborting startup.
	QuarantineCorrupt bool
}

// Load loads the embedded default agents.toml merged with <home>/agents.toml.
// Fails closed on invalid user TOML (preventing silent downgrade of coordinator.mode,
// env.deny, or permission policies); use LoadWithOptions(..., LoadOptions{QuarantineCorrupt: true})
// or `agent-bridge migrate-v1` to quarantine unreadable overlays explicitly.
func Load(home string) (*AppConfig, error) {
	return LoadWithOptions(home, LoadOptions{QuarantineCorrupt: false})
}

// LoadStrict loads config and returns an error on invalid user agents.toml without quarantining.
func LoadStrict(home string) (*AppConfig, error) {
	return LoadWithOptions(home, LoadOptions{QuarantineCorrupt: false})
}

func LoadWithOptions(home string, opts LoadOptions) (*AppConfig, error) {
	bundledRaw := map[string]any{}
	if _, err := toml.Decode(string(embedassets.AgentsTOML), &bundledRaw); err != nil {
		return nil, fmt.Errorf("decode bundled agents.toml: %w", err)
	}
	if home == "" {
		home = paths.BridgeHome()
	}
	overlayPath := filepath.Join(home, "agents.toml")
	overlayRaw := map[string]any{}
	var warnings []string
	if data, err := os.ReadFile(overlayPath); err == nil {
		if _, terr := toml.Decode(string(data), &overlayRaw); terr != nil {
			if opts.QuarantineCorrupt {
				qpath, qerr := persist.QuarantineCorrupt(overlayPath)
				if qerr == nil {
					msg := fmt.Sprintf("moved unreadable %s to %s (%v); using defaults", overlayPath, qpath, terr)
					slog.Warn(msg)
					warnings = append(warnings, msg)
					overlayRaw = map[string]any{}
				} else {
					return nil, fmt.Errorf("%s is not valid TOML: %w (and quarantine failed: %v)", overlayPath, terr, qerr)
				}
			} else {
				return nil, fmt.Errorf("%s is not valid TOML: %w. Fix or delete the file, or run `agent-bridge migrate-v1` to quarantine it.", overlayPath, terr)
			}
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}

	supported := map[string]bool{
		"agents": true, "env": true, "server": true, "coordinator": true, "quota": true, "hub": true,
	}
	var unsupported []string
	for k := range overlayRaw {
		if !supported[k] {
			unsupported = append(unsupported, k)
		}
	}
	sort.Strings(unsupported)
	if len(unsupported) > 0 {
		warnings = append(warnings, "unsupported agents.toml section(s) ignored: "+strings.Join(unsupported, ", "))
	}

	cfg, buildErr := buildAppConfig(bundledRaw, overlayRaw, warnings)
	if buildErr != nil {
		return nil, buildErr
	}
	return cfg, nil
}

func isBareCodexCommand(cmd []string) bool {
	if len(cmd) == 0 {
		return false
	}
	base := strings.ToLower(filepath.Base(cmd[0]))
	base = strings.TrimSuffix(base, ".exe")
	base = strings.TrimSuffix(base, ".cmd")
	base = strings.TrimSuffix(base, ".bat")
	return base == "codex"
}

func referencesLegacyDSHWrapper(cmd []string) bool {
	for _, arg := range cmd {
		lower := strings.ToLower(arg)
		if strings.Contains(lower, "dsh-acp-demo") || strings.Contains(lower, "cordis") {
			return true
		}
	}
	return false
}

func buildAppConfig(bundledRaw, overlayRaw map[string]any, warnings []string) (*AppConfig, error) {
	bundledAgents := rawAgents(bundledRaw)
	overlayAgents := rawAgents(overlayRaw)
	merged := map[string]map[string]any{}
	for name, spec := range bundledAgents {
		merged[name] = copyMap(spec)
	}
	for name, spec := range overlayAgents {
		// v1 compatibility shims:
		// 1. protocol = "codex" -> protocol = "acp", command = ["codex-acp"]
		// 2. dsh command referencing dsh-acp-demo/cordis -> ["dsh", "--profile", "acp"]
		patched := copyMap(spec)
		if proto, _ := patched["protocol"].(string); strings.EqualFold(strings.TrimSpace(proto), "codex") {
			patched["protocol"] = "acp"
			cmd := asStringSlice(patched["command"])
			if len(cmd) == 0 || isBareCodexCommand(cmd) {
				patched["command"] = []any{"codex-acp"}
			}
			warnings = append(warnings, fmt.Sprintf("agent %s: legacy v1 protocol='codex' mapped to protocol='acp' (codex-acp); run `agent-bridge migrate-v1` to update agents.toml", name))
		}
		if name == "dsh" {
			cmd := asStringSlice(patched["command"])
			if referencesLegacyDSHWrapper(cmd) {
				patched["command"] = []any{"dsh", "--profile", "acp"}
				warnings = append(warnings, "agent dsh: legacy dsh-acp-demo/Cordis command mapped to native `dsh --profile acp`; run `agent-bridge migrate-v1` to update agents.toml")
			}
		}
		merged[name] = mergeAgentSpec(merged[name], patched)
	}

	agents := make(map[string]*AgentConfig, len(merged))
	for name, spec := range merged {
		ac, err := parseAgentConfig(name, spec)
		if err != nil {
			return nil, fmt.Errorf("agent %s: %w", name, err)
		}
		agents[name] = ac
	}
	if os.Getenv("AGENT_BRIDGE_ENABLE_FAKE") == "1" {
		agents["fake"] = &AgentConfig{
			Name:             "fake",
			Protocol:         "fake",
			Command:          []string{"fake"},
			Cli:              DefaultCliConfig(),
			Env:              map[string]string{},
			SessionMeta:      map[string]any{},
			Revivable:        true,
			IdleUnloadSec:    0,
			StallTimeoutSec:  1800,
			TurnTimeoutSec:   0,
			PrintTimeout:     "120m",
			PermissionPolicy: "allow_once",
		}
	}

	envCfg := DefaultEnvConfig()
	if m, err := coerceEnv(bundledRaw); err != nil {
		return nil, err
	} else {
		applyEnvMap(&envCfg, m)
	}
	if m, err := coerceEnv(overlayRaw); err != nil {
		return nil, err
	} else {
		applyEnvMap(&envCfg, m)
	}

	serverCfg := ServerConfig{}
	if err := applyServer(&serverCfg, bundledRaw); err != nil {
		return nil, err
	}
	if err := applyServer(&serverCfg, overlayRaw); err != nil {
		return nil, err
	}

	coordCfg := CoordinatorConfig{Mode: "auto"}
	if err := applyCoordinator(&coordCfg, bundledRaw); err != nil {
		return nil, err
	}
	if err := applyCoordinator(&coordCfg, overlayRaw); err != nil {
		return nil, err
	}
	if envMode := os.Getenv("AGENT_BRIDGE_MODE"); envMode != "" {
		coordCfg.Mode = envMode
	}
	coordCfg.Mode, _ = NormalizeCoordinatorMode(coordCfg.Mode, false)

	quotaCfg := DefaultQuotaConfig()
	if err := applyQuota(&quotaCfg, bundledRaw); err != nil {
		return nil, err
	}
	if err := applyQuota(&quotaCfg, overlayRaw); err != nil {
		return nil, err
	}

	hubCfg := DefaultHubConfig()
	if err := applyHub(&hubCfg, bundledRaw); err != nil {
		return nil, err
	}
	if err := applyHub(&hubCfg, overlayRaw); err != nil {
		return nil, err
	}
	if err := hubCfg.Validate(); err != nil {
		return nil, err
	}

	app := &AppConfig{
		Hub:         hubCfg,
		Agents:      agents,
		Env:         envCfg,
		Server:      serverCfg,
		Coordinator: coordCfg,
		Quota:       quotaCfg,
		Warnings:    warnings,
	}
	if err := app.ValidateRemoteAgents(); err != nil {
		return nil, err
	}
	return app, nil
}

func rawAgents(raw map[string]any) map[string]map[string]any {
	out := map[string]map[string]any{}
	block, ok := raw["agents"].(map[string]any)
	if !ok {
		return out
	}
	for name, v := range block {
		if spec, ok := v.(map[string]any); ok {
			out[name] = copyMap(spec)
		}
	}
	return out
}

func copyMap(m map[string]any) map[string]any {
	if m == nil {
		return map[string]any{}
	}
	out := make(map[string]any, len(m))
	for k, v := range m {
		out[k] = v
	}
	return out
}

func isEmptyOverlayValue(v any) bool {
	if v == nil {
		return true
	}
	switch x := v.(type) {
	case []any:
		return len(x) == 0
	case []string:
		return len(x) == 0
	case map[string]any:
		return len(x) == 0
	}
	return false
}

func mergeAgentSpec(base, overlay map[string]any) map[string]any {
	out := copyMap(base)
	for k, v := range overlay {
		if isEmptyOverlayValue(v) {
			continue
		}
		if k == "env" || k == "cli" || k == "cloud" {
			if bm, bok := out[k].(map[string]any); bok {
				if om, ook := v.(map[string]any); ook {
					merged := copyMap(bm)
					for mk, mv := range om {
						merged[mk] = mv
					}
					out[k] = merged
					continue
				}
			}
		}
		out[k] = v
	}
	return out
}

func parseAgentConfig(name string, spec map[string]any) (*AgentConfig, error) {
	ac := &AgentConfig{
		Name:                 name,
		Protocol:             asString(spec["protocol"]),
		Command:              asStringSlice(spec["command"]),
		Cli:                  DefaultCliConfig(),
		FallbackCommands:     asStringSlice2D(spec["fallback_commands"]),
		Env:                  asStringMap(spec["env"]),
		SessionMeta:          map[string]any{},
		StallTimeoutSec:      1800,
		TurnTimeoutSec:       0,
		PrintTimeout:         "120m",
		PermissionPolicy:     "allow_once",
		ConfigOverrides:      asStringSlice(spec["config_overrides"]),
		RemoteAllowedModels:  asStringSlice(spec["remote_allowed_models"]),
		RemoteAllowedEfforts: asStringSlice(spec["remote_allowed_efforts"]),
	}
	if rawProto, exists := spec["protocol"]; exists {
		if _, ok := rawProto.(string); !ok {
			return nil, errors.New("protocol must be a string")
		}
	}
	if ac.Protocol == "" {
		return nil, errors.New("protocol is required")
	}
	if rawSM, exists := spec["session_meta"]; exists {
		sm, ok := rawSM.(map[string]any)
		if !ok {
			return nil, errors.New("session_meta must be a table")
		}
		ac.SessionMeta = copyMap(sm)
	}
	if rawCwd, exists := spec["cwd"]; exists {
		cwd, ok := rawCwd.(string)
		if !ok {
			return nil, errors.New("cwd must be a string")
		}
		if cwd != "" {
			ac.Cwd = &cwd
		}
	}
	if rawRev, exists := spec["revivable"]; exists {
		v, ok := rawRev.(bool)
		if !ok {
			return nil, errors.New("revivable must be a boolean")
		}
		ac.Revivable = v
	}
	if rawIdle, exists := spec["idle_unload_sec"]; exists {
		v, ok := asInt(rawIdle)
		if !ok || v < 0 {
			return nil, errors.New("idle_unload_sec must be a non-negative integer")
		}
		ac.IdleUnloadSec = v
	}
	rawStall, hasStall := spec["stall_timeout_sec"]
	if hasStall {
		v, ok := asInt(rawStall)
		if !ok || v < 0 {
			return nil, errors.New("stall_timeout_sec must be a non-negative integer")
		}
		ac.StallTimeoutSec = v
	}
	rawTurn, hasTurn := spec["turn_timeout_sec"]
	if hasTurn {
		v, ok := asInt(rawTurn)
		if !ok || v < 0 {
			return nil, errors.New("turn_timeout_sec must be a non-negative integer")
		}
		ac.TurnTimeoutSec = v
	}
	if rawPT, exists := spec["print_timeout"]; exists {
		v, ok := rawPT.(string)
		if !ok {
			return nil, errors.New("print_timeout must be a string")
		}
		if v != "" {
			ac.PrintTimeout = v
		}
	}
	if rawPP, exists := spec["permission_policy"]; exists {
		v, ok := rawPP.(string)
		if !ok {
			return nil, errors.New("permission_policy must be a string")
		}
		if v != "" {
			ac.PermissionPolicy = v
		}
	}
	if rawUnsafe, exists := spec["remote_allow_unsafe_permissions"]; exists {
		v, ok := rawUnsafe.(bool)
		if !ok {
			return nil, errors.New("remote_allow_unsafe_permissions must be a boolean")
		}
		ac.RemoteAllowUnsafePermissions = v
	}
	for _, m := range ac.RemoteAllowedModels {
		if err := model.ValidateSelectionStr(m, "model"); err != nil {
			return nil, err
		}
	}
	for _, e := range ac.RemoteAllowedEfforts {
		if err := model.ValidateSelectionStr(e, "effort"); err != nil {
			return nil, err
		}
	}
	if rawCli, exists := spec["cli"]; exists {
		cliMap, ok := rawCli.(map[string]any)
		if !ok {
			return nil, errors.New("cli must be a table")
		}
		if err := parseCliConfig(&ac.Cli, cliMap); err != nil {
			return nil, err
		}
	}
	if rawCloud, exists := spec["cloud"]; exists {
		cloudMap, ok := rawCloud.(map[string]any)
		if !ok {
			return nil, errors.New("cloud must be a table")
		}
		cc, err := parseCloudConfig(cloudMap)
		if err != nil {
			return nil, err
		}
		ac.Cloud = cc
	}
	if ac.Protocol == "cloud" {
		if ac.Cloud == nil {
			return nil, errors.New("cloud protocol requires a cloud configuration")
		}
		if !hasStall {
			ac.StallTimeoutSec = 0
		}
		if !hasTurn {
			ac.TurnTimeoutSec = 86400
		}
	} else if len(ac.Command) == 0 {
		return nil, errors.New("command is required for local agents")
	}
	return ac, nil
}

func parseCliConfig(dst *CliConfig, raw map[string]any) error {
	if _, ok := raw["command"]; ok {
		dst.Command = asStringSlice(raw["command"])
	}
	_, hasPromptArgs := raw["prompt_args"]
	if hasPromptArgs {
		dst.PromptArgs = asStringSlice(raw["prompt_args"])
	}
	if rawStdin, exists := raw["prompt_stdin"]; exists {
		v, ok := rawStdin.(bool)
		if !ok {
			return errors.New("cli.prompt_stdin must be a boolean")
		}
		dst.PromptStdin = v
		if v && !hasPromptArgs {
			dst.PromptArgs = []string{}
		}
	}
	if _, ok := raw["resume_args"]; ok {
		dst.ResumeArgs = asStringSlice(raw["resume_args"])
	}
	if _, ok := raw["model_args"]; ok {
		dst.ModelArgs = asStringSlice(raw["model_args"])
	}
	if _, ok := raw["effort_args"]; ok {
		dst.EffortArgs = asStringSlice(raw["effort_args"])
	}
	if _, ok := raw["extra_args"]; ok {
		dst.ExtraArgs = asStringSlice(raw["extra_args"])
	}
	if rawParser, exists := raw["parser"]; exists {
		p, ok := rawParser.(string)
		if !ok {
			return errors.New("cli.parser must be a string")
		}
		if p != "" {
			if !validCliParsers[p] {
				return fmt.Errorf("invalid cli.parser %q", p)
			}
			dst.Parser = p
		}
	}
	return nil
}

func parseCloudConfig(raw map[string]any) (*CloudConfig, error) {
	cc := &CloudConfig{
		Provider:        asString(raw["provider"]),
		APIKeyEnv:       asString(raw["api_key_env"]),
		BaseURL:         asString(raw["base_url"]),
		OrgIDEnv:        asString(raw["org_id_env"]),
		PollIntervalSec: 5.0,
	}
	if rawOrg, exists := raw["org_id"]; exists {
		v, ok := rawOrg.(string)
		if !ok {
			return nil, errors.New("cloud.org_id must be a string")
		}
		cc.OrgID = &v
	}
	if rawRepo, exists := raw["repo"]; exists {
		v, ok := rawRepo.(string)
		if !ok {
			return nil, errors.New("cloud.repo must be a string")
		}
		cc.Repo = &v
	}
	if rawRef, exists := raw["ref"]; exists {
		v, ok := rawRef.(string)
		if !ok {
			return nil, errors.New("cloud.ref must be a string")
		}
		cc.Ref = &v
	}
	if rawPR, exists := raw["auto_create_pr"]; exists {
		v, ok := rawPR.(bool)
		if !ok {
			return nil, errors.New("cloud.auto_create_pr must be a boolean")
		}
		cc.AutoCreatePR = v
	}
	if rawModel, exists := raw["model"]; exists {
		v, ok := rawModel.(string)
		if !ok {
			return nil, errors.New("cloud.model must be a string")
		}
		cc.Model = &v
	}
	if rawDM, exists := raw["devin_mode"]; exists {
		v, ok := rawDM.(string)
		if !ok {
			return nil, errors.New("cloud.devin_mode must be a string")
		}
		cc.DevinMode = &v
	}
	if rawACU, exists := raw["max_acu_limit"]; exists {
		v, ok := asInt(rawACU)
		if !ok {
			return nil, errors.New("cloud.max_acu_limit must be an integer")
		}
		cc.MaxACULimit = &v
	}
	if _, present := raw["poll_interval_sec"]; present {
		f, ok := asFloat(raw["poll_interval_sec"])
		if !ok || f <= 0 {
			return nil, errors.New("cloud poll_interval_sec must be a finite positive number")
		}
		cc.PollIntervalSec = f
	}
	if err := cc.ValidateAndDefaults(); err != nil {
		return nil, err
	}
	return cc, nil
}

func coerceEnv(raw map[string]any) (map[string]any, error) {
	rawBlock, exists := raw["env"]
	if !exists {
		return nil, nil
	}
	block, ok := rawBlock.(map[string]any)
	if !ok {
		return nil, errors.New("env section must be a table")
	}
	out := map[string]any{}
	if v, ok := block["inherit"]; ok && v != nil {
		if s, isStr := v.(string); isStr {
			out["inherit"] = []string{s}
		} else {
			out["inherit"] = asStringSlice(v)
		}
	}
	if rawDP, exists := block["discover_proxy"]; exists {
		v, ok := rawDP.(bool)
		if !ok {
			return nil, errors.New("env.discover_proxy must be a boolean")
		}
		out["discover_proxy"] = v
	}
	if rawSet, exists := block["set"]; exists {
		setBlock, ok := rawSet.(map[string]any)
		if !ok {
			return nil, errors.New("env.set must be a table")
		}
		m := map[string]string{}
		for k, v := range setBlock {
			if v != nil {
				m[k] = fmt.Sprint(v)
			}
		}
		out["set"] = m
	}
	proxy, _ := block["proxy"].(map[string]any)
	if u := firstNonEmpty(asString(proxy["url"]), asString(block["proxy_url"])); u != "" {
		out["proxy_url"] = strings.TrimSpace(u)
	}
	if np := firstNonEmpty(asString(proxy["no_proxy"]), asString(proxy["no"]), asString(block["no_proxy"])); np != "" {
		out["no_proxy"] = strings.TrimSpace(np)
	}
	if v, ok := block["deny"]; ok && v != nil {
		if s, isStr := v.(string); isStr {
			out["deny"] = []string{s}
		} else {
			out["deny"] = asStringSlice(v)
		}
	}
	return out, nil
}

func applyEnvMap(dst *EnvConfig, m map[string]any) {
	if m == nil {
		return
	}
	if v, ok := m["inherit"].([]string); ok {
		dst.Inherit = append([]string{}, v...)
	}
	if v, ok := m["discover_proxy"].(bool); ok {
		dst.DiscoverProxy = v
	}
	if v, ok := m["set"].(map[string]string); ok {
		if dst.Set == nil {
			dst.Set = map[string]string{}
		}
		for k, val := range v {
			dst.Set[k] = val
		}
	}
	if v, ok := m["proxy_url"].(string); ok && v != "" {
		dst.ProxyURL = v
	}
	if v, ok := m["no_proxy"].(string); ok && v != "" {
		dst.NoProxy = v
	}
	if v, ok := m["deny"].([]string); ok {
		dst.Deny = append(dst.Deny, v...)
	}
}

func applyServer(dst *ServerConfig, raw map[string]any) error {
	rawBlock, exists := raw["server"]
	if !exists {
		return nil
	}
	block, ok := rawBlock.(map[string]any)
	if !ok {
		return errors.New("server section must be a table")
	}
	if rawIdle, exists := block["idle_exit_sec"]; exists {
		v, ok := asInt(rawIdle)
		if !ok || v < 0 {
			return errors.New("server.idle_exit_sec must be a non-negative integer")
		}
		dst.IdleExitSec = v
	}
	return nil
}

func applyCoordinator(dst *CoordinatorConfig, raw map[string]any) error {
	rawBlock, exists := raw["coordinator"]
	if !exists {
		return nil
	}
	block, ok := rawBlock.(map[string]any)
	if !ok {
		return errors.New("coordinator section must be a table")
	}
	if rawMode, exists := block["mode"]; exists {
		v, ok := rawMode.(string)
		if !ok {
			return errors.New("coordinator.mode must be a string")
		}
		dst.Mode = v
	}
	if rawInstr, exists := block["instructions"]; exists {
		v, ok := rawInstr.(string)
		if !ok {
			return errors.New("coordinator.instructions must be a string")
		}
		dst.Instructions = strings.TrimSpace(v)
	}
	return nil
}

func applyQuota(dst *QuotaConfig, raw map[string]any) error {
	rawBlock, exists := raw["quota"]
	if !exists {
		return nil
	}
	block, ok := rawBlock.(map[string]any)
	if !ok {
		return errors.New("quota section must be a table")
	}
	if rawEnabled, exists := block["enabled"]; exists {
		v, ok := rawEnabled.(bool)
		if !ok {
			return errors.New("quota.enabled must be a boolean")
		}
		dst.Enabled = v
	}
	if _, present := block["timeout_sec"]; present {
		f, ok := asFloat(block["timeout_sec"])
		if !ok || f <= 0 {
			return errors.New("quota.timeout_sec must be a finite positive number")
		}
		dst.TimeoutSec = f
	}
	if _, present := block["cache_sec"]; present {
		f, ok := asFloat(block["cache_sec"])
		if !ok || f < 0 {
			return errors.New("quota.cache_sec must be a finite non-negative number")
		}
		dst.CacheSec = f
	}
	if rawExp, exists := block["experimental"]; exists {
		v, ok := rawExp.(bool)
		if !ok {
			return errors.New("quota.experimental must be a boolean")
		}
		dst.Experimental = v
	}
	return nil
}

func applyHub(dst *HubConfig, raw map[string]any) error {
	rawBlock, exists := raw["hub"]
	if !exists {
		return nil
	}
	block, ok := rawBlock.(map[string]any)
	if !ok {
		return errors.New("hub section must be a table")
	}
	if rawHost, exists := block["host"]; exists {
		v, ok := rawHost.(string)
		if !ok {
			return errors.New("hub.host must be a string")
		}
		if v != "" {
			dst.Host = v
		}
	}
	if rawPort, exists := block["port"]; exists {
		v, ok := asInt(rawPort)
		if !ok {
			return errors.New("hub.port must be an integer")
		}
		dst.Port = v
	}
	if rawDepth, exists := block["max_depth"]; exists {
		v, ok := asInt(rawDepth)
		if !ok {
			return errors.New("hub.max_depth must be an integer")
		}
		dst.MaxDepth = v
	}
	if rawInsec, exists := block["allow_insecure_callbacks"]; exists {
		v, ok := rawInsec.(bool)
		if !ok {
			return errors.New("hub.allow_insecure_callbacks must be a boolean")
		}
		dst.AllowInsecureCallbacks = v
	}
	if rawRemote, exists := block["remote"]; exists {
		rb, ok := rawRemote.(map[string]any)
		if !ok {
			return errors.New("hub.remote must be a table")
		}
		if _, removed := rb["require_cf_access"]; removed {
			return errors.New("require_cf_access was removed; configure Cloudflare Access authentication at the edge")
		}
		if rawEnabled, exists := rb["enabled"]; exists {
			v, ok := rawEnabled.(bool)
			if !ok {
				return errors.New("hub.remote.enabled must be a boolean")
			}
			dst.Remote.Enabled = v
		}
		if rawHost, exists := rb["host"]; exists {
			v, ok := rawHost.(string)
			if !ok {
				return errors.New("hub.remote.host must be a string")
			}
			if v != "" {
				dst.Remote.Host = v
			}
		}
		if rawPort, exists := rb["port"]; exists {
			v, ok := asInt(rawPort)
			if !ok {
				return errors.New("hub.remote.port must be an integer")
			}
			dst.Remote.Port = v
		}
		if _, ok := rb["remote_callable_agents"]; ok {
			dst.Remote.RemoteCallableAgents = asStringSlice(rb["remote_callable_agents"])
		}
		if _, ok := rb["remote_workspaces"]; ok {
			dst.Remote.RemoteWorkspaces = asStringMap(rb["remote_workspaces"])
		}
		if rawTTL, exists := rb["token_ttl_sec"]; exists {
			v, ok := asFloat(rawTTL)
			if !ok {
				return errors.New("hub.remote.token_ttl_sec must be a finite number")
			}
			dst.Remote.TokenTTLSec = v
		}
		if rawGrace, exists := rb["result_fetch_grace_sec"]; exists {
			v, ok := asFloat(rawGrace)
			if !ok {
				return errors.New("hub.remote.result_fetch_grace_sec must be a finite number")
			}
			dst.Remote.ResultFetchGraceSec = v
		}
		if rawCalls, exists := rb["max_calls_per_token"]; exists {
			v, ok := asInt(rawCalls)
			if !ok {
				return errors.New("hub.remote.max_calls_per_token must be an integer")
			}
			dst.Remote.MaxCallsPerToken = v
		}
		if rawConc, exists := rb["max_concurrent_per_token"]; exists {
			v, ok := asInt(rawConc)
			if !ok {
				return errors.New("hub.remote.max_concurrent_per_token must be an integer")
			}
			dst.Remote.MaxConcurrentPerToken = v
		}
		if rawRate, exists := rb["rate_limit_per_min"]; exists {
			v, ok := asInt(rawRate)
			if !ok {
				return errors.New("hub.remote.rate_limit_per_min must be an integer")
			}
			dst.Remote.RateLimitPerMin = v
		}
		if rawBody, exists := rb["max_body_bytes"]; exists {
			v, ok := asInt(rawBody)
			if !ok {
				return errors.New("hub.remote.max_body_bytes must be an integer")
			}
			dst.Remote.MaxBodyBytes = v
		}
		if rawReq, exists := rb["require_approval"]; exists {
			v, ok := rawReq.(bool)
			if !ok {
				return errors.New("hub.remote.require_approval must be a boolean")
			}
			dst.Remote.RequireApproval = v
		}
		if rawPub, exists := rb["public_url"]; exists {
			v, ok := rawPub.(string)
			if !ok {
				return errors.New("hub.remote.public_url must be a string")
			}
			dst.Remote.PublicURL = v
		}
		if rawNote, exists := rb["access_note"]; exists {
			v, ok := rawNote.(string)
			if !ok {
				return errors.New("hub.remote.access_note must be a string")
			}
			dst.Remote.AccessNote = v
		}
	}
	return nil
}

// WriteCoordinatorOverlay rewrites only the [coordinator] section of <home>/agents.toml,
// keeping all other tables and comments intact, with file locking and a round-trip TOML self-check.
func WriteCoordinatorOverlay(home string, mode, instructions *string) (string, error) {
	if home == "" {
		home = paths.BridgeHome()
	}
	path := filepath.Join(home, "agents.toml")
	var writtenPath string
	err := persist.WithLock(path+".lock", 5*time.Second, func() error {
		var text string
		if raw, err := os.ReadFile(path); err == nil {
			text = string(raw)
		} else if !errors.Is(err, os.ErrNotExist) {
			return err
		}
		original := map[string]any{}
		if _, err := toml.Decode(text, &original); err != nil {
			return fmt.Errorf("%s is not valid TOML (%w); fix it by hand first", path, err)
		}
		existing, _ := original["coordinator"].(map[string]any)
		var newMode *string
		if mode != nil {
			newMode = mode
		} else if existing != nil {
			if s, ok := existing["mode"].(string); ok {
				newMode = &s
			}
		}
		var newInstr *string
		if instructions != nil {
			normalized := strings.ReplaceAll(*instructions, "\r\n", "\n")
			newInstr = &normalized
		} else if existing != nil {
			if s, ok := existing["instructions"].(string); ok {
				normalized := strings.ReplaceAll(s, "\r\n", "\n")
				newInstr = &normalized
			}
		}
		lines := []string{"[coordinator]"}
		var writtenMode string
		if newMode != nil {
			m, err := NormalizeCoordinatorMode(*newMode, true)
			if err != nil {
				return err
			}
			writtenMode = m
			lines = append(lines, fmt.Sprintf(`mode = "%s"`, m))
		}
		if newInstr != nil {
			lines = append(lines, fmt.Sprintf("instructions = %s", tomlString(*newInstr)))
		}
		block := strings.Join(lines, "\n") + "\n"

		start, end, found, err := coordinatorSpan(text)
		if err != nil {
			return fmt.Errorf("could not isolate the [coordinator] table in %s: %w", path, err)
		}
		var newText string
		if found {
			newText = text[:start] + block + text[end:]
		} else if strings.TrimSpace(text) == "" {
			newText = block
		} else {
			newText = strings.TrimRight(text, " \t\r\n") + "\n\n" + block
		}

		parsed := map[string]any{}
		if _, err := toml.Decode(newText, &parsed); err != nil {
			return errors.New("refusing to write agents.toml: rewritten [coordinator] block failed self-check")
		}
		coord, ok := parsed["coordinator"].(map[string]any)
		if !ok {
			return errors.New("refusing to write agents.toml: rewritten [coordinator] block failed self-check")
		}
		if newMode != nil && asString(coord["mode"]) != writtenMode {
			return errors.New("refusing to write agents.toml: rewritten [coordinator] block failed self-check")
		}
		if newInstr != nil && strings.TrimSpace(asString(coord["instructions"])) != strings.TrimSpace(*newInstr) {
			return errors.New("refusing to write agents.toml: rewritten [coordinator] block failed self-check")
		}
		origOther := withoutKey(original, "coordinator")
		parsedOther := withoutKey(parsed, "coordinator")
		if !reflect.DeepEqual(origOther, parsedOther) {
			return errors.New("refusing to write agents.toml: rewritten [coordinator] block failed self-check")
		}
		// Ensure any subtables under [coordinator.*] were preserved intact.
		for k, v := range existing {
			if k == "mode" || k == "instructions" {
				continue
			}
			if !reflect.DeepEqual(coord[k], v) {
				return errors.New("refusing to write agents.toml: rewritten [coordinator] block dropped extra keys/subtables")
			}
		}

		if err := persist.AtomicWriteText(path, newText); err != nil {
			return err
		}
		writtenPath = path
		return nil
	})
	if err != nil {
		return "", err
	}
	return writtenPath, nil
}

func hasDisallowedTOMLControl(v string, allowNewline bool) bool {
	for _, r := range v {
		if r == '\t' {
			continue
		}
		if allowNewline && r == '\n' {
			continue
		}
		if r < 0x20 || r == 0x7f {
			return true
		}
	}
	return false
}

func tomlString(v string) string {
	v = strings.ReplaceAll(v, "\r\n", "\n")
	if v == "" {
		return `""`
	}
	if !strings.ContainsAny(v, "\n\"\\") && !hasDisallowedTOMLControl(v, false) {
		return `"` + v + `"`
	}
	if !hasDisallowedTOMLControl(v, true) && !strings.Contains(v, "'''") && !strings.HasSuffix(v, "'") {
		return "'''\n" + v + "\n'''"
	}
	b, _ := json.Marshal(v)
	return string(b)
}

func onlySubtables(v any) bool {
	if v == nil {
		return true
	}
	m, ok := v.(map[string]any)
	if !ok {
		return false
	}
	for _, item := range m {
		if _, isMap := item.(map[string]any); !isMap {
			return false
		}
	}
	return true
}

func coordinatorSpan(text string) (int, int, bool, error) {
	headMatches := coordinatorHeadRe.FindAllStringIndex(text, -1)
	if len(headMatches) == 0 {
		return 0, 0, false, nil
	}
	for _, loc := range headMatches {
		start, headerEnd := loc[0], loc[1]
		matches := nextTableRe.FindAllStringIndex(text[headerEnd:], -1)
		ends := make([]int, 0, len(matches)+1)
		for _, m := range matches {
			ends = append(ends, headerEnd+m[0])
		}
		ends = append(ends, len(text))
		for _, end := range ends {
			block := text[start:end]
			rest := text[:start] + text[end:]
			pb := map[string]any{}
			if _, err := toml.Decode(block, &pb); err != nil {
				continue
			}
			pr := map[string]any{}
			if strings.TrimSpace(rest) != "" {
				if _, err := toml.Decode(rest, &pr); err != nil {
					continue
				}
			}
			if len(pb) == 1 && pb["coordinator"] != nil && onlySubtables(pr["coordinator"]) {
				trimmed := trimTrailingBlankAndCommentLines(text, start, end)
				pt := map[string]any{}
				if _, err := toml.Decode(text[start:trimmed], &pt); err == nil && len(pt) == 1 && pt["coordinator"] != nil {
					return start, trimmed, true, nil
				}
				return start, end, true, nil
			}
		}
	}
	// If none of the regex matches isolated a real [coordinator] table (e.g., all
	// occurrences were inside multiline strings), verify whether the TOML actually
	// contains a top-level [coordinator] table at all.
	var check map[string]any
	if _, err := toml.Decode(text, &check); err == nil {
		if _, hasCoord := check["coordinator"]; !hasCoord {
			return 0, 0, false, nil
		}
	}
	return 0, 0, false, errors.New("could not isolate the [coordinator] table")
}

func trimTrailingBlankAndCommentLines(text string, start, end int) int {
	sub := text[start:end]
	lines := strings.SplitAfter(sub, "\n")
	for len(lines) > 0 {
		last := strings.TrimSpace(lines[len(lines)-1])
		if last == "" || strings.HasPrefix(last, "#") {
			lines = lines[:len(lines)-1]
		} else {
			break
		}
	}
	total := 0
	for _, l := range lines {
		total += len(l)
	}
	return start + total
}

func withoutKey(m map[string]any, skip string) map[string]any {
	out := make(map[string]any, len(m))
	for k, v := range m {
		if k != skip {
			out[k] = v
		}
	}
	return out
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if strings.TrimSpace(v) != "" {
			return v
		}
	}
	return ""
}

func asString(v any) string {
	if s, ok := v.(string); ok {
		return s
	}
	return ""
}

func asStringSlice(v any) []string {
	switch x := v.(type) {
	case []string:
		return append([]string{}, x...)
	case []any:
		out := make([]string, 0, len(x))
		for _, item := range x {
			if item != nil {
				out = append(out, fmt.Sprint(item))
			}
		}
		return out
	default:
		return []string{}
	}
}

func asStringSlice2D(v any) [][]string {
	arr, ok := v.([]any)
	if !ok {
		return [][]string{}
	}
	out := make([][]string, 0, len(arr))
	for _, item := range arr {
		out = append(out, asStringSlice(item))
	}
	return out
}

func asStringMap(v any) map[string]string {
	out := map[string]string{}
	m, ok := v.(map[string]any)
	if !ok {
		return out
	}
	for k, val := range m {
		if val != nil {
			out[k] = fmt.Sprint(val)
		}
	}
	return out
}

func asInt(v any) (int, bool) {
	switch x := v.(type) {
	case int:
		return x, true
	case int64:
		return int(x), true
	case uint64:
		if x > math.MaxInt {
			return 0, false
		}
		return int(x), true
	case float64:
		if math.IsNaN(x) || math.IsInf(x, 0) || math.Trunc(x) != x {
			return 0, false
		}
		return int(x), true
	}
	return 0, false
}

func asFloat(v any) (float64, bool) {
	switch x := v.(type) {
	case float64:
		if math.IsNaN(x) || math.IsInf(x, 0) {
			return 0, false
		}
		return x, true
	case int64:
		return float64(x), true
	case int:
		return float64(x), true
	}
	return 0, false
}
