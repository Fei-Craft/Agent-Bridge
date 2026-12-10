package probe

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"os"
	"os/exec"
	"regexp"
	"strings"
	"time"

	"github.com/Fei-Craft/Agent-Bridge/go-v2/internal/acp"
	"github.com/Fei-Craft/Agent-Bridge/go-v2/internal/adapter"
	"github.com/Fei-Craft/Agent-Bridge/go-v2/internal/config"
	"github.com/Fei-Craft/Agent-Bridge/go-v2/internal/model"
	"github.com/Fei-Craft/Agent-Bridge/go-v2/internal/proc"
	"github.com/Fei-Craft/Agent-Bridge/go-v2/internal/secrets"
	"github.com/Fei-Craft/Agent-Bridge/go-v2/internal/workenv"
)

var (
	ansiRe    = regexp.MustCompile(`\x1b\[[0-?]*[ -/]*[@-~]`)
	versionRe = regexp.MustCompile(`(?i)(?:^|[^A-Za-z0-9])v?\d+(?:\.\d+){1,3}(?:[-+][0-9A-Za-z][0-9A-Za-z.-]*)?`)
)

func truncateRunes(s string, max int) string {
	r := []rune(s)
	if len(r) > max {
		return string(r[:max])
	}
	return s
}

func recognizedVersion(out []byte) string {
	for _, raw := range strings.Split(string(bytes.ToValidUTF8(out, []byte("\uFFFD"))), "\n") {
		line := strings.TrimSpace(ansiRe.ReplaceAllString(raw, ""))
		if line != "" && versionRe.MatchString(line) {
			return truncateRunes(line, 200)
		}
	}
	return ""
}

// runProbeCmd runs a short probe subprocess with managed process-tree cleanup on timeout.
func runProbeCmd(ctx context.Context, timeout time.Duration, env map[string]string, argv ...string) (out []byte, exitCode int, err error) {
	if len(argv) == 0 {
		return nil, -1, fmt.Errorf("empty command")
	}
	c := exec.Command(argv[0], argv[1:]...)
	if env != nil {
		c.Env = workenv.MapToSlice(env)
	}
	mp, stdin, stdout, stderr, err := proc.StartManagedPipes(c)
	if err != nil {
		return nil, -1, err
	}
	_ = stdin.Close()
	defer func() {
		_ = stdout.Close()
		_ = stderr.Close()
	}()

	cctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	stopWatch := context.AfterFunc(cctx, func() {
		mp.Reap(3 * time.Second)
	})
	defer stopWatch()

	var stdoutBuf, stderrBuf bytes.Buffer
	errCh := make(chan struct{})
	go func() {
		defer close(errCh)
		_, _ = io.Copy(&stderrBuf, io.LimitReader(stderr, 64*1024))
	}()
	_, _ = io.Copy(&stdoutBuf, io.LimitReader(stdout, 64*1024))
	if !mp.WaitTimeout(timeout) {
		mp.Reap(3 * time.Second)
	}
	select {
	case <-errCh:
	case <-time.After(1 * time.Second):
	}
	code := 0
	if ec := mp.ExitCode(); ec != nil {
		code = *ec
	}
	combined := append(stdoutBuf.Bytes(), stderrBuf.Bytes()...)
	if cctx.Err() != nil {
		return combined, code, cctx.Err()
	}
	return combined, code, nil
}

func versionString(ctx context.Context, exe string, extraPrefix ...string) string {
	for _, flag := range []string{"--version", "-V"} {
		argv := append([]string{exe}, extraPrefix...)
		argv = append(argv, flag)
		out, code, err := runProbeCmd(ctx, 6*time.Second, nil, argv...)
		if err != nil || code != 0 {
			continue
		}
		if v := recognizedVersion(out); v != "" {
			return v
		}
	}
	return ""
}

func devinAuth(ctx context.Context, exe string, env map[string]string) string {
	out, _, err := runProbeCmd(ctx, 10*time.Second, env, exe, "auth", "status")
	if err != nil {
		return "unknown"
	}
	// Parse stdout/stderr even on non-zero exit (e.g. `devin auth status` exits 1 when logged out).
	text := strings.TrimSpace(ansiRe.ReplaceAllString(string(bytes.ToValidUTF8(out, []byte("\uFFFD"))), ""))
	if text == "" {
		return "unknown"
	}
	lines := strings.Split(text, "\n")
	for _, l := range lines {
		first := strings.TrimSpace(l)
		if first != "" {
			return truncateRunes(first, 80)
		}
	}
	return "unknown"
}

// ProbeAgent checks whether an agent's binary/credentials are available and reports metadata.
// Note: when cfg.Protocol == "agy" and AGENT_BRIDGE_NO_REAL_AGY=1, version probing is skipped
// so test/CI runs never execute a real `agy` binary.
func ProbeAgent(ctx context.Context, cfg *config.AgentConfig, envCfg *config.EnvConfig) map[string]any {
	if cfg.Protocol == "cloud" {
		cc := cfg.Cloud
		var missing []string
		if _, ok := secrets.CloudKey(cc.Provider, cc.APIKeyEnv); !ok {
			missing = append(missing, cc.APIKeyEnv)
		}
		if cc.Provider == "devin" && model.Deref(cc.OrgID) == "" && os.Getenv(cc.OrgIDEnv) == "" {
			missing = append(missing, cc.OrgIDEnv)
		}
		detail := fmt.Sprintf("cloud %s; credentials present (not verified)", cc.Provider)
		if len(missing) > 0 {
			detail = "missing " + strings.Join(missing, ", ")
		}
		return map[string]any{
			"agent":     cfg.Name,
			"available": len(missing) == 0,
			"version":   nil,
			"detail":    detail,
		}
	}
	if cfg.Protocol == "fake" {
		return map[string]any{
			"agent":     cfg.Name,
			"available": true,
			"version":   "fake",
			"detail":    "in-process fake adapter",
		}
	}
	ec := config.DefaultEnvConfig()
	if envCfg != nil {
		ec = *envCfg
	}
	resolved := workenv.BuildWorkerEnv(workenv.BuildOptions{
		Config:    &ec,
		Overrides: cfg.Env,
		LogFill:   false,
	})
	var command []string
	var err error
	switch {
	case cfg.Protocol == "cli":
		command, err = adapter.CliCommand(cfg)
	case cfg.Name == "dsh":
		command, err = acp.ResolveDshCommandWithEnv(cfg.Command, cfg.FallbackCommands, resolved)
	case cfg.Name == "codex":
		command, err = acp.ResolveCodexACPCommand(cfg.Command, cfg.FallbackCommands, resolved)
	default:
		command, err = proc.ResolveCommand(cfg.Command, cfg.FallbackCommands, nil, nil)
		if err == nil {
			command = acp.UnwrapNpmCmdShim(command)
		}
	}
	if err != nil {
		return map[string]any{
			"agent":     cfg.Name,
			"available": false,
			"version":   nil,
			"detail":    err.Error(),
		}
	}
	details := []string{"command=" + command[0]}
	var verStr string
	// Avoid spawning real `agy --version` when disabled in test/CI via env guard.
	if cfg.Protocol != "agy" || os.Getenv("AGENT_BRIDGE_NO_REAL_AGY") != "1" {
		if cfg.Name == "dsh" {
			pkgVer, hasACPApp := acp.InstalledDshPackageInfo(command)
			if pkgVer != "" {
				verStr = pkgVer
			} else if len(command) >= 2 && strings.HasSuffix(strings.ToLower(command[1]), ".js") {
				verStr = versionString(ctx, command[0], command[1])
			} else {
				verStr = versionString(ctx, command[0])
			}
			if pkgVer != "" && !hasACPApp {
				details = append(details, "warning=@deepseek-ai/dsh-acp-app not found alongside dsh")
			}
		} else if len(command) >= 2 && strings.HasSuffix(strings.ToLower(command[1]), ".js") {
			verStr = versionString(ctx, command[0], command[1])
		} else {
			verStr = versionString(ctx, command[0])
		}
	}
	var verVal any
	if verStr != "" {
		verVal = verStr
	}

	if cfg.Protocol == "cli" {
		parser := cfg.Cli.Parser
		if parser == "" {
			parser = "text"
		}
		details = append(details, fmt.Sprintf("protocol=cli; parser=%s; one subprocess per turn", parser))
		return map[string]any{
			"agent":     cfg.Name,
			"available": true,
			"version":   verVal,
			"detail":    strings.Join(details, "; "),
		}
	}

	switch cfg.Name {
	case "dsh":
		dshEnv, defSlug := acp.ApplyDshWorkerEnv(resolved, "", "")
		details = append(details, "dsh-home="+acp.DshHome(dshEnv))
		if defSlug != "" {
			details = append(details, "dsh-model="+defSlug)
		} else {
			details = append(details, "dsh-model=unset (DSH composition default)")
		}
		details = append(details, "native acp profile (`dsh --profile acp`): model=provider/model or id, effort=off|low|high|max via session/set_config_option")
	case "antigravity":
		details = append(details, "model=agy models slugs e.g. gemini-3.7-flash; effort=low|medium|high", "prompt via stdin (stream-json)")
	case "grok":
		details = append(details, "model=grok models slugs via session/setModel after /new; effort=off|low|medium|high|max (off->none, max->xhigh)")
	case "kimi":
		kh, _ := workenv.EnvGet(resolved, "KIMI_CODE_HOME")
		details = append(details,
			"model=slugs the session advertises e.g. kimi-code/k3, kimi-code/k3-256k; effort mapped onto that model's thinking levels; mode forced to yolo",
			"kimi-home="+acp.KimiHome(kh),
			"auth="+acp.DescribeKimiAuth(resolved),
		)
	case "opencode":
		details = append(details,
			"model=provider/model slugs the session advertises e.g. opencode/..., xai/...; effort mapped onto that model's variants",
			"auth=provider API keys via `opencode auth` (official OpenCode Zen / Go, or any connected provider); no product login",
		)
		if v, _ := workenv.EnvGet(resolved, "OPENCODE_API_KEY"); v != "" {
			details = append(details, "OPENCODE_API_KEY=set")
		}
	case "claude":
		claudeEnv := resolved
		if !workenv.DeniedByPolicy("ANTHROPIC_AUTH_TOKEN", ec, workenv.ExplicitKeys(ec, cfg.Env)) {
			claudeEnv = acp.ApplyClaudeGatewayEnv(resolved)
		}
		auth := acp.DescribeClaudeAuth(claudeEnv)
		resolved = workenv.EnforceEnvDeny(claudeEnv, ec, workenv.ExplicitKeys(ec, cfg.Env))
		details = append(details,
			"model=slugs the session advertises (sonnet, opus, haiku, or full ids); effort mapped onto that model's levels; mode forced to bypassPermissions",
			"claude-home="+acp.ClaudeConfigHome(resolved),
			"auth="+auth,
			"product `claude` is not ACP; worker is claude-agent-acp (@agentclientprotocol/claude-agent-acp)",
		)
	case "devin":
		spawnEnv := workenv.EnforceEnvDeny(acp.ApplyDevinEnv(resolved), ec, workenv.ExplicitKeys(ec, cfg.Env))
		details = append(details,
			"model=ids the session advertises (`devin models list`), level is part of the id e.g. swe-1-7-medium, claude-opus-5-high; no effort option; mode forced to bypass",
			"auth="+devinAuth(ctx, command[0], spawnEnv),
		)
		resolved = spawnEnv
		if v, _ := workenv.EnvGet(resolved, "WINDSURF_API_KEY"); v != "" {
			details = append(details, "WINDSURF_API_KEY=set")
		}
	case "zcode":
		details = append(details,
			`model=provider\model or a unique bare id the session advertises; effort mapped onto that model's thought levels; mode forced to yolo`,
			"zcode-home="+acp.ZCodeHome(resolved),
			"auth="+acp.DescribeZCodeAuth(resolved),
			"product `zcode` is not ACP; worker is zcode-acp-server (npm zcode-acp-server; fallback `zcode-acp server`)",
		)
	case "minimax":
		details = append(details,
			"model=provider/model or provider/model#variant (mcode exec --model); effort mapped onto thinkingEffort; permissionMode forced to bypassPermissions",
			"minimax-home="+acp.MiniMaxDataDir(resolved),
			"auth="+acp.DescribeMiniMaxAuth(resolved),
		)
	case "codex":
		details = append(details,
			"worker is codex-acp (@agentclientprotocol/codex-acp) over ACP v1/v2",
			"auth=$CODEX_HOME or ~/.codex ChatGPT login or CODEX_API_KEY / OPENAI_API_KEY",
		)
	}
	hp1, _ := workenv.EnvGet(resolved, "HTTPS_PROXY")
	hp2, _ := workenv.EnvGet(resolved, "HTTP_PROXY")
	if hp1 != "" || hp2 != "" {
		details = append(details, "proxy=set")
	} else {
		details = append(details, "proxy=missing")
	}
	return map[string]any{
		"agent":     cfg.Name,
		"available": true,
		"version":   verVal,
		"detail":    strings.Join(details, "; "),
	}
}
