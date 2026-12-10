// Package cli implements the Agent Bridge v2 command-line interface and stdio MCP entrypoint.
package cli

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"math"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"time"

	embedassets "github.com/Fei-Craft/Agent-Bridge/go-v2/embed"
	"github.com/Fei-Craft/Agent-Bridge/go-v2/internal/config"
	"github.com/Fei-Craft/Agent-Bridge/go-v2/internal/hub"
	"github.com/Fei-Craft/Agent-Bridge/go-v2/internal/logging"
	"github.com/Fei-Craft/Agent-Bridge/go-v2/internal/mcpserver"
	"github.com/Fei-Craft/Agent-Bridge/go-v2/internal/migrate"
	"github.com/Fei-Craft/Agent-Bridge/go-v2/internal/paths"
	"github.com/Fei-Craft/Agent-Bridge/go-v2/internal/persist"
	"github.com/Fei-Craft/Agent-Bridge/go-v2/internal/proc"
	"github.com/Fei-Craft/Agent-Bridge/go-v2/internal/quota"
	"github.com/Fei-Craft/Agent-Bridge/go-v2/internal/registry"
	"github.com/Fei-Craft/Agent-Bridge/go-v2/internal/secrets"
	"github.com/Fei-Craft/Agent-Bridge/go-v2/internal/service"
	"github.com/Fei-Craft/Agent-Bridge/go-v2/internal/version"
	"github.com/Fei-Craft/Agent-Bridge/go-v2/internal/workenv"
	"github.com/google/uuid"
)

var (
	// skillRoots matches Python v1 coordinator skill installation targets under user home.
	skillRoots = []string{".agents", ".cursor", ".codex", ".kimi-code", ".zcode", ".claude"}

	// cloudProviders lists supported cloud credential provider names.
	cloudProviders = []string{"cursor", "devin"}

	// BrowserOpener opens a URL in the user's desktop browser; overridable in tests.
	BrowserOpener = openBrowser

	// UserHomeFunc resolves the user's home directory; overridable in tests.
	UserHomeFunc = os.UserHomeDir

	// stringCallFlags are `call` parameters that MUST always remain strings and accept `--`-prefixed values.
	stringCallFlags = map[string]bool{
		"agent": true, "message": true, "cwd": true, "session_id": true, "task_id": true,
		"model": true, "effort": true, "title": true, "request_id": true, "repo": true,
		"ref": true, "callback_url": true, "callback_secret_name": true, "instructions": true,
		"mode": true, "kinds": true, "public_url": true, "approval_id": true,
	}

	// numericCallFlags are `call` parameters that always take a value argument and decode as JSON numbers.
	numericCallFlags = map[string]bool{
		"timeout_sec": true, "cursor": true, "max_chars": true, "offset": true, "limit": true,
	}
)

// Main is the process entrypoint executed by cmd/agent-bridge.
func Main(args []string) int {
	// Zero-overhead fast paths for cold-start-sensitive flags (<15ms target).
	if len(args) > 0 {
		switch args[0] {
		case "--version", "-V", "version":
			printVersion(os.Stdout)
			return 0
		case "-h", "--help", "help":
			printHelp(os.Stdout)
			return 0
		}
	}
	return Run(context.Background(), args, os.Stdout, os.Stderr)
}

// Run executes a CLI command with injectable stdout/stderr streams for testing.
func Run(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		return runStdioMCP(ctx, stderr)
	}
	cmd := args[0]
	rest := args[1:]
	switch cmd {
	case "-h", "--help", "help":
		printHelp(stdout)
		return 0
	case "--version", "-V", "version":
		printVersion(stdout)
		return 0
	case "--env", "env", "--print-env":
		return runEnv(rest, stdout, stderr)
	case "--quota", "quota":
		return runQuota(ctx, rest, stdout, stderr)
	case "install-skill", "--install-skill":
		return runInstallSkill(rest, stdout, stderr)
	case "migrate-v1":
		return runMigrateV1(rest, stdout, stderr)
	case "upgrade":
		return runUpgrade(stdout)
	case "serve":
		return runServe(ctx, rest, stdout, stderr)
	case "ui":
		return runUI(ctx, rest, stdout, stderr)
	case "secrets":
		return runSecrets(rest, stdout, stderr)
	case "callback-secret":
		return runCallbackSecret(rest, stdout, stderr)
	case "approvals":
		return runApprovals(ctx, rest, stdout, stderr)
	case "tunnel":
		return runTunnel(ctx, rest, stdout, stderr)
	case "call":
		return runCall(ctx, rest, stdout, stderr)
	case "ask":
		return runAsk(ctx, rest, stdout, stderr)
	default:
		fmt.Fprintf(stderr, "unknown command %q; run 'agent-bridge --help' for usage\n", cmd)
		return 2
	}
}

func isHostManualMode() bool {
	raw := strings.TrimSpace(os.Getenv("AGENT_BRIDGE_MODE"))
	if raw == "" {
		return false
	}
	norm, err := config.NormalizeCoordinatorMode(raw, false)
	return err == nil && norm == "manual"
}

func splitFlagToken(tok string) (name, val string, hasEq bool) {
	if k, v, ok := strings.Cut(tok, "="); ok {
		return k, v, true
	}
	return tok, "", false
}

func parseInlineBool(flagName, raw string, hasEq bool, defaultVal bool) (bool, error) {
	if !hasEq {
		return defaultVal, nil
	}
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "true", "1", "yes":
		return true, nil
	case "false", "0", "no":
		return false, nil
	default:
		return false, fmt.Errorf("invalid boolean value %q for %s", raw, flagName)
	}
}

func printVersion(w io.Writer) {
	if version.Commit != "" && version.Commit != "none" {
		fmt.Fprintf(w, "agent-bridge %s (%s %s)\n", version.Version, version.Commit, version.Date)
		return
	}
	fmt.Fprintf(w, "agent-bridge %s\n", version.Version)
}

func printHelp(w io.Writer) {
	fmt.Fprint(w, `Agent Bridge v2 — single-binary MCP/ACP worker orchestration bridge

Usage:
  agent-bridge                              Run stdio MCP server (auto-proxies running Hub)
  agent-bridge serve [--host H] [--port P]  Start Central Hub (:8765), /mcp, /ui, & optional Remote Gateway (:8766)
  agent-bridge ui [--no-open]               Open the authenticated Hub Dashboard UI
  agent-bridge ask AGENT MESSAGE [flags]    Dispatch a task via running Hub (waits unless --async)
  agent-bridge call TOOL [--key val ...]    Call a Hub REST route directly and print JSON
  agent-bridge approvals list|approve|deny  Manage pending Remote Gateway approvals
  agent-bridge tunnel [--name N] [--public-url URL]
                                            Expose the separate Remote Gateway via cloudflared
  agent-bridge secrets set|list|delete [cursor|devin]
                                            Manage cloud API keys in OS keyring (no plaintext on disk)
  agent-bridge callback-secret set|list|delete [NAME]
                                            Manage named HMAC-SHA256 webhook secrets in OS keyring
  agent-bridge install-skill [--all]        Install embedded coordinator skill(s) into agent homes
  agent-bridge migrate-v1 [--home DIR] [--rewrite-config] [--clean-legacy] [--json]
                                            Migrate ~/.agent-bridge v1 config, secrets, & WinVaultKeyring
  agent-bridge env [--json]                 Print reconstructed host/proxy environment diagnostics
  agent-bridge quota [AGENT]                Print worker quota hook status (deferred in v2)
  agent-bridge upgrade                      Print single-binary release upgrade instructions
  agent-bridge version | --version          Print version and exit
`)
}

func runStdioMCP(ctx context.Context, stderr io.Writer) int {
	home := paths.BridgeHome()
	logging.Setup(home)
	defer logging.Close()

	if !workenv.IsWorkerContext(nil) && os.Getenv("AGENT_BRIDGE_SKIP_SKILL") != "1" {
		if err := EnsureCoordinatorSkill(""); err != nil {
			slog.Warn("could not sync coordinator skill", "error", err)
		}
	}

	sigCtx, stopSig := signal.NotifyContext(ctx, os.Interrupt, syscall.SIGTERM)
	defer stopSig()

	if client := hub.Discover(sigCtx, home); client != nil {
		if isHostManualMode() {
			client.HostManualMode = true
		}
		slog.Info("proxying stdio MCP to running Hub", "url", client.URL)
		if err := mcpserver.RunStdio(sigCtx, client); err != nil && !errors.Is(err, context.Canceled) {
			fmt.Fprintf(stderr, "mcp stdio proxy error: %v\n", err)
			return 1
		}
		return 0
	}

	reg, err := registry.Create(registry.Options{Home: home})
	if err != nil {
		fmt.Fprintf(stderr, "failed to initialize registry: %v\n", err)
		return 1
	}
	if err := reg.Start(sigCtx); err != nil {
		fmt.Fprintf(stderr, "failed to start registry: %v\n", err)
		return 1
	}
	defer func() {
		shutCtx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		defer cancel()
		_ = reg.Stop(shutCtx)
	}()

	if err := mcpserver.RunStdio(sigCtx, service.NewLocal(reg)); err != nil && !errors.Is(err, context.Canceled) {
		fmt.Fprintf(stderr, "mcp stdio error: %v\n", err)
		return 1
	}
	return 0
}

func runEnv(args []string, stdout, stderr io.Writer) int {
	asJSON := false
	for _, a := range args {
		switch a {
		case "--json":
			asJSON = true
		case "-h", "--help":
			fmt.Fprintln(stdout, "Usage: agent-bridge env [--json]")
			return 0
		default:
			fmt.Fprintf(stderr, "unknown flag %q\n", a)
			return 2
		}
	}
	cfg, err := config.Load(paths.BridgeHome())
	if err != nil {
		fmt.Fprintf(stderr, "config error: %v\n", err)
		return 1
	}
	env, origin := workenv.ResolveEnv(workenv.ResolveOptions{Config: &cfg.Env})
	status := workenv.DescribeEnv(&cfg.Env, env, origin)
	if asJSON {
		return writeJSONOut(stdout, stderr, status)
	}
	fmt.Fprintln(stdout, workenv.FormatEnvStatus(status))
	return 0
}

func runQuota(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	var filter string
	for _, a := range args {
		if a == "-h" || a == "--help" {
			fmt.Fprintln(stdout, "Usage: agent-bridge quota [AGENT]")
			return 0
		}
		if strings.HasPrefix(a, "-") {
			fmt.Fprintf(stderr, "unknown flag %q\n", a)
			return 2
		}
		if filter != "" {
			fmt.Fprintf(stderr, "unexpected argument %q\n", a)
			return 2
		}
		filter = a
	}
	cfg, err := config.Load(paths.BridgeHome())
	if err != nil {
		fmt.Fprintf(stderr, "config error: %v\n", err)
		return 1
	}
	provider := &quota.NoopProvider{}
	names := make([]string, 0, len(cfg.Agents))
	for name := range cfg.Agents {
		if filter == "" || name == filter {
			names = append(names, name)
		}
	}
	sort.Strings(names)
	if filter != "" && len(names) == 0 {
		fmt.Fprintf(stderr, "unknown agent %q\n", filter)
		return 1
	}
	out := make(map[string]quota.Status, len(names))
	for _, name := range names {
		out[name] = provider.Fetch(ctx, name, nil)
	}
	return writeJSONOut(stdout, stderr, map[string]any{
		"ok":       true,
		"deferred": true,
		"agents":   out,
	})
}

// EnsureCoordinatorSkill writes the embedded agent-bridge SKILL.md into standard
// coordinator agent roots when the content SHA-256 stamp has changed.
func EnsureCoordinatorSkill(userHome string) error {
	data, err := embedassets.CoordinatorSkill()
	if err != nil {
		return err
	}
	sum := sha256.Sum256(data)
	digest := hex.EncodeToString(sum[:])

	// M14: compute SkillStampPath BEFORE resolving empty userHome so AGENT_BRIDGE_HOME is respected.
	origUserHome := userHome
	stampPath := paths.SkillStampPath(origUserHome)
	if existing, rerr := os.ReadFile(stampPath); rerr == nil && strings.TrimSpace(string(existing)) == digest {
		return nil
	}
	if _, err := InstallSkills(origUserHome, false); err != nil {
		return err
	}
	return persist.AtomicWriteBytesRaw(stampPath, []byte(digest+"\n"))
}

// InstallSkills copies embedded skill(s) into standard agent skill directories under userHome.
func InstallSkills(userHome string, all bool) ([]string, error) {
	origUserHome := userHome
	stampPath := paths.SkillStampPath(origUserHome)
	if userHome == "" {
		var err error
		userHome, err = UserHomeFunc()
		if err != nil {
			return nil, err
		}
	}
	skillNames := []string{"agent-bridge"}
	if all {
		skillNames = []string{"agent-bridge", "add-coordinator", "add-worker"}
	}
	skillsFS := embedassets.Skills()
	var installed []string
	for _, skill := range skillNames {
		data, err := fs.ReadFile(skillsFS, skill+"/SKILL.md")
		if err != nil {
			return installed, fmt.Errorf("read embedded skill %s: %w", skill, err)
		}
		for _, root := range skillRoots {
			dest := filepath.Join(userHome, root, "skills", skill, "SKILL.md")
			if err := persist.AtomicWriteBytesRaw(dest, data); err != nil {
				return installed, err
			}
			installed = append(installed, dest)
		}
	}
	// Refresh stamp whenever coordinator skill is installed.
	if coordData, err := embedassets.CoordinatorSkill(); err == nil {
		sum := sha256.Sum256(coordData)
		_ = persist.AtomicWriteBytesRaw(stampPath, []byte(hex.EncodeToString(sum[:])+"\n"))
	}
	return installed, nil
}

func runInstallSkill(args []string, stdout, stderr io.Writer) int {
	all := false
	userHome := ""
	for i := 0; i < len(args); i++ {
		name, val, hasEq := splitFlagToken(args[i])
		switch name {
		case "-h", "--help":
			fmt.Fprintln(stdout, "Usage: agent-bridge install-skill [--all] [--home DIR]")
			return 0
		case "--all":
			b, err := parseInlineBool(name, val, hasEq, true)
			if err != nil {
				fmt.Fprintln(stderr, err.Error())
				return 2
			}
			all = b
		case "--home":
			if hasEq {
				userHome = val
			} else {
				if i+1 >= len(args) {
					fmt.Fprintln(stderr, "--home requires a directory")
					return 2
				}
				i++
				userHome = args[i]
			}
		default:
			fmt.Fprintf(stderr, "unknown flag %q\n", args[i])
			return 2
		}
	}
	installed, err := InstallSkills(userHome, all)
	if err != nil {
		fmt.Fprintf(stderr, "install-skill failed: %v\n", err)
		return 1
	}
	for _, p := range installed {
		fmt.Fprintf(stdout, "installed %s\n", p)
	}
	return 0
}

func runMigrateV1(args []string, stdout, stderr io.Writer) int {
	home := ""
	rewriteConfig := false
	cleanLegacy := false
	asJSON := false
	for i := 0; i < len(args); i++ {
		name, val, hasEq := splitFlagToken(args[i])
		switch name {
		case "-h", "--help":
			fmt.Fprintln(stdout, "Usage: agent-bridge migrate-v1 [--home DIR] [--rewrite-config] [--clean-legacy] [--json]")
			return 0
		case "--home":
			if hasEq {
				home = val
			} else {
				if i+1 >= len(args) {
					fmt.Fprintln(stderr, "--home requires a directory")
					return 2
				}
				i++
				home = args[i]
			}
		case "--rewrite-config":
			b, err := parseInlineBool(name, val, hasEq, true)
			if err != nil {
				fmt.Fprintln(stderr, err.Error())
				return 2
			}
			rewriteConfig = b
		case "--clean-legacy":
			b, err := parseInlineBool(name, val, hasEq, true)
			if err != nil {
				fmt.Fprintln(stderr, err.Error())
				return 2
			}
			cleanLegacy = b
		case "--json":
			b, err := parseInlineBool(name, val, hasEq, true)
			if err != nil {
				fmt.Fprintln(stderr, err.Error())
				return 2
			}
			asJSON = b
		default:
			fmt.Fprintf(stderr, "unknown flag %q\n", args[i])
			return 2
		}
	}
	report := migrate.Run(home, rewriteConfig, cleanLegacy)
	if asJSON {
		return writeJSONOut(stdout, stderr, report)
	}
	fmt.Fprint(stdout, migrate.FormatReport(report))
	return 0
}

func runUpgrade(stdout io.Writer) int {
	siblings := proc.CountSiblingServers()
	fmt.Fprintf(stdout, "Current version: agent-bridge %s (%s/%s)\n", version.Version, runtime.GOOS, runtime.GOARCH)
	if siblings > 0 {
		fmt.Fprintf(stdout, "Note: %d running agent-bridge server process(es) detected; stop or restart them after replacing the binary.\n", siblings)
	}
	fmt.Fprintln(stdout, "Agent Bridge v2 is distributed as a single standalone Go binary.")
	fmt.Fprintln(stdout, "Download the latest release archive for your OS/architecture from:")
	fmt.Fprintln(stdout, "  https://github.com/Fei-Craft/Agent-Bridge/releases")
	fmt.Fprintln(stdout, "Replace the agent-bridge executable on your PATH, then run 'agent-bridge install-skill' if desired.")
	return 0
}

func runServe(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	host := ""
	var port *int
	for i := 0; i < len(args); i++ {
		name, val, hasEq := splitFlagToken(args[i])
		switch name {
		case "-h", "--help":
			fmt.Fprintln(stdout, "Usage: agent-bridge serve [--host LOOPBACK] [--port PORT]")
			return 0
		case "--host":
			if hasEq {
				host = val
			} else {
				if i+1 >= len(args) {
					fmt.Fprintln(stderr, "--host requires a value")
					return 2
				}
				i++
				host = args[i]
			}
		case "--port":
			rawPort := val
			if !hasEq {
				if i+1 >= len(args) {
					fmt.Fprintln(stderr, "--port requires an integer")
					return 2
				}
				i++
				rawPort = args[i]
			}
			p, err := strconv.Atoi(rawPort)
			if err != nil || p < 1 || p > 65535 {
				fmt.Fprintf(stderr, "invalid port %q\n", rawPort)
				return 2
			}
			port = &p
		default:
			fmt.Fprintf(stderr, "unknown flag %q\n", args[i])
			return 2
		}
	}
	logging.Setup(paths.BridgeHome())
	defer logging.Close()
	if err := hub.Serve(ctx, host, port); err != nil {
		fmt.Fprintf(stderr, "hub serve error: %v\n", err)
		return 1
	}
	return 0
}

func requireHub(ctx context.Context, stderr io.Writer) *hub.Client {
	client := hub.Discover(ctx, paths.BridgeHome())
	if client == nil {
		fmt.Fprintln(stderr, hub.ErrNoHub.Error())
		return nil
	}
	return client
}

func runUI(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	noOpen := false
	for _, a := range args {
		name, val, hasEq := splitFlagToken(a)
		switch name {
		case "-h", "--help":
			fmt.Fprintln(stdout, "Usage: agent-bridge ui [--no-open]")
			return 0
		case "--no-open":
			b, err := parseInlineBool(name, val, hasEq, true)
			if err != nil {
				fmt.Fprintln(stderr, err.Error())
				return 2
			}
			noOpen = b
		default:
			fmt.Fprintf(stderr, "unknown flag %q\n", a)
			return 2
		}
	}
	client := requireHub(ctx, stderr)
	if client == nil {
		return 1
	}
	res := client.Call(ctx, "create_ui_login", nil)
	if ok, _ := res["ok"].(bool); !ok {
		fmt.Fprintf(stderr, "failed to create UI login link: %v\n", res["error"])
		return 1
	}
	loginURL, _ := res["url"].(string)
	if loginURL == "" {
		fmt.Fprintln(stderr, "hub did not return a UI login URL")
		return 1
	}
	// L5: refuse to pass untrusted or off-origin URLs to the OS browser opener.
	expectedPrefix := strings.TrimRight(client.URL, "/") + "/ui#code="
	if !strings.HasPrefix(loginURL, expectedPrefix) {
		fmt.Fprintln(stderr, "hub returned an unexpected UI login URL")
		return 1
	}
	if !noOpen {
		if err := BrowserOpener(loginURL); err == nil {
			fmt.Fprintf(stdout, "Opened Dashboard UI (one-time code expires in 60s).\n")
			return 0
		}
	}
	fmt.Fprintln(stdout, loginURL)
	return 0
}

func openBrowser(targetURL string) error {
	var cmd *exec.Cmd
	switch runtime.GOOS {
	case "darwin":
		cmd = exec.Command("open", targetURL)
	case "windows":
		cmd = exec.Command("rundll32", "url.dll,FileProtocolHandler", targetURL)
	default:
		cmd = exec.Command("xdg-open", targetURL)
	}
	return cmd.Start()
}

func isValidProvider(p string) bool {
	for _, known := range cloudProviders {
		if p == known {
			return true
		}
	}
	return false
}

func runSecrets(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 || args[0] == "-h" || args[0] == "--help" {
		fmt.Fprintln(stdout, "Usage: agent-bridge secrets list | set <cursor|devin> | delete <cursor|devin>")
		if len(args) == 0 {
			return 2
		}
		return 0
	}
	switch args[0] {
	case "list":
		out := map[string]bool{}
		for _, p := range cloudProviders {
			_, ok := secrets.Get("cloud:"+p, true)
			out[p] = ok
		}
		return writeJSONOut(stdout, stderr, map[string]any{"ok": true, "providers": out})
	case "set":
		if len(args) != 2 || !isValidProvider(args[1]) {
			fmt.Fprintln(stderr, "Usage: agent-bridge secrets set <cursor|devin>")
			return 2
		}
		provider := args[1]
		val, err := secrets.PromptSecret(fmt.Sprintf("Enter API key for %s: ", provider))
		if err != nil {
			fmt.Fprintln(stderr, err.Error())
			return 1
		}
		val = strings.TrimSpace(val)
		if val == "" {
			fmt.Fprintln(stderr, "API key must not be empty")
			return 1
		}
		persisted := secrets.Set("cloud:"+provider, val)
		if !persisted {
			fmt.Fprintf(stderr, "Warning: no secure OS keyring available; %s key kept in memory only (not persisted).\n", provider)
			return 1
		}
		fmt.Fprintf(stdout, "Stored %s API key in OS keyring.\n", provider)
		return 0
	case "delete":
		if len(args) != 2 || !isValidProvider(args[1]) {
			fmt.Fprintln(stderr, "Usage: agent-bridge secrets delete <cursor|devin>")
			return 2
		}
		secrets.Delete("cloud:" + args[1])
		fmt.Fprintf(stdout, "Deleted %s API key from OS keyring.\n", args[1])
		return 0
	default:
		fmt.Fprintf(stderr, "unknown secrets action %q\n", args[0])
		return 2
	}
}

func runCallbackSecret(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 || args[0] == "-h" || args[0] == "--help" {
		fmt.Fprintln(stdout, "Usage: agent-bridge callback-secret list | set <NAME> | delete <NAME>")
		if len(args) == 0 {
			return 2
		}
		return 0
	}
	switch args[0] {
	case "list":
		names := secrets.CallbackSecretNames()
		return writeJSONOut(stdout, stderr, map[string]any{"ok": true, "names": names})
	case "set":
		if len(args) != 2 {
			fmt.Fprintln(stderr, "Usage: agent-bridge callback-secret set <NAME>")
			return 2
		}
		name := args[1]
		if _, err := secrets.CallbackSecretKey(name); err != nil {
			fmt.Fprintln(stderr, err.Error())
			return 2
		}
		val, err := secrets.PromptSecret(fmt.Sprintf("Enter callback signing secret for %s (min 32 chars): ", name))
		if err != nil {
			fmt.Fprintln(stderr, err.Error())
			return 1
		}
		persisted, err := secrets.StoreCallbackSecret(name, val, false)
		if err != nil {
			fmt.Fprintln(stderr, err.Error())
			return 1
		}
		if !persisted {
			fmt.Fprintf(stderr, "Warning: no secure OS keyring available; callback secret %s not persisted.\n", name)
			return 1
		}
		fmt.Fprintf(stdout, "Stored callback secret %s in OS keyring.\n", name)
		return 0
	case "delete":
		if len(args) != 2 {
			fmt.Fprintln(stderr, "Usage: agent-bridge callback-secret delete <NAME>")
			return 2
		}
		if err := secrets.DeleteCallbackSecret(args[1], false); err != nil {
			fmt.Fprintln(stderr, err.Error())
			return 2
		}
		fmt.Fprintf(stdout, "Deleted callback secret %s from OS keyring.\n", args[1])
		return 0
	default:
		fmt.Fprintf(stderr, "unknown callback-secret action %q\n", args[0])
		return 2
	}
}

func runApprovals(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 || args[0] == "-h" || args[0] == "--help" {
		fmt.Fprintln(stdout, "Usage: agent-bridge approvals list | approve <ID> | deny <ID>")
		if len(args) == 0 {
			return 2
		}
		return 0
	}
	client := requireHub(ctx, stderr)
	if client == nil {
		return 1
	}
	var res map[string]any
	switch args[0] {
	case "list":
		res = client.Call(ctx, "list_approvals", nil)
	case "approve":
		if len(args) != 2 {
			fmt.Fprintln(stderr, "Usage: agent-bridge approvals approve <ID>")
			return 2
		}
		res = client.Call(ctx, "approve_approval", map[string]any{"approval_id": args[1]})
	case "deny":
		if len(args) != 2 {
			fmt.Fprintln(stderr, "Usage: agent-bridge approvals deny <ID>")
			return 2
		}
		res = client.Call(ctx, "deny_approval", map[string]any{"approval_id": args[1]})
	default:
		fmt.Fprintf(stderr, "unknown approvals action %q\n", args[0])
		return 2
	}
	code := writeJSONOut(stdout, stderr, res)
	if code != 0 {
		return code
	}
	if ok, _ := res["ok"].(bool); !ok {
		return 1
	}
	return 0
}

func runTunnel(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	name := ""
	publicURL := ""
	for i := 0; i < len(args); i++ {
		flagName, val, hasEq := splitFlagToken(args[i])
		switch flagName {
		case "-h", "--help":
			fmt.Fprintln(stdout, "Usage: agent-bridge tunnel [--name NAME] [--public-url HTTPS_ORIGIN]")
			return 0
		case "--name":
			if hasEq {
				name = val
			} else {
				if i+1 >= len(args) {
					fmt.Fprintln(stderr, "--name requires a value")
					return 2
				}
				i++
				name = args[i]
			}
		case "--public-url":
			if hasEq {
				publicURL = val
			} else {
				if i+1 >= len(args) {
					fmt.Fprintln(stderr, "--public-url requires a value")
					return 2
				}
				i++
				publicURL = args[i]
			}
		default:
			fmt.Fprintf(stderr, "unknown flag %q\n", args[i])
			return 2
		}
	}
	client := requireHub(ctx, stderr)
	if client == nil {
		return 1
	}
	sigCtx, stopSig := signal.NotifyContext(ctx, os.Interrupt, syscall.SIGTERM)
	defer stopSig()
	if err := hub.RunTunnel(sigCtx, client, name, publicURL, stdout); err != nil {
		fmt.Fprintf(stderr, "tunnel error: %v\n", err)
		return 1
	}
	return 0
}

func runCall(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 || args[0] == "-h" || args[0] == "--help" {
		fmt.Fprintln(stdout, "Usage: agent-bridge call <TOOL> [--key value ...]")
		if len(args) == 0 {
			return 2
		}
		return 0
	}
	tool := args[0]
	parsedArgs, err := parseDynamicFlags(args[1:])
	if err != nil {
		fmt.Fprintf(stderr, "argument error: %v\n", err)
		return 2
	}
	client := requireHub(ctx, stderr)
	if client == nil {
		return 1
	}
	res := client.Call(ctx, tool, parsedArgs)
	if code := writeJSONOut(stdout, stderr, res); code != 0 {
		return code
	}
	if ok, _ := res["ok"].(bool); !ok {
		return 1
	}
	return 0
}

// parseDynamicFlags parses `--foo-bar value` or `--foo-bar=value` or bare `--flag` (true),
// preserving string types for known string fields (even when values start with `--` or look numeric)
// and decoding JSON values for numeric/dynamic fields.
func parseDynamicFlags(args []string) (map[string]any, error) {
	out := map[string]any{}
	for i := 0; i < len(args); i++ {
		tok := args[i]
		if !strings.HasPrefix(tok, "--") || tok == "--" {
			return nil, fmt.Errorf("expected --key flag, got %q", tok)
		}
		trimmed := strings.TrimPrefix(tok, "--")
		if k, v, hasEq := strings.Cut(trimmed, "="); hasEq {
			key := strings.ReplaceAll(k, "-", "_")
			if key == "" {
				return nil, fmt.Errorf("empty flag name in %q", tok)
			}
			if stringCallFlags[key] {
				out[key] = v
			} else {
				out[key] = parseJSONOrString(v)
			}
			continue
		}
		key := strings.ReplaceAll(trimmed, "-", "_")
		if key == "" {
			return nil, fmt.Errorf("empty flag name in %q", tok)
		}
		if stringCallFlags[key] {
			if i+1 >= len(args) {
				return nil, fmt.Errorf("--%s requires a value", trimmed)
			}
			i++
			out[key] = args[i]
			continue
		}
		if numericCallFlags[key] {
			if i+1 >= len(args) {
				return nil, fmt.Errorf("--%s requires a numeric value", trimmed)
			}
			i++
			out[key] = parseJSONOrString(args[i])
			continue
		}
		if i+1 < len(args) && !strings.HasPrefix(args[i+1], "--") {
			i++
			out[key] = parseJSONOrString(args[i])
		} else {
			out[key] = true
		}
	}
	return out, nil
}

func parseJSONOrString(raw string) any {
	var v any
	dec := json.NewDecoder(strings.NewReader(raw))
	dec.UseNumber()
	if err := dec.Decode(&v); err == nil {
		var trailing any
		if dec.Decode(&trailing) == io.EOF {
			return v
		}
	}
	return raw
}

func runAsk(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 || args[0] == "-h" || args[0] == "--help" {
		fmt.Fprintln(stdout, "Usage: agent-bridge ask AGENT MESSAGE [--cwd DIR] [--repo URL] [--ref REF] [--session-id ID] [--timeout SEC] [--model MODEL] [--effort EFFORT] [--async] [--notify-caller | --no-notify-caller] [--callback-url URL] [--callback-secret] [--callback-secret-name NAME] [--user-requested] [--request-id UUID] [--title TEXT]")
		if len(args) == 0 {
			return 2
		}
		return 0
	}
	var pos []string
	var cwd, repo, ref, sessionID, modelName, effort, callbackURL, callbackSecretName, requestID, title string
	var timeoutSec *float64
	var asyncMode, promptCallbackSecret, userRequested bool
	var notifyCaller *bool
	endOfFlags := false

	for i := 0; i < len(args); i++ {
		tok := args[i]
		if endOfFlags {
			pos = append(pos, tok)
			continue
		}
		if tok == "--" {
			endOfFlags = true
			continue
		}
		if !strings.HasPrefix(tok, "-") {
			pos = append(pos, tok)
			continue
		}
		flagName, inlineVal, hasInline := splitFlagToken(tok)
		nextVal := func() (string, error) {
			if hasInline {
				return inlineVal, nil
			}
			if i+1 >= len(args) {
				return "", fmt.Errorf("%s requires a value", flagName)
			}
			i++
			return args[i], nil
		}
		var err error
		switch flagName {
		case "--cwd":
			cwd, err = nextVal()
		case "--repo":
			repo, err = nextVal()
		case "--ref":
			ref, err = nextVal()
		case "--session-id":
			sessionID, err = nextVal()
		case "--model":
			modelName, err = nextVal()
		case "--effort":
			effort, err = nextVal()
		case "--title":
			title, err = nextVal()
		case "--request-id":
			requestID, err = nextVal()
		case "--callback-url":
			callbackURL, err = nextVal()
		case "--callback-secret-name":
			callbackSecretName, err = nextVal()
		case "--timeout", "--timeout-sec":
			var raw string
			raw, err = nextVal()
			if err == nil {
				f, ferr := strconv.ParseFloat(raw, 64)
				if ferr != nil || math.IsNaN(f) || math.IsInf(f, 0) || f < 0 {
					err = fmt.Errorf("invalid timeout %q", raw)
				} else {
					timeoutSec = &f
				}
			}
		case "--async":
			asyncMode, err = parseInlineBool(flagName, inlineVal, hasInline, true)
		case "--notify-caller":
			var b bool
			b, err = parseInlineBool(flagName, inlineVal, hasInline, true)
			if err == nil {
				notifyCaller = &b
			}
		case "--no-notify-caller":
			var b bool
			b, err = parseInlineBool(flagName, inlineVal, hasInline, true)
			if err == nil {
				v := !b
				notifyCaller = &v
			}
		case "--callback-secret":
			if hasInline {
				fmt.Fprintln(stderr, "refusing inline --callback-secret value; pass bare --callback-secret to prompt securely or --callback-secret-name")
				return 2
			}
			promptCallbackSecret = true
		case "--user-requested":
			userRequested, err = parseInlineBool(flagName, inlineVal, hasInline, true)
		default:
			fmt.Fprintf(stderr, "unknown flag %q\n", tok)
			return 2
		}
		if err != nil {
			fmt.Fprintln(stderr, err.Error())
			return 2
		}
	}

	if len(pos) != 2 {
		fmt.Fprintln(stderr, "Usage: agent-bridge ask AGENT MESSAGE [flags]")
		return 2
	}
	if promptCallbackSecret && callbackSecretName != "" {
		fmt.Fprintln(stderr, "cannot combine --callback-secret and --callback-secret-name")
		return 2
	}
	agentName, message := pos[0], pos[1]

	// H21: default --cwd to current working directory unless --repo is specified for cloud dispatch.
	if cwd == "" && repo == "" {
		if wd, wdErr := os.Getwd(); wdErr == nil && wd != "" {
			cwd = wd
		}
	}

	// Default notify_caller=true when running --async as a Hub worker (abw_ token).
	effectiveNotify := false
	if notifyCaller != nil {
		effectiveNotify = *notifyCaller
	} else if asyncMode && strings.HasPrefix(os.Getenv("AGENT_BRIDGE_HUB_TOKEN"), "abw_") {
		effectiveNotify = true
	}

	// H21: register signal handler BEFORE creating any ephemeral keyring secret so Ctrl-C always cleans up.
	sigCtx, stopSig := signal.NotifyContext(ctx, os.Interrupt, syscall.SIGTERM)
	defer stopSig()

	var ephemeralName string
	ephemeralDeleted := false
	cleanupEphemeral := func() {
		if ephemeralName != "" && !ephemeralDeleted {
			ephemeralDeleted = true
			_ = secrets.DeleteCallbackSecret(ephemeralName, true)
		}
	}
	defer cleanupEphemeral()

	if promptCallbackSecret {
		val, err := secrets.PromptSecret("Enter callback signing secret (min 32 chars): ")
		if err != nil {
			fmt.Fprintln(stderr, err.Error())
			return 1
		}
		ephemeralName = "ephemeral-" + uuid.New().String()[:12]
		persisted, err := secrets.StoreCallbackSecret(ephemeralName, val, true)
		if err != nil {
			fmt.Fprintln(stderr, err.Error())
			return 1
		}
		if !persisted {
			fmt.Fprintln(stderr, "cannot pass ephemeral callback secret to Hub without a secure OS keyring")
			return 1
		}
		callbackSecretName = ephemeralName
	}

	client := requireHub(sigCtx, stderr)
	if client == nil {
		return 1
	}
	if isHostManualMode() {
		client.HostManualMode = true
	}

	payload := map[string]any{
		"agent":          agentName,
		"message":        message,
		"user_requested": userRequested,
		"notify_caller":  effectiveNotify,
	}
	if cwd != "" {
		payload["cwd"] = paths.ResolvePath(cwd)
	}
	if repo != "" {
		payload["repo"] = repo
	}
	if ref != "" {
		payload["ref"] = ref
	}
	if sessionID != "" {
		payload["session_id"] = sessionID
	}
	if modelName != "" {
		payload["model"] = modelName
	}
	if effort != "" {
		payload["effort"] = effort
	}
	if title != "" {
		payload["title"] = title
	}
	if requestID != "" {
		payload["request_id"] = requestID
	}
	if callbackURL != "" {
		payload["callback_url"] = callbackURL
	}
	if callbackSecretName != "" {
		payload["callback_secret_name"] = callbackSecretName
	}

	// H21: shield dispatch_task HTTP POST from Ctrl-C so ephemeral secret cleanup & task creation stay atomic.
	dispatchCtx, dispatchCancel := context.WithTimeout(ctx, 30*time.Second)
	dispatched := client.Call(dispatchCtx, "dispatch_task", payload)
	dispatchCancel()
	cleanupEphemeral()

	if ok, _ := dispatched["ok"].(bool); !ok {
		_ = writeJSONOut(stdout, stderr, dispatched)
		return 1
	}
	taskID, _ := dispatched["task_id"].(string)
	fmt.Fprintf(stderr, "task_id=%s\n", taskID)

	if asyncMode {
		return writeJSONOut(stdout, stderr, dispatched)
	}

	result := service.WaitForResult(sigCtx, client, taskID, timeoutSec, nil)
	if sigCtx.Err() != nil && ctx.Err() == nil {
		fmt.Fprintf(stderr, "interrupted while waiting; task %s continues running on Hub\n", taskID)
		return 130
	}
	if ok, _ := result["ok"].(bool); !ok {
		_ = writeJSONOut(stdout, stderr, result)
		return 1
	}
	status, _ := result["status"].(string)
	if status == "completed" {
		if text, ok := result["result_text"].(string); ok {
			fmt.Fprint(stdout, text)
			if !strings.HasSuffix(text, "\n") && text != "" {
				fmt.Fprintln(stdout)
			}
			return 0
		}
	}
	_ = writeJSONOut(stdout, stderr, result)
	if status == "failed" || status == "cancelled" {
		return 1
	}
	return 0
}

func writeJSONOut(stdout, stderr io.Writer, payload any) int {
	data, err := secrets.RedactJSON(payload, true)
	if err != nil {
		fmt.Fprintf(stderr, "json encode error: %v\n", err)
		return 1
	}
	_, _ = stdout.Write(data)
	return 0
}
