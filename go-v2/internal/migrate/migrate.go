// Package migrate handles safe v1-to-v2 migration of ~/.agent-bridge/ state,
// configuration overlays, plaintext secrets, and legacy Python WinVaultKeyring entries.
package migrate

import (
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/BurntSushi/toml"
	"github.com/Fei-Craft/Agent-Bridge/go-v2/internal/paths"
	"github.com/Fei-Craft/Agent-Bridge/go-v2/internal/persist"
	"github.com/Fei-Craft/Agent-Bridge/go-v2/internal/secrets"
)

// Report summarizes all actions taken and issues discovered during migrate-v1.
type Report struct {
	Home             string                `json:"home"`
	Secrets          secrets.MigrateReport `json:"secrets"`
	ConfigFindings   []string              `json:"config_findings"`
	ConfigBackup     string                `json:"config_backup,omitempty"`
	ConfigRewritten  bool                  `json:"config_rewritten"`
	QuarantinedFiles []string              `json:"quarantined_files"`
	MigratedKeyring  []string              `json:"migrated_keyring"`
	SkippedKeyring   []string              `json:"skipped_keyring"`
	Warnings         []string              `json:"warnings"`
}

var (
	tableHeaderRe   = regexp.MustCompile(`^[ \t]*\[([^\[\]]+)\][ \t]*(?:#.*)?$`)
	arrayTableRe    = regexp.MustCompile(`^[ \t]*\[\[([^\[\]]+)\]\][ \t]*(?:#.*)?$`)
	protocolKeyRe   = regexp.MustCompile(`^([ \t]*protocol[ \t]*=[ \t]*)(["'])([^"']*)["']([ \t]*(?:#.*)?)$`)
	commandKeyRe    = regexp.MustCompile(`^([ \t]*command[ \t]*=[ \t]*)\[`)
)

// Run inspects and migrates a v1 Agent Bridge home directory to v2 conventions.
// Corrupt TOML/JSON files are safely quarantined as *.corrupt-* instead of deleted.
// If rewriteConfig is true, legacy protocol="codex" and dsh-acp-demo commands in
// agents.toml are backed up and rewritten to codex-acp / native `dsh --profile acp`.
// If cleanLegacy is true and the active keyring supports LegacyMigrator, legacy
// Python WinVaultKeyring entries are deleted after copying to v2 canonical entries.
func Run(home string, rewriteConfig, cleanLegacy bool) Report {
	if home == "" {
		home = paths.BridgeHome()
	} else {
		home = paths.ResolvePath(home)
	}
	report := Report{
		Home:             home,
		ConfigFindings:   []string{},
		QuarantinedFiles: []string{},
		MigratedKeyring:  []string{},
		SkippedKeyring:   []string{},
		Warnings:         []string{},
	}

	// 1. Plaintext secret cleanup (legacy hub.json token, callback-secrets/*, scrubbing logs/results/state).
	report.Secrets = secrets.Migrate(home)
	report.Warnings = append(report.Warnings, report.Secrets.Warnings...)

	// 2. Inspect (and optionally rewrite) user overlay agents.toml.
	inspectAndMigrateConfig(home, rewriteConfig, &report)

	// 3. Validate JSON integrity of state.json and pids.json, quarantining unreadable files.
	for _, p := range []string{paths.StatePath(home), paths.PidsPath(home)} {
		validateOrQuarantineJSON(p, &report)
	}

	// 4. Migrate legacy Python WinVaultKeyring (UTF-16LE) entries when supported by backend.
	if migrator, ok := secrets.CurrentBackend().(secrets.LegacyMigrator); ok {
		migrateLegacyKeyring(migrator, home, cleanLegacy, &report)
	}

	return report
}

func randomHex4() string {
	var b [4]byte
	if _, err := rand.Read(b[:]); err != nil {
		return fmt.Sprintf("%08x", time.Now().UnixNano()&0xffffffff)
	}
	return hex.EncodeToString(b[:])
}

func inspectAndMigrateConfig(home string, rewriteConfig bool, report *Report) {
	cfgPath := filepath.Join(home, "agents.toml")
	if _, err := os.Stat(cfgPath); err != nil {
		return
	}
	if lerr := persist.WithLock(cfgPath+".lock", 5*time.Second, func() error {
		inspectAndMigrateConfigLocked(home, cfgPath, rewriteConfig, report)
		return nil
	}); lerr != nil {
		report.Warnings = append(report.Warnings, fmt.Sprintf("could not lock agents.toml: %v", lerr))
	}
}

func inspectAndMigrateConfigLocked(home, cfgPath string, rewriteConfig bool, report *Report) {
	rawBytes, err := os.ReadFile(cfgPath)
	if err != nil {
		return
	}
	rawText := string(rawBytes)
	var parsed map[string]any
	if _, terr := toml.Decode(rawText, &parsed); terr != nil {
		qpath, qerr := persist.QuarantineCorrupt(cfgPath)
		if qerr != nil {
			report.Warnings = append(report.Warnings, fmt.Sprintf("agents.toml is invalid TOML (%v) and could not be quarantined: %v", terr, qerr))
			return
		}
		report.QuarantinedFiles = append(report.QuarantinedFiles, qpath)
		report.Warnings = append(report.Warnings, fmt.Sprintf("quarantined invalid agents.toml to %s (%v)", filepath.Base(qpath), terr))
		return
	}

	agentsTbl, _ := parsed["agents"].(map[string]any)
	legacyCodexProto := map[string]bool{}
	legacyCodexCmd := map[string]bool{}
	legacyDSH := map[string]bool{}

	names := make([]string, 0, len(agentsTbl))
	for name := range agentsTbl {
		names = append(names, name)
	}
	sort.Strings(names)

	for _, name := range names {
		tbl, ok := agentsTbl[name].(map[string]any)
		if !ok {
			continue
		}
		if proto, _ := tbl["protocol"].(string); strings.EqualFold(strings.TrimSpace(proto), "codex") {
			legacyCodexProto[name] = true
			report.ConfigFindings = append(report.ConfigFindings,
				fmt.Sprintf("agents.%s uses legacy v1 protocol=\"codex\"; v2 uses protocol=\"acp\" with @agentclientprotocol/codex-acp ([\"codex-acp\"])", name))
		}
		if cmd := stringSlice(tbl["command"]); len(cmd) > 0 {
			if referencesLegacyDSH(cmd) {
				legacyDSH[name] = true
				report.ConfigFindings = append(report.ConfigFindings,
					fmt.Sprintf("agents.%s references removed legacy dsh-acp-demo/Cordis wrapper; v2 uses native [\"dsh\", \"--profile\", \"acp\"]", name))
			} else if (strings.EqualFold(name, "codex") || legacyCodexProto[name]) && isBareCodexCmd(cmd) {
				legacyCodexCmd[name] = true
				if !legacyCodexProto[name] {
					report.ConfigFindings = append(report.ConfigFindings,
						fmt.Sprintf("agents.%s command %v targets bare codex CLI; v2 uses [\"codex-acp\"]", name, cmd))
				}
			}
		}
	}

	if !rewriteConfig || (len(legacyCodexProto) == 0 && len(legacyCodexCmd) == 0 && len(legacyDSH) == 0) {
		return
	}

	rewritten, changed := rewriteLegacyTOML(rawText, legacyCodexProto, legacyCodexCmd, legacyDSH)
	if !changed {
		report.Warnings = append(report.Warnings, "legacy entries were detected in agents.toml but could not be safely rewritten automatically; update agents.toml manually")
		return
	}
	var check map[string]any
	if _, verr := toml.Decode(rewritten, &check); verr != nil {
		report.Warnings = append(report.Warnings, fmt.Sprintf("skipped rewriting agents.toml because rewritten TOML failed validation: %v", verr))
		return
	}
	if err := verifyRewrittenTOML(parsed, check, legacyCodexProto, legacyCodexCmd, legacyDSH); err != nil {
		report.Warnings = append(report.Warnings, fmt.Sprintf("skipped rewriting agents.toml (%v); update agents.toml manually", err))
		return
	}
	backupPath := filepath.Join(home, fmt.Sprintf("agents.toml.v1-backup-%s-%s", time.Now().Format("20060102-150405"), randomHex4()))
	if berr := persist.AtomicWriteBytesRaw(backupPath, rawBytes); berr != nil {
		report.Warnings = append(report.Warnings, fmt.Sprintf("could not write agents.toml backup: %v", berr))
		return
	}
	if werr := persist.AtomicWriteBytesRaw(cfgPath, []byte(rewritten)); werr != nil {
		report.Warnings = append(report.Warnings, fmt.Sprintf("could not rewrite agents.toml: %v", werr))
		return
	}
	report.ConfigBackup = backupPath
	report.ConfigRewritten = true
}

func referencesLegacyDSH(cmd []string) bool {
	for _, arg := range cmd {
		lower := strings.ToLower(arg)
		if strings.Contains(lower, "dsh-acp-demo") || strings.Contains(lower, "cordis") {
			return true
		}
	}
	return false
}

// verifyRewrittenTOML ensures every detected legacy field was actually updated and
// no unrelated tables or keys were altered (catching partial rewrites or edits inside strings).
func verifyRewrittenTOML(orig, rewritten map[string]any, legacyCodexProto, legacyCodexCmd, legacyDSH map[string]bool) error {
	expected := deepCopyTOMLMap(orig)
	agentsTbl, _ := expected["agents"].(map[string]any)
	for name := range legacyCodexProto {
		if tbl, ok := agentsTbl[name].(map[string]any); ok {
			tbl["protocol"] = "acp"
		}
	}
	for name := range legacyCodexCmd {
		if tbl, ok := agentsTbl[name].(map[string]any); ok {
			tbl["command"] = []any{"codex-acp"}
		}
	}
	for name := range legacyDSH {
		if tbl, ok := agentsTbl[name].(map[string]any); ok {
			tbl["command"] = []any{"dsh", "--profile", "acp"}
		}
	}
	if !reflect.DeepEqual(expected, rewritten) {
		return fmt.Errorf("rewritten AST did not match expected legacy migration delta")
	}
	return nil
}

func deepCopyTOMLMap(m map[string]any) map[string]any {
	if m == nil {
		return nil
	}
	out := make(map[string]any, len(m))
	for k, v := range m {
		switch x := v.(type) {
		case map[string]any:
			out[k] = deepCopyTOMLMap(x)
		case []any:
			cp := make([]any, len(x))
			for i, item := range x {
				if sub, ok := item.(map[string]any); ok {
					cp[i] = deepCopyTOMLMap(sub)
				} else {
					cp[i] = item
				}
			}
			out[k] = cp
		default:
			out[k] = v
		}
	}
	return out
}

type textEdit struct {
	start int
	end   int
	repl  string
}

// rewriteLegacyTOML performs a TOML-lexically-aware rewrite of legacy codex/dsh
// entries, skipping multiline strings/comments and supporting multiline command arrays.
func rewriteLegacyTOML(text string, legacyCodexProto, legacyCodexCmd, legacyDSH map[string]bool) (string, bool) {
	var edits []textEdit
	currentAgent := ""
	i := 0
	n := len(text)

	for i < n {
		lineStart := i
		lineEnd := i
		for lineEnd < n && text[lineEnd] != '\n' {
			lineEnd++
		}
		rawLine := text[lineStart:lineEnd]
		line := strings.TrimSuffix(rawLine, "\r")
		nextLine := lineEnd
		if nextLine < n && text[nextLine] == '\n' {
			nextLine++
		}

		// Check array-of-tables [[...]] first (always resets currentAgent).
		if arrayTableRe.MatchString(line) {
			currentAgent = ""
			i = nextLine
			continue
		}
		if m := tableHeaderRe.FindStringSubmatch(line); m != nil {
			header := strings.TrimSpace(m[1])
			currentAgent = ""
			if strings.HasPrefix(header, "agents.") {
				rest := strings.TrimPrefix(header, "agents.")
				if !strings.Contains(rest, ".") {
					currentAgent = strings.Trim(rest, `"' `)
				}
			}
			i = nextLine
			continue
		}

		if currentAgent != "" {
			if legacyCodexProto[currentAgent] {
				if m := protocolKeyRe.FindStringSubmatch(line); m != nil && strings.EqualFold(strings.TrimSpace(m[3]), "codex") {
					repl := m[1] + `"acp"` + m[4]
					if strings.HasSuffix(rawLine, "\r") {
						repl += "\r"
					}
					edits = append(edits, textEdit{start: lineStart, end: lineEnd, repl: repl})
					i = nextLine
					continue
				}
			}
			if (legacyCodexCmd[currentAgent] || legacyDSH[currentAgent]) && commandKeyRe.MatchString(line) {
				bracketPos := lineStart + strings.IndexByte(line, '[')
				closePos := findMatchingTOMLArrayEnd(text, bracketPos)
				if closePos > bracketPos {
					expr := text[bracketPos : closePos+1]
					var parsedCmd struct {
						Command []string `toml:"command"`
					}
					if _, derr := toml.Decode("command = "+expr, &parsedCmd); derr == nil && len(parsedCmd.Command) > 0 {
						if legacyCodexCmd[currentAgent] && isBareCodexCmd(parsedCmd.Command) {
							edits = append(edits, textEdit{start: bracketPos, end: closePos + 1, repl: `["codex-acp"]`})
							i = advanceToNextLine(text, closePos+1)
							continue
						}
						if legacyDSH[currentAgent] && referencesLegacyDSH(parsedCmd.Command) {
							edits = append(edits, textEdit{start: bracketPos, end: closePos + 1, repl: `["dsh", "--profile", "acp"]`})
							i = advanceToNextLine(text, closePos+1)
							continue
						}
					}
					i = advanceToNextLine(text, closePos+1)
					continue
				}
			}
		}

		// Advance past any multiline strings that start on this line so we never
		// misinterpret text inside """...""" or '''...''' as headers or keys.
		i = advanceTOMLLine(text, lineStart)
	}

	if len(edits) == 0 {
		return text, false
	}
	var out strings.Builder
	out.Grow(len(text))
	cursor := 0
	for _, e := range edits {
		if e.start < cursor {
			continue
		}
		out.WriteString(text[cursor:e.start])
		out.WriteString(e.repl)
		cursor = e.end
	}
	out.WriteString(text[cursor:])
	return out.String(), true
}

func advanceToNextLine(text string, pos int) int {
	for pos < len(text) && text[pos] != '\n' {
		pos++
	}
	if pos < len(text) && text[pos] == '\n' {
		pos++
	}
	return pos
}

// advanceTOMLLine scans from lineStart to the start of the next logical line,
// skipping across any triple-quoted multiline strings ("""...""" or '''...''').
func advanceTOMLLine(text string, pos int) int {
	n := len(text)
	for pos < n {
		c := text[pos]
		if c == '\n' {
			return pos + 1
		}
		if c == '#' {
			return advanceToNextLine(text, pos)
		}
		if c == '"' {
			if pos+2 < n && text[pos+1] == '"' && text[pos+2] == '"' {
				pos += 3
				for pos < n {
					if text[pos] == '\\' && pos+1 < n {
						pos += 2
						continue
					}
					if pos+2 < n && text[pos] == '"' && text[pos+1] == '"' && text[pos+2] == '"' {
						pos += 3
						// Allow up to 2 extra quotes adjacent to closing """
						for pos < n && text[pos] == '"' {
							pos++
						}
						break
					}
					pos++
				}
				continue
			}
			pos++
			for pos < n && text[pos] != '\n' {
				if text[pos] == '\\' && pos+1 < n {
					pos += 2
					continue
				}
				if text[pos] == '"' {
					pos++
					break
				}
				pos++
			}
			continue
		}
		if c == '\'' {
			if pos+2 < n && text[pos+1] == '\'' && text[pos+2] == '\'' {
				pos += 3
				for pos < n {
					if pos+2 < n && text[pos] == '\'' && text[pos+1] == '\'' && text[pos+2] == '\'' {
						pos += 3
						for pos < n && text[pos] == '\'' {
							pos++
						}
						break
					}
					pos++
				}
				continue
			}
			pos++
			for pos < n && text[pos] != '\n' {
				if text[pos] == '\'' {
					pos++
					break
				}
				pos++
			}
			continue
		}
		pos++
	}
	return n
}

func findMatchingTOMLArrayEnd(text string, start int) int {
	n := len(text)
	if start >= n || text[start] != '[' {
		return -1
	}
	depth := 0
	pos := start
	for pos < n {
		c := text[pos]
		if c == '#' {
			for pos < n && text[pos] != '\n' {
				pos++
			}
			continue
		}
		if c == '"' {
			if pos+2 < n && text[pos+1] == '"' && text[pos+2] == '"' {
				pos += 3
				for pos < n {
					if text[pos] == '\\' && pos+1 < n {
						pos += 2
						continue
					}
					if pos+2 < n && text[pos] == '"' && text[pos+1] == '"' && text[pos+2] == '"' {
						pos += 3
						break
					}
					pos++
				}
				continue
			}
			pos++
			for pos < n {
				if text[pos] == '\\' && pos+1 < n {
					pos += 2
					continue
				}
				if text[pos] == '"' {
					pos++
					break
				}
				pos++
			}
			continue
		}
		if c == '\'' {
			if pos+2 < n && text[pos+1] == '\'' && text[pos+2] == '\'' {
				pos += 3
				for pos < n {
					if pos+2 < n && text[pos] == '\'' && text[pos+1] == '\'' && text[pos+2] == '\'' {
						pos += 3
						break
					}
					pos++
				}
				continue
			}
			pos++
			for pos < n {
				if text[pos] == '\'' {
					pos++
					break
				}
				pos++
			}
			continue
		}
		if c == '[' {
			depth++
		} else if c == ']' {
			depth--
			if depth == 0 {
				return pos
			}
		}
		pos++
	}
	return -1
}

func validateOrQuarantineJSON(path string, report *Report) {
	if _, serr := os.Stat(path); os.IsNotExist(serr) {
		return
	}
	if lerr := persist.WithLock(path+".lock", 5*time.Second, func() error {
		var m map[string]any
		exists, err := persist.ReadJSONStrict(path, &m)
		if err != nil {
			if !exists {
				// Non-NotExist read error (e.g., EACCES or sharing violation) — report, do not quarantine blindly.
				report.Warnings = append(report.Warnings, fmt.Sprintf("could not read %s: %v", filepath.Base(path), err))
				return nil
			}
			qpath, qerr := persist.QuarantineCorrupt(path)
			if qerr != nil {
				report.Warnings = append(report.Warnings, fmt.Sprintf("%s is invalid JSON (%v) and could not be quarantined: %v", filepath.Base(path), err, qerr))
				return nil
			}
			report.QuarantinedFiles = append(report.QuarantinedFiles, qpath)
			report.Warnings = append(report.Warnings, fmt.Sprintf("quarantined corrupt %s to %s", filepath.Base(path), filepath.Base(qpath)))
			return nil
		}
		if !exists {
			return nil
		}
		if m == nil {
			qpath, qerr := persist.QuarantineCorrupt(path)
			if qerr != nil {
				report.Warnings = append(report.Warnings, fmt.Sprintf("%s is null JSON and could not be quarantined: %v", filepath.Base(path), qerr))
				return nil
			}
			report.QuarantinedFiles = append(report.QuarantinedFiles, qpath)
			report.Warnings = append(report.Warnings, fmt.Sprintf("quarantined corrupt %s to %s", filepath.Base(path), filepath.Base(qpath)))
		}
		return nil
	}); lerr != nil {
		report.Warnings = append(report.Warnings, fmt.Sprintf("could not lock %s: %v", filepath.Base(path), lerr))
	}
}

func migrateLegacyKeyring(migrator secrets.LegacyMigrator, home string, cleanLegacy bool, report *Report) {
	// Migrate the callback-secret-names index first so we discover all named secrets.
	baseKeys := []string{
		"cloud:cursor",
		"cloud:devin",
		secrets.HubKey(home),
		"callback-secret-names",
	}
	m1, s1, err := migrator.MigrateLegacy(secrets.Service, baseKeys, cleanLegacy)
	report.MigratedKeyring = append(report.MigratedKeyring, m1...)
	report.SkippedKeyring = append(report.SkippedKeyring, s1...)
	if err != nil {
		report.Warnings = append(report.Warnings, fmt.Sprintf("keyring legacy migration warning: %v", err))
	}

	var extraKeys []string
	seen := map[string]bool{}
	for _, name := range secrets.CallbackSecretNames() {
		if key, kerr := secrets.CallbackSecretKey(name); kerr == nil && !seen[key] {
			seen[key] = true
			extraKeys = append(extraKeys, key)
		}
	}
	for _, tid := range report.Secrets.MigratedCallbackSecrets {
		key := secrets.CallbackKey(home, tid)
		if !seen[key] {
			seen[key] = true
			extraKeys = append(extraKeys, key)
		}
	}
	if len(extraKeys) > 0 {
		sort.Strings(extraKeys)
		m2, s2, err2 := migrator.MigrateLegacy(secrets.Service, extraKeys, cleanLegacy)
		report.MigratedKeyring = append(report.MigratedKeyring, m2...)
		report.SkippedKeyring = append(report.SkippedKeyring, s2...)
		if err2 != nil {
			report.Warnings = append(report.Warnings, fmt.Sprintf("keyring callback secret migration warning: %v", err2))
		}
	}
}

func stringSlice(v any) []string {
	switch s := v.(type) {
	case []string:
		return s
	case []any:
		out := make([]string, 0, len(s))
		for _, item := range s {
			if str, ok := item.(string); ok {
				out = append(out, str)
			}
		}
		return out
	default:
		return nil
	}
}

func isBareCodexCmd(cmd []string) bool {
	if len(cmd) == 0 {
		return false
	}
	base := strings.ToLower(filepath.Base(cmd[0]))
	base = strings.TrimSuffix(base, ".exe")
	base = strings.TrimSuffix(base, ".cmd")
	return base == "codex"
}

// FormatReport renders a concise human-readable migration summary.
func FormatReport(r Report) string {
	var b strings.Builder
	fmt.Fprintf(&b, "Agent Bridge v1 -> v2 migration (%s)\n", r.Home)
	if r.Secrets.RemovedLegacyHubJSON {
		b.WriteString("- Removed legacy plaintext hub.json token file\n")
	}
	if len(r.Secrets.MigratedCallbackSecrets) > 0 {
		fmt.Fprintf(&b, "- Migrated %d callback-secrets file(s) to OS keyring\n", len(r.Secrets.MigratedCallbackSecrets))
	}
	if len(r.Secrets.ScrubbedFiles) > 0 {
		fmt.Fprintf(&b, "- Scrubbed secrets from %d file(s)\n", len(r.Secrets.ScrubbedFiles))
	}
	if len(r.MigratedKeyring) > 0 {
		fmt.Fprintf(&b, "- Migrated %d legacy WinVaultKeyring credential(s): %s\n", len(r.MigratedKeyring), strings.Join(r.MigratedKeyring, ", "))
	}
	if len(r.QuarantinedFiles) > 0 {
		fmt.Fprintf(&b, "- Quarantined %d corrupt file(s):\n", len(r.QuarantinedFiles))
		for _, q := range r.QuarantinedFiles {
			fmt.Fprintf(&b, "  * %s\n", q)
		}
	}
	if len(r.ConfigFindings) > 0 {
		fmt.Fprintf(&b, "- Config findings (%d):\n", len(r.ConfigFindings))
		for _, f := range r.ConfigFindings {
			fmt.Fprintf(&b, "  * %s\n", f)
		}
		if r.ConfigRewritten {
			fmt.Fprintf(&b, "- Rewrote agents.toml (backup: %s)\n", r.ConfigBackup)
		} else {
			b.WriteString("  (re-run with --rewrite-config to back up and rewrite automatically)\n")
		}
	}
	if len(r.Warnings) > 0 {
		fmt.Fprintf(&b, "- Warnings (%d):\n", len(r.Warnings))
		for _, w := range r.Warnings {
			fmt.Fprintf(&b, "  ! %s\n", w)
		}
	}
	if !r.Secrets.RemovedLegacyHubJSON &&
		len(r.Secrets.MigratedCallbackSecrets) == 0 &&
		len(r.Secrets.ScrubbedFiles) == 0 &&
		len(r.MigratedKeyring) == 0 &&
		len(r.QuarantinedFiles) == 0 &&
		len(r.ConfigFindings) == 0 &&
		len(r.Warnings) == 0 {
		b.WriteString("- Already clean; no migration changes needed.\n")
	}
	return b.String()
}
