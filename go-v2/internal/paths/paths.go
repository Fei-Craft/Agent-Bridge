package paths

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"time"
)

const (
	// WorkerContextEnv is forced into every real worker process so a nested
	// Agent Bridge MCP can refuse writes and use an isolated data directory.
	WorkerContextEnv   = "AGENT_BRIDGE_PARENT_CONTEXT"
	WorkerContextValue = "worker"
	NestedHomeName     = "nested"
)

var safeIDRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$`)

// ValidateID ensures a session_id or task_id is a safe single-segment identifier
// without path separators, traversal sequences, or control characters.
func ValidateID(id string) error {
	if id == "" || id == "." || id == ".." || !safeIDRe.MatchString(id) ||
		strings.Contains(id, "..") || strings.ContainsAny(id, `/\`) {
		return errors.New("invalid identifier")
	}
	return nil
}

// ParentContextIsWorker reports whether AGENT_BRIDGE_PARENT_CONTEXT is "worker".
// If env is nil, os.Getenv is inspected. On Windows, env keys are matched case-insensitively.
func ParentContextIsWorker(env map[string]string) bool {
	if env == nil {
		return os.Getenv(WorkerContextEnv) == WorkerContextValue
	}
	if v, ok := env[WorkerContextEnv]; ok {
		return v == WorkerContextValue
	}
	if runtime.GOOS == "windows" {
		for k, v := range env {
			if strings.EqualFold(k, WorkerContextEnv) {
				return v == WorkerContextValue
			}
		}
	}
	return false
}

// ExpandUser expands a leading "~" or "~/" using os.UserHomeDir.
func ExpandUser(p string) string {
	if p == "" {
		return p
	}
	if p == "~" || strings.HasPrefix(p, "~/") || strings.HasPrefix(p, `~\`) {
		if home, err := os.UserHomeDir(); err == nil {
			if p == "~" {
				return home
			}
			return filepath.Join(home, p[2:])
		}
	}
	return p
}

// ResolvePath returns an absolute path, resolving symlinks on the longest existing
// ancestor prefix even when trailing components do not yet exist (important on
// macOS where /tmp -> /private/tmp and /var -> /private/var).
func ResolvePath(p string) string {
	expanded := ExpandUser(p)
	abs, err := filepath.Abs(expanded)
	if err != nil {
		return filepath.Clean(expanded)
	}
	if real, err := filepath.EvalSymlinks(abs); err == nil {
		return real
	}
	cur := filepath.Clean(abs)
	var tail []string
	for {
		parent := filepath.Dir(cur)
		if parent == cur {
			return filepath.Clean(abs)
		}
		tail = append(tail, filepath.Base(cur))
		cur = parent
		if real, err := filepath.EvalSymlinks(cur); err == nil {
			for i := len(tail) - 1; i >= 0; i-- {
				real = filepath.Join(real, tail[i])
			}
			return filepath.Clean(real)
		}
	}
}

// NestedBridgeHome returns base/nested, or base itself if it already ends in "nested".
func NestedBridgeHome(base string) string {
	resolved := ResolvePath(base)
	baseName := filepath.Base(resolved)
	if baseName == NestedHomeName || (runtime.GOOS == "windows" && strings.EqualFold(baseName, NestedHomeName)) {
		return resolved
	}
	return ResolvePath(filepath.Join(resolved, NestedHomeName))
}

// BridgeHome resolves the active ~/.agent-bridge (or AGENT_BRIDGE_HOME) directory,
// automatically nesting into <base>/nested inside worker processes.
func BridgeHome() string {
	var base string
	if override := os.Getenv("AGENT_BRIDGE_HOME"); override != "" {
		base = ResolvePath(override)
	} else {
		home, err := os.UserHomeDir()
		if err != nil {
			home = "."
		}
		base = ResolvePath(filepath.Join(home, ".agent-bridge"))
	}
	if ParentContextIsWorker(nil) {
		return NestedBridgeHome(base)
	}
	return base
}

// EnsureHome creates the bridge home directory tree (transcripts, results, logs).
func EnsureHome(home string) (string, error) {
	if home == "" {
		home = BridgeHome()
	} else {
		home = ResolvePath(home)
	}
	for _, sub := range []string{"transcripts", "results", "logs"} {
		if err := os.MkdirAll(filepath.Join(home, sub), 0o700); err != nil {
			return "", fmt.Errorf("create bridge dir %s: %w", sub, err)
		}
	}
	return home, nil
}

func StatePath(home string) string {
	if home == "" {
		home = BridgeHome()
	}
	return filepath.Join(home, "state.json")
}

func PidsPath(home string) string {
	if home == "" {
		home = BridgeHome()
	}
	return filepath.Join(home, "pids.json")
}

func TranscriptPath(sessionID, home string) string {
	if home == "" {
		home = BridgeHome()
	}
	return filepath.Join(home, "transcripts", sessionID+".jsonl")
}

func ResultPath(taskID, home string) string {
	if home == "" {
		home = BridgeHome()
	}
	return filepath.Join(home, "results", taskID+".txt")
}

func LogPath(home string) string {
	if home == "" {
		home = BridgeHome()
	}
	day := time.Now().Format("20060102")
	return filepath.Join(home, "logs", fmt.Sprintf("bridge-%s.log", day))
}

func HubDiscoveryPath(home string) string {
	if home == "" {
		home = BridgeHome()
	}
	return filepath.Join(home, "hub.json")
}

func HubLockPath(home string) string {
	if home == "" {
		home = BridgeHome()
	}
	return filepath.Join(home, "hub.lock")
}

func RemoteAuditPath(home string) string {
	if home == "" {
		home = BridgeHome()
	}
	return filepath.Join(home, "remote-audit.jsonl")
}

func SkillStampPath(userHome string) string {
	if userHome == "" {
		return filepath.Join(BridgeHome(), "skill.sha256")
	}
	return filepath.Join(userHome, ".agent-bridge", "skill.sha256")
}
