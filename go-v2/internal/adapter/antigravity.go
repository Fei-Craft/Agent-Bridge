package adapter

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/Fei-Craft/Agent-Bridge/go-v2/internal/config"
	"github.com/Fei-Craft/Agent-Bridge/go-v2/internal/diag"
	"github.com/Fei-Craft/Agent-Bridge/go-v2/internal/model"
	"github.com/Fei-Craft/Agent-Bridge/go-v2/internal/proc"
	"github.com/Fei-Craft/Agent-Bridge/go-v2/internal/secrets"
	"github.com/Fei-Craft/Agent-Bridge/go-v2/internal/transcript"
	"github.com/Fei-Craft/Agent-Bridge/go-v2/internal/workenv"
	"github.com/Fei-Craft/Agent-Bridge/go-v2/internal/workertoken"
)

var (
	agyResultStatuses = map[string]bool{
		"SUCCESS": true, "ERROR": true, "CANCELED": true,
		"INTERRUPTED": true, "INVALID": true, "WAITING": true,
	}
	agyToolSchemaMarkers = []string{
		"invalid tool call error",
		"invalid_signature",
		"codecontent is a required parameter",
		"convert tool call for permissions",
	}
	agyMutatingMarkers = []string{
		"write", "edit", "replace", "delete", "remove", "move", "rename", "patch", "create",
	}
	winDrivePrefixRe = regexp.MustCompile(`^/*[A-Za-z]:`)
)

func scopedAgyUsage(usage map[string]any, resumed bool) map[string]any {
	if len(usage) == 0 {
		return map[string]any{}
	}
	out := make(map[string]any, len(usage)+1)
	for k, v := range usage {
		out[k] = v
	}
	if resumed {
		out["scope"] = "conversation"
	} else {
		out["scope"] = "turn"
	}
	return out
}

func AgyConversationIDOf(obj map[string]any) string {
	for _, k := range []string{"conversation_id", "conversationId"} {
		if s, ok := obj[k].(string); ok && strings.TrimSpace(s) != "" {
			return s
		}
	}
	for _, nk := range []string{"init", "step_update", "result"} {
		if nested, ok := obj[nk].(map[string]any); ok {
			if found := AgyConversationIDOf(nested); found != "" {
				return found
			}
		}
	}
	return ""
}

func AgyIsResultEvent(obj map[string]any) bool {
	if obj["event"] == "result" {
		return true
	}
	if t, ok := obj["type"].(string); ok {
		if t == "result" || t == "final" || t == "turn_complete" || t == "completed" {
			return true
		}
	}
	st, _ := obj["status"].(string)
	_, hasResp := obj["response"]
	_, hasErr := obj["error"]
	return agyResultStatuses[st] && (hasResp || hasErr)
}

func hasNonEmptyField(v any) bool {
	if v == nil {
		return false
	}
	if s, ok := v.(string); ok {
		return strings.TrimSpace(s) != ""
	}
	return true
}

func AgyUnwrapResult(obj map[string]any) map[string]any {
	if nested, ok := obj["result"].(map[string]any); ok {
		if hasNonEmptyField(nested["status"]) || hasNonEmptyField(nested["response"]) || hasNonEmptyField(nested["error"]) {
			return nested
		}
	}
	return obj
}

func AgyTextDeltaOf(obj map[string]any) string {
	if step, ok := obj["step_update"].(map[string]any); ok {
		if d, ok := step["text_delta"].(string); ok && d != "" {
			return d
		}
	}
	for _, k := range []string{"text_delta", "delta"} {
		if d, ok := obj[k].(string); ok && d != "" {
			return d
		}
	}
	return ""
}

func AgyResultTextOf(obj map[string]any) string {
	payload := AgyUnwrapResult(obj)
	for _, k := range []string{"response", "result", "text", "message"} {
		switch v := payload[k].(type) {
		case string:
			if strings.TrimSpace(v) != "" {
				return v
			}
		case map[string]any:
			if nested := AgyResultTextOf(v); nested != "" {
				return nested
			}
		}
	}
	if content, ok := payload["content"].([]any); ok {
		var b strings.Builder
		for _, item := range content {
			if m, ok := item.(map[string]any); ok {
				if t, ok := m["text"].(string); ok {
					b.WriteString(t)
				}
			}
		}
		return b.String()
	}
	return ""
}

func AgyResultErrorOf(obj map[string]any) string {
	payload := AgyUnwrapResult(obj)
	if s, ok := payload["error"].(string); ok && strings.TrimSpace(s) != "" {
		return s
	}
	if st, ok := payload["status"].(string); ok && st != "" && st != "SUCCESS" {
		return st
	}
	return ""
}

func IsAgyToolSchemaError(errText string) bool {
	if errText == "" {
		return false
	}
	lower := strings.ToLower(errText)
	for _, m := range agyToolSchemaMarkers {
		if strings.Contains(lower, m) {
			return true
		}
	}
	return false
}

func RecoveredAgyToolError(result map[string]any, response string, exitCode *int) bool {
	if !IsAgyToolSchemaError(AgyResultErrorOf(result)) {
		return false
	}
	if strings.TrimSpace(response) == "" {
		return false
	}
	return exitCode == nil || *exitCode == 0
}

func StreamJSONPrompt(message string) []byte {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	_ = enc.Encode(map[string]any{
		"event": "user",
		"message": map[string]any{
			"role":    "user",
			"content": message,
		},
	})
	return buf.Bytes()
}

func agyURIPath(val string) string {
	s := strings.TrimPrefix(val, "file:")
	if dec, err := url.PathUnescape(s); err == nil {
		s = dec
	}
	s = strings.ReplaceAll(s, `\`, "/")
	if winDrivePrefixRe.MatchString(s) {
		s = strings.TrimLeft(s, "/")
	} else {
		s = "/" + strings.TrimLeft(s, "/")
	}
	cleaned := filepath.Clean(filepath.FromSlash(s))
	if runtime.GOOS == "windows" {
		cleaned = strings.ToLower(cleaned)
	}
	return cleaned
}

// FindAgyProject returns the existing Antigravity project id whose folderUri points at cwd.
func FindAgyProject(cwd, projectsDir string) string {
	entries, err := os.ReadDir(projectsDir)
	if err != nil {
		return ""
	}
	target := agyURIPath(cwd)
	names := make([]string, 0, len(entries))
	for _, e := range entries {
		if !e.IsDir() && strings.HasSuffix(e.Name(), ".json") {
			names = append(names, e.Name())
		}
	}
	sort.Strings(names)
	for _, name := range names {
		raw, rerr := os.ReadFile(filepath.Join(projectsDir, name))
		if rerr != nil {
			continue
		}
		var data map[string]any
		if json.Unmarshal(raw, &data) != nil {
			continue
		}
		pid, _ := data["id"].(string)
		pr, _ := data["projectResources"].(map[string]any)
		resources, _ := pr["resources"].([]any)
		if pid == "" || len(resources) == 0 {
			continue
		}
		for _, r := range resources {
			rm, ok := r.(map[string]any)
			if !ok {
				continue
			}
			var candidates []string
			if u, ok := rm["folderUri"].(string); ok {
				candidates = append(candidates, u)
			}
			if gf, ok := rm["gitFolder"].(map[string]any); ok {
				if u, ok := gf["folderUri"].(string); ok {
					candidates = append(candidates, u)
				}
			}
			for _, u := range candidates {
				if agyURIPath(u) == target {
					return pid
				}
			}
		}
	}
	return ""
}

func CollectAgyToolPaths(obj map[string]any, into map[string]struct{}) {
	step := obj
	if nested, ok := obj["step_update"].(map[string]any); ok {
		step = nested
	}
	info, ok := step["tool_info"].(map[string]any)
	if !ok {
		return
	}
	name, _ := info["name"].(string)
	if name == "" {
		name, _ = step["tool_name"].(string)
	}
	lower := strings.ToLower(name)
	mutating := false
	for _, m := range agyMutatingMarkers {
		if strings.Contains(lower, m) {
			mutating = true
			break
		}
	}
	if !mutating {
		return
	}
	params, ok := info["parameters"].(map[string]any)
	if !ok {
		return
	}
	for _, k := range []string{"Path", "path", "file", "filePath", "TargetFile", "AbsolutePath"} {
		if v, ok := params[k].(string); ok && strings.TrimSpace(v) != "" {
			into[v] = struct{}{}
		}
	}
}

// AgyAdapter drives Antigravity CLI via stream-json with unlimited line lengths.
type AgyAdapter struct {
	agent        *config.AgentConfig
	home         string
	envConfig    config.EnvConfig
	workerTokens *workertoken.Store
	projectsDir  string // optional override for tests

	mu        sync.Mutex
	procs     map[string]*proc.Managed
	cancelled map[string]bool
}

func NewAgyAdapter(agent *config.AgentConfig, home string, envCfg config.EnvConfig) *AgyAdapter {
	return &AgyAdapter{
		agent:     agent,
		home:      home,
		envConfig: envCfg,
		procs:     map[string]*proc.Managed{},
		cancelled: map[string]bool{},
	}
}

func (a *AgyAdapter) Resident() bool  { return false }
func (a *AgyAdapter) CanRevive() bool { return a.agent.Revivable }
func (a *AgyAdapter) SetWorkerTokens(wt *workertoken.Store) {
	a.mu.Lock()
	a.workerTokens = wt
	a.mu.Unlock()
}

func (a *AgyAdapter) EnsureSession(_ context.Context, _ *model.Session) error { return nil }

func (a *AgyAdapter) buildCmd(session *model.Session, task *model.Task) ([]string, error) {
	cmd, err := proc.ResolveCommand(a.agent.Command, a.agent.FallbackCommands, nil, nil)
	if err != nil {
		return nil, err
	}
	m := model.Deref(task.Model)
	if m == "" {
		m = model.Deref(session.Model)
	}
	e := model.Deref(task.Effort)
	if e == "" {
		e = model.Deref(session.Effort)
	}
	eff := model.AgyEffort(e)
	if m != "" {
		cmd = append(cmd, "--model", m)
	}
	if eff != "" {
		cmd = append(cmd, "--effort", eff)
	}
	if session.Cwd != "" {
		cmd = append(cmd, "--add-dir", session.Cwd)
	}
	if nid := model.Deref(session.NativeSessionID); nid != "" {
		if err := model.ValidateNativeSessionID(nid); err != nil {
			return nil, err
		}
		cmd = append(cmd, "--conversation", nid)
	} else {
		pdir := a.projectsDir
		if pdir == "" {
			if h, herr := os.UserHomeDir(); herr == nil {
				pdir = filepath.Join(h, ".gemini", "config", "projects")
			}
		}
		if session.Cwd != "" {
			if pid := FindAgyProject(session.Cwd, pdir); pid != "" {
				cmd = append(cmd, "--project", pid)
			} else {
				cmd = append(cmd, "--new-project")
			}
		} else {
			cmd = append(cmd, "--new-project")
		}
	}
	pt := a.agent.PrintTimeout
	if pt == "" {
		pt = "120m"
	}
	cmd = append(cmd,
		"-p", "",
		"--input-format", "stream-json",
		"--output-format", "stream-json",
		"--dangerously-skip-permissions",
		"--print-timeout", pt,
	)
	return cmd, nil
}

func waitDoneBounded(ch <-chan struct{}, limit time.Duration) {
	select {
	case <-ch:
	case <-time.After(limit):
	}
}

func (a *AgyAdapter) RunTurn(ctx context.Context, session *model.Session, task *model.Task) (model.TurnResult, error) {
	// Reset stale cancelled state from any prior turn BEFORE spawning, so a
	// Cancel() arriving during buildCmd/StartManagedPipes is never wiped out.
	a.mu.Lock()
	delete(a.cancelled, session.SessionID)
	a.mu.Unlock()

	if ctx.Err() != nil {
		return model.TurnResult{StopReason: "cancelled", NativeSessionID: model.Deref(session.NativeSessionID)}, nil
	}
	cmd, err := a.buildCmd(session, task)
	if err != nil {
		return model.TurnResult{}, err
	}
	env := workenv.EnforceEnvDeny(
		workenv.BuildWorkerEnv(workenv.BuildOptions{
			Context:       ctx,
			Config:        &a.envConfig,
			Overrides:     a.agent.Env,
			WorkerContext: true,
			Home:          a.home,
			LogFill:       true,
		}),
		a.envConfig,
		workenv.ExplicitKeys(a.envConfig, a.agent.Env),
	)
	preview := cmd
	if len(preview) > 6 {
		preview = preview[:6]
	}
	transcript.AppendEvent(session.SessionID, "prompt_sent", map[string]any{
		"text": task.Message,
		"cmd":  preview,
	}, a.home)

	c := exec.Command(cmd[0], cmd[1:]...)
	c.Env = workenv.MapToSlice(env)
	if task.Cwd != "" {
		c.Dir = task.Cwd
	} else {
		c.Dir = session.Cwd
	}
	mp, stdin, stdout, stderr, err := proc.StartManagedPipes(c)
	if err != nil {
		return model.TurnResult{}, err
	}
	defer func() {
		_ = stdin.Close()
		_ = stdout.Close()
		_ = stderr.Close()
	}()

	a.mu.Lock()
	preCancelled := a.cancelled[session.SessionID]
	a.procs[session.SessionID] = mp
	wt := a.workerTokens
	a.mu.Unlock()
	if wt != nil {
		if tok, _ := workenv.EnvGet(env, "AGENT_BRIDGE_HUB_TOKEN"); strings.HasPrefix(tok, "abw_") {
			wt.BindProcess(session.SessionID, mp)
		}
	}
	proc.RecordPID(a.home, session.SessionID, mp.PID, proc.ProcessCreateTime(mp.PID), proc.ProcessImageName(mp.PID))
	defer func() {
		a.mu.Lock()
		delete(a.procs, session.SessionID)
		delete(a.cancelled, session.SessionID)
		a.mu.Unlock()
		proc.DropPID(a.home, session.SessionID)
	}()
	if preCancelled || ctx.Err() != nil {
		mp.Reap(5 * time.Second)
		transcript.AppendEvent(session.SessionID, "turn_end", map[string]any{"stop_reason": "cancelled"}, a.home)
		return model.TurnResult{StopReason: "cancelled", NativeSessionID: model.Deref(session.NativeSessionID)}, nil
	}

	// Reap on context cancellation while streaming stdout.
	stopWatch := context.AfterFunc(ctx, func() {
		a.mu.Lock()
		a.cancelled[session.SessionID] = true
		a.mu.Unlock()
		mp.Reap(5 * time.Second)
	})
	defer stopWatch()

	stderrTail := proc.NewTailBuffer(proc.DefaultStderrTail)
	stderrDone := make(chan struct{})
	go func() {
		defer close(stderrDone)
		proc.DrainToTail(stderr, stderrTail, nil)
	}()

	go func() {
		_, _ = stdin.Write(StreamJSONPrompt(task.Message))
		_ = stdin.Close()
	}()

	var textParts []string
	conversationID := model.Deref(session.NativeSessionID)
	resumed := conversationID != ""
	usage := map[string]any{}
	files := map[string]struct{}{}
	var lastResult map[string]any

	br := bufio.NewReaderSize(stdout, 64*1024)
	for {
		line, rerr := proc.ReadLineUnlimited(br)
		if len(line) > 0 {
			raw := string(bytes.ToValidUTF8(bytes.TrimRight(line, " \t\r\n"), []byte("\uFFFD")))
			if raw != "" {
				var parsed any
				if jerr := json.Unmarshal([]byte(raw), &parsed); jerr != nil {
					// Redact BEFORE rune-truncation so partial secrets cannot survive truncation.
					snippet := secrets.RedactString(raw)
					if r := []rune(snippet); len(r) > 2000 {
						snippet = string(r[:2000])
					}
					transcript.AppendEvent(session.SessionID, "raw", map[string]any{"text": snippet}, a.home)
					textParts = append(textParts, raw)
				} else if obj, ok := parsed.(map[string]any); !ok {
					transcript.AppendEvent(session.SessionID, "raw", map[string]any{"value": parsed}, a.home)
				} else {
					if cid := AgyConversationIDOf(obj); cid != "" {
						conversationID = cid
					}
					evName, _ := obj["event"].(string)
					if evName == "" {
						evName, _ = obj["type"].(string)
					}
					step, _ := obj["step_update"].(map[string]any)
					stepType, _ := step["step_type"].(string)
					chunk := AgyTextDeltaOf(obj)
					evType := "raw"
					switch {
					case evName == "init":
						evType = "raw"
					case stepType == "agent_response" || chunk != "":
						evType = "message_chunk"
						if chunk != "" {
							textParts = append(textParts, chunk)
						}
					case stepType == "tool" || evName == "tool" || evName == "tool_call":
						evType = "tool_call"
						CollectAgyToolPaths(obj, files)
					case stepType == "checkpoint" || evName == "thought" || evName == "reasoning":
						evType = "thought_chunk"
					}
					if len(raw) < 4000 {
						transcript.AppendEvent(session.SessionID, evType, map[string]any{"payload": obj}, a.home)
					} else {
						transcript.AppendEvent(session.SessionID, evType, map[string]any{"truncated": true}, a.home)
					}
					payload := obj
					if AgyIsResultEvent(obj) {
						payload = AgyUnwrapResult(obj)
						lastResult = payload
					}
					if u, ok := payload["usage"].(map[string]any); ok {
						usage = u
					} else if u, ok := step["usage"].(map[string]any); ok {
						usage = u
					}
				}
			}
		}
		if rerr != nil {
			if !errors.Is(rerr, io.EOF) && ctx.Err() == nil {
				mp.Reap(5 * time.Second)
				waitDoneBounded(stderrDone, 2*time.Second)
				return model.TurnResult{}, rerr
			}
			break
		}
	}

	if !mp.WaitTimeout(60 * time.Second) {
		slog.Warn("agy stdout closed but process lingered; reaping", "pid", mp.PID)
		mp.Reap(5 * time.Second)
	}
	waitDoneBounded(stderrDone, 2*time.Second)

	fileList := sortedKeys(files)
	a.mu.Lock()
	wasCancelled := a.cancelled[session.SessionID]
	a.mu.Unlock()
	if wasCancelled || ctx.Err() != nil {
		transcript.AppendEvent(session.SessionID, "turn_end", map[string]any{"stop_reason": "cancelled"}, a.home)
		return model.TurnResult{
			Text:            strings.Join(textParts, ""),
			FilesChanged:    fileList,
			StopReason:      "cancelled",
			NativeSessionID: conversationID,
		}, nil
	}

	exitCode := mp.ExitCode()
	var exitWarnings []string
	if exitCode != nil && *exitCode != 0 {
		exitWarnings = append(exitWarnings, fmt.Sprintf("agy exited with code %d", *exitCode))
	}
	if lastResult != nil {
		errText := AgyResultErrorOf(lastResult)
		resText := AgyResultTextOf(lastResult)
		if resText == "" {
			resText = strings.Join(textParts, "")
		}
		cid := AgyConversationIDOf(lastResult)
		if cid == "" {
			cid = conversationID
		}
		if u, ok := lastResult["usage"].(map[string]any); ok {
			usage = u
		}
		if cid != "" {
			session.NativeSessionID = &cid
		}
		if errText != "" && lastResult["status"] != "SUCCESS" {
			if RecoveredAgyToolError(lastResult, resText, exitCode) {
				transcript.AppendEvent(session.SessionID, "warning", map[string]any{
					"error":      errText,
					"code":       exitCode,
					"treated_as": "recovered_tool_schema",
				}, a.home)
				transcript.AppendEvent(session.SessionID, "turn_end", map[string]any{"stop_reason": "end_turn"}, a.home)
				return model.TurnResult{
					Text:            resText,
					FilesChanged:    fileList,
					StopReason:      "end_turn",
					Usage:           scopedAgyUsage(usage, resumed),
					NativeSessionID: cid,
					Warnings:        append([]string{errText}, exitWarnings...),
				}, nil
			}
			transcript.AppendEvent(session.SessionID, "error", map[string]any{
				"error": diag.RedactDiagnostic(errText),
				"code":  exitCode,
			}, a.home)
			return model.TurnResult{
				Text:            resText,
				FilesChanged:    fileList,
				StopReason:      "error",
				Error:           errText,
				Usage:           scopedAgyUsage(usage, resumed),
				NativeSessionID: cid,
			}, nil
		}
		transcript.AppendEvent(session.SessionID, "turn_end", map[string]any{"stop_reason": "end_turn"}, a.home)
		return model.TurnResult{
			Text:            resText,
			FilesChanged:    fileList,
			StopReason:      "end_turn",
			Usage:           scopedAgyUsage(usage, resumed),
			NativeSessionID: cid,
			Warnings:        exitWarnings,
		}, nil
	}

	if exitCode != nil && *exitCode != 0 && len(textParts) == 0 {
		detail := strings.TrimSpace(stderrTail.String())
		errMsg := fmt.Sprintf("agy exit %d", *exitCode)
		if detail != "" {
			errMsg += ": " + detail
		}
		return model.TurnResult{Text: "", StopReason: "error", Error: errMsg}, nil
	}
	if conversationID != "" {
		session.NativeSessionID = &conversationID
	}
	transcript.AppendEvent(session.SessionID, "turn_end", map[string]any{"stop_reason": "end_turn"}, a.home)
	return model.TurnResult{
		Text:            strings.Join(textParts, ""),
		FilesChanged:    fileList,
		StopReason:      "end_turn",
		Usage:           scopedAgyUsage(usage, resumed),
		NativeSessionID: conversationID,
		Warnings:        exitWarnings,
	}, nil
}

func (a *AgyAdapter) Cancel(_ context.Context, session *model.Session) error {
	if session == nil {
		a.mu.Lock()
		var all []*proc.Managed
		for sid, mp := range a.procs {
			a.cancelled[sid] = true
			if mp != nil {
				all = append(all, mp)
			}
		}
		a.mu.Unlock()
		for _, mp := range all {
			mp.Reap(5 * time.Second)
		}
		return nil
	}
	a.mu.Lock()
	a.cancelled[session.SessionID] = true
	mp := a.procs[session.SessionID]
	a.mu.Unlock()
	if mp != nil {
		mp.Reap(5 * time.Second)
	}
	return nil
}

func (a *AgyAdapter) Shutdown(ctx context.Context, session *model.Session) error {
	return a.Cancel(ctx, session)
}

func sortedKeys(m map[string]struct{}) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}
