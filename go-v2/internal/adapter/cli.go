package adapter

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os/exec"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/Fei-Craft/Agent-Bridge/go-v2/internal/acp"
	"github.com/Fei-Craft/Agent-Bridge/go-v2/internal/config"
	"github.com/Fei-Craft/Agent-Bridge/go-v2/internal/diag"
	"github.com/Fei-Craft/Agent-Bridge/go-v2/internal/model"
	"github.com/Fei-Craft/Agent-Bridge/go-v2/internal/proc"
	"github.com/Fei-Craft/Agent-Bridge/go-v2/internal/transcript"
	"github.com/Fei-Craft/Agent-Bridge/go-v2/internal/workenv"
	"github.com/Fei-Craft/Agent-Bridge/go-v2/internal/workertoken"
)

var cliPlaceholderRe = regexp.MustCompile(`\{([A-Za-z_][A-Za-z0-9_]*)\}`)

var knownCliPlaceholders = map[string]bool{
	"prompt":  true,
	"session": true,
	"model":   true,
	"effort":  true,
	"cwd":     true,
}

// CliCommand resolves the executable command for protocol="cli".
func CliCommand(agent *config.AgentConfig) ([]string, error) {
	var resolved []string
	var err error
	if len(agent.Cli.Command) > 0 {
		resolved, err = proc.ResolveCommand(agent.Cli.Command, nil, nil, nil)
	} else {
		resolved, err = proc.ResolveCommand(agent.Command, agent.FallbackCommands, nil, nil)
	}
	if err != nil {
		return nil, err
	}
	return acp.UnwrapNpmCmdShim(resolved), nil
}

// BuildCliArgv expands configured CLI templates safely, preventing flag injection on {prompt} and {session}.
func BuildCliArgv(agent *config.AgentConfig, session *model.Session, task *model.Task) ([]string, error) {
	cfg := agent.Cli
	m := model.Deref(task.Model)
	if m == "" {
		m = model.Deref(session.Model)
	}
	e := model.Deref(task.Effort)
	if e == "" {
		e = model.Deref(session.Effort)
	}
	if m != "" {
		if err := model.ValidateSelectionStr(m, "model"); err != nil {
			return nil, err
		}
	}
	if e != "" {
		if err := model.ValidateSelectionStr(e, "effort"); err != nil {
			return nil, err
		}
	}
	nativeID := model.Deref(session.NativeSessionID)
	if nativeID != "" {
		if err := model.ValidateNativeSessionID(nativeID); err != nil {
			return nil, err
		}
	}
	cwd := task.Cwd
	if cwd == "" {
		cwd = session.Cwd
	}
	replacer := strings.NewReplacer(
		"{prompt}", task.Message,
		"{session}", nativeID,
		"{model}", m,
		"{effort}", e,
		"{cwd}", cwd,
	)
	cmd, err := CliCommand(agent)
	if err != nil {
		return nil, err
	}
	optionsEnded := false
	for _, a := range cmd {
		if a == "--" {
			optionsEnded = true
		}
	}
	expand := func(args []string) ([]string, error) {
		out := make([]string, 0, len(args))
		for _, arg := range args {
			if strings.Contains(arg, "{prompt}") && (cfg.PromptStdin || arg != "{prompt}" || !optionsEnded) {
				return nil, model.ValueErrorf("CLI prompt must use stdin without a {prompt} slot, or a positional {prompt} after --")
			}
			for _, match := range cliPlaceholderRe.FindAllStringSubmatch(arg, -1) {
				if !knownCliPlaceholders[match[1]] {
					return nil, model.ValueErrorf("unknown CLI template placeholder {%s}", match[1])
				}
			}
			if arg == "--" {
				optionsEnded = true
			}
			out = append(out, replacer.Replace(arg))
		}
		return out, nil
	}
	if extra, err := expand(cfg.ExtraArgs); err != nil {
		return nil, err
	} else {
		cmd = append(cmd, extra...)
	}
	if nativeID != "" {
		if len(cfg.ResumeArgs) == 0 {
			return nil, errors.New("CLI emitted a session id but cli.resume_args is not configured")
		}
		res, err := expand(cfg.ResumeArgs)
		if err != nil {
			return nil, err
		}
		cmd = append(cmd, res...)
	} else if session.Turns > 0 && len(cfg.ResumeArgs) > 0 {
		return nil, errors.New("CLI did not emit a native session id; cannot resume this conversation")
	}
	if m != "" {
		if len(cfg.ModelArgs) == 0 {
			return nil, errors.New("cli.model_args is required to select model")
		}
		ma, err := expand(cfg.ModelArgs)
		if err != nil {
			return nil, err
		}
		cmd = append(cmd, ma...)
	}
	if e != "" {
		if len(cfg.EffortArgs) == 0 {
			return nil, errors.New("cli.effort_args is required to select effort")
		}
		ea, err := expand(cfg.EffortArgs)
		if err != nil {
			return nil, err
		}
		cmd = append(cmd, ea...)
	}
	pa, err := expand(cfg.PromptArgs)
	if err != nil {
		return nil, err
	}
	return append(cmd, pa...), nil
}

// CliTurnState incrementally parses text/jsonl/claude/opencode/cursor stdout output.
type CliTurnState struct {
	Parser    string
	Chunks    []string
	HasFinal  bool
	Final     string
	SessionID string
	Model     string
	Usage     map[string]any
	Error     string
	Events    int
	partial   bool
}

func NewCliTurnState(parser, sessionID string) *CliTurnState {
	if parser == "" {
		parser = "text"
	}
	return &CliTurnState{
		Parser:    parser,
		SessionID: sessionID,
		Usage:     map[string]any{},
	}
}

func (s *CliTurnState) Text() string {
	if s.HasFinal {
		return s.Final
	}
	return strings.Join(s.Chunks, "")
}

func sumUsage(target, source map[string]any) {
	for k, v := range source {
		switch x := v.(type) {
		case float64:
			prev, _ := target[k].(float64)
			target[k] = prev + x
		case map[string]any:
			nested, ok := target[k].(map[string]any)
			if !ok {
				nested = map[string]any{}
				target[k] = nested
			}
			sumUsage(nested, x)
		}
	}
}

func (s *CliTurnState) Feed(raw string) string {
	if s.Parser == "text" {
		s.Chunks = append(s.Chunks, raw)
		return "message_chunk"
	}
	var obj map[string]any
	if err := json.Unmarshal([]byte(raw), &obj); err != nil || obj == nil {
		return "raw"
	}
	s.Events++
	ev, _ := obj["type"].(string)
	if sid, ok := obj["session_id"].(string); ok && sid != "" {
		s.SessionID = sid
	} else if sid, ok := obj["sessionID"].(string); ok && sid != "" {
		s.SessionID = sid
	}
	if m, ok := obj["model"].(string); ok && m != "" {
		s.Model = m
	}
	if u, ok := obj["usage"].(map[string]any); ok {
		for k, v := range u {
			s.Usage[k] = v
		}
	}
	isErr, _ := obj["is_error"].(bool)
	if ev == "error" || isErr {
		var errVal any
		for _, k := range []string{"error", "result", "message"} {
			v := obj[k]
			if v == nil {
				continue
			}
			if str, ok := v.(string); ok && strings.TrimSpace(str) == "" {
				continue
			}
			errVal = v
			break
		}
		if errVal == nil {
			s.Error = "CLI reported an error"
		} else if str, ok := errVal.(string); ok {
			s.Error = str
		} else {
			b, _ := json.Marshal(errVal)
			s.Error = string(b)
		}
		if strings.TrimSpace(s.Error) == "" {
			s.Error = "CLI reported an error"
		}
		return "error"
	}
	if s.Parser == "opencode" {
		part, _ := obj["part"].(map[string]any)
		if part != nil {
			if ev == "text" {
				if t, ok := part["text"].(string); ok {
					s.Chunks = append(s.Chunks, t)
					return "message_chunk"
				}
			}
			if ev == "step_finish" {
				if tokens, ok := part["tokens"].(map[string]any); ok {
					sumUsage(s.Usage, tokens)
					if cost, ok := part["cost"].(float64); ok {
						prev, _ := s.Usage["cost"].(float64)
						s.Usage["cost"] = prev + cost
					}
				}
			}
			if ev == "tool_use" {
				return "tool_call"
			}
		}
		return "raw"
	}
	if s.Parser == "claude" || s.Parser == "cursor" {
		if ev == "stream_event" {
			if inner, ok := obj["event"].(map[string]any); ok {
				if delta, ok := inner["delta"].(map[string]any); ok {
					if t, ok := delta["text"].(string); ok {
						s.Chunks = append(s.Chunks, t)
						s.partial = true
						return "message_chunk"
					}
				}
			}
		}
		if ev == "assistant" {
			if msg, ok := obj["message"].(map[string]any); ok {
				if m, ok := msg["model"].(string); ok && m != "" {
					s.Model = m
				}
				if u, ok := msg["usage"].(map[string]any); ok {
					for k, v := range u {
						s.Usage[k] = v
					}
				}
				if content, ok := msg["content"].([]any); ok {
					hasTool := false
					for _, item := range content {
						pm, ok := item.(map[string]any)
						if !ok {
							continue
						}
						if pm["type"] == "tool_use" {
							hasTool = true
						}
						if !s.partial && pm["type"] == "text" {
							if t, ok := pm["text"].(string); ok {
								s.Chunks = append(s.Chunks, t)
							}
						}
					}
					s.partial = false
					if hasTool {
						return "tool_call"
					}
					return "message_chunk"
				}
			}
		}
		if ev == "result" {
			if r, ok := obj["result"].(string); ok {
				s.HasFinal = true
				s.Final = r
				return "message_chunk"
			}
		}
		return "raw"
	}
	if t, ok := obj["text"].(string); ok && t != "" {
		s.Chunks = append(s.Chunks, t)
		return "message_chunk"
	}
	if d, ok := obj["delta"].(string); ok && d != "" {
		s.Chunks = append(s.Chunks, d)
		return "message_chunk"
	}
	if ev == "result" {
		if r, ok := obj["result"].(string); ok {
			s.HasFinal = true
			s.Final = r
			return "message_chunk"
		}
	}
	return "raw"
}

// CliAdapter executes one-shot CLI subprocesses (protocol = "cli").
type CliAdapter struct {
	agent        *config.AgentConfig
	home         string
	envConfig    config.EnvConfig
	workerTokens *workertoken.Store

	mu        sync.Mutex
	procs     map[string]*proc.Managed
	cancelled map[string]bool
}

func NewCliAdapter(agent *config.AgentConfig, home string, envCfg config.EnvConfig) *CliAdapter {
	return &CliAdapter{
		agent:     agent,
		home:      home,
		envConfig: envCfg,
		procs:     map[string]*proc.Managed{},
		cancelled: map[string]bool{},
	}
}

func (c *CliAdapter) Resident() bool  { return false }
func (c *CliAdapter) CanRevive() bool { return c.agent.Revivable }
func (c *CliAdapter) SetWorkerTokens(wt *workertoken.Store) {
	c.mu.Lock()
	c.workerTokens = wt
	c.mu.Unlock()
}

func (c *CliAdapter) EnsureSession(_ context.Context, _ *model.Session) error { return nil }

func (c *CliAdapter) RunTurn(ctx context.Context, session *model.Session, task *model.Task) (model.TurnResult, error) {
	// Clear stale cancel state BEFORE building/spawning so Cancel() arriving during spawn is never wiped.
	c.mu.Lock()
	delete(c.cancelled, session.SessionID)
	c.mu.Unlock()

	if ctx.Err() != nil {
		return model.TurnResult{StopReason: "cancelled", NativeSessionID: model.Deref(session.NativeSessionID)}, nil
	}
	argv, err := BuildCliArgv(c.agent, session, task)
	if err != nil {
		return model.TurnResult{}, err
	}
	cwd := task.Cwd
	if cwd == "" {
		cwd = session.Cwd
	}
	env := workenv.BuildWorkerEnv(workenv.BuildOptions{
		Context:       ctx,
		Config:        &c.envConfig,
		Overrides:     c.agent.Env,
		WorkerContext: true,
		Home:          c.home,
		LogFill:       true,
	})
	workenv.EnvSet(env, "PWD", cwd)
	env = workenv.EnforceEnvDeny(env, c.envConfig, workenv.ExplicitKeys(c.envConfig, c.agent.Env))

	transcript.AppendEvent(session.SessionID, "prompt_sent", map[string]any{"text": task.Message}, c.home)
	cmd := exec.Command(argv[0], argv[1:]...)
	cmd.Env = workenv.MapToSlice(env)
	cmd.Dir = cwd
	mp, stdin, stdout, stderr, err := proc.StartManagedPipes(cmd)
	if err != nil {
		return model.TurnResult{}, err
	}
	defer func() {
		_ = stdin.Close()
		_ = stdout.Close()
		_ = stderr.Close()
	}()
	c.mu.Lock()
	preCancelled := c.cancelled[session.SessionID]
	c.procs[session.SessionID] = mp
	wt := c.workerTokens
	c.mu.Unlock()
	if wt != nil {
		if tok, _ := workenv.EnvGet(env, "AGENT_BRIDGE_HUB_TOKEN"); strings.HasPrefix(tok, "abw_") {
			wt.BindProcess(session.SessionID, mp)
		}
	}
	proc.RecordPID(c.home, session.SessionID, mp.PID, proc.ProcessCreateTime(mp.PID), proc.ProcessImageName(mp.PID))
	defer func() {
		c.mu.Lock()
		delete(c.procs, session.SessionID)
		delete(c.cancelled, session.SessionID)
		c.mu.Unlock()
		proc.DropPID(c.home, session.SessionID)
	}()
	if preCancelled || ctx.Err() != nil {
		mp.ForceKill()
		transcript.AppendEvent(session.SessionID, "turn_end", map[string]any{"stop_reason": "cancelled"}, c.home)
		return model.TurnResult{StopReason: "cancelled", NativeSessionID: model.Deref(session.NativeSessionID)}, nil
	}

	stopWatch := context.AfterFunc(ctx, func() {
		c.mu.Lock()
		c.cancelled[session.SessionID] = true
		c.mu.Unlock()
		mp.ForceKill()
	})
	defer stopWatch()

	stderrTail := proc.NewTailBuffer(proc.DefaultStderrTail)
	stderrDone := make(chan struct{})
	go func() {
		defer close(stderrDone)
		proc.DrainToTail(stderr, stderrTail, func(chunk string) {
			transcript.AppendEvent(session.SessionID, "raw", map[string]any{"stderr": diag.RedactDiagnostic(chunk)}, c.home)
		})
	}()

	go func() {
		if c.agent.Cli.PromptStdin && task.Message != "" {
			_, _ = io.WriteString(stdin, task.Message)
		}
		_ = stdin.Close()
	}()

	state := NewCliTurnState(c.agent.Cli.Parser, model.Deref(session.NativeSessionID))
	if state.Parser == "text" {
		buf := make([]byte, 4096)
		var carry []byte
		for {
			n, rerr := stdout.Read(buf)
			if n > 0 {
				var combined []byte
				if len(carry) > 0 {
					combined = append(carry, buf[:n]...)
				} else {
					combined = buf[:n]
				}
				complete, rem := proc.SplitIncompleteUTF8(combined)
				if len(rem) > 0 {
					carry = append([]byte(nil), rem...)
				} else {
					carry = nil
				}
				if len(complete) > 0 {
					raw := string(bytes.ToValidUTF8(complete, []byte("\uFFFD")))
					ev := state.Feed(raw)
					transcript.AppendEvent(session.SessionID, ev, map[string]any{"text": diag.RedactDiagnostic(raw)}, c.home)
				}
			}
			if rerr != nil {
				if len(carry) > 0 {
					raw := string(bytes.ToValidUTF8(carry, []byte("\uFFFD")))
					ev := state.Feed(raw)
					transcript.AppendEvent(session.SessionID, ev, map[string]any{"text": diag.RedactDiagnostic(raw)}, c.home)
					carry = nil
				}
				break
			}
		}
	} else {
		br := bufio.NewReaderSize(stdout, 64*1024)
		for {
			line, rerr := proc.ReadLineUnlimited(br)
			if len(line) > 0 {
				raw := string(bytes.ToValidUTF8(line, []byte("\uFFFD")))
				ev := state.Feed(raw)
				// Redact BEFORE rune-truncation so partial secrets cannot survive truncation.
				snippet := diag.RedactDiagnostic(raw)
				if r := []rune(snippet); len(r) > 4000 {
					snippet = string(r[:4000])
				}
				transcript.AppendEvent(session.SessionID, ev, map[string]any{"text": snippet}, c.home)
			}
			if rerr != nil {
				break
			}
		}
	}

	var errMsg string
	if !mp.WaitTimeout(10 * time.Second) {
		mp.Reap(5 * time.Second)
		errMsg = "CLI closed stdout but did not exit"
	}
	waitDoneBounded(stderrDone, 2*time.Second)
	stderrStr := diag.RedactDiagnostic(stderrTail.String())

	reason := "end_turn"
	var failure *model.TaskFailure
	c.mu.Lock()
	wasCancelled := c.cancelled[session.SessionID]
	c.mu.Unlock()
	if wasCancelled || ctx.Err() != nil {
		reason = "cancelled"
	} else {
		if errMsg == "" {
			errMsg = state.Error
		}
		code := mp.ExitCode()
		if errMsg == "" && code != nil && *code != 0 {
			errMsg = fmt.Sprintf("CLI exited with code %d: %s", *code, stderrStr)
		}
		if errMsg == "" && state.Parser != "text" && state.Events == 0 {
			errMsg = "CLI produced no JSON object events; check cli.parser and output flags"
		}
		if errMsg != "" {
			reason = "error"
			errMsg = diag.RedactDiagnostic(errMsg)
			var sum *string
			if stderrStr != "" {
				sum = &stderrStr
			}
			failure = &model.TaskFailure{
				Operation:             "run_turn",
				Kind:                  "cli_error",
				PromptMayHaveBeenSent: true,
				ExitCode:              code,
				StderrSummary:         sum,
			}
		}
	}
	if state.SessionID != "" {
		sid := state.SessionID
		session.NativeSessionID = &sid
	}
	obsModel := state.Model
	if obsModel == "" {
		obsModel = model.Deref(task.Model)
	}
	if obsModel == "" {
		obsModel = model.Deref(session.Model)
	}
	obsEffort := model.Deref(task.Effort)
	if obsEffort == "" {
		obsEffort = model.Deref(session.Effort)
	}
	transcript.AppendEvent(session.SessionID, "turn_end", map[string]any{"stop_reason": reason}, c.home)
	return model.TurnResult{
		Text:            state.Text(),
		NativeSessionID: state.SessionID,
		Usage:           state.Usage,
		StopReason:      reason,
		Error:           errMsg,
		ObservedModel:   obsModel,
		ObservedEffort:  obsEffort,
		Failure:         failure,
	}, nil
}

func (c *CliAdapter) Cancel(_ context.Context, session *model.Session) error {
	if session == nil {
		c.mu.Lock()
		var all []*proc.Managed
		for sid, mp := range c.procs {
			c.cancelled[sid] = true
			if mp != nil {
				all = append(all, mp)
			}
		}
		c.mu.Unlock()
		for _, mp := range all {
			mp.ForceKill()
		}
		return nil
	}
	c.mu.Lock()
	c.cancelled[session.SessionID] = true
	mp := c.procs[session.SessionID]
	c.mu.Unlock()
	if mp != nil {
		mp.ForceKill()
	}
	return nil
}

func (c *CliAdapter) Shutdown(ctx context.Context, session *model.Session) error {
	return c.Cancel(ctx, session)
}
