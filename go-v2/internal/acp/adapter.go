package acp

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"os"
	"os/exec"
	"regexp"
	"sort"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/Fei-Craft/Agent-Bridge/go-v2/internal/config"
	"github.com/Fei-Craft/Agent-Bridge/go-v2/internal/diag"
	"github.com/Fei-Craft/Agent-Bridge/go-v2/internal/model"
	"github.com/Fei-Craft/Agent-Bridge/go-v2/internal/proc"
	"github.com/Fei-Craft/Agent-Bridge/go-v2/internal/secrets"
	"github.com/Fei-Craft/Agent-Bridge/go-v2/internal/transcript"
	"github.com/Fei-Craft/Agent-Bridge/go-v2/internal/version"
	"github.com/Fei-Craft/Agent-Bridge/go-v2/internal/workenv"
	"github.com/Fei-Craft/Agent-Bridge/go-v2/internal/workertoken"
	"github.com/Fei-Craft/Agent-Bridge/go-v2/internal/workspace"
)

const (
	RPCTimeout             = 60 * time.Second
	CursorModelListTimeout = 30 * time.Second
	PromptCancelGrace      = 10 * time.Second
	ExitObserveTimeout     = 1 * time.Second
	toolIOLimit            = 500
)

var (
	grokSetModelMethods = []string{"session/setModel", "session/set_model"}
	mutatingToolKinds   = map[string]bool{
		"edit": true, "delete": true, "move": true, "write": true, "create": true,
	}
	stderrHintRe = regexp.MustCompile(`(?i)\b(?:authentication required|not logged in|unauthorized|permission denied|unsupported model|invalid model|model not found|connection (?:closed|refused|reset)|timed out|timeout|quota exceeded|rate limit exceeded)\b`)
)

// Error wraps a structured ACP failure carrying TaskFailure without leaking secrets.
type Error struct {
	Message     string
	Failure     model.TaskFailure
	Unavailable bool
	Timeout     bool
	Cause       error
}

func (e *Error) Error() string { return e.Message }
func (e *Error) Unwrap() error { return e.Cause }

func isConnClosed(err error) bool {
	if err == nil {
		return false
	}
	return errors.Is(err, io.EOF) ||
		errors.Is(err, io.ErrClosedPipe) ||
		errors.Is(err, os.ErrClosed) ||
		errors.Is(err, net.ErrClosed) ||
		errors.Is(err, syscall.EPIPE) ||
		errors.Is(err, syscall.ECONNRESET)
}

func isTruthyMetaValue(v any) bool {
	switch x := v.(type) {
	case bool:
		return x
	case string:
		s := strings.TrimSpace(x)
		return strings.EqualFold(s, "true") || s == "1"
	case int:
		return x == 1
	case int64:
		return x == 1
	case float64:
		return x == 1
	default:
		return false
	}
}

func stderrSummary(text string) *string {
	matches := stderrHintRe.FindAllString(text, -1)
	if len(matches) == 0 {
		return nil
	}
	seen := map[string]bool{}
	var uniq []string
	for _, m := range matches {
		l := strings.ToLower(m)
		if !seen[l] {
			seen[l] = true
			uniq = append(uniq, l)
		}
	}
	joined := secrets.RedactString(strings.Join(uniq, "; "))
	if r := []rune(joined); len(r) > 2048 {
		joined = string(r[:2048])
	}
	return &joined
}

func toolIOSummary(v any) string {
	if v == nil {
		return ""
	}
	var text string
	if s, ok := v.(string); ok {
		text = s
	} else {
		var buf bytes.Buffer
		enc := json.NewEncoder(&buf)
		enc.SetEscapeHTML(false)
		_ = enc.Encode(v)
		text = strings.TrimSpace(buf.String())
	}
	// Redact BEFORE rune-truncating so partial tokens cannot survive truncation.
	text = secrets.RedactString(text)
	r := []rune(text)
	if len(r) > toolIOLimit {
		return string(r[:toolIOLimit]) + "…"
	}
	return text
}

func hasDiffContent(dumped map[string]any) bool {
	content, ok := dumped["content"].([]any)
	if !ok {
		return false
	}
	for _, item := range content {
		if m, ok := item.(map[string]any); ok && m["type"] == "diff" {
			return true
		}
	}
	return false
}

// v2TurnOutcome carries completion details delivered by an ACP v2 idle state_update.
type v2TurnOutcome struct {
	stopReason string
	rpcErr     *RPCError
	usage      map[string]any
}

type msgSegment struct {
	id  string // empty for legacy chunks without messageId
	buf strings.Builder
}

// clientState tracks per-turn streaming state and v2 foreground turn synchronization.
type clientState struct {
	mu               sync.Mutex
	sessionID        string
	nativeSessionID  string
	home             string
	permissionPolicy string

	// Ordered agent message segments (preserves exact wire order across mixed legacy
	// chunks and ACP v2 messageId upserts).
	segments []*msgSegment
	msgByID  map[string]*msgSegment

	files     map[string]struct{}
	usage     map[string]any
	toolKinds map[string]string

	// Callback when a v2 config_option_update notification arrives.
	onConfigOptions func([]map[string]any)

	// ACP v2 turn completion tracker.
	v2Armed           bool
	v2SawActive       bool
	v2SawTurnActivity bool
	v2PromptAcked     bool
	v2Done            bool
	v2Outcome         v2TurnOutcome
	v2DoneCh          chan v2TurnOutcome
	v2PromptMsgID     string
	v2SawUserEcho     bool
}

func newClientState(sessionID, home, policy string, onCfg func([]map[string]any)) *clientState {
	return &clientState{
		sessionID:        sessionID,
		home:             home,
		permissionPolicy: policy,
		msgByID:          map[string]*msgSegment{},
		files:            map[string]struct{}{},
		usage:            map[string]any{},
		toolKinds:        map[string]string{},
		onConfigOptions:  onCfg,
	}
}

func (c *clientState) setNativeSessionID(nativeID string) {
	c.mu.Lock()
	c.nativeSessionID = nativeID
	c.mu.Unlock()
}

func (c *clientState) resetTurn(armV2 bool) <-chan v2TurnOutcome {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.segments = nil
	c.msgByID = map[string]*msgSegment{}
	c.files = map[string]struct{}{}
	c.usage = map[string]any{}
	c.toolKinds = map[string]string{}
	c.v2Armed = armV2
	c.v2SawActive = false
	c.v2SawTurnActivity = false
	c.v2PromptAcked = false
	c.v2Done = false
	c.v2Outcome = v2TurnOutcome{}
	c.v2PromptMsgID = ""
	c.v2SawUserEcho = false
	if armV2 {
		c.v2DoneCh = make(chan v2TurnOutcome, 1)
		return c.v2DoneCh
	}
	c.v2DoneCh = nil
	return nil
}

func (c *clientState) setV2MessageID(msgID string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.v2PromptMsgID = msgID
	c.v2PromptAcked = true
}

func (c *clientState) disarmV2() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.v2Armed = false
}

func (c *clientState) appendAgentText(messageID, text string, replace bool) {
	if messageID == "" {
		if replace {
			// Clear only legacy anonymous segments or start a fresh anonymous segment.
			seg := &msgSegment{}
			seg.buf.WriteString(text)
			if len(c.segments) > 0 && c.segments[len(c.segments)-1].id == "" {
				c.segments[len(c.segments)-1] = seg
			} else {
				c.segments = append(c.segments, seg)
			}
			return
		}
		if len(c.segments) == 0 || c.segments[len(c.segments)-1].id != "" {
			c.segments = append(c.segments, &msgSegment{})
		}
		c.segments[len(c.segments)-1].buf.WriteString(text)
		return
	}
	seg, ok := c.msgByID[messageID]
	if !ok {
		seg = &msgSegment{id: messageID}
		c.msgByID[messageID] = seg
		c.segments = append(c.segments, seg)
	}
	if replace {
		seg.buf.Reset()
	}
	seg.buf.WriteString(text)
}

func (c *clientState) snapshotResult() (text string, files []string, usage map[string]any) {
	c.mu.Lock()
	defer c.mu.Unlock()
	var b strings.Builder
	for _, seg := range c.segments {
		b.WriteString(seg.buf.String())
	}
	files = make([]string, 0, len(c.files))
	for f := range c.files {
		files = append(files, f)
	}
	sort.Strings(files)
	usage = make(map[string]any, len(c.usage))
	for k, v := range c.usage {
		usage[k] = v
	}
	return b.String(), files, usage
}

func (c *clientState) handleNotification(method string, params json.RawMessage) {
	if method != "session/update" {
		return
	}
	var envelope struct {
		SessionID string         `json:"sessionId"`
		Update    map[string]any `json:"update"`
	}
	if err := json.Unmarshal(params, &envelope); err != nil || envelope.Update == nil {
		return
	}
	u := envelope.Update
	kindTag, _ := u["sessionUpdate"].(string)
	if kindTag == "" {
		kindTag, _ = u["type"].(string)
	}

	var eventType = "raw"
	var text string
	var updateType = kindTag
	var msgID string

	c.mu.Lock()
	// Ignore notifications belonging to a different native session.
	if c.nativeSessionID != "" && envelope.SessionID != "" && envelope.SessionID != c.nativeSessionID {
		c.mu.Unlock()
		return
	}
	switch kindTag {
	case "agent_message_chunk":
		eventType = "message_chunk"
		updateType = "AgentMessageChunk"
		text = TextOf(u["content"])
		msgID, _ = u["messageId"].(string)
		if c.v2Armed {
			c.v2SawTurnActivity = true
		}
		if text != "" {
			c.appendAgentText(msgID, text, false)
		}
	case "agent_message":
		// ACP v2 whole-message upsert (omitted content = unchanged; null/[] = clear; array = replace).
		eventType = "message_chunk"
		updateType = "AgentMessage"
		msgID, _ = u["messageId"].(string)
		if c.v2Armed {
			c.v2SawTurnActivity = true
		}
		if rawContent, hasContent := u["content"]; hasContent {
			if rawContent == nil {
				c.appendAgentText(msgID, "", true)
			} else {
				text = TextOf(rawContent)
				c.appendAgentText(msgID, text, true)
			}
		}
	case "agent_thought_chunk":
		eventType = "thought_chunk"
		updateType = "AgentThoughtChunk"
		text = TextOf(u["content"])
		if c.v2Armed {
			c.v2SawTurnActivity = true
		}
	case "agent_thought":
		eventType = "thought_chunk"
		updateType = "AgentThought"
		if c.v2Armed {
			c.v2SawTurnActivity = true
		}
		if rawContent, hasContent := u["content"]; hasContent && rawContent != nil {
			text = TextOf(rawContent)
		}
	case "user_message_chunk", "user_message":
		eventType = "raw"
		updateType = "UserMessageChunk"
		if id, _ := u["messageId"].(string); id != "" && id == c.v2PromptMsgID {
			c.v2SawUserEcho = true
			c.v2SawTurnActivity = true
		}
	case "tool_call":
		eventType = "tool_call"
		updateType = "ToolCallStart"
		if c.v2Armed {
			c.v2SawTurnActivity = true
		}
		c.collectToolPathsLocked(u, true)
	case "tool_call_update":
		callID, _ := u["toolCallId"].(string)
		_, existed := c.toolKinds[callID]
		if !existed {
			// In ACP v2, first tool_call_update creates the tool call.
			eventType = "tool_call"
			updateType = "ToolCallStart"
		} else {
			eventType = "tool_call_update"
			updateType = "ToolCallUpdate"
		}
		if c.v2Armed {
			c.v2SawTurnActivity = true
		}
		c.collectToolPathsLocked(u, !existed)
	case "tool_call_content_chunk":
		eventType = "tool_call_update"
		updateType = "ToolCallContentChunk"
		if c.v2Armed {
			c.v2SawTurnActivity = true
		}
		callID, _ := u["toolCallId"].(string)
		kind := c.toolKinds[callID]
		item, _ := u["content"].(map[string]any)
		isDiff := item != nil && item["type"] == "diff"
		if mutatingToolKinds[kind] || isDiff {
			workspace.CollectUpdatePaths(u, c.files)
		}
	case "plan", "plan_update":
		eventType = "plan"
		updateType = "AgentPlanUpdate"
		if c.v2Armed {
			c.v2SawTurnActivity = true
		}
	case "usage_update":
		eventType = "raw"
		updateType = "UsageUpdate"
		c.usage = make(map[string]any, len(u))
		for k, v := range u {
			c.usage[k] = v
		}
	case "config_option_update":
		eventType = "raw"
		updateType = "ConfigOptionUpdate"
		if opts, ok := ExtractConfigOptions(u); ok && c.onConfigOptions != nil {
			cb := c.onConfigOptions
			c.mu.Unlock()
			cb(opts)
			c.mu.Lock()
		}
	case "state_update":
		eventType = "raw"
		updateType = "StateUpdate"
		state, _ := u["state"].(string)
		if c.v2Armed && !c.v2Done {
			switch state {
			case "running", "requires_action":
				c.v2SawActive = true
				c.v2SawTurnActivity = true
			case "idle":
				stopReason, _ := u["stopReason"].(string)
				// Guard against stale idle notifications from a prior cancelled turn:
				// only complete after seeing active state, current-turn activity/user echo,
				// or an explicit stopReason after session/prompt was acknowledged.
				if c.v2SawActive || c.v2SawUserEcho || c.v2SawTurnActivity || (c.v2PromptAcked && stopReason != "") {
					if stopReason == "" {
						stopReason = "end_turn"
					}
					var rpcErr *RPCError
					if errMap, ok := u["error"].(map[string]any); ok {
						rawErr, _ := json.Marshal(errMap)
						var parsed RPCError
						if json.Unmarshal(rawErr, &parsed) == nil {
							rpcErr = &parsed
						}
					} else if errStr, ok := u["error"].(string); ok && errStr != "" {
						rpcErr = &RPCError{Code: -32603, Message: errStr}
					}
					var endUsage map[string]any
					if um, ok := u["usage"].(map[string]any); ok {
						endUsage = um
					}
					out := v2TurnOutcome{
						stopReason: stopReason,
						rpcErr:     rpcErr,
						usage:      endUsage,
					}
					c.v2Done = true
					c.v2Outcome = out
					if c.v2DoneCh != nil {
						select {
						case c.v2DoneCh <- out:
						default:
						}
					}
				}
			}
		}
	}
	c.mu.Unlock()

	data := map[string]any{"update_type": updateType}
	if text != "" {
		data["text"] = text
	}
	if msgID != "" {
		data["message_id"] = msgID
	}
	if title, ok := u["title"].(string); ok && title != "" {
		data["title"] = title
	}
	if p, ok := u["path"].(string); ok && p != "" {
		data["path"] = p
	}
	if eventType == "tool_call" || eventType == "tool_call_update" {
		for _, pair := range [][2]string{{"toolCallId", "tool_call_id"}, {"kind", "kind"}, {"status", "status"}} {
			if v, ok := u[pair[0]]; ok && v != nil {
				data[pair[1]] = v
			}
		}
		if locs, ok := u["locations"].([]any); ok {
			var paths []string
			for _, l := range locs {
				if lm, ok := l.(map[string]any); ok {
					if lp, ok := lm["path"].(string); ok && lp != "" {
						paths = append(paths, lp)
						if len(paths) >= 20 {
							break
						}
					}
				}
			}
			if len(paths) > 0 {
				data["locations"] = paths
			}
		}
		if eventType == "tool_call" {
			if s := toolIOSummary(u["rawInput"]); s != "" {
				data["input"] = s
			}
		}
		if u["status"] == "failed" {
			if s := toolIOSummary(u["rawOutput"]); s != "" {
				data["output"] = s
			}
		}
	}
	transcript.AppendEvent(c.sessionID, eventType, data, c.home)
}

func (c *clientState) collectToolPathsLocked(u map[string]any, isCreate bool) {
	callID, _ := u["toolCallId"].(string)
	kind := strings.ToLower(fmt.Sprint(u["kind"]))
	if u["kind"] == nil {
		kind = ""
	}
	if callID != "" && (isCreate || kind != "") {
		if kind != "" || isCreate {
			c.toolKinds[callID] = kind
		}
	}
	if kind == "" && callID != "" {
		kind = c.toolKinds[callID]
	}
	if mutatingToolKinds[kind] || hasDiffContent(u) {
		workspace.CollectUpdatePaths(u, c.files)
	}
}

func (c *clientState) handleRequest(_ context.Context, method string, params json.RawMessage) (any, *RPCError) {
	switch method {
	case "session/request_permission":
		var req struct {
			SessionID string             `json:"sessionId"`
			Title     string             `json:"title"`
			ToolCall  any                `json:"toolCall"`
			Subject   map[string]any     `json:"subject"`
			Options   []PermissionOption `json:"options"`
		}
		_ = json.Unmarshal(params, &req)
		tc := req.ToolCall
		if tc == nil && req.Subject != nil {
			tc = req.Subject
		}
		opt := PickPermissionOption(req.Options, c.permissionPolicy)
		if opt == nil {
			transcript.AppendEvent(c.sessionID, "permission", map[string]any{
				"decision":  "cancelled",
				"tool_call": tc,
			}, c.home)
			return map[string]any{
				"outcome": map[string]any{"outcome": "cancelled"},
			}, nil
		}
		transcript.AppendEvent(c.sessionID, "permission", map[string]any{
			"decision":  "selected",
			"option_id": opt.OptionID,
			"tool_call": tc,
		}, c.home)
		return map[string]any{
			"outcome": map[string]any{
				"outcome":  "selected",
				"optionId": opt.OptionID,
			},
		}, nil
	case "elicitation/create":
		return map[string]any{"action": "decline"}, nil
	case "elicitation/complete", "terminal/release", "terminal/kill":
		return map[string]any{}, nil
	case "fs/read_text_file", "fs/write_text_file":
		return nil, &RPCError{Code: -32601, Message: "filesystem client methods are disabled"}
	case "terminal/create", "terminal/output", "terminal/wait_for_exit":
		return nil, &RPCError{Code: -32601, Message: "terminal client methods are disabled"}
	default:
		if strings.HasPrefix(method, "_") {
			return map[string]any{}, nil
		}
		return nil, &RPCError{Code: -32601, Message: "method not found: " + method}
	}
}

type liveConn struct {
	mu              sync.Mutex
	proc            *proc.Managed
	transport       *Transport
	client          *clientState
	stderrTail      *proc.TailBuffer
	stderrDone      chan struct{}
	protocolVersion int
	nativeSessionID string
	cancelTurn      context.CancelFunc
	turnDone        chan struct{}

	appliedModel    string
	appliedEffort   string
	appliedMode     string
	configOptions   []map[string]any
	dshDefaultModel string
	pendingWarnings []string
}

func (l *liveConn) setProtocolVersion(ver int) {
	l.mu.Lock()
	l.protocolVersion = ver
	l.mu.Unlock()
}

func (l *liveConn) getProtocolVersion() int {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.protocolVersion
}

func (l *liveConn) setNativeID(id string) {
	l.mu.Lock()
	l.nativeSessionID = id
	l.mu.Unlock()
}

func (l *liveConn) getNativeID() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.nativeSessionID
}

func (l *liveConn) setConfigOptions(opts []map[string]any) {
	l.mu.Lock()
	l.configOptions = opts
	l.mu.Unlock()
}

func (l *liveConn) getConfigOptions() []map[string]any {
	l.mu.Lock()
	defer l.mu.Unlock()
	cp := make([]map[string]any, len(l.configOptions))
	copy(cp, l.configOptions)
	return cp
}

// Adapter drives ACP v1 and ACP v2 worker subprocesses over stdio NDJSON.
type Adapter struct {
	agent        *config.AgentConfig
	home         string
	envConfig    config.EnvConfig
	profile      VendorProfile
	workerTokens *workertoken.Store
	rpcTimeout   time.Duration

	mu                sync.Mutex
	live              map[string]*liveConn
	cursorModelsCache map[string]string
	onStateSync       func(session *model.Session, task *model.Task)
}

func NewAdapter(agent *config.AgentConfig, home string, envCfg config.EnvConfig) *Adapter {
	return &Adapter{
		agent:      agent,
		home:       home,
		envConfig:  envCfg,
		profile:    ProfileFor(agent.Name),
		rpcTimeout: RPCTimeout,
		live:       map[string]*liveConn{},
	}
}

func (a *Adapter) SetOnStateSync(fn func(session *model.Session, task *model.Task)) {
	a.mu.Lock()
	a.onStateSync = fn
	a.mu.Unlock()
}

func (a *Adapter) emitStateSync(session *model.Session) {
	if session == nil {
		return
	}
	a.mu.Lock()
	fn := a.onStateSync
	a.mu.Unlock()
	if fn != nil {
		fn(session.Clone(), nil)
	}
}

func (a *Adapter) SetWorkerTokens(wt *workertoken.Store) {
	a.mu.Lock()
	a.workerTokens = wt
	a.mu.Unlock()
}

func (a *Adapter) SetRPCTimeout(d time.Duration) {
	a.mu.Lock()
	a.rpcTimeout = d
	a.mu.Unlock()
}

func (a *Adapter) getRPCTimeout() time.Duration {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.rpcTimeout > 0 {
		return a.rpcTimeout
	}
	return RPCTimeout
}

func (a *Adapter) Resident() bool  { return true }
func (a *Adapter) CanRevive() bool { return a.agent.Revivable }
func (a *Adapter) IsACP() bool     { return true }

// NegotiatedVersion returns the negotiated ACP protocol version (1 or 2) for sessionID, or 0 if not spawned.
func (a *Adapter) NegotiatedVersion(sessionID string) int {
	a.mu.Lock()
	l := a.live[sessionID]
	a.mu.Unlock()
	if l == nil {
		return 0
	}
	return l.getProtocolVersion()
}

// TransportFor exposes the underlying Transport for tests/raw extension escape-hatch callers.
func (a *Adapter) TransportFor(sessionID string) *Transport {
	a.mu.Lock()
	l := a.live[sessionID]
	a.mu.Unlock()
	if l == nil {
		return nil
	}
	return l.transport
}

func (a *Adapter) enforceSpawnEnv(env map[string]string) map[string]string {
	return workenv.EnforceEnvDeny(env, a.envConfig, workenv.ExplicitKeys(a.envConfig, a.agent.Env))
}

func (a *Adapter) buildEnv(ctx context.Context) map[string]string {
	env := workenv.BuildWorkerEnv(workenv.BuildOptions{
		Context:       ctx,
		Config:        &a.envConfig,
		Overrides:     a.agent.Env,
		WorkerContext: true,
		Home:          a.home,
		LogFill:       true,
	})
	switch a.agent.Name {
	case "claude":
		if !workenv.DeniedByPolicy("ANTHROPIC_AUTH_TOKEN", a.envConfig, workenv.ExplicitKeys(a.envConfig, a.agent.Env)) {
			env = ApplyClaudeGatewayEnv(env)
		}
	case "devin":
		env = ApplyDevinEnv(env)
	}
	return a.enforceSpawnEnv(env)
}

func (a *Adapter) failure(err error, operation string, session *model.Session, mp *proc.Managed, stderrOverride *string, promptMayHaveBeenSent bool, kindOverride string) *Error {
	var existing *Error
	if errors.As(err, &existing) {
		return existing
	}
	var l *liveConn
	if session != nil {
		a.mu.Lock()
		l = a.live[session.SessionID]
		a.mu.Unlock()
	}
	if mp == nil && l != nil {
		mp = l.proc
	}
	var exitCode *int
	if mp != nil {
		exitCode = mp.ExitCode()
	}
	var rpcErr *RPCError
	isRPC := errors.As(err, &rpcErr)
	kind := kindOverride
	if kind == "" {
		switch {
		case errors.Is(err, context.DeadlineExceeded):
			kind = "timeout"
		case isRPC && rpcErr.Code == -32000:
			kind = "auth_required"
		case isRPC:
			kind = "protocol_error"
		case exitCode != nil:
			kind = "worker_exit"
		case isConnClosed(err):
			kind = "connection_closed"
		default:
			kind = "unknown"
		}
	}
	stderrText := ""
	if stderrOverride != nil {
		stderrText = *stderrOverride
	} else if l != nil && l.stderrTail != nil {
		stderrText = l.stderrTail.String()
	}
	f := model.TaskFailure{
		Operation:             operation,
		Kind:                  kind,
		PromptMayHaveBeenSent: promptMayHaveBeenSent,
		ExitCode:              exitCode,
		StderrSummary:         stderrSummary(stderrText),
	}
	msg := err.Error()
	if msg == "" {
		msg = kind
	}
	return &Error{
		Message:     diag.RedactDiagnostic(msg),
		Failure:     f,
		Timeout:     kind == "timeout",
		Unavailable: kind == "timeout" || kind == "auth_required" || kind == "connection_closed" || kind == "worker_exit",
		Cause:       err,
	}
}

func (a *Adapter) rpc(ctx context.Context, l *liveConn, session *model.Session, method, what string, params, out any) error {
	timeout := a.getRPCTimeout()
	rctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	err := l.transport.Call(rctx, method, params, out)
	if err == nil {
		return nil
	}
	if errors.Is(err, context.DeadlineExceeded) && ctx.Err() == nil {
		err = fmt.Errorf("%s %s timed out after %ds: %w", a.agent.Name, what, int(timeout.Seconds()), context.DeadlineExceeded)
	}
	if isConnClosed(err) {
		if l.proc != nil && !l.proc.Exited() {
			l.proc.WaitTimeout(ExitObserveTimeout)
		}
	}
	acpErr := a.failure(err, what, session, l.proc, nil, false, "")
	if acpErr.Timeout || what == "initialize" || what == "session/new" ||
		((what == "session/load" || what == "session/resume") && acpErr.Unavailable) {
		slog.Error("ACP RPC failed", "agent", a.agent.Name, "op", what, "error", acpErr.Message)
		_ = a.Shutdown(context.Background(), session)
	}
	return acpErr
}

func (a *Adapter) cursorModels(ctx context.Context, cmd []string, env map[string]string, cwd string) (map[string]string, error) {
	a.mu.Lock()
	if a.cursorModelsCache != nil {
		cp := a.cursorModelsCache
		a.mu.Unlock()
		return cp, nil
	}
	a.mu.Unlock()

	modelCmd, err := CursorListModelsCommand(cmd)
	if err != nil {
		return nil, a.failure(err, "model_discovery", nil, nil, nil, false, "")
	}
	cctx, cancel := context.WithTimeout(ctx, CursorModelListTimeout)
	defer cancel()
	c := exec.CommandContext(cctx, modelCmd[0], modelCmd[1:]...)
	c.Env = workenv.MapToSlice(a.enforceSpawnEnv(env))
	if cwd != "" {
		c.Dir = cwd
	}
	var stdout, stderr bytes.Buffer
	c.Stdout = &stdout
	c.Stderr = &stderr
	runErr := c.Run()
	if runErr != nil {
		st := stderr.String()
		if errors.Is(cctx.Err(), context.DeadlineExceeded) {
			return nil, a.failure(fmt.Errorf("cursor model discovery timed out; run 'cursor-agent --list-models' to check the current account: %w", context.DeadlineExceeded), "model_discovery", nil, nil, &st, false, "timeout")
		}
		return nil, a.failure(errors.New("cursor model discovery failed"), "model_discovery", nil, nil, &st, false, "worker_exit")
	}
	models := ParseCursorModels(stdout.String())
	if len(models) == 0 {
		st := stderr.String()
		return nil, a.failure(errors.New("cursor model discovery returned no model IDs; run 'cursor-agent --list-models' to check the current account"), "model_discovery", nil, nil, &st, false, "unknown")
	}
	a.mu.Lock()
	a.cursorModelsCache = models
	a.mu.Unlock()
	return models, nil
}

func (a *Adapter) resolveLaunchCommand(env map[string]string) ([]string, error) {
	switch a.agent.Name {
	case "dsh":
		return ResolveDshCommandWithEnv(a.agent.Command, a.agent.FallbackCommands, env)
	case "codex":
		return ResolveCodexACPCommand(a.agent.Command, a.agent.FallbackCommands, env)
	default:
		resolved, err := proc.ResolveCommand(a.agent.Command, a.agent.FallbackCommands, nil, nil)
		if err != nil {
			return nil, err
		}
		return UnwrapNpmCmdShim(resolved), nil
	}
}

func (a *Adapter) spawnProcess(ctx context.Context, session *model.Session, cmd []string, env map[string]string, dshDefault string) (*liveConn, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	a.mu.Lock()
	wt := a.workerTokens
	a.mu.Unlock()

	spawnEnv := a.enforceSpawnEnv(env)
	hubCtx := workenv.HubWorkerContext(ctx)
	hubOff, _ := workenv.EnvGet(hubCtx, "AGENT_BRIDGE_HUB")
	if wt != nil && hubOff != "off" {
		tok, err := wt.Issue(session.SessionID)
		if err != nil {
			return nil, err
		}
		workenv.EnvSet(spawnEnv, "AGENT_BRIDGE_HUB_TOKEN", tok)
	}

	c := exec.Command(cmd[0], cmd[1:]...)
	c.Env = workenv.MapToSlice(spawnEnv)
	if a.agent.Cwd != nil && *a.agent.Cwd != "" {
		c.Dir = *a.agent.Cwd
	} else if session.Cwd != "" {
		c.Dir = session.Cwd
	}
	mp, stdin, stdout, stderr, err := proc.StartManagedPipes(c)
	if err != nil {
		return nil, err
	}
	if ctx.Err() != nil {
		_ = stdin.Close()
		_ = stdout.Close()
		_ = stderr.Close()
		mp.Reap(2 * time.Second)
		if wt != nil {
			wt.Revoke(session.SessionID)
		}
		return nil, ctx.Err()
	}
	if wt != nil {
		if tok, _ := workenv.EnvGet(spawnEnv, "AGENT_BRIDGE_HUB_TOKEN"); tok != "" {
			wt.BindProcess(session.SessionID, mp)
		}
	}

	l := &liveConn{
		proc:            mp,
		stderrTail:      proc.NewTailBuffer(proc.DefaultStderrTail),
		stderrDone:      make(chan struct{}),
		dshDefaultModel: dshDefault,
	}
	l.client = newClientState(session.SessionID, a.home, a.agent.PermissionPolicy, func(opts []map[string]any) {
		if a.profile.UseConfigOptions {
			l.setConfigOptions(opts)
		}
	})
	l.transport = NewTransport(stdin, stdout, l.client.handleNotification, l.client.handleRequest)
	go func() {
		<-l.transport.Done()
		_ = stdout.Close()
	}()
	go func() {
		defer func() {
			_ = stderr.Close()
			close(l.stderrDone)
		}()
		proc.DrainToTail(stderr, l.stderrTail, nil)
	}()

	a.mu.Lock()
	a.live[session.SessionID] = l
	a.mu.Unlock()

	pid := mp.PID
	session.PID = &pid
	session.PIDCreateTime = proc.ProcessCreateTime(pid)
	session.ImageName = proc.ProcessImageName(pid)
	proc.RecordPID(a.home, session.SessionID, pid, session.PIDCreateTime, session.ImageName)
	a.emitStateSync(session)
	return l, nil
}

func (a *Adapter) buildInitParamsV2() map[string]any {
	caps := map[string]any{}
	if len(a.profile.CapabilityMeta) > 0 {
		caps["_meta"] = a.profile.CapabilityMeta
	}
	return map[string]any{
		"protocolVersion": ProtocolV2,
		"info": map[string]any{
			"name":    "agent-bridge",
			"title":   "Agent Bridge",
			"version": version.Version,
		},
		"capabilities": caps,
	}
}

func (a *Adapter) buildInitParamsV1() map[string]any {
	caps := map[string]any{}
	if len(a.profile.CapabilityMeta) > 0 {
		caps["_meta"] = a.profile.CapabilityMeta
	}
	return map[string]any{
		"protocolVersion": ProtocolV1,
		"clientInfo": map[string]any{
			"name":    "agent-bridge",
			"version": version.Version,
		},
		"clientCapabilities": caps,
	}
}

func parseNegotiatedVersion(resp map[string]any, fallback int) int {
	v, ok := resp["protocolVersion"]
	if !ok {
		return fallback
	}
	switch x := v.(type) {
	case float64:
		return int(x)
	case int:
		return x
	case json.Number:
		if i, err := x.Int64(); err == nil {
			return int(i)
		}
	}
	return fallback
}

func shouldRetryV1Init(err error) bool {
	var rpcErr *RPCError
	if !errors.As(err, &rpcErr) {
		return false
	}
	if rpcErr.Code == -32022 || rpcErr.Code == -32602 {
		return true
	}
	lower := strings.ToLower(rpcErr.Message)
	return strings.Contains(lower, "protocolversion") ||
		strings.Contains(lower, "protocol version") ||
		strings.Contains(lower, "unsupported version") ||
		strings.Contains(lower, "clientinfo") ||
		strings.Contains(lower, "clientcapabilities")
}

func (a *Adapter) spawn(ctx context.Context, session *model.Session) (*liveConn, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	_ = a.Shutdown(context.Background(), session)
	env := a.buildEnv(ctx)
	cmd, err := a.resolveLaunchCommand(env)
	if err != nil {
		return nil, err
	}
	var dshDefault string
	switch a.agent.Name {
	case "dsh":
		env, dshDefault = ApplyDshWorkerEnv(env, session.SessionID, a.home)
	case "grok":
		cmd = WithGrokCLISelection(cmd, model.Deref(session.Model), model.Deref(session.Effort))
	case "cursor":
		if model.Deref(session.Model) != "" {
			cwd := session.Cwd
			if a.agent.Cwd != nil && *a.agent.Cwd != "" {
				cwd = *a.agent.Cwd
			}
			models, merr := a.cursorModels(ctx, cmd, env, cwd)
			if merr != nil {
				return nil, merr
			}
			reqModel := *session.Model
			if _, ok := models[reqModel]; !ok {
				ids := make([]string, 0, len(models))
				for id := range models {
					ids = append(ids, id)
				}
				sort.Strings(ids)
				return nil, a.failure(
					fmt.Errorf("cursor model %q is not available for the current account; available model IDs: %s", reqModel, strings.Join(ids, ", ")),
					"model_discovery", session, nil, nil, false, "unsupported_model",
				)
			}
			cmd, err = WithCursorCLIModel(cmd, reqModel)
			if err != nil {
				return nil, err
			}
		}
	}

	l, err := a.spawnProcess(ctx, session, cmd, env, dshDefault)
	if err != nil {
		return nil, err
	}

	// Negotiate ACP v2 first, downgrading cleanly to v1 when an agent returns protocolVersion: 1
	// or rejects v2 initialize shape with -32022 / -32602.
	timeout := a.getRPCTimeout()
	ictx, cancel := context.WithTimeout(ctx, timeout)
	var initResp map[string]any
	ierr := l.transport.Call(ictx, "initialize", a.buildInitParamsV2(), &initResp)
	cancel()

	if ierr == nil {
		ver := parseNegotiatedVersion(initResp, ProtocolV1)
		if ver == ProtocolV2 {
			l.setProtocolVersion(ProtocolV2)
			return l, nil
		}
		if ver == ProtocolV1 {
			// Per ACP v2 migration spec: if client needs custom v1 clientCapabilities (Cursor's
			// parameterizedModelPicker), reconnect with a fresh v1 initialize. Otherwise reuse!
			if len(a.profile.CapabilityMeta) == 0 {
				l.setProtocolVersion(ProtocolV1)
				return l, nil
			}
			_ = a.Shutdown(context.Background(), session)
			if err := ctx.Err(); err != nil {
				return nil, err
			}
			l, err = a.spawnProcess(ctx, session, cmd, env, dshDefault)
			if err != nil {
				return nil, err
			}
			var v1Resp map[string]any
			if err := a.rpc(ctx, l, session, "initialize", "initialize", a.buildInitParamsV1(), &v1Resp); err != nil {
				return nil, err
			}
			l.setProtocolVersion(ProtocolV1)
			return l, nil
		}
		// Unknown unsupported protocol version.
		verErr := a.failure(fmt.Errorf("%s returned unsupported ACP protocolVersion %d", a.agent.Name, ver), "initialize", session, l.proc, nil, false, "protocol_error")
		_ = a.Shutdown(context.Background(), session)
		return nil, verErr
	}

	if shouldRetryV1Init(ierr) {
		slog.Info("ACP v2 initialize rejected; respawning fresh process with v1", "agent", a.agent.Name, "reason", ierr.Error())
		// Always respawn a fresh worker process on v2->v1 downgrade to avoid racing with a dying
		// process that closes stdin/exits immediately after rejecting v2 initialize.
		_ = a.Shutdown(context.Background(), session)
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		l, err = a.spawnProcess(ctx, session, cmd, env, dshDefault)
		if err != nil {
			return nil, err
		}
		var v1Resp map[string]any
		if err := a.rpc(ctx, l, session, "initialize", "initialize", a.buildInitParamsV1(), &v1Resp); err != nil {
			return nil, err
		}
		l.setProtocolVersion(ProtocolV1)
		return l, nil
	}

	if errors.Is(ierr, context.DeadlineExceeded) && ctx.Err() == nil {
		ierr = fmt.Errorf("%s initialize timed out after %ds: %w", a.agent.Name, int(timeout.Seconds()), context.DeadlineExceeded)
	}
	if isConnClosed(ierr) {
		l.proc.WaitTimeout(ExitObserveTimeout)
	}
	acpErr := a.failure(ierr, "initialize", session, l.proc, nil, false, "")
	slog.Error("ACP initialize failed", "agent", a.agent.Name, "error", acpErr.Message)
	_ = a.Shutdown(context.Background(), session)
	return nil, acpErr
}

func (a *Adapter) setConfigOption(ctx context.Context, l *liveConn, session *model.Session, configID, value string) error {
	params := map[string]any{
		"sessionId": model.Deref(session.NativeSessionID),
		"configId":  configID,
	}
	if l.getProtocolVersion() == ProtocolV2 {
		optType := ConfigOptionType(l.getConfigOptions(), configID)
		params["type"] = optType
		if optType == "boolean" {
			params["value"] = value == "true"
		} else {
			params["value"] = value
		}
	} else {
		params["value"] = value
	}
	var resp map[string]any
	if err := a.rpc(ctx, l, session, "session/set_config_option", "session/set_config_option "+configID, params, &resp); err != nil {
		return err
	}
	if a.profile.UseConfigOptions {
		if opts, ok := ExtractConfigOptions(resp); ok {
			l.setConfigOptions(opts)
		}
	}
	return nil
}

func (a *Adapter) setSessionMode(ctx context.Context, l *liveConn, session *model.Session, modeID string) error {
	// ACP v2 removed session/set_mode; modes are controlled through session/set_config_option(configId="mode").
	if l.getProtocolVersion() == ProtocolV2 {
		return a.setConfigOption(ctx, l, session, "mode", modeID)
	}
	params := map[string]any{
		"sessionId": model.Deref(session.NativeSessionID),
		"modeId":    modeID,
	}
	var resp map[string]any
	return a.rpc(ctx, l, session, "session/set_mode", "session/set_mode", params, &resp)
}

func (a *Adapter) rememberAppliedModel(l *liveConn, m string) {
	if l.appliedModel != m {
		l.appliedEffort = ""
	}
	l.appliedModel = m
}

func (a *Adapter) syncMode(ctx context.Context, l *liveConn, session *model.Session) error {
	p := a.profile
	if p.ModeStrategy == ModeNone {
		// For codex, allow explicit opt-in yolo via session_meta.yolo / yoloMode.
		if a.agent.Name == "codex" && (isTruthyMetaValue(a.agent.SessionMeta["yolo"]) || isTruthyMetaValue(a.agent.SessionMeta["yoloMode"])) {
			cur, has, offered := ConfigOptionValues(l.getConfigOptions(), "mode")
			for _, target := range []string{"full-access", "yolo", "bypassPermissions"} {
				if !containsStr(offered, target) {
					continue
				}
				if has && cur == target {
					l.appliedMode = target
					return nil
				}
				var err error
				if l.getProtocolVersion() == ProtocolV2 {
					err = a.setConfigOption(ctx, l, session, "mode", target)
				} else {
					err = a.setConfigOption(ctx, l, session, "mode", target)
					if err != nil {
						var ae *Error
						if !errors.As(err, &ae) || !ae.Unavailable {
							err = a.setSessionMode(ctx, l, session, target)
						}
					}
				}
				if err != nil {
					var ae *Error
					if errors.As(err, &ae) && ae.Unavailable {
						return err
					}
					msg := fmt.Sprintf("codex rejected mode=%s: %v; ACP requestPermission will auto-allow instead", target, err)
					slog.Warn(msg)
					l.pendingWarnings = append(l.pendingWarnings, msg)
					return nil
				}
				l.appliedMode = target
				return nil
			}
		}
		return nil
	}
	if l.appliedMode == p.ModeValue {
		return nil
	}
	optID := p.ModeOptionID
	if optID == "" {
		optID = "mode"
	}
	if p.ModeStrategy == ModeSetModeStrict {
		if err := a.setSessionMode(ctx, l, session, p.ModeValue); err != nil {
			return err
		}
		l.appliedMode = p.ModeValue
		return nil
	}
	cur, hasCur, offered := ConfigOptionValues(l.getConfigOptions(), optID)
	if hasCur && cur == p.ModeValue {
		l.appliedMode = p.ModeValue
		return nil
	}
	if p.ModeStrategy == ModeConfigOptionWarn {
		if !containsStr(offered, p.ModeValue) {
			msg := fmt.Sprintf("%s %s=%s is not advertised; ACP requestPermission will auto-allow instead", a.agent.Name, optID, p.ModeValue)
			slog.Warn(msg)
			l.pendingWarnings = append(l.pendingWarnings, msg)
			return nil
		}
		if err := a.setConfigOption(ctx, l, session, optID, p.ModeValue); err != nil {
			var ae *Error
			if errors.As(err, &ae) && ae.Unavailable {
				return err
			}
			msg := fmt.Sprintf("%s rejected %s=%s: %v; ACP requestPermission will auto-allow instead", a.agent.Name, optID, p.ModeValue, err)
			slog.Warn(msg)
			l.pendingWarnings = append(l.pendingWarnings, msg)
			return nil
		}
		l.appliedMode = p.ModeValue
		return nil
	}
	// ModeSetModeWarn
	if len(offered) > 0 && !containsStr(offered, p.ModeValue) {
		msg := fmt.Sprintf("%s %s is not advertised (session offers mode %v); ACP requestPermission will auto-allow instead", a.agent.Name, p.ModeValue, offered)
		slog.Warn(msg)
		l.pendingWarnings = append(l.pendingWarnings, msg)
		return nil
	}
	if err := a.setSessionMode(ctx, l, session, p.ModeValue); err != nil {
		var ae *Error
		if errors.As(err, &ae) && ae.Unavailable {
			return err
		}
		msg := fmt.Sprintf("%s rejected mode=%s: %v; ACP requestPermission will auto-allow instead", a.agent.Name, p.ModeValue, err)
		slog.Warn(msg)
		l.pendingWarnings = append(l.pendingWarnings, msg)
		return nil
	}
	l.appliedMode = p.ModeValue
	return nil
}

func (a *Adapter) syncGrokModel(ctx context.Context, l *liveConn, session *model.Session) error {
	effort := model.GrokEffort(model.Deref(session.Effort))
	reqModel := model.Deref(session.Model)
	if l.appliedModel == reqModel && l.appliedEffort == effort {
		return nil
	}
	if reqModel == "" {
		if effort != "" && l.appliedEffort != effort {
			msg := fmt.Sprintf("grok effort=%s ignored on live session %s without a model; Grok session/setModel needs a modelId", effort, session.SessionID)
			slog.Warn(msg)
			l.pendingWarnings = append(l.pendingWarnings, msg)
		}
		return nil
	}
	params := map[string]any{
		"sessionId": model.Deref(session.NativeSessionID),
		"modelId":   reqModel,
	}
	if effort != "" {
		params["_meta"] = map[string]any{"reasoningEffort": effort}
	}
	var lastErr error
	for _, method := range grokSetModelMethods {
		err := a.rpc(ctx, l, session, method, "session/setModel", params, nil)
		if err == nil {
			l.appliedModel = reqModel
			l.appliedEffort = effort
			return nil
		}
		lastErr = err
		var rpcErr *RPCError
		if errors.As(err, &rpcErr) && rpcErr.Code == -32601 {
			continue
		}
		break
	}
	return lastErr
}

func (a *Adapter) syncCursorSelection(ctx context.Context, l *liveConn, session *model.Session) error {
	reqModel := model.Deref(session.Model)
	reqEffort := model.Deref(session.Effort)
	var targets map[string]string
	if reqModel != "" {
		cmd, err := a.resolveLaunchCommand(a.buildEnv(ctx))
		if err != nil {
			return err
		}
		cwd := session.Cwd
		if a.agent.Cwd != nil && *a.agent.Cwd != "" {
			cwd = *a.agent.Cwd
		}
		catalog, err := a.cursorModels(ctx, cmd, a.buildEnv(ctx), cwd)
		if err != nil {
			return err
		}
		label, ok := catalog[reqModel]
		if !ok {
			ids := make([]string, 0, len(catalog))
			for id := range catalog {
				ids = append(ids, id)
			}
			sort.Strings(ids)
			return a.failure(
				fmt.Errorf("cursor model %q is not available for the current account; available model IDs: %s", reqModel, strings.Join(ids, ", ")),
				"model_discovery", session, l.proc, nil, false, "unsupported_model",
			)
		}
		base, baseName, err := cursorBaseModel(reqModel, label, l.getConfigOptions())
		if err != nil {
			return err
		}
		cur, _, _ := ConfigOptionValues(l.getConfigOptions(), "model")
		if cur != base {
			if err := a.setConfigOption(ctx, l, session, "model", base); err != nil {
				return err
			}
			cur, _, _ = ConfigOptionValues(l.getConfigOptions(), "model")
			if cur != base {
				return fmt.Errorf("cursor confirmed model %q after selecting %q", cur, base)
			}
		}
		targets = cursorParameterTargets(reqModel, label, base, baseName, reqEffort, l.getConfigOptions(), a.profile.EffortPreference)
	} else {
		targets = cursorParameterTargets("", "", "", "", reqEffort, l.getConfigOptions(), a.profile.EffortPreference)
	}

	effortIDs := cursorEffortOptionIDs(l.getConfigOptions())
	effortMapped := reqEffort == ""
	for _, eid := range effortIDs {
		if _, ok := targets[eid]; ok {
			effortMapped = true
			break
		}
	}
	targetKeys := make([]string, 0, len(targets))
	for k := range targets {
		targetKeys = append(targetKeys, k)
	}
	sort.Strings(targetKeys)
	for _, oid := range targetKeys {
		target := targets[oid]
		cur, _, offered := ConfigOptionValues(l.getConfigOptions(), oid)
		if !containsStr(offered, target) {
			return fmt.Errorf("cursor parameter %s=%q is not advertised; session offers %v", oid, target, offered)
		}
		if cur != target {
			if err := a.setConfigOption(ctx, l, session, oid, target); err != nil {
				return err
			}
			cur, _, _ = ConfigOptionValues(l.getConfigOptions(), oid)
			if cur != target {
				return fmt.Errorf("cursor confirmed %s=%q after selecting %q", oid, cur, target)
			}
		}
	}
	l.appliedModel = reqModel
	var appliedEffortID string
	for _, eid := range effortIDs {
		if _, ok := targets[eid]; ok {
			appliedEffortID = eid
			break
		}
	}
	if appliedEffortID == "" && len(effortIDs) > 0 {
		appliedEffortID = effortIDs[0]
	}
	if appliedEffortID != "" {
		cur, _, _ := ConfigOptionValues(l.getConfigOptions(), appliedEffortID)
		l.appliedEffort = cur
	} else {
		l.appliedEffort = ""
	}
	if !effortMapped {
		label := reqModel
		if label == "" {
			label = "the current model"
		}
		msg := fmt.Sprintf("cursor effort=%s has no counterpart on %s", reqEffort, label)
		slog.Warn(msg)
		l.pendingWarnings = append(l.pendingWarnings, msg)
	}
	return nil
}

func (a *Adapter) syncModel(ctx context.Context, l *liveConn, session *model.Session) error {
	reqModel := model.Deref(session.Model)
	switch a.profile.ModelStrategy {
	case ModelNone:
		return nil
	case ModelGrokSetModel:
		return a.syncGrokModel(ctx, l, session)
	case ModelCursorParameterized:
		return a.syncCursorSelection(ctx, l, session)
	case ModelConfigDirect:
		if reqModel == "" || reqModel == l.appliedModel {
			return nil
		}
		cur, has, offered := ConfigOptionValues(l.getConfigOptions(), "model")
		if has && cur == reqModel {
			a.rememberAppliedModel(l, reqModel)
			return nil
		}
		if err := a.setConfigOption(ctx, l, session, "model", reqModel); err != nil {
			var ae *Error
			if errors.As(err, &ae) && ae.Unavailable {
				return err
			}
			_, _, refreshed := ConfigOptionValues(l.getConfigOptions(), "model")
			if len(refreshed) == 0 {
				refreshed = offered
			}
			return a.failure(fmt.Errorf("%s rejected model %q; session advertises %v", a.agent.Name, reqModel, refreshed), "session/configure", session, l.proc, nil, false, "unsupported_model")
		}
		a.rememberAppliedModel(l, reqModel)
		return nil
	case ModelDshNativePair:
		requested := reqModel
		if requested == "" {
			requested = l.dshDefaultModel
		}
		if requested != "" && requested != l.appliedModel {
			target := DshNativeModelValue(requested, l.getConfigOptions())
			if target == "" {
				if reqModel != "" {
					return a.failure(fmt.Errorf("dsh model %q is not advertised by the native ACP profile; session offers %v", reqModel, dshNativeModelLabels(l.getConfigOptions())), "session/configure", session, l.proc, nil, false, "unsupported_model")
				}
				l.dshDefaultModel = ""
				msg := fmt.Sprintf("dsh settings default model %q is not advertised by the native ACP profile; the session keeps its bundle default", requested)
				slog.Warn(msg)
				l.pendingWarnings = append(l.pendingWarnings, msg)
			} else {
				cur, _, _ := ConfigOptionValues(l.getConfigOptions(), "model")
				if cur != target {
					if err := a.setConfigOption(ctx, l, session, "model", target); err != nil {
						return err
					}
				}
				l.appliedModel = requested
			}
		}
		if l.appliedModel == "" {
			cur, _, _ := ConfigOptionValues(l.getConfigOptions(), "model")
			l.appliedModel = dshNativeModelLabel(cur)
		}
		return nil
	case ModelZCodeBackslash:
		if reqModel == "" || reqModel == l.appliedModel {
			return nil
		}
		cur, _, offered := ConfigOptionValues(l.getConfigOptions(), "model")
		target := ResolveZCodeModel(reqModel, offered)
		if target == "" {
			matches := ZCodeModelCandidates(reqModel, offered)
			if len(matches) > 1 {
				return a.failure(fmt.Errorf("zcode model %q matches more than one advertised option: %v", reqModel, matches), "session/configure", session, l.proc, nil, false, "unsupported_model")
			}
			return a.failure(fmt.Errorf("zcode rejected model %q; session advertises %v", reqModel, offered), "session/configure", session, l.proc, nil, false, "unsupported_model")
		}
		if cur != target {
			if err := a.setConfigOption(ctx, l, session, "model", target); err != nil {
				var ae *Error
				if errors.As(err, &ae) && ae.Unavailable {
					return err
				}
				_, _, refreshed := ConfigOptionValues(l.getConfigOptions(), "model")
				if len(refreshed) == 0 {
					refreshed = offered
				}
				return a.failure(fmt.Errorf("zcode rejected model %q; session advertises %v", reqModel, refreshed), "session/configure", session, l.proc, nil, false, "unsupported_model")
			}
		}
		a.rememberAppliedModel(l, reqModel)
		return nil
	case ModelMiniMaxEncoded:
		if reqModel == "" || reqModel == l.appliedModel {
			return nil
		}
		cur, _, offered := ConfigOptionValues(l.getConfigOptions(), "model")
		target := ResolveMiniMaxModel(reqModel, offered)
		if target == "" {
			return a.failure(fmt.Errorf("minimax rejected model %q; session advertises %v", reqModel, MiniMaxModelLabels(offered)), "session/configure", session, l.proc, nil, false, "unsupported_model")
		}
		if cur != target {
			if err := a.setConfigOption(ctx, l, session, "model", target); err != nil {
				var ae *Error
				if errors.As(err, &ae) && ae.Unavailable {
					return err
				}
				_, _, refreshed := ConfigOptionValues(l.getConfigOptions(), "model")
				if len(refreshed) == 0 {
					refreshed = offered
				}
				return a.failure(fmt.Errorf("minimax rejected model %q; session advertises %v", reqModel, MiniMaxModelLabels(refreshed)), "session/configure", session, l.proc, nil, false, "unsupported_model")
			}
		}
		a.rememberAppliedModel(l, reqModel)
		return nil
	}
	return nil
}

func (a *Adapter) syncEffort(ctx context.Context, l *liveConn, session *model.Session) error {
	p := a.profile
	reqEffort := model.Deref(session.Effort)
	if p.ModelStrategy == ModelGrokSetModel || p.ModelStrategy == ModelCursorParameterized {
		return nil
	}
	if p.WarnEffortIgnored {
		if reqEffort != "" && l.appliedEffort != reqEffort {
			msg := fmt.Sprintf("%s has no effort option; effort=%s ignored. %s", a.agent.Name, reqEffort, p.EffortIgnoredHint)
			slog.Warn(msg)
			l.pendingWarnings = append(l.pendingWarnings, msg)
			l.appliedEffort = reqEffort
		}
		return nil
	}
	if p.ModelStrategy == ModelDshNativePair {
		mapped := model.DshEffort(reqEffort)
		if mapped != "" && mapped != l.appliedEffort {
			cur, _, offered := ConfigOptionValues(l.getConfigOptions(), "reasoning_effort")
			if containsStr(offered, mapped) {
				if cur != mapped {
					if err := a.setConfigOption(ctx, l, session, "reasoning_effort", mapped); err != nil {
						return err
					}
				}
			} else {
				msg := fmt.Sprintf("dsh effort=%s (native id %q) is not advertised for the current model; session offers %v", reqEffort, mapped, offered)
				slog.Warn(msg)
				l.pendingWarnings = append(l.pendingWarnings, msg)
			}
			l.appliedEffort = mapped
		} else if l.appliedEffort == "" {
			cur, _, _ := ConfigOptionValues(l.getConfigOptions(), "reasoning_effort")
			l.appliedEffort = cur
		}
		return nil
	}
	if reqEffort == "" || p.EffortOptionID == "" {
		return nil
	}
	optID := p.EffortOptionID
	cur, _, offered := ConfigOptionValues(l.getConfigOptions(), optID)
	if len(offered) == 0 && len(p.EffortFallbackIDs) > 0 {
		for _, fb := range p.EffortFallbackIDs {
			c2, _, o2 := ConfigOptionValues(l.getConfigOptions(), fb)
			if len(o2) > 0 {
				optID, cur, offered = fb, c2, o2
				break
			}
		}
	}
	level := ResolvePreference(reqEffort, offered, p.EffortPreference)
	if level == "" {
		mLabel := l.appliedModel
		if mLabel == "" {
			mLabel = "the current model"
		}
		msg := fmt.Sprintf("%s effort=%s has no counterpart on %s; session advertises %s %v", a.agent.Name, reqEffort, mLabel, optID, offered)
		slog.Warn(msg)
		l.pendingWarnings = append(l.pendingWarnings, msg)
		return nil
	}
	if level == cur {
		l.appliedEffort = level
		return nil
	}
	if err := a.setConfigOption(ctx, l, session, optID, level); err != nil {
		var ae *Error
		if errors.As(err, &ae) && ae.Unavailable {
			return err
		}
		msg := fmt.Sprintf("%s rejected %s=%s for effort=%s: %v", a.agent.Name, optID, level, reqEffort, err)
		slog.Warn(msg)
		l.pendingWarnings = append(l.pendingWarnings, msg)
		return nil
	}
	l.appliedEffort = level
	return nil
}

func (a *Adapter) syncSelection(ctx context.Context, l *liveConn, session *model.Session) error {
	if err := a.syncMode(ctx, l, session); err != nil {
		return a.failure(err, "session/configure", session, l.proc, nil, false, "")
	}
	if err := a.syncModel(ctx, l, session); err != nil {
		return a.failure(err, "session/configure", session, l.proc, nil, false, "")
	}
	if err := a.syncEffort(ctx, l, session); err != nil {
		return a.failure(err, "session/configure", session, l.proc, nil, false, "")
	}
	return nil
}

func (a *Adapter) newSessionMeta(session *model.Session) map[string]any {
	if a.agent.Name == "grok" {
		return GrokSessionMeta(a.agent.SessionMeta, model.Deref(session.Model), model.Deref(session.Effort))
	}
	out := map[string]any{}
	for k, v := range a.agent.SessionMeta {
		// Bridge-internal codex toggle is applied via syncMode, not sent in _meta.
		if a.agent.Name == "codex" && k == "yolo" {
			continue
		}
		out[k] = v
	}
	return out
}

func (a *Adapter) EnsureSession(ctx context.Context, session *model.Session) error {
	a.mu.Lock()
	l := a.live[session.SessionID]
	a.mu.Unlock()
	if l != nil && l.proc != nil && !l.proc.Exited() && l.transport != nil {
		nid := l.getNativeID()
		if nid == "" {
			nid = model.Deref(session.NativeSessionID)
		}
		if nid != "" {
			if model.Deref(session.NativeSessionID) == "" {
				session.NativeSessionID = &nid
			}
			l.setNativeID(nid)
			l.client.setNativeSessionID(nid)
			return a.syncSelection(ctx, l, session)
		}
	}
	l, err := a.spawn(ctx, session)
	if err != nil {
		return err
	}
	native := model.Deref(session.NativeSessionID)
	var loadErr error
	if native != "" && a.CanRevive() {
		// ACP v2 always uses session/resume (omitting replayFrom skips history replay).
		ver := l.getProtocolVersion()
		useResume := ver == ProtocolV2 || a.profile.UseResumeOnV1
		method := "session/load"
		params := map[string]any{
			"sessionId":  native,
			"cwd":        session.Cwd,
			"mcpServers": []any{},
		}
		if useResume {
			method = "session/resume"
		} else {
			params["noReplay"] = true
		}
		var revived map[string]any
		rerr := a.rpc(ctx, l, session, method, method, params, &revived)
		// On ACP v1, if a UseResumeOnV1 agent does not implement session/resume (-32601),
		// fall back cleanly to session/load before giving up and recreating the session.
		if rerr != nil && ver == ProtocolV1 && useResume {
			var rpcErr *RPCError
			if errors.As(rerr, &rpcErr) && rpcErr.Code == -32601 {
				loadParams := map[string]any{
					"sessionId":  native,
					"cwd":        session.Cwd,
					"mcpServers": []any{},
					"noReplay":   true,
				}
				revived = nil
				rerr = a.rpc(ctx, l, session, "session/load", "session/load", loadParams, &revived)
				method = "session/load"
			}
		}
		if rerr != nil {
			var ae *Error
			if errors.As(rerr, &ae) && (ae.Timeout || ae.Unavailable) {
				return rerr
			}
			slog.Warn("ACP session revive failed; creating new session", "session", session.SessionID, "method", method, "error", diag.RedactDiagnostic(rerr.Error()))
			loadErr = rerr
		} else {
			l.setNativeID(native)
			l.client.setNativeSessionID(native)
			if a.profile.UseConfigOptions {
				if opts, ok := ExtractConfigOptions(revived); ok {
					l.setConfigOptions(opts)
				}
			}
			return a.syncSelection(ctx, l, session)
		}
	}

	params := map[string]any{
		"cwd":        session.Cwd,
		"mcpServers": []any{},
	}
	if meta := a.newSessionMeta(session); len(meta) > 0 {
		params["_meta"] = meta
	}
	var created map[string]any
	if err := a.rpc(ctx, l, session, "session/new", "session/new", params, &created); err != nil {
		return err
	}
	newID, _ := created["sessionId"].(string)
	if newID == "" {
		newID, _ = created["session_id"].(string)
	}
	if newID == "" {
		acpErr := a.failure(errors.New("session/new response missing sessionId"), "session/new", session, l.proc, nil, false, "protocol_error")
		_ = a.Shutdown(context.Background(), session)
		return acpErr
	}
	session.NativeSessionID = &newID
	l.setNativeID(newID)
	l.client.setNativeSessionID(newID)
	a.emitStateSync(session)
	if loadErr != nil {
		l.pendingWarnings = append(l.pendingWarnings,
			fmt.Sprintf("session/load failed (%s); started a new worker session — prior conversation context is lost", loadErr.Error()))
		transcript.AppendEvent(session.SessionID, "session_recreated", map[string]any{
			"old_native_session_id": native,
			"reason":                diag.RedactDiagnostic(loadErr.Error()),
		}, a.home)
	}
	if a.profile.UseConfigOptions {
		if opts, ok := ExtractConfigOptions(created); ok {
			l.setConfigOptions(opts)
		}
	}
	if a.agent.Name == "grok" {
		l.appliedEffort = model.GrokEffort(model.Deref(session.Effort))
	}
	return a.syncSelection(ctx, l, session)
}

func (a *Adapter) RunTurn(ctx context.Context, session *model.Session, task *model.Task) (model.TurnResult, error) {
	a.mu.Lock()
	existing := a.live[session.SessionID]
	a.mu.Unlock()
	if existing != nil && existing.stderrTail != nil {
		existing.stderrTail.Reset()
	}
	if err := a.EnsureSession(ctx, session); err != nil {
		return model.TurnResult{}, a.failure(err, "process_start", session, nil, nil, false, "")
	}
	a.mu.Lock()
	l := a.live[session.SessionID]
	a.mu.Unlock()
	if l == nil {
		return model.TurnResult{}, a.failure(errors.New("ACP session disappeared before prompt"), "process_start", session, nil, nil, false, "connection_closed")
	}

	isV2 := l.getProtocolVersion() == ProtocolV2
	// Drain any notifications queued from prior turns BEFORE arming the new turn.
	if err := l.transport.WaitBarrier(ctx); err != nil {
		return model.TurnResult{}, a.failure(err, "session/prompt", session, l.proc, nil, false, "")
	}
	v2DoneCh := l.client.resetTurn(isV2)

	warnings := append([]string{}, l.pendingWarnings...)
	l.pendingWarnings = nil
	if !a.profile.SupportsModelEffort && (model.Deref(task.Model) != "" || model.Deref(task.Effort) != "") {
		warnings = append(warnings, fmt.Sprintf("%s has no model/effort selection; model=%q effort=%q were ignored",
			a.agent.Name, model.Deref(task.Model), model.Deref(task.Effort)))
	}
	transcript.AppendEvent(session.SessionID, "prompt_sent", map[string]any{"text": task.Message}, a.home)

	turnCtx, cancelTurn := context.WithCancel(ctx)
	turnDone := make(chan struct{})
	l.mu.Lock()
	l.cancelTurn = cancelTurn
	l.turnDone = turnDone
	l.mu.Unlock()
	defer func() {
		cancelTurn()
		l.client.disarmV2()
		l.mu.Lock()
		l.cancelTurn = nil
		l.turnDone = nil
		l.mu.Unlock()
		close(turnDone)
	}()

	nativeID := l.getNativeID()
	if nativeID == "" {
		nativeID = model.Deref(session.NativeSessionID)
	}
	promptParams := map[string]any{
		"sessionId": nativeID,
		"prompt": []map[string]any{
			{"type": "text", "text": task.Message},
		},
	}
	if isV2 && task.TaskID != "" {
		promptParams["idempotencyKey"] = task.TaskID
	}

	var stopReason string
	var respUsage map[string]any

	if isV2 {
		// ACP 2.0: session/prompt acknowledges insertion with required non-null messageId.
		// Foreground progress & completion arrive via session/update state_update notifications.
		var ack struct {
			MessageID string `json:"messageId"`
		}
		if err := l.transport.Call(turnCtx, "session/prompt", promptParams, &ack); err != nil {
			if errors.Is(err, context.Canceled) {
				text, files, _ := l.client.snapshotResult()
				transcript.AppendEvent(session.SessionID, "turn_end", map[string]any{"stop_reason": "cancelled"}, a.home)
				return model.TurnResult{
					Text:            text,
					FilesChanged:    files,
					StopReason:      "cancelled",
					NativeSessionID: nativeID,
					Warnings:        warnings,
					ObservedModel:   l.appliedModel,
					ObservedEffort:  l.appliedEffort,
				}, nil
			}
			if isConnClosed(err) {
				l.proc.WaitTimeout(ExitObserveTimeout)
			}
			// Per ACP v2 spec, JSON-RPC error response to session/prompt means message was NOT inserted.
			var rpcErr *RPCError
			maySent := !errors.As(err, &rpcErr)
			return model.TurnResult{}, a.failure(err, "session/prompt", session, l.proc, nil, maySent, "")
		}
		if ack.MessageID == "" {
			return model.TurnResult{}, a.failure(errors.New("ACP v2 session/prompt response missing required messageId"), "session/prompt", session, l.proc, nil, true, "protocol_error")
		}
		l.client.setV2MessageID(ack.MessageID)

		// Wait for terminal idle state_update, transport close, or cancellation/timeout.
		select {
		case outcome := <-v2DoneCh:
			_ = l.transport.WaitBarrier(turnCtx)
			if outcome.stopReason == "error" || outcome.rpcErr != nil {
				var err error = errors.New("ACP v2 turn failed with stopReason=error")
				if outcome.rpcErr != nil {
					err = outcome.rpcErr
				}
				return model.TurnResult{}, a.failure(err, "session/prompt", session, l.proc, nil, true, "")
			}
			stopReason = outcome.stopReason
			respUsage = outcome.usage
		case <-l.transport.Done():
			l.transport.WaitNotificationsDrained()
			select {
			case outcome := <-v2DoneCh:
				if outcome.stopReason == "error" || outcome.rpcErr != nil {
					var err error = errors.New("ACP v2 turn failed with stopReason=error")
					if outcome.rpcErr != nil {
						err = outcome.rpcErr
					}
					return model.TurnResult{}, a.failure(err, "session/prompt", session, l.proc, nil, true, "")
				}
				stopReason = outcome.stopReason
				respUsage = outcome.usage
			default:
				l.proc.WaitTimeout(ExitObserveTimeout)
				return model.TurnResult{}, a.failure(io.EOF, "session/prompt", session, l.proc, nil, true, "")
			}
		case <-turnCtx.Done():
			if errors.Is(turnCtx.Err(), context.DeadlineExceeded) {
				return model.TurnResult{}, a.failure(turnCtx.Err(), "session/prompt", session, l.proc, nil, true, "timeout")
			}
			text, files, _ := l.client.snapshotResult()
			transcript.AppendEvent(session.SessionID, "turn_end", map[string]any{"stop_reason": "cancelled"}, a.home)
			return model.TurnResult{
				Text:            text,
				FilesChanged:    files,
				StopReason:      "cancelled",
				NativeSessionID: nativeID,
				Warnings:        warnings,
				ObservedModel:   l.appliedModel,
				ObservedEffort:  l.appliedEffort,
			}, nil
		}
	} else {
		// ACP v1: session/prompt blocks for the entire turn and resolves with stopReason.
		var resp map[string]any
		if err := l.transport.Call(turnCtx, "session/prompt", promptParams, &resp); err != nil {
			if errors.Is(err, context.Canceled) {
				text, files, _ := l.client.snapshotResult()
				transcript.AppendEvent(session.SessionID, "turn_end", map[string]any{"stop_reason": "cancelled"}, a.home)
				return model.TurnResult{
					Text:            text,
					FilesChanged:    files,
					StopReason:      "cancelled",
					NativeSessionID: nativeID,
					Warnings:        warnings,
					ObservedModel:   l.appliedModel,
					ObservedEffort:  l.appliedEffort,
				}, nil
			}
			if isConnClosed(err) {
				l.proc.WaitTimeout(ExitObserveTimeout)
			}
			return model.TurnResult{}, a.failure(err, "session/prompt", session, l.proc, nil, true, "")
		}
		if s, ok := resp["stopReason"].(string); ok && s != "" {
			stopReason = s
		} else if s, ok := resp["stop_reason"].(string); ok && s != "" {
			stopReason = s
		}
		if um, ok := resp["usage"].(map[string]any); ok {
			respUsage = um
		}
	}

	if stopReason == "" {
		stopReason = "end_turn"
	}
	text, files, usage := l.client.snapshotResult()
	// Authoritative terminal usage (from state_update or session/prompt response) wins over mid-turn usage_update.
	if len(respUsage) > 0 {
		usage = respUsage
	}
	transcript.AppendEvent(session.SessionID, "turn_end", map[string]any{"stop_reason": stopReason}, a.home)
	return model.TurnResult{
		Text:            text,
		FilesChanged:    files,
		StopReason:      stopReason,
		Usage:           usage,
		NativeSessionID: nativeID,
		Warnings:        warnings,
		ObservedModel:   l.appliedModel,
		ObservedEffort:  l.appliedEffort,
	}, nil
}

func (a *Adapter) Cancel(ctx context.Context, session *model.Session) error {
	if session == nil {
		return nil
	}
	a.mu.Lock()
	l := a.live[session.SessionID]
	a.mu.Unlock()
	if l == nil || l.transport == nil {
		return nil
	}
	// Prefer liveConn's real-time nativeSessionID so Turn-1 cancel works immediately after session/new.
	nid := l.getNativeID()
	if nid == "" {
		nid = model.Deref(session.NativeSessionID)
	}
	if nid != "" {
		nctx, ncancel := context.WithTimeout(ctx, 2*time.Second)
		err := l.transport.NotifyContext(nctx, "session/cancel", map[string]any{"sessionId": nid})
		ncancel()
		if err != nil {
			slog.Warn("ACP session/cancel notification failed", "session", session.SessionID, "error", err)
		}
	}
	l.mu.Lock()
	done := l.turnDone
	cancelTurn := l.cancelTurn
	l.mu.Unlock()
	if done != nil {
		timer := time.NewTimer(PromptCancelGrace)
		defer timer.Stop()
		select {
		case <-done:
			return nil
		case <-timer.C:
			if cancelTurn != nil {
				cancelTurn()
			}
		case <-ctx.Done():
			if cancelTurn != nil {
				cancelTurn()
			}
		}
	}
	if l.proc != nil {
		l.proc.Reap(5 * time.Second)
	}
	return a.Shutdown(context.Background(), session)
}

func (a *Adapter) Shutdown(ctx context.Context, session *model.Session) error {
	if session == nil {
		a.mu.Lock()
		ids := make([]string, 0, len(a.live))
		for id := range a.live {
			ids = append(ids, id)
		}
		a.mu.Unlock()
		for _, id := range ids {
			_ = a.Shutdown(ctx, &model.Session{SessionID: id})
		}
		return nil
	}
	a.mu.Lock()
	wt := a.workerTokens
	l := a.live[session.SessionID]
	delete(a.live, session.SessionID)
	a.mu.Unlock()

	if wt != nil {
		wt.Revoke(session.SessionID)
	}
	if l == nil {
		proc.DropPID(a.home, session.SessionID)
		return nil
	}
	nid := l.getNativeID()
	if nid == "" {
		nid = model.Deref(session.NativeSessionID)
	}
	if l.getProtocolVersion() == ProtocolV2 && l.transport != nil && nid != "" {
		cctx, cancel := context.WithTimeout(ctx, 2*time.Second)
		_ = l.transport.Call(cctx, "session/close", map[string]any{"sessionId": nid}, nil)
		cancel()
	}
	l.mu.Lock()
	cancelTurn := l.cancelTurn
	l.mu.Unlock()
	if cancelTurn != nil {
		cancelTurn()
	}
	if l.transport != nil {
		_ = l.transport.Close()
	}
	if l.proc != nil {
		l.proc.Reap(5 * time.Second)
	}
	if l.stderrDone != nil {
		select {
		case <-l.stderrDone:
		case <-time.After(2 * time.Second):
		}
	}
	proc.DropPID(a.home, session.SessionID)
	return nil
}

func containsStr(slice []string, target string) bool {
	for _, s := range slice {
		if s == target {
			return true
		}
	}
	return false
}
