package registry

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"math"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/Fei-Craft/Agent-Bridge/go-v2/internal/acp"
	"github.com/Fei-Craft/Agent-Bridge/go-v2/internal/adapter"
	"github.com/Fei-Craft/Agent-Bridge/go-v2/internal/config"
	"github.com/Fei-Craft/Agent-Bridge/go-v2/internal/delivery"
	"github.com/Fei-Craft/Agent-Bridge/go-v2/internal/diag"
	"github.com/Fei-Craft/Agent-Bridge/go-v2/internal/model"
	"github.com/Fei-Craft/Agent-Bridge/go-v2/internal/paths"
	"github.com/Fei-Craft/Agent-Bridge/go-v2/internal/persist"
	"github.com/Fei-Craft/Agent-Bridge/go-v2/internal/probe"
	"github.com/Fei-Craft/Agent-Bridge/go-v2/internal/proc"
	"github.com/Fei-Craft/Agent-Bridge/go-v2/internal/quota"
	"github.com/Fei-Craft/Agent-Bridge/go-v2/internal/secrets"
	"github.com/Fei-Craft/Agent-Bridge/go-v2/internal/transcript"
	"github.com/Fei-Craft/Agent-Bridge/go-v2/internal/workenv"
	"github.com/Fei-Craft/Agent-Bridge/go-v2/internal/workertoken"
	"github.com/Fei-Craft/Agent-Bridge/go-v2/internal/workspace"
	"github.com/google/uuid"
)

const (
	NestedDispatchError    = "nested dispatch is disabled: this Agent Bridge instance was inherited inside a worker process"
	NestedPreferencesError = "preference updates are disabled: this Agent Bridge instance was inherited inside a worker process"
	NestedCancelError      = "task cancellation is disabled: this Agent Bridge instance was inherited inside a worker process"
	NestedEndSessionError  = "session shutdown is disabled: this Agent Bridge instance was inherited inside a worker process"

	ResultTail             = 6000
	ResultPageMaxChars     = 60000
	ResultStoreMax         = 30000
	DefaultTaskKeepPerSess = 20
	FilesChangedMax        = 200
	SessionKeepInactive    = 50
	SessionRetainDur       = 14 * 24 * time.Hour
	TaskKeepTotal          = 200
	StopTaskGrace          = 15 * time.Second
	StallPollInterval      = 30 * time.Second
	StallCancelGrace       = 15 * time.Second
	StateWriteAttempts     = 5
	StateWriteRetryBase    = 50 * time.Millisecond
	StateLockTimeout       = 5 * time.Second
	StateFlushAttempts     = 3
	StateMessageMax        = 2000
	OrphanResultMinAge     = 1 * time.Hour
	RequestKeepMax         = 1000
	SiblingCacheDur        = 60 * time.Second
)

// TypedError preserves Python-compatible error_type strings ("ValueError", "KeyError", "PermissionError", "RuntimeError").
type TypedError struct {
	Type string
	Msg  string
}

func (e *TypedError) Error() string { return e.Msg }

func valueErr(format string, args ...any) error {
	return &TypedError{Type: "ValueError", Msg: fmt.Sprintf(format, args...)}
}

func keyErr(format string, args ...any) error {
	return &TypedError{Type: "KeyError", Msg: fmt.Sprintf(format, args...)}
}

func permErr(format string, args ...any) error {
	return &TypedError{Type: "PermissionError", Msg: fmt.Sprintf(format, args...)}
}

func runtimeErr(format string, args ...any) error {
	return &TypedError{Type: "RuntimeError", Msg: fmt.Sprintf(format, args...)}
}

// RemoteHook connects Registry to RemoteGateway without cyclic package imports.
type RemoteHook interface {
	IssueInstructions(task *model.Task) (string, error)
	FinishTask(taskID string)
	Close()
}

type requestBinding struct {
	fingerprint string
	taskID      string
}

type Options struct {
	Home            string
	Config          *config.AppConfig
	OwnerPID        *int
	OwnerCreateTime *float64
	RuntimeContext  string // "", "coordinator", "worker"
	QuotaProvider   quota.Provider
	AdapterFactory  func(cfg *config.AgentConfig, home string, envCfg config.EnvConfig) (adapter.Adapter, error)
	CallbackResolve delivery.ResolverFunc
}

// DispatchArgs holds all arguments accepted by Registry.DispatchTask.
type DispatchArgs struct {
	Agent                    string
	Message                  string
	Cwd                      *string
	SessionID                *string
	Model                    *string
	Effort                   *string
	Title                    *string
	UserRequested            bool
	RequestID                *string
	Repo                     *string
	Ref                      *string
	NotifyCaller             bool
	CallerSessionID          *string
	CallbackURL              *string
	CallbackSecretName       *string
	NotificationSourceTaskID *string
	RemoteOrigin             bool
}

// Registry owns sessions, tasks, adapters, request_id bindings, watchdogs,
// state.json merging, deliveries, and worker tokens.
type Registry struct {
	home            string
	Config          *config.AppConfig
	ownerPID        int
	ownerCreateTime *float64
	RuntimeContext  string
	DispatchEnabled bool

	WorkerTokens *workertoken.Store
	Deliveries   *delivery.Engine

	mu               sync.Mutex
	sessions         map[string]*model.Session
	tasks            map[string]*model.Task
	requests         map[string]requestBinding
	requestOrder     []string
	adapters         map[string]adapter.Adapter
	doneCh           map[string]chan struct{}
	bgCancel         map[string]context.CancelFunc
	bgDone           map[string]chan struct{}
	idleTimers       map[string]*time.Timer
	idleWG           sync.WaitGroup
	cancelRequested  map[string]bool
	lastActivity     time.Time
	siblingCachedAt  time.Time
	siblingCount     int
	hasSiblingCache  bool
	workerURL        string
	remoteHook       RemoteHook
	quotaProvider    quota.Provider
	adapterFactory   func(cfg *config.AgentConfig, home string, envCfg config.EnvConfig) (adapter.Adapter, error)
	callbackResolver delivery.ResolverFunc
	stopping         bool
	stateQuarantined bool
	watchdogCancel   context.CancelFunc

	// Tunable for tests.
	TaskKeepPerSession int
	StallPollOverride  time.Duration

	// Generation-scoped background state flusher.
	// Lock ordering: always acquire r.mu before r.flushMu, never the reverse.
	flushMu      sync.Mutex
	flushCond    *sync.Cond
	pendingState *stateSnapshot
	pendingGen   uint64
	saveGen      uint64
	flushedGen   uint64
	flushing     bool
	stateErr     error
	bgLoop       bool
}

type stateSnapshot struct {
	sessions []map[string]any
	tasks    []map[string]any
	requests []map[string]any
}

type pruneCleanup struct {
	secretTaskIDs  []string
	resultTaskIDs  []string
	forgetSessions []string
}

func newID(prefix string) string {
	return prefix + "_" + strings.ReplaceAll(uuid.New().String(), "-", "")[:10]
}

func copyIntPtr(p *int) *int {
	if p == nil {
		return nil
	}
	v := *p
	return &v
}

func copyFloatPtr(p *float64) *float64 {
	if p == nil {
		return nil
	}
	v := *p
	return &v
}

func copyStrPtr(p *string) *string {
	if p == nil {
		return nil
	}
	v := *p
	return &v
}

func samePath(a, b string) bool {
	if runtime.GOOS == "windows" {
		return strings.EqualFold(a, b)
	}
	return a == b
}

func truncateRunes(s string, max int) string {
	r := []rune(s)
	if len(r) <= max {
		return s
	}
	return string(r[:max])
}

func tailBytesUTF8(text string, limit int) string {
	b := []byte(text)
	if len(b) <= limit {
		return text
	}
	sub := b[len(b)-limit:]
	// Drop any split leading UTF-8 continuation bytes.
	for len(sub) > 0 && (sub[0]&0xC0) == 0x80 {
		sub = sub[1:]
	}
	return string(bytes.ToValidUTF8(sub, nil))
}

func requestFingerprint(items []any) string {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	_ = enc.Encode(items)
	raw := bytes.TrimSuffix(buf.Bytes(), []byte("\n"))
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}

func strOrNil(p *string) any {
	if p == nil {
		return nil
	}
	return *p
}

// Create initializes a Registry for home, creating required subdirectories and loading config.
func Create(opts Options) (*Registry, error) {
	home, err := paths.EnsureHome(opts.Home)
	if err != nil {
		return nil, err
	}
	cfg := opts.Config
	if cfg == nil {
		cfg, err = config.Load(home)
		if err != nil {
			return nil, err
		}
	}
	rc := opts.RuntimeContext
	if rc == "" {
		if workenv.IsWorkerContext(nil) {
			rc = "worker"
		} else {
			rc = "coordinator"
		}
	}
	if rc != "coordinator" && rc != "worker" {
		return nil, valueErr("unknown runtime_context %q; use coordinator or worker", rc)
	}
	ownerPID := os.Getpid()
	if opts.OwnerPID != nil {
		ownerPID = *opts.OwnerPID
	}
	ownerCT := opts.OwnerCreateTime
	if ownerCT == nil && opts.OwnerPID == nil {
		ownerCT = proc.ProcessCreateTime(os.Getpid())
	}
	qp := opts.QuotaProvider
	if qp == nil {
		qp = &quota.NoopProvider{}
	}
	af := opts.AdapterFactory
	if af == nil {
		af = adapter.Build
	}
	r := &Registry{
		home:               home,
		Config:             cfg,
		ownerPID:           ownerPID,
		ownerCreateTime:    ownerCT,
		RuntimeContext:     rc,
		DispatchEnabled:    rc == "coordinator",
		WorkerTokens:       workertoken.NewStore(),
		sessions:           map[string]*model.Session{},
		tasks:              map[string]*model.Task{},
		requests:           map[string]requestBinding{},
		adapters:           map[string]adapter.Adapter{},
		doneCh:             map[string]chan struct{}{},
		bgCancel:           map[string]context.CancelFunc{},
		bgDone:             map[string]chan struct{}{},
		idleTimers:         map[string]*time.Timer{},
		cancelRequested:    map[string]bool{},
		lastActivity:       time.Now(),
		quotaProvider:      qp,
		adapterFactory:     af,
		callbackResolver:   opts.CallbackResolve,
		TaskKeepPerSession: DefaultTaskKeepPerSess,
	}
	r.flushCond = sync.NewCond(&r.flushMu)
	r.Deliveries = delivery.NewEngine(r)
	if opts.CallbackResolve != nil {
		r.Deliveries.SetResolver(opts.CallbackResolve)
	}
	return r, nil
}

// --- delivery.Host implementation ---

func (r *Registry) Home() string                 { return r.home }
func (r *Registry) AllowInsecureCallbacks() bool { return r.Config.Hub.AllowInsecureCallbacks }

func (r *Registry) SetWorkerURL(u string) {
	r.mu.Lock()
	r.workerURL = u
	r.mu.Unlock()
	r.Deliveries.SetWorkerContext(map[string]string{"AGENT_BRIDGE_HUB_URL": u})
}

func (r *Registry) SetRemoteHook(h RemoteHook) {
	r.mu.Lock()
	r.remoteHook = h
	r.mu.Unlock()
}

func (r *Registry) SetCoordinatorModeEnabled() {
	r.mu.Lock()
	r.RuntimeContext = "coordinator"
	r.DispatchEnabled = true
	r.Config.Server.IdleExitSec = 0
	r.mu.Unlock()
}

func (r *Registry) SnapshotTasks() []*model.Task {
	r.mu.Lock()
	defer r.mu.Unlock()
	out := make([]*model.Task, 0, len(r.tasks))
	for _, t := range r.tasks {
		out = append(out, t.Clone())
	}
	return out
}

func (r *Registry) IsTaskDone(taskID string) bool {
	r.mu.Lock()
	ch := r.doneCh[taskID]
	r.mu.Unlock()
	if ch == nil {
		return true
	}
	select {
	case <-ch:
		return true
	default:
		return false
	}
}

func (r *Registry) GetSession(sessionID string) *model.Session {
	r.mu.Lock()
	defer r.mu.Unlock()
	s := r.sessions[sessionID]
	if s == nil {
		return nil
	}
	return s.Clone()
}

func (r *Registry) GetTask(taskID string) *model.Task {
	r.mu.Lock()
	defer r.mu.Unlock()
	t := r.tasks[taskID]
	if t == nil {
		return nil
	}
	return t.Clone()
}

func (r *Registry) SessionBusy(sessionID string) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.busyTaskLocked(sessionID) != nil
}

func (r *Registry) BusyTask(sessionID string) *model.Task {
	r.mu.Lock()
	defer r.mu.Unlock()
	t := r.busyTaskLocked(sessionID)
	if t == nil {
		return nil
	}
	return t.Clone()
}

func (r *Registry) RaiseSessionCallDepth(sessionID string, depth int) {
	r.mu.Lock()
	if s, ok := r.sessions[sessionID]; ok && depth > s.CallDepth {
		s.CallDepth = depth
	}
	r.enqueueSnapshotLocked()
	r.mu.Unlock()
}

func (r *Registry) GetResultPayload(ctx context.Context, taskID string) (map[string]any, error) {
	return r.GetResult(ctx, taskID, 0, ResultPageMaxChars)
}

func (r *Registry) DispatchNotification(ctx context.Context, session *model.Session, message, sourceTaskID string) (string, error) {
	cwd := session.Cwd
	sid := session.SessionID
	src := sourceTaskID
	res, err := r.DispatchTask(ctx, DispatchArgs{
		Agent:                    session.Agent,
		Message:                  message,
		Cwd:                      &cwd,
		SessionID:                &sid,
		UserRequested:            true,
		NotificationSourceTaskID: &src,
	})
	if err != nil {
		return "", err
	}
	tid, _ := res["task_id"].(string)
	return tid, nil
}

func (r *Registry) UpdateCallerDelivery(taskID string, status map[string]any) {
	r.mu.Lock()
	if t, ok := r.tasks[taskID]; ok {
		t.CallerDelivery = status
	}
	r.mu.Unlock()
}

func (r *Registry) UpdateCallbackDelivery(taskID string, mutate func(m map[string]any)) {
	r.mu.Lock()
	if t, ok := r.tasks[taskID]; ok {
		if t.CallbackDelivery == nil {
			t.CallbackDelivery = map[string]any{}
		}
		mutate(t.CallbackDelivery)
	}
	r.mu.Unlock()
}

// --- Ownership & state.json merging ---

func (r *Registry) stampSession(s *model.Session) {
	pid := r.ownerPID
	s.OwnerPID = &pid
	if r.ownerCreateTime != nil {
		ct := *r.ownerCreateTime
		s.OwnerCreateTime = &ct
	} else {
		s.OwnerCreateTime = nil
	}
}

func (r *Registry) stampTask(t *model.Task) {
	pid := r.ownerPID
	t.OwnerPID = &pid
	if r.ownerCreateTime != nil {
		ct := *r.ownerCreateTime
		t.OwnerCreateTime = &ct
	} else {
		t.OwnerCreateTime = nil
	}
}

func floatPtrEqual(a, b *float64) bool {
	if a == nil && b == nil {
		return true
	}
	if a == nil || b == nil {
		return false
	}
	return *a == *b
}

func (r *Registry) isMine(pid *int, ct *float64) bool {
	return pid != nil && *pid == r.ownerPID && floatPtrEqual(ct, r.ownerCreateTime)
}

func (r *Registry) foreignLive(pid *int, ct *float64) bool {
	if pid == nil && ct == nil {
		return false
	}
	if r.isMine(pid, ct) {
		return false
	}
	return proc.OwnerAlive(pid, ct)
}

func parseOwnerFields(raw map[string]any) (*int, *float64) {
	var pid *int
	switch x := raw["owner_pid"].(type) {
	case float64:
		i := int(x)
		pid = &i
	case int:
		i := x
		pid = &i
	case int64:
		i := int(x)
		pid = &i
	case json.Number:
		if i64, err := x.Int64(); err == nil {
			i := int(i64)
			pid = &i
		}
	}
	var ct *float64
	switch x := raw["owner_create_time"].(type) {
	case float64:
		f := x
		ct = &f
	case int:
		f := float64(x)
		ct = &f
	case json.Number:
		if f, err := x.Float64(); err == nil {
			ct = &f
		}
	}
	return pid, ct
}

func (r *Registry) mergeOwned(diskRows []any, mine map[string]map[string]any, idKey string) []map[string]any {
	merged := map[string]map[string]any{}
	for _, item := range diskRows {
		row, ok := item.(map[string]any)
		if !ok {
			continue
		}
		key, ok := row[idKey].(string)
		if !ok || key == "" {
			continue
		}
		opid, oct := parseOwnerFields(row)
		if r.isMine(opid, oct) {
			continue
		}
		if r.foreignLive(opid, oct) {
			merged[key] = row
		} else if _, inMine := mine[key]; !inMine {
			merged[key] = row
		}
	}
	for k, v := range mine {
		merged[k] = v
	}
	out := make([]map[string]any, 0, len(merged))
	for _, v := range merged {
		out = append(out, v)
	}
	return out
}

func structToMap(v any) map[string]any {
	raw, _ := json.Marshal(v)
	var m map[string]any
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	_ = dec.Decode(&m)
	return m
}

func (r *Registry) ownRowsLocked() *stateSnapshot {
	start := 0
	if len(r.requestOrder) > RequestKeepMax {
		start = len(r.requestOrder) - RequestKeepMax
	}
	reqRows := make([]map[string]any, 0, len(r.requestOrder)-start)
	for _, rid := range r.requestOrder[start:] {
		b, ok := r.requests[rid]
		if !ok {
			continue
		}
		reqRows = append(reqRows, map[string]any{
			"request_id":        rid,
			"task_id":           b.taskID,
			"fingerprint":       b.fingerprint,
			"owner_pid":         r.ownerPID,
			"owner_create_time": r.ownerCreateTime,
		})
	}
	sessRows := make([]map[string]any, 0, len(r.sessions))
	for _, s := range r.sessions {
		sessRows = append(sessRows, structToMap(s))
	}
	taskRows := make([]map[string]any, 0, len(r.tasks))
	for _, t := range r.tasks {
		row := structToMap(t)
		if msg, ok := row["message"].(string); ok {
			// M4: redact BEFORE rune-truncating so truncated secrets cannot leak.
			redacted := secrets.RedactString(msg)
			row["message"] = truncateRunes(redacted, StateMessageMax)
		}
		taskRows = append(taskRows, row)
	}
	return &stateSnapshot{
		sessions: sessRows,
		tasks:    taskRows,
		requests: reqRows,
	}
}

func (r *Registry) writeState(snap *stateSnapshot) error {
	p := paths.StatePath(r.home)
	lockPath := p + ".lock"
	for attempt := 0; attempt < StateWriteAttempts; attempt++ {
		err := persist.WithLock(lockPath, StateLockTimeout, func() error {
			var disk map[string]any
			exists, rerr := persist.ReadJSONStrict(p, &disk)
			if rerr != nil {
				return rerr
			}
			if !exists || disk == nil {
				disk = map[string]any{}
			}
			mineSess := make(map[string]map[string]any, len(snap.sessions))
			for _, row := range snap.sessions {
				if id, ok := row["session_id"].(string); ok {
					mineSess[id] = row
				}
			}
			mineTask := make(map[string]map[string]any, len(snap.tasks))
			for _, row := range snap.tasks {
				if id, ok := row["task_id"].(string); ok {
					mineTask[id] = row
				}
			}
			mineReq := make(map[string]map[string]any, len(snap.requests))
			for _, row := range snap.requests {
				if id, ok := row["request_id"].(string); ok {
					mineReq[id] = row
				}
			}
			diskSess, _ := disk["sessions"].([]any)
			diskTask, _ := disk["tasks"].([]any)
			diskReq, _ := disk["requests"].([]any)
			return persist.AtomicWriteJSON(p, map[string]any{
				"sessions": r.mergeOwned(diskSess, mineSess, "session_id"),
				"tasks":    r.mergeOwned(diskTask, mineTask, "task_id"),
				"requests": r.mergeOwned(diskReq, mineReq, "request_id"),
			})
		})
		if err == nil {
			return nil
		}
		if persist.IsRetryableWriteError(err) && attempt+1 < StateWriteAttempts {
			time.Sleep(StateWriteRetryBase * (1 << attempt))
			continue
		}
		return err
	}
	return nil
}

// Save captures the current Registry snapshot and triggers the background flusher.
func (r *Registry) Save() {
	r.mu.Lock()
	r.enqueueSnapshotLocked()
	r.mu.Unlock()
}

// enqueueSnapshotLocked captures the snapshot and enqueues it while r.mu is held
// (strict lock order: r.mu -> r.flushMu) so newer mutations can never be overwritten
// by a slower goroutine enqueuing an older snapshot.
func (r *Registry) enqueueSnapshotLocked() {
	r.enqueueSnapshot(r.ownRowsLocked())
}

// closeDoneLocked closes the completion channel for taskID under r.mu.
func (r *Registry) closeDoneLocked(taskID string) {
	if ch := r.doneCh[taskID]; ch != nil {
		select {
		case <-ch:
		default:
			close(ch)
		}
	}
}

func (r *Registry) lastStateErr() error {
	r.flushMu.Lock()
	defer r.flushMu.Unlock()
	return r.stateErr
}

func (r *Registry) enqueueSnapshot(snap *stateSnapshot) {
	r.flushMu.Lock()
	r.saveGen++
	r.pendingState = snap
	r.pendingGen = r.saveGen
	if !r.flushing {
		r.flushing = true
		go r.flushLoop()
	}
	r.flushMu.Unlock()
}

func (r *Registry) flushLoop() {
	for {
		r.flushMu.Lock()
		if r.pendingState == nil {
			r.flushing = false
			r.flushCond.Broadcast()
			r.flushMu.Unlock()
			return
		}
		snap := r.pendingState
		gen := r.pendingGen
		r.pendingState = nil
		r.flushMu.Unlock()

		if err := r.writeState(snap); err != nil {
			slog.Error("could not write state.json", "error", err)
			r.flushMu.Lock()
			if r.pendingState == nil {
				r.pendingState = snap
				r.pendingGen = gen
			}
			r.stateErr = err
			r.flushing = false
			r.flushCond.Broadcast()
			r.flushMu.Unlock()
			return
		}

		r.flushMu.Lock()
		r.flushedGen = gen
		r.stateErr = nil
		r.flushCond.Broadcast()
		r.flushMu.Unlock()
	}
}

// FlushState waits until every Save() issued before this call has reached disk.
func (r *Registry) FlushState(ctx context.Context) bool {
	r.flushMu.Lock()
	target := r.saveGen
	r.flushMu.Unlock()

	for attempt := 0; attempt < StateFlushAttempts; attempt++ {
		done := make(chan bool, 1)
		go func() {
			r.flushMu.Lock()
			defer r.flushMu.Unlock()
			for r.flushedGen < target {
				if !r.flushing {
					if r.pendingState == nil {
						break
					}
					r.flushing = true
					go r.flushLoop()
					// Wait for this retry pass to finish.
					for r.flushing && r.flushedGen < target {
						r.flushCond.Wait()
					}
					break
				}
				r.flushCond.Wait()
			}
			done <- r.flushedGen >= target
		}()
		select {
		case ok := <-done:
			if ok {
				return true
			}
		case <-ctx.Done():
			r.flushMu.Lock()
			ok := r.flushedGen >= target
			r.flushMu.Unlock()
			return ok
		}
		r.flushMu.Lock()
		hasPending := r.pendingState != nil
		r.flushMu.Unlock()
		if !hasPending {
			break
		}
	}
	r.flushMu.Lock()
	ok := r.flushedGen >= target
	err := r.stateErr
	fg := r.flushedGen
	r.flushMu.Unlock()
	if !ok {
		slog.Warn("state.json persistence degraded", "flushed", fg, "target", target, "error", err)
	}
	return ok
}

func (r *Registry) loadState() (map[string]any, error) {
	p := paths.StatePath(r.home)
	lockPath := p + ".lock"
	var result map[string]any
	var quarantinePath string
	var quarantineReason string
	err := persist.WithLock(lockPath, StateLockTimeout, func() error {
		var payload any
		exists, rerr := persist.ReadJSONStrict(p, &payload)
		if rerr != nil {
			// H18: never swallow filesystem/permission errors as "!exists" or quarantine a locked file.
			var pathErr *os.PathError
			if errors.As(rerr, &pathErr) {
				return rerr
			}
			qp, qerr := persist.QuarantineCorrupt(p)
			if qerr != nil {
				return rerr
			}
			quarantinePath = qp
			quarantineReason = "unreadable"
			result = map[string]any{}
			return nil
		}
		if !exists {
			result = map[string]any{}
			return nil
		}
		m, ok := payload.(map[string]any)
		if !ok || m == nil {
			qp, qerr := persist.QuarantineCorrupt(p)
			if qerr != nil {
				return qerr
			}
			quarantinePath = qp
			quarantineReason = "non-object"
			result = map[string]any{}
			return nil
		}
		result = m
		return nil
	})
	if err != nil {
		return nil, err
	}
	if quarantinePath != "" {
		slog.Warn("moved corrupt state.json to quarantine; starting from empty state", "reason", quarantineReason, "path", p, "quarantine", quarantinePath)
		r.mu.Lock()
		r.stateQuarantined = true
		r.mu.Unlock()
	}
	if result == nil {
		return map[string]any{}, nil
	}
	return result, nil
}

// Start migrates legacy files, reconstructs host env, reaps orphans, loads state.json,
// sweeps orphan results, prunes stale rows, and starts event-driven delivery & optional idle watchdog.
func (r *Registry) Start(ctx context.Context) error {
	r.mu.Lock()
	r.stopping = false
	r.mu.Unlock()

	secrets.Migrate(r.home)
	for _, cfg := range r.Config.Agents {
		if cfg.Cloud != nil {
			secrets.CloudKey(cfg.Cloud.Provider, cfg.Cloud.APIKeyEnv)
		}
	}
	workenv.InstallHostEnv(r.Config.Env)
	proc.ReapOrphans(r.home)

	payload, err := r.loadState()
	if err != nil {
		return err
	}
	foreignTaskIDs := map[string]bool{}
	if rawTasks, ok := payload["tasks"].([]any); ok {
		for _, item := range rawTasks {
			if m, ok := item.(map[string]any); ok {
				if tid, ok := m["task_id"].(string); ok {
					opid, oct := parseOwnerFields(m)
					if r.foreignLive(opid, oct) {
						foreignTaskIDs[tid] = true
					}
				}
			}
		}
	}

	r.mu.Lock()
	if rawSessions, ok := payload["sessions"].([]any); ok {
		for _, item := range rawSessions {
			rawBytes, merr := json.Marshal(item)
			if merr != nil {
				continue
			}
			var s model.Session
			if uerr := json.Unmarshal(rawBytes, &s); uerr != nil || s.SessionID == "" {
				slog.Warn("skipping incompatible session row in state.json", "error", uerr)
				continue
			}
			s.NormalizeDefaults()
			if r.foreignLive(s.OwnerPID, s.OwnerCreateTime) {
				continue
			}
			r.stampSession(&s)
			if s.ProcState == model.ProcBusy || s.ProcState == model.ProcSpawning || s.ProcState == model.ProcReady {
				s.ProcState = model.ProcIdleUnloaded
			}
			s.PID = nil
			cp := s
			r.sessions[cp.SessionID] = &cp
		}
	}
	if rawTasks, ok := payload["tasks"].([]any); ok {
		for _, item := range rawTasks {
			rawBytes, merr := json.Marshal(item)
			if merr != nil {
				continue
			}
			var t model.Task
			if uerr := json.Unmarshal(rawBytes, &t); uerr != nil || t.TaskID == "" {
				slog.Warn("skipping incompatible task row in state.json", "error", uerr)
				continue
			}
			t.NormalizeDefaults()
			if r.foreignLive(t.OwnerPID, t.OwnerCreateTime) {
				continue
			}
			r.stampTask(&t)
			if t.Status == model.TaskQueued || t.Status == model.TaskRunning {
				t.Status = model.TaskFailed
				t.Error = model.Ptr("bridge_restarted")
				t.FinishedAt = model.Ptr(model.ISO())
			}
			if t.FilesChangedState == model.FilesPending && t.Status.IsTerminal() {
				if len(t.FilesChanged) > 0 || t.FilesChangedTotal > 0 {
					t.FilesChangedState = model.FilesCollected
				} else {
					t.FilesChangedState = model.FilesUnavailable
				}
			}
			cp := t
			r.tasks[cp.TaskID] = &cp
			ch := make(chan struct{})
			close(ch)
			r.doneCh[cp.TaskID] = ch
		}
	}
	if rawReqs, ok := payload["requests"].([]any); ok {
		for _, item := range rawReqs {
			m, ok := item.(map[string]any)
			if !ok {
				continue
			}
			rid, _ := m["request_id"].(string)
			tid, _ := m["task_id"].(string)
			fp, _ := m["fingerprint"].(string)
			if rid != "" && fp != "" && r.tasks[tid] != nil {
				if _, exists := r.requests[rid]; !exists {
					r.requestOrder = append(r.requestOrder, rid)
				}
				r.requests[rid] = requestBinding{fingerprint: fp, taskID: tid}
			}
		}
	}
	quarantined := r.stateQuarantined
	r.mu.Unlock()

	if quarantined {
		slog.Warn("state.json was quarantined; skipping orphan result sweep")
	} else {
		r.sweepOrphanResults(foreignTaskIDs)
	}

	r.Save()
	if !r.FlushState(ctx) {
		return runtimeErr("could not persist state.json: %v", r.lastStateErr())
	}
	r.mu.Lock()
	cleanup := r.pruneLocked()
	r.enqueueSnapshotLocked()
	idleExitSec := r.Config.Server.IdleExitSec
	r.mu.Unlock()
	r.runPruneCleanup(cleanup)
	if !r.FlushState(ctx) {
		return runtimeErr("could not persist state.json: %v", r.lastStateErr())
	}
	r.TouchActivity()
	r.Deliveries.Start()
	if idleExitSec > 0 {
		wctx, cancel := context.WithCancel(context.Background())
		r.mu.Lock()
		r.watchdogCancel = cancel
		r.mu.Unlock()
		go r.idleExitWatchdog(wctx)
	}
	return nil
}

// Stop cancels all active work, shuts down adapters, flushes transcripts and state.json.
func (r *Registry) Stop(ctx context.Context) error {
	r.mu.Lock()
	r.stopping = true
	rh := r.remoteHook
	wCancel := r.watchdogCancel
	r.watchdogCancel = nil
	for sid, tm := range r.idleTimers {
		tm.Stop()
		delete(r.idleTimers, sid)
	}
	cancels := make([]context.CancelFunc, 0, len(r.bgCancel))
	dones := make([]chan struct{}, 0, len(r.bgDone))
	for _, fn := range r.bgCancel {
		cancels = append(cancels, fn)
	}
	for _, ch := range r.bgDone {
		dones = append(dones, ch)
	}
	r.mu.Unlock()

	r.WorkerTokens.Close()
	if rh != nil {
		rh.Close()
	}
	r.Deliveries.Stop()
	if wCancel != nil {
		wCancel()
	}
	for _, fn := range cancels {
		fn()
	}
	if len(dones) > 0 {
		deadline := time.NewTimer(StopTaskGrace)
		for _, ch := range dones {
			select {
			case <-ch:
			case <-deadline.C:
				slog.Warn("some background tasks did not finish cancelling within grace window")
				goto afterWait
			}
		}
	afterWait:
		deadline.Stop()
	}
	// C6: wait for any already-fired scheduleIdle callbacks before shutting down remaining adapters.
	r.idleWG.Wait()

	r.mu.Lock()
	adapters := make(map[string]adapter.Adapter, len(r.adapters))
	for sid, a := range r.adapters {
		adapters[sid] = a
	}
	r.adapters = map[string]adapter.Adapter{}
	r.mu.Unlock()

	for sid, a := range adapters {
		r.mu.Lock()
		s := r.sessions[sid]
		var sessCopy *model.Session
		if s != nil {
			sessCopy = s.Clone()
		}
		r.mu.Unlock()
		if sessCopy != nil {
			shutCtx := ctx
			var shutCancel context.CancelFunc
			if shutCtx == nil || shutCtx.Err() != nil {
				shutCtx, shutCancel = context.WithTimeout(context.Background(), 5*time.Second)
			}
			if err := a.Shutdown(shutCtx, sessCopy); err != nil {
				slog.Error("adapter shutdown failed", "session_id", sid, "error", err)
			}
			if shutCancel != nil {
				shutCancel()
			}
			r.mu.Lock()
			if live := r.sessions[sid]; live != nil {
				if live.ProcState != model.ProcDead {
					live.ProcState = model.ProcIdleUnloaded
				}
				live.PID = nil
				live.PIDCreateTime = nil
				live.ImageName = nil
				for k, v := range sessCopy.Remote {
					live.Remote[k] = v
				}
			}
			r.mu.Unlock()
		}
	}
	if err := transcript.FlushPending(r.home); err != nil {
		slog.Error("could not flush transcripts during shutdown", "error", err)
	}
	r.Save()
	// H23: guarantee at least a 5s window for the final state.json flush even if ctx was exhausted during shutdown.
	flushCtx := ctx
	var flushCancel context.CancelFunc
	if flushCtx == nil || flushCtx.Err() != nil {
		flushCtx, flushCancel = context.WithTimeout(context.Background(), 5*time.Second)
	} else if dl, ok := flushCtx.Deadline(); ok && time.Until(dl) < 5*time.Second {
		flushCtx, flushCancel = context.WithTimeout(context.Background(), 5*time.Second)
	}
	if flushCancel != nil {
		defer flushCancel()
	}
	if !r.FlushState(flushCtx) {
		return runtimeErr("could not persist state.json: %v", r.lastStateErr())
	}
	return nil
}

func (r *Registry) TouchActivity() {
	r.mu.Lock()
	r.lastActivity = time.Now()
	r.mu.Unlock()
}

func (r *Registry) IdleExitDue() bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	idleSec := r.Config.Server.IdleExitSec
	if idleSec <= 0 {
		return false
	}
	if time.Since(r.lastActivity) < time.Duration(idleSec)*time.Second {
		return false
	}
	for _, t := range r.tasks {
		if t.Status == model.TaskQueued || t.Status == model.TaskRunning {
			return false
		}
	}
	return true
}

func (r *Registry) idleExitWatchdog(ctx context.Context) {
	ticker := time.NewTicker(60 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			if !r.IdleExitDue() {
				continue
			}
			r.mu.Lock()
			idleSec := r.Config.Server.IdleExitSec
			r.mu.Unlock()
			slog.Info("no MCP activity and no active tasks; self-exiting", "idle_exit_sec", idleSec)
			_ = r.Stop(context.Background())
			os.Exit(0)
		}
	}
}

func (r *Registry) busyTaskLocked(sessionID string) *model.Task {
	for _, t := range r.tasks {
		if t.SessionID == sessionID && (t.Status == model.TaskQueued || t.Status == model.TaskRunning) {
			return t
		}
	}
	return nil
}

func (r *Registry) syncAdapterState(sessUpdate *model.Session, taskUpdate *model.Task) {
	r.mu.Lock()
	changed := false
	if sessUpdate != nil {
		if live := r.sessions[sessUpdate.SessionID]; live != nil {
			if sessUpdate.NativeSessionID != nil && *sessUpdate.NativeSessionID != "" {
				live.NativeSessionID = copyStrPtr(sessUpdate.NativeSessionID)
			}
			live.PID = copyIntPtr(sessUpdate.PID)
			live.PIDCreateTime = copyFloatPtr(sessUpdate.PIDCreateTime)
			live.ImageName = copyStrPtr(sessUpdate.ImageName)
			if sessUpdate.Model != nil && *sessUpdate.Model != "" {
				live.Model = copyStrPtr(sessUpdate.Model)
			}
			if sessUpdate.Effort != nil && *sessUpdate.Effort != "" {
				live.Effort = copyStrPtr(sessUpdate.Effort)
			}
			for k, v := range sessUpdate.Remote {
				live.Remote[k] = v
			}
			changed = true
		}
	}
	if taskUpdate != nil {
		if liveTask := r.tasks[taskUpdate.TaskID]; liveTask != nil {
			for k, v := range taskUpdate.Remote {
				liveTask.Remote[k] = v
			}
			if taskUpdate.Model != nil && *taskUpdate.Model != "" {
				liveTask.Model = copyStrPtr(taskUpdate.Model)
			}
			if taskUpdate.Effort != nil && *taskUpdate.Effort != "" {
				liveTask.Effort = copyStrPtr(taskUpdate.Effort)
			}
			changed = true
		}
	}
	if changed {
		r.enqueueSnapshotLocked()
	}
	r.mu.Unlock()
}

func (r *Registry) adapterForLocked(session *model.Session) (adapter.Adapter, error) {
	if existing, ok := r.adapters[session.SessionID]; ok {
		return existing, nil
	}
	cfg, err := r.Config.Get(session.Agent)
	if err != nil {
		return nil, keyErr("%s", err.Error())
	}
	a, err := r.adapterFactory(cfg, r.home, r.Config.Env)
	if err != nil {
		return nil, err
	}
	if r.workerURL != "" {
		a.SetWorkerTokens(r.WorkerTokens)
	}
	if sh, ok := a.(adapter.StateSyncHook); ok {
		sh.SetOnStateSync(r.syncAdapterState)
	}
	if ph, ok := a.(adapter.ProgressHook); ok {
		ph.SetOnProgress(r.Save)
	}
	r.adapters[session.SessionID] = a
	return a, nil
}

// ListAgents probes all configured agents concurrently and attaches quota hook status.
func (r *Registry) ListAgents(ctx context.Context) []map[string]any {
	names := make([]string, 0, len(r.Config.Agents))
	for name := range r.Config.Agents {
		names = append(names, name)
	}
	sort.Strings(names)
	rows := make([]map[string]any, len(names))
	var wg sync.WaitGroup
	for i, name := range names {
		cfg := r.Config.Agents[name]
		wg.Add(1)
		go func(idx int, c *config.AgentConfig) {
			defer wg.Done()
			row := probe.ProbeAgent(ctx, c, &r.Config.Env)
			avail, _ := row["available"].(bool)
			row["quota"] = r.quotaFor(ctx, c, avail)
			rows[idx] = row
		}(i, cfg)
	}
	wg.Wait()
	return rows
}

func (r *Registry) quotaFor(ctx context.Context, cfg *config.AgentConfig, available bool) quota.Status {
	if cfg.Protocol == "cloud" {
		return quota.Unknown("cloud usage is reported per task; no quota probe")
	}
	if !r.Config.Quota.Enabled {
		return quota.Unknown("quota lookup is disabled ([quota] enabled = false)")
	}
	if !available {
		return quota.Unknown("worker command not found")
	}
	env := workenv.BuildWorkerEnv(workenv.BuildOptions{
		Config:    &r.Config.Env,
		Overrides: cfg.Env,
		LogFill:   false,
	})
	qctx, cancel := context.WithTimeout(ctx, time.Duration(r.Config.Quota.TimeoutSec*float64(time.Second)))
	defer cancel()
	return r.quotaProvider.Fetch(qctx, cfg.Name, env)
}

func (r *Registry) siblingCountCached(refresh bool) int {
	r.mu.Lock()
	if !refresh && r.hasSiblingCache && time.Since(r.siblingCachedAt) < SiblingCacheDur {
		cnt := r.siblingCount
		r.mu.Unlock()
		return cnt
	}
	r.mu.Unlock()

	cnt := proc.CountSiblingServers()
	r.mu.Lock()
	r.siblingCount = cnt
	r.siblingCachedAt = time.Now()
	r.hasSiblingCache = true
	r.mu.Unlock()
	return cnt
}

func (r *Registry) EnvStatus() map[string]any {
	status := workenv.DescribeEnv(&r.Config.Env, nil, nil)
	warnings, _ := status["warnings"].([]string)
	warnings = append(warnings, r.Config.Warnings...)
	if siblings := r.siblingCountCached(false); siblings > 0 {
		warnings = append(warnings, fmt.Sprintf(
			"%d other agent-bridge server instance(s) running on this machine "+
				"(coordinator threads may each hold an instance; counts alone do not imply orphaned processes)",
			siblings,
		))
	}
	status["warnings"] = warnings
	return status
}

func (r *Registry) CoordinatorStatus() map[string]any {
	r.mu.Lock()
	mode := r.Config.Coordinator.Mode
	instr := r.Config.Coordinator.Instructions
	rc := r.RuntimeContext
	de := r.DispatchEnabled
	r.mu.Unlock()
	hint := config.CoordinatorModeHints[mode]
	if hint == "" {
		hint = config.CoordinatorModeHints["auto"]
	}
	var instrVal any
	if instr != "" {
		instrVal = instr
	}
	return map[string]any{
		"mode":             mode,
		"hint":             hint,
		"instructions":     instrVal,
		"runtime_context":  rc,
		"dispatch_enabled": de,
	}
}

func (r *Registry) SetPreferences(mode, instructions *string) (map[string]any, error) {
	if !r.DispatchEnabled {
		return nil, runtimeErr(NestedPreferencesError)
	}
	if mode == nil && instructions == nil {
		return nil, valueErr("provide mode and/or instructions")
	}
	var normMode *string
	if mode != nil {
		m, err := config.NormalizeCoordinatorMode(*mode, true)
		if err != nil {
			return nil, valueErr("%s", err.Error())
		}
		normMode = &m
	}
	p, err := config.WriteCoordinatorOverlay(r.home, normMode, instructions)
	if err != nil {
		return nil, valueErr("%s", err.Error())
	}
	r.mu.Lock()
	if normMode != nil {
		r.Config.Coordinator.Mode = *normMode
	}
	if instructions != nil {
		r.Config.Coordinator.Instructions = strings.TrimSpace(*instructions)
	}
	r.mu.Unlock()
	notes := []string{
		"active in this Bridge instance now; other running instances pick it up at their next start",
	}
	if normMode != nil && os.Getenv("AGENT_BRIDGE_MODE") != "" {
		notes = append(notes,
			"this host pins mode via AGENT_BRIDGE_MODE, which outranks the file after a restart; the saved mode applies to hosts without that pin",
		)
	}
	return map[string]any{
		"coordinator": r.CoordinatorStatus(),
		"path":        p,
		"notes":       notes,
	}, nil
}

// DispatchTask validates all arguments, checks nested worker / manual mode / depth / SSRF / request_id
// idempotency, persists state.json before launch, and starts the worker goroutine.
func (r *Registry) DispatchTask(ctx context.Context, args DispatchArgs) (map[string]any, error) {
	if !r.DispatchEnabled {
		return nil, runtimeErr(NestedDispatchError)
	}
	if err := model.ValidateSelection(args.Model, "model"); err != nil {
		return nil, valueErr("%s", err.Error())
	}
	if err := model.ValidateSelection(args.Effort, "effort"); err != nil {
		return nil, valueErr("%s", err.Error())
	}
	ctxCaller := workenv.CallerSession(ctx)
	if ctxCaller != "" && args.CallbackSecretName != nil {
		return nil, permErr("callback_secret_name is admin-only")
	}

	callerID := model.Deref(args.CallerSessionID)
	depth := 0
	if callerID != "" {
		r.mu.Lock()
		callerSess := r.sessions[callerID]
		var callerDepth int
		var callerIsNotif bool
		if callerSess != nil {
			callerDepth = callerSess.CallDepth
			if ct := r.busyTaskLocked(callerID); ct != nil && ct.NotificationSourceTaskID != nil {
				callerIsNotif = true
			}
		}
		r.mu.Unlock()
		if callerSess == nil {
			return nil, valueErr("unknown caller session")
		}
		if args.SessionID != nil && *args.SessionID == callerID {
			return nil, valueErr("cannot dispatch into caller session")
		}
		depth = callerDepth + 1
		maxD := r.Config.Hub.MaxDepth
		if maxD > 3 {
			maxD = 3
		}
		if args.NotificationSourceTaskID == nil && depth > maxD {
			return nil, valueErr("hub max_depth exceeded")
		}
		if callerIsNotif {
			args.NotifyCaller = false
			args.CallbackURL = nil
			args.CallbackSecretName = nil
		}
	}

	cbSecret, err := secrets.LoadCallbackSecret(args.CallbackSecretName)
	if err != nil {
		return nil, valueErr("%s", err.Error())
	}
	if err := delivery.ValidateCallback(ctx, args.CallbackURL, cbSecret, r.Config.Hub.AllowInsecureCallbacks, r.callbackResolver); err != nil {
		return nil, valueErr("%s", err.Error())
	}
	if args.NotifyCaller {
		if callerID == "" || r.GetSession(callerID) == nil {
			return nil, valueErr("notify_caller requires a hub worker caller session")
		}
	}
	if args.NotificationSourceTaskID != nil && (args.NotifyCaller || args.CallbackURL != nil) {
		return nil, valueErr("notification delivery turns cannot request notifications")
	}

	r.mu.Lock()
	curMode := r.Config.Coordinator.Mode
	r.mu.Unlock()
	if curMode == "manual" && !args.UserRequested {
		return nil, runtimeErr("coordinator mode is manual: dispatch only when the user explicitly asked for a worker on this task. If they did, retry with user_requested=true; otherwise do the work yourself.")
	}

	var canonicalReqID *string
	if args.RequestID != nil {
		parsedUUID, uerr := uuid.Parse(*args.RequestID)
		if uerr != nil {
			return nil, valueErr("request_id must be a UUID")
		}
		s := parsedUUID.String()
		canonicalReqID = &s
	}

	agentCfg, err := r.Config.Get(args.Agent)
	if err != nil {
		return nil, keyErr("%s", err.Error())
	}
	isCloud := agentCfg.Protocol == "cloud"
	resolvedCwd := ""
	if !isCloud {
		if args.Cwd == nil || *args.Cwd == "" {
			return nil, valueErr("cwd is required for local agents")
		}
		cwdRaw := *args.Cwd
		if !filepath.IsAbs(cwdRaw) {
			return nil, valueErr("cwd must be an absolute path")
		}
		st, serr := os.Stat(cwdRaw)
		if serr != nil {
			return nil, valueErr("cwd does not exist: %s", cwdRaw)
		}
		if !st.IsDir() {
			return nil, valueErr("cwd is not a directory: %s", cwdRaw)
		}
		resolvedCwd = paths.ResolvePath(cwdRaw)
		if args.Repo != nil || args.Ref != nil {
			return nil, valueErr("repo and ref are only supported by cloud agents")
		}
	}

	effort := args.Effort
	if !isCloud {
		effort, err = model.NormalizeEffort(args.Effort)
		if err != nil {
			return nil, valueErr("%s", err.Error())
		}
	}

	baseTuple := []any{
		args.Agent,
		args.Message,
		resolvedCwd,
		strOrNil(args.SessionID),
		strOrNil(args.Model),
		strOrNil(effort),
		strOrNil(args.Title),
		args.UserRequested,
	}
	if isCloud {
		baseTuple = append(baseTuple, strOrNil(args.Repo), strOrNil(args.Ref))
	}
	var legacyFP string
	if !args.NotifyCaller && args.CallerSessionID == nil && args.CallbackURL == nil && args.CallbackSecretName == nil {
		legacyFP = requestFingerprint(baseTuple)
	}
	fullTuple := append(append([]any{}, baseTuple...),
		args.NotifyCaller,
		strOrNil(args.CallerSessionID),
		strOrNil(args.CallbackURL),
		strOrNil(args.CallbackSecretName),
	)
	fp := requestFingerprint(fullTuple)

	r.mu.Lock()
	if r.stopping {
		r.mu.Unlock()
		return nil, runtimeErr("registry is shutting down")
	}
	if canonicalReqID != nil {
		if prev, ok := r.requests[*canonicalReqID]; ok {
			if prev.fingerprint != fp && (legacyFP == "" || prev.fingerprint != legacyFP) {
				r.mu.Unlock()
				return nil, valueErr("request_id is already bound to a different dispatch request")
			}
			task := r.tasks[prev.taskID]
			if task != nil {
				out := map[string]any{
					"task_id":    task.TaskID,
					"session_id": task.SessionID,
					"agent":      task.Agent,
					"model":      task.Model,
					"effort":     task.Effort,
					"request_id": *canonicalReqID,
					"reused":     true,
				}
				r.mu.Unlock()
				out["persisted"] = r.FlushState(ctx)
				return out, nil
			}
		}
	}

	var session *model.Session
	if args.SessionID != nil && *args.SessionID != "" {
		sid := *args.SessionID
		session = r.sessions[sid]
		if session == nil {
			r.mu.Unlock()
			return nil, keyErr("unknown session %s", sid)
		}
		if callerID != "" && ctxCaller == callerID && model.Deref(session.CallerSessionID) != callerID {
			r.mu.Unlock()
			return nil, valueErr("session is not owned by caller")
		}
		if session.Agent != args.Agent {
			r.mu.Unlock()
			return nil, valueErr("session %s belongs to agent %s, not %s", sid, session.Agent, args.Agent)
		}
		if isCloud && args.Repo != nil && *args.Repo != model.Deref(session.Repo) {
			r.mu.Unlock()
			return nil, valueErr("follow-up repo must be the same repository")
		}
		if isCloud && args.Ref != nil && *args.Ref != model.Deref(session.Ref) {
			r.mu.Unlock()
			return nil, valueErr("follow-up ref must be the same repository ref")
		}
		if isCloud && (session.Remote["resumable"] == false || session.ProcState == model.ProcDead) {
			r.mu.Unlock()
			return nil, valueErr("cloud session was terminated and cannot be resumed")
		}
		if !isCloud && !samePath(paths.ResolvePath(session.Cwd), resolvedCwd) {
			r.mu.Unlock()
			return nil, valueErr("session %s is bound to %s; follow-up cwd must be the same project folder", session.SessionID, session.Cwd)
		}
		if busy := r.busyTaskLocked(session.SessionID); busy != nil {
			r.mu.Unlock()
			return nil, runtimeErr("session %s is busy with %s; call wait_task first", session.SessionID, busy.TaskID)
		}
		// L6: preserve child session's CallerSessionID when delivering a completion notification.
		if args.NotificationSourceTaskID == nil && model.Deref(session.CallerSessionID) != callerID {
			session.CallerSessionID = nil
		}
	} else {
		var repo, ref *string
		if args.Repo != nil {
			repo = args.Repo
		} else if agentCfg.Cloud != nil {
			repo = agentCfg.Cloud.Repo
		}
		if args.Ref != nil {
			ref = args.Ref
		} else if agentCfg.Cloud != nil {
			ref = agentCfg.Cloud.Ref
		}
		var initModel, initEffort *string
		if !isCloud {
			initModel = args.Model
			initEffort = effort
		}
		now := model.ISO()
		session = &model.Session{
			CallerSessionID:      args.CallerSessionID,
			CallDepth:            depth,
			NotificationReceipts: map[string]string{},
			SessionID:            newID("sess"),
			Agent:                args.Agent,
			Cwd:                  resolvedCwd,
			Repo:                 repo,
			Ref:                  ref,
			Remote:               map[string]any{},
			ProcState:            model.ProcSpawning,
			Model:                initModel,
			Effort:               initEffort,
			Title:                args.Title,
			CreatedAt:            now,
			LastActiveAt:         now,
		}
		r.stampSession(session)
		r.sessions[session.SessionID] = session
	}

	if args.Model != nil && *args.Model != "" && !isCloud {
		session.Model = args.Model
	}
	if effort != nil && *effort != "" && !isCloud {
		session.Effort = effort
	}
	if args.Title != nil && *args.Title != "" {
		session.Title = args.Title
	}
	if args.SessionID == nil {
		session.Cwd = resolvedCwd
	}
	session.LastActiveAt = model.ISO()
	session.RemoteOrigin = session.RemoteOrigin || args.RemoteOrigin
	if callerID != "" && depth > session.CallDepth {
		session.CallDepth = depth
	}

	inheritedRemote := map[string]any{}
	for _, k := range []string{"provider", "url", "agent_id", "session_id", "devin_mode", "resumable"} {
		if v, ok := session.Remote[k]; ok {
			inheritedRemote[k] = v
		}
	}
	taskModel := args.Model
	if taskModel == nil {
		taskModel = session.Model
	}
	taskEffort := effort
	if taskEffort == nil {
		taskEffort = session.Effort
	}
	callerDel := map[string]any{}
	if args.NotifyCaller {
		callerDel["status"] = "pending"
	}
	cbDel := map[string]any{}
	if args.CallbackURL != nil && *args.CallbackURL != "" {
		cbDel["status"] = "pending"
		cbDel["attempts"] = 0
	}
	task := &model.Task{
		CallDepth:                session.CallDepth,
		CallerSessionID:          args.CallerSessionID,
		NotifyCaller:             args.NotifyCaller,
		CallbackURL:              args.CallbackURL,
		CallbackSigned:           cbSecret != nil,
		CallerDelivery:           callerDel,
		CallbackDelivery:         cbDel,
		NotificationSourceTaskID: args.NotificationSourceTaskID,
		TaskID:                   newID("task"),
		SessionID:                session.SessionID,
		Agent:                    args.Agent,
		Message:                  args.Message,
		Cwd:                      session.Cwd,
		Repo:                     session.Repo,
		Ref:                      session.Ref,
		Remote:                   inheritedRemote,
		Model:                    taskModel,
		Effort:                   taskEffort,
		Status:                   model.TaskQueued,
		FilesChanged:             []string{},
		FilesChangedState:        model.FilesPending,
		FilesOutsideCwd:          []string{},
		Usage:                    map[string]any{},
		Warnings:                 []string{},
		CreatedAt:                model.ISO(),
	}
	if args.NotificationSourceTaskID != nil {
		session.NotificationReceipts[*args.NotificationSourceTaskID] = task.TaskID
	}
	r.stampTask(task)
	r.tasks[task.TaskID] = task
	if canonicalReqID != nil {
		r.requests[*canonicalReqID] = requestBinding{fingerprint: fp, taskID: task.TaskID}
		r.requestOrder = append(r.requestOrder, *canonicalReqID)
	}
	r.doneCh[task.TaskID] = make(chan struct{})
	r.cancelIdleLocked(session.SessionID)
	cleanup := r.pruneLocked()
	// C5: enqueue snapshot strictly under r.mu so concurrent mutations & retries see monotonic saveGen.
	r.enqueueSnapshotLocked()

	runCtx, runCancel := context.WithCancel(context.Background())
	bgDone := make(chan struct{})
	r.bgCancel[task.TaskID] = runCancel
	r.bgDone[task.TaskID] = bgDone
	tid := task.TaskID
	sid := session.SessionID
	tModel := task.Model
	tEffort := task.Effort
	r.mu.Unlock()

	// M3: execute blocking keyring IPC and disk removals outside r.mu.
	r.runPruneCleanup(cleanup)
	if cbSecret != nil {
		r.Deliveries.StoreSecret(tid, *cbSecret)
	}
	slog.Info("task_dispatched", "task_id", tid, "session_id", sid, "agent", args.Agent)
	persisted := r.FlushState(ctx)

	// Always start the registered task even if caller cancelled mid-flush.
	go r.runTask(runCtx, tid, bgDone)

	resp := map[string]any{
		"task_id":    tid,
		"session_id": sid,
		"agent":      args.Agent,
		"model":      tModel,
		"effort":     tEffort,
		"persisted":  persisted,
	}
	if canonicalReqID != nil {
		resp["request_id"] = *canonicalReqID
		resp["reused"] = false
	}
	return resp, nil
}

func (r *Registry) runTask(ctx context.Context, taskID string, bgDone chan struct{}) {
	startedMono := time.Now()
	defer close(bgDone)

	r.mu.Lock()
	task := r.tasks[taskID]
	if task == nil {
		delete(r.bgCancel, taskID)
		delete(r.bgDone, taskID)
		r.closeDoneLocked(taskID)
		r.mu.Unlock()
		return
	}
	session := r.sessions[task.SessionID]
	if session == nil {
		if !task.Status.IsTerminal() {
			task.Status = model.TaskFailed
			task.Error = model.Ptr("session removed before task start")
			task.StopReason = model.Ptr("error")
			task.FinishedAt = model.Ptr(model.ISO())
			task.FilesChangedState = model.FilesUnavailable
		}
		delete(r.bgCancel, taskID)
		delete(r.bgDone, taskID)
		r.enqueueSnapshotLocked()
		r.closeDoneLocked(taskID)
		r.mu.Unlock()
		return
	}
	sessionID := session.SessionID
	agentName := session.Agent
	// H23: check pre-cancellation, stopping, or already-terminal status before spawning worker.
	if ctx.Err() != nil || r.stopping || r.cancelRequested[taskID] || task.Status.IsTerminal() {
		if !task.Status.IsTerminal() {
			task.Status = model.TaskCancelled
			task.StopReason = model.Ptr("cancelled")
			task.FinishedAt = model.Ptr(model.ISO())
			task.FilesChangedState = model.FilesUnavailable
			if session.ProcState == model.ProcSpawning {
				session.ProcState = model.ProcIdleUnloaded
			}
		}
		delete(r.cancelRequested, taskID)
		delete(r.bgCancel, taskID)
		delete(r.bgDone, taskID)
		r.enqueueSnapshotLocked()
		r.closeDoneLocked(taskID)
		r.mu.Unlock()
		r.Deliveries.Wake()
		return
	}
	a, aerr := r.adapterForLocked(session)
	agentCfg := r.Config.Agents[agentName]
	task.Status = model.TaskRunning
	task.StartedAt = model.Ptr(model.ISO())
	session.ProcState = model.ProcBusy
	session.LastActiveAt = model.ISO()
	workerURL := r.workerURL
	remoteHook := r.remoteHook
	remoteOrigin := session.RemoteOrigin
	taskCwd := task.Cwd
	r.enqueueSnapshotLocked()
	r.mu.Unlock()

	var before map[string]workspace.FileMeta

	defer func() {
		r.WorkerTokens.SetActive(sessionID, false)
		if r.WorkerTokens.ProcessExitedOrMissing(sessionID) {
			r.WorkerTokens.Revoke(sessionID)
		}
		if remoteHook != nil {
			remoteHook.FinishTask(taskID)
		}
		r.mu.Lock()
		delete(r.cancelRequested, taskID)
		needFiles := task.FilesChangedState == model.FilesPending
		cwd := task.Cwd
		r.mu.Unlock()

		if needFiles {
			if before == nil {
				r.mu.Lock()
				task.FilesChangedState = model.FilesUnavailable
				r.mu.Unlock()
			} else {
				inside, outside := workspace.MergeFilesChanged(cwd, nil, before)
				r.mu.Lock()
				setFilesChanged(task, inside, outside)
				r.mu.Unlock()
			}
		}

		_ = transcript.FlushSession(sessionID, r.home)

		r.mu.Lock()
		if task.FinishedAt == nil {
			task.FinishedAt = model.Ptr(model.ISO())
		}
		invalidateQuota := task.Status == model.TaskFailed && quota.LooksLikeQuotaError(model.Deref(task.Error))
		if !invalidateQuota {
			for _, w := range task.Warnings {
				if quota.LooksLikeQuotaError(w) {
					invalidateQuota = true
					break
				}
			}
		}
		session.LastActiveAt = model.ISO()
		if session.ProcState != model.ProcDead {
			if a != nil && a.Resident() {
				session.ProcState = model.ProcReady
			} else {
				session.ProcState = model.ProcIdleUnloaded
			}
		}
		delete(r.bgCancel, taskID)
		delete(r.bgDone, taskID)
		statusStr := string(task.Status)
		stopStr := model.Deref(task.StopReason)
		errStr := model.Deref(task.Error)
		// C4 & C5: enqueue snapshot BEFORE closing doneCh, both strictly under r.mu.
		r.enqueueSnapshotLocked()
		r.closeDoneLocked(taskID)
		r.mu.Unlock()

		if invalidateQuota {
			r.quotaProvider.Invalidate(agentName)
		}
		r.Deliveries.Wake()

		// M4 & L7: redact BEFORE rune-truncation so no partial secret or split UTF-8 is logged.
		safeErr := truncateRunes(secrets.RedactString(errStr), 500)
		durMs := time.Since(startedMono).Milliseconds()
		if statusStr == string(model.TaskFailed) {
			slog.Warn("task_finished", "task_id", taskID, "session_id", sessionID, "agent", agentName, "status", statusStr, "duration_ms", durMs, "stop_reason", stopStr, "error", safeErr)
		} else {
			slog.Info("task_finished", "task_id", taskID, "session_id", sessionID, "agent", agentName, "status", statusStr, "duration_ms", durMs, "stop_reason", stopStr)
		}
		r.scheduleIdle(sessionID)
	}()

	if aerr != nil {
		r.mu.Lock()
		if !task.Status.IsTerminal() {
			task.Status = model.TaskFailed
			task.Error = model.Ptr(diag.RedactDiagnostic(aerr.Error()))
			task.StopReason = model.Ptr("error")
		}
		r.mu.Unlock()
		return
	}

	r.WorkerTokens.SetActive(sessionID, true)
	turnCtx := ctx
	if remoteOrigin {
		turnCtx = workenv.WithHubWorkerContext(turnCtx, map[string]string{"AGENT_BRIDGE_HUB": "off"})
	} else if workerURL != "" {
		envMap := map[string]string{"AGENT_BRIDGE_HUB_URL": workerURL}
		if !adapter.IsACP(a) {
			tok, terr := r.WorkerTokens.Issue(sessionID)
			if terr == nil {
				envMap["AGENT_BRIDGE_HUB_TOKEN"] = tok
			}
		}
		turnCtx = workenv.WithHubWorkerContext(turnCtx, envMap)
	}

	transcript.MarkWorkerActivity(sessionID, r.home)
	if agentCfg != nil && agentCfg.Protocol != "cloud" {
		before = workspace.Snapshot(taskCwd)
	}
	if agentCfg != nil && (agentCfg.StallTimeoutSec > 0 || agentCfg.TurnTimeoutSec > 0) {
		wctx, wcancel := context.WithCancel(context.Background())
		wdone := make(chan struct{})
		go func() {
			defer close(wdone)
			r.stallWatch(wctx, task, session, a, agentCfg.StallTimeoutSec, agentCfg.TurnTimeoutSec)
		}()
		defer func() {
			wcancel()
			<-wdone
		}()
	}

	r.mu.Lock()
	turnTask := task.Clone()
	sessCopy := session.Clone()
	r.mu.Unlock()
	// M12: never issue fresh full-budget remote tokens on notification delivery turns.
	if adapter.IsCloud(a) && r.Config.Hub.Remote.Enabled && remoteHook != nil && turnTask.NotificationSourceTaskID == nil {
		instr, ierr := remoteHook.IssueInstructions(turnTask)
		if ierr != nil {
			r.mu.Lock()
			if !task.Status.IsTerminal() {
				task.Status = model.TaskFailed
				task.Error = model.Ptr(diag.RedactDiagnostic(ierr.Error()))
				task.StopReason = model.Ptr("error")
			}
			r.mu.Unlock()
			return
		}
		turnTask.Message = turnTask.Message + instr
	}

	result, runErr := a.RunTurn(turnCtx, sessCopy, turnTask)

	// C2: sync all adapter-updated session & task fields (including Cloud Model/Effort) back under lock.
	r.mu.Lock()
	if sessCopy.NativeSessionID != nil && *sessCopy.NativeSessionID != "" {
		session.NativeSessionID = copyStrPtr(sessCopy.NativeSessionID)
	}
	session.PID = copyIntPtr(sessCopy.PID)
	session.PIDCreateTime = copyFloatPtr(sessCopy.PIDCreateTime)
	session.ImageName = copyStrPtr(sessCopy.ImageName)
	if sessCopy.Model != nil && *sessCopy.Model != "" {
		session.Model = copyStrPtr(sessCopy.Model)
		if task.Model == nil || *task.Model == "" {
			task.Model = copyStrPtr(sessCopy.Model)
		}
	}
	if sessCopy.Effort != nil && *sessCopy.Effort != "" {
		session.Effort = copyStrPtr(sessCopy.Effort)
		if task.Effort == nil || *task.Effort == "" {
			task.Effort = copyStrPtr(sessCopy.Effort)
		}
	}
	for k, v := range sessCopy.Remote {
		session.Remote[k] = v
	}
	for k, v := range turnTask.Remote {
		task.Remote[k] = v
	}
	liveNativeID := model.Deref(session.NativeSessionID)
	r.mu.Unlock()

	if runErr != nil {
		r.mu.Lock()
		defer r.mu.Unlock()
		if !task.Status.IsTerminal() {
			if r.cancelRequested[taskID] || errors.Is(runErr, context.Canceled) {
				task.Status = model.TaskCancelled
				task.StopReason = model.Ptr("cancelled")
				task.Error = nil
				task.Failure = nil
			} else {
				task.Status = model.TaskFailed
				task.Error = model.Ptr(diag.RedactDiagnostic(runErr.Error()))
				var ae *acp.Error
				if errors.As(runErr, &ae) {
					f := ae.Failure
					task.Failure = &f
				}
				task.StopReason = model.Ptr("error")
			}
		}
		return
	}

	// M4: redact full result text BEFORE persisting or tail-slicing so truncated secrets never leak.
	safeResultText := secrets.RedactString(result.Text)
	warnings := make([]string, 0, len(result.Warnings))
	for _, w := range result.Warnings {
		warnings = append(warnings, diag.RedactDiagnostic(w))
	}
	var preview string
	if werr := persist.AtomicWriteText(paths.ResultPath(taskID, r.home), safeResultText); werr != nil {
		preview = tailBytesUTF8(safeResultText, ResultStoreMax)
		warnings = append(warnings, fmt.Sprintf("full result persistence failed: %v", werr))
		slog.Error("could not persist full result", "task_id", taskID, "error", werr)
	} else {
		preview = tailBytesUTF8(safeResultText, ResultTail)
	}

	var insideChanged, outsideChanged []string
	if before != nil {
		insideChanged, outsideChanged = workspace.MergeFilesChanged(taskCwd, result.FilesChanged, before)
	}

	nativeID := result.NativeSessionID
	if nativeID == "" {
		nativeID = liveNativeID
	}
	var obsModel, obsEffort string
	if agentName == "grok" && agentCfg != nil && agentCfg.Protocol != "cloud" {
		obsModel, obsEffort = acp.ObserveGrokSession(taskCwd, nativeID, "")
	} else if agentName == "kimi" && agentCfg != nil && agentCfg.Protocol != "cloud" {
		var kimiFail string
		obsModel, obsEffort, kimiFail = acp.ObserveKimiSession(nativeID, "")
		if kimiFail != "" {
			warnings = append(warnings, "kimi reported end_turn but the turn failed: "+diag.RedactDiagnostic(kimiFail))
		}
	} else {
		obsModel = result.ObservedModel
		obsEffort = result.ObservedEffort
	}

	r.mu.Lock()
	for k, v := range result.Remote {
		task.Remote[k] = v
		session.Remote[k] = v
	}
	if result.NativeSessionID != "" {
		nid := result.NativeSessionID
		session.NativeSessionID = &nid
	}
	task.ResultChars = len([]rune(safeResultText))
	task.ResultText = preview
	task.Warnings = warnings
	if before != nil {
		setFilesChanged(task, insideChanged, outsideChanged)
	}
	if result.Usage != nil {
		task.Usage = result.Usage
	}
	if result.Failure != nil {
		task.Failure = result.Failure
	}
	if obsModel != "" {
		task.ObservedModel = model.Ptr(obsModel)
	}
	if obsEffort != "" {
		task.ObservedEffort = model.Ptr(obsEffort)
	}
	if !task.Status.IsTerminal() {
		sr := result.StopReason
		if sr == "" {
			sr = "end_turn"
		}
		task.StopReason = model.Ptr(sr)
		switch {
		case result.Error != "":
			if r.cancelRequested[taskID] {
				task.Status = model.TaskCancelled
				task.StopReason = model.Ptr("cancelled")
			} else {
				task.Status = model.TaskFailed
				task.Error = model.Ptr(diag.RedactDiagnostic(result.Error))
			}
		case sr == "cancelled":
			task.Status = model.TaskCancelled
		default:
			task.Status = model.TaskCompleted
		}
	}
	session.Turns++
	r.mu.Unlock()
}

func setFilesChanged(task *model.Task, inside, outside []string) {
	if inside == nil {
		inside = []string{}
	}
	if outside == nil {
		outside = []string{}
	}
	task.FilesChangedTotal = len(inside)
	if len(inside) > FilesChangedMax {
		task.FilesChanged = append([]string{}, inside[:FilesChangedMax]...)
		task.FilesChangedTruncated = true
	} else {
		task.FilesChanged = append([]string{}, inside...)
		task.FilesChangedTruncated = false
	}
	task.FilesOutsideCwdTotal = len(outside)
	if len(outside) > FilesChangedMax {
		task.FilesOutsideCwd = append([]string{}, outside[:FilesChangedMax]...)
	} else {
		task.FilesOutsideCwd = append([]string{}, outside...)
	}
	task.FilesChangedState = model.FilesCollected
}

func (r *Registry) stallWatch(ctx context.Context, task *model.Task, session *model.Session, a adapter.Adapter, limitSec, turnCapSec int) {
	started := time.Now()
	poll := StallPollInterval
	if r.StallPollOverride > 0 {
		poll = r.StallPollOverride
	}
	limitDur := time.Duration(limitSec) * time.Second
	turnDur := time.Duration(turnCapSec) * time.Second
	var reason string
	for {
		silence, _ := transcript.WorkerSilence(session.SessionID, r.home)
		elapsed := time.Since(started)
		if limitSec > 0 && silence >= limitDur {
			reason = "stalled"
			break
		}
		if turnCapSec > 0 && elapsed >= turnDur {
			reason = "timed_out"
			break
		}
		wait := poll
		if limitSec > 0 && limitDur-silence < wait {
			wait = limitDur - silence
		}
		if turnCapSec > 0 && turnDur-elapsed < wait {
			wait = turnDur - elapsed
		}
		if wait < 50*time.Millisecond {
			wait = 50 * time.Millisecond
		}
		t := time.NewTimer(wait)
		select {
		case <-ctx.Done():
			t.Stop()
			return
		case <-t.C:
		}
	}

	r.mu.Lock()
	if task.Status.IsTerminal() {
		r.mu.Unlock()
		return
	}
	var errMsg string
	if reason == "stalled" {
		errMsg = fmt.Sprintf("worker produced no output for %ds (stall_timeout_sec); Bridge cancelled the turn", limitSec)
	} else {
		errMsg = fmt.Sprintf("turn exceeded turn_timeout_sec=%ds; Bridge cancelled the turn", turnCapSec)
	}
	task.Status = model.TaskFailed
	task.StopReason = model.Ptr(reason)
	task.Error = model.Ptr(errMsg)
	doneCh := r.doneCh[task.TaskID]
	bgCancel := r.bgCancel[task.TaskID]
	sessSnap := session.Clone()
	tid := task.TaskID
	r.mu.Unlock()

	slog.Warn("task watchdog triggered", "task_id", tid, "reason", reason)
	transcript.AppendEvent(sessSnap.SessionID, "error", map[string]any{
		"error":             errMsg,
		"stalled":           reason == "stalled",
		"timed_out":         reason == "timed_out",
		"stall_timeout_sec": limitSec,
		"turn_timeout_sec":  turnCapSec,
	}, r.home)

	cancelCtx, cancelTimeout := context.WithTimeout(ctx, 10*time.Second)
	_ = a.Cancel(cancelCtx, sessSnap)
	cancelTimeout()
	// C2: merge any adapter cancel state (such as Devin resumable=false) back into live session.
	if len(sessSnap.Remote) > 0 {
		r.mu.Lock()
		if live := r.sessions[sessSnap.SessionID]; live != nil {
			for k, v := range sessSnap.Remote {
				live.Remote[k] = v
			}
			r.enqueueSnapshotLocked()
		}
		r.mu.Unlock()
	}
	if doneCh != nil {
		t := time.NewTimer(StallCancelGrace)
		select {
		case <-doneCh:
			t.Stop()
		case <-ctx.Done():
			t.Stop()
		case <-t.C:
			if bgCancel != nil {
				bgCancel()
			}
		}
	}
}

func (r *Registry) sweepOrphanResults(foreignTaskIDs map[string]bool) {
	resultsDir := filepath.Join(r.home, "results")
	entries, err := os.ReadDir(resultsDir)
	if err != nil {
		return
	}
	p := paths.StatePath(r.home)
	lockPath := p + ".lock"
	var disk map[string]any
	lerr := persist.WithLock(lockPath, StateLockTimeout, func() error {
		_, rerr := persist.ReadJSONStrict(p, &disk)
		return rerr
	})
	if lerr != nil {
		slog.Warn("could not re-read state.json; skipping orphan result sweep", "error", lerr)
		return
	}
	known := map[string]bool{}
	r.mu.Lock()
	for tid := range r.tasks {
		known[tid] = true
	}
	r.mu.Unlock()
	for tid := range foreignTaskIDs {
		known[tid] = true
	}
	if disk != nil {
		if rows, ok := disk["tasks"].([]any); ok {
			for _, item := range rows {
				if m, ok := item.(map[string]any); ok {
					if tid, ok := m["task_id"].(string); ok {
						known[tid] = true
					}
				}
			}
		}
	}
	for _, e := range entries {
		if e.IsDir() || !strings.HasPrefix(e.Name(), "task_") || !strings.HasSuffix(e.Name(), ".txt") {
			continue
		}
		tid := strings.TrimSuffix(e.Name(), ".txt")
		if known[tid] {
			continue
		}
		full := filepath.Join(resultsDir, e.Name())
		st, serr := os.Stat(full)
		if serr != nil || time.Since(st.ModTime()) < OrphanResultMinAge {
			continue
		}
		if rerr := os.Remove(full); rerr == nil {
			slog.Info("removed orphan result", "file", e.Name())
		}
	}
}

func (r *Registry) dropTaskLocked(taskID string, cleanup *pruneCleanup) {
	t, ok := r.tasks[taskID]
	if ok && delivery.Pending(t) {
		return
	}
	delete(r.tasks, taskID)
	if ok && t.CallbackSigned {
		cleanup.secretTaskIDs = append(cleanup.secretTaskIDs, taskID)
	}
	var keptOrder []string
	for _, rid := range r.requestOrder {
		if b, ok := r.requests[rid]; ok && b.taskID != taskID {
			keptOrder = append(keptOrder, rid)
		} else {
			delete(r.requests, rid)
		}
	}
	r.requestOrder = keptOrder
	delete(r.doneCh, taskID)
	cleanup.resultTaskIDs = append(cleanup.resultTaskIDs, taskID)
}

func (r *Registry) runPruneCleanup(cleanup pruneCleanup) {
	for _, sid := range cleanup.forgetSessions {
		transcript.ForgetSession(sid, r.home)
	}
	for _, tid := range cleanup.secretTaskIDs {
		r.Deliveries.DeleteSecret(tid)
	}
	for _, tid := range cleanup.resultTaskIDs {
		if paths.ValidateID(tid) == nil {
			_ = os.Remove(paths.ResultPath(tid, r.home))
		}
	}
}

// Prune removes excess inactive sessions and old terminal tasks (exposed for tests).
func (r *Registry) Prune() {
	r.mu.Lock()
	cleanup := r.pruneLocked()
	r.mu.Unlock()
	r.runPruneCleanup(cleanup)
}

func (r *Registry) pruneLocked() pruneCleanup {
	var cleanup pruneCleanup
	now := time.Now()
	var candidates []*model.Session
	for _, s := range r.sessions {
		if s.ProcState != model.ProcDead && s.ProcState != model.ProcIdleUnloaded {
			continue
		}
		if r.adapters[s.SessionID] != nil || r.busyTaskLocked(s.SessionID) != nil {
			continue
		}
		hasPending := false
		for _, t := range r.tasks {
			if delivery.Pending(t) && (t.SessionID == s.SessionID || model.Deref(t.CallerSessionID) == s.SessionID) {
				hasPending = true
				break
			}
		}
		if !hasPending {
			candidates = append(candidates, s)
		}
	}
	sort.Slice(candidates, func(i, j int) bool {
		ti, _ := model.ParseISO(candidates[i].LastActiveAt)
		tj, _ := model.ParseISO(candidates[j].LastActiveAt)
		return ti.After(tj)
	})
	for i, s := range candidates {
		ts, err := model.ParseISO(s.LastActiveAt)
		expired := err == nil && now.Sub(ts) > SessionRetainDur
		if i < SessionKeepInactive && !expired {
			continue
		}
		sid := s.SessionID
		delete(r.sessions, sid)
		cleanup.forgetSessions = append(cleanup.forgetSessions, sid)
		r.cancelIdleLocked(sid)
		var dropIDs []string
		for tid, t := range r.tasks {
			if t.SessionID == sid {
				dropIDs = append(dropIDs, tid)
			}
		}
		for _, tid := range dropIDs {
			r.dropTaskLocked(tid, &cleanup)
		}
	}

	keepPerSess := r.TaskKeepPerSession
	if keepPerSess <= 0 {
		keepPerSess = DefaultTaskKeepPerSess
	}
	bySess := map[string][]*model.Task{}
	for _, t := range r.tasks {
		if t.Status.IsTerminal() {
			bySess[t.SessionID] = append(bySess[t.SessionID], t)
		}
	}
	for _, list := range bySess {
		if len(list) <= keepPerSess {
			continue
		}
		sort.Slice(list, func(i, j int) bool { return list[i].CreatedAt < list[j].CreatedAt })
		for _, old := range list[:len(list)-keepPerSess] {
			r.dropTaskLocked(old.TaskID, &cleanup)
		}
	}
	var allTerm []*model.Task
	for _, t := range r.tasks {
		if t.Status.IsTerminal() {
			allTerm = append(allTerm, t)
		}
	}
	if len(allTerm) > TaskKeepTotal {
		sort.Slice(allTerm, func(i, j int) bool { return allTerm[i].CreatedAt < allTerm[j].CreatedAt })
		for _, old := range allTerm[:len(allTerm)-TaskKeepTotal] {
			r.dropTaskLocked(old.TaskID, &cleanup)
		}
	}
	return cleanup
}

func (r *Registry) cancelIdleLocked(sessionID string) {
	if tm, ok := r.idleTimers[sessionID]; ok {
		tm.Stop()
		delete(r.idleTimers, sessionID)
	}
}

func (r *Registry) scheduleIdle(sessionID string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.stopping {
		return
	}
	s := r.sessions[sessionID]
	if s == nil {
		return
	}
	if a := r.adapters[sessionID]; a != nil && !a.Resident() {
		return
	}
	cfg := r.Config.Agents[s.Agent]
	if cfg == nil || cfg.IdleUnloadSec <= 0 {
		return
	}
	r.cancelIdleLocked(sessionID)
	delay := time.Duration(cfg.IdleUnloadSec) * time.Second
	var tm *time.Timer
	tm = time.AfterFunc(delay, func() {
		r.mu.Lock()
		if r.stopping || r.idleTimers[sessionID] != tm {
			r.mu.Unlock()
			return
		}
		delete(r.idleTimers, sessionID)
		cur := r.sessions[sessionID]
		if cur == nil || r.busyTaskLocked(sessionID) != nil {
			r.mu.Unlock()
			return
		}
		// C6: detach adapter under r.mu BEFORE unlocking so a concurrent DispatchTask
		// cannot reuse an adapter currently being shut down.
		a := r.adapters[sessionID]
		delete(r.adapters, sessionID)
		sessSnap := cur.Clone()
		r.idleWG.Add(1)
		r.mu.Unlock()
		defer r.idleWG.Done()

		if a != nil {
			shutCtx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
			if err := a.Shutdown(shutCtx, sessSnap); err != nil {
				slog.Error("idle unload failed", "session_id", sessionID, "error", err)
			}
			cancel()
		}
		r.mu.Lock()
		if live := r.sessions[sessionID]; live != nil {
			if r.adapters[sessionID] == nil && r.busyTaskLocked(sessionID) == nil && live.ProcState != model.ProcDead {
				live.ProcState = model.ProcIdleUnloaded
				live.PID = nil
				live.PIDCreateTime = nil
				live.ImageName = nil
			}
			for k, v := range sessSnap.Remote {
				live.Remote[k] = v
			}
			r.enqueueSnapshotLocked()
		}
		r.mu.Unlock()
	})
	r.idleTimers[sessionID] = tm
}

func (r *Registry) taskFromDisk(taskID string) *model.Task {
	payload, err := r.loadState()
	if err != nil {
		return nil
	}
	rows, _ := payload["tasks"].([]any)
	for _, item := range rows {
		m, ok := item.(map[string]any)
		if !ok || m["task_id"] != taskID {
			continue
		}
		raw, err := json.Marshal(m)
		if err != nil {
			return nil
		}
		var t model.Task
		if json.Unmarshal(raw, &t) == nil {
			t.NormalizeDefaults()
			return &t
		}
	}
	return nil
}

func (r *Registry) requireTask(taskID string, allowDisk bool) (*model.Task, bool, error) {
	r.mu.Lock()
	t := r.tasks[taskID]
	var cp *model.Task
	if t != nil {
		cp = t.Clone()
	}
	r.mu.Unlock()
	if cp != nil {
		return cp, true, nil
	}
	if allowDisk {
		if dt := r.taskFromDisk(taskID); dt != nil {
			return dt, false, nil
		}
	}
	return nil, false, keyErr("unknown task %s", taskID)
}

func resultHint(task *model.Task, prefix string) string {
	var b strings.Builder
	b.WriteString(prefix)
	switch task.Agent {
	case "grok":
		b.WriteString(" Grok system-prompt identity is not the selected model; use observed_model from this payload.")
	case "kimi":
		b.WriteString(" Kimi reports a failed turn as end_turn with empty text; an empty result is only clean if warnings is empty.")
	case "opencode":
		b.WriteString(" OpenCode observed_model/effort are the last values Bridge successfully set on the session after mapping, not a live sampler.")
	case "claude":
		b.WriteString(" Claude Code observed_model/effort are the last values Bridge successfully set on the session after mapping, not a live sampler.")
	case "cursor":
		b.WriteString(" Cursor observed_model is the requested ID after Cursor confirmed its mapped ACP options; observed_effort is Cursor's confirmed thought level. Neither is a live sampler.")
	case "devin":
		b.WriteString(" Devin observed_model is the last id Bridge set on the session; observed_effort is always null because the level is part of the model id.")
	case "zcode":
		b.WriteString(` ZCode observed_model is the slug Bridge matched to an advertised provider\model option; observed_effort is the thought level it set.`)
	case "minimax":
		b.WriteString(" MiniMax Code observed_model is the provider/model slug Bridge matched; observed_effort is the thinkingEffort it set. Neither is a live sampler.")
	case "codex":
		b.WriteString(" Codex observed_model/effort are the last ACP config options Bridge set via codex-acp.")
	}
	if task.FilesChangedTruncated {
		fmt.Fprintf(&b, " files_changed lists the first %d of %d paths; run git status in cwd for the full set.", FilesChangedMax, task.FilesChangedTotal)
	}
	switch model.Deref(task.StopReason) {
	case "stalled":
		fmt.Fprintf(&b, " The worker produced no output for stall_timeout_sec and Bridge cancelled the turn; read get_transcript for its last activity, then either dispatch a narrower task on the same session_id or raise [agents.%s] stall_timeout_sec if that step was legitimately long.", task.Agent)
	case "timed_out":
		fmt.Fprintf(&b, " The turn hit turn_timeout_sec and Bridge cancelled it; raise [agents.%s] turn_timeout_sec if turns legitimately need more wall-clock time.", task.Agent)
	}
	return b.String()
}

func (r *Registry) taskSnapshot(task *model.Task, inMemory bool, includeResult bool) map[string]any {
	events := transcript.ReadEventsTail(task.SessionID, r.home, 16384)
	var failureVal any
	if task.Failure != nil {
		failureVal = task.Failure
	}
	payload := map[string]any{
		"task_id":                     task.TaskID,
		"session_id":                  task.SessionID,
		"agent":                       task.Agent,
		"status":                      string(task.Status),
		"stop_reason":                 task.StopReason,
		"error":                       task.Error,
		"failure":                     failureVal,
		"warnings":                    task.Warnings,
		"remote":                      task.Remote,
		"caller_delivery":             task.CallerDelivery,
		"callback_delivery":           task.CallbackDelivery,
		"notification_source_task_id": task.NotificationSourceTaskID,
		"repo":                        task.Repo,
		"ref":                         task.Ref,
		"files_changed":               task.FilesChanged,
		"files_changed_total":         task.FilesChangedTotal,
		"files_changed_truncated":     task.FilesChangedTruncated,
		"files_changed_state":         string(task.FilesChangedState),
		"files_outside_cwd":           task.FilesOutsideCwd,
		"files_outside_cwd_total":     task.FilesOutsideCwdTotal,
		"model":                       task.Model,
		"effort":                      task.Effort,
		"observed_model":              task.ObservedModel,
		"observed_effort":             task.ObservedEffort,
		"created_at":                  task.CreatedAt,
		"started_at":                  task.StartedAt,
		"finished_at":                 task.FinishedAt,
		"recent_activity":             transcript.RecentActivity(events, 5),
	}
	if !inMemory {
		payload["from_state"] = true
	}
	elapsedSec := 0
	if task.StartedAt != nil {
		if st, err := model.ParseISO(*task.StartedAt); err == nil {
			end := time.Now().UTC()
			if task.FinishedAt != nil {
				if ft, ferr := model.ParseISO(*task.FinishedAt); ferr == nil {
					end = ft
				}
			}
			sec := int(end.Sub(st).Seconds())
			if sec > 0 {
				elapsedSec = sec
			}
		}
	}
	payload["elapsed_sec"] = elapsedSec
	if includeResult {
		safeText := secrets.RedactString(task.ResultText)
		preview := tailBytesUTF8(safeText, ResultTail)
		totalChars := task.ResultChars
		if totalChars == 0 {
			totalChars = len([]rune(safeText))
		}
		payload["result_text"] = preview
		payload["result_total_chars"] = totalChars
		payload["result_truncated"] = totalChars > len([]rune(preview))
		payload["usage"] = task.Usage
		payload["hint"] = resultHint(task, "Use get_result for the complete final result and get_transcript for the detailed turn log.")
	}
	if task.Status == model.TaskRunning && inMemory {
		sil, _ := transcript.WorkerSilence(task.SessionID, r.home)
		payload["silent_for_sec"] = int(sil.Seconds())
	} else {
		payload["silent_for_sec"] = nil
	}
	if cfg := r.Config.Agents[task.Agent]; cfg != nil {
		payload["stall_timeout_sec"] = cfg.StallTimeoutSec
	} else {
		payload["stall_timeout_sec"] = nil
	}
	return payload
}

func (r *Registry) persistedStatus(ctx context.Context, task *model.Task, inMemory bool) *bool {
	if !task.Status.IsTerminal() {
		return nil
	}
	if !inMemory {
		v := true
		return &v
	}
	if !r.IsTaskDone(task.TaskID) {
		r.Save()
	}
	v := r.FlushState(ctx)
	return &v
}

func redactMap(m map[string]any) map[string]any {
	out, _ := secrets.Redact(m).(map[string]any)
	if out == nil {
		return m
	}
	return out
}

func (r *Registry) WaitTask(ctx context.Context, taskID string, timeoutSec float64) (map[string]any, error) {
	if math.IsNaN(timeoutSec) || math.IsInf(timeoutSec, 0) || timeoutSec < 0 {
		return nil, valueErr("timeout_sec must be finite and non-negative")
	}
	const maxTimeoutSec = 365 * 24 * 3600.0
	if timeoutSec > maxTimeoutSec {
		return nil, valueErr("timeout_sec exceeds maximum supported duration")
	}
	r.mu.Lock()
	t := r.tasks[taskID]
	if t == nil {
		r.mu.Unlock()
		return nil, keyErr("unknown task %s", taskID)
	}
	ch := r.doneCh[taskID]
	if ch == nil {
		ch = make(chan struct{})
		if t.Status.IsTerminal() {
			close(ch)
		}
		r.doneCh[taskID] = ch
	}
	isTerm := t.Status.IsTerminal()
	r.mu.Unlock()

	if !isTerm {
		dur := time.Duration(timeoutSec * float64(time.Second))
		timer := time.NewTimer(dur)
		select {
		case <-ch:
			timer.Stop()
		case <-timer.C:
			cur, inMem, err := r.requireTask(taskID, false)
			if err != nil {
				return nil, err
			}
			snap := r.taskSnapshot(cur, inMem, false)
			snap["timed_out"] = true
			return redactMap(snap), nil
		case <-ctx.Done():
			timer.Stop()
			return nil, ctx.Err()
		}
	}
	cur, inMem, err := r.requireTask(taskID, false)
	if err != nil {
		return nil, err
	}
	p := r.persistedStatus(ctx, cur, inMem)
	snap := r.taskSnapshot(cur, inMem, true)
	snap["timed_out"] = false
	snap["persisted"] = p != nil && *p
	return redactMap(snap), nil
}

func (r *Registry) CheckTask(ctx context.Context, taskID string) (map[string]any, error) {
	cur, inMem, err := r.requireTask(taskID, true)
	if err != nil {
		return nil, err
	}
	snap := r.taskSnapshot(cur, inMem, false)
	if p := r.persistedStatus(ctx, cur, inMem); p != nil {
		snap["persisted"] = *p
	}
	return redactMap(snap), nil
}

func (r *Registry) GetResult(ctx context.Context, taskID string, cursor, maxChars int) (map[string]any, error) {
	if cursor < 0 {
		return nil, valueErr("cursor must be non-negative")
	}
	if maxChars < 1 || maxChars > ResultPageMaxChars {
		return nil, valueErr("max_chars must be between 1 and %d", ResultPageMaxChars)
	}
	cur, inMem, err := r.requireTask(taskID, true)
	if err != nil {
		return nil, err
	}
	artifact := false
	text := cur.ResultText
	if paths.ValidateID(cur.TaskID) == nil {
		rp := paths.ResultPath(cur.TaskID, r.home)
		rdir := filepath.Join(r.home, "results")
		if rel, rerr := filepath.Rel(rdir, rp); rerr == nil && rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator)) && !filepath.IsAbs(rel) {
			if raw, oerr := os.ReadFile(rp); oerr == nil {
				artifact = true
				text = string(raw)
			}
		}
	}
	// M4: redact BEFORE slicing pages so pagination boundaries cannot split a secret.
	text = secrets.RedactString(text)
	runes := []rune(text)
	if cursor > len(runes) {
		return nil, valueErr("cursor exceeds result length (%d)", len(runes))
	}
	end := cursor + maxChars
	if end > len(runes) {
		end = len(runes)
	}
	hasMore := end < len(runes)
	totalChars := len(runes)
	if !artifact && cur.ResultChars > 0 {
		totalChars = cur.ResultChars
	}
	var nextCursor any
	if hasMore {
		nextCursor = end
	}
	source := "legacy_state"
	if artifact {
		source = "artifact"
	}
	snap := r.taskSnapshot(cur, inMem, false)
	snap["result_text"] = string(runes[cursor:end])
	snap["result_offset"] = cursor
	snap["result_total_chars"] = totalChars
	snap["next_cursor"] = nextCursor
	snap["has_more"] = hasMore
	snap["result_truncated"] = hasMore
	snap["result_complete"] = artifact
	snap["result_source"] = source
	snap["usage"] = cur.Usage
	snap["hint"] = resultHint(cur, "Continue with next_cursor while has_more is true. Use get_transcript for the detailed turn log.")
	if p := r.persistedStatus(ctx, cur, inMem); p != nil {
		snap["persisted"] = *p
	}
	return redactMap(snap), nil
}

func (r *Registry) GetTranscript(sessionID string, offset, limit int, kinds []string) (map[string]any, error) {
	// H3: reject path traversal / separators / invalid session IDs before touching filesystem.
	if err := paths.ValidateID(sessionID); err != nil {
		return nil, valueErr("invalid session_id: %s", err.Error())
	}
	tp := paths.TranscriptPath(sessionID, r.home)
	tdir := filepath.Join(r.home, "transcripts")
	if rel, err := filepath.Rel(tdir, tp); err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) || filepath.IsAbs(rel) {
		return nil, valueErr("invalid session_id")
	}
	r.mu.Lock()
	_, exists := r.sessions[sessionID]
	r.mu.Unlock()
	if !exists {
		if _, err := os.Stat(tp); err != nil {
			return nil, keyErr("unknown session %s", sessionID)
		}
	}
	events := transcript.ReadEvents(sessionID, r.home)
	res, err := transcript.PageEvents(events, offset, limit, kinds, transcript.PageByteBudget)
	if err != nil {
		return nil, valueErr("%s", err.Error())
	}
	return redactMap(res), nil
}

func (r *Registry) CancelTask(ctx context.Context, taskID string) (map[string]any, error) {
	if !r.DispatchEnabled {
		return nil, runtimeErr(NestedCancelError)
	}
	r.mu.Lock()
	task := r.tasks[taskID]
	if task == nil {
		r.mu.Unlock()
		return nil, keyErr("unknown task %s", taskID)
	}
	if task.Status.IsTerminal() {
		cp := task.Clone()
		r.mu.Unlock()
		snap := r.taskSnapshot(cp, true, false)
		if p := r.persistedStatus(ctx, cp, true); p != nil {
			snap["persisted"] = *p
		}
		return redactMap(snap), nil
	}
	r.cancelRequested[taskID] = true
	session := r.sessions[task.SessionID]
	var a adapter.Adapter
	var sessSnap *model.Session
	if session != nil {
		a = r.adapters[session.SessionID]
		sessSnap = session.Clone()
	}
	bgCancel := r.bgCancel[taskID]
	bgDone := r.bgDone[taskID]
	doneCh := r.doneCh[taskID]
	r.mu.Unlock()

	if a != nil && sessSnap != nil {
		_ = a.Cancel(ctx, sessSnap)
		if len(sessSnap.Remote) > 0 {
			r.mu.Lock()
			if live := r.sessions[sessSnap.SessionID]; live != nil {
				for k, v := range sessSnap.Remote {
					live.Remote[k] = v
				}
				r.enqueueSnapshotLocked()
			}
			r.mu.Unlock()
		}
	}
	if bgCancel != nil {
		bgCancel()
	}
	waitCh := bgDone
	if waitCh == nil {
		waitCh = doneCh
	}
	graceExpired := false
	if waitCh != nil {
		t := time.NewTimer(15 * time.Second)
		select {
		case <-waitCh:
			t.Stop()
		case <-t.C:
			graceExpired = true
		case <-ctx.Done():
			t.Stop()
			return nil, ctx.Err()
		}
	}

	// C4 & C5: only force TaskCancelled if the 15s grace window actually elapsed (or no waiter existed)
	// AND the task has not already reached a terminal state; enqueue snapshot BEFORE closing doneCh under r.mu.
	if graceExpired || waitCh == nil {
		r.mu.Lock()
		if !task.Status.IsTerminal() {
			task.Status = model.TaskCancelled
			task.StopReason = model.Ptr("cancelled")
			task.FinishedAt = model.Ptr(model.ISO())
			task.FilesChangedState = model.FilesUnavailable
			if session != nil && task.StartedAt == nil && session.ProcState == model.ProcSpawning {
				session.ProcState = model.ProcIdleUnloaded
			}
			delete(r.bgCancel, taskID)
			delete(r.bgDone, taskID)
			r.enqueueSnapshotLocked()
			r.closeDoneLocked(taskID)
		}
		r.mu.Unlock()
	}

	cur, inMem, err := r.requireTask(taskID, false)
	if err != nil {
		return nil, err
	}
	snap := r.taskSnapshot(cur, inMem, false)
	if p := r.persistedStatus(ctx, cur, inMem); p != nil {
		snap["persisted"] = *p
	}
	return redactMap(snap), nil
}

func (r *Registry) ListSessions(activeOnly bool) []map[string]any {
	r.mu.Lock()
	defer r.mu.Unlock()
	rows := make([]map[string]any, 0, len(r.sessions))
	for _, s := range r.sessions {
		if activeOnly && (s.ProcState == model.ProcDead || s.ProcState == model.ProcIdleUnloaded) {
			continue
		}
		// C3: clone Session so caller receives deep-copied Remote map and independent pointers.
		cp := s.Clone()
		rows = append(rows, map[string]any{
			"session_id":        cp.SessionID,
			"agent":             cp.Agent,
			"cwd":               cp.Cwd,
			"repo":              cp.Repo,
			"ref":               cp.Ref,
			"remote":            cp.Remote,
			"native_session_id": cp.NativeSessionID,
			"proc_state":        string(cp.ProcState),
			"turns":             cp.Turns,
			"title":             cp.Title,
			"model":             cp.Model,
			"effort":            cp.Effort,
			"last_active_at":    cp.LastActiveAt,
		})
	}
	return rows
}

func (r *Registry) SessionScope() map[string]any {
	return map[string]any{
		"scope":                "current_instance",
		"other_live_instances": r.siblingCountCached(true),
	}
}

func (r *Registry) EndSession(ctx context.Context, sessionID string) (map[string]any, error) {
	if !r.DispatchEnabled {
		return nil, runtimeErr(NestedEndSessionError)
	}
	r.mu.Lock()
	s := r.sessions[sessionID]
	if s == nil {
		r.mu.Unlock()
		return nil, keyErr("unknown session %s", sessionID)
	}
	var busyTaskID string
	if busy := r.busyTaskLocked(sessionID); busy != nil {
		busyTaskID = busy.TaskID
	}
	r.mu.Unlock()

	r.WorkerTokens.Revoke(sessionID)
	if busyTaskID != "" {
		_, _ = r.CancelTask(ctx, busyTaskID)
	}

	r.mu.Lock()
	a := r.adapters[sessionID]
	delete(r.adapters, sessionID)
	s = r.sessions[sessionID]
	if s == nil {
		r.mu.Unlock()
		return nil, keyErr("unknown session %s", sessionID)
	}
	agentCfg := r.Config.Agents[s.Agent]
	sessSnap := s.Clone()
	r.mu.Unlock()

	if a == nil && agentCfg != nil && agentCfg.Protocol == "cloud" {
		if built, err := r.adapterFactory(agentCfg, r.home, r.Config.Env); err == nil {
			a = built
		}
	}
	if a != nil {
		if ender, ok := a.(adapter.SessionEnder); ok {
			if err := ender.EndSession(ctx, sessSnap); err != nil {
				return nil, err
			}
		} else {
			if err := a.Shutdown(ctx, sessSnap); err != nil {
				return nil, err
			}
		}
	}
	r.mu.Lock()
	r.cancelIdleLocked(sessionID)
	if live := r.sessions[sessionID]; live != nil {
		live.ProcState = model.ProcDead
		live.PID = nil
		live.PIDCreateTime = nil
		live.ImageName = nil
		for k, v := range sessSnap.Remote {
			live.Remote[k] = v
		}
		r.enqueueSnapshotLocked()
	}
	r.mu.Unlock()
	transcript.ForgetWorkerActivity(sessionID, r.home)
	return map[string]any{
		"session_id": sessionID,
		"proc_state": string(model.ProcDead),
	}, nil
}

// SetRequestBindingForTest injects a raw request_id fingerprint for legacy migration tests.
func (r *Registry) SetRequestBindingForTest(requestID, fingerprint, taskID string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if _, ok := r.requests[requestID]; !ok {
		r.requestOrder = append(r.requestOrder, requestID)
	}
	r.requests[requestID] = requestBinding{fingerprint: fingerprint, taskID: taskID}
}

// RequestCount returns the number of active request_id bindings.
func (r *Registry) RequestCount() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return len(r.requests)
}

// TaskCount returns the number of tasks tracked in memory.
func (r *Registry) TaskCount() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return len(r.tasks)
}

// SessionCount returns the number of sessions tracked in memory.
func (r *Registry) SessionCount() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return len(r.sessions)
}
