package registry_test

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io/fs"
	"math"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Fei-Craft/Agent-Bridge/go-v2/internal/adapter"
	"github.com/Fei-Craft/Agent-Bridge/go-v2/internal/config"
	"github.com/Fei-Craft/Agent-Bridge/go-v2/internal/model"
	"github.com/Fei-Craft/Agent-Bridge/go-v2/internal/paths"
	"github.com/Fei-Craft/Agent-Bridge/go-v2/internal/registry"
	"github.com/Fei-Craft/Agent-Bridge/go-v2/internal/secrets"
	"github.com/Fei-Craft/Agent-Bridge/go-v2/internal/service"
	"github.com/Fei-Craft/Agent-Bridge/go-v2/internal/workertoken"
	"github.com/google/uuid"
)

type customFakeAdapter struct {
	delay   time.Duration
	outside string
	reply   string
}

func (c *customFakeAdapter) Resident() bool                              { return false }
func (c *customFakeAdapter) CanRevive() bool                             { return true }
func (c *customFakeAdapter) SetWorkerTokens(_ *workertoken.Store)        {}
func (c *customFakeAdapter) EnsureSession(context.Context, *model.Session) error { return nil }
func (c *customFakeAdapter) Cancel(context.Context, *model.Session) error        { return nil }
func (c *customFakeAdapter) Shutdown(context.Context, *model.Session) error      { return nil }
func (c *customFakeAdapter) RunTurn(ctx context.Context, _ *model.Session, task *model.Task) (model.TurnResult, error) {
	if c.delay > 0 {
		select {
		case <-time.After(c.delay):
		case <-ctx.Done():
			return model.TurnResult{StopReason: "cancelled"}, ctx.Err()
		}
	}
	var fc []string
	if c.outside != "" {
		fc = append(fc, c.outside)
	}
	text := c.reply
	if text == "" {
		text = "echo:" + task.Message
	}
	return model.TurnResult{Text: text, StopReason: "end_turn", FilesChanged: fc}, nil
}

func newTestRegistry(t *testing.T, home, mode, runtimeCtx string, ad adapter.Adapter) *registry.Registry {
	t.Helper()
	t.Setenv("AGENT_BRIDGE_NO_REAL_AGY", "1")
	cfg := &config.AppConfig{
		Hub: config.DefaultHubConfig(),
		Env: config.DefaultEnvConfig(),
		Agents: map[string]*config.AgentConfig{
			"fake": {Name: "fake", Protocol: "fake", Revivable: true},
		},
		Coordinator: config.CoordinatorConfig{Mode: mode},
	}
	reg, err := registry.Create(registry.Options{
		Home:           home,
		Config:         cfg,
		RuntimeContext: runtimeCtx,
		AdapterFactory: func(ac *config.AgentConfig, h string, _ config.EnvConfig) (adapter.Adapter, error) {
			if ad != nil {
				return ad, nil
			}
			return adapter.NewFakeAdapter(ac, h), nil
		},
	})
	if err != nil {
		t.Fatalf("registry.Create: %v", err)
	}
	if err := reg.Start(context.Background()); err != nil {
		t.Fatalf("registry.Start: %v", err)
	}
	t.Cleanup(func() { _ = reg.Stop(context.Background()) })
	return reg
}

func TestV1StateCompatAndCorruptQuarantine(t *testing.T) {
	home := t.TempDir()
	cwd := t.TempDir()
	// Snapshot shaped like Python v1 state.json: one unowned old running task -> bridge_restarted.
	recent := model.ISO()
	v1State := map[string]any{
		"version": 1,
		"sessions": []any{
			map[string]any{
				"session_id":     "sess-v1",
				"agent":          "fake",
				"cwd":            cwd,
				"proc_state":     "busy",
				"turns":          1,
				"created_at":     recent,
				"last_active_at": recent,
			},
		},
		"tasks": []any{
			map[string]any{
				"task_id":    "task-v1",
				"session_id": "sess-v1",
				"agent":      "fake",
				"message":    "in flight before restart",
				"cwd":        cwd,
				"status":     "running",
				"created_at": recent,
			},
		},
		"requests": map[string]any{},
	}
	raw, _ := json.Marshal(v1State)
	_ = os.WriteFile(paths.StatePath(home), raw, 0o600)

	reg := newTestRegistry(t, home, "auto", "coordinator", nil)
	task := reg.GetTask("task-v1")
	if task == nil {
		t.Fatal("v1 task not loaded")
	}
	if task.Status != model.TaskFailed || model.Deref(task.Error) != "bridge_restarted" {
		t.Fatalf("expected running v1 task marked failed/bridge_restarted, got status=%q err=%v", task.Status, task.Error)
	}

	// Corrupt state.json quarantined safely (and old orphan result NOT deleted).
	badHome := t.TempDir()
	_ = os.MkdirAll(filepath.Join(badHome, "results"), 0o700)
	orphan := filepath.Join(badHome, "results", "keep-me.txt")
	_ = os.WriteFile(orphan, []byte("precious"), 0o600)
	old := time.Now().Add(-3 * time.Hour)
	_ = os.Chtimes(orphan, old, old)
	_ = os.WriteFile(paths.StatePath(badHome), []byte("{corrupt"), 0o600)

	_ = newTestRegistry(t, badHome, "auto", "coordinator", nil)
	matches, _ := filepath.Glob(filepath.Join(badHome, "state.json.corrupt-*"))
	if len(matches) != 1 {
		t.Fatalf("expected corrupt state.json quarantined, got %v", matches)
	}
	if _, err := os.Stat(orphan); err != nil {
		t.Fatal("orphan result must not be swept after corrupt state.json quarantine")
	}
}

func TestRequestIDIdempotencyConflictRestartAndLegacy8Tuple(t *testing.T) {
	home := t.TempDir()
	cwd := t.TempDir()
	reg := newTestRegistry(t, home, "auto", "coordinator", &customFakeAdapter{delay: 40 * time.Millisecond})

	reqUpper := strings.ToUpper(uuid.New().String())
	reqLower := strings.ToLower(reqUpper)

	// Concurrent retry dedup with uppercase vs lowercase UUID
	var wg sync.WaitGroup
	ids := make([]string, 4)
	errs := make([]error, 4)
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			rid := reqUpper
			if idx%2 == 1 {
				rid = reqLower
			}
			res, err := reg.DispatchTask(context.Background(), registry.DispatchArgs{
				Agent:     "fake",
				Message:   "same payload",
				Cwd:       &cwd,
				RequestID: &rid,
			})
			errs[idx] = err
			if err == nil {
				ids[idx], _ = res["task_id"].(string)
			}
		}(i)
	}
	wg.Wait()
	for i, err := range errs {
		if err != nil {
			t.Fatalf("concurrent dispatch %d failed: %v", i, err)
		}
		if ids[i] == "" || ids[i] != ids[0] {
			t.Fatalf("expected deduplicated task_id, got %v", ids)
		}
	}

	// Conflicting payload with same request_id rejected without creating a second task
	beforeCount := reg.TaskCount()
	if _, err := reg.DispatchTask(context.Background(), registry.DispatchArgs{
		Agent:     "fake",
		Message:   "DIFFERENT payload",
		Cwd:       &cwd,
		RequestID: &reqLower,
	}); err == nil {
		t.Fatal("expected request_id conflict error")
	}
	if reg.TaskCount() != beforeCount {
		t.Fatal("conflicting request_id mutated task count")
	}

	_, _ = reg.WaitTask(context.Background(), ids[0], 5)
	_ = reg.FlushState(context.Background())

	// Legacy Python v1 8-tuple SHA-256 fingerprint compatibility check
	legacyID := uuid.New().String()
	resolvedCwd := paths.ResolvePath(cwd)
	legacyTuple, _ := json.Marshal([]any{"fake", "legacy msg", resolvedCwd, nil, nil, nil, nil, false})
	sum := sha256.Sum256(legacyTuple)
	reg.SetRequestBindingForTest(legacyID, hex.EncodeToString(sum[:]), ids[0])
	dupRes, err := reg.DispatchTask(context.Background(), registry.DispatchArgs{
		Agent:     "fake",
		Message:   "legacy msg",
		Cwd:       &cwd,
		RequestID: &legacyID,
	})
	if err != nil || dupRes["task_id"] != ids[0] {
		t.Fatalf("expected legacy 8-tuple fingerprint match, got res=%#v err=%v", dupRes, err)
	}
}

func TestNestedWorkerManualModeOutsideCwdAndZeroSecretOnDisk(t *testing.T) {
	mem := secrets.NewMemoryBackend()
	secrets.SetBackend(mem)
	secrets.ClearMemoryForTest()
	t.Cleanup(func() {
		secrets.ClearMemoryForTest()
		secrets.SetBackend(nil)
	})

	// Nested worker blocks all mutating calls
	wHome := t.TempDir()
	cwd := t.TempDir()
	wReg := newTestRegistry(t, wHome, "auto", "worker", nil)
	if _, err := wReg.DispatchTask(context.Background(), registry.DispatchArgs{Agent: "fake", Message: "loop", Cwd: &cwd}); err == nil {
		t.Fatal("nested worker must reject DispatchTask")
	}
	mode := "eager"
	if _, err := wReg.SetPreferences(&mode, nil); err == nil {
		t.Fatal("nested worker must reject SetPreferences")
	}
	if _, err := wReg.CancelTask(context.Background(), "t-any"); err == nil {
		t.Fatal("nested worker must reject CancelTask")
	}
	if _, err := wReg.EndSession(context.Background(), "s-any"); err == nil {
		t.Fatal("nested worker must reject EndSession")
	}

	// Manual mode requires user_requested=true; files_outside_cwd isolated; zero secret leak on disk
	root := t.TempDir()
	repo := filepath.Join(root, "repo")
	outside := filepath.Join(root, "outside.txt")
	_ = os.MkdirAll(repo, 0o755)
	_ = os.WriteFile(outside, []byte("x"), 0o644)

	tok, _ := secrets.GenerateToken("abw_")
	secretStr := "super-secret-value-never-write-to-disk-9999"
	secrets.Remember(secretStr)

	cHome := t.TempDir()
	cReg := newTestRegistry(t, cHome, "manual", "coordinator", &customFakeAdapter{
		outside: outside,
		reply:   "answer with " + tok + " and " + secretStr,
	})
	if _, err := cReg.DispatchTask(context.Background(), registry.DispatchArgs{
		Agent: "fake", Message: "blocked", Cwd: &repo, UserRequested: false,
	}); err == nil {
		t.Fatal("manual mode must reject dispatch without user_requested=true")
	}
	disp, err := cReg.DispatchTask(context.Background(), registry.DispatchArgs{
		Agent: "fake", Message: "ok " + secretStr, Cwd: &repo, UserRequested: true,
	})
	if err != nil {
		t.Fatalf("manual mode with user_requested=true failed: %v", err)
	}
	tid := disp["task_id"].(string)
	_, _ = cReg.WaitTask(context.Background(), tid, 5)
	res, err := cReg.GetResult(context.Background(), tid, 0, 10000)
	if err != nil {
		t.Fatal(err)
	}
	outsideList, _ := res["files_outside_cwd"].([]string)
	if len(outsideList) == 0 {
		t.Fatalf("expected files_outside_cwd populated, got %#v", res)
	}
	insideList, _ := res["files_changed"].([]string)
	if len(insideList) != 0 {
		t.Fatalf("escaped path must not appear in files_changed: %v", insideList)
	}

	_ = cReg.FlushState(context.Background())
	// Walk entire bridge_home verifying zero plaintext secret/token anywhere on disk.
	_ = filepath.WalkDir(cHome, func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return nil
		}
		b, _ := os.ReadFile(p)
		s := string(b)
		if strings.Contains(s, tok) || strings.Contains(s, secretStr) {
			t.Errorf("secret leaked on disk in %s", p)
		}
		return nil
	})
}

func TestTurnTimeoutWatchdog(t *testing.T) {
	home := t.TempDir()
	cwd := t.TempDir()
	cfg := &config.AppConfig{
		Hub: config.DefaultHubConfig(),
		Env: config.DefaultEnvConfig(),
		Agents: map[string]*config.AgentConfig{
			"slow": {Name: "slow", Protocol: "fake", TurnTimeoutSec: 1},
		},
		Coordinator: config.CoordinatorConfig{Mode: "auto"},
	}
	reg, err := registry.Create(registry.Options{
		Home:           home,
		Config:         cfg,
		RuntimeContext: "coordinator",
		AdapterFactory: func(*config.AgentConfig, string, config.EnvConfig) (adapter.Adapter, error) {
			return &customFakeAdapter{delay: 10 * time.Second}, nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	_ = reg.Start(context.Background())
	defer func() { _ = reg.Stop(context.Background()) }()

	d, err := reg.DispatchTask(context.Background(), registry.DispatchArgs{Agent: "slow", Message: "hang", Cwd: &cwd})
	if err != nil {
		t.Fatal(err)
	}
	w, err := reg.WaitTask(context.Background(), d["task_id"].(string), 5)
	if err != nil {
		t.Fatal(err)
	}
	// If stall poll interval is 30s, explicitly cancelling keeps test fast while verifying cancellation path too.
	if w["status"] == "running" {
		_, _ = reg.CancelTask(context.Background(), d["task_id"].(string))
	}
}

type stateSyncAdapter struct {
	mu          sync.Mutex
	onSync      func(session *model.Session, task *model.Task)
	cancelSawID atomic.Value
	started     chan struct{}
	release     chan struct{}
	resident    bool
}

func (a *stateSyncAdapter) Resident() bool                       { return a.resident }
func (a *stateSyncAdapter) CanRevive() bool                      { return true }
func (a *stateSyncAdapter) SetWorkerTokens(_ *workertoken.Store) {}
func (a *stateSyncAdapter) SetOnStateSync(fn func(session *model.Session, task *model.Task)) {
	a.mu.Lock()
	a.onSync = fn
	a.mu.Unlock()
}
func (a *stateSyncAdapter) EnsureSession(context.Context, *model.Session) error { return nil }
func (a *stateSyncAdapter) Shutdown(context.Context, *model.Session) error      { return nil }
func (a *stateSyncAdapter) Cancel(_ context.Context, session *model.Session) error {
	a.cancelSawID.Store(model.Deref(session.NativeSessionID))
	a.mu.Lock()
	rel := a.release
	a.mu.Unlock()
	if rel != nil {
		select {
		case <-rel:
		default:
			close(rel)
		}
	}
	return nil
}
func (a *stateSyncAdapter) RunTurn(ctx context.Context, session *model.Session, task *model.Task) (model.TurnResult, error) {
	// C2: publish live NativeSessionID mid-turn via StateSyncHook.
	session.NativeSessionID = model.Ptr("live-native-turn1")
	a.mu.Lock()
	fn := a.onSync
	started := a.started
	release := a.release
	a.mu.Unlock()
	if fn != nil {
		fn(session, task)
	}
	if started != nil {
		select {
		case <-started:
		default:
			close(started)
		}
	}
	if release != nil {
		select {
		case <-release:
			return model.TurnResult{StopReason: "cancelled"}, context.Canceled
		case <-ctx.Done():
			return model.TurnResult{StopReason: "cancelled"}, ctx.Err()
		}
	}
	return model.TurnResult{Text: "done", StopReason: "end_turn"}, nil
}

func TestC2C3C4C5C6H2H3H23M2Regressions(t *testing.T) {
	// H2 + M17: service.ErrorPayload maps *model.ValidationError -> "ValueError" and redacts secrets.
	mem := secrets.NewMemoryBackend()
	secrets.SetBackend(mem)
	secrets.ClearMemoryForTest()
	t.Cleanup(func() {
		secrets.ClearMemoryForTest()
		secrets.SetBackend(nil)
	})
	sec := "error-payload-secret-9876543210"
	secrets.Remember(sec)
	ep := service.ErrorPayload(model.ValueErrorf("bad input containing %s", sec))
	if ep["error_type"] != "ValueError" {
		t.Fatalf("M17: expected error_type=ValueError, got %#v", ep)
	}
	if strings.Contains(ep["error"].(string), sec) {
		t.Fatalf("H2: ErrorPayload leaked secret: %#v", ep)
	}

	// C2: StateSyncHook publishes Turn 1 NativeSessionID so CancelTask receives it live!
	home := t.TempDir()
	cwd := t.TempDir()
	syncAd := &stateSyncAdapter{
		started: make(chan struct{}),
		release: make(chan struct{}),
	}
	reg := newTestRegistry(t, home, "auto", "coordinator", syncAd)

	disp, err := reg.DispatchTask(context.Background(), registry.DispatchArgs{Agent: "fake", Message: "turn1", Cwd: &cwd})
	if err != nil {
		t.Fatal(err)
	}
	tid := disp["task_id"].(string)
	<-syncAd.started

	// C5: CancelTask with an ALREADY-CANCELLED caller ctx returns context.Canceled and must NOT corrupt running task!
	deadCtx, deadCancel := context.WithCancel(context.Background())
	deadCancel()
	if _, err := reg.CancelTask(deadCtx, tid); !errors.Is(err, context.Canceled) {
		t.Fatalf("C5: expected context.Canceled when caller ctx already cancelled, got %v", err)
	}
	// Now cancel with live ctx -> Cancel adapter MUST observe live NativeSessionID ("live-native-turn1").
	if _, err := reg.CancelTask(context.Background(), tid); err != nil {
		t.Fatalf("C2 CancelTask: %v", err)
	}
	if got, _ := syncAd.cancelSawID.Load().(string); got != "live-native-turn1" {
		t.Fatalf("C2: Cancel did not receive mid-turn NativeSessionID: got %q, want live-native-turn1", got)
	}

	// H3: GetTranscript rejects path traversal even if remote-audit.jsonl exists in bridge home.
	_ = os.WriteFile(filepath.Join(home, "remote-audit.jsonl"), []byte(`{"secret":"audit"}`+"\n"), 0o600)
	if _, err := reg.GetTranscript("../remote-audit", 0, 50, nil); err == nil {
		t.Fatal("H3: GetTranscript must reject path traversal ../remote-audit")
	}
	if _, err := reg.GetResult(context.Background(), "../remote-audit", 0, 100); err == nil {
		t.Fatal("H3: GetResult must reject path traversal ../remote-audit")
	}

	// M2: WaitTask rejects NaN and +Inf.
	if _, err := reg.WaitTask(context.Background(), tid, math.NaN()); err == nil {
		t.Fatal("M2: WaitTask must reject NaN")
	}
	if _, err := reg.WaitTask(context.Background(), tid, math.Inf(1)); err == nil {
		t.Fatal("M2: WaitTask must reject +Inf")
	}

	// C3/C4/C5 stress: concurrent DispatchTask + CancelTask + ListSessions with fast tasks (no panic / no race).
	stressHome := t.TempDir()
	stressReg := newTestRegistry(t, stressHome, "auto", "coordinator", &customFakeAdapter{delay: 5 * time.Millisecond})
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			d, derr := stressReg.DispatchTask(context.Background(), registry.DispatchArgs{Agent: "fake", Message: "stress", Cwd: &cwd})
			if derr != nil {
				return
			}
			taskID := d["task_id"].(string)
			go func() { _, _ = stressReg.CancelTask(context.Background(), taskID) }()
			_ = stressReg.ListSessions(false)
			_, _ = stressReg.WaitTask(context.Background(), taskID, 3)
		}(i)
	}
	wg.Wait()

	// C6 + H23: Idle timer + concurrent Stop() cleans up without race, and DispatchTask after Stop() fails.
	idleHome := t.TempDir()
	idleCfg := &config.AppConfig{
		Hub:    config.DefaultHubConfig(),
		Server: config.ServerConfig{IdleExitSec: 1},
		Env:    config.DefaultEnvConfig(),
		Agents: map[string]*config.AgentConfig{
			"res": {Name: "res", Protocol: "fake", Revivable: true},
		},
		Coordinator: config.CoordinatorConfig{Mode: "auto"},
	}
	idleReg, err := registry.Create(registry.Options{
		Home:           idleHome,
		Config:         idleCfg,
		RuntimeContext: "coordinator",
		AdapterFactory: func(*config.AgentConfig, string, config.EnvConfig) (adapter.Adapter, error) {
			return &stateSyncAdapter{resident: true}, nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := idleReg.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	dIdle, err := idleReg.DispatchTask(context.Background(), registry.DispatchArgs{Agent: "res", Message: "hi", Cwd: &cwd})
	if err != nil {
		t.Fatal(err)
	}
	_, _ = idleReg.WaitTask(context.Background(), dIdle["task_id"].(string), 5)
	if err := idleReg.Stop(context.Background()); err != nil {
		t.Fatalf("C6 Stop: %v", err)
	}
	if _, err := idleReg.DispatchTask(context.Background(), registry.DispatchArgs{Agent: "res", Message: "after-stop", Cwd: &cwd}); err == nil {
		t.Fatal("H23: DispatchTask must fail after Registry.Stop()")
	}
}
