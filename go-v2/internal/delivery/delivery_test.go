package delivery_test

import (
	"context"
	"crypto/tls"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Fei-Craft/Agent-Bridge/go-v2/internal/delivery"
	"github.com/Fei-Craft/Agent-Bridge/go-v2/internal/model"
	"github.com/Fei-Craft/Agent-Bridge/go-v2/internal/secrets"
)

func TestIsPublicAddrSSRFMatrix(t *testing.T) {
	blocked := []string{
		"127.0.0.1",
		"127.0.0.2",
		"::1",
		"10.0.0.1",
		"172.16.0.1",
		"192.168.1.1",
		"100.64.0.1",
		"100.127.255.254",
		"169.254.169.254",
		"::ffff:127.0.0.1",
		"::ffff:10.0.0.1",
		"::ffff:169.254.169.254",
		"fe80::1%eth0",
		"fc00::1",
		"fd12:3456::1",
		"224.0.0.1",
		"ff02::1",
		"0.0.0.0",
		"::",
		// H1 additional special/transition ranges:
		"::127.0.0.1",        // deprecated IPv4-compatible IPv6
		"::10.0.0.1",         // deprecated IPv4-compatible IPv6
		"2002:7f00:1::1",     // 6to4 encoding 127.0.0.1
		"2002:0a00:1::1",     // 6to4 encoding 10.0.0.1
		"2001::1",            // Teredo 2001::/32
		"fec0::1",            // deprecated site-local fec0::/10
		"3fff::1",            // RFC 9637 documentation 3fff::/20
		"64:ff9b::127.0.0.1", // NAT64 well-known prefix
		"192.88.99.1",        // deprecated 6to4 relay anycast
		"198.18.0.1",         // RFC 2544 benchmarking
		"240.0.0.1",          // reserved 240.0.0.0/4
	}
	for _, s := range blocked {
		addr, err := netip.ParseAddr(s)
		if err != nil {
			t.Fatalf("parse %q: %v", s, err)
		}
		if delivery.IsPublicAddr(addr) {
			t.Errorf("SSRF bypass: %q reported as public", s)
		}
	}
	for _, s := range []string{"93.184.216.34", "1.1.1.1", "2606:4700:4700::1111", "2606:2800:220:1:248:1893:25c8:1946"} {
		if !delivery.IsPublicAddr(netip.MustParseAddr(s)) {
			t.Errorf("public addr %q falsely blocked", s)
		}
	}
}

func TestValidateCallbackRejectsUnsafeURLs(t *testing.T) {
	ctx := context.Background()
	publicResolver := func(_ context.Context, _ string) ([]netip.Addr, error) {
		return []netip.Addr{netip.MustParseAddr("93.184.216.34")}, nil
	}
	privateResolver := func(_ context.Context, _ string) ([]netip.Addr, error) {
		return []netip.Addr{netip.MustParseAddr("127.0.0.1")}, nil
	}
	mixedResolver := func(_ context.Context, _ string) ([]netip.Addr, error) {
		return []netip.Addr{netip.MustParseAddr("93.184.216.34"), netip.MustParseAddr("10.0.0.5")}, nil
	}
	zoneResolver := func(_ context.Context, _ string) ([]netip.Addr, error) {
		return []netip.Addr{netip.MustParseAddr("fe80::1%eth0")}, nil
	}

	good := "https://hooks.example.com/cb"
	if err := delivery.ValidateCallback(ctx, &good, nil, false, publicResolver); err != nil {
		t.Fatalf("expected valid public HTTPS callback, got %v", err)
	}
	if err := delivery.ValidateCallback(ctx, &good, nil, false, privateResolver); err == nil {
		t.Fatal("expected loopback resolution rejected")
	}
	if err := delivery.ValidateCallback(ctx, &good, nil, false, mixedResolver); err == nil {
		t.Fatal("expected mixed public+private resolution rejected")
	}
	if err := delivery.ValidateCallback(ctx, &good, nil, false, zoneResolver); err == nil {
		t.Fatal("expected IPv6 zone address rejected")
	}
	for _, bad := range []string{
		"http://hooks.example.com/cb",
		"https://user:pass@hooks.example.com/cb",
		"https://hooks.example.com/cb#frag",
		"ftp://hooks.example.com/cb",
		"https://127.0.0.1/cb",
		"https://[::ffff:127.0.0.1]/cb",
	} {
		u := bad
		if err := delivery.ValidateCallback(ctx, &u, nil, false, publicResolver); err == nil {
			t.Errorf("expected invalid callback URL %q rejected", bad)
		}
	}
	// Non-loopback HTTP still blocked even when allowInsecure=true.
	plainPublic := "http://hooks.example.com/cb"
	if err := delivery.ValidateCallback(ctx, &plainPublic, nil, true, publicResolver); err == nil {
		t.Fatal("expected non-loopback HTTP rejected even when allowInsecure=true")
	}
	short := "too-short"
	if err := delivery.ValidateCallback(ctx, &good, &short, false, publicResolver); err == nil {
		t.Fatal("expected secret < 32 chars rejected")
	}
}

type fakeHost struct {
	mu            sync.Mutex
	home          string
	allowInsecure bool
	tasks         map[string]*model.Task
	sessions      map[string]*model.Session
	dispatched    []string
}

func (h *fakeHost) Home() string                 { return h.home }
func (h *fakeHost) AllowInsecureCallbacks() bool { return h.allowInsecure }
func (h *fakeHost) SnapshotTasks() []*model.Task {
	h.mu.Lock()
	defer h.mu.Unlock()
	out := make([]*model.Task, 0, len(h.tasks))
	for _, t := range h.tasks {
		out = append(out, t.Clone())
	}
	return out
}
func (h *fakeHost) IsTaskDone(taskID string) bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	t := h.tasks[taskID]
	return t != nil && t.Status.IsTerminal()
}
func (h *fakeHost) GetSession(id string) *model.Session {
	h.mu.Lock()
	defer h.mu.Unlock()
	if s := h.sessions[id]; s != nil {
		return s.Clone()
	}
	return nil
}
func (h *fakeHost) SessionBusy(_ string) bool { return false }
func (h *fakeHost) GetResultPayload(_ context.Context, taskID string) (map[string]any, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	t := h.tasks[taskID]
	return map[string]any{
		"task_id":     t.TaskID,
		"session_id":  t.SessionID,
		"agent":       t.Agent,
		"status":      string(t.Status),
		"result_text": "done-payload",
	}, nil
}
func (h *fakeHost) DispatchNotification(_ context.Context, session *model.Session, message, sourceTaskID string) (string, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if s := h.sessions[session.SessionID]; s != nil {
		if s.NotificationReceipts == nil {
			s.NotificationReceipts = map[string]string{}
		}
		if existing, ok := s.NotificationReceipts[sourceTaskID]; ok {
			return existing, nil
		}
		s.NotificationReceipts[sourceTaskID] = "notif-task-1"
	}
	h.dispatched = append(h.dispatched, session.SessionID+":"+sourceTaskID+":"+message)
	return "notif-task-1", nil
}
func (h *fakeHost) UpdateCallerDelivery(taskID string, status map[string]any) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if t := h.tasks[taskID]; t != nil {
		cp := make(map[string]any, len(status))
		for k, v := range status {
			cp[k] = v
		}
		t.CallerDelivery = cp
	}
}
func (h *fakeHost) UpdateCallbackDelivery(taskID string, mutate func(m map[string]any)) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if t := h.tasks[taskID]; t != nil {
		if t.CallbackDelivery == nil {
			t.CallbackDelivery = map[string]any{}
		}
		mutate(t.CallbackDelivery)
	}
}
func (h *fakeHost) Save()                           {}
func (h *fakeHost) FlushState(context.Context) bool { return true }

func (h *fakeHost) cbStatus(taskID string) (string, string, int) {
	h.mu.Lock()
	defer h.mu.Unlock()
	t := h.tasks[taskID]
	if t == nil || t.CallbackDelivery == nil {
		return "", "", 0
	}
	st, _ := t.CallbackDelivery["status"].(string)
	er, _ := t.CallbackDelivery["error"].(string)
	att, _ := t.CallbackDelivery["attempts"].(int)
	return st, er, att
}

func (h *fakeHost) callerStatus(taskID string) string {
	h.mu.Lock()
	defer h.mu.Unlock()
	t := h.tasks[taskID]
	if t == nil || t.CallerDelivery == nil {
		return ""
	}
	st, _ := t.CallerDelivery["status"].(string)
	return st
}

func TestPinnedIPSNIHostHMACAndMissingSecretAndRedirect(t *testing.T) {
	mem := secrets.NewMemoryBackend()
	secrets.SetBackend(mem)
	secrets.ClearMemoryForTest()
	t.Cleanup(func() {
		secrets.ClearMemoryForTest()
		secrets.SetBackend(nil)
	})

	var mu sync.Mutex
	var gotSNI, gotHost, gotTask, gotTS, gotSig string
	var gotBody []byte
	returnRedirect := false

	tlsSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		redir := returnRedirect
		mu.Unlock()
		if redir {
			http.Redirect(w, r, "https://evil.example/", http.StatusFound)
			return
		}
		body, _ := io.ReadAll(r.Body)
		mu.Lock()
		if r.TLS != nil {
			gotSNI = r.TLS.ServerName
		}
		gotHost = r.Host
		gotTask = r.Header.Get("X-Agent-Bridge-Task")
		gotTS = r.Header.Get("X-Agent-Bridge-Timestamp")
		gotSig = r.Header.Get("X-Agent-Bridge-Signature")
		gotBody = body
		mu.Unlock()
		w.WriteHeader(http.StatusOK)
	}))
	defer tlsSrv.Close()

	srvURL, _ := url.Parse(tlsSrv.URL)
	port := srvURL.Port()
	cbURL := "https://callback.example.test:" + port + "/webhook"

	home := t.TempDir()
	secretVal := "super-strong-hmac-signing-secret-0123456789abcdef"

	task := &model.Task{
		TaskID:           "t-hmac",
		SessionID:        "s-1",
		Agent:            "fake",
		Status:           model.TaskCompleted,
		CallbackURL:      &cbURL,
		CallbackSigned:   true,
		CallbackDelivery: map[string]any{"status": "pending", "attempts": 0},
	}
	host := &fakeHost{
		home:          home,
		allowInsecure: true,
		tasks:         map[string]*model.Task{"t-hmac": task},
		sessions:      map[string]*model.Session{},
	}

	eng := delivery.NewEngine(host)
	eng.SetRetryBase(20 * time.Millisecond)
	eng.SetResolver(func(_ context.Context, h string) ([]netip.Addr, error) {
		if h == "callback.example.test" {
			return []netip.Addr{netip.MustParseAddr("127.0.0.1")}, nil
		}
		return nil, nil
	})
	// Test-only cert verification skip for httptest's 127.0.0.1 leaf while validating ServerName pinning.
	eng.SetTLSConfig(&tls.Config{InsecureSkipVerify: true})
	eng.StoreSecret("t-hmac", secretVal)
	eng.Start()
	defer eng.Stop()

	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if st, _, _ := host.cbStatus("t-hmac"); st == "delivered" || st == "failed" {
			break
		}
		time.Sleep(15 * time.Millisecond)
	}
	if st, er, _ := host.cbStatus("t-hmac"); st != "delivered" {
		t.Fatalf("expected callback delivered, got status=%q err=%q", st, er)
	}
	mu.Lock()
	if gotSNI != "callback.example.test" {
		t.Errorf("TLS SNI ServerName = %q, want callback.example.test", gotSNI)
	}
	if gotHost != "callback.example.test:"+port {
		t.Errorf("Host header = %q, want callback.example.test:%s", gotHost, port)
	}
	wantSig := delivery.ComputeSignature(secretVal, gotTS, gotTask, gotBody)
	if gotTask != "t-hmac" || gotSig != wantSig || !strings.HasPrefix(gotSig, "sha256=") {
		t.Errorf("HMAC signature mismatch: task=%q got=%q want=%q", gotTask, gotSig, wantSig)
	}
	mu.Unlock()

	// Missing secret after restart MUST fail with secret_unavailable_after_restart (never send unsigned).
	t2 := &model.Task{
		TaskID:           "t-missing-secret",
		SessionID:        "s-1",
		Agent:            "fake",
		Status:           model.TaskCompleted,
		CallbackURL:      &cbURL,
		CallbackSigned:   true,
		CallbackDelivery: map[string]any{"status": "pending", "attempts": 0},
	}
	host.mu.Lock()
	host.tasks[t2.TaskID] = t2
	host.mu.Unlock()
	eng.Wake()
	deadline = time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if st, _, _ := host.cbStatus("t-missing-secret"); st == "failed" {
			break
		}
		time.Sleep(15 * time.Millisecond)
	}
	if st, er, _ := host.cbStatus("t-missing-secret"); st != "failed" || er != "secret_unavailable_after_restart" {
		t.Fatalf("expected secret_unavailable_after_restart, got status=%q err=%q", st, er)
	}

	// Redirect (302) must NOT be followed and must fail delivery.
	mu.Lock()
	returnRedirect = true
	mu.Unlock()
	t3 := &model.Task{
		TaskID:           "t-redir",
		SessionID:        "s-1",
		Agent:            "fake",
		Status:           model.TaskCompleted,
		CallbackURL:      &cbURL,
		CallbackSigned:   false,
		CallbackDelivery: map[string]any{"status": "pending", "attempts": 0},
	}
	host.mu.Lock()
	host.tasks[t3.TaskID] = t3
	host.mu.Unlock()
	eng.Wake()
	deadline = time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if _, _, att := host.cbStatus("t-redir"); att >= 1 {
			break
		}
		time.Sleep(15 * time.Millisecond)
	}
	if st, _, _ := host.cbStatus("t-redir"); st == "delivered" {
		t.Fatal("redirect response must never count as delivered")
	}

	// Event-driven notify_caller wakes immediately and deduplicates via NotificationReceipts.
	caller := &model.Session{
		SessionID:            "caller-1",
		Agent:                "fake",
		ProcState:            model.ProcReady,
		NotificationReceipts: map[string]string{},
	}
	t4 := &model.Task{
		TaskID:          "t-notify",
		SessionID:       "s-child",
		Agent:           "fake",
		Status:          model.TaskCompleted,
		NotifyCaller:    true,
		CallerSessionID: model.Ptr("caller-1"),
		CallerDelivery:  map[string]any{"status": "pending"},
	}
	host.mu.Lock()
	host.sessions["caller-1"] = caller
	host.tasks[t4.TaskID] = t4
	host.mu.Unlock()
	eng.Wake()
	deadline = time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if host.callerStatus("t-notify") == "delivered" {
			break
		}
		time.Sleep(15 * time.Millisecond)
	}
	host.mu.Lock()
	if host.tasks["t-notify"].CallerDelivery["status"] != "delivered" || len(host.dispatched) != 1 {
		t.Fatalf("notify_caller failed: status=%v dispatched=%v", host.tasks["t-notify"].CallerDelivery, host.dispatched)
	}
	// Reset to pending; NotificationReceipts deduplicates without a second dispatch.
	host.tasks["t-notify"].CallerDelivery = map[string]any{"status": "pending"}
	host.mu.Unlock()
	eng.Wake()
	time.Sleep(80 * time.Millisecond)
	host.mu.Lock()
	if len(host.dispatched) != 1 {
		t.Fatalf("expected receipt deduplication, got %d dispatches", len(host.dispatched))
	}
	host.mu.Unlock()
}
