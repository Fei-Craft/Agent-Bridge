package transcript_test

import (
	"os"
	"strings"
	"testing"
	"time"

	"github.com/Fei-Craft/Agent-Bridge/go-v2/internal/paths"
	"github.com/Fei-Craft/Agent-Bridge/go-v2/internal/transcript"
)

func TestTranscriptBufferFlushWorkerActivityAndLargeLines(t *testing.T) {
	home := t.TempDir()
	sid := "sess-test-1"
	t.Cleanup(func() { transcript.ForgetSession(sid, home) })

	transcript.MarkWorkerActivity(sid, home)
	time.Sleep(25 * time.Millisecond)

	// Bookkeeping events must NOT reset the worker silence clock.
	beforeSilence, ok := transcript.WorkerSilence(sid, home)
	if !ok || beforeSilence < 20*time.Millisecond {
		t.Fatalf("expected >=20ms silence, got %v (ok=%v)", beforeSilence, ok)
	}
	transcript.AppendEvent(sid, "prompt_sent", map[string]any{"text": "hi"}, home)
	transcript.AppendEvent(sid, "permission", map[string]any{"decision": "allow_once"}, home)
	afterBookkeeping, _ := transcript.WorkerSilence(sid, home)
	if afterBookkeeping < beforeSilence {
		t.Fatalf("bookkeeping event reset worker silence clock: before=%v after=%v", beforeSilence, afterBookkeeping)
	}

	// Worker output resets worker silence clock.
	bigText := strings.Repeat("x", 1_200_000) // > 1 MiB single line
	transcript.AppendEvent(sid, "message_chunk", map[string]any{"text": bigText}, home)
	afterWorker, _ := transcript.WorkerSilence(sid, home)
	if afterWorker > beforeSilence {
		t.Fatalf("worker message_chunk did not reset silence clock: before=%v after=%v", beforeSilence, afterWorker)
	}

	if err := transcript.FlushSession(sid, home); err != nil {
		t.Fatalf("FlushSession: %v", err)
	}
	events := transcript.ReadEvents(sid, home)
	if len(events) != 3 {
		t.Fatalf("expected 3 events, got %d", len(events))
	}
	data := events[2]["data"].(map[string]any)
	if got := data["text"].(string); len(got) != len(bigText) {
		t.Fatalf("large line truncated: got %d want %d", len(got), len(bigText))
	}
}

func TestReadEventsTailDiscardsPartialLineAndPageBudget(t *testing.T) {
	home := t.TempDir()
	sid := "sess-tail"
	t.Cleanup(func() { transcript.ForgetSession(sid, home) })

	for i := 0; i < 40; i++ {
		transcript.AppendEvent(sid, "message_chunk", map[string]any{
			"idx":  i,
			"text": strings.Repeat("a", 500),
		}, home)
	}
	if err := transcript.FlushPending(home); err != nil {
		t.Fatal(err)
	}
	st, err := os.Stat(paths.TranscriptPath(sid, home))
	if err != nil || st.Size() < 10000 {
		t.Fatalf("unexpected transcript file stat: %v %v", st, err)
	}

	tail := transcript.ReadEventsTail(sid, home, 3000)
	if len(tail) == 0 || len(tail) >= 40 {
		t.Fatalf("expected partial tail slice, got %d events", len(tail))
	}
	// Ensure last event is intact (idx == 39)
	lastData := tail[len(tail)-1]["data"].(map[string]any)
	if idx := lastData["idx"].(float64); int(idx) != 39 {
		t.Fatalf("expected last event idx=39, got %v", idx)
	}

	all := transcript.ReadEvents(sid, home)
	page, err := transcript.PageEvents(all, 0, 50, nil, 8000)
	if err != nil {
		t.Fatalf("PageEvents: %v", err)
	}
	evs := page["events"].([]map[string]any)
	if len(evs) == 0 || len(evs) >= len(all) {
		t.Fatalf("expected 8000-byte budget to cap page, got %d of %d", len(evs), len(all))
	}
	if hasMore, _ := page["has_more"].(bool); !hasMore {
		t.Fatal("expected has_more=true when capped by byte budget")
	}

	// Kind filtering
	transcript.AppendEvent(sid, "tool_call", map[string]any{"title": "read"}, home)
	all = transcript.ReadEvents(sid, home)
	filtered, err := transcript.PageEvents(all, 0, 50, []string{"tool_call"}, 8000)
	if err != nil {
		t.Fatalf("PageEvents filtered: %v", err)
	}
	fevs := filtered["events"].([]map[string]any)
	if len(fevs) != 1 {
		t.Fatalf("expected 1 tool_call event, got %d", len(fevs))
	}
}
