package transcript

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/Fei-Craft/Agent-Bridge/go-v2/internal/model"
	"github.com/Fei-Craft/Agent-Bridge/go-v2/internal/paths"
	"github.com/Fei-Craft/Agent-Bridge/go-v2/internal/secrets"
)

const (
	PageByteBudget  = 8000
	BufferByteLimit = 64 * 1024
	MaxPendingBytes = 4 * 1024 * 1024
	BufferMaxAge    = 30 * time.Second
	parseCacheMax   = 4
)

// WorkerActivityTypes represent bytes originating from the worker itself (resetting the stall clock).
var WorkerActivityTypes = map[string]bool{
	"cloud_status":     true,
	"message_chunk":    true,
	"thought_chunk":    true,
	"tool_call":        true,
	"tool_call_update": true,
	"plan":             true,
	"raw":              true,
}

// fileState holds per-transcript-file state.
// Lock order invariant: ioMu -> mu (never acquire ioMu while holding mu).
type fileState struct {
	ioMu           sync.Mutex // serializes disk flush, ReadEvents/Tail, and ForgetSession per file
	lines          []byte
	firstPendingAt time.Time
	flushGen       uint64
}

type cacheKey struct {
	size       int64
	mtimeNS    int64
	pendingLen int
	flushGen   uint64
}

type cacheEntry struct {
	key    cacheKey
	events []map[string]any
}

var (
	mu         sync.Mutex
	files      = map[string]*fileState{}
	activity   = map[string]time.Time{}
	parseCache = map[string]cacheEntry{}
	cacheOrder []string
)

func getFileState(p string) *fileState {
	mu.Lock()
	fs := files[p]
	if fs == nil {
		fs = &fileState{}
		files[p] = fs
	}
	mu.Unlock()
	return fs
}

func appendBatch(p string, data []byte) error {
	if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
		return err
	}
	f, err := os.OpenFile(p, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return err
	}
	_, werr := f.Write(data)
	cerr := f.Close()
	if werr != nil {
		return werr
	}
	return cerr
}

func evictCacheLocked(p string) {
	delete(parseCache, p)
	for i, k := range cacheOrder {
		if k == p {
			cacheOrder = append(cacheOrder[:i], cacheOrder[i+1:]...)
			break
		}
	}
}

func flushFile(p string, fs *fileState) error {
	fs.ioMu.Lock()
	defer fs.ioMu.Unlock()

	mu.Lock()
	if len(fs.lines) == 0 {
		mu.Unlock()
		return nil
	}
	batch := make([]byte, len(fs.lines))
	copy(batch, fs.lines)
	mu.Unlock()

	if err := appendBatch(p, batch); err != nil {
		return err
	}

	mu.Lock()
	if len(fs.lines) >= len(batch) {
		remaining := copy(fs.lines, fs.lines[len(batch):])
		fs.lines = fs.lines[:remaining]
	} else {
		fs.lines = fs.lines[:0]
	}
	if len(fs.lines) == 0 {
		fs.firstPendingAt = time.Time{}
	} else {
		fs.firstPendingAt = time.Now()
	}
	fs.flushGen++
	evictCacheLocked(p)
	mu.Unlock()
	return nil
}

// AppendEvent redacts data, buffers a JSONL transcript line, updates the worker
// activity clock if appropriate, and flushes on size/age/terminal boundaries.
func AppendEvent(sessionID, eventType string, data map[string]any, home string) model.TranscriptEvent {
	if data == nil {
		data = map[string]any{}
	}
	redacted := secrets.RedactMap(data)
	if redacted == nil {
		redacted = map[string]any{}
	}
	ev := model.TranscriptEvent{
		TS:   model.ISO(),
		Type: eventType,
		Data: redacted,
	}
	var lineBuf bytes.Buffer
	enc := json.NewEncoder(&lineBuf)
	enc.SetEscapeHTML(false)
	_ = enc.Encode(ev)
	line := lineBuf.Bytes()

	p := paths.TranscriptPath(sessionID, home)
	now := time.Now()
	mu.Lock()
	fs := files[p]
	if fs == nil {
		fs = &fileState{}
		files[p] = fs
	}
	if len(fs.lines) == 0 {
		fs.firstPendingAt = now
	}
	fs.lines = append(fs.lines, line...)
	// Bound memory growth if disk flushes repeatedly fail.
	if len(fs.lines) > MaxPendingBytes {
		excess := len(fs.lines) - MaxPendingBytes
		if nl := bytes.IndexByte(fs.lines[excess:], '\n'); nl >= 0 {
			drop := excess + nl + 1
			remaining := copy(fs.lines, fs.lines[drop:])
			fs.lines = fs.lines[:remaining]
		} else {
			fs.lines = fs.lines[:0]
		}
	}
	aged := !fs.firstPendingAt.IsZero() && now.Sub(fs.firstPendingAt) >= BufferMaxAge
	terminal := eventType == "turn_end" || eventType == "error"
	if WorkerActivityTypes[eventType] {
		activity[p] = now
	}
	shouldFlush := len(fs.lines) >= BufferByteLimit || aged || terminal
	mu.Unlock()

	if shouldFlush {
		if err := flushFile(p, fs); err != nil {
			slog.Warn("could not flush transcript", "path", p, "error", err)
		}
	}
	return ev
}

func MarkWorkerActivity(sessionID, home string) {
	p := paths.TranscriptPath(sessionID, home)
	mu.Lock()
	activity[p] = time.Now()
	mu.Unlock()
}

func WorkerSilence(sessionID, home string) (time.Duration, bool) {
	p := paths.TranscriptPath(sessionID, home)
	mu.Lock()
	ts, ok := activity[p]
	mu.Unlock()
	if !ok {
		return 0, false
	}
	return time.Since(ts), true
}

func ForgetWorkerActivity(sessionID, home string) {
	p := paths.TranscriptPath(sessionID, home)
	mu.Lock()
	delete(activity, p)
	mu.Unlock()
}

func ForgetSession(sessionID, home string) {
	p := paths.TranscriptPath(sessionID, home)
	fs := getFileState(p)
	fs.ioMu.Lock()
	defer fs.ioMu.Unlock()

	mu.Lock()
	delete(activity, p)
	fs.lines = nil
	fs.firstPendingAt = time.Time{}
	fs.flushGen++
	evictCacheLocked(p)
	delete(files, p)
	mu.Unlock()

	if err := os.Remove(p); err != nil && !errors.Is(err, os.ErrNotExist) {
		slog.Warn("could not remove pruned transcript", "path", p, "error", err)
	}
}

func FlushPending(home string) error {
	var root string
	if home != "" {
		root = filepath.Join(home, "transcripts")
	}
	type item struct {
		path string
		fs   *fileState
	}
	mu.Lock()
	var todo []item
	for p, fs := range files {
		if root != "" && filepath.Dir(p) != root {
			continue
		}
		if len(fs.lines) > 0 {
			todo = append(todo, item{path: p, fs: fs})
		}
	}
	mu.Unlock()

	var firstErr error
	for _, it := range todo {
		if err := flushFile(it.path, it.fs); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	return firstErr
}

func FlushSession(sessionID, home string) error {
	p := paths.TranscriptPath(sessionID, home)
	mu.Lock()
	fs := files[p]
	mu.Unlock()
	if fs == nil {
		return nil
	}
	return flushFile(p, fs)
}

func parseJSONLLines(r io.Reader) []map[string]any {
	events := []map[string]any{}
	br := bufio.NewReaderSize(r, 64*1024)
	for {
		line, err := br.ReadBytes('\n')
		trimmed := bytes.TrimSpace(line)
		if len(trimmed) > 0 {
			var obj map[string]any
			if jerr := json.Unmarshal(trimmed, &obj); jerr == nil && obj != nil {
				events = append(events, obj)
			}
		}
		if err != nil {
			break
		}
	}
	return events
}

// ReadEvents parses a full session transcript (persisted + unflushed buffer), using an LRU cache.
func ReadEvents(sessionID, home string) []map[string]any {
	p := paths.TranscriptPath(sessionID, home)
	fs := getFileState(p)
	fs.ioMu.Lock()
	defer fs.ioMu.Unlock()

	mu.Lock()
	var pending []byte
	if len(fs.lines) > 0 {
		pending = make([]byte, len(fs.lines))
		copy(pending, fs.lines)
	}
	gen := fs.flushGen
	mu.Unlock()

	st, err := os.Stat(p)
	var key cacheKey
	if err == nil && !st.IsDir() {
		key = cacheKey{size: st.Size(), mtimeNS: st.ModTime().UnixNano(), pendingLen: len(pending), flushGen: gen}
	} else {
		if len(pending) == 0 {
			return []map[string]any{}
		}
		key = cacheKey{pendingLen: len(pending), flushGen: gen}
	}

	mu.Lock()
	if cached, ok := parseCache[p]; ok && cached.key == key {
		mu.Unlock()
		return cached.events
	}
	mu.Unlock()

	var readers []io.Reader
	var f *os.File
	if err == nil && !st.IsDir() {
		f, _ = os.Open(p)
		if f != nil {
			defer func() { _ = f.Close() }()
			readers = append(readers, f)
		}
	}
	if len(pending) > 0 {
		readers = append(readers, bytes.NewReader(pending))
	}
	events := parseJSONLLines(io.MultiReader(readers...))

	mu.Lock()
	if fs.flushGen == gen {
		if _, exists := parseCache[p]; !exists {
			if len(cacheOrder) >= parseCacheMax {
				oldest := cacheOrder[0]
				cacheOrder = cacheOrder[1:]
				delete(parseCache, oldest)
			}
			cacheOrder = append(cacheOrder, p)
		}
		parseCache[p] = cacheEntry{key: key, events: events}
	}
	mu.Unlock()
	return events
}

// ReadEventsTail parses only the last maxBytes bytes of a transcript (default 16384).
func ReadEventsTail(sessionID, home string, maxBytes int64) []map[string]any {
	if maxBytes < 1 {
		maxBytes = 16384
	}
	p := paths.TranscriptPath(sessionID, home)
	fs := getFileState(p)
	fs.ioMu.Lock()
	defer fs.ioMu.Unlock()

	mu.Lock()
	var pending []byte
	if len(fs.lines) > 0 {
		pending = make([]byte, len(fs.lines))
		copy(pending, fs.lines)
	}
	mu.Unlock()

	st, err := os.Stat(p)
	fileExists := err == nil && !st.IsDir()
	if !fileExists && len(pending) == 0 {
		return []map[string]any{}
	}
	var persistedSize int64
	if fileExists {
		persistedSize = st.Size()
	}
	totalSize := persistedSize + int64(len(pending))
	start := totalSize - maxBytes
	if start < 0 {
		start = 0
	}
	discardFirst := false
	var blob []byte
	if fileExists && start < persistedSize {
		f, ferr := os.Open(p)
		if ferr == nil {
			defer func() { _ = f.Close() }()
			if start > 0 {
				var b [1]byte
				if _, rerr := f.ReadAt(b[:], start-1); rerr == nil {
					discardFirst = b[0] != '\n'
				}
			}
			if _, serr := f.Seek(start, io.SeekStart); serr == nil {
				part, _ := io.ReadAll(f)
				blob = append(part, pending...)
			}
		}
	} else {
		pendingStart := start - persistedSize
		if pendingStart < 0 {
			pendingStart = 0
		}
		if start > 0 {
			if pendingStart > 0 {
				discardFirst = pending[pendingStart-1] != '\n'
			} else if fileExists && persistedSize > 0 {
				if f, ferr := os.Open(p); ferr == nil {
					var b [1]byte
					if _, rerr := f.ReadAt(b[:], persistedSize-1); rerr == nil {
						discardFirst = b[0] != '\n'
					}
					_ = f.Close()
				}
			}
		}
		blob = pending[pendingStart:]
	}
	if discardFirst {
		if idx := bytes.IndexByte(blob, '\n'); idx >= 0 {
			blob = blob[idx+1:]
		} else {
			return []map[string]any{}
		}
	}
	return parseJSONLLines(bytes.NewReader(blob))
}

func PageEvents(events []map[string]any, offset, limit int, kinds []string, maxBytes int) (map[string]any, error) {
	if offset < 0 {
		return nil, errors.New("offset must be non-negative")
	}
	if limit < 1 {
		return nil, errors.New("limit must be at least 1")
	}
	if maxBytes <= 0 {
		maxBytes = PageByteBudget
	}
	selected := events
	if len(kinds) > 0 {
		kindSet := make(map[string]bool, len(kinds))
		for _, k := range kinds {
			kindSet[k] = true
		}
		selected = make([]map[string]any, 0, len(events))
		for _, ev := range events {
			if t, _ := ev["type"].(string); kindSet[t] {
				selected = append(selected, ev)
			}
		}
	}
	var window []map[string]any
	if offset < len(selected) {
		window = selected[offset:]
	}
	page := make([]map[string]any, 0)
	size := 2 // []
	for _, ev := range window {
		if len(page) >= limit {
			break
		}
		var buf bytes.Buffer
		enc := json.NewEncoder(&buf)
		enc.SetEscapeHTML(false)
		_ = enc.Encode(ev)
		extra := len(bytes.TrimSuffix(buf.Bytes(), []byte("\n")))
		if len(page) > 0 {
			extra++
		}
		if len(page) > 0 && size+extra > maxBytes {
			break
		}
		page = append(page, ev)
		size += extra
	}
	nextOffset := offset + len(page)
	return map[string]any{
		"events":         page,
		"offset":         offset,
		"count":          len(page),
		"next_offset":    nextOffset,
		"has_more":       nextOffset < len(selected),
		"total_matching": len(selected),
	}, nil
}

func RecentActivity(events []map[string]any, limit int) []string {
	if limit <= 0 {
		limit = 5
	}
	out := make([]string, 0, limit)
	for i := len(events) - 1; i >= 0 && len(out) < limit; i-- {
		ev := events[i]
		kind, _ := ev["type"].(string)
		if kind == "" {
			kind = "event"
		}
		data, _ := ev["data"].(map[string]any)
		var text string
		for _, key := range []string{"text", "title", "path", "summary"} {
			if v, ok := data[key]; ok && v != nil {
				s := fmt.Sprint(v)
				if s != "" {
					text = s
					break
				}
			}
		}
		if text != "" {
			r := []rune(text)
			if len(r) > 160 {
				text = string(r[:160])
			}
			out = append(out, kind+": "+strings.ReplaceAll(text, "\r", ""))
		} else {
			out = append(out, kind)
		}
	}
	for i, j := 0, len(out)-1; i < j; i, j = i+1, j-1 {
		out[i], out[j] = out[j], out[i]
	}
	return out
}
