package proc_test

import (
	"bufio"
	"bytes"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/Fei-Craft/Agent-Bridge/go-v2/internal/paths"
	"github.com/Fei-Craft/Agent-Bridge/go-v2/internal/proc"
)

func TestReadLineUnlimitedExceeds16MiB(t *testing.T) {
	const size = 18 * 1024 * 1024 // 18 MiB single line (exceeds Python's 16 MiB StreamReader limit)
	payload := make([]byte, size+1)
	for i := 0; i < size; i++ {
		payload[i] = 'a'
	}
	payload[size] = '\n'

	line, err := proc.ReadLineUnlimited(bufio.NewReader(bytes.NewReader(payload)))
	if err != nil {
		t.Fatalf("ReadLineUnlimited failed on 18MiB line: %v", err)
	}
	if len(line) != size {
		t.Fatalf("got %d bytes, want %d", len(line), size)
	}
}

func TestDrainToTail17MiBSingleLineFloodBoundedUTF8(t *testing.T) {
	const floodBytes = 17*1024*1024 + 123
	// Multi-byte UTF-8 marker at the end to verify boundary trimming never yields invalid UTF-8.
	marker := "结尾-END-MARKER-🚀"
	pr, pw := io.Pipe()
	go func() {
		chunk := bytes.Repeat([]byte("中"), 32*1024/3) // multi-byte UTF-8 without newlines
		written := 0
		for written < floodBytes {
			n, err := pw.Write(chunk)
			if err != nil {
				break
			}
			written += n
		}
		_, _ = pw.Write([]byte(marker))
		_ = pw.Close()
	}()

	tail := proc.NewTailBuffer(proc.DefaultStderrTail)
	proc.DrainToTail(pr, tail, nil)
	got := tail.String()
	if len(got) > proc.DefaultStderrTail {
		t.Fatalf("tail exceeded bound: %d > %d", len(got), proc.DefaultStderrTail)
	}
	if !strings.HasSuffix(got, marker) {
		t.Fatalf("tail missing end marker: suffix=%q", got[max(0, len(got)-40):])
	}
	if !utf8.ValidString(got) {
		t.Fatal("tail buffer produced invalid UTF-8 across boundary")
	}
}

func TestPidsCorruptQuarantineAndSiblingCount(t *testing.T) {
	home := t.TempDir()
	pidsPath := paths.PidsPath(home)
	if err := os.WriteFile(pidsPath, []byte("{not valid json"), 0o600); err != nil {
		t.Fatal(err)
	}
	reaped := proc.ReapOrphans(home)
	if len(reaped) != 0 {
		t.Fatalf("expected no reaped PIDs on corrupt file, got %v", reaped)
	}
	matches, _ := filepath.Glob(filepath.Join(home, "pids.json.corrupt-*"))
	if len(matches) != 1 {
		t.Fatalf("expected corrupt pids.json to be quarantined, matches=%v", matches)
	}

	// Live owner preserved
	myPID := os.Getpid()
	ct := proc.ProcessCreateTime(myPID)
	img := proc.ProcessImageName(myPID)
	proc.RecordPID(home, "sess-live", myPID, ct, img)
	if reaped := proc.ReapOrphans(home); len(reaped) != 0 {
		t.Fatalf("must not reap live current process owner: %v", reaped)
	}
	proc.DropPID(home, "sess-live")

	// Sibling counting excludes self, ancestors, and descendants.
	procs := []proc.Info{
		{PID: 10, PPID: 1, Name: "agent-bridge", Cmdline: []string{"agent-bridge"}},             // ancestor (excluded)
		{PID: 20, PPID: 10, Name: "agent-bridge", Cmdline: []string{"agent-bridge"}},            // self (excluded)
		{PID: 30, PPID: 20, Name: "agent-bridge", Cmdline: []string{"agent-bridge"}},            // descendant (excluded)
		{PID: 40, PPID: 1, Name: "agent-bridge", Cmdline: []string{"agent-bridge"}},             // sibling #1 (counted)
		{PID: 50, PPID: 1, Name: "agent-bridge", Cmdline: []string{"agent-bridge", "serve"}},    // sibling #2 (counted)
		{PID: 60, PPID: 1, Name: "agent-bridge", Cmdline: []string{"agent-bridge", "--version"}}, // one-shot CLI (excluded)
		{PID: 70, PPID: 1, Name: "bash", Cmdline: []string{"bash"}},                             // unrelated
	}
	if n := proc.CountSiblingServersFrom(20, procs); n != 2 {
		t.Fatalf("CountSiblingServersFrom = %d, want 2", n)
	}
}

func TestC10C11KillTreePIDGuardsAndFailClosedReapOrphans(t *testing.T) {
	// C10: PID <= 1 must be a safe no-op (never signal PID 1 / PID 0 / PID -1).
	proc.KillTreePID(0, true)
	proc.KillTreePID(1, true)
	proc.KillTreePID(-1, true)

	// C11: OwnerAlive with nil createTime returns true for live PID (fail-closed against premature reap).
	myPID := os.Getpid()
	if !proc.OwnerAlive(&myPID, nil) {
		t.Fatalf("OwnerAlive(%d, nil) = false, want true", myPID)
	}

	// C11: ReapOrphans skips records missing create_time and skips os.Getpid().
	home := t.TempDir()
	pidsPath := paths.PidsPath(home)
	raw := `{"sess-no-ct":{"pid":999999,"owner_pid":999998},"sess-self":{"pid":` +
		strings.TrimSpace(string([]byte{})) + `0}}`
	_ = raw
	// Write a valid pids.json with missing create_time on a dead-owner entry AND an entry targeting self.
	pidsJSON := []byte(`{
		"sess-no-ct": {"pid": 999999, "owner_pid": 999998},
		"sess-self":  {"pid": ` + itoa(myPID) + `, "owner_pid": 999998, "create_time": 1.0}
	}`)
	if err := os.WriteFile(pidsPath, pidsJSON, 0o600); err != nil {
		t.Fatal(err)
	}
	reaped := proc.ReapOrphans(home)
	if len(reaped) != 0 {
		t.Fatalf("C11 fail-closed violated: reaped=%v, want empty", reaped)
	}
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	neg := n < 0
	if neg {
		n = -n
	}
	var b [20]byte
	i := len(b)
	for n > 0 {
		i--
		b[i] = byte('0' + n%10)
		n /= 10
	}
	if neg {
		i--
		b[i] = '-'
	}
	return string(b[i:])
}
