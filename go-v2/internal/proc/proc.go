package proc

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode/utf8"

	"github.com/Fei-Craft/Agent-Bridge/go-v2/internal/paths"
	"github.com/Fei-Craft/Agent-Bridge/go-v2/internal/persist"
)

const (
	pidsWriteAttempts  = 5
	pidsWriteRetryBase = 50 * time.Millisecond
	pidsLockTimeout    = 5 * time.Second
	DefaultStderrTail  = 16000
)

// Info describes a live OS process used for sibling detection.
type Info struct {
	PID     int
	PPID    int
	Name    string
	Cmdline []string
}

// Managed wraps a spawned *exec.Cmd with cross-platform process-tree handle
// (Job Object on Windows, process group on Unix) and race-free exit tracking.
type Managed struct {
	Cmd      *exec.Cmd
	PID      int
	done     chan struct{}
	exited   atomic.Bool
	mu       sync.Mutex
	exitCode *int
	waitErr  error
	plat     platformHandle
}

// StartManaged configures process-group/job isolation, starts cmd, attaches the
// platform handle (Windows Job Object with KILL_ON_JOB_CLOSE), and spawns the
// single waiter goroutine that records exit code and closes Done().
func StartManaged(cmd *exec.Cmd) (*Managed, error) {
	configureCmd(cmd)
	if err := cmd.Start(); err != nil {
		return nil, err
	}
	m := &Managed{
		Cmd:  cmd,
		PID:  cmd.Process.Pid,
		done: make(chan struct{}),
	}
	m.plat = attachPlatform(cmd)
	go m.await()
	return m, nil
}

// StartManagedPipes attaches explicit os.Pipe pairs for stdin/stdout/stderr before
// starting cmd, closing the child-side descriptors immediately after Start so
// readers can drain all buffered bytes to clean EOF without racing cmd.Wait().
// Callers own and must close the returned stdin/stdout/stderr *os.File handles.
func StartManagedPipes(cmd *exec.Cmd) (mp *Managed, stdin *os.File, stdout *os.File, stderr *os.File, err error) {
	inR, inW, err := os.Pipe()
	if err != nil {
		return nil, nil, nil, nil, err
	}
	outR, outW, err := os.Pipe()
	if err != nil {
		_ = inR.Close()
		_ = inW.Close()
		return nil, nil, nil, nil, err
	}
	errR, errW, err := os.Pipe()
	if err != nil {
		_ = inR.Close()
		_ = inW.Close()
		_ = outR.Close()
		_ = outW.Close()
		return nil, nil, nil, nil, err
	}
	cmd.Stdin = inR
	cmd.Stdout = outW
	cmd.Stderr = errW
	mp, err = StartManaged(cmd)
	_ = inR.Close()
	_ = outW.Close()
	_ = errW.Close()
	if err != nil {
		_ = inW.Close()
		_ = outR.Close()
		_ = errR.Close()
		return nil, nil, nil, nil, err
	}
	return mp, inW, outR, errR, nil
}

func (m *Managed) await() {
	err := m.Cmd.Wait()
	code := 0
	if err != nil {
		var exitErr *exec.ExitError
		if errors.As(err, &exitErr) {
			code = exitErr.ExitCode()
		} else {
			code = -1
		}
	}
	m.mu.Lock()
	m.waitErr = err
	m.exitCode = &code
	m.mu.Unlock()
	m.exited.Store(true)
	m.plat.close()
	close(m.done)
}

func (m *Managed) Done() <-chan struct{} { return m.done }

func (m *Managed) Exited() bool {
	if m == nil {
		return true
	}
	return m.exited.Load()
}

func (m *Managed) ExitCode() *int {
	if m == nil {
		return nil
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.exitCode == nil {
		return nil
	}
	c := *m.exitCode
	return &c
}

func (m *Managed) WaitTimeout(timeout time.Duration) bool {
	if m == nil {
		return true
	}
	if timeout <= 0 {
		<-m.done
		return true
	}
	t := time.NewTimer(timeout)
	defer t.Stop()
	select {
	case <-m.done:
		return true
	case <-t.C:
		return false
	}
}

// InterruptThenReap sends a graceful interrupt (CTRL_BREAK_EVENT on Windows,
// SIGINT on Unix), waits up to timeout, and escalates to Reap.
func (m *Managed) InterruptThenReap(timeout time.Duration) {
	if m == nil || m.Exited() {
		return
	}
	if timeout <= 0 {
		timeout = 5 * time.Second
	}
	if interruptProcess(m) {
		if m.WaitTimeout(timeout) {
			return
		}
	}
	if runtime.GOOS == "windows" {
		// CTRL_BREAK_EVENT was already delivered above; escalate straight to force-kill.
		m.ForceKill()
		return
	}
	m.Reap(timeout)
}

// Reap terminates the process tree gracefully, waits up to timeout, then force-kills.
func (m *Managed) Reap(timeout time.Duration) {
	if m == nil {
		return
	}
	if timeout <= 0 {
		timeout = 5 * time.Second
	}
	if !m.Exited() {
		terminateManaged(m, false)
	}
	if m.WaitTimeout(timeout) {
		return
	}
	terminateManaged(m, true)
	m.WaitTimeout(2 * time.Second)
}

// ForceKill immediately force-kills the process tree and waits briefly.
func (m *Managed) ForceKill() {
	if m == nil {
		return
	}
	if !m.Exited() {
		terminateManaged(m, true)
	}
	m.WaitTimeout(2 * time.Second)
}

// MaxLineBytes guards ReadLineUnlimited against unbounded OOM from a runaway
// process flooding stdout without newlines, while comfortably exceeding Python's 16MiB cap.
const MaxLineBytes = 256 * 1024 * 1024

// ErrLineTooLong is returned when a single line exceeds MaxLineBytes.
var ErrLineTooLong = errors.New("line exceeds maximum allowed length")

// ReadLineUnlimited reads a single '\n'-terminated line from r using bufio.Reader
// (no 64KiB Scanner cap and no 16MiB Python StreamReader cap; bounded at 256MiB for OOM safety).
// Returns (lineWithoutCRLF, nil) for complete lines, (line, io.EOF) for a final
// unterminated non-empty line, or (nil, io.EOF) at clean EOF.
func ReadLineUnlimited(r *bufio.Reader) ([]byte, error) {
	var buf []byte
	for {
		frag, err := r.ReadSlice('\n')
		if errors.Is(err, bufio.ErrBufferFull) {
			if len(buf)+len(frag) > MaxLineBytes {
				return nil, ErrLineTooLong
			}
			buf = append(buf, frag...)
			continue
		}
		if len(buf) == 0 && len(frag) == 0 && err != nil {
			return nil, err
		}
		if len(buf)+len(frag) > MaxLineBytes {
			return nil, ErrLineTooLong
		}
		if len(buf) == 0 {
			out := make([]byte, len(frag))
			copy(out, frag)
			return bytes.TrimRight(out, "\r\n"), err
		}
		buf = append(buf, frag...)
		return bytes.TrimRight(buf, "\r\n"), err
	}
}

// TailBuffer retains at most limit trailing bytes while keeping valid UTF-8 boundaries.
type TailBuffer struct {
	mu    sync.Mutex
	limit int
	data  []byte
}

func NewTailBuffer(limit int) *TailBuffer {
	if limit <= 0 {
		limit = DefaultStderrTail
	}
	return &TailBuffer{limit: limit}
}

func (t *TailBuffer) Write(p []byte) (int, error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if len(p) >= t.limit {
		t.data = append(t.data[:0], p[len(p)-t.limit:]...)
	} else {
		need := len(t.data) + len(p) - t.limit
		if need > 0 {
			copy(t.data, t.data[need:])
			t.data = t.data[:len(t.data)-need]
		}
		t.data = append(t.data, p...)
	}
	// Shift left (preserving underlying slice capacity) past any partial leading UTF-8 rune.
	skip := 0
	for skip < len(t.data) && !utf8.RuneStart(t.data[skip]) {
		skip++
	}
	if skip > 0 {
		copy(t.data, t.data[skip:])
		t.data = t.data[:len(t.data)-skip]
	}
	return len(p), nil
}

func (t *TailBuffer) Reset() {
	t.mu.Lock()
	t.data = t.data[:0]
	t.mu.Unlock()
}

func (t *TailBuffer) String() string {
	t.mu.Lock()
	defer t.mu.Unlock()
	return string(bytes.ToValidUTF8(t.data, []byte("\uFFFD")))
}

// SplitIncompleteUTF8 splits raw into (completePrefix, incompleteTrailingBytes)
// so streaming chunk decoders never corrupt multi-byte runes straddling Read boundaries.
func SplitIncompleteUTF8(raw []byte) (complete, pending []byte) {
	n := len(raw)
	if n == 0 {
		return nil, nil
	}
	// Walk back at most 3 bytes to see if the tail starts an incomplete multi-byte rune.
	check := min(n, utf8.UTFMax-1)
	for i := 1; i <= check; i++ {
		b := raw[n-i]
		if b < 0x80 {
			return raw, nil
		}
		if utf8.RuneStart(b) {
			if !utf8.FullRune(raw[n-i:]) {
				return raw[:n-i], raw[n-i:]
			}
			return raw, nil
		}
	}
	return raw, nil
}

// DrainToTail drains r completely in 64KiB chunks into tail without ever buffering
// the entire stream in memory (handles 17MiB+ single-line stderr floods effortlessly).
func DrainToTail(r io.Reader, tail *TailBuffer, onChunk func(string)) {
	if r == nil {
		return
	}
	buf := make([]byte, 64*1024)
	var carry []byte
	for {
		n, err := r.Read(buf)
		if n > 0 {
			chunk := buf[:n]
			if tail != nil {
				_, _ = tail.Write(chunk)
			}
			if onChunk != nil {
				var combined []byte
				if len(carry) > 0 {
					combined = make([]byte, len(carry)+len(chunk))
					copy(combined, carry)
					copy(combined[len(carry):], chunk)
					carry = carry[:0]
				} else {
					combined = chunk
				}
				complete, rem := SplitIncompleteUTF8(combined)
				if len(rem) > 0 {
					carry = append(carry[:0], rem...)
				}
				if len(complete) > 0 {
					onChunk(string(bytes.ToValidUTF8(complete, []byte("\uFFFD"))))
				}
			}
		}
		if err != nil {
			if onChunk != nil && len(carry) > 0 {
				onChunk(string(bytes.ToValidUTF8(carry, []byte("\uFFFD"))))
			}
			return
		}
	}
}

// ResolveExecutable resolves an executable path directly or via PATH.
func ResolveExecutable(name string) string {
	if name == "" {
		return ""
	}
	if strings.ContainsAny(name, `/\`) {
		if runtime.GOOS == "windows" {
			// Consult LookPath first so extensionless npm paths resolve to .cmd/.exe
			// rather than selecting the POSIX #!/bin/sh sibling script.
			if found, err := exec.LookPath(name); err == nil {
				return found
			}
			if info, err := os.Stat(name); err == nil && !info.IsDir() {
				ext := strings.ToLower(filepath.Ext(name))
				if ext == ".exe" || ext == ".cmd" || ext == ".bat" || ext == ".com" {
					return name
				}
			}
			return ""
		}
		if info, err := os.Stat(name); err == nil && !info.IsDir() && info.Mode()&0o111 != 0 {
			return name
		}
		return ""
	}
	found, err := exec.LookPath(name)
	if err != nil {
		return ""
	}
	return found
}

func looksLikeCursor(resolved string) bool {
	return strings.Contains(strings.ToLower(filepath.ToSlash(resolved)), "cursor")
}

// ResolveCommand tries extra, then command, then fallbacks, rejecting non-Cursor `agent` binaries.
func ResolveCommand(command []string, fallbacks [][]string, extra [][]string, validate func([]string) string) ([]string, error) {
	candidates := make([][]string, 0, len(extra)+1+len(fallbacks))
	candidates = append(candidates, extra...)
	candidates = append(candidates, command)
	candidates = append(candidates, fallbacks...)
	var errs []string
	for _, cand := range candidates {
		if len(cand) == 0 {
			continue
		}
		exe := ResolveExecutable(cand[0])
		if exe == "" {
			errs = append(errs, cand[0]+" not found")
			continue
		}
		base := strings.ToLower(filepath.Base(cand[0]))
		for _, suffix := range []string{".exe", ".cmd", ".bat", ".ps1"} {
			base = strings.TrimSuffix(base, suffix)
		}
		if base == "agent" && !looksLikeCursor(exe) {
			errs = append(errs, exe+" (not Cursor)")
			continue
		}
		resolved := make([]string, len(cand))
		resolved[0] = exe
		copy(resolved[1:], cand[1:])
		if validate != nil {
			if problem := validate(resolved); problem != "" {
				errs = append(errs, problem)
				continue
			}
		}
		return resolved, nil
	}
	if len(errs) > 0 {
		return nil, fmt.Errorf("%s", strings.Join(errs, "; "))
	}
	return nil, fmt.Errorf("command not found: %v", command)
}

// PIDRecord matches the v1 pids.json row schema.
type PIDRecord struct {
	PID             int      `json:"pid"`
	CreateTime      *float64 `json:"create_time"`
	ImageName       *string  `json:"image_name"`
	OwnerPID        int      `json:"owner_pid"`
	OwnerCreateTime *float64 `json:"owner_create_time"`
}

func readPIDsTable(path string) (map[string]any, error) {
	var table map[string]any
	exists, err := persist.ReadJSONStrict(path, &table)
	if err != nil {
		if !exists {
			return nil, err
		}
		if qpath, qerr := persist.QuarantineCorrupt(path); qerr == nil {
			slog.Warn("quarantined corrupt pids.json", "path", path, "quarantine", qpath)
		}
		return map[string]any{}, nil
	}
	if !exists || table == nil {
		return map[string]any{}, nil
	}
	return table, nil
}

func updatePIDs(home string, mutate func(map[string]any) map[string]any) {
	path := paths.PidsPath(home)
	lockPath := path + ".lock"
	delay := pidsWriteRetryBase
	for attempt := 0; attempt < pidsWriteAttempts; attempt++ {
		err := persist.WithLock(lockPath, pidsLockTimeout, func() error {
			current, rerr := readPIDsTable(path)
			if rerr != nil {
				return rerr
			}
			cp := make(map[string]any, len(current))
			for k, v := range current {
				cp[k] = v
			}
			updated := mutate(cp)
			if updated != nil && !reflect.DeepEqual(updated, current) {
				return persist.AtomicWriteJSON(path, updated)
			}
			return nil
		})
		if err == nil {
			return
		}
		if errors.Is(err, persist.ErrLockTimeout) {
			slog.Warn("could not lock pids.json", "path", path, "error", err)
			return
		}
		if persist.IsRetryableWriteError(err) && attempt+1 < pidsWriteAttempts {
			time.Sleep(delay)
			delay *= 2
			continue
		}
		slog.Warn("could not update pids.json", "path", path, "error", err)
		return
	}
}

func RecordPID(home, sessionID string, pid int, createTime *float64, imageName *string) {
	if pid <= 1 {
		return
	}
	if createTime == nil && imageName == nil && !PIDExists(pid) {
		return
	}
	ownerCT := ProcessCreateTime(os.Getpid())
	entry := map[string]any{
		"pid":               pid,
		"create_time":       createTime,
		"image_name":        imageName,
		"owner_pid":         os.Getpid(),
		"owner_create_time": ownerCT,
	}
	updatePIDs(home, func(table map[string]any) map[string]any {
		table[sessionID] = entry
		return table
	})
}

func DropPID(home, sessionID string) {
	updatePIDs(home, func(table map[string]any) map[string]any {
		if _, ok := table[sessionID]; !ok {
			return nil
		}
		delete(table, sessionID)
		return table
	})
}

// OwnerAlive checks whether pid is running with a matching process creation timestamp (within 1s).
// Fails conservatively (returns true) if ProcessCreateTime is unavailable on this platform/privilege level.
func OwnerAlive(pid *int, createTime *float64) bool {
	if pid == nil || *pid <= 0 {
		return false
	}
	if !PIDExists(*pid) {
		return false
	}
	if createTime != nil {
		actual := ProcessCreateTime(*pid)
		if actual == nil {
			// Cannot inspect create_time (e.g. elevated sibling or !cgo build); do not falsely
			// declare a live PID dead or mark its tasks bridge_restarted.
			return true
		}
		if math.Abs(*actual-*createTime) >= 1.0 {
			return false
		}
	}
	return true
}

func jsonInt(v any) (int, bool) {
	switch x := v.(type) {
	case int:
		return x, true
	case int64:
		return int(x), true
	case float64:
		if x == math.Trunc(x) {
			return int(x), true
		}
	case json.Number:
		if i, err := x.Int64(); err == nil {
			return int(i), true
		}
	}
	return 0, false
}

func jsonFloat(v any) (*float64, bool) {
	switch x := v.(type) {
	case float64:
		cp := x
		return &cp, true
	case int:
		f := float64(x)
		return &f, true
	case int64:
		f := float64(x)
		return &f, true
	case json.Number:
		if f, err := x.Float64(); err == nil {
			return &f, true
		}
	}
	return nil, false
}

func matchesPIDIdentity(pid int, info map[string]any) bool {
	if pid <= 1 || pid == os.Getpid() {
		return false
	}
	// Fail closed: require verified create_time match (or both unavailable -> refuse to kill).
	ct, hasCT := jsonFloat(info["create_time"])
	if !hasCT || ct == nil {
		return false
	}
	actualCT := ProcessCreateTime(pid)
	if actualCT == nil || math.Abs(*actualCT-*ct) >= 1.0 {
		return false
	}
	if img, ok := info["image_name"].(string); ok && img != "" {
		actualImg := ProcessImageName(pid)
		if actualImg == nil || !strings.EqualFold(*actualImg, img) {
			return false
		}
	}
	return true
}

// ReapOrphans kills workers recorded in pids.json whose owning Bridge instance has exited,
// strictly verifying create_time (and image_name when present) to guard against PID recycling.
func ReapOrphans(home string) []int {
	path := paths.PidsPath(home)
	lockPath := path + ".lock"
	var table map[string]any
	err := persist.WithLock(lockPath, pidsLockTimeout, func() error {
		var rerr error
		table, rerr = readPIDsTable(path)
		return rerr
	})
	if err != nil {
		slog.Warn("could not read pid table; skipping orphan reap", "path", path, "error", err)
		return nil
	}
	var killed []int
	processed := map[string]any{}
	for sessionID, raw := range table {
		info, ok := raw.(map[string]any)
		if !ok {
			processed[sessionID] = raw
			continue
		}
		if ownerPID, hasOwner := jsonInt(info["owner_pid"]); hasOwner {
			ownerCT, _ := jsonFloat(info["owner_create_time"])
			if OwnerAlive(&ownerPID, ownerCT) {
				continue
			}
		}
		processed[sessionID] = info
		pid, hasPID := jsonInt(info["pid"])
		if !hasPID || pid <= 1 || pid == os.Getpid() || !PIDExists(pid) {
			continue
		}
		if matchesPIDIdentity(pid, info) {
			slog.Warn("reaping orphan worker", "pid", pid, "session", sessionID)
			KillTreePID(pid, false)
			deadline := time.Now().Add(5 * time.Second)
			for PIDExists(pid) && time.Now().Before(deadline) {
				time.Sleep(50 * time.Millisecond)
			}
			// Re-verify process identity before escalating to SIGKILL in case PID was recycled.
			if PIDExists(pid) && matchesPIDIdentity(pid, info) {
				KillTreePID(pid, true)
			}
			killed = append(killed, pid)
		} else {
			slog.Info("dropping stale pid record (pid recycled or unverifiable)", "pid", pid, "session", sessionID)
		}
	}
	if len(processed) > 0 {
		updatePIDs(home, func(current map[string]any) map[string]any {
			removed := false
			for sid, snap := range processed {
				if cur, ok := current[sid]; ok && reflect.DeepEqual(cur, snap) {
					delete(current, sid)
					removed = true
				}
			}
			if !removed {
				return nil
			}
			return current
		})
	}
	return killed
}

var oneShotSubcommands = map[string]bool{
	"--version": true, "-v": true, "version": true,
	"-h": true, "--help": true, "help": true,
	"upgrade": true, "--env": true, "env": true, "--print-env": true,
	"--quota": true, "quota": true, "install-skill": true, "--install-skill": true,
	"migrate-v1": true, "ui": true, "ask": true, "call": true,
	"approvals": true, "secrets": true, "callback-secret": true, "tunnel": true,
}

func looksLikeAgentBridge(p Info) bool {
	matched := strings.HasPrefix(strings.ToLower(p.Name), "agent-bridge")
	if !matched {
		for i, part := range p.Cmdline {
			tok := strings.ToLower(filepath.ToSlash(part))
			base := filepath.Base(tok)
			if strings.HasPrefix(base, "agent-bridge") {
				matched = true
				break
			}
			if (tok == "agent_bridge" || strings.HasPrefix(tok, "agent_bridge.")) && i > 0 && p.Cmdline[i-1] == "-m" {
				matched = true
				break
			}
		}
	}
	if !matched {
		return false
	}
	if len(p.Cmdline) >= 2 && oneShotSubcommands[strings.ToLower(p.Cmdline[1])] {
		return false
	}
	return true
}

// CountSiblingServers counts independent Agent Bridge process trees excluding
// the current process, its ancestors, and its descendants.
func CountSiblingServers() int {
	return CountSiblingServersFrom(os.Getpid(), ListProcesses())
}

// CountSiblingServersFrom computes the sibling count from a process snapshot (testable).
func CountSiblingServersFrom(myPID int, procs []Info) int {
	ppidByPID := make(map[int]int, len(procs))
	children := make(map[int][]int, len(procs))
	bridge := map[int]bool{}
	for _, p := range procs {
		ppidByPID[p.PID] = p.PPID
		children[p.PPID] = append(children[p.PPID], p.PID)
		if looksLikeAgentBridge(p) {
			bridge[p.PID] = true
		}
	}
	exclude := map[int]bool{myPID: true}
	// Ancestors
	cur, has := ppidByPID[myPID]
	for has && cur > 0 && !exclude[cur] {
		exclude[cur] = true
		cur, has = ppidByPID[cur]
	}
	// Descendants
	stack := append([]int{}, children[myPID]...)
	for len(stack) > 0 {
		pid := stack[len(stack)-1]
		stack = stack[:len(stack)-1]
		if exclude[pid] {
			continue
		}
		exclude[pid] = true
		stack = append(stack, children[pid]...)
	}
	matched := map[int]bool{}
	for pid := range bridge {
		if !exclude[pid] {
			matched[pid] = true
		}
	}
	count := 0
	for pid := range matched {
		hasMatchedAnc := false
		seen := map[int]bool{pid: true}
		p, ok := ppidByPID[pid]
		for ok && p > 0 && !seen[p] {
			if matched[p] {
				hasMatchedAnc = true
				break
			}
			seen[p] = true
			p, ok = ppidByPID[p]
		}
		if !hasMatchedAnc {
			count++
		}
	}
	return count
}
