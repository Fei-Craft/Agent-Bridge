package model

import (
	"fmt"
	"regexp"
	"strings"
	"time"
)

const (
	SelectionPattern = `^[A-Za-z0-9._:/@][A-Za-z0-9._:/@-]{0,99}$`
	ModelPattern     = `^[A-Za-z0-9._:/@][A-Za-z0-9._:/@#\\-]{0,99}$`
	DefaultWaitSec   = 180.0
)

var (
	selectionRe = regexp.MustCompile(SelectionPattern)
	modelRe     = regexp.MustCompile(ModelPattern)
	Efforts     = []string{"off", "low", "medium", "high", "max"}
)

// ValidationError represents a caller/configuration input error mapped to ValueError in JSON payloads.
type ValidationError struct {
	Msg string
}

func (e *ValidationError) Error() string { return e.Msg }

// ValueErrorf constructs a ValidationError formatted with fmt.Sprintf.
func ValueErrorf(format string, args ...any) error {
	return &ValidationError{Msg: fmt.Sprintf(format, args...)}
}

// ValidateSelection checks model/effort identifiers against strict anti-injection regexes.
func ValidateSelection(value *string, name string) error {
	if value == nil {
		return nil
	}
	return ValidateSelectionStr(*value, name)
}

// ValidateSelectionStr checks a non-empty model/effort string.
func ValidateSelectionStr(value, name string) error {
	re := selectionRe
	pat := SelectionPattern
	if name == "model" {
		re = modelRe
		pat = ModelPattern
	}
	if !re.MatchString(value) {
		return ValueErrorf("%s must match %s", name, pat)
	}
	return nil
}

// ValidateNativeSessionID checks that a worker-emitted native session/conversation ID
// is safe to pass as a CLI flag value (rejects leading '-', whitespace, and control characters).
func ValidateNativeSessionID(id string) error {
	if id == "" || len(id) > 256 {
		return ValueErrorf("invalid native session id length")
	}
	if strings.HasPrefix(id, "-") {
		return ValueErrorf("invalid native session id %q: must not start with '-'", id)
	}
	for _, r := range id {
		if r <= 0x20 || r == 0x7f {
			return ValueErrorf("invalid native session id: contains whitespace or control character")
		}
	}
	return nil
}

// ISO formats t (or now UTC if zero) in RFC3339Nano UTC form compatible with Python datetime.isoformat().
func ISO(t ...time.Time) string {
	var ts time.Time
	if len(t) > 0 && !t[0].IsZero() {
		ts = t[0].UTC()
	} else {
		ts = time.Now().UTC()
	}
	return ts.Format("2006-01-02T15:04:05.999999+00:00")
}

// ParseISO parses RFC3339/ISO-8601 timestamps emitted by either Python or Go.
func ParseISO(raw string) (time.Time, error) {
	if raw == "" {
		return time.Time{}, fmt.Errorf("empty timestamp")
	}
	for _, layout := range []string{
		time.RFC3339Nano,
		time.RFC3339,
		"2006-01-02T15:04:05.999999-07:00",
		"2006-01-02T15:04:05.999999",
		"2006-01-02T15:04:05",
	} {
		if ts, err := time.Parse(layout, raw); err == nil {
			return ts.UTC(), nil
		}
	}
	return time.Time{}, fmt.Errorf("invalid ISO timestamp %q", raw)
}

type TaskStatus string

const (
	TaskQueued    TaskStatus = "queued"
	TaskRunning   TaskStatus = "running"
	TaskCompleted TaskStatus = "completed"
	TaskFailed    TaskStatus = "failed"
	TaskCancelled TaskStatus = "cancelled"
)

func (s TaskStatus) IsTerminal() bool {
	return s == TaskCompleted || s == TaskFailed || s == TaskCancelled
}

type FilesChangedState string

const (
	FilesPending     FilesChangedState = "pending"
	FilesCollected   FilesChangedState = "collected"
	FilesUnavailable FilesChangedState = "unavailable"
)

type ProcState string

const (
	ProcSpawning     ProcState = "spawning"
	ProcReady        ProcState = "ready"
	ProcBusy         ProcState = "busy"
	ProcIdleUnloaded ProcState = "idle_unloaded"
	ProcDead         ProcState = "dead"
)

// NormalizeEffort validates and canonicalizes a local worker reasoning effort.
func NormalizeEffort(raw *string) (*string, error) {
	if raw == nil {
		return nil, nil
	}
	value := strings.ToLower(strings.TrimSpace(*raw))
	switch value {
	case "l":
		value = "low"
	case "m", "med":
		value = "medium"
	case "h":
		value = "high"
	}
	for _, e := range Efforts {
		if value == e {
			return &value, nil
		}
	}
	return nil, fmt.Errorf("effort must be one of off, low, medium, high, max (got %q)", *raw)
}

func AgyEffort(effort string) string {
	switch effort {
	case "low", "medium", "high":
		return effort
	case "off":
		return "low"
	case "max":
		return "high"
	default:
		return ""
	}
}

func DshEffort(effort string) string {
	switch effort {
	case "off", "low", "high", "max":
		return effort
	case "medium":
		return "high"
	default:
		return ""
	}
}

func GrokEffort(effort string) string {
	switch effort {
	case "low", "medium", "high":
		return effort
	case "max":
		return "xhigh"
	case "off":
		return "none"
	default:
		return ""
	}
}

// Session persists session metadata in state.json (contains NO credential fields).
type Session struct {
	CallerSessionID      *string           `json:"caller_session_id"`
	RemoteOrigin         bool              `json:"remote_origin"`
	CallDepth            int               `json:"call_depth"`
	NotificationReceipts map[string]string `json:"notification_receipts"`
	SessionID            string            `json:"session_id"`
	Agent                string            `json:"agent"`
	Cwd                  string            `json:"cwd"`
	Repo                 *string           `json:"repo"`
	Ref                  *string           `json:"ref"`
	Remote               map[string]any    `json:"remote"`
	NativeSessionID      *string           `json:"native_session_id"`
	ProcState            ProcState         `json:"proc_state"`
	Model                *string           `json:"model"`
	Effort               *string           `json:"effort"`
	Title                *string           `json:"title"`
	Turns                int               `json:"turns"`
	CreatedAt            string            `json:"created_at"`
	LastActiveAt         string            `json:"last_active_at"`
	PID                  *int              `json:"pid"`
	PIDCreateTime        *float64          `json:"pid_create_time"`
	ImageName            *string           `json:"image_name"`
	OwnerPID             *int              `json:"owner_pid"`
	OwnerCreateTime      *float64          `json:"owner_create_time"`
}

func (s *Session) NormalizeDefaults() {
	if s.NotificationReceipts == nil {
		s.NotificationReceipts = map[string]string{}
	}
	if s.Remote == nil {
		s.Remote = map[string]any{}
	}
	if s.ProcState == "" {
		s.ProcState = ProcIdleUnloaded
	}
	if s.CreatedAt == "" {
		s.CreatedAt = ISO()
	}
	if s.LastActiveAt == "" {
		s.LastActiveAt = s.CreatedAt
	}
}

// TaskFailure describes a structured adapter failure without secrets.
type TaskFailure struct {
	Operation             string  `json:"operation"`
	Kind                  string  `json:"kind"`
	PromptMayHaveBeenSent bool    `json:"prompt_may_have_been_sent"`
	ExitCode              *int    `json:"exit_code"`
	StderrSummary         *string `json:"stderr_summary"`
}

// Task persists task metadata in state.json (contains NO credential fields; only callback_signed bool).
type Task struct {
	CallDepth                int               `json:"call_depth"`
	CallerSessionID          *string           `json:"caller_session_id"`
	NotifyCaller             bool              `json:"notify_caller"`
	CallbackURL              *string           `json:"callback_url"`
	CallbackSigned           bool              `json:"callback_signed"`
	CallerDelivery           map[string]any    `json:"caller_delivery"`
	CallbackDelivery         map[string]any    `json:"callback_delivery"`
	NotificationSourceTaskID *string           `json:"notification_source_task_id"`
	TaskID                   string            `json:"task_id"`
	SessionID                string            `json:"session_id"`
	Agent                    string            `json:"agent"`
	Message                  string            `json:"message"`
	Cwd                      string            `json:"cwd"`
	Repo                     *string           `json:"repo"`
	Ref                      *string           `json:"ref"`
	Remote                   map[string]any    `json:"remote"`
	Model                    *string           `json:"model"`
	Effort                   *string           `json:"effort"`
	ObservedModel            *string           `json:"observed_model"`
	ObservedEffort           *string           `json:"observed_effort"`
	Status                   TaskStatus        `json:"status"`
	StopReason               *string           `json:"stop_reason"`
	ResultText               string            `json:"result_text"`
	ResultChars              int               `json:"result_chars"`
	FilesChanged             []string          `json:"files_changed"`
	FilesChangedTotal        int               `json:"files_changed_total"`
	FilesChangedTruncated    bool              `json:"files_changed_truncated"`
	FilesChangedState        FilesChangedState `json:"files_changed_state"`
	FilesOutsideCwd          []string          `json:"files_outside_cwd"`
	FilesOutsideCwdTotal     int               `json:"files_outside_cwd_total"`
	Usage                    map[string]any    `json:"usage"`
	Error                    *string           `json:"error"`
	Failure                  *TaskFailure      `json:"failure"`
	Warnings                 []string          `json:"warnings"`
	CreatedAt                string            `json:"created_at"`
	StartedAt                *string           `json:"started_at"`
	FinishedAt               *string           `json:"finished_at"`
	OwnerPID                 *int              `json:"owner_pid"`
	OwnerCreateTime          *float64          `json:"owner_create_time"`
}

func (t *Task) NormalizeDefaults() {
	if t.CallerDelivery == nil {
		t.CallerDelivery = map[string]any{}
	}
	if t.CallbackDelivery == nil {
		t.CallbackDelivery = map[string]any{}
	}
	if t.Remote == nil {
		t.Remote = map[string]any{}
	}
	if t.FilesChanged == nil {
		t.FilesChanged = []string{}
	}
	if t.FilesOutsideCwd == nil {
		t.FilesOutsideCwd = []string{}
	}
	if t.Usage == nil {
		t.Usage = map[string]any{}
	}
	if t.Warnings == nil {
		t.Warnings = []string{}
	}
	if t.Status == "" {
		t.Status = TaskQueued
	}
	if t.FilesChangedState == "" {
		t.FilesChangedState = FilesPending
	}
	if t.CreatedAt == "" {
		t.CreatedAt = ISO()
	}
}

func (t *Task) Clone() *Task {
	cp := *t
	cp.CallerDelivery = cloneMap(t.CallerDelivery)
	cp.CallbackDelivery = cloneMap(t.CallbackDelivery)
	cp.Remote = cloneMap(t.Remote)
	cp.Usage = cloneMap(t.Usage)
	cp.FilesChanged = append([]string{}, t.FilesChanged...)
	cp.FilesOutsideCwd = append([]string{}, t.FilesOutsideCwd...)
	cp.Warnings = append([]string{}, t.Warnings...)
	if t.Failure != nil {
		f := *t.Failure
		cp.Failure = &f
	}
	return &cp
}

func (s *Session) Clone() *Session {
	cp := *s
	cp.Remote = cloneMap(s.Remote)
	cp.NotificationReceipts = make(map[string]string, len(s.NotificationReceipts))
	for k, v := range s.NotificationReceipts {
		cp.NotificationReceipts[k] = v
	}
	return &cp
}

func cloneMap(in map[string]any) map[string]any {
	if in == nil {
		return map[string]any{}
	}
	out := make(map[string]any, len(in))
	for k, v := range in {
		out[k] = v
	}
	return out
}

// TranscriptEvent is one JSONL record under transcripts/<session_id>.jsonl.
type TranscriptEvent struct {
	TS   string         `json:"ts"`
	Type string         `json:"type"`
	Data map[string]any `json:"data"`
}

// TurnResult is returned by an adapter after running one turn.
type TurnResult struct {
	Remote          map[string]any
	Text            string
	FilesChanged    []string
	StopReason      string
	Usage           map[string]any
	NativeSessionID string
	Error           string
	Warnings        []string
	ObservedModel   string
	ObservedEffort  string
	Failure         *TaskFailure
}

// Ptr returns a pointer to v.
func Ptr[T any](v T) *T { return &v }

// Deref returns *p or the zero value of T.
func Deref[T any](p *T) T {
	if p == nil {
		var zero T
		return zero
	}
	return *p
}
