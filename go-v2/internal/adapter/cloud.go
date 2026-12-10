package adapter

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net/http"
	"net/url"
	"os"
	"reflect"
	"strings"
	"sync"
	"time"

	"github.com/Fei-Craft/Agent-Bridge/go-v2/internal/config"
	"github.com/Fei-Craft/Agent-Bridge/go-v2/internal/model"
	"github.com/Fei-Craft/Agent-Bridge/go-v2/internal/secrets"
	"github.com/Fei-Craft/Agent-Bridge/go-v2/internal/transcript"
	"github.com/Fei-Craft/Agent-Bridge/go-v2/internal/workertoken"
)

const maxCloudResponseBytes = 16 * 1024 * 1024

// CloudError represents a non-2xx HTTP response from a Cloud API (without leaking response bodies/secrets).
type CloudError struct {
	Status int
}

func (e *CloudError) Error() string {
	return fmt.Sprintf("cloud API returned HTTP %d", e.Status)
}

func scrubSecret(v any, secret string) any {
	if secret == "" {
		return v
	}
	switch x := v.(type) {
	case string:
		return strings.ReplaceAll(x, secret, "[REDACTED]")
	case map[string]any:
		out := make(map[string]any, len(x))
		for k, val := range x {
			out[strings.ReplaceAll(k, secret, "[REDACTED]")] = scrubSecret(val, secret)
		}
		return out
	case []any:
		out := make([]any, len(x))
		for i, val := range x {
			out[i] = scrubSecret(val, secret)
		}
		return out
	default:
		return v
	}
}

var devinEffortModes = map[string]string{
	"off":    "fast",
	"low":    "lite",
	"medium": "normal",
	"high":   "ultra",
	"max":    "ultra",
}

var devinFailureDetails = map[string]bool{
	"usage_limit_exceeded":         true,
	"out_of_credits":               true,
	"out_of_quota":                 true,
	"no_quota_allocation":          true,
	"payment_declined":             true,
	"org_usage_limit_exceeded":     true,
	"user_usage_limit_exceeded":    true,
	"total_session_limit_exceeded": true,
	"contract_expired":             true,
	"error":                        true,
}

type cloudLiveState struct {
	nativeID string
	runID    string
}

// CloudAdapter integrates Cursor Cloud and Devin Cloud over direct HTTPS (no env proxy, no redirects).
type CloudAdapter struct {
	agent     *config.AgentConfig
	home      string
	envConfig config.EnvConfig
	client    *http.Client

	mu              sync.Mutex
	onProgress      func()
	onStateSync     func(session *model.Session, task *model.Task)
	activeTasks     map[string]*model.Task
	liveSessions    map[string]*cloudLiveState
	cancelRequested map[string]bool
}

func NewCloudAdapter(agent *config.AgentConfig, home string, envCfg config.EnvConfig) *CloudAdapter {
	tr := &http.Transport{
		Proxy: nil, // trust_env=False
	}
	return &CloudAdapter{
		agent:     agent,
		home:      home,
		envConfig: envCfg,
		client: &http.Client{
			Timeout:   60 * time.Second,
			Transport: tr,
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
		},
		activeTasks:     map[string]*model.Task{},
		liveSessions:    map[string]*cloudLiveState{},
		cancelRequested: map[string]bool{},
	}
}

func (c *CloudAdapter) Resident() bool                       { return false }
func (c *CloudAdapter) CanRevive() bool                      { return true }
func (c *CloudAdapter) SetWorkerTokens(_ *workertoken.Store) {}

func (c *CloudAdapter) SetOnProgress(fn func()) {
	c.mu.Lock()
	c.onProgress = fn
	c.mu.Unlock()
}

func (c *CloudAdapter) SetOnStateSync(fn func(session *model.Session, task *model.Task)) {
	c.mu.Lock()
	c.onStateSync = fn
	c.mu.Unlock()
}

func (c *CloudAdapter) cfg() *config.CloudConfig { return c.agent.Cloud }

func (c *CloudAdapter) EnsureSession(_ context.Context, session *model.Session) error {
	if res, ok := session.Remote["resumable"].(bool); ok && !res {
		return model.ValueErrorf("cloud session was terminated and cannot be resumed; start a new session")
	}
	return nil
}

// Request performs an authenticated JSON HTTP call against the configured cloud base_url.
func (c *CloudAdapter) Request(ctx context.Context, method, path string, body map[string]any) (map[string]any, error) {
	key, ok := secrets.CloudKey(c.cfg().Provider, c.cfg().APIKeyEnv)
	if !ok || key == "" {
		return nil, model.ValueErrorf("missing cloud API key environment variable %s", c.cfg().APIKeyEnv)
	}
	var reader io.Reader
	if body != nil {
		raw, err := json.Marshal(body)
		if err != nil {
			return nil, err
		}
		reader = bytes.NewReader(raw)
	}
	req, err := http.NewRequestWithContext(ctx, method, c.cfg().BaseURL+path, reader)
	if err != nil {
		return nil, errors.New("cloud API network request failed")
	}
	req.Header.Set("Authorization", "Bearer "+key)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := c.client.Do(req)
	if err != nil {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return nil, errors.New("cloud API network request failed")
	}
	defer func() { _ = resp.Body.Close() }()
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	if resp.StatusCode >= 300 {
		return nil, &CloudError{Status: resp.StatusCode}
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxCloudResponseBytes+1))
	if err != nil {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return nil, errors.New("cloud API network request failed")
	}
	if len(raw) > maxCloudResponseBytes {
		return nil, errors.New("cloud API response exceeded maximum size")
	}
	var parsed any
	if err := json.Unmarshal(raw, &parsed); err != nil {
		return nil, errors.New("cloud API returned invalid JSON")
	}
	cleaned := secrets.Redact(scrubSecret(parsed, key))
	obj, ok := cleaned.(map[string]any)
	if !ok {
		return nil, errors.New("cloud API response must be an object")
	}
	return obj, nil
}

func (c *CloudAdapter) updateLiveLocked(sessionID, nativeID, runID string) {
	ls := c.liveSessions[sessionID]
	if ls == nil {
		ls = &cloudLiveState{}
		c.liveSessions[sessionID] = ls
	}
	if nativeID != "" {
		ls.nativeID = nativeID
	}
	if runID != "" {
		ls.runID = runID
	}
}

func (c *CloudAdapter) record(session *model.Session, task *model.Task, fields map[string]any) {
	c.mu.Lock()
	if session.Remote == nil {
		session.Remote = map[string]any{}
	}
	var prevStatus, prevDetail any
	if task != nil {
		if task.Remote == nil {
			task.Remote = map[string]any{}
		}
		prevStatus = task.Remote["status"]
		prevDetail = task.Remote["status_detail"]
		for k, v := range fields {
			task.Remote[k] = v
			session.Remote[k] = v
		}
	} else {
		prevStatus = session.Remote["status"]
		prevDetail = session.Remote["status_detail"]
		for k, v := range fields {
			session.Remote[k] = v
		}
	}
	if runID, ok := fields["run_id"].(string); ok && runID != "" {
		c.updateLiveLocked(session.SessionID, model.Deref(session.NativeSessionID), runID)
	} else if nid := model.Deref(session.NativeSessionID); nid != "" {
		c.updateLiveLocked(session.SessionID, nid, "")
	}
	var curStatus, curDetail any
	if task != nil {
		curStatus = task.Remote["status"]
		curDetail = task.Remote["status_detail"]
	} else {
		curStatus = session.Remote["status"]
		curDetail = session.Remote["status_detail"]
	}
	statusChanged := !reflect.DeepEqual(prevStatus, curStatus) || !reflect.DeepEqual(prevDetail, curDetail)
	sessClone := session.Clone()
	var taskClone *model.Task
	if task != nil {
		taskClone = task.Clone()
	}
	cb := c.onProgress
	syncFn := c.onStateSync
	c.mu.Unlock()

	if statusChanged {
		transcript.AppendEvent(session.SessionID, "cloud_status", map[string]any{
			"status":        curStatus,
			"status_detail": curDetail,
		}, c.home)
	}
	if syncFn != nil {
		syncFn(sessClone, taskClone)
	}
	if cb != nil {
		cb()
	}
}

func (c *CloudAdapter) createShielded(ctx context.Context, session *model.Session, task *model.Task, path string, body map[string]any) (map[string]any, error) {
	// Shield creation POST from cancellation so native_session_id is always recorded and cancelable.
	shieldCtx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	data, err := c.Request(shieldCtx, http.MethodPost, path, body)
	if err != nil {
		return nil, err
	}
	if c.cfg().Provider == "cursor" {
		if agentObj, ok := data["agent"].(map[string]any); ok {
			if id, ok := agentObj["id"].(string); ok && id != "" {
				session.NativeSessionID = &id
			}
			c.record(session, task, map[string]any{"url": agentObj["url"]})
		}
		runObj, _ := data["run"].(map[string]any)
		var runID string
		if runObj != nil {
			runID, _ = runObj["id"].(string)
		}
		c.record(session, task, map[string]any{
			"provider": "cursor",
			"agent_id": model.Deref(session.NativeSessionID),
			"run_id":   runID,
		})
	} else {
		if sid, ok := data["session_id"].(string); ok && sid != "" {
			session.NativeSessionID = &sid
		}
		c.record(session, task, map[string]any{
			"provider":   "devin",
			"session_id": model.Deref(session.NativeSessionID),
			"url":        data["url"],
		})
	}
	if ctx.Err() != nil {
		c.mu.Lock()
		cr := c.cancelRequested[session.SessionID]
		c.mu.Unlock()
		if cr {
			_ = c.Cancel(context.Background(), session)
		}
		return nil, ctx.Err()
	}
	return data, nil
}

func sleepCtx(ctx context.Context, d time.Duration) error {
	if d <= 0 {
		return ctx.Err()
	}
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}

func (c *CloudAdapter) pollInterval() time.Duration {
	return time.Duration(c.cfg().PollIntervalSec * float64(time.Second))
}

func (c *CloudAdapter) RunTurn(ctx context.Context, session *model.Session, task *model.Task) (model.TurnResult, error) {
	if err := c.EnsureSession(ctx, session); err != nil {
		return model.TurnResult{}, err
	}
	c.mu.Lock()
	c.activeTasks[session.SessionID] = task
	delete(c.cancelRequested, session.SessionID)
	if nid := model.Deref(session.NativeSessionID); nid != "" {
		c.updateLiveLocked(session.SessionID, nid, "")
	}
	c.mu.Unlock()
	defer func() {
		c.mu.Lock()
		delete(c.activeTasks, session.SessionID)
		c.mu.Unlock()
		transcript.AppendEvent(session.SessionID, "turn_end", map[string]any{}, c.home)
	}()
	if c.cfg().Provider == "cursor" {
		return c.runCursor(ctx, session, task)
	}
	return c.runDevin(ctx, session, task)
}

func (c *CloudAdapter) runCursor(ctx context.Context, session *model.Session, task *model.Task) (model.TurnResult, error) {
	body := map[string]any{
		"prompt": map[string]any{"text": task.Message},
	}
	m := model.Deref(task.Model)
	if m == "" {
		m = model.Deref(c.cfg().Model)
	}
	if m != "" {
		body["model"] = map[string]any{"id": m}
	}
	var created map[string]any
	var err error
	if nid := model.Deref(session.NativeSessionID); nid != "" {
		p := "/v1/agents/" + url.PathEscape(nid) + "/runs"
		for attempt := 0; attempt < 4; attempt++ {
			created, err = c.createShielded(ctx, session, task, p, body)
			if err == nil {
				break
			}
			var ce *CloudError
			if !errors.As(err, &ce) || ce.Status != 409 || attempt == 3 {
				return model.TurnResult{}, err
			}
			backoff := time.Duration(c.cfg().PollIntervalSec * math.Pow(2, float64(attempt)) * float64(time.Second))
			if serr := sleepCtx(ctx, backoff); serr != nil {
				return model.TurnResult{}, serr
			}
		}
	} else {
		if repo := model.Deref(task.Repo); repo != "" {
			repoEntry := map[string]any{"url": repo}
			if ref := model.Deref(task.Ref); ref != "" {
				repoEntry["startingRef"] = ref
			}
			body["repos"] = []any{repoEntry}
		}
		body["autoCreatePR"] = c.cfg().AutoCreatePR
		created, err = c.createShielded(ctx, session, task, "/v1/agents", body)
		if err != nil {
			return model.TurnResult{}, err
		}
	}
	agentID := model.Deref(session.NativeSessionID)
	if agentID == "" {
		return model.TurnResult{}, errors.New("cursor cloud response missing agent.id")
	}
	session.Model = task.Model
	session.Effort = task.Effort
	runObj, _ := created["run"].(map[string]any)
	runID, _ := runObj["id"].(string)
	if runID == "" {
		return model.TurnResult{}, errors.New("cursor cloud response missing run.id")
	}
	c.record(session, task, map[string]any{
		"provider": "cursor",
		"agent_id": agentID,
		"run_id":   runID,
	})
	pollPath := "/v1/agents/" + url.PathEscape(agentID) + "/runs/" + url.PathEscape(runID)
	for {
		status, _ := runObj["status"].(string)
		c.record(session, task, map[string]any{"status": status})
		if status == "FINISHED" || status == "ERROR" || status == "EXPIRED" || status == "CANCELLED" {
			break
		}
		if err := sleepCtx(ctx, c.pollInterval()); err != nil {
			return model.TurnResult{}, err
		}
		runObj, err = c.Request(ctx, http.MethodGet, pollPath, nil)
		if err != nil {
			return model.TurnResult{}, err
		}
		if st, ok := runObj["status"].(string); !ok || st == "" {
			return model.TurnResult{}, errors.New("cursor cloud poll response missing status")
		}
	}
	gitObj, _ := runObj["git"].(map[string]any)
	branches, _ := gitObj["branches"].([]any)
	if branches == nil {
		branches = []any{}
	}
	prURLs := []string{}
	for _, b := range branches {
		if bm, ok := b.(map[string]any); ok {
			if pu, ok := bm["prUrl"].(string); ok && pu != "" {
				prURLs = append(prURLs, pu)
			}
		}
	}
	c.record(session, task, map[string]any{
		"branches": branches,
		"pr_urls":  prURLs,
	})
	text, _ := runObj["result"].(string)
	if text != "" {
		transcript.AppendEvent(session.SessionID, "message_chunk", map[string]any{"text": text}, c.home)
	}
	usage := map[string]any{}
	if uresp, uerr := c.Request(ctx, http.MethodGet, "/v1/agents/"+url.PathEscape(agentID)+"/usage?runId="+url.QueryEscape(runID), nil); uerr == nil {
		if tu, ok := uresp["totalUsage"].(map[string]any); ok {
			usage = tu
		}
	}
	status, _ := runObj["status"].(string)
	stopReason := "end_turn"
	if status == "CANCELLED" {
		stopReason = "cancelled"
	}
	errStr := ""
	if status == "ERROR" || status == "EXPIRED" {
		errStr = status
	}
	c.mu.Lock()
	remoteCopy := cloneAnyMap(task.Remote)
	c.mu.Unlock()
	return model.TurnResult{
		Text:            text,
		Remote:          remoteCopy,
		Usage:           usage,
		NativeSessionID: agentID,
		ObservedModel:   m,
		StopReason:      stopReason,
		Error:           errStr,
	}, nil
}

func (c *CloudAdapter) devinRoot() (string, error) {
	org := model.Deref(c.cfg().OrgID)
	if org == "" {
		org = os.Getenv(c.cfg().OrgIDEnv)
	}
	if org == "" {
		return "", model.ValueErrorf("Devin cloud requires org_id or its org_id_env environment variable")
	}
	return "/v3/organizations/" + url.PathEscape(org) + "/sessions", nil
}

func (c *CloudAdapter) devinPath(nativeID string) (string, error) {
	root, err := c.devinRoot()
	if err != nil {
		return "", err
	}
	did := nativeID
	if !strings.HasPrefix(did, "devin-") {
		did = "devin-" + did
	}
	return root + "/" + url.PathEscape(did), nil
}

func (c *CloudAdapter) devinMessages(ctx context.Context, path string) ([]map[string]any, error) {
	var messages []map[string]any
	var cursor string
	seen := map[string]bool{}
	for {
		q := "?first=200"
		if cursor != "" {
			q += "&after=" + url.QueryEscape(cursor)
		}
		page, err := c.Request(ctx, http.MethodGet, path+"/messages"+q, nil)
		if err != nil {
			return nil, err
		}
		if items, ok := page["items"].([]any); ok {
			for _, it := range items {
				if m, ok := it.(map[string]any); ok {
					messages = append(messages, m)
				}
			}
		}
		hasNext, _ := page["has_next_page"].(bool)
		if !hasNext {
			return messages, nil
		}
		nextCursor, _ := page["end_cursor"].(string)
		if nextCursor == "" || seen[nextCursor] {
			return nil, errors.New("cloud messages pagination did not advance")
		}
		seen[nextCursor] = true
		cursor = nextCursor
	}
}

func devinMessageKey(m map[string]any, idx int) string {
	if rawID, ok := m["event_id"]; ok && rawID != nil {
		switch x := rawID.(type) {
		case string:
			if x != "" {
				return "id:" + x
			}
		case float64:
			return fmt.Sprintf("id:%.0f", x)
		case int64:
			return fmt.Sprintf("id:%d", x)
		case json.Number:
			if x.String() != "" {
				return "id:" + x.String()
			}
		default:
			if s := fmt.Sprint(x); s != "" {
				return "id:" + s
			}
		}
	}
	// Fallback deterministic key when event_id is omitted so repeated polls never duplicate messages.
	return fmt.Sprintf("pos:%d|%v|%v|%v", idx, m["source"], m["timestamp"], m["message"])
}

func (c *CloudAdapter) runDevin(ctx context.Context, session *model.Session, task *model.Task) (model.TurnResult, error) {
	root, err := c.devinRoot()
	if err != nil {
		return model.TurnResult{}, err
	}
	reqModel := model.Deref(task.Model)
	reqEffort := model.Deref(task.Effort)
	if reqModel == "" && reqEffort != "" {
		if _, ok := devinEffortModes[reqEffort]; !ok {
			return model.TurnResult{}, model.ValueErrorf("Devin effort must be off, low, medium, high or max; use model for a Devin mode")
		}
	}
	mode := reqModel
	if mode == "" {
		mode = devinEffortModes[reqEffort]
	}
	if mode == "" {
		mode = model.Deref(c.cfg().DevinMode)
	}
	seen := map[string]bool{}
	var path string
	if nid := model.Deref(session.NativeSessionID); nid != "" {
		path, err = c.devinPath(nid)
		if err != nil {
			return model.TurnResult{}, err
		}
		prevMsgs, merr := c.devinMessages(ctx, path)
		if merr != nil {
			return model.TurnResult{}, merr
		}
		for idx, m := range prevMsgs {
			seen[devinMessageKey(m, idx)] = true
		}
		prevMode, _ := session.Remote["devin_mode"].(string)
		if mode != "" && mode != prevMode {
			return model.TurnResult{}, model.ValueErrorf("Devin mode cannot change on a follow-up; start a new session")
		}
		if _, err := c.Request(ctx, http.MethodPost, path+"/messages", map[string]any{"message": task.Message}); err != nil {
			return model.TurnResult{}, err
		}
	} else {
		prompt := task.Message
		if ref := model.Deref(task.Ref); ref != "" {
			prompt += "\nUse repository ref: " + ref
		}
		body := map[string]any{"prompt": prompt}
		if repo := model.Deref(task.Repo); repo != "" {
			body["repos"] = []string{repo}
		}
		if mode != "" {
			body["devin_mode"] = mode
		}
		if c.cfg().MaxACULimit != nil {
			body["max_acu_limit"] = *c.cfg().MaxACULimit
		}
		data, cerr := c.createShielded(ctx, session, task, root, body)
		if cerr != nil {
			return model.TurnResult{}, cerr
		}
		if model.Deref(session.NativeSessionID) == "" {
			return model.TurnResult{}, errors.New("Devin cloud response missing session_id")
		}
		path, err = c.devinPath(model.Deref(session.NativeSessionID))
		if err != nil {
			return model.TurnResult{}, err
		}
		var modeVal any
		if mode != "" {
			modeVal = mode
		}
		c.record(session, task, map[string]any{
			"url":        data["url"],
			"devin_mode": modeVal,
		})
	}
	session.Model = task.Model
	session.Effort = task.Effort
	c.record(session, task, map[string]any{
		"provider":   "devin",
		"session_id": model.Deref(session.NativeSessionID),
	})

	var texts []string
	var data map[string]any
	var status, detail string
	for {
		data, err = c.Request(ctx, http.MethodGet, path, nil)
		if err != nil {
			return model.TurnResult{}, err
		}
		var hasStatus bool
		status, hasStatus = data["status"].(string)
		detail, _ = data["status_detail"].(string)
		if !hasStatus || status == "" {
			return model.TurnResult{}, errors.New("Devin cloud poll response missing status")
		}
		c.record(session, task, map[string]any{
			"status":        data["status"],
			"status_detail": data["status_detail"],
		})
		msgs, merr := c.devinMessages(ctx, path)
		if merr != nil {
			return model.TurnResult{}, merr
		}
		for idx, m := range msgs {
			key := devinMessageKey(m, idx)
			if seen[key] {
				continue
			}
			seen[key] = true
			if m["source"] == "devin" {
				t, _ := m["message"].(string)
				texts = append(texts, t)
				transcript.AppendEvent(session.SessionID, "message_chunk", map[string]any{"text": t}, c.home)
			}
		}
		if status == "exit" || status == "error" || devinFailureDetails[detail] ||
			detail == "finished" || detail == "waiting_for_user" || detail == "waiting_for_approval" {
			break
		}
		if err := sleepCtx(ctx, c.pollInterval()); err != nil {
			return model.TurnResult{}, err
		}
	}
	prURLs := []string{}
	if prs, ok := data["pull_requests"].([]any); ok {
		for _, p := range prs {
			if pm, ok := p.(map[string]any); ok {
				if pu, ok := pm["pr_url"].(string); ok && pu != "" {
					prURLs = append(prURLs, pu)
				}
			}
		}
	}
	c.record(session, task, map[string]any{
		"pr_urls":           prURLs,
		"structured_output": data["structured_output"],
	})
	if so := data["structured_output"]; so != nil {
		var buf bytes.Buffer
		enc := json.NewEncoder(&buf)
		enc.SetEscapeHTML(false)
		_ = enc.Encode(so)
		texts = append(texts, strings.TrimSpace(buf.String()))
	}
	acus := data["acus_consumed"]
	if acus == nil {
		acus = 0
	}
	errStr := ""
	if status == "error" || devinFailureDetails[detail] {
		if detail != "" {
			errStr = detail
		} else {
			errStr = status
		}
	}
	var warnings []string
	if detail == "waiting_for_approval" {
		warnings = []string{"Devin is waiting for approval"}
	}
	c.mu.Lock()
	remoteCopy := cloneAnyMap(task.Remote)
	c.mu.Unlock()
	return model.TurnResult{
		Text:            strings.Join(texts, "\n"),
		NativeSessionID: model.Deref(session.NativeSessionID),
		Remote:          remoteCopy,
		Usage:           map[string]any{"acus_consumed": acus},
		ObservedModel:   mode,
		StopReason:      "end_turn",
		Error:           errStr,
		Warnings:        warnings,
	}, nil
}

func (c *CloudAdapter) Cancel(ctx context.Context, session *model.Session) error {
	if session == nil {
		return nil
	}
	c.mu.Lock()
	c.cancelRequested[session.SessionID] = true
	active := c.activeTasks[session.SessionID]
	ls := c.liveSessions[session.SessionID]
	var liveNID, liveRunID string
	if ls != nil {
		liveNID = ls.nativeID
		liveRunID = ls.runID
	}
	c.mu.Unlock()

	// Prefer live adapter state so Turn-1 and Turn-2+ cancel always hits the current remote ID/run.
	nid := liveNID
	if nid == "" {
		nid = model.Deref(session.NativeSessionID)
	}
	if nid == "" {
		return nil
	}
	if c.cfg().Provider == "cursor" {
		runID := liveRunID
		if runID == "" && session.Remote != nil {
			runID, _ = session.Remote["run_id"].(string)
		}
		if runID != "" {
			p := "/v1/agents/" + url.PathEscape(nid) + "/runs/" + url.PathEscape(runID) + "/cancel"
			if _, err := c.Request(ctx, http.MethodPost, p, nil); err != nil {
				var ce *CloudError
				if !errors.As(err, &ce) || ce.Status != 409 {
					return err
				}
				return nil
			}
			c.record(session, active, map[string]any{"status": "CANCELLED"})
		}
		return nil
	}
	if session.Remote != nil {
		if res, ok := session.Remote["resumable"].(bool); ok && !res {
			return nil
		}
	}
	p, err := c.devinPath(nid)
	if err != nil {
		return err
	}
	data, err := c.Request(ctx, http.MethodDelete, p+"?archive=false", nil)
	if err != nil {
		return err
	}
	c.record(session, active, map[string]any{
		"resumable":     false,
		"status":        data["status"],
		"status_detail": data["status_detail"],
	})
	return nil
}

func (c *CloudAdapter) Shutdown(_ context.Context, _ *model.Session) error { return nil }

func (c *CloudAdapter) EndSession(ctx context.Context, session *model.Session) error {
	if session == nil {
		return nil
	}
	c.mu.Lock()
	ls := c.liveSessions[session.SessionID]
	var liveNID string
	if ls != nil {
		liveNID = ls.nativeID
	}
	delete(c.liveSessions, session.SessionID)
	c.mu.Unlock()

	nid := liveNID
	if nid == "" {
		nid = model.Deref(session.NativeSessionID)
	}
	if c.cfg().Provider == "cursor" && nid != "" {
		_, err := c.Request(ctx, http.MethodPost, "/v1/agents/"+url.PathEscape(nid)+"/archive", nil)
		return err
	}
	if c.cfg().Provider == "devin" {
		return c.Cancel(ctx, session)
	}
	return nil
}

func cloneAnyMap(in map[string]any) map[string]any {
	out := make(map[string]any, len(in))
	for k, v := range in {
		out[k] = v
	}
	return out
}
