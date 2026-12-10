package acp_test

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Fei-Craft/Agent-Bridge/go-v2/internal/acp"
	"github.com/Fei-Craft/Agent-Bridge/go-v2/internal/config"
	"github.com/Fei-Craft/Agent-Bridge/go-v2/internal/model"
	"github.com/Fei-Craft/Agent-Bridge/go-v2/internal/proc"
)

func TestMain(m *testing.M) {
	if os.Getenv("GO_WANT_ACP_HELPER") == "1" {
		runFakeACPHelper()
		os.Exit(0)
	}
	os.Exit(m.Run())
}

// runFakeACPHelper implements a configurable fake ACP v1/v2 NDJSON JSON-RPC 2.0 agent
// driven by FAKE_ACP_MODE and optional FAKE_ACP_LOG.
func runFakeACPHelper() {
	mode := os.Getenv("FAKE_ACP_MODE")
	logPath := os.Getenv("FAKE_ACP_LOG")
	var logMu sync.Mutex
	record := func(entry string) {
		if logPath == "" {
			return
		}
		logMu.Lock()
		defer logMu.Unlock()
		f, err := os.OpenFile(logPath, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
		if err == nil {
			_, _ = f.WriteString(entry + "\n")
			_ = f.Close()
		}
	}

	var writeMu sync.Mutex
	send := func(v any) {
		b, _ := json.Marshal(v)
		b = append(b, '\n')
		writeMu.Lock()
		_, _ = os.Stdout.Write(b)
		writeMu.Unlock()
	}

	br := bufio.NewReader(os.Stdin)
	sessionSeq := 0
	var cancelCh chan struct{}
	var cancelMu sync.Mutex
	reqID := 1000
	pendingClientResp := map[int]chan json.RawMessage{}
	var pendingMu sync.Mutex

	for {
		line, err := proc.ReadLineUnlimited(br)
		if err != nil {
			return
		}
		trimmed := strings.TrimSpace(string(line))
		if trimmed == "" {
			continue
		}
		var msg map[string]any
		if json.Unmarshal([]byte(trimmed), &msg) != nil {
			continue
		}
		method, hasMethod := msg["method"].(string)
		id, hasID := msg["id"]
		if !hasMethod && hasID {
			if f, ok := id.(float64); ok {
				pendingMu.Lock()
				ch := pendingClientResp[int(f)]
				delete(pendingClientResp, int(f))
				pendingMu.Unlock()
				if ch != nil {
					rb, _ := json.Marshal(msg["result"])
					ch <- rb
				}
			}
			continue
		}
		params, _ := msg["params"].(map[string]any)
		record(method + ":" + trimmed)

		switch method {
		case "initialize":
			pv := 1
			if f, ok := params["protocolVersion"].(float64); ok {
				pv = int(f)
			}
			if mode == "v1_reject_v2" && pv == 2 {
				send(map[string]any{
					"jsonrpc": "2.0",
					"id":      id,
					"error":   map[string]any{"code": -32022, "message": "unsupported protocol version"},
				})
				continue
			}
			switch {
			case strings.HasPrefix(mode, "v2"):
				send(map[string]any{
					"jsonrpc": "2.0",
					"id":      id,
					"result": map[string]any{
						"protocolVersion": 2,
						"capabilities":    map[string]any{},
					},
				})
			default:
				send(map[string]any{
					"jsonrpc": "2.0",
					"id":      id,
					"result": map[string]any{
						"protocolVersion": 1,
						"agentCapabilities": map[string]any{
							"loadSession": mode != "v1_no_load",
						},
					},
				})
			}

		case "session/new":
			sessionSeq++
			sid := fmt.Sprintf("native-%d", sessionSeq)
			res := map[string]any{"sessionId": sid}
			if mode == "v2_config" {
				res["configOptions"] = []any{
					map[string]any{
						"configId":     "model",
						"type":         "id",
						"currentValue": "gpt-4",
						"options": []any{
							map[string]any{"value": "gpt-4", "name": "GPT-4"},
							map[string]any{"value": "gpt-5", "name": "GPT-5"},
						},
					},
					map[string]any{
						"configId":     "reasoning_effort",
						"type":         "id",
						"currentValue": "medium",
						"options": []any{
							map[string]any{"value": "low", "name": "Low"},
							map[string]any{"value": "medium", "name": "Medium"},
							map[string]any{"value": "high", "name": "High"},
						},
					},
					map[string]any{
						"configId":     "thinking",
						"type":         "boolean",
						"currentValue": false,
					},
				}
			}
			if mode == "v1_grok_setmodel" {
				res["models"] = map[string]any{
					"currentModelId": "grok-3",
					"availableModels": []any{
						map[string]any{"modelId": "grok-3"},
						map[string]any{"modelId": "grok-4"},
					},
				}
			}
			send(map[string]any{"jsonrpc": "2.0", "id": id, "result": res})

		case "session/load":
			if mode == "v1_load_fail" {
				send(map[string]any{
					"jsonrpc": "2.0",
					"id":      id,
					"error":   map[string]any{"code": -32002, "message": "session not found"},
				})
				continue
			}
			send(map[string]any{"jsonrpc": "2.0", "id": id, "result": map[string]any{}})

		case "session/resume":
			if mode == "v1_load_fail" {
				send(map[string]any{
					"jsonrpc": "2.0",
					"id":      id,
					"error":   map[string]any{"code": -32002, "message": "session not found"},
				})
				continue
			}
			send(map[string]any{"jsonrpc": "2.0", "id": id, "result": map[string]any{}})

		case "session/set_config_option":
			cid, _ := params["configId"].(string)
			val := params["value"]
			send(map[string]any{
				"jsonrpc": "2.0",
				"id":      id,
				"result": map[string]any{
					"configOptions": []any{
						map[string]any{"configId": cid, "type": params["type"], "currentValue": val},
					},
				},
			})

		case "session/setModel":
			// Simulate older grok server returning -32601 to verify fallback to session/set_model
			send(map[string]any{
				"jsonrpc": "2.0",
				"id":      id,
				"error":   map[string]any{"code": -32601, "message": "Method not found"},
			})

		case "session/set_model":
			send(map[string]any{"jsonrpc": "2.0", "id": id, "result": map[string]any{}})

		case "session/close":
			send(map[string]any{"jsonrpc": "2.0", "id": id, "result": map[string]any{}})

		case "session/cancel":
			cancelMu.Lock()
			if cancelCh != nil {
				select {
				case <-cancelCh:
				default:
					close(cancelCh)
				}
			}
			cancelMu.Unlock()

		case "session/prompt":
			sid, _ := params["sessionId"].(string)
			promptText := ""
			if arr, ok := params["prompt"].([]any); ok && len(arr) > 0 {
				if blk, ok := arr[0].(map[string]any); ok {
					promptText, _ = blk["text"].(string)
				}
			}
			switch mode {
			case "v1_echo", "v1_reject_v2", "v1_cursor_meta", "v1_load_fail", "v1_grok_setmodel":
				send(map[string]any{
					"jsonrpc": "2.0",
					"method":  "session/update",
					"params": map[string]any{
						"sessionId": sid,
						"update": map[string]any{
							"sessionUpdate": "agent_message_chunk",
							"content":       map[string]any{"type": "text", "text": "v1:" + promptText},
						},
					},
				})
				send(map[string]any{"jsonrpc": "2.0", "id": id, "result": map[string]any{"stopReason": "end_turn"}})

			case "v1_order_200":
				for i := 0; i < 200; i++ {
					send(map[string]any{
						"jsonrpc": "2.0",
						"method":  "session/update",
						"params": map[string]any{
							"sessionId": sid,
							"update": map[string]any{
								"sessionUpdate": "agent_message_chunk",
								"content":       map[string]any{"type": "text", "text": fmt.Sprintf("[%d]", i)},
							},
						},
					})
				}
				send(map[string]any{"jsonrpc": "2.0", "id": id, "result": map[string]any{"stopReason": "end_turn"}})

			case "v1_flood_17mb":
				// Write 17 MiB single-line stderr flood (NO newlines) concurrently + 17 MiB stdout JSON line.
				var wg sync.WaitGroup
				wg.Add(1)
				go func() {
					defer wg.Done()
					chunk := strings.Repeat("E", 64*1024)
					for written := 0; written < 17*1024*1024; written += len(chunk) {
						_, _ = os.Stderr.WriteString(chunk)
					}
					_, _ = os.Stderr.WriteString("STDERR_TAIL_OK")
				}()
				big := strings.Repeat("Z", 17*1024*1024)
				send(map[string]any{
					"jsonrpc": "2.0",
					"method":  "session/update",
					"params": map[string]any{
						"sessionId": sid,
						"update": map[string]any{
							"sessionUpdate": "agent_message_chunk",
							"content":       map[string]any{"type": "text", "text": big},
						},
					},
				})
				wg.Wait()
				send(map[string]any{"jsonrpc": "2.0", "id": id, "result": map[string]any{"stopReason": "end_turn"}})

			case "v1_permission":
				reqID++
				rid := reqID
				ch := make(chan json.RawMessage, 1)
				pendingMu.Lock()
				pendingClientResp[rid] = ch
				pendingMu.Unlock()
				send(map[string]any{
					"jsonrpc": "2.0",
					"id":      rid,
					"method":  "session/request_permission",
					"params": map[string]any{
						"sessionId": sid,
						"toolCall":  map[string]any{"toolCallId": "tc-1", "title": "write file"},
						"options": []any{
							map[string]any{"optionId": "opt-always", "name": "Allow Always", "kind": "allow_always"},
							map[string]any{"optionId": "opt-once", "name": "Allow Once", "kind": "allow_once"},
							map[string]any{"optionId": "opt-reject", "name": "Reject", "kind": "reject_once"},
						},
					},
				})
				go func(promptID any) {
					respRaw := <-ch
					record("perm_resp:" + string(respRaw))
					send(map[string]any{
						"jsonrpc": "2.0",
						"method":  "session/update",
						"params": map[string]any{
							"sessionId": sid,
							"update": map[string]any{
								"sessionUpdate": "agent_message_chunk",
								"content":       map[string]any{"type": "text", "text": "perm:" + string(respRaw)},
							},
						},
					})
					send(map[string]any{"jsonrpc": "2.0", "id": promptID, "result": map[string]any{"stopReason": "end_turn"}})
				}(id)

			case "v1_cancel":
				cancelMu.Lock()
				cancelCh = make(chan struct{})
				ch := cancelCh
				cancelMu.Unlock()
				go func(promptID any) {
					<-ch
					send(map[string]any{"jsonrpc": "2.0", "id": promptID, "result": map[string]any{"stopReason": "cancelled"}})
				}(id)

			case "v2_async", "v2_config":
				// Async response returning messageId immediately; completion arrives via state_update -> idle.
				send(map[string]any{"jsonrpc": "2.0", "id": id, "result": map[string]any{"messageId": "msg-1"}})
				send(map[string]any{
					"jsonrpc": "2.0",
					"method":  "session/update",
					"params": map[string]any{
						"sessionId": sid,
						"update":    map[string]any{"sessionUpdate": "state_update", "state": "running"},
					},
				})
				// Whole-message upsert (initial then replaced with final text)
				send(map[string]any{
					"jsonrpc": "2.0",
					"method":  "session/update",
					"params": map[string]any{
						"sessionId": sid,
						"update": map[string]any{
							"sessionUpdate": "agent_message",
							"messageId":     "am-1",
							"content":       []any{map[string]any{"type": "text", "text": "draft"}},
						},
					},
				})
				send(map[string]any{
					"jsonrpc": "2.0",
					"method":  "session/update",
					"params": map[string]any{
						"sessionId": sid,
						"update": map[string]any{
							"sessionUpdate": "agent_message",
							"messageId":     "am-1",
							"content":       []any{map[string]any{"type": "text", "text": "v2-final:" + promptText}},
						},
					},
				})
				// Tool call update with v2 diff.changes paths
				send(map[string]any{
					"jsonrpc": "2.0",
					"method":  "session/update",
					"params": map[string]any{
						"sessionId": sid,
						"update": map[string]any{
							"sessionUpdate": "tool_call_update",
							"toolCallId":    "tc-v2-1",
							"title":         "edit file",
							"kind":          "edit",
							"status":        "completed",
							"content": []any{
								map[string]any{
									"type": "diff",
									"changes": []any{
										map[string]any{"path": "changed_v2.go", "oldPath": "old_v2.go"},
									},
								},
							},
						},
					},
				})
				send(map[string]any{
					"jsonrpc": "2.0",
					"method":  "session/update",
					"params": map[string]any{
						"sessionId": sid,
						"update": map[string]any{
							"sessionUpdate": "state_update",
							"state":         "idle",
							"stopReason":    "end_turn",
							"usage":         map[string]any{"inputTokens": 12, "outputTokens": 34},
						},
					},
				})

			case "v2_stale_idle":
				// C8: emit a stale state_update(idle) BEFORE session/prompt response (with NO current-turn output),
				// plus M16: a foreign sessionId chunk that must be ignored, then real output + final idle.
				send(map[string]any{
					"jsonrpc": "2.0",
					"method":  "session/update",
					"params": map[string]any{
						"sessionId": sid,
						"update": map[string]any{
							"sessionUpdate": "state_update",
							"state":         "idle",
							"stopReason":    "end_turn",
						},
					},
				})
				send(map[string]any{
					"jsonrpc": "2.0",
					"method":  "session/update",
					"params": map[string]any{
						"sessionId": "foreign-session-999",
						"update": map[string]any{
							"sessionUpdate": "agent_message_chunk",
							"content":       map[string]any{"type": "text", "text": "FOREIGN_LEAK"},
						},
					},
				})
				send(map[string]any{"jsonrpc": "2.0", "id": id, "result": map[string]any{"messageId": "msg-stale"}})
				time.Sleep(40 * time.Millisecond)
				send(map[string]any{
					"jsonrpc": "2.0",
					"method":  "session/update",
					"params": map[string]any{
						"sessionId": sid,
						"update":    map[string]any{"sessionUpdate": "state_update", "state": "running"},
					},
				})
				send(map[string]any{
					"jsonrpc": "2.0",
					"method":  "session/update",
					"params": map[string]any{
						"sessionId": sid,
						"update": map[string]any{
							"sessionUpdate": "agent_message",
							"messageId":     "am-real",
							"content":       []any{map[string]any{"type": "text", "text": "real-after-stale"}},
						},
					},
				})
				send(map[string]any{
					"jsonrpc": "2.0",
					"method":  "session/update",
					"params": map[string]any{
						"sessionId": sid,
						"update": map[string]any{
							"sessionUpdate": "state_update",
							"state":         "idle",
							"stopReason":    "end_turn",
						},
					},
				})

			case "v2_race_idle_before_resp":
				// Send content + idle state_update BEFORE responding to session/prompt!
				send(map[string]any{
					"jsonrpc": "2.0",
					"method":  "session/update",
					"params": map[string]any{
						"sessionId": sid,
						"update": map[string]any{
							"sessionUpdate": "agent_message_chunk",
							"content":       map[string]any{"type": "text", "text": "fast-race-ok"},
						},
					},
				})
				send(map[string]any{
					"jsonrpc": "2.0",
					"method":  "session/update",
					"params": map[string]any{
						"sessionId": sid,
						"update": map[string]any{
							"sessionUpdate": "state_update",
							"state":         "idle",
							"stopReason":    "end_turn",
						},
					},
				})
				time.Sleep(20 * time.Millisecond)
				send(map[string]any{"jsonrpc": "2.0", "id": id, "result": map[string]any{"messageId": "msg-race"}})

			case "v2_error":
				send(map[string]any{"jsonrpc": "2.0", "id": id, "result": map[string]any{"messageId": "msg-err"}})
				send(map[string]any{
					"jsonrpc": "2.0",
					"method":  "session/update",
					"params": map[string]any{
						"sessionId": sid,
						"update": map[string]any{
							"sessionUpdate": "state_update",
							"state":         "idle",
							"stopReason":    "error",
							"error":         map[string]any{"code": -32001, "message": "upstream boom"},
						},
					},
				})
			}
		}
	}
}

func makeHelperAgent(t *testing.T, name, mode, logPath, permission string) (*acp.Adapter, string) {
	t.Helper()
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	home := t.TempDir()
	env := map[string]string{
		"GO_WANT_ACP_HELPER": "1",
		"FAKE_ACP_MODE":      mode,
	}
	if logPath != "" {
		env["FAKE_ACP_LOG"] = logPath
	}
	if permission == "" {
		permission = "allow_once"
	}
	cfg := &config.AgentConfig{
		Name:             name,
		Protocol:         "acp",
		Command:          []string{exe},
		Env:              env,
		PermissionPolicy: permission,
		Revivable:        true,
	}
	ad := acp.NewAdapter(cfg, home, config.DefaultEnvConfig())
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		_ = ad.Shutdown(ctx, nil)
	})
	return ad, home
}

func TestACPv1EchoDowngradeAndLoadRecreation(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	// Standard v2->v1 downgrade when agent returns protocolVersion: 1 (reuses connection).
	logPath := filepath.Join(t.TempDir(), "log.txt")
	ad, _ := makeHelperAgent(t, "codex", "v1_echo", logPath, "allow_once")
	cwd := t.TempDir()
	sess := &model.Session{SessionID: "s1", Agent: "codex", Cwd: cwd}
	task := &model.Task{TaskID: "t1", SessionID: "s1", Agent: "codex", Cwd: cwd, Message: "hello"}
	res, err := ad.RunTurn(ctx, sess, task)
	if err != nil {
		t.Fatalf("RunTurn v1_echo: %v", err)
	}
	if res.Text != "v1:hello" || res.StopReason != "end_turn" {
		t.Fatalf("unexpected v1 result: %#v", res)
	}
	rawLog, _ := os.ReadFile(logPath)
	if count := strings.Count(string(rawLog), "initialize:"); count != 1 {
		t.Fatalf("expected connection reuse (1 initialize), got %d:\n%s", count, rawLog)
	}

	// Strict v1 agent rejecting protocolVersion: 2 with -32022 retries v1 cleanly.
	ad2, _ := makeHelperAgent(t, "codex", "v1_reject_v2", "", "allow_once")
	sess2 := &model.Session{SessionID: "s2", Agent: "codex", Cwd: cwd}
	res2, err := ad2.RunTurn(ctx, sess2, &model.Task{TaskID: "t2", SessionID: "s2", Agent: "codex", Cwd: cwd, Message: "fallback"})
	if err != nil || res2.Text != "v1:fallback" {
		t.Fatalf("v1_reject_v2 failed: res=%#v err=%v", res2, err)
	}

	// Cursor reconnects with v1 clientCapabilities._meta when agent downgrades to v1.
	cursorLog := filepath.Join(t.TempDir(), "cursor.txt")
	ad3, _ := makeHelperAgent(t, "cursor", "v1_cursor_meta", cursorLog, "allow_once")
	sess3 := &model.Session{SessionID: "s3", Agent: "cursor", Cwd: cwd}
	res3, err := ad3.RunTurn(ctx, sess3, &model.Task{TaskID: "t3", SessionID: "s3", Agent: "cursor", Cwd: cwd, Message: "hi"})
	if err != nil || res3.Text != "v1:hi" {
		t.Fatalf("v1_cursor_meta failed: res=%#v err=%v", res3, err)
	}
	cLog, _ := os.ReadFile(cursorLog)
	if !strings.Contains(string(cLog), "parameterizedModelPicker") {
		t.Fatalf("expected cursor v1 reconnect with parameterizedModelPicker capability:\n%s", cLog)
	}

	// Failed session/load recreates session with warning.
	ad4, _ := makeHelperAgent(t, "codex", "v1_load_fail", "", "allow_once")
	oldID := "stale-native"
	sess4 := &model.Session{SessionID: "s4", Agent: "codex", Cwd: cwd, NativeSessionID: &oldID}
	res4, err := ad4.RunTurn(ctx, sess4, &model.Task{TaskID: "t4", SessionID: "s4", Agent: "codex", Cwd: cwd, Message: "again"})
	if err != nil || res4.Text != "v1:again" {
		t.Fatalf("v1_load_fail failed: res=%#v err=%v", res4, err)
	}
	if len(res4.Warnings) == 0 || sess4.NativeSessionID == nil || *sess4.NativeSessionID == oldID {
		t.Fatalf("expected recreation warning and new native ID, warnings=%v nid=%v", res4.Warnings, sess4.NativeSessionID)
	}
}

func TestACPv2AsyncUpsertDiffConfigRaceErrorAndClose(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	cwd := t.TempDir()

	// Async v2 turn with whole-message upsert, diff.changes paths, configId + type, and session/close on Shutdown.
	logPath := filepath.Join(t.TempDir(), "v2.log")
	ad, _ := makeHelperAgent(t, "codex", "v2_config", logPath, "allow_once")
	sess := &model.Session{
		SessionID: "sv2",
		Agent:     "codex",
		Cwd:       cwd,
		Model:     model.Ptr("gpt-5"),
		Effort:    model.Ptr("high"),
	}
	res, err := ad.RunTurn(ctx, sess, &model.Task{
		TaskID:    "tv2",
		SessionID: "sv2",
		Agent:     "codex",
		Cwd:       cwd,
		Message:   "build",
		Model:     model.Ptr("gpt-5"),
		Effort:    model.Ptr("high"),
	})
	if err != nil {
		t.Fatalf("RunTurn v2_config: %v", err)
	}
	if res.Text != "v2-final:build" {
		t.Fatalf("v2 upsert text = %q, want %q", res.Text, "v2-final:build")
	}
	if !slices.Contains(res.FilesChanged, "changed_v2.go") {
		t.Fatalf("expected v2 diff.changes path changed_v2.go in %v", res.FilesChanged)
	}
	if res.Usage == nil || int(res.Usage["inputTokens"].(float64)) != 12 {
		t.Fatalf("expected v2 usage propagated, got %#v", res.Usage)
	}
	_ = ad.Shutdown(ctx, sess)

	logBytes, _ := os.ReadFile(logPath)
	logStr := string(logBytes)
	if !strings.Contains(logStr, `"configId":"model"`) || !strings.Contains(logStr, `"type":"id"`) {
		t.Fatalf("expected v2 session/set_config_option with configId and type=id:\n%s", logStr)
	}
	if !strings.Contains(logStr, "session/close:") {
		t.Fatalf("expected v2 session/close on Shutdown:\n%s", logStr)
	}

	// Fast state_update idle racing before session/prompt response returns.
	adRace, _ := makeHelperAgent(t, "codex", "v2_race_idle_before_resp", "", "allow_once")
	resRace, err := adRace.RunTurn(ctx, &model.Session{SessionID: "sr", Agent: "codex", Cwd: cwd}, &model.Task{
		TaskID: "tr", SessionID: "sr", Agent: "codex", Cwd: cwd, Message: "race",
	})
	if err != nil || resRace.Text != "fast-race-ok" {
		t.Fatalf("v2 fast race failed: res=%#v err=%v", resRace, err)
	}

	// v2 error stopReason surfaces error cleanly.
	adErr, _ := makeHelperAgent(t, "codex", "v2_error", "", "allow_once")
	_, err = adErr.RunTurn(ctx, &model.Session{SessionID: "se", Agent: "codex", Cwd: cwd}, &model.Task{
		TaskID: "te", SessionID: "se", Agent: "codex", Cwd: cwd, Message: "boom",
	})
	if err == nil || !strings.Contains(err.Error(), "upstream boom") {
		t.Fatalf("expected v2 error 'upstream boom', got %v", err)
	}
}

func TestACPPermissionPolicyCancelAndGrokRawCallFallback(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	cwd := t.TempDir()

	// allow_once MUST pick opt-once and MUST NOT pick opt-always.
	adOnce, _ := makeHelperAgent(t, "codex", "v1_permission", "", "allow_once")
	resOnce, err := adOnce.RunTurn(ctx, &model.Session{SessionID: "sp1", Agent: "codex", Cwd: cwd}, &model.Task{
		TaskID: "tp1", SessionID: "sp1", Agent: "codex", Cwd: cwd, Message: "perm",
	})
	if err != nil || !strings.Contains(resOnce.Text, "opt-once") || strings.Contains(resOnce.Text, "opt-always") {
		t.Fatalf("allow_once picked wrong option: res=%#v err=%v", resOnce, err)
	}

	// PickPermissionOption unit check: allow_once never falls back to allow_always; deny returns nil (cancelled).
	onlyAlways := []acp.PermissionOption{{OptionID: "a", Kind: "allow_always"}}
	if got := acp.PickPermissionOption(onlyAlways, "allow_once"); got != nil {
		t.Fatalf("allow_once MUST NOT pick allow_always when allow_once is absent, got %#v", got)
	}
	if got := acp.PickPermissionOption(onlyAlways, "allow_always"); got == nil || got.OptionID != "a" {
		t.Fatalf("allow_always should pick allow_always, got %#v", got)
	}
	withReject := []acp.PermissionOption{{OptionID: "a", Kind: "allow_once"}, {OptionID: "r", Kind: "reject_once"}}
	if got := acp.PickPermissionOption(withReject, "deny"); got != nil {
		t.Fatalf("deny should return nil (cancelled outcome), got %#v", got)
	}

	// session/cancel stops in-flight turn.
	adCancel, _ := makeHelperAgent(t, "codex", "v1_cancel", "", "allow_once")
	cancelSess := &model.Session{SessionID: "sc", Agent: "codex", Cwd: cwd}
	turnDone := make(chan string, 1)
	go func() {
		r, e := adCancel.RunTurn(ctx, cancelSess, &model.Task{
			TaskID: "tc", SessionID: "sc", Agent: "codex", Cwd: cwd, Message: "wait",
		})
		if e == nil {
			turnDone <- r.StopReason
		} else {
			turnDone <- "err:" + fmt.Sprint(e)
		}
	}()
	time.Sleep(150 * time.Millisecond)
	_ = adCancel.Cancel(ctx, cancelSess)
	select {
	case got := <-turnDone:
		if got != "cancelled" {
			t.Fatalf("expected stopReason=cancelled, got %q", got)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for cancelled turn")
	}

	// Raw Call() escape hatch: grok calls session/setModel -> -32601 -> falls back to session/set_model.
	grokLog := filepath.Join(t.TempDir(), "grok.log")
	adGrok, _ := makeHelperAgent(t, "grok", "v1_grok_setmodel", grokLog, "allow_once")
	_, err = adGrok.RunTurn(ctx, &model.Session{SessionID: "sg", Agent: "grok", Cwd: cwd, Model: model.Ptr("grok-4")}, &model.Task{
		TaskID: "tg", SessionID: "sg", Agent: "grok", Cwd: cwd, Message: "hi", Model: model.Ptr("grok-4"),
	})
	if err != nil {
		t.Fatalf("grok RunTurn: %v", err)
	}
	gl, _ := os.ReadFile(grokLog)
	if !strings.Contains(string(gl), "session/setModel:") || !strings.Contains(string(gl), "session/set_model:") {
		t.Fatalf("expected grok raw Call fallback session/setModel -> session/set_model:\n%s", gl)
	}
}

func TestACPNotificationOrderingBarrier200Chunks(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	cwd := t.TempDir()

	// Adapter-level check: 200 sequential chunks arrive in exact order before RunTurn returns.
	ad, _ := makeHelperAgent(t, "codex", "v1_order_200", "", "allow_once")
	res, err := ad.RunTurn(ctx, &model.Session{SessionID: "so", Agent: "codex", Cwd: cwd}, &model.Task{
		TaskID: "to", SessionID: "so", Agent: "codex", Cwd: cwd, Message: "order",
	})
	if err != nil {
		t.Fatalf("RunTurn v1_order_200: %v", err)
	}
	var want strings.Builder
	for i := 0; i < 200; i++ {
		want.WriteString("[" + strconv.Itoa(i) + "]")
	}
	if res.Text != want.String() {
		t.Fatalf("notification ordering mismatch: len=%d want=%d", len(res.Text), want.Len())
	}

	// Direct Transport barrier check with slow notification handler!
	cInR, cInW := io.Pipe()
	cOutR, cOutW := io.Pipe()
	var seen []int
	var mu sync.Mutex
	tr := acp.NewTransport(cInW, cOutR, func(_ string, params json.RawMessage) {
		var p struct {
			N int `json:"n"`
		}
		_ = json.Unmarshal(params, &p)
		time.Sleep(100 * time.Microsecond)
		mu.Lock()
		seen = append(seen, p.N)
		mu.Unlock()
	}, nil)
	defer func() { _ = tr.Close() }()

	go func() {
		br := bufio.NewReader(cInR)
		line, _ := br.ReadBytes('\n')
		var req map[string]any
		_ = json.Unmarshal(line, &req)
		for i := 0; i < 200; i++ {
			_, _ = fmt.Fprintf(cOutW, `{"jsonrpc":"2.0","method":"session/update","params":{"n":%d}}`+"\n", i)
		}
		_, _ = fmt.Fprintf(cOutW, `{"jsonrpc":"2.0","id":%v,"result":{"ok":true}}`+"\n", req["id"])
	}()

	var out map[string]any
	if err := tr.Call(ctx, "session/prompt", map[string]any{}, &out); err != nil {
		t.Fatalf("tr.Call: %v", err)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(seen) != 200 {
		t.Fatalf("barrier failed: Call returned with only %d/200 notifications processed", len(seen))
	}
	for i := 0; i < 200; i++ {
		if seen[i] != i {
			t.Fatalf("out-of-order notification at %d: got %d", i, seen[i])
		}
	}
}

func TestACP17MiBStderrFloodAnd17MiBStdoutLine(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	cwd := t.TempDir()

	ad, _ := makeHelperAgent(t, "codex", "v1_flood_17mb", "", "allow_once")
	res, err := ad.RunTurn(ctx, &model.Session{SessionID: "sf", Agent: "codex", Cwd: cwd}, &model.Task{
		TaskID: "tf", SessionID: "sf", Agent: "codex", Cwd: cwd, Message: "flood",
	})
	if err != nil {
		t.Fatalf("17MiB flood RunTurn failed: %v", err)
	}
	const wantSize = 17 * 1024 * 1024
	if len(res.Text) != wantSize {
		t.Fatalf("17MiB stdout chunk truncated: got %d want %d", len(res.Text), wantSize)
	}
}

func TestVendorProfilesAndObservers(t *testing.T) {
	for _, name := range []string{"grok", "kimi", "cursor", "dsh", "claude", "opencode", "devin", "zcode", "minimax", "codex"} {
		p := acp.ProfileFor(name)
		if p.Name == "" {
			t.Errorf("empty profile name for %q", name)
		}
	}
	// Devin drops ACP_BACKEND
	devinEnv := acp.ApplyDevinEnv(map[string]string{"ACP_BACKEND": "legacy", "PATH": "/usr/bin"})
	if _, has := devinEnv["ACP_BACKEND"]; has {
		t.Fatal("ApplyDevinEnv must strip ACP_BACKEND")
	}
	// ZCode model resolution (provider\model)
	if got := acp.ResolveZCodeModel("claude-sonnet", []string{`anthropic\claude-sonnet`, `openai\gpt-5`}); got != `anthropic\claude-sonnet` {
		t.Fatalf("ResolveZCodeModel = %q", got)
	}
	// MiniMax encode/parse/resolve
	enc := acp.EncodeMiniMaxModel("minimax", "m2", "high")
	if p, m, v, ok := acp.ParseMiniMaxModelValue(enc); !ok || p != "minimax" || m != "m2" || v != "high" {
		t.Fatalf("ParseMiniMaxModelValue(%q) = %q,%q,%q,%v", enc, p, m, v, ok)
	}
	// DSH native model value
	dshOpts := []map[string]any{
		{
			"id": "model",
			"options": []any{
				map[string]any{"value": `["deepseek","deepseek-reasoner"]`, "name": "DeepSeek Reasoner"},
			},
		},
	}
	if got := acp.DshNativeModelValue("deepseek-reasoner", dshOpts); got != `["deepseek","deepseek-reasoner"]` {
		t.Fatalf("DshNativeModelValue = %q", got)
	}

	// Kimi on-disk observer detects model, effort, and silent failed turn warning
	kimiHome := t.TempDir()
	wirePath := filepath.Join(kimiHome, "sessions", "projhash", "k-sess-1", "agents", "main", "wire.jsonl")
	if err := os.MkdirAll(filepath.Dir(wirePath), 0o700); err != nil {
		t.Fatal(err)
	}
	wire := `{"type":"llm.request","modelAlias":"kimi-k2","thinkingEffort":"high"}` + "\n" +
		`{"type":"turn.ended","reason":"error","error":{"code":"rate_limit_exceeded","message":"quota hit"}}` + "\n"
	if err := os.WriteFile(wirePath, []byte(wire), 0o600); err != nil {
		t.Fatal(err)
	}
	if gotPath := acp.KimiWirePath("k-sess-1", kimiHome); gotPath != wirePath {
		t.Fatalf("KimiWirePath = %q, want %q", gotPath, wirePath)
	}
	gotModel, gotEffort, failMsg := acp.ObserveKimiSession("k-sess-1", kimiHome)
	if gotModel != "kimi-k2" || gotEffort != "high" {
		t.Fatalf("ObserveKimiSession model/effort = (%q, %q), want (kimi-k2, high)", gotModel, gotEffort)
	}
	if !strings.Contains(failMsg, "rate_limit_exceeded") || !strings.Contains(failMsg, "quota hit") {
		t.Fatalf("ObserveKimiSession expected failure message with rate_limit_exceeded/quota hit, got %q", failMsg)
	}
}

func TestC7C8H11M16Regressions(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	cwd := t.TempDir()

	// C7: Transport.Close() on a blocked writer pipe must unblock and return promptly without deadlocking.
	_, cInW := io.Pipe()
	cOutR, cOutW := io.Pipe()
	tr := acp.NewTransport(cInW, cOutR, nil, nil)
	writeDone := make(chan error, 1)
	go func() {
		// Unbuffered io.Pipe with no reader blocks Write until Close() closes cInW.
		writeDone <- tr.Notify("session/cancel", map[string]any{"sessionId": "s1"})
	}()
	time.Sleep(40 * time.Millisecond)
	closeDone := make(chan struct{})
	go func() {
		_ = tr.Close()
		_ = cOutW.Close()
		close(closeDone)
	}()
	select {
	case <-closeDone:
	case <-time.After(3 * time.Second):
		t.Fatal("C7: Transport.Close() deadlocked while writer was blocked on pipe")
	}
	select {
	case <-writeDone:
	case <-time.After(3 * time.Second):
		t.Fatal("C7: blocked Notify did not unblock after Transport.Close()")
	}

	// C8 + M16: stale state_update(idle) before session/prompt response (with no current-turn output)
	// must NOT terminate turn early, and foreign sessionId chunks must be ignored.
	adStale, _ := makeHelperAgent(t, "codex", "v2_stale_idle", "", "allow_once")
	resStale, err := adStale.RunTurn(ctx, &model.Session{SessionID: "s-stale", Agent: "codex", Cwd: cwd}, &model.Task{
		TaskID: "t-stale", SessionID: "s-stale", Agent: "codex", Cwd: cwd, Message: "go",
	})
	if err != nil {
		t.Fatalf("C8 v2_stale_idle RunTurn: %v", err)
	}
	if resStale.Text != "real-after-stale" {
		t.Fatalf("C8/M16: expected real-after-stale (no premature stale idle, no FOREIGN_LEAK), got %q", resStale.Text)
	}

	// H11: boolean configOption maps high->true and off->false via ConfigOptionValues + ResolvePreference.
	boolOpts := []map[string]any{
		{"configId": "thinking", "type": "boolean", "currentValue": false},
	}
	if typ := acp.ConfigOptionType(boolOpts, "thinking"); typ != "boolean" {
		t.Fatalf("H11: ConfigOptionType = %q, want boolean", typ)
	}
	cur, ok, offered := acp.ConfigOptionValues(boolOpts, "thinking")
	if !ok || cur != "false" || !slices.Equal(offered, []string{"true", "false"}) {
		t.Fatalf("H11: ConfigOptionValues = (%q, %v, %v), want (false, true, [true false])", cur, ok, offered)
	}
	if got := acp.ResolvePreference("high", offered, nil); got != "true" {
		t.Fatalf("H11: ResolvePreference(high, bool) = %q, want true", got)
	}
	if got := acp.ResolvePreference("off", offered, nil); got != "false" {
		t.Fatalf("H11: ResolvePreference(off, bool) = %q, want false", got)
	}

	// M16: unknown non-_ server->client request returns JSON-RPC -32601 Method not found.
	sInR, sInW := io.Pipe()
	sOutR, sOutW := io.Pipe()
	tr2 := acp.NewTransport(sInW, sOutR, nil, nil) // nil request handler -> default -32601
	defer func() {
		_ = tr2.Close()
		_ = sOutW.Close()
	}()
	respLineCh := make(chan string, 1)
	go func() {
		br := bufio.NewReader(sInR)
		line, _ := br.ReadString('\n')
		respLineCh <- line
	}()
	_, _ = io.WriteString(sOutW, `{"jsonrpc":"2.0","id":777,"method":"unknown/custom_req","params":{}}`+"\n")
	select {
	case line := <-respLineCh:
		var rpcResp map[string]any
		if err := json.Unmarshal([]byte(line), &rpcResp); err != nil {
			t.Fatalf("M16 invalid JSON-RPC error response: %q (%v)", line, err)
		}
		errObj, _ := rpcResp["error"].(map[string]any)
		if errObj == nil || errObj["code"] != float64(-32601) {
			t.Fatalf("M16 expected -32601 error response, got %s", line)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("M16: timed out waiting for -32601 response to unknown server request")
	}
}
