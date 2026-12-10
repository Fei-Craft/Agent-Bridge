package acp

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"github.com/Fei-Craft/Agent-Bridge/go-v2/internal/proc"
)

// RPCError represents a JSON-RPC 2.0 error returned by an ACP agent.
type RPCError struct {
	Code    int             `json:"code"`
	Message string          `json:"message"`
	Data    json.RawMessage `json:"data,omitempty"`
}

func (e *RPCError) Error() string {
	if e == nil {
		return ""
	}
	return fmt.Sprintf("JSON-RPC error %d: %s", e.Code, e.Message)
}

// NotificationHandler processes an inbound JSON-RPC notification strictly in wire order.
type NotificationHandler func(method string, params json.RawMessage)

// RequestHandler processes an inbound JSON-RPC request from the agent and returns (result, rpcErr).
type RequestHandler func(ctx context.Context, method string, params json.RawMessage) (any, *RPCError)

type rawMessage struct {
	JSONRPC string          `json:"jsonrpc,omitempty"`
	ID      json.RawMessage `json:"id,omitempty"`
	Method  string          `json:"method,omitempty"`
	Params  json.RawMessage `json:"params,omitempty"`
	Result  json.RawMessage `json:"result,omitempty"`
	Error   *RPCError       `json:"error,omitempty"`
}

type callOutcome struct {
	result     json.RawMessage
	rpcErr     *RPCError
	err        error
	barrierSeq uint64
}

type queuedNotification struct {
	seq    uint64
	method string
	params json.RawMessage
}

type writeReq struct {
	data []byte
	done chan error
}

// Transport is a shared NDJSON JSON-RPC 2.0 transport supporting unlimited line lengths,
// raw Call() escape hatch, bidirectional requests, and a strict notification ordering barrier.
type Transport struct {
	stdin     io.WriteCloser
	stdinOnce sync.Once
	stdinErr  error
	stdout    *bufio.Reader
	writeCh   chan writeReq

	nextID atomic.Int64

	pendMu  sync.Mutex
	pending map[string]chan callOutcome
	closed  bool
	closeCh chan struct{}
	closeEr error

	// Ordered notification queue + barrier tracking.
	notifMu      sync.Mutex
	notifCond    *sync.Cond
	notifQueue   []queuedNotification
	enqueuedSeq  uint64
	processedSeq uint64
	notifClosed  bool

	onNotification NotificationHandler
	onRequest      RequestHandler

	// Inbound request cancellation tracking for $/cancel_request.
	inReqMu     sync.Mutex
	inReqCancel map[string]context.CancelFunc

	readerDone chan struct{}
	notifDone  chan struct{}
	writerDone chan struct{}
}

// NewTransport attaches an NDJSON JSON-RPC 2.0 transport to stdin/stdout and starts
// the writer, reader, and ordered notification worker goroutines.
func NewTransport(stdin io.WriteCloser, stdout io.Reader, onNotif NotificationHandler, onReq RequestHandler) *Transport {
	t := &Transport{
		stdin:          stdin,
		stdout:         bufio.NewReaderSize(stdout, 64*1024),
		writeCh:        make(chan writeReq, 64),
		pending:        map[string]chan callOutcome{},
		closeCh:        make(chan struct{}),
		onNotification: onNotif,
		onRequest:      onReq,
		inReqCancel:    map[string]context.CancelFunc{},
		readerDone:     make(chan struct{}),
		notifDone:      make(chan struct{}),
		writerDone:     make(chan struct{}),
	}
	t.notifCond = sync.NewCond(&t.notifMu)
	go t.writeLoop()
	go t.notificationLoop()
	go t.readLoop()
	return t
}

func canonicalID(raw json.RawMessage) string {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		return ""
	}
	return string(trimmed)
}

func (t *Transport) closeStdin() error {
	t.stdinOnce.Do(func() {
		if t.stdin != nil {
			t.stdinErr = t.stdin.Close()
		}
	})
	return t.stdinErr
}

func (t *Transport) closeErr() error {
	t.pendMu.Lock()
	err := t.closeEr
	t.pendMu.Unlock()
	if err == nil {
		return io.EOF
	}
	return err
}

func (t *Transport) writeLoop() {
	defer close(t.writerDone)
	for {
		select {
		case <-t.closeCh:
			return
		case req := <-t.writeCh:
			// Re-check closure before writing in case closeCh and writeCh raced.
			select {
			case <-t.closeCh:
				req.done <- t.closeErr()
				return
			default:
			}
			_, err := t.stdin.Write(req.data)
			if err != nil {
				werr := fmt.Errorf("transport write: %w", err)
				req.done <- werr
				_ = t.closeStdin()
				t.failAll(werr)
				return
			}
			req.done <- nil
		}
	}
}

func (t *Transport) writeFrameCtx(ctx context.Context, v any) error {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		return err
	}
	req := writeReq{
		data: buf.Bytes(),
		done: make(chan error, 1),
	}
	select {
	case <-t.closeCh:
		return t.closeErr()
	case <-ctx.Done():
		return ctx.Err()
	case t.writeCh <- req:
	}
	select {
	case err := <-req.done:
		return err
	case <-t.closeCh:
		return t.closeErr()
	case <-ctx.Done():
		return ctx.Err()
	}
}

// Call sends a raw JSON-RPC 2.0 request and waits for its response plus the
// notification ordering barrier covering every notification that arrived before
// the response on the wire. This serves both typed ACP RPCs and raw vendor escape hatches.
func (t *Transport) Call(ctx context.Context, method string, params any, resultOut any) error {
	idNum := t.nextID.Add(1)
	idKey := strconv.FormatInt(idNum, 10)
	ch := make(chan callOutcome, 1)

	t.pendMu.Lock()
	if t.closed {
		err := t.closeEr
		t.pendMu.Unlock()
		if err == nil {
			err = io.EOF
		}
		return err
	}
	t.pending[idKey] = ch
	t.pendMu.Unlock()

	req := map[string]any{
		"jsonrpc": "2.0",
		"id":      idNum,
		"method":  method,
	}
	if params != nil {
		req["params"] = params
	}
	if err := t.writeFrameCtx(ctx, req); err != nil {
		t.pendMu.Lock()
		delete(t.pending, idKey)
		t.pendMu.Unlock()
		return err
	}

	select {
	case out := <-ch:
		if out.barrierSeq > 0 {
			if berr := t.waitSeq(ctx, out.barrierSeq); berr != nil {
				return berr
			}
		}
		if out.err != nil {
			return out.err
		}
		if out.rpcErr != nil {
			return out.rpcErr
		}
		if resultOut != nil && len(bytes.TrimSpace(out.result)) > 0 && !bytes.Equal(bytes.TrimSpace(out.result), []byte("null")) {
			if err := json.Unmarshal(out.result, resultOut); err != nil {
				return fmt.Errorf("decode %s response: %w", method, err)
			}
		}
		return nil
	case <-ctx.Done():
		t.pendMu.Lock()
		delete(t.pending, idKey)
		t.pendMu.Unlock()
		return ctx.Err()
	}
}

// NotifyContext sends a JSON-RPC 2.0 notification respecting ctx cancellation so a
// wedged worker stdin pipe can never deadlock Cancel() or Shutdown().
func (t *Transport) NotifyContext(ctx context.Context, method string, params any) error {
	t.pendMu.Lock()
	closed := t.closed
	cerr := t.closeEr
	t.pendMu.Unlock()
	if closed {
		if cerr == nil {
			return io.EOF
		}
		return cerr
	}
	frame := map[string]any{
		"jsonrpc": "2.0",
		"method":  method,
	}
	if params != nil {
		frame["params"] = params
	}
	return t.writeFrameCtx(ctx, frame)
}

// Notify sends a JSON-RPC 2.0 notification with a bounded write timeout.
func (t *Transport) Notify(method string, params any) error {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	return t.NotifyContext(ctx, method, params)
}

// WaitBarrier blocks until all notifications read from stdout so far have been processed.
func (t *Transport) WaitBarrier(ctx context.Context) error {
	t.notifMu.Lock()
	target := t.enqueuedSeq
	t.notifMu.Unlock()
	return t.waitSeq(ctx, target)
}

func (t *Transport) waitSeq(ctx context.Context, target uint64) error {
	t.notifMu.Lock()
	if t.processedSeq >= target || t.notifClosed {
		t.notifMu.Unlock()
		return nil
	}
	t.notifMu.Unlock()

	stop := context.AfterFunc(ctx, func() {
		t.notifMu.Lock()
		t.notifCond.Broadcast()
		t.notifMu.Unlock()
	})
	defer stop()

	t.notifMu.Lock()
	defer t.notifMu.Unlock()
	for t.processedSeq < target && !t.notifClosed && ctx.Err() == nil {
		t.notifCond.Wait()
	}
	if t.processedSeq >= target || t.notifClosed {
		return nil
	}
	return ctx.Err()
}

func (t *Transport) enqueueNotification(method string, params json.RawMessage) {
	if method == "$/cancel_request" {
		var payload struct {
			ID json.RawMessage `json:"id"`
		}
		if json.Unmarshal(params, &payload) == nil {
			if key := canonicalID(payload.ID); key != "" {
				t.inReqMu.Lock()
				if cancel, ok := t.inReqCancel[key]; ok {
					cancel()
				}
				t.inReqMu.Unlock()
			}
		}
	}
	t.notifMu.Lock()
	t.enqueuedSeq++
	t.notifQueue = append(t.notifQueue, queuedNotification{
		seq:    t.enqueuedSeq,
		method: method,
		params: params,
	})
	t.notifCond.Signal()
	t.notifMu.Unlock()
}

func (t *Transport) currentEnqueuedSeq() uint64 {
	t.notifMu.Lock()
	seq := t.enqueuedSeq
	t.notifMu.Unlock()
	return seq
}

func (t *Transport) notificationLoop() {
	defer close(t.notifDone)
	for {
		t.notifMu.Lock()
		for len(t.notifQueue) == 0 && !t.notifClosed {
			t.notifCond.Wait()
		}
		if len(t.notifQueue) == 0 && t.notifClosed {
			t.notifMu.Unlock()
			return
		}
		item := t.notifQueue[0]
		t.notifQueue[0] = queuedNotification{}
		t.notifQueue = t.notifQueue[1:]
		if len(t.notifQueue) == 0 {
			t.notifQueue = nil
		}
		t.notifMu.Unlock()

		if t.onNotification != nil {
			t.onNotification(item.method, item.params)
		}

		t.notifMu.Lock()
		t.processedSeq = item.seq
		t.notifCond.Broadcast()
		t.notifMu.Unlock()
	}
}

func (t *Transport) readLoop() {
	defer close(t.readerDone)
	var readErr error
	for {
		line, err := proc.ReadLineUnlimited(t.stdout)
		trimmed := bytes.TrimSpace(line)
		if len(trimmed) > 0 {
			var msg rawMessage
			if jerr := json.Unmarshal(trimmed, &msg); jerr == nil {
				idKey := canonicalID(msg.ID)
				switch {
				case msg.Method != "" && idKey == "":
					// Notification from agent.
					pCopy := append(json.RawMessage(nil), msg.Params...)
					t.enqueueNotification(msg.Method, pCopy)
				case msg.Method != "" && idKey != "":
					// Request from agent (e.g., session/request_permission, elicitation/create).
					// Register cancellation synchronously before launching the goroutine so a
					// pipelined $/cancel_request on the very next NDJSON line cannot race past it.
					idRaw := append(json.RawMessage(nil), bytes.TrimSpace(msg.ID)...)
					pCopy := append(json.RawMessage(nil), msg.Params...)
					seq := t.currentEnqueuedSeq()
					inCtx, inCancel := context.WithCancel(context.Background())
					t.inReqMu.Lock()
					t.inReqCancel[idKey] = inCancel
					t.inReqMu.Unlock()
					go t.handleInboundRequest(inCtx, inCancel, idKey, idRaw, msg.Method, pCopy, seq)
				case idKey != "":
					// Response to a pending Call().
					seq := t.currentEnqueuedSeq()
					t.pendMu.Lock()
					ch, ok := t.pending[idKey]
					if ok {
						delete(t.pending, idKey)
					}
					t.pendMu.Unlock()
					if ok {
						ch <- callOutcome{
							result:     append(json.RawMessage(nil), msg.Result...),
							rpcErr:     msg.Error,
							barrierSeq: seq,
						}
					}
				}
			}
		}
		if err != nil {
			if errors.Is(err, io.EOF) {
				readErr = io.EOF
			} else {
				readErr = err
			}
			break
		}
	}
	t.failAll(readErr)
	t.notifMu.Lock()
	t.notifClosed = true
	t.notifCond.Broadcast()
	t.notifMu.Unlock()
}

func (t *Transport) handleInboundRequest(ctx context.Context, cancel context.CancelFunc, idKey string, idRaw json.RawMessage, method string, params json.RawMessage, barrierSeq uint64) {
	defer func() {
		cancel()
		t.inReqMu.Lock()
		delete(t.inReqCancel, idKey)
		t.inReqMu.Unlock()
	}()

	if barrierSeq > 0 {
		_ = t.waitSeq(ctx, barrierSeq)
	}
	writeCtx, writeCancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer writeCancel()
	if ctx.Err() != nil {
		_ = t.writeFrameCtx(writeCtx, map[string]any{
			"jsonrpc": "2.0",
			"id":      idRaw,
			"error":   &RPCError{Code: -32800, Message: "request cancelled"},
		})
		return
	}
	var res any
	var rpcErr *RPCError
	if t.onRequest != nil {
		res, rpcErr = t.onRequest(ctx, method, params)
	} else {
		rpcErr = &RPCError{Code: -32601, Message: "method not found: " + method}
	}
	resp := map[string]any{
		"jsonrpc": "2.0",
		"id":      idRaw,
	}
	if rpcErr != nil {
		resp["error"] = rpcErr
	} else {
		if res == nil {
			res = map[string]any{}
		}
		resp["result"] = res
	}
	_ = t.writeFrameCtx(writeCtx, resp)
}

func (t *Transport) failAll(err error) {
	seq := t.currentEnqueuedSeq()
	t.pendMu.Lock()
	if t.closed {
		t.pendMu.Unlock()
		return
	}
	t.closed = true
	t.closeEr = err
	for id, ch := range t.pending {
		delete(t.pending, id)
		ch <- callOutcome{err: err, barrierSeq: seq}
	}
	close(t.closeCh)
	t.pendMu.Unlock()

	t.inReqMu.Lock()
	for _, cancel := range t.inReqCancel {
		cancel()
	}
	t.inReqMu.Unlock()
}

// Done returns a channel closed when the transport reader stops or Close is called.
func (t *Transport) Done() <-chan struct{} {
	return t.closeCh
}

// Close closes stdin without blocking on an in-progress write and unblocks all pending calls.
func (t *Transport) Close() error {
	err := t.closeStdin()
	t.failAll(io.EOF)
	return err
}

// WaitNotificationsDrained waits for the notification worker goroutine to exit after Close/EOF.
func (t *Transport) WaitNotificationsDrained() {
	<-t.notifDone
}
