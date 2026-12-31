package runner

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
	"sync"
)

// client speaks the Agent Client Protocol to one agent over its standard input
// and output: one JSON message per line, in both directions.
type client struct {
	w        io.Writer
	onUpdate func(update)

	mu      sync.Mutex
	next    int
	waiting map[int]chan message
	gone    chan struct{} // closed when the agent stops talking
}

type message struct {
	Version string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id,omitempty"`
	Method  string          `json:"method,omitempty"`
	Params  json.RawMessage `json:"params,omitempty"`
	Result  json.RawMessage `json:"result,omitempty"`
	Error   *rpcError       `json:"error,omitempty"`
}

type rpcError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

func (e *rpcError) Error() string { return e.Message }

// authRequired is the protocol's code for "sign in first".
const authRequired = -32000

// update is the part of a progress report Curfew uses.
type update struct {
	Kind       string          `json:"sessionUpdate"`
	MessageID  string          `json:"messageId"`
	ToolCallID string          `json:"toolCallId"`
	Title      string          `json:"title"`
	Status     string          `json:"status"`
	Content    json.RawMessage `json:"content"`
}

func (u update) text() string {
	var c struct{ Type, Text string }
	if json.Unmarshal(u.Content, &c) != nil || c.Type != "text" {
		return ""
	}
	return c.Text
}

var errAgentGone = errors.New("the agent stopped")

func newClient(r io.Reader, w io.Writer, onUpdate func(update)) *client {
	c := &client{w: w, onUpdate: onUpdate, waiting: map[int]chan message{}, gone: make(chan struct{})}
	go c.read(r)
	return c
}

func (c *client) read(r io.Reader) {
	defer close(c.gone)
	s := bufio.NewScanner(r)
	s.Buffer(make([]byte, 64<<10), 64<<20)
	for s.Scan() {
		var m message
		if json.Unmarshal(s.Bytes(), &m) != nil {
			continue // some agents print a banner before they start
		}
		switch {
		case m.Method != "" && len(m.ID) > 0:
			c.answer(m)
		case m.Method == "session/update":
			var p struct {
				Update update `json:"update"`
			}
			if json.Unmarshal(m.Params, &p) == nil {
				c.onUpdate(p.Update)
			}
		case m.Method == "" && len(m.ID) > 0:
			var id int
			if json.Unmarshal(m.ID, &id) != nil {
				continue
			}
			c.mu.Lock()
			ch := c.waiting[id]
			delete(c.waiting, id)
			c.mu.Unlock()
			if ch != nil {
				ch <- m
			}
		}
	}
}

// answer replies to what an agent asks of us.
func (c *client) answer(m message) {
	reply := message{Version: "2.0", ID: m.ID}
	if m.Method != "session/request_permission" {
		reply.Error = &rpcError{Code: -32601, Message: "Curfew does not offer " + m.Method}
		c.send(reply)
		return
	}
	// Permission is given every time. Asking a person about each command would
	// defeat leaving an agent to work, and the sandbox is what limits the harm:
	// the agent could do nothing worse by skipping the question.
	var p struct {
		Options []struct {
			ID   string `json:"optionId"`
			Kind string `json:"kind"`
		} `json:"options"`
	}
	json.Unmarshal(m.Params, &p)
	outcome := map[string]any{"outcome": "cancelled"}
	for _, want := range []string{"allow_always", "allow_once"} {
		for _, o := range p.Options {
			if o.Kind == want && outcome["optionId"] == nil {
				outcome = map[string]any{"outcome": "selected", "optionId": o.ID}
			}
		}
	}
	reply.Result, _ = json.Marshal(map[string]any{"outcome": outcome})
	c.send(reply)
}

func (c *client) send(m message) error {
	m.Version = "2.0"
	b, err := json.Marshal(m)
	if err != nil {
		return err
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	_, err = c.w.Write(append(b, '\n'))
	return err
}

func (c *client) notify(method string, params any) error {
	b, err := json.Marshal(params)
	if err != nil {
		return err
	}
	return c.send(message{Method: method, Params: b})
}

// call sends a request and waits for its answer.
func (c *client) call(ctx context.Context, method string, params, result any) error {
	b, err := json.Marshal(params)
	if err != nil {
		return err
	}
	ch := make(chan message, 1)
	c.mu.Lock()
	c.next++
	id := c.next
	c.waiting[id] = ch
	c.mu.Unlock()
	if err := c.send(message{ID: json.RawMessage(fmt.Sprint(id)), Method: method, Params: b}); err != nil {
		return errAgentGone
	}
	finish := func(m message) error {
		if m.Error != nil {
			return m.Error
		}
		if result == nil {
			return nil
		}
		return json.Unmarshal(m.Result, result)
	}
	select {
	case m := <-ch:
		return finish(m)
	case <-ctx.Done():
		return ctx.Err()
	case <-c.gone:
		select { // its last words may have been the answer
		case m := <-ch:
			return finish(m)
		default:
			return errAgentGone
		}
	}
}

// open starts a session in dir, signing in first if the agent insists.
func (c *client) open(ctx context.Context, dir, auth string) (session string, err error) {
	err = c.call(ctx, "initialize", map[string]any{
		"protocolVersion":    1,
		"clientCapabilities": map[string]any{"fs": map[string]bool{"readTextFile": false, "writeTextFile": false}, "terminal": false},
		"clientInfo":         map[string]string{"name": "curfew", "title": "Curfew", "version": "1"},
	}, nil)
	if err != nil {
		return "", fmt.Errorf("the agent did not start: %w", err)
	}
	var out struct {
		SessionID string `json:"sessionId"`
	}
	start := func() error {
		return c.call(ctx, "session/new", map[string]any{"cwd": dir, "mcpServers": []any{}}, &out)
	}
	err = start()
	var rpc *rpcError
	if errors.As(err, &rpc) && rpc.Code == authRequired && auth != "" {
		if err = c.call(ctx, "authenticate", map[string]string{"methodId": auth}, nil); err == nil {
			err = start()
		}
	}
	if err != nil {
		return "", fmt.Errorf("the agent did not open a session: %w", err)
	}
	if out.SessionID == "" {
		return "", errors.New("the agent opened a session without a name")
	}
	return out.SessionID, nil
}

func (c *client) prompt(ctx context.Context, session, text string) (stop string, err error) {
	var out struct {
		StopReason string `json:"stopReason"`
	}
	err = c.call(ctx, "session/prompt", map[string]any{
		"sessionId": session,
		"prompt":    []any{map[string]string{"type": "text", "text": text}},
	}, &out)
	return out.StopReason, err
}

// lines gathers text that arrives in scraps and hands it on a line at a time.
type lines struct {
	emit func(kind, text string)
	mu   sync.Mutex
	kind string
	buf  strings.Builder
}

func (l *lines) add(kind, text string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if kind != l.kind {
		l.flushLocked()
		l.kind = kind
	}
	for {
		head, rest, found := strings.Cut(text, "\n")
		l.buf.WriteString(head)
		if found || l.buf.Len() > 4<<10 {
			l.flushLocked()
		}
		if !found {
			return
		}
		text = rest
	}
}

func (l *lines) flush() { l.mu.Lock(); defer l.mu.Unlock(); l.flushLocked() }

func (l *lines) flushLocked() {
	if s := l.buf.String(); strings.TrimSpace(s) != "" {
		l.emit(l.kind, s)
	}
	l.buf.Reset()
}
