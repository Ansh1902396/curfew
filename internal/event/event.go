// Package event is the one format everything on the machine reports in.
//
// Text in an event may come from an agent, so it is never trusted. Clean it
// before it reaches a terminal.
package event

import (
	"encoding/json"
	"io"
	"strings"
	"sync"
	"time"
	"unicode"
	"unicode/utf8"
)

// Who produced an event. The keeper sets this itself from the stream it read,
// so an agent cannot pass its own words off as the gateway's.
const (
	Agent   = "agent"
	Gateway = "gateway"
	Keeper  = "keeper"
)

// What an event is about.
const (
	Status  = "status"  // progress of the task itself
	Text    = "text"    // what the agent says
	Thought = "thought" // what the agent is thinking, when it shares that
	Tool    = "tool"    // a command or edit the agent runs
	Refused = "refused" // something the gateway said no to
	KeyUse  = "key"     // a key was used, by fingerprint only
	Error   = "error"
)

// MaxText is the longest text one event keeps.
const MaxText = 16 << 10

// Event is one line of a task's record.
type Event struct {
	Time time.Time `json:"t"`
	From string    `json:"from,omitempty"`
	Kind string    `json:"kind"`
	Text string    `json:"text"`
}

// Writer prints events as JSON lines. It is safe for concurrent use.
type Writer struct {
	mu  sync.Mutex
	enc *json.Encoder
	Now func() time.Time
}

func NewWriter(w io.Writer) *Writer {
	enc := json.NewEncoder(w)
	enc.SetEscapeHTML(false)
	return &Writer{enc: enc, Now: time.Now}
}

func (w *Writer) Emit(kind, text string) {
	w.mu.Lock()
	defer w.mu.Unlock()
	_ = w.enc.Encode(Event{Time: w.Now().UTC(), Kind: kind, Text: Clip(text, MaxText)})
}

// Parse reads one line from an untrusted stream. A line that is not an event
// becomes plain text, so nothing is lost and nothing can break the reader.
func Parse(line []byte, from string) Event {
	var e Event
	if err := json.Unmarshal(line, &e); err != nil || e.Kind == "" {
		e = Event{Time: time.Now().UTC(), Kind: Text, Text: string(line)}
	}
	e.From = from
	e.Kind = Clip(Clean(e.Kind), 32)
	e.Text = Clip(e.Text, MaxText)
	return e
}

// Clip shortens s to at most n bytes without cutting a character in half.
func Clip(s string, n int) string {
	if len(s) <= n {
		return s
	}
	for n > 0 && !utf8.RuneStart(s[n]) {
		n--
	}
	return s[:n] + "…"
}

// Clean removes everything that could change how a terminal behaves or make
// text read differently from what it says: escape codes, control characters
// and the marks that reverse text direction.
func Clean(s string) string {
	return strings.Map(func(r rune) rune {
		switch {
		case r == '\n' || r == '\t':
			return r
		case r == utf8.RuneError, unicode.IsControl(r):
			return -1
		case r >= 0x202A && r <= 0x202E, r >= 0x2066 && r <= 0x2069, r == 0x200E, r == 0x200F, r == 0x061C:
			return -1
		}
		return r
	}, s)
}
