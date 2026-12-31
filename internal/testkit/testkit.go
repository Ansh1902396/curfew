// Package testkit holds stand-ins used only by tests: a real git server that
// insists on a key, and an agent that speaks the real protocol but follows a
// fixed script in place of a model.
package testkit

import (
	"bufio"
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/cgi"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// Git runs git with none of this machine's own settings.
func Git(dir string, args ...string) (string, error) {
	cmd := exec.Command("git", args...)
	cmd.Dir = dir
	cmd.Env = append(os.Environ(), "GIT_TERMINAL_PROMPT=0", "GIT_CONFIG_GLOBAL=/dev/null", "GIT_CONFIG_SYSTEM=/dev/null",
		"GIT_AUTHOR_NAME=t", "GIT_AUTHOR_EMAIL=t@example.com", "GIT_COMMITTER_NAME=t", "GIT_COMMITTER_EMAIL=t@example.com",
		"NO_PROXY=*", "no_proxy=*")
	out, err := cmd.CombinedOutput()
	return string(out), err
}

func MustGit(t testing.TB, dir string, args ...string) string {
	t.Helper()
	out, err := Git(dir, args...)
	if err != nil {
		t.Fatalf("git %v: %v\n%s", args, err, out)
	}
	return out
}

// GitServer serves new repos with one commit on main. If key is set, every
// request has to carry it. The repos sit under root/owner/name.git.
func GitServer(t testing.TB, key string, repos ...string) (h http.Handler, root string) {
	t.Helper()
	out, err := exec.Command("git", "--exec-path").Output()
	if err != nil {
		t.Skip("git is not installed")
	}
	backend := filepath.Join(strings.TrimSpace(string(out)), "git-http-backend")
	if _, err := os.Stat(backend); err != nil {
		t.Skip("this git has no server part")
	}
	root = t.TempDir()
	for _, r := range repos {
		dir := filepath.Join(root, r+".git")
		MustGit(t, "", "init", "-q", "--bare", "-b", "main", dir)
		MustGit(t, dir, "config", "http.receivepack", "true")
		seed := t.TempDir()
		MustGit(t, seed, "init", "-q", "-b", "main")
		if err := os.WriteFile(filepath.Join(seed, "README"), []byte(r+"\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		MustGit(t, seed, "add", ".")
		MustGit(t, seed, "commit", "-qm", "first")
		MustGit(t, seed, "push", "-q", dir, "main")
	}
	c := &cgi.Handler{Path: backend, Env: []string{"GIT_PROJECT_ROOT=" + root, "GIT_HTTP_EXPORT_ALL=1", "REMOTE_USER=x"}}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if _, got, _ := r.BasicAuth(); got != key {
			w.Header().Set("WWW-Authenticate", `Basic realm="git"`)
			http.Error(w, "no key", http.StatusUnauthorized)
			return
		}
		if r.ContentLength < 0 { // GitHub takes a body in pieces; this small server needs its length
			b, _ := io.ReadAll(r.Body)
			r.Body, r.ContentLength, r.TransferEncoding = io.NopCloser(bytes.NewReader(b)), int64(len(b)), nil
		}
		c.ServeHTTP(w, r)
	}), root
}

func Serve(t testing.TB, h http.Handler) string {
	s := httptest.NewServer(h)
	t.Cleanup(s.Close)
	return s.URL
}

// AgentVar makes a test program act as the stand-in agent. Its value is a
// comma-separated list of habits; see Agent.
const AgentVar = "CURFEW_TEST_AGENT"

// Agent talks the protocol on standard input and output. For each message it
// runs the lines that start with "$ " as shell commands and reports them.
//
// Habits: "signin" insists on signing in first, "crash" dies on its first
// message, "slow" never ends a turn, "ask" asks permission for each command.
func Agent(habits string) {
	has := func(h string) bool { return strings.Contains(habits, h) }
	in := bufio.NewScanner(os.Stdin)
	in.Buffer(nil, 16<<20)
	send := func(v any) { b, _ := json.Marshal(v); fmt.Printf("%s\n", b) }
	type M = map[string]any
	update := func(u M) {
		send(M{"jsonrpc": "2.0", "method": "session/update", "params": M{"sessionId": "s1", "update": u}})
	}
	say := func(s string) {
		for _, part := range strings.SplitAfter(s, " ") { // in scraps, as real agents do
			update(M{"sessionUpdate": "agent_message_chunk", "content": M{"type": "text", "text": part}})
		}
	}
	fmt.Println("a banner that is not part of the protocol")
	signedIn := !has("signin")
	for in.Scan() {
		var m struct {
			ID     any
			Method string
			Params struct {
				MethodID string
				Cwd      string
				Prompt   []struct{ Text string }
			}
		}
		json.Unmarshal(in.Bytes(), &m)
		ok := func(result any) { send(M{"jsonrpc": "2.0", "id": m.ID, "result": result}) }
		switch m.Method {
		case "initialize":
			ok(M{"protocolVersion": 1, "agentCapabilities": M{}})
		case "authenticate":
			signedIn = m.Params.MethodID == "api-key"
			ok(M{})
		case "session/new":
			if !signedIn {
				send(M{"jsonrpc": "2.0", "id": m.ID, "error": M{"code": -32000, "message": "Authentication required"}})
				continue
			}
			ok(M{"sessionId": "s1"})
		case "session/cancel":
			return
		case "session/prompt":
			if has("crash") {
				fmt.Fprintln(os.Stderr, "out of luck")
				os.Exit(3)
			}
			say("Working on it.\nLooking around now.")
			for i, line := range strings.Split(m.Params.Prompt[0].Text, "\n") {
				cmdline, isCmd := strings.CutPrefix(line, "$ ")
				if !isCmd {
					continue
				}
				id := fmt.Sprint("call", i)
				update(M{"sessionUpdate": "tool_call", "toolCallId": id, "title": cmdline, "status": "pending"})
				if has("ask") {
					send(M{"jsonrpc": "2.0", "id": id, "method": "session/request_permission", "params": M{"sessionId": "s1",
						"options": []M{{"optionId": "no", "kind": "reject_once"}, {"optionId": "yes", "kind": "allow_once"}}}})
					in.Scan()
					if !strings.Contains(in.Text(), `"optionId":"yes"`) {
						say("not allowed\n")
						continue
					}
				}
				out, err := exec.Command("sh", "-c", cmdline).CombinedOutput()
				status := "completed"
				if err != nil {
					status = "failed"
				}
				update(M{"sessionUpdate": "tool_call_update", "toolCallId": id, "status": status})
				say(string(out))
			}
			if has("slow") {
				time.Sleep(time.Hour)
			}
			ok(M{"stopReason": "end_turn"})
		}
	}
}
