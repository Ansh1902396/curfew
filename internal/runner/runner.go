// Package runner works inside the sandbox. It fetches the repo, starts the
// agent, passes messages back and forth, and pushes what the agent made.
//
// Everything here shares the sandbox with the agent, so nothing outside relies
// on it for safety. It is a convenience: the keeper and the gateway hold the line.
package runner

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/Ansh1902396/curfew/internal/agents"
	"github.com/Ansh1902396/curfew/internal/event"
	"github.com/Ansh1902396/curfew/internal/task"
)

// Work is the sandbox's one writable disk.
const Work = "/work"

// wrapUp is how long before the end time the agent is stopped, so that there is
// time to save what it made.
const wrapUp = time.Minute

type Runner struct {
	Spec   task.Spec
	Recipe agents.Recipe
	Work   string
	Out    *event.Writer

	home, repo string
	env        []string
	messages   chan string
	finish     chan struct{}
	finishOnce sync.Once
	stderr     tail
}

func New(spec task.Spec, recipe agents.Recipe, work string, out io.Writer) *Runner {
	return &Runner{
		Spec: spec, Recipe: recipe, Work: work, Out: event.NewWriter(out),
		home: filepath.Join(work, "home"), repo: filepath.Join(work, "repo"),
		messages: make(chan string, 64), finish: make(chan struct{}),
	}
}

func (r *Runner) say(format string, args ...any) {
	r.Out.Emit(event.Status, fmt.Sprintf(format, args...))
}

// Run does the whole task and returns when the work is saved.
func (r *Runner) Run(ctx context.Context) error {
	ctx, cancel := context.WithDeadline(ctx, r.Spec.Deadline)
	defer cancel()

	if err := r.prepare(ctx); err != nil {
		return err
	}
	stopListening, err := r.listen()
	if err != nil {
		return err
	}
	defer stopListening()

	left := time.Until(r.Spec.Deadline)
	early := time.AfterFunc(left-min(wrapUp, left/5), func() {
		r.say("The end time is near, so the agent is stopping")
		r.askToFinish()
	})
	defer early.Stop()

	agentErr := r.runAgent(ctx)
	saveErr := r.save()
	return errors.Join(agentErr, saveErr)
}

func (r *Runner) askToFinish() { r.finishOnce.Do(func() { close(r.finish) }) }

func (r *Runner) prepare(ctx context.Context) error {
	for _, d := range []string{r.home, filepath.Join(r.Work, "tmp"), r.controlDir()} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			return err
		}
	}
	gw, err := url.Parse(r.Spec.Gateway)
	if err != nil {
		return err
	}
	r.env = []string{
		"HOME=" + r.home, "TMPDIR=" + filepath.Join(r.Work, "tmp"), "PATH=" + os.Getenv("PATH"),
		"LANG=C.UTF-8", "TERM=dumb", "USER=agent",
		"GIT_TERMINAL_PROMPT=0", "GIT_CONFIG_NOSYSTEM=1",
		"NODE_USE_ENV_PROXY=1", // makes Node's own requests use the gateway too
	}
	for _, k := range []string{"HTTPS_PROXY", "HTTP_PROXY"} {
		r.env = append(r.env, k+"="+r.Spec.Gateway, strings.ToLower(k)+"="+r.Spec.Gateway)
	}
	direct := gw.Hostname() + ",localhost,127.0.0.1,::1"
	r.env = append(r.env, "NO_PROXY="+direct, "no_proxy="+direct)

	if err := r.waitForGateway(ctx); err != nil {
		return err
	}
	r.say("Fetching %s", r.Spec.Repo)
	// Ordinary GitHub addresses keep working: git swaps them for the gateway.
	through := "url." + r.Spec.Gateway + "/git/.insteadOf"
	for _, from := range []string{"https://github.com/", "git@github.com:", "ssh://git@github.com/"} {
		if err := r.git(ctx, r.home, "config", "--global", "--add", through, from); err != nil {
			return err
		}
	}
	for _, kv := range [][2]string{{"user.name", r.Spec.CommitName}, {"user.email", r.Spec.CommitEmail}, {"push.default", "current"}, {"advice.detachedHead", "false"}} {
		if err := r.git(ctx, r.home, "config", "--global", kv[0], kv[1]); err != nil {
			return err
		}
	}
	args := []string{"clone", "-q"}
	if r.Spec.Base != "" {
		args = append(args, "--branch", r.Spec.Base)
	}
	if err := r.git(ctx, r.home, append(args, "--", "https://github.com/"+r.Spec.Repo+".git", r.repo)...); err != nil {
		return fmt.Errorf("could not fetch %s: %w", r.Spec.Repo, err)
	}
	return r.git(ctx, r.repo, "switch", "-q", "-c", r.Spec.Branch)
}

func (r *Runner) waitForGateway(ctx context.Context) error {
	c := &http.Client{Timeout: 2 * time.Second, Transport: &http.Transport{}}
	for try := 0; ; try++ {
		req, err := http.NewRequestWithContext(ctx, "GET", r.Spec.Gateway+"/healthz", nil)
		if err != nil {
			return err
		}
		if resp, err := c.Do(req); err == nil {
			resp.Body.Close()
			return nil
		}
		if try == 60 {
			return errors.New("the gateway did not answer")
		}
		select {
		case <-time.After(500 * time.Millisecond):
		case <-ctx.Done():
			return ctx.Err()
		}
	}
}

func (r *Runner) git(ctx context.Context, dir string, args ...string) error {
	_, err := r.gitOut(ctx, dir, args...)
	return err
}

func (r *Runner) gitOut(ctx context.Context, dir string, args ...string) (string, error) {
	cmd := exec.CommandContext(ctx, "git", args...)
	cmd.Dir, cmd.Env = dir, r.env
	cmd.WaitDelay = 5 * time.Second
	var out, errOut bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &errOut
	if err := cmd.Run(); err != nil {
		if msg := strings.TrimSpace(errOut.String()); msg != "" {
			return "", errors.New(event.Clip(msg, 2000))
		}
		return "", fmt.Errorf("git %s: %w", args[0], err)
	}
	return strings.TrimSpace(out.String()), nil
}

func (r *Runner) brief() string {
	return fmt.Sprintf(`You are working in a Curfew sandbox, in a fresh copy of the repo %s.

- You are on the branch %s. It is the only branch you can push. Commit your work and push it with "git push".
- Work that is not pushed is lost when the sandbox is deleted, at %s at the latest.
- You can reach this repo and a short list of package sites. Anything else is refused, and trying again will not help. If you need something that is refused, say what and why.
- The keys you see are placeholders. That is expected.
- Nobody is watching live. If something is unclear, choose the sensible option, carry on, and say what you chose.

The task:

%s`, r.Spec.Repo, r.Spec.Branch, r.Spec.Deadline.UTC().Format("15:04 UTC on 2 January"), r.Spec.Prompt)
}

// runAgent starts the agent and takes turns with it until there is nothing left to do.
func (r *Runner) runAgent(ctx context.Context) error {
	env, err := r.Recipe.Prepare(r.home, r.Spec.Gateway)
	if err != nil {
		return err
	}
	cmd := exec.Command(r.Recipe.Command[0], r.Recipe.Command[1:]...)
	cmd.Dir, cmd.Env = r.repo, append(r.env, env...)
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	cmd.Stderr = &r.stderr
	cmd.WaitDelay = 5 * time.Second
	in, err := cmd.StdinPipe()
	if err != nil {
		return err
	}
	out, err := cmd.StdoutPipe()
	if err != nil {
		return err
	}
	if err := cmd.Start(); err != nil {
		return fmt.Errorf("could not start %s: %w", r.Recipe.Title, err)
	}

	text := &lines{emit: r.Out.Emit}
	tools := map[string]string{}
	c := newClient(out, in, func(u update) {
		switch u.Kind {
		case "agent_message_chunk":
			text.add(event.Text, u.text())
		case "agent_thought_chunk":
			text.add(event.Thought, u.text())
		case "tool_call", "tool_call_update":
			text.flush()
			if u.Title != "" && tools[u.ToolCallID] != u.Title {
				tools[u.ToolCallID] = u.Title
				r.Out.Emit(event.Tool, u.Title)
			}
			if u.Status == "failed" {
				r.Out.Emit(event.Tool, "failed: "+tools[u.ToolCallID])
			}
		}
	})
	defer func() {
		in.Close()
		syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL) // the agent and everything it started
		select {                                        // let the last output through before closing the pipe
		case <-c.gone:
		case <-time.After(2 * time.Second):
		}
		cmd.Wait()
		<-c.gone
		text.flush()
	}()

	open, cancel := context.WithTimeout(ctx, 2*time.Minute)
	session, err := c.open(open, r.repo, r.Recipe.Auth)
	cancel()
	if err != nil {
		return r.explain(err)
	}
	r.say("%s is working on %s", r.Recipe.Title, r.Spec.Branch)

	next := r.brief()
	for {
		stop, err := r.turn(ctx, c, session, next)
		text.flush()
		if err != nil {
			return r.explain(err)
		}
		if stop == "" { // asked to finish
			return nil
		}
		if stop != "end_turn" {
			r.say("The agent stopped early: %s", strings.ReplaceAll(event.Clip(stop, 60), "_", " "))
		}
		if err := r.push(ctx); err != nil {
			r.Out.Emit(event.Error, "Could not push yet: "+err.Error())
		}
		idle := time.Duration(r.Spec.IdleSeconds) * time.Second
		r.say("The agent finished its turn. Waiting %s for a reply", idle)
		select {
		case next = <-r.messages:
		case <-time.After(idle):
			return nil
		case <-r.finish:
			return nil
		case <-c.gone:
			return r.explain(errAgentGone)
		case <-ctx.Done():
			return ctx.Err()
		}
	}
}

// turn gives the agent one message. An empty stop reason means it was asked to finish.
func (r *Runner) turn(ctx context.Context, c *client, session, text string) (string, error) {
	type result struct {
		stop string
		err  error
	}
	done := make(chan result, 1)
	go func() {
		stop, err := c.prompt(ctx, session, text)
		if err == nil && stop == "" {
			stop = "end_turn"
		}
		done <- result{stop, err}
	}()
	select {
	case res := <-done:
		return res.stop, res.err
	case <-r.finish:
		c.notify("session/cancel", map[string]string{"sessionId": session})
		select { // a moment to stop tidily, but never at the cost of saving the work
		case <-done:
		case <-time.After(min(5*time.Second, time.Until(r.Spec.Deadline)/4)):
		}
		return "", nil
	}
}

func (r *Runner) explain(err error) error {
	// Last words come down another pipe, and can arrive just after the agent is gone.
	for i := 0; i < 20 && errors.Is(err, errAgentGone) && r.stderr.String() == ""; i++ {
		time.Sleep(50 * time.Millisecond)
	}
	if last := r.stderr.String(); last != "" && !errors.Is(err, context.DeadlineExceeded) {
		return fmt.Errorf("%w. Its last words: %s", err, last)
	}
	return err
}

// push sends finished commits. It does nothing if there are none.
func (r *Runner) push(ctx context.Context) error {
	ctx, cancel := context.WithTimeout(ctx, 2*time.Minute)
	defer cancel()
	// Nothing new since the starting point means there is nothing to show.
	if n, err := r.gitOut(ctx, r.repo, "rev-list", "--count", "HEAD", "--not", "--remotes=origin"); err != nil || n == "0" {
		return err
	}
	if err := r.git(ctx, r.repo, "push", "-q", "--force-with-lease", "origin", "HEAD:refs/heads/"+r.Spec.Branch); err != nil {
		return err
	}
	r.say("Pushed to %s", r.Spec.Branch)
	return nil
}

// save commits whatever is left and pushes it, so that ending a task never
// throws work away. It has its own time limit: the main one may be used up.
func (r *Runner) save() error {
	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()
	if _, err := os.Stat(filepath.Join(r.repo, ".git")); err != nil {
		return nil
	}
	left, err := r.gitOut(ctx, r.repo, "status", "--porcelain")
	if err != nil {
		return err
	}
	if left != "" {
		os.Remove(filepath.Join(r.repo, ".git", "index.lock")) // the agent may have been stopped mid-commit
		if err := r.git(ctx, r.repo, "add", "-A"); err != nil {
			return err
		}
		if err := r.git(ctx, r.repo, "-c", "core.hooksPath=/dev/null", "commit", "-q", "--no-verify", "-m", "Unfinished work, saved by Curfew"); err != nil {
			return err
		}
		r.say("Saved unfinished work as a commit")
	}
	if err := r.push(ctx); err != nil {
		return fmt.Errorf("could not push the last work: %w", err)
	}
	return nil
}

// Control: how a message gets in from outside. The keeper starts a second copy
// of this program in the sandbox, which hands the message over on this socket.

type control struct {
	Say    string `json:"say,omitempty"`
	Finish bool   `json:"finish,omitempty"`
}

func (r *Runner) controlDir() string { return filepath.Join(r.Work, ".curfew") }

func socketPath(work string) string { return filepath.Join(work, ".curfew", "s") }

func (r *Runner) listen() (stop func(), err error) {
	path := socketPath(r.Work)
	os.Remove(path)
	ln, err := net.Listen("unix", path)
	if err != nil {
		return nil, err
	}
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			conn.SetDeadline(time.Now().Add(5 * time.Second))
			var m control
			reply := "ok\n"
			if err := json.NewDecoder(io.LimitReader(conn, 2*task.MaxPrompt)).Decode(&m); err != nil {
				reply = "Curfew could not read that message\n"
			}
			if m.Say != "" {
				select {
				case r.messages <- m.Say:
				default:
					reply = "too many messages are already waiting\n"
				}
			}
			if m.Finish {
				r.askToFinish()
			}
			io.WriteString(conn, reply)
			conn.Close()
		}
	}()
	return func() { ln.Close() }, nil
}

// Send hands a message, or the order to finish, to the runner in this sandbox.
func Send(work, text string, finish bool) error {
	conn, err := net.DialTimeout("unix", socketPath(work), 5*time.Second)
	if err != nil {
		return errors.New("the agent is not ready for messages yet")
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(10 * time.Second))
	if err := json.NewEncoder(conn).Encode(control{Say: text, Finish: finish}); err != nil {
		return err
	}
	b, err := io.ReadAll(io.LimitReader(conn, 1000))
	if err != nil {
		return err
	}
	if s := strings.TrimSpace(string(b)); s != "ok" {
		return errors.New(s)
	}
	return nil
}

// tail keeps the end of what an agent prints to its error output.
type tail struct {
	mu sync.Mutex
	b  []byte
}

func (t *tail) Write(p []byte) (int, error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.b = append(t.b, p...)
	if over := len(t.b) - 2000; over > 0 {
		t.b = append([]byte(nil), t.b[over:]...)
	}
	return len(p), nil
}

func (t *tail) String() string {
	t.mu.Lock()
	defer t.mu.Unlock()
	return strings.TrimSpace(string(t.b))
}
