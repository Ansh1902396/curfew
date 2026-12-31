package runner

import (
	"context"
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Ansh1902396/curfew/internal/agents"
	"github.com/Ansh1902396/curfew/internal/event"
	"github.com/Ansh1902396/curfew/internal/task"
	"github.com/Ansh1902396/curfew/internal/testkit"
)

func TestMain(m *testing.M) {
	if habits, ok := os.LookupEnv(testkit.AgentVar); ok {
		testkit.Agent(habits)
		return
	}
	os.Exit(m.Run())
}

type record struct {
	mu   sync.Mutex
	text strings.Builder
	all  []event.Event
}

func (r *record) Write(p []byte) (int, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	var e event.Event
	if err := json.Unmarshal(p, &e); err != nil {
		return 0, err
	}
	r.all = append(r.all, e)
	r.text.WriteString(e.Kind + ": " + e.Text + "\n")
	return len(p), nil
}

func (r *record) String() string { r.mu.Lock(); defer r.mu.Unlock(); return r.text.String() }

func (r *record) waitFor(t *testing.T, want string) {
	t.Helper()
	for end := time.Now().Add(15 * time.Second); time.Now().Before(end); time.Sleep(10 * time.Millisecond) {
		if strings.Contains(r.String(), want) {
			return
		}
	}
	t.Fatalf("never saw %q in:\n%s", want, r)
}

// setup gives a runner whose "gateway" is a plain git server without a key.
func setup(t *testing.T, habits, prompt string) (r *Runner, out *record, bare string) {
	t.Helper()
	h, root := testkit.GitServer(t, "", "acme/app")
	mux := http.NewServeMux()
	mux.HandleFunc("/healthz", func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(204) })
	mux.Handle("/git/", http.StripPrefix("/git", h))

	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	work, err := os.MkdirTemp("/tmp", "cf") // a socket's path has to be short
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(work) })
	recipe := agents.Recipe{Name: "test", Title: "Test agent", Command: []string{self}, Auth: "api-key",
		Env: map[string]string{testkit.AgentVar: habits, "MODEL": "{gateway}/model", "KEY": "{key}"}, Files: map[string]string{".test/config": "{gateway}\n"}}
	spec := task.Spec{ID: "abcdefgh", Agent: "test", Repo: "acme/app", Branch: "curfew/abcdefgh", Prompt: prompt,
		Deadline: time.Now().Add(time.Hour), IdleSeconds: 1, Gateway: testkit.Serve(t, mux), CommitName: "Curfew agent", CommitEmail: "agent@curfew.invalid"}
	out = &record{}
	return New(spec, recipe, work, out), out, filepath.Join(root, "acme/app.git")
}

func run(t *testing.T, r *Runner) error {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 40*time.Second)
	defer cancel()
	return r.Run(ctx)
}

func TestAWholeTask(t *testing.T) {
	t.Parallel()
	r, out, bare := setup(t, "signin,ask", `Fix it
$ echo fixed > fix.txt && git add . && git commit -qm 'Fix it' && git push -q
$ echo model=$MODEL key=$KEY config=$(cat ~/.test/config) remote=$(git remote get-url origin)
$ false`)
	if err := run(t, r); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	if got := testkit.MustGit(t, bare, "log", "--format=%an <%ae> %s", "curfew/abcdefgh"); !strings.HasPrefix(got, "Curfew agent <agent@curfew.invalid> Fix it\n") {
		t.Errorf("pushed: %s", got)
	}
	for _, want := range []string{
		"text: Working on it.\ntext: Looking around now.\n", // whole lines, though it arrived word by word
		"tool: echo fixed", "failed: false", "key=" + agents.Placeholder, "model=http://127.0.0.1", "config=http://127.0.0.1",
		"status: Test agent is working on curfew/abcdefgh", "status: The agent finished its turn",
	} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("missing %q in:\n%s", want, out)
		}
	}
	if strings.Contains(out.String(), "Saved unfinished") {
		t.Error("it saved unfinished work when there was none")
	}
}

func TestWorkLeftBehindIsSaved(t *testing.T) {
	t.Parallel()
	r, out, bare := setup(t, "", "$ echo half > half.txt")
	if err := run(t, r); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	if got := testkit.MustGit(t, bare, "show", "curfew/abcdefgh:half.txt"); got != "half\n" {
		t.Errorf("got %q", got)
	}
}

func TestATaskThatChangesNothingPushesNothing(t *testing.T) {
	t.Parallel()
	r, out, bare := setup(t, "", "Only look")
	if err := run(t, r); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	if refs := testkit.MustGit(t, bare, "for-each-ref", "--format=%(refname)"); refs != "refs/heads/main\n" {
		t.Errorf("it pushed something: %s", refs)
	}
}

func TestReplyingToAnAgent(t *testing.T) {
	t.Parallel()
	r, out, bare := setup(t, "", "Only look")
	r.Spec.IdleSeconds = 30
	done := make(chan error, 1)
	go func() { done <- run(t, r) }()
	out.waitFor(t, "Waiting 30s for a reply")
	if err := Send(r.Work, "$ echo more > more.txt && git add . && git commit -qm more", false); err != nil {
		t.Fatal(err)
	}
	out.waitFor(t, "Pushed to curfew/abcdefgh") // the runner pushes commits the agent forgot
	if got := testkit.MustGit(t, bare, "show", "curfew/abcdefgh:more.txt"); got != "more\n" {
		t.Errorf("got %q", got)
	}
	begin := time.Now()
	if err := Send(r.Work, "", true); err != nil {
		t.Fatal(err)
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if time.Since(begin) > 5*time.Second {
		t.Error("it took too long to finish")
	}
}

func TestStoppingABusyAgentKeepsItsWork(t *testing.T) {
	t.Parallel()
	r, out, bare := setup(t, "slow", "$ echo busy > busy.txt")
	done := make(chan error, 1)
	go func() { done <- run(t, r) }()
	out.waitFor(t, "tool: echo busy")
	time.Sleep(200 * time.Millisecond)
	if err := Send(r.Work, "", true); err != nil {
		t.Fatal(err)
	}
	if err := <-done; err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	if got := testkit.MustGit(t, bare, "show", "curfew/abcdefgh:busy.txt"); got != "busy\n" {
		t.Errorf("got %q", got)
	}
}

func TestWorkIsSavedBeforeTheEndTime(t *testing.T) {
	t.Parallel()
	r, out, bare := setup(t, "slow", "$ echo late > late.txt")
	r.Spec.Deadline = time.Now().Add(8 * time.Second)
	begin := time.Now()
	if err := run(t, r); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	if took := time.Since(begin); took > 8*time.Second {
		t.Errorf("it ran for %s, past its end time", took)
	}
	if got := testkit.MustGit(t, bare, "show", "curfew/abcdefgh:late.txt"); got != "late\n" {
		t.Errorf("got %q", got)
	}
}

func TestAnAgentThatCrashesSaysWhy(t *testing.T) {
	t.Parallel()
	r, _, _ := setup(t, "crash", "Anything")
	if err := run(t, r); err == nil || !strings.Contains(err.Error(), "out of luck") {
		t.Errorf("got %v", err)
	}
}

func TestLastWordsMayArriveLate(t *testing.T) {
	t.Parallel()
	r := &Runner{}
	time.AfterFunc(100*time.Millisecond, func() { r.stderr.Write([]byte("out of luck")) })
	if err := r.explain(errAgentGone); !strings.Contains(err.Error(), "out of luck") {
		t.Errorf("got %v", err)
	}
}

func TestAnAgentThatIsNotInstalled(t *testing.T) {
	t.Parallel()
	r, _, _ := setup(t, "", "Anything")
	r.Recipe.Command = []string{"no-such-agent"}
	if err := run(t, r); err == nil || !strings.Contains(err.Error(), "could not start Test agent") {
		t.Errorf("got %v", err)
	}
}

func TestSendingToNothing(t *testing.T) {
	t.Parallel()
	if err := Send(t.TempDir(), "hello", false); err == nil {
		t.Error("no error")
	}
}
