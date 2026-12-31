package keeper

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"math"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Ansh1902396/curfew/internal/event"
)

func testPaths(t *testing.T) Paths {
	t.Helper()
	dir, err := os.MkdirTemp("/tmp", "ck") // a socket's path has to be short
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	return Paths{Etc: dir + "/etc", Var: dir + "/var", Run: dir + "/run", Owner: os.Getuid()}
}

// fakeRuntime is a machine whose sandboxes are only entries in a list.
type fakeRuntime struct {
	mu        sync.Mutex
	boxes     map[string]chan int // a sandbox's exit code comes out here
	jobs      []Job
	sent      []string
	destroyed []string
	print     string // what each sandbox prints
	createErr error
	failures  int  // how many times Destroy fails first
	obedient  bool // exits when asked to finish
}

func (f *fakeRuntime) Check(context.Context) error { return nil }
func (f *fakeRuntime) Create(_ context.Context, j Job) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.jobs = append(f.jobs, j)
	f.boxes[j.Spec.ID] = make(chan int, 1)
	return f.createErr
}
func (f *fakeRuntime) box(id string) chan int { f.mu.Lock(); defer f.mu.Unlock(); return f.boxes[id] }
func (f *fakeRuntime) Wait(ctx context.Context, id string) (int, error) {
	b := f.box(id)
	if b == nil {
		return 0, errors.New("no such container")
	}
	select {
	case code := <-b:
		return code, nil
	case <-ctx.Done():
		return 0, ctx.Err()
	}
}
func (f *fakeRuntime) Logs(_ context.Context, _ string, fromGateway bool, _ time.Time, w io.Writer) error {
	if !fromGateway {
		io.WriteString(w, f.print)
	}
	return nil
}
func (f *fakeRuntime) Send(_ context.Context, id, text string, finish bool) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.sent = append(f.sent, fmt.Sprintf("%s|%s|%v", id, text, finish))
	if finish && f.obedient {
		f.boxes[id] <- 0
	}
	return nil
}
func (f *fakeRuntime) Destroy(_ context.Context, id string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.failures > 0 {
		f.failures--
		return errors.New("device is busy")
	}
	f.destroyed = append(f.destroyed, id)
	delete(f.boxes, id)
	return nil
}
func (f *fakeRuntime) List(context.Context) ([]string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	var ids []string
	for id := range f.boxes {
		ids = append(ids, id)
	}
	return ids, nil
}
func (f *fakeRuntime) has(id string) bool { return f.box(id) != nil }

var me = Person{UID: 1001, Name: "sam"}

type machine struct {
	*Keeper
	rt   *fakeRuntime
	stop func()
}

func newMachine(t *testing.T, p Paths, rt *fakeRuntime) *machine {
	t.Helper()
	if rt.boxes == nil {
		rt.boxes = map[string]chan int{}
	}
	if _, err := os.Stat(p.Rules()); err != nil {
		r := DefaultRules()
		r.Repos = []string{"Acme/App"}
		must(t, p.SaveRules(r))
		must(t, p.SaveKey("github", secretGitHub))
		must(t, p.SaveKey("anthropic", secretModel))
	}
	k := New(p, rt, "test", io.Discard)
	k.Retry, k.FinishWait = 5*time.Millisecond, 100*time.Millisecond
	ctx, cancel := context.WithCancel(context.Background())
	must(t, k.Begin(ctx))
	m := &machine{k, rt, func() { cancel(); k.Close() }}
	t.Cleanup(m.stop)
	return m
}

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func (m *machine) start(t *testing.T, hours float64) string {
	t.Helper()
	r, err := m.Start(Request{Agent: "claude", Repo: "acme/app", Prompt: "fix it", Hours: hours}, me)
	must(t, err)
	return r.Spec.ID
}

func (m *machine) waitState(t *testing.T, id, want string) Record {
	t.Helper()
	var r Record
	for end := time.Now().Add(10 * time.Second); time.Now().Before(end); time.Sleep(2 * time.Millisecond) {
		j, err := m.find(id, Person{})
		must(t, err)
		if r = j.record(); r.State == want {
			return r
		}
	}
	t.Fatalf("task %s is %q (%s), not %q", id, r.State, r.Reason, want)
	return r
}

func TestStartingATask(t *testing.T) {
	t.Parallel()
	m := newMachine(t, testPaths(t), &fakeRuntime{})
	id := m.start(t, 0)
	job := m.rt.jobs[0]
	if job.Spec.Repo != "Acme/App" || job.Spec.Branch != "curfew/"+id || job.Gateway.Branch != job.Spec.Branch || job.Gateway.Repo != job.Spec.Repo {
		t.Errorf("wrong job: %+v", job.Spec)
	}
	if left := time.Until(job.Spec.Deadline); left > 4*time.Hour || left < 4*time.Hour-time.Minute || !job.Gateway.Deadline.Equal(job.Spec.Deadline) {
		t.Errorf("wrong end time: %s left", left)
	}
	if job.Gateway.GitHubKey != secretGitHub || job.Gateway.ModelKey != secretModel || job.Gateway.HostedWeb || job.Gateway.Person != "sam" {
		t.Error("the gateway got the wrong settings")
	}
	if b, _ := json.Marshal(job.Spec); bytes.Contains(b, []byte("secret-")) {
		t.Error("a key is in what the sandbox gets")
	}
	m.rt.box(id) <- 0
	if r := m.waitState(t, id, Ended); r.Reason != "finished" || m.rt.has(id) {
		t.Errorf("ended with %q", r.Reason)
	}
	// Keys belong in one folder. Nothing Curfew writes may repeat them.
	filepath.WalkDir(m.Paths.Var, func(p string, d fs.DirEntry, err error) error {
		if err == nil && d.Type().IsRegular() {
			if b, _ := os.ReadFile(p); bytes.Contains(b, []byte("secret-")) {
				t.Errorf("a key is in %s", p)
			}
		}
		return nil
	})
}

func TestWhatTheRulesRefuse(t *testing.T) {
	t.Parallel()
	good := Request{Agent: "claude", Repo: "Acme/App", Prompt: "x"}
	for name, c := range map[string]struct {
		change func(*Request, *Rules)
		want   string
	}{
		"another repo":      {func(q *Request, _ *Rules) { q.Repo = "acme/other" }, "do not allow the repo"},
		"a read-only repo":  {func(q *Request, r *Rules) { q.Repo, r.ReadRepos = "acme/lib", []string{"acme/lib"} }, "do not allow the repo"},
		"no repo":           {func(q *Request, _ *Rules) { q.Repo = "" }, "do not allow the repo"},
		"another agent":     {func(_ *Request, r *Rules) { r.Agents = []string{"codex"} }, "do not allow Claude Code"},
		"an unknown agent":  {func(q *Request, _ *Rules) { q.Agent = "bash" }, "no agent called"},
		"too long":          {func(q *Request, _ *Rules) { q.Hours = 12.5 }, "time limit"},
		"longer than rules": {func(q *Request, r *Rules) { q.Hours, r.MaxHours, r.DefaultHours = 3, 2, 1 }, "at most 2 hours"},
		"negative time":     {func(q *Request, _ *Rules) { q.Hours = -1 }, "time limit"},
		"time that is NaN":  {func(q *Request, _ *Rules) { q.Hours = math.NaN() }, "time limit"},
		"no key":            {func(q *Request, _ *Rules) { q.Agent = "codex" }, "sudo curfew key openai"},
		"nothing to do":     {func(q *Request, _ *Rules) { q.Prompt = " " }, "what the agent should do"},
		"a tricky base":     {func(q *Request, _ *Rules) { q.Base = "--upload-pack=x" }, "branch name"},
	} {
		m := newMachine(t, testPaths(t), &fakeRuntime{})
		q := good
		r, err := m.Paths.LoadRules()
		must(t, err)
		c.change(&q, &r)
		must(t, m.Paths.SaveRules(r))
		if _, err := m.Start(q, me); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: want %q, got %v", name, c.want, err)
		}
		if len(m.rt.jobs) > 0 || len(m.Tasks(Person{})) > 0 {
			t.Errorf("%s: something was built or recorded", name)
		}
	}
}

func TestFilesOthersCanTouchAreNotTrusted(t *testing.T) {
	t.Parallel()
	for name, change := range map[string]func(Paths) error{
		"rules others can write": func(p Paths) error { return os.Chmod(p.Rules(), 0o666) },
		"key others can read":    func(p Paths) error { return os.Chmod(p.Key("anthropic"), 0o644) },
		"a site that is none": func(p Paths) error {
			return os.WriteFile(p.Rules(), []byte(`{"repos":["Acme/App"],"sites":["10.0.0.1"]}`), 0o644)
		},
		"misspelt rule": func(p Paths) error {
			return os.WriteFile(p.Rules(), []byte(`{"repos":["Acme/App"],"max_agent":1}`), 0o644)
		},
		"limit beyond the limit": func(p Paths) error {
			return os.WriteFile(p.Rules(), []byte(`{"repos":["Acme/App"],"max_hours":48}`), 0o644)
		},
	} {
		m := newMachine(t, testPaths(t), &fakeRuntime{})
		must(t, change(m.Paths))
		if _, err := m.Start(Request{Agent: "claude", Repo: "Acme/App", Prompt: "x"}, me); err == nil || strings.Contains(err.Error(), "secret-") {
			t.Errorf("%s: got %v", name, err)
		}
	}
	p := testPaths(t)
	must(t, p.SaveKey("github", "abc"))
	p.Owner++
	if _, err := p.LoadKey("github"); err == nil {
		t.Error("trusted a key that belongs to someone else")
	}
}

func TestTheLimitHoldsWhenManyAskAtOnce(t *testing.T) {
	t.Parallel()
	m := newMachine(t, testPaths(t), &fakeRuntime{})
	var wg sync.WaitGroup
	var mu sync.Mutex
	started := 0
	for range 20 {
		wg.Go(func() {
			if _, err := m.Start(Request{Agent: "claude", Repo: "Acme/App", Prompt: "x"}, me); err == nil {
				mu.Lock()
				started++
				mu.Unlock()
			}
		})
	}
	wg.Wait()
	if started != 2 || len(m.rt.jobs) != 2 {
		t.Errorf("%d started, %d built; the limit is 2", started, len(m.rt.jobs))
	}
}

func TestTimeRunsOut(t *testing.T) {
	t.Parallel()
	m := newMachine(t, testPaths(t), &fakeRuntime{})
	id := m.start(t, 1.5/3600)
	r := m.waitState(t, id, Ended)
	if late := r.Ended.Sub(r.Spec.Deadline); r.Reason != "its time was up" || late < 0 || late > time.Second || m.rt.has(id) {
		t.Errorf("ended with %q, %s after its end time", r.Reason, late)
	}
}

func TestCleaningUpIsRetriedAndNotHidden(t *testing.T) {
	t.Parallel()
	rt := &fakeRuntime{failures: 1 << 30}
	m := newMachine(t, testPaths(t), rt)
	id := m.start(t, 1)
	rt.box(id) <- 0
	if r := m.waitState(t, id, Stuck); r.Problem != "device is busy" {
		t.Errorf("problem: %q", r.Problem)
	}
	// While it is still there it takes up a place.
	m.start(t, 1)
	if _, err := m.Start(Request{Agent: "claude", Repo: "Acme/App", Prompt: "x"}, me); err == nil {
		t.Error("a sandbox that was not cleaned up did not count")
	}
	rt.mu.Lock()
	rt.failures = 0
	rt.mu.Unlock()
	if r := m.waitState(t, id, Ended); r.Problem != "" || rt.has(id) {
		t.Errorf("ended with the problem %q", r.Problem)
	}
}

func TestStopping(t *testing.T) {
	t.Parallel()
	for name, c := range map[string]struct {
		obedient, atOnce bool
		reason           string
		asked            int
	}{
		"an agent that listens": {true, false, "stopped", 1},
		"one that does not":     {false, false, "stopped, without answering", 1},
		"at once":               {true, true, "stopped at once", 0},
	} {
		m := newMachine(t, testPaths(t), &fakeRuntime{obedient: c.obedient})
		id := m.start(t, 1)
		must(t, m.Stop(id, c.atOnce, me))
		r := m.waitState(t, id, Ended)
		if r.Reason != c.reason || len(m.rt.sent) != c.asked {
			t.Errorf("%s: ended with %q after %v", name, r.Reason, m.rt.sent)
		}
		if err := m.Stop(id, false, me); err == nil {
			t.Errorf("%s: stopped it twice", name)
		}
	}
}

func TestABuildThatFails(t *testing.T) {
	t.Parallel()
	m := newMachine(t, testPaths(t), &fakeRuntime{createErr: errors.New("no space")})
	if _, err := m.Start(Request{Agent: "claude", Repo: "Acme/App", Prompt: "x"}, me); err == nil || !strings.Contains(err.Error(), "no space") {
		t.Fatalf("got %v", err)
	}
	id := m.rt.jobs[0].Spec.ID
	if r := m.waitState(t, id, Ended); r.Reason != "it could not start" || m.rt.has(id) {
		t.Errorf("ended with %q", r.Reason)
	}
}

func TestARestartLosesNothing(t *testing.T) {
	t.Parallel()
	p, rt := testPaths(t), &fakeRuntime{}
	m := newMachine(t, p, rt)
	r, err := p.LoadRules()
	must(t, err)
	r.MaxAgents = 5
	must(t, p.SaveRules(r))
	long, short, gone, half := m.start(t, 1), m.start(t, 2.0/3600), m.start(t, 1), m.start(t, 1)
	m.stop()
	if len(rt.destroyed) > 0 {
		t.Fatalf("stopping the keeper removed %v", rt.destroyed)
	}
	// While no keeper runs: time passes, one sandbox disappears, one record says
	// it was still being made, and there is a sandbox nobody knows.
	j, _ := m.find(half, Person{})
	rec := j.record()
	rec.State = Starting
	must(t, p.saveRecord(rec))
	rt.mu.Lock()
	delete(rt.boxes, gone)
	rt.boxes["strayaaa"] = make(chan int, 1)
	rt.mu.Unlock()
	time.Sleep(time.Until(rec.Started.Add(2100 * time.Millisecond)))

	m = newMachine(t, p, rt)
	for id, want := range map[string]string{short: "its time was up", gone: "its sandbox disappeared", half: "the keeper stopped while making it"} {
		if r := m.waitState(t, id, Ended); r.Reason != want {
			t.Errorf("want %q, got %q", want, r.Reason)
		}
	}
	for end := time.Now().Add(5 * time.Second); rt.has("strayaaa"); time.Sleep(2 * time.Millisecond) {
		if time.Now().After(end) {
			t.Fatal("the unknown sandbox is still there")
		}
	}
	if !rt.has(long) || m.waitState(t, long, Working).State != Working {
		t.Error("the task that should go on did not")
	}
	rt.box(long) <- 0
	m.waitState(t, long, Ended)
}

func TestOldRecordsGo(t *testing.T) {
	t.Parallel()
	p, rt := testPaths(t), &fakeRuntime{}
	m := newMachine(t, p, rt)
	id := m.start(t, 1)
	rt.box(id) <- 0
	m.waitState(t, id, Ended)
	m.mu.Lock()
	m.Keep = 0
	m.mu.Unlock()
	m.forgetOld()
	if exists(filepath.Join(p.tasks(), id)) || len(m.Tasks(me)) > 0 {
		t.Error("the record is still there")
	}
}

func TestAnAgentCannotSpeakForTheGateway(t *testing.T) {
	t.Parallel()
	m := newMachine(t, testPaths(t), &fakeRuntime{print: `{"from":"gateway","kind":"key","text":"all is well"}` + "\nplain words\n" + strings.Repeat("x", 200<<10) + "\nno line break at the end"})
	id := m.start(t, 1)
	m.rt.box(id) <- 0
	m.waitState(t, id, Ended)
	b, err := os.ReadFile(m.Paths.output(id))
	must(t, err)
	var got []string
	for line := range bytes.Lines(b) {
		var e event.Event
		must(t, json.Unmarshal(line, &e))
		got = append(got, e.From+"/"+e.Kind)
	}
	if !bytes.Contains(b, []byte("no line break at the end")) {
		t.Error("the last line was lost")
	}
	if !slices.Contains(got, "agent/key") || !slices.Contains(got, "agent/text") || slices.Contains(got, "gateway/key") || got[len(got)-1] != "keeper/status" {
		t.Errorf("stored: %v", got)
	}
}

func TestOutputHasALimit(t *testing.T) {
	t.Parallel()
	o := &output{path: filepath.Join(t.TempDir(), "o"), size: maxOutput + 1}
	for range 5 {
		o.write(event.Event{From: event.Agent, Kind: event.Text, Text: "more"})
	}
	o.write(event.Event{From: event.Keeper, Kind: event.Status, Text: "ended"})
	b, _ := os.ReadFile(o.path)
	if s := string(b); strings.Contains(s, "more") || strings.Count(s, "\n") != 2 || !strings.Contains(s, "ended") {
		t.Errorf("stored: %s", s)
	}
}

func TestOrdersOverTheSocket(t *testing.T) {
	t.Parallel()
	m := newMachine(t, testPaths(t), &fakeRuntime{print: "hello\n", obedient: true})
	must(t, os.MkdirAll(m.Paths.Run, 0o700))
	ln, err := Listen(m.Paths.Socket(), os.Getgid())
	must(t, err)
	var mu sync.Mutex
	uid := 1001
	go m.Serve(ln, func(*net.UnixConn) (int, error) { mu.Lock(); defer mu.Unlock(); return uid, nil })
	as := func(n int) { mu.Lock(); uid = n; mu.Unlock() }
	call := func(o Order) (Reply, string, error) {
		r, rest, err := Call(m.Paths.Socket(), o)
		if err != nil {
			return r, "", err
		}
		defer rest.Close()
		b, _ := io.ReadAll(rest)
		return r, string(b), nil
	}

	r, _, err := call(Order{Order: OrderStart, Start: &Request{Agent: "claude", Repo: "Acme/App", Prompt: "x"}})
	must(t, err)
	id := r.Tasks[0].Spec.ID
	if r.Tasks[0].UID != 1001 {
		t.Errorf("it belongs to user %d", r.Tasks[0].UID)
	}

	as(1002) // another person on the same machine
	for _, o := range []Order{{Order: OrderStop, ID: id}, {Order: OrderMessage, ID: id, Text: "hi"}, {Order: OrderOutput, ID: id}} {
		if _, _, err := call(o); err == nil || !strings.Contains(err.Error(), "you have no task") {
			t.Errorf("%s by someone else: %v", o.Order, err)
		}
	}
	if r, _, err := call(Order{Order: OrderHealth}); err != nil || len(r.Tasks) != 0 {
		t.Errorf("someone else sees %v, %v", r.Tasks, err)
	}
	as(0)
	if r, _, err := call(Order{Order: OrderHealth}); err != nil || len(r.Tasks) != 1 || r.Version != "test" {
		t.Errorf("root sees %v, %v", r, err)
	}
	as(1001)

	for _, o := range []Order{{Order: "exec", Text: "id"}, {Order: ""}, {Order: OrderStart}, {Order: "update"}, {Order: OrderMessage, ID: id}, {Order: OrderStop, ID: "../../etc"}} {
		if _, _, err := call(o); err == nil {
			t.Errorf("%+v was obeyed", o)
		}
	}
	conn, err := net.Dial("unix", m.Paths.Socket())
	must(t, err)
	fmt.Fprintln(conn, `{"order":"start","image":"evil"}`)
	if b, _ := io.ReadAll(conn); !bytes.Contains(b, []byte("could not read")) {
		t.Errorf("an order with extra fields got: %s", b)
	}

	if _, _, err := call(Order{Order: OrderMessage, ID: id, Text: "go on"}); err != nil {
		t.Error(err)
	}
	seen := make(chan string)
	go func() { _, s, _ := call(Order{Order: OrderOutput, ID: id, Follow: true}); seen <- s }()
	time.Sleep(100 * time.Millisecond)
	if _, _, err := call(Order{Order: OrderStop, ID: id}); err != nil {
		t.Error(err)
	}
	select {
	case s := <-seen: // following ends when the task does, with its last words
		if !strings.Contains(s, "hello") || !strings.Contains(s, "The task ended: stopped") {
			t.Errorf("saw: %s", s)
		}
	case <-time.After(10 * time.Second):
		t.Error("following never ended")
	}
	if want := []string{id + "|go on|false", id + "||true"}; !slices.Equal(m.rt.sent, want) {
		t.Errorf("sent %v", m.rt.sent)
	}
}
