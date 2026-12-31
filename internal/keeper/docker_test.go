package keeper

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Ansh1902396/curfew/internal/gateway"
	"github.com/Ansh1902396/curfew/internal/task"
)

const (
	secretGitHub = "secret-github-value"
	secretModel  = "secret-model-value"
)

// fakeDocker keeps track of what exists, the way Docker would.
type fakeDocker struct {
	mu     sync.Mutex
	calls  [][]string
	things map[string]map[string]string // kind -> name -> the task's ID
	loops  map[string]string            // device -> file
	failAt int                          // fail the call with this number, counting from 1
	broken string                       // fail every call that contains this
	lazy   bool                         // say things are removed and leave them
}

func newFakeDocker() *fakeDocker {
	return &fakeDocker{things: map[string]map[string]string{"container": {}, "network": {}, "volume": {}}, loops: map[string]string{}}
}

func after(args []string, flag string) string {
	if i := slices.Index(args, flag); i >= 0 && i+1 < len(args) {
		return args[i+1]
	}
	return ""
}

func (f *fakeDocker) run(_ context.Context, _ io.Reader, w io.Writer, name string, args ...string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	call := append([]string{name}, args...)
	f.calls = append(f.calls, call)
	line := strings.Join(call, " ")
	if len(f.calls) == f.failAt || (f.broken != "" && strings.Contains(line, f.broken)) {
		return errors.New("made to fail: " + line)
	}
	id := strings.TrimPrefix(after(args, "--label"), taskLabel+"=")
	last := args[len(args)-1]
	list := func(kind string) error {
		want := strings.TrimPrefix(after(args, "--filter"), "label="+taskLabel)
		for n, owner := range f.things[kind] {
			switch {
			case owner == "" || (want != "" && want != "="+owner):
			case slices.Contains(args, "--quiet"):
				fmt.Fprintln(w, n)
			default:
				fmt.Fprintln(w, owner)
			}
		}
		return nil
	}
	remove := func(kind string, names []string) error {
		for _, n := range names {
			if !f.lazy {
				delete(f.things[kind], n)
			}
		}
		return nil
	}
	switch {
	case name == "losetup" && args[0] == "--find":
		f.loops["/dev/loop7"] = last
		fmt.Fprintln(w, "/dev/loop7")
	case name == "losetup" && args[0] == "--associated":
		for d, file := range f.loops {
			if file == last {
				fmt.Fprintf(w, "%s: [2049]:12 (%s)\n", d, file)
			}
		}
	case name == "losetup" && args[0] == "--detach":
		delete(f.loops, last)
	case name != "docker":
	case args[0] == "network" && args[1] == "create":
		f.things["network"][last] = id
	case args[0] == "volume" && args[1] == "create":
		f.things["volume"][last] = id
	case args[0] == "create":
		f.things["container"][after(args, "--name")] = id
	case args[0] == "network" && args[1] == "inspect":
		if _, ok := f.things["network"][last]; !ok {
			return errors.New("no such network")
		}
		fmt.Fprintln(w, "172.30.0.0/16")
	case args[0] == "inspect":
		fmt.Fprintln(w, "172.30.0.2")
	case args[0] == "ps":
		return list("container")
	case args[1] == "ls":
		return list(args[0])
	case args[0] == "rm":
		return remove("container", args[2:])
	case args[1] == "rm":
		return remove(args[0], args[2:])
	}
	return nil
}

func dockerForTest(t *testing.T) (*Docker, *fakeDocker) {
	t.Helper()
	f := newFakeDocker()
	d := NewDocker(testPaths(t), "test")
	d.Run = f.run
	d.Chown = func(string, int, int) error { return nil }
	return d, f
}

func testJob() Job {
	r := DefaultRules()
	r.DiskGB = 1
	return Job{
		Spec:    task.Spec{ID: "abcdefgh", Repo: "acme/app", Branch: "curfew/abcdefgh", Prompt: "do it", Deadline: time.Now().Add(time.Hour)},
		Gateway: gateway.Config{GitHubKey: secretGitHub, ModelKey: secretModel}, Rules: r, Command: "runner",
	}
}

func TestWhatASandboxIsMadeOf(t *testing.T) {
	d, f := dockerForTest(t)
	job := testJob()
	if err := d.Create(context.Background(), job); err != nil {
		t.Fatal(err)
	}
	var box, gate, net []string
	for _, c := range f.calls {
		line := strings.Join(c, " ")
		if strings.Contains(line, secretGitHub) || strings.Contains(line, secretModel) {
			t.Errorf("a key is on a command line, where every user can read it: %s", line)
		}
		switch {
		case c[1] == "create" && strings.Contains(line, sandboxName(job.Spec.ID)):
			box = c
		case c[1] == "create":
			gate = c
		case c[1] == "network" && c[2] == "create" && c[len(c)-1] != outNetwork:
			net = c
		}
	}
	for _, want := range []string{
		"--runtime runsc", "--read-only", "--cap-drop ALL", "--security-opt no-new-privileges", "--user 1000:1000", "--restart no",
		"--network curfew-abcdefgh", "--memory 4096m", "--memory-swap 4096m", "--cpus 2", "--pids-limit 1024",
		"curfew-sandbox:test runner /curfew/task.json",
	} {
		if !strings.Contains(strings.Join(box, " "), want) {
			t.Errorf("the sandbox is made without %q", want)
		}
	}
	// Nothing of the machine may be in the sandbox except these two files.
	for i, a := range box {
		if a == "--volume" || a == "-v" || a == "--privileged" || a == "--device" || a == "--publish" || a == "--cap-add" || a == "--env" {
			t.Errorf("unexpected %s %s", a, box[i+1])
		}
		if a == "--mount" && !strings.HasPrefix(box[i+1], "type=volume,src=curfew-abcdefgh,dst=/work") &&
			!strings.HasSuffix(box[i+1], "/task.json,dst=/curfew/task.json,readonly") && !strings.HasSuffix(box[i+1], "/resolv.conf,dst=/etc/resolv.conf,readonly") {
			t.Errorf("unexpected mount %s", box[i+1])
		}
	}
	if n := strings.Count(strings.Join(box, " "), "--network "); n != 1 {
		t.Errorf("the sandbox is on %d networks", n)
	}
	for _, want := range []string{"--read-only", "--cap-drop ALL", "--user 65532:65532", "--network " + outNetwork} {
		if !strings.Contains(strings.Join(gate, " "), want) {
			t.Errorf("the gateway is made without %q", want)
		}
	}
	for _, want := range []string{"--internal", "--ipv6=false", "gateway_mode_ipv4=isolated"} {
		if !strings.Contains(strings.Join(net, " "), want) {
			t.Errorf("the network is made without %q", want)
		}
	}

	read := func(name string) (string, os.FileMode) {
		p := filepath.Join(d.runDir(job.Spec.ID), name)
		b, err := os.ReadFile(p)
		if err != nil {
			t.Fatal(err)
		}
		info, _ := os.Stat(p)
		return string(b), info.Mode().Perm()
	}
	if s, mode := read("gateway.json"); !strings.Contains(s, secretModel) || !strings.Contains(s, "172.30.0.0/16") || mode != 0o400 {
		t.Errorf("gateway config: %s, mode %o", s, mode)
	}
	if s, _ := read("task.json"); strings.Contains(s, "secret-") {
		t.Errorf("a key is in what the sandbox gets: %s", s)
	}
	if info, err := os.Stat(d.disk(job.Spec.ID)); err != nil || info.Size() != 1<<30 {
		t.Errorf("the disk: %v, %v", info, err)
	}
}

// Whatever step goes wrong, nothing may be left behind.
func TestABuildThatFailsAnywhereLeavesNothing(t *testing.T) {
	d, f := dockerForTest(t)
	if err := d.Create(context.Background(), testJob()); err != nil {
		t.Fatal(err)
	}
	steps := len(f.calls)
	if steps < 12 {
		t.Fatalf("only %d steps", steps)
	}
	for i := 1; i <= steps; i++ {
		d, f := dockerForTest(t)
		f.failAt = i
		err := d.Create(context.Background(), testJob())
		if err != nil && strings.Contains(err.Error(), "secret-") {
			t.Errorf("step %d: a key is in the error: %v", i, err)
		}
		// One failure is survivable: finding out whether the shared network exists.
		if err == nil && !strings.Contains(strings.Join(f.calls[i-1], " "), outNetwork) {
			t.Errorf("step %d failed and nobody noticed: %v", i, f.calls[i-1])
		}
		if err := d.Destroy(context.Background(), "abcdefgh"); err != nil {
			t.Errorf("step %d: %v", i, err)
		}
		left, err := d.List(context.Background())
		if err != nil || len(left) > 0 || len(f.loops) > 0 || exists(d.disk("abcdefgh")) || exists(d.runDir("abcdefgh")) {
			t.Errorf("step %d left something: %v %v %v", i, left, f.loops, err)
		}
	}
}

func TestDestroyAdmitsWhenSomethingIsLeft(t *testing.T) {
	for _, broken := range []string{"docker rm", "network rm", "volume rm", "--detach", "docker ps"} {
		d, f := dockerForTest(t)
		if err := d.Create(context.Background(), testJob()); err != nil {
			t.Fatal(err)
		}
		f.broken = broken
		if err := d.Destroy(context.Background(), "abcdefgh"); err == nil {
			t.Errorf("%s failed, and Destroy said all was well", broken)
		}
		f.broken = ""
		if err := d.Destroy(context.Background(), "abcdefgh"); err != nil {
			t.Errorf("%s: the second try failed: %v", broken, err)
		}
		if err := d.Destroy(context.Background(), "abcdefgh"); err != nil {
			t.Errorf("destroying nothing failed: %v", err)
		}
	}
	// Docker says it removed the container, and it is still there.
	d, f := dockerForTest(t)
	must(t, d.Create(context.Background(), testJob()))
	f.lazy = true
	if err := d.Destroy(context.Background(), "abcdefgh"); err == nil {
		t.Error("Destroy believed Docker without looking")
	}
	for _, id := range []string{"", "../../x", "abc", "ABCDEFGH", "abcdefg*"} {
		if d.Destroy(context.Background(), id) == nil {
			t.Errorf("accepted the ID %q", id)
		}
	}
}

func TestSpaceIsNotPromisedTwice(t *testing.T) {
	d, _ := dockerForTest(t)
	d.Free = func(string) (int64, error) { return 25 << 30, nil }
	must(t, os.MkdirAll(filepath.Dir(d.disk("x")), 0o700))
	if err := d.claimSpace(d.disk("aaaaaaaa"), 20<<30); err != nil {
		t.Fatal(err)
	}
	// The first file is still empty, so the machine reports as much free as before.
	if err := d.claimSpace(d.disk("bbbbbbbb"), 20<<30); err == nil || !strings.Contains(err.Error(), "3 GB can be used") {
		t.Errorf("a second sandbox was promised the same space: %v", err)
	}
	if exists(d.disk("bbbbbbbb")) {
		t.Error("a refused disk was made")
	}
	if err := d.claimSpace(d.disk("cccccccc"), 3<<30); err != nil {
		t.Errorf("what is left cannot be used: %v", err)
	}
}

func TestOverdue(t *testing.T) {
	d, _ := dockerForTest(t)
	now := time.Unix(1000, 0)
	d.Run = func(_ context.Context, _ io.Reader, w io.Writer, _ string, _ ...string) error {
		io.WriteString(w, "aaaaaaaa 999\naaaaaaaa 999\nbbbbbbbb 1001\ncccccccc 1000\ndddddddd\neeeeeeee soon\n../x 1\n")
		return nil
	}
	got, err := d.Overdue(context.Background(), now)
	if want := []string{"aaaaaaaa", "cccccccc", "dddddddd", "eeeeeeee"}; err != nil || !slices.Equal(got, want) {
		t.Errorf("got %v, %v", got, err)
	}
}

func TestCheckExplainsWhatIsMissing(t *testing.T) {
	for want, answers := range map[string][2]string{
		"28 or newer": {"27.5.1", `{"runsc":{}}`}, "gVisor": {"29.0.0", `{"runc":{}}`}, "": {"28.2.2", `{"runc":{},"runsc":{}}`},
	} {
		d, _ := dockerForTest(t)
		d.Run = func(_ context.Context, _ io.Reader, w io.Writer, _ string, args ...string) error {
			switch args[0] {
			case "version":
				io.WriteString(w, answers[0]+"\n")
			case "info":
				io.WriteString(w, answers[1]+"\n")
			}
			return nil
		}
		err := d.Check(context.Background())
		if (want == "") != (err == nil) || (err != nil && !strings.Contains(err.Error(), want)) {
			t.Errorf("want %q, got %v", want, err)
		}
	}
}
