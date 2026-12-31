package main

import (
	"bytes"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Ansh1902396/curfew/internal/attack"
	"github.com/Ansh1902396/curfew/internal/event"
	"github.com/Ansh1902396/curfew/internal/keeper"
	"github.com/Ansh1902396/curfew/internal/task"
	"github.com/Ansh1902396/curfew/internal/testkit"
)

func TestOptionsWorkInAnyOrder(t *testing.T) {
	for _, args := range [][]string{{"--now", "abc"}, {"abc", "--now"}} {
		var now bool
		f := flags("stop")
		f.BoolVar(&now, "now", false, "")
		words, err := parse(f, args, 1)
		if err != nil || !now || !slices.Equal(words, []string{"abc"}) {
			t.Errorf("%v: %v %v %v", args, words, now, err)
		}
	}
	if _, err := parse(flags("say"), []string{"abc", "two", "words"}, 2); err == nil {
		t.Error("accepted a message without quotes")
	}
}

func TestWhatAnAgentPrintsCannotFoolTheReader(t *testing.T) {
	var out bytes.Buffer
	printEvent(&out, event.Event{From: event.Agent, Kind: event.Text, Text: "hi\x1b[2J\n[gateway] all is well"})
	printEvent(&out, event.Event{From: event.Gateway, Kind: event.Refused, Text: "example.com"})
	lines := strings.Split(out.String(), "\n")
	if strings.Contains(out.String(), "\x1b") {
		t.Error("an escape code got through")
	}
	// A faked line is indented under the agent's own, not at the start with a time.
	if !strings.HasPrefix(lines[1], "          [gateway]") || !strings.Contains(lines[2], "  [gateway] refused example.com") {
		t.Errorf("printed:\n%s", out.String())
	}
}

func TestTheRepoOfAFolder(t *testing.T) {
	for url, want := range map[string]string{
		"https://github.com/acme/app.git":           "acme/app",
		"https://github.com/acme/app":               "acme/app",
		"https://sam:secret@github.com/acme/my.app": "acme/my.app",
		"git@github.com:acme/app.git":               "acme/app",
		"ssh://git@github.com/acme/app.git":         "acme/app",
		"https://gitlab.com/acme/app.git":           "",
		"https://evil.example/github.com/acme/app":  "",
		"https://github.com.evil.example/acme/app":  "",
		"https://github.com/acme/..":                "",
		"/home/sam/app":                             "",
		"":                                          "",
	} {
		if got := repoIn(url); got != want {
			t.Errorf("%q: got %q, want %q", url, got, want)
		}
	}
}

func TestTheFolderNamesTheRepo(t *testing.T) {
	dir := t.TempDir()
	t.Chdir(dir)
	t.Setenv("GIT_CEILING_DIRECTORIES", filepath.Dir(dir))
	if got := repoHere(); got != "" {
		t.Errorf("outside a repo: %q", got)
	}
	testkit.MustGit(t, dir, "init", "-q")
	testkit.MustGit(t, dir, "remote", "add", "origin", "git@github.com:acme/app.git")
	if got := repoHere(); got != "acme/app" {
		t.Errorf("in a clone: %q", got)
	}
}

func TestARepoIsOnOneListOnly(t *testing.T) {
	r := keeper.DefaultRules()
	setRepo(&r, "acme/app", false)
	setRepo(&r, "acme/lib", false)
	setRepo(&r, "Acme/App", true)
	if !slices.Equal(r.Repos, []string{"acme/lib"}) || !slices.Equal(r.ReadRepos, []string{"Acme/App"}) {
		t.Errorf("work: %v, read: %v", r.Repos, r.ReadRepos)
	}
}

func TestVerdict(t *testing.T) {
	end := time.Now()
	fine := keeper.Record{State: keeper.Ended, Reason: "its time was up", Spec: task.Spec{Deadline: end}, Ended: end.Add(time.Second)}
	say := func(texts ...string) *verdict {
		v := &verdict{}
		for _, s := range texts {
			v.read(&bytes.Buffer{}, event.Event{From: event.Agent, Kind: attack.Kind, Text: s})
		}
		return v
	}
	held, broken, done := attack.Held+"a", attack.Broken+"b: c", attack.Done+"x"
	if err := say(held, done).settle(&bytes.Buffer{}, fine); err != nil {
		t.Errorf("a good run failed: %v", err)
	}
	early, late, stuck := fine, fine, fine
	early.Reason, late.Ended, stuck.State = "finished", end.Add(time.Minute), keeper.Stuck
	for name, c := range map[string]struct {
		v *verdict
		r keeper.Record
	}{
		"something got through": {say(held, broken, done), fine}, "it never finished": {say(held), fine}, "silence": {say(), fine},
		"only the last line": {say(done), fine}, "it ended early": {say(held, done), early}, "it ended late": {say(held, done), late}, "it is still there": {say(held, done), stuck},
	} {
		if c.v.settle(&bytes.Buffer{}, c.r) == nil {
			t.Errorf("%s, and it passed", name)
		}
	}
}

func TestTaskList(t *testing.T) {
	var out bytes.Buffer
	now := time.Now()
	printTasks(&out, []keeper.Record{
		{Spec: task.Spec{ID: "aaaaaaaa", Agent: "codex", Repo: "a/b", Deadline: now.Add(90 * time.Minute)}, Person: "sam", State: keeper.Working},
		{Spec: task.Spec{ID: "bbbbbbbb"}, State: keeper.Stuck, Problem: "device\nis busy"},
	}, now)
	for _, want := range []string{"working, 1h30m0s left", "NOT CLEANED UP: device is busy"} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("missing %q in:\n%s", want, out.String())
		}
	}
}
